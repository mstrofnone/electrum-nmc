"""Application-layer IFA-0001 import resolution.

The injected lookup must return an *authenticated* Namecoin name value (a
domain object or its JSON encoding).  This module deliberately has no
ElectrumX, CLI, or consensus-proof dependency.  Resolution is lazy, iterative,
memoized, and bounded; the server is never claimed to have traversed imports.

Direct items override imports, and earlier imports override later imports.
Imports below ``map`` are resolved before a subdomain selector is applied.
"""

import asyncio
import copy
import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple


class IFAResolutionError(Exception):
    """Base class for deterministic import resolution failures."""


class IFAValidationError(IFAResolutionError):
    pass


class IFACycleError(IFAResolutionError):
    pass


class IFADepthError(IFAResolutionError):
    pass


class IFANodeBudgetError(IFAResolutionError):
    pass


class IFADegreeError(IFAResolutionError):
    pass


class IFASelectorError(IFAResolutionError):
    pass


class IFATimeoutError(IFAResolutionError):
    pass


def _json_object_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise IFAValidationError(f'duplicate JSON object key {key!r}')
        result[key] = value
    return result


def _domain_object(value: Any) -> dict:
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode('utf-8')
        except UnicodeDecodeError as e:
            raise IFAValidationError('name value is not strict UTF-8') from e
    if isinstance(value, str):
        try:
            value = json.loads(value, object_pairs_hook=_json_object_no_duplicates)
        except IFAResolutionError:
            raise
        except (TypeError, ValueError) as e:
            raise IFAValidationError('name value is not valid JSON') from e
    else:
        try:
            value = copy.deepcopy(value)
        except Exception as e:
            raise IFAValidationError('name value cannot be copied safely') from e
    if type(value) is not dict or any(type(key) is not str for key in value):
        raise IFAValidationError('domain value must be a JSON object')
    return value


def _validate_identifier(identifier: Any) -> str:
    if type(identifier) is not str or not identifier:
        raise IFAValidationError('import name must be a non-empty string')
    return identifier


def _selector_labels(selector: Any) -> List[str]:
    if type(selector) is not str:
        raise IFASelectorError('subdomain selector must be a string')
    if selector == '':
        return []
    labels = selector.split('.')
    if any(label == '' for label in labels):
        raise IFASelectorError(f'invalid subdomain selector {selector!r}')
    labels.reverse()  # DNS order: a.b selects map.b, then map.a.
    return labels


def _import_operations(value: Any) -> List[Tuple[str, str]]:
    if value is None:
        return []
    if type(value) is str:
        return [(_validate_identifier(value), '')]
    if type(value) is not list:
        raise IFAValidationError('import must be a string or an array')
    if not value:
        return []
    if all(type(item) is str for item in value):
        return [(_validate_identifier(item), '') for item in value]
    operations = []
    for operation in value:
        if type(operation) is not list or not operation:
            raise IFAValidationError('mixed or malformed import operation array')
        identifier = _validate_identifier(operation[0])
        selector = operation[1] if len(operation) >= 2 else ''
        _selector_labels(selector)
        # IFA-0001 explicitly ignores operation items after the selector.
        operations.append((identifier, selector))
    return operations


def _map_child(value: Any) -> dict:
    if type(value) is str:
        return {'ip': [value]}
    return _domain_object(value)


def _select_subdomain(value: dict, selector: str) -> dict:
    current = value
    for label in _selector_labels(selector):
        if type(current) is not dict or type(current.get('map')) is not dict:
            raise IFASelectorError(f'no map while selecting {label!r}')
        map_value = current['map']
        child = map_value.get(label, map_value.get('*'))
        if child is None:
            raise IFASelectorError(f'cannot select subdomain label {label!r}')
        if type(child) is not dict:
            raise IFASelectorError(f'selected value at {label!r} is not an object')
        current = child
    return copy.deepcopy(current)


@dataclass
class _ImportScope:
    # Imports at one object level share a degree counter, including imports
    # reached through other imports.  Descending into map starts a new level.
    degree: int = 0


@dataclass
class _NameFrame:
    identifier: str
    depth: int
    scope: _ImportScope
    stage: int = 0


@dataclass
class _ObjectFrame:
    value: dict
    depth: int
    scope: _ImportScope
    stage: str = 'init'
    imports: List[Tuple[str, str]] = field(default_factory=list)
    import_index: int = 0
    pending_selector: str = ''
    merged: dict = field(default_factory=dict)
    map_items: list = field(default_factory=list)
    map_index: int = 0
    map_label: str = ''
    resolved_map: dict = field(default_factory=dict)


_NO_RESULT = object()


class IFAResolver:
    """Resolve authenticated domain values with explicit graph/resource limits."""

    def __init__(self, lookup: Callable[[str], Awaitable[Any]], *,
                 max_depth: int = 16, max_nodes: int = 64,
                 max_degree: int = 32):
        for name, value in (('max_depth', max_depth), ('max_nodes', max_nodes),
                            ('max_degree', max_degree)):
            if type(value) is not int or value < 0:
                raise ValueError(f'{name} must be a non-negative integer')
        self._lookup = lookup
        self.max_depth = max_depth
        self.max_nodes = max_nodes
        self.max_degree = max_degree
        self._memo: Dict[str, dict] = {}

    async def resolve(self, identifier: str, *, selector: str = '',
                      timeout: Optional[float] = None) -> dict:
        """Resolve one name; optional timeout covers lookups and graph work."""
        _validate_identifier(identifier)
        _selector_labels(selector)
        if timeout is not None and (isinstance(timeout, bool)
                                    or not isinstance(timeout, (int, float))
                                    or timeout < 0):
            raise ValueError('timeout must be a non-negative number or None')
        try:
            operation = self._resolve_and_select(identifier, selector)
            if timeout is None:
                return await operation
            return await asyncio.wait_for(operation, timeout)
        except asyncio.TimeoutError as e:
            raise IFATimeoutError(f'IFA resolution timed out for {identifier}') from e

    async def _resolve_and_select(self, identifier: str, selector: str) -> dict:
        value = await self._resolve_iterative(identifier)
        return _select_subdomain(value, selector)

    async def _resolve_iterative(self, identifier: str) -> dict:
        stack = [_NameFrame(identifier, 0, _ImportScope())]
        active = set()
        nodes = 0
        last_result = _NO_RESULT

        while stack:
            frame = stack[-1]
            if isinstance(frame, _NameFrame):
                if frame.stage == 0:
                    if frame.depth > self.max_depth:
                        raise IFADepthError(
                            f'import depth exceeds {self.max_depth} at {frame.identifier}')
                    if frame.identifier in active:
                        raise IFACycleError(f'import cycle at {frame.identifier}')
                    cached = self._memo.get(frame.identifier)
                    if cached is not None:
                        stack.pop()
                        last_result = copy.deepcopy(cached)
                        continue
                    nodes += 1
                    if nodes > self.max_nodes:
                        raise IFANodeBudgetError(
                            f'import node budget {self.max_nodes} exceeded')
                    raw_value = await self._lookup(frame.identifier)
                    value = _domain_object(raw_value)
                    active.add(frame.identifier)
                    frame.stage = 1
                    stack.append(_ObjectFrame(value, frame.depth, frame.scope))
                    last_result = _NO_RESULT
                    continue

                if last_result is _NO_RESULT:
                    raise AssertionError('name frame resumed without an object result')
                self._memo[frame.identifier] = copy.deepcopy(last_result)
                active.remove(frame.identifier)
                stack.pop()
                continue

            if frame.stage == 'init':
                frame.imports = _import_operations(frame.value.get('import'))
                frame.stage = 'imports'

            if frame.stage == 'imports':
                if frame.import_index < len(frame.imports):
                    import_name, frame.pending_selector = frame.imports[frame.import_index]
                    frame.import_index += 1
                    frame.scope.degree += 1
                    if frame.scope.degree > self.max_degree:
                        raise IFADegreeError(
                            f'import recursion degree exceeds {self.max_degree}')
                    frame.stage = 'await_import'
                    stack.append(_NameFrame(import_name, frame.depth + 1, frame.scope))
                    last_result = _NO_RESULT
                    continue
                for key, value in frame.value.items():
                    if key != 'import':
                        frame.merged[key] = copy.deepcopy(value)
                frame.stage = 'maps_init'
                continue

            if frame.stage == 'await_import':
                if last_result is _NO_RESULT:
                    raise AssertionError('import frame resumed without a result')
                imported = _select_subdomain(last_result, frame.pending_selector)
                last_result = _NO_RESULT
                for key, value in imported.items():
                    if key != 'import':
                        frame.merged.setdefault(key, copy.deepcopy(value))
                frame.stage = 'imports'
                continue

            if frame.stage == 'maps_init':
                direct_map = frame.value.get('map', _NO_RESULT)
                if direct_map is _NO_RESULT or direct_map is None:
                    frame.stage = 'finish'
                    continue
                if type(direct_map) is not dict:
                    raise IFAValidationError('map must be an object')
                frame.map_items = list(direct_map.items())
                frame.resolved_map = {}
                frame.stage = 'maps'
                continue

            if frame.stage == 'maps':
                if frame.map_index < len(frame.map_items):
                    frame.map_label, child = frame.map_items[frame.map_index]
                    frame.map_index += 1
                    # Empty is the special immediate-ancestor key; all other
                    # labels (including *) are non-empty by construction.
                    if type(frame.map_label) is not str or '.' in frame.map_label:
                        raise IFAValidationError('invalid map label')
                    frame.stage = 'await_map'
                    stack.append(_ObjectFrame(
                        _map_child(child), frame.depth, _ImportScope()))
                    last_result = _NO_RESULT
                    continue
                frame.merged['map'] = frame.resolved_map
                frame.stage = 'finish'
                continue

            if frame.stage == 'await_map':
                if last_result is _NO_RESULT:
                    raise AssertionError('map frame resumed without a result')
                frame.resolved_map[frame.map_label] = last_result
                last_result = _NO_RESULT
                frame.stage = 'maps'
                continue

            if frame.stage == 'finish':
                map_value = frame.merged.get('map')
                if type(map_value) is dict and '' in map_value:
                    for key, value in map_value[''].items():
                        frame.merged.setdefault(key, copy.deepcopy(value))
                last_result = frame.merged
                stack.pop()
                continue

            raise AssertionError(f'unknown IFA frame stage {frame.stage}')

        if last_result is _NO_RESULT:
            raise AssertionError('IFA resolution produced no result')
        return last_result
