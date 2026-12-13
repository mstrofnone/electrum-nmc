#!/usr/bin/env python
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2011 thomasv@gitorious
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import os
import re
import ssl
import sys
import traceback
import asyncio
import socket
from typing import Tuple, Union, List, TYPE_CHECKING, Optional, Set, NamedTuple, Any, Sequence
from collections import defaultdict
from ipaddress import IPv4Network, IPv6Network, ip_address, IPv6Address, IPv4Address
import itertools
import logging
import hashlib
import functools
import json
from dataclasses import dataclass

import aiorpcx
from aiorpcx import TaskGroup
from aiorpcx import RPCSession, Notification, NetAddress, NewlineFramer, Request
from aiorpcx.curio import timeout_after, TaskTimeout
from aiorpcx.jsonrpc import JSONRPC, CodeMessageError, JSONRPCConnection, JSONRPCv2
from aiorpcx.rawsocket import RSClient
import certifi

from .util import (ignore_exceptions, log_exceptions, bfh, SilentTaskGroup, MySocksProxy,
                   is_integer, is_non_negative_integer, is_hash256_str, is_hex_str,
                   is_int_or_float, is_non_negative_int_or_float)
from . import util
from . import x509
from . import pem
from . import version
from . import blockchain
from .blockchain import Blockchain, HEADER_SIZE
from . import bitcoin
from . import constants
from .i18n import _
from .logging import Logger
from .transaction import Transaction
from .name_state_spv import (
    MAX_NAME_STATE_COINBASE_BYTES, MAX_NAME_STATE_MERKLE_BRANCH,
    MAX_NAME_STATE_PROOF_BYTES, NameStateNonCanonical, NameStatePruned,
    NameStateProof, NameStateResourceLimit, NameStateStale, NameStateUnavailable,
    NameStateUnsupported, NameStatePreactivation, strict_hex)

if TYPE_CHECKING:
    from .network import Network
    from .simple_config import SimpleConfig


ca_path = certifi.where()

BUCKET_NAME_OF_ONION_SERVERS = 'onion'

# The default Bitcoin frame size limit of 1 MB doesn't work for AuxPoW-based
# chains, because those chains' block headers have extra AuxPoW data.  A limit
# of 10 MB works fine for Namecoin as of block height 418744 (5 MB fails after
# height 155232); we set a limit of 20 MB so that we have extra wiggle room.
MAX_INCOMING_MSG_SIZE = 20_000_000  # in bytes
MAX_NAME_PROOF_ENTRIES = 36_001
MAX_NAME_PROOF_TX_BYTES = 1_000_000
MAX_NAME_PROOF_HEADER_BYTES = 80
MAX_NAME_PROOF_HEADER_BRANCH = 64
NAME_PROOF_PAGE_FEATURE = 'namecoin_name_value_proof_page'
NAME_PROOF_PAGE_VERSION = 1
DEFAULT_NAME_PROOF_PAGE_MAX_ENTRIES = 100
DEFAULT_NAME_PROOF_PAGE_MAX_BYTES = 4 * 1024 * 1024
MAX_NAME_PROOF_CURSOR_BYTES = 4 * 1024
# Matches the server reserve and covers the JSON-RPC envelope plus newline.
NAME_PROOF_JSONRPC_ENVELOPE_RESERVE = 1024
NAME_PROOF_PAGE_TERMINALS = {'history_end', 'expired_gap', 'checkpoint'}
NAME_STATE_PROOF_FEATURE = 'namecoin_name_state_proof'
NAME_STATE_PROOF_VERSION = 1
NAME_STATE_PROOF_FORMAT = 'nmc-radix-v1'
# Two hexadecimal blobs (proof + coinbase), their JSON metadata, and framing.
MAX_NAME_STATE_RESPONSE_BYTES = 4_200_000

_KNOWN_NETWORK_PROTOCOLS = {'t', 's'}
PREFERRED_NETWORK_PROTOCOL = 's'
assert PREFERRED_NETWORK_PROTOCOL in _KNOWN_NETWORK_PROTOCOLS


class NetworkTimeout:
    # seconds
    class Generic:
        NORMAL = 30
        RELAXED = 45
        MOST_RELAXED = 600

    class Urgent(Generic):
        NORMAL = 10
        RELAXED = 20
        MOST_RELAXED = 60


def assert_non_negative_integer(val: Any) -> None:
    if not is_non_negative_integer(val):
        raise RequestCorrupted(f'{val!r} should be a non-negative integer')


def assert_integer(val: Any) -> None:
    if not is_integer(val):
        raise RequestCorrupted(f'{val!r} should be an integer')


def assert_int_or_float(val: Any) -> None:
    if not is_int_or_float(val):
        raise RequestCorrupted(f'{val!r} should be int or float')


def assert_non_negative_int_or_float(val: Any) -> None:
    if not is_non_negative_int_or_float(val):
        raise RequestCorrupted(f'{val!r} should be a non-negative int or float')


def assert_hash256_str(val: Any) -> None:
    if not is_hash256_str(val):
        raise RequestCorrupted(f'{val!r} should be a hash256 str')


def assert_hex_str(val: Any) -> None:
    if not is_hex_str(val):
        raise RequestCorrupted(f'{val!r} should be a hex str')


def assert_dict_contains_field(d: Any, *, field_name: str) -> Any:
    if not isinstance(d, dict):
        raise RequestCorrupted(f'{d!r} should be a dict')
    if field_name not in d:
        raise RequestCorrupted(f'required field {field_name!r} missing from dict')
    return d[field_name]


def assert_list_or_tuple(val: Any) -> None:
    if not isinstance(val, (list, tuple)):
        raise RequestCorrupted(f'{val!r} should be a list or tuple')


def validate_server_version_response(response: Any) -> str:
    """Return the negotiated protocol version, or reject the server response."""
    if not isinstance(response, (list, tuple)) or len(response) != 2:
        raise GracefulDisconnect(f'malformed server.version response: {response!r}')
    server_name, protocol_version = response
    if not isinstance(server_name, str) or not isinstance(protocol_version, str):
        raise GracefulDisconnect(f'malformed server.version response: {response!r}')
    if re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)',
                    protocol_version) is None:
        raise GracefulDisconnect(f'malformed negotiated protocol version: {protocol_version!r}')
    negotiated = util.versiontuple(protocol_version)
    minimum = util.versiontuple(version.PROTOCOL_MIN)
    maximum = util.versiontuple(version.PROTOCOL_MAX)
    if not minimum <= negotiated <= maximum:
        raise GracefulDisconnect(
            f'server violated protocol-version-negotiation. '
            f'we asked for [{version.PROTOCOL_MIN!r}, {version.PROTOCOL_MAX!r}], '
            f'they sent {protocol_version!r}')
    return protocol_version


def _assert_exact_fields(value: Any, fields: Set[str], description: str) -> dict:
    if not isinstance(value, dict) or set(value) != fields:
        raise RequestCorrupted(f'{description} has wrong fields: {value!r}')
    return value


def _assert_strict_integer(value: Any, *, positive: bool = False) -> int:
    # bool is an int subclass, but is never a valid JSON height or position.
    if type(value) is not int or value < 0 or (positive and value == 0):
        qualifier = 'positive' if positive else 'non-negative'
        raise RequestCorrupted(f'{value!r} should be a {qualifier} integer')
    return value


@dataclass(frozen=True)
class NameProofSnapshot:
    height: int
    block_hash: str


@dataclass(frozen=True)
class NameProofPage:
    version: int
    scripthash: str
    cp_height: int
    cursor: Optional[str]
    snapshot: NameProofSnapshot
    updates: Tuple[dict, ...]
    complete: bool
    terminal: Optional[str]
    next_cursor: Optional[str]
    encoded_bytes: int
    wire_bytes: int


@dataclass(frozen=True)
class NameProofHistory:
    """A transport-complete but still Merkle/chain-unverified update history."""
    entries: Tuple[dict, ...]
    snapshot: NameProofSnapshot
    terminal: str


@dataclass(frozen=True)
class NameProofPageFeatures:
    version: int
    cursor_version: int
    default_max_entries: int
    hard_max_entries: int
    default_max_bytes: int
    hard_max_bytes: int
    max_cursor_bytes: int
    max_scanned: int
    max_rows: int


def _assert_feature_integer(value: Any, field_name: str) -> int:
    value = _assert_strict_integer(value, positive=True)
    if value > 2**31 - 1:
        raise RequestCorrupted(f'name proof page feature {field_name} is excessive')
    return value


def parse_name_proof_page_features(features: Any) -> Optional[NameProofPageFeatures]:
    """Validate the namespaced v1 capability, preserving other feature keys."""
    if not isinstance(features, dict):
        raise RequestCorrupted('server.features response should be a dict')
    if NAME_PROOF_PAGE_FEATURE not in features:
        return None
    fields = {
        'version', 'cursor_version', 'default_max_entries', 'hard_max_entries',
        'default_max_bytes', 'hard_max_bytes', 'max_cursor_bytes',
        'max_scanned', 'max_rows',
    }
    capability = _assert_exact_fields(
        features[NAME_PROOF_PAGE_FEATURE], fields, 'name proof page capability')
    parsed = {
        key: _assert_feature_integer(capability[key], key)
        for key in fields - {'version', 'cursor_version'}
    }
    if (type(capability['version']) is not int or capability['version'] != 1
            or type(capability['cursor_version']) is not int
            or capability['cursor_version'] != 1):
        raise RequestCorrupted('unsupported name proof page capability version')
    if (parsed['hard_max_entries'] > 100
            or parsed['default_max_entries'] > parsed['hard_max_entries']
            or parsed['default_max_bytes'] > parsed['hard_max_bytes']):
        raise RequestCorrupted('inconsistent name proof page capability limits')
    return NameProofPageFeatures(version=1, cursor_version=1, **parsed)


@dataclass(frozen=True)
class NameStateProofFeatures:
    version: int
    proof_format: str
    max_proof_bytes: int


def parse_name_state_proof_features(features: Any) -> Optional[NameStateProofFeatures]:
    """Strictly validate the independent NMC1 state-proof capability."""
    if not isinstance(features, dict):
        raise RequestCorrupted('server.features response should be a dict')
    if NAME_STATE_PROOF_FEATURE not in features:
        return None
    capability = _assert_exact_fields(
        features[NAME_STATE_PROOF_FEATURE],
        {'version', 'proof_format', 'max_proof_bytes'},
        'name state proof capability')
    if type(capability['version']) is not int or capability['version'] != 1:
        raise RequestCorrupted('unsupported name state proof capability version')
    if capability['proof_format'] != NAME_STATE_PROOF_FORMAT:
        raise RequestCorrupted('unsupported name state proof format')
    maximum = _assert_strict_integer(capability['max_proof_bytes'], positive=True)
    if maximum > MAX_NAME_STATE_PROOF_BYTES:
        raise RequestCorrupted('name state proof capability exceeds the local v1 ceiling')
    return NameStateProofFeatures(1, NAME_STATE_PROOF_FORMAT, maximum)


def _assert_name_state_hash(value: Any, description: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r'[0-9a-f]{64}', value) is None:
        raise RequestCorrupted(f'{description} must be canonical lowercase hash256 hex')
    return value


def parse_name_state_proof_response(
        response: Any, requested_name_hex: str, *,
        requested_commitment_hash: Optional[str], max_proof_bytes: int,
        wire_bytes: int, max_wire_bytes: int) -> NameStateProof:
    """Parse exactly B5's object; no root, status, or convenience fields exist."""
    if type(wire_bytes) is not int or wire_bytes <= 0:
        raise RequestCorrupted('invalid name state proof response wire accounting')
    if wire_bytes > max_wire_bytes or wire_bytes > MAX_NAME_STATE_RESPONSE_BYTES + 1024:
        raise NameStateResourceLimit('name state proof response exceeds its wire budget')
    response = _assert_exact_fields(
        response, {'version', 'name_hex', 'state', 'commitment', 'proof'},
        'name state proof response')
    if type(response['version']) is not int or response['version'] != 1:
        raise RequestCorrupted('unsupported name state proof response version')
    try:
        name = strict_hex(response['name_hex'], max_bytes=255,
                          description='name_hex', allow_empty=False)
        requested_name = strict_hex(requested_name_hex, max_bytes=255,
                                    description='requested name', allow_empty=False)
    except ValueError as exc:
        raise RequestCorrupted(str(exc)) from exc
    if response['name_hex'] != requested_name_hex or name != requested_name:
        raise RequestCorrupted('name state proof response has the wrong raw name')

    state = _assert_exact_fields(
        response['state'], {'height', 'block_hash'}, 'name state snapshot')
    state_height = _assert_strict_integer(state['height'])
    state_hash = _assert_name_state_hash(state['block_hash'], 'state block hash')
    commitment = _assert_exact_fields(
        response['commitment'],
        {'height', 'block_hash', 'coinbase', 'tx_merkle'},
        'name state commitment')
    commitment_height = _assert_strict_integer(commitment['height'], positive=True)
    if commitment_height != state_height + 1:
        raise RequestCorrupted('name state response is not a delayed H/H+1 proof')
    commitment_hash = _assert_name_state_hash(
        commitment['block_hash'], 'commitment block hash')
    if (requested_commitment_hash is not None
            and commitment_hash != requested_commitment_hash):
        raise NameStateNonCanonical('server returned a different pinned commitment block')
    if (not isinstance(commitment['coinbase'], str)
            or len(commitment['coinbase']) > 2 * MAX_NAME_STATE_COINBASE_BYTES):
        raise NameStateResourceLimit('name state coinbase exceeds its byte budget')
    try:
        coinbase = strict_hex(
            commitment['coinbase'], max_bytes=MAX_NAME_STATE_COINBASE_BYTES,
            description='commitment coinbase', allow_empty=False)
    except ValueError as exc:
        raise RequestCorrupted(str(exc)) from exc

    merkle = _assert_exact_fields(
        commitment['tx_merkle'], {'merkle', 'pos'}, 'commitment coinbase Merkle proof')
    if type(merkle['pos']) is not int or merkle['pos'] != 0:
        raise RequestCorrupted('commitment coinbase Merkle position must be exactly zero')
    if not isinstance(merkle['merkle'], list) or len(merkle['merkle']) > MAX_NAME_STATE_MERKLE_BRANCH:
        raise RequestCorrupted('invalid commitment coinbase Merkle branch')
    branch = tuple(_assert_name_state_hash(item, 'coinbase Merkle branch item')
                   for item in merkle['merkle'])

    proof = _assert_exact_fields(
        response['proof'], {'format', 'bytes'}, 'name state radix proof')
    if proof['format'] != NAME_STATE_PROOF_FORMAT:
        raise RequestCorrupted('wrong name state radix proof format')
    if type(max_proof_bytes) is not int or not 1 <= max_proof_bytes <= MAX_NAME_STATE_PROOF_BYTES:
        raise ValueError('invalid local name state proof byte limit')
    if (not isinstance(proof['bytes'], str)
            or len(proof['bytes']) > 2 * max_proof_bytes):
        raise NameStateResourceLimit('name state radix proof exceeds its advertised/local budget')
    try:
        proof_bytes = strict_hex(
            proof['bytes'], max_bytes=max_proof_bytes,
            description='radix proof bytes', allow_empty=False)
    except ValueError as exc:
        raise RequestCorrupted(str(exc)) from exc
    return NameStateProof(
        name=name, state_height=state_height, state_hash=state_hash,
        commitment_height=commitment_height, commitment_hash=commitment_hash,
        coinbase=coinbase, merkle_branch=branch, proof=proof_bytes)


def _raise_name_state_rpc_error(error: aiorpcx.jsonrpc.CodeMessageError):
    """Preserve explicit server failure classes without treating any as absence."""
    if error.code == JSONRPC.METHOD_NOT_FOUND:
        raise NameStateUnsupported('server does not implement NMC1 state proofs') from error
    if error.code in (JSONRPC.EXCESSIVE_RESOURCE_USAGE, JSONRPC.SERVER_BUSY, -32055):
        raise NameStateResourceLimit('server resource limit during NMC1 state proof') from error
    stable_codes = {
        -32050: NameStateUnsupported,
        -32051: NameStatePreactivation,
        -32052: NameStateNonCanonical,
        -32053: NameStateUnavailable,
        -32054: RequestCorrupted,
        -32056: NameStateUnavailable,
    }
    if error.code in stable_codes:
        raise stable_codes[error.code](
            f'server NMC1 state proof failure: {error.message}') from error
    data = getattr(error, 'data', None)
    kinds = [error.message] if isinstance(error.message, str) else []
    if isinstance(data, str):
        kinds.append(data)
    elif isinstance(data, dict):
        for key in ('kind', 'type', 'error'):
            if isinstance(data.get(key), str):
                kinds.append(data[key])
    for kind in kinds:
        normalized = kind.lower().replace('-', '_')
        if normalized == 'preactivation':
            raise NameStatePreactivation('server reports a preactivation commitment') from error
        if normalized in ('pruned', 'pruned_history', 'proof_pruned'):
            raise NameStatePruned('server reports pruned name state proof data') from error
        if normalized in ('reorg', 'noncanonical', 'snapshot_reorged'):
            raise NameStateNonCanonical('server reports a noncanonical/reorged commitment') from error
        if normalized in ('stale', 'stale_state'):
            raise NameStateStale('server reports stale name state data') from error
        if normalized in ('resource', 'resource_limit', 'work_limit'):
            raise NameStateResourceLimit('server name state proof resource limit') from error
        if normalized in ('unavailable', 'proof_unavailable', 'backend_unavailable'):
            raise NameStateUnavailable('server name state proof is unavailable') from error
        if normalized in ('unsupported', 'unsupported_version'):
            raise NameStateUnsupported('server name state proof version is unsupported') from error
    raise error


def _parse_name_value_proof_entry(item: Any) -> Tuple[dict, str]:
    """Parse one bounded proof entry for both legacy and paginated envelopes."""
    item = _assert_exact_fields(
        item,
        {'height', 'tx', 'tx_merkle'}
        | ({'header'} if isinstance(item, dict) and 'header' in item else set()),
        'name proof entry')
    _assert_strict_integer(item['height'], positive=True)

    raw_tx = item['tx']
    if not is_hex_str(raw_tx) or not raw_tx or len(raw_tx) > 2 * MAX_NAME_PROOF_TX_BYTES:
        raise RequestCorrupted('name proof transaction is missing, malformed, or oversized')
    try:
        tx = Transaction(raw_tx)
        tx.deserialize()
        txid = tx.txid()
    except Exception as e:
        raise RequestCorrupted('cannot deserialize name proof transaction') from e
    if not is_hash256_str(txid):
        raise RequestCorrupted('name proof transaction has no valid txid')

    tx_merkle = _assert_exact_fields(item['tx_merkle'], {'merkle', 'pos'}, 'tx_merkle')
    _assert_strict_integer(tx_merkle['pos'])
    merkle = tx_merkle['merkle']
    if not isinstance(merkle, list) or len(merkle) > 30:
        raise RequestCorrupted('transaction merkle branch should be a list of at most 30 hashes')
    for node_hash in merkle:
        assert_hash256_str(node_hash)

    if 'header' in item:
        header_proof = _assert_exact_fields(
            item['header'], {'header', 'branch', 'root'}, 'checkpoint header proof')
        if (not is_hex_str(header_proof['header'])
                or len(header_proof['header']) != 2 * MAX_NAME_PROOF_HEADER_BYTES):
            raise RequestCorrupted('checkpoint header should be exactly 80 bytes of hex')
        assert_hash256_str(header_proof['root'])
        header_branch = header_proof['branch']
        if (not isinstance(header_branch, list)
                or len(header_branch) > MAX_NAME_PROOF_HEADER_BRANCH):
            raise RequestCorrupted('checkpoint header branch should be a bounded list')
        for node_hash in header_branch:
            assert_hash256_str(node_hash)
    return dict(item), txid


def _name_proof_entry_txid(entry: dict) -> str:
    """Return the already wire-validated transaction id for aggregate checks."""
    try:
        tx = Transaction(entry['tx'])
        tx.deserialize()
        return tx.txid()
    except Exception as e:
        raise RequestCorrupted('cannot deserialize name proof transaction') from e


def parse_name_value_proof(response: Any, requested_sh: str) -> List[dict]:
    """Validate and copy a blockchain.name.get_value_proof response."""
    if not is_hash256_str(requested_sh):
        raise ValueError(f'{requested_sh!r} is not a scripthash')
    if not isinstance(response, dict) or set(response) != {requested_sh}:
        raise RequestCorrupted('name proof map does not contain exactly the requested scripthash')
    entries = response[requested_sh]
    if not isinstance(entries, list):
        raise RequestCorrupted('name proof history should be a list')
    if len(entries) > MAX_NAME_PROOF_ENTRIES:
        raise RequestCorrupted(f'name proof history too long: {len(entries)}')

    result = []
    txids = set()
    previous_height = None
    for item in entries:
        parsed, txid = _parse_name_value_proof_entry(item)
        height = parsed['height']
        if previous_height is not None and height >= previous_height:
            raise RequestCorrupted('name proof heights must be unique and strictly descending')
        previous_height = height
        if txid in txids:
            raise RequestCorrupted(f'name proof contains duplicate txid {txid}')
        txids.add(txid)
        result.append(parsed)
    return result


def parse_name_value_proof_page(
        response: Any, requested_sh: str, *, cp_height: int,
        cursor: Optional[str] = None,
        max_entries: int = DEFAULT_NAME_PROOF_PAGE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_NAME_PROOF_PAGE_MAX_BYTES,
        max_cursor_bytes: int = MAX_NAME_PROOF_CURSOR_BYTES,
        wire_bytes: int, max_wire_bytes: int) -> NameProofPage:
    """Parse one page with distinct result-body and received-wire allowances."""
    if not is_hash256_str(requested_sh):
        raise ValueError(f'{requested_sh!r} is not a scripthash')
    _assert_strict_integer(cp_height)
    _assert_strict_integer(max_entries, positive=True)
    _assert_strict_integer(max_bytes, positive=True)
    _assert_strict_integer(max_cursor_bytes, positive=True)
    _assert_strict_integer(wire_bytes, positive=True)
    _assert_strict_integer(max_wire_bytes, positive=True)
    if max_entries > 100 or max_cursor_bytes > MAX_NAME_PROOF_CURSOR_BYTES:
        raise RequestCorrupted('name proof page parser budget exceeds the client ceiling')
    if cursor is not None:
        if not isinstance(cursor, str) or not cursor:
            raise RequestCorrupted('request cursor must be null or a nonempty string')
        if len(cursor.encode('utf-8')) > max_cursor_bytes:
            raise RequestCorrupted('request cursor exceeds the local byte ceiling')
    fields = {
        'version', 'scripthash', 'cp_height', 'cursor', 'snapshot', 'updates',
        'complete', 'terminal', 'next_cursor',
    }
    page = _assert_exact_fields(response, fields, 'name proof page')
    if type(page['version']) is not int or page['version'] != NAME_PROOF_PAGE_VERSION:
        raise RequestCorrupted('unsupported name proof page version')
    if page['scripthash'] != requested_sh or type(page['scripthash']) is not str:
        raise RequestCorrupted('name proof page scripthash mismatch')
    if type(page['cp_height']) is not int or page['cp_height'] != cp_height:
        raise RequestCorrupted('name proof page checkpoint height mismatch')
    if page['cursor'] != cursor or (
            page['cursor'] is not None and type(page['cursor']) is not str):
        raise RequestCorrupted('name proof page cursor echo mismatch')

    snapshot_obj = _assert_exact_fields(
        page['snapshot'], {'height', 'block_hash'}, 'name proof snapshot')
    snapshot_height = _assert_strict_integer(snapshot_obj['height'])
    assert_hash256_str(snapshot_obj['block_hash'])
    if cp_height > snapshot_height:
        raise RequestCorrupted('checkpoint height exceeds name proof snapshot height')
    snapshot = NameProofSnapshot(snapshot_height, snapshot_obj['block_hash'])

    updates_obj = page['updates']
    if not isinstance(updates_obj, list) or len(updates_obj) > max_entries:
        raise RequestCorrupted('name proof page updates violate the entry budget')
    updates = []
    txids = set()
    previous_height = None
    for item in updates_obj:
        parsed, txid = _parse_name_value_proof_entry(item)
        height = parsed['height']
        if height > snapshot_height:
            raise RequestCorrupted('name proof update exceeds the snapshot height')
        if previous_height is not None and height > previous_height:
            raise RequestCorrupted('name proof page heights are not non-increasing')
        previous_height = height
        if txid in txids:
            raise RequestCorrupted(f'name proof page contains duplicate txid {txid}')
        txids.add(txid)
        updates.append(parsed)

    complete = page['complete']
    terminal = page['terminal']
    next_cursor = page['next_cursor']
    if type(complete) is not bool:
        raise RequestCorrupted('name proof page complete field must be boolean')
    if terminal is not None and terminal not in NAME_PROOF_PAGE_TERMINALS:
        raise RequestCorrupted('unknown name proof page terminal')
    if next_cursor is not None:
        if type(next_cursor) is not str or not next_cursor:
            raise RequestCorrupted('next cursor must be null or a nonempty string')
        if len(next_cursor.encode('utf-8')) > max_cursor_bytes:
            raise RequestCorrupted('next cursor exceeds the local byte ceiling')
    if complete:
        if terminal not in NAME_PROOF_PAGE_TERMINALS or next_cursor is not None:
            raise RequestCorrupted('completed name proof page has inconsistent terminal fields')
    elif terminal is not None or next_cursor is None or not updates:
        raise RequestCorrupted('nonfinal name proof page has inconsistent terminal fields')

    if not updates:
        valid_empty = (complete and next_cursor is None and (
            cursor is None and terminal == 'history_end'
            or cursor is not None and terminal == 'expired_gap'))
        if not valid_empty:
            raise RequestCorrupted('empty name proof page violates terminal invariants')
    if terminal == 'checkpoint' and (
            not updates or 'header' not in updates[-1]):
        raise RequestCorrupted('checkpoint terminal lacks its checkpoint entry and header')

    try:
        encoded_bytes = len(json.dumps(
            response, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
    except (TypeError, ValueError) as e:
        raise RequestCorrupted('name proof page is not JSON serializable') from e
    if encoded_bytes > max_bytes:
        raise RequestCorrupted('name proof page exceeds the requested byte budget')
    if wire_bytes > max_wire_bytes:
        raise RequestCorrupted('name proof response frame exceeds the received-wire allowance')
    return NameProofPage(
        version=1, scripthash=requested_sh, cp_height=cp_height, cursor=cursor,
        snapshot=snapshot, updates=tuple(updates), complete=complete,
        terminal=terminal, next_cursor=next_cursor, encoded_bytes=encoded_bytes,
        wire_bytes=wire_bytes)


class ResponseSizeJSONRPCConnection(JSONRPCConnection):
    """Attach each response's exact received frame size to its own future."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._received_frame_size = None

    def receive_message(self, message):
        # NewlineFramer returns the original unframed bytes and consumes one LF.
        # Any CR or other whitespace remains part of message and is counted.
        previous_size = self._received_frame_size
        self._received_frame_size = len(message) + 1
        try:
            return super().receive_message(message)
        finally:
            self._received_frame_size = previous_size

    def _receive_response(self, result, request_id):
        pending = self._requests.get(request_id)
        future = pending[1] if pending is not None else None
        requests = super()._receive_response(result, request_id)
        if future is not None and self._received_frame_size is not None:
            future.received_frame_bytes = self._received_frame_size
        return requests

class NotificationSession(RPCSession):

    def __init__(self, *args, interface: 'Interface', **kwargs):
        super(NotificationSession, self).__init__(*args, **kwargs)
        self.subscriptions = defaultdict(list)
        self.cache = {}
        self.default_timeout = NetworkTimeout.Generic.NORMAL
        self._msg_counter = itertools.count(start=1)
        self.interface = interface
        self.cost_hard_limit = 0  # disable aiorpcx resource limits

    async def handle_request(self, request):
        self.maybe_log(f"--> {request}")
        try:
            if isinstance(request, Notification):
                params, result = request.args[:-1], request.args[-1]
                key = self.get_hashable_key_for_rpc_call(request.method, params)
                if key in self.subscriptions:
                    self.cache[key] = result
                    for queue in self.subscriptions[key]:
                        await queue.put(request.args)
                else:
                    raise Exception(f'unexpected notification')
            else:
                raise Exception(f'unexpected request. not a notification')
        except Exception as e:
            self.interface.logger.info(f"error handling request {request}. exc: {repr(e)}")
            await self.close()

    async def send_request(self, *args, timeout=None, **kwargs):
        return await self._send_request(*args, timeout=timeout, **kwargs)

    async def send_request_with_wire_bytes(self, *args, timeout=None, **kwargs):
        return await self._send_request(
            *args, timeout=timeout, _with_wire_bytes=True, **kwargs)

    async def _send_request(self, method, args=(), timeout=None, _with_wire_bytes=False):
        # note: semaphores/timeouts/backpressure etc are handled by
        # aiorpcx. the timeout arg here in most cases should not be set
        msg_id = next(self._msg_counter)
        self.maybe_log(f"<-- {(method, args)} {{}} (id: {msg_id})")
        try:
            # note: RPCSession.send_request raises TaskTimeout in case of a timeout.
            # TaskTimeout is a subclass of CancelledError, which is *suppressed* in TaskGroups
            message, future = self.connection.send_request(Request(method, args))
            response = await asyncio.wait_for(
                self._send_concurrent(message, future, 1), timeout)
        except (TaskTimeout, asyncio.TimeoutError) as e:
            raise RequestTimedOut(f'request timed out: {(method, args)} (id: {msg_id})') from e
        except CodeMessageError as e:
            self.maybe_log(f"--> {repr(e)} (id: {msg_id})")
            raise
        else:
            self.maybe_log(f"--> {response} (id: {msg_id})")
            if _with_wire_bytes:
                wire_bytes = getattr(future, 'received_frame_bytes', None)
                if type(wire_bytes) is not int or wire_bytes <= 0:
                    raise RequestCorrupted('JSON-RPC response has no received frame size')
                return response, wire_bytes
            return response

    def default_connection(self):
        return ResponseSizeJSONRPCConnection(JSONRPCv2)

    def set_default_timeout(self, timeout):
        self.sent_request_timeout = timeout
        self.max_send_delay = timeout

    async def subscribe(self, method: str, params: List, queue: asyncio.Queue):
        # note: until the cache is written for the first time,
        # each 'subscribe' call might make a request on the network.
        key = self.get_hashable_key_for_rpc_call(method, params)
        self.subscriptions[key].append(queue)
        if key in self.cache:
            result = self.cache[key]
        else:
            result = await self.send_request(method, params)
            self.cache[key] = result
        await queue.put(params + [result])

    def unsubscribe(self, queue):
        """Unsubscribe a callback to free object references to enable GC."""
        # note: we can't unsubscribe from the server, so we keep receiving
        # subsequent notifications
        for v in self.subscriptions.values():
            if queue in v:
                v.remove(queue)

    @classmethod
    def get_hashable_key_for_rpc_call(cls, method, params):
        """Hashable index for subscriptions and cache"""
        return str(method) + repr(params)

    def maybe_log(self, msg: str) -> None:
        if not self.interface: return
        if self.interface.debug or self.interface.network.debug:
            self.interface.logger.debug(msg)

    def default_framer(self):
        # overridden so that max_size can be customized
        max_size = int(self.interface.network.config.get('network_max_incoming_msg_size',
                                                         MAX_INCOMING_MSG_SIZE))
        return NewlineFramer(max_size=max_size)


class NetworkException(Exception): pass


class GracefulDisconnect(NetworkException):
    log_level = logging.INFO

    def __init__(self, *args, log_level=None, **kwargs):
        Exception.__init__(self, *args, **kwargs)
        if log_level is not None:
            self.log_level = log_level


class RequestTimedOut(GracefulDisconnect):
    def __str__(self):
        return _("Network request timed out.")


class RequestCorrupted(Exception): pass


class NameProofPaginationError(NetworkException):
    """A paginated proof is unavailable; this never means name absence."""


class NameProofPageUnsupported(NameProofPaginationError):
    """The current interface generation has no usable page capability."""


class NameProofPageMethodNotFound(NameProofPageUnsupported):
    """A stale first-page capability was contradicted by METHOD_NOT_FOUND."""

    def __init__(self, original_exception):
        self.original_exception = original_exception
        super().__init__('name proof page method is unavailable on this interface generation')


class NameProofInterfaceChanged(NameProofPaginationError):
    """The pinned interface or connection generation changed during paging."""


class NameProofPaginationLimit(NameProofPaginationError):
    """A local entry, page, byte, cursor, or time budget was exhausted."""


class NameProofSnapshotChanged(NameProofPaginationError):
    """The server requested a page-zero retry for an unstable/reorged snapshot."""

    def __init__(self, original_exception):
        self.original_exception = original_exception
        super().__init__('name proof snapshot changed or became unstable')

class ErrorParsingSSLCert(Exception): pass
class ErrorGettingSSLCertFromServer(Exception): pass
class ErrorSSLCertFingerprintMismatch(Exception): pass
class InvalidOptionCombination(Exception): pass
class ConnectError(NetworkException): pass


class _RSClient(RSClient):
    async def create_connection(self):
        try:
            return await super().create_connection()
        except OSError as e:
            # note: using "from e" here will set __cause__ of ConnectError
            raise ConnectError(e) from e


class ServerAddr:

    def __init__(self, host: str, port: Union[int, str], *, protocol: str = None):
        assert isinstance(host, str), repr(host)
        if protocol is None:
            protocol = 's'
        if not host:
            raise ValueError('host must not be empty')
        if host[0] == '[' and host[-1] == ']':  # IPv6
            host = host[1:-1]
        try:
            net_addr = NetAddress(host, port)  # this validates host and port
        except Exception as e:
            raise ValueError(f"cannot construct ServerAddr: invalid host or port (host={host}, port={port})") from e
        if protocol not in _KNOWN_NETWORK_PROTOCOLS:
            raise ValueError(f"invalid network protocol: {protocol}")
        self.host = str(net_addr.host)  # canonical form (if e.g. IPv6 address)
        self.port = int(net_addr.port)
        self.protocol = protocol
        self._net_addr_str = str(net_addr)

    @classmethod
    def from_str(cls, s: str) -> 'ServerAddr':
        # host might be IPv6 address, hence do rsplit:
        host, port, protocol = str(s).rsplit(':', 2)
        return ServerAddr(host=host, port=port, protocol=protocol)

    @classmethod
    def from_str_with_inference(cls, s: str) -> Optional['ServerAddr']:
        """Construct ServerAddr from str, guessing missing details.
        Ongoing compatibility not guaranteed.
        """
        if not s:
            return None
        items = str(s).rsplit(':', 2)
        if len(items) < 2:
            return None  # although maybe we could guess the port too?
        host = items[0]
        port = items[1]
        if len(items) >= 3:
            protocol = items[2]
        else:
            protocol = PREFERRED_NETWORK_PROTOCOL
        return ServerAddr(host=host, port=port, protocol=protocol)

    def to_friendly_name(self) -> str:
        # note: this method is closely linked to from_str_with_inference
        if self.protocol == 's':  # hide trailing ":s"
            return self.net_addr_str()
        return str(self)

    def __str__(self):
        return '{}:{}'.format(self.net_addr_str(), self.protocol)

    def to_json(self) -> str:
        return str(self)

    def __repr__(self):
        return f'<ServerAddr host={self.host} port={self.port} protocol={self.protocol}>'

    def net_addr_str(self) -> str:
        return self._net_addr_str

    def __eq__(self, other):
        if not isinstance(other, ServerAddr):
            return False
        return (self.host == other.host
                and self.port == other.port
                and self.protocol == other.protocol)

    def __ne__(self, other):
        return not (self == other)

    def __hash__(self):
        return hash((self.host, self.port, self.protocol))


def _get_cert_path_for_host(*, config: 'SimpleConfig', host: str) -> str:
    filename = host
    try:
        ip = ip_address(host)
    except ValueError:
        pass
    else:
        if isinstance(ip, IPv6Address):
            filename = f"ipv6_{ip.packed.hex()}"
    return os.path.join(config.path, 'certs', filename)


class Interface(Logger):

    LOGGING_SHORTCUT = 'i'

    def __init__(self, *, network: 'Network', server: ServerAddr, proxy: Optional[dict]):
        self.ready = asyncio.Future()
        self.got_disconnected = asyncio.Event()
        self.server = server
        Logger.__init__(self)
        assert network.config.path
        self.cert_path = _get_cert_path_for_host(config=network.config, host=self.host)
        self.blockchain = None  # type: Optional[Blockchain]
        self._requested_chunks = set()  # type: Set[int]
        self.network = network
        self.proxy = MySocksProxy.from_proxy_dict(proxy)
        self.session = None  # type: Optional[NotificationSession]
        self.negotiated_version = None  # type: Optional[str]
        self._ipaddr_bucket = None
        self.generation = 0
        self.server_features = None
        self._name_proof_page_features = None
        self._name_proof_page_features_error = None
        self._name_state_proof_features = None
        self._name_state_proof_features_error = None
        self._features_generation = None
        self._name_proof_page_unsupported_generation = None

        # Latest block header and corresponding height, as claimed by the server.
        # Note that these values are updated before they are verified.
        # Especially during initial header sync, verification can take a long time.
        # Failing verification will get the interface closed.
        self.tip_header = None
        self.tip = 0

        self.fee_estimates_eta = {}

        # Dump network messages (only for this interface).  Set at runtime from the console.
        self.debug = False

        self.taskgroup = SilentTaskGroup()

        async def spawn_task():
            task = await self.network.taskgroup.spawn(self.run())
            if sys.version_info >= (3, 8):
                task.set_name(f"interface::{str(server)}")
        asyncio.run_coroutine_threadsafe(spawn_task(), self.network.asyncio_loop)

    @property
    def host(self):
        return self.server.host

    @property
    def port(self):
        return self.server.port

    @property
    def protocol(self):
        return self.server.protocol

    def diagnostic_name(self):
        return self.server.net_addr_str()

    def __str__(self):
        return f"<Interface {self.diagnostic_name()}>"

    async def is_server_ca_signed(self, ca_ssl_context):
        """Given a CA enforcing SSL context, returns True if the connection
        can be established. Returns False if the server has a self-signed
        certificate but otherwise is okay. Any other failures raise.
        """
        try:
            await self.open_session(ca_ssl_context, exit_early=True)
        except ConnectError as e:
            cause = e.__cause__
            if isinstance(cause, ssl.SSLError) and cause.reason == 'CERTIFICATE_VERIFY_FAILED':
                # failures due to self-signed certs are normal
                return False
            raise
        return True

    async def _try_saving_ssl_cert_for_first_time(self, ca_ssl_context):
        ca_signed = await self.is_server_ca_signed(ca_ssl_context)
        if ca_signed:
            if self._get_expected_fingerprint():
                raise InvalidOptionCombination("cannot use --serverfingerprint with CA signed servers")
            with open(self.cert_path, 'w') as f:
                # empty file means this is CA signed, not self-signed
                f.write('')
        else:
            await self._save_certificate()

    def _is_saved_ssl_cert_available(self):
        if not os.path.exists(self.cert_path):
            return False
        with open(self.cert_path, 'r') as f:
            contents = f.read()
        if contents == '':  # CA signed
            if self._get_expected_fingerprint():
                raise InvalidOptionCombination("cannot use --serverfingerprint with CA signed servers")
            return True
        # pinned self-signed cert
        try:
            b = pem.dePem(contents, 'CERTIFICATE')
        except SyntaxError as e:
            self.logger.info(f"error parsing already saved cert: {e}")
            raise ErrorParsingSSLCert(e) from e
        try:
            x = x509.X509(b)
        except Exception as e:
            self.logger.info(f"error parsing already saved cert: {e}")
            raise ErrorParsingSSLCert(e) from e
        try:
            x.check_date()
        except x509.CertificateError as e:
            self.logger.info(f"certificate has expired: {e}")
            os.unlink(self.cert_path)  # delete pinned cert only in this case
            return False
        self._verify_certificate_fingerprint(bytearray(b))
        return True

    async def _get_ssl_context(self):
        if self.protocol != 's':
            # using plaintext TCP
            return None

        # see if we already have cert for this server; or get it for the first time
        ca_sslc = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH, cafile=ca_path)
        if not self._is_saved_ssl_cert_available():
            try:
                await self._try_saving_ssl_cert_for_first_time(ca_sslc)
            except (OSError, ConnectError, aiorpcx.socks.SOCKSError) as e:
                raise ErrorGettingSSLCertFromServer(e) from e
        # now we have a file saved in our certificate store
        siz = os.stat(self.cert_path).st_size
        if siz == 0:
            # CA signed cert
            sslc = ca_sslc
        else:
            # pinned self-signed cert
            sslc = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=self.cert_path)
            sslc.check_hostname = 0
        return sslc

    def handle_disconnect(func):
        @functools.wraps(func)
        async def wrapper_func(self: 'Interface', *args, **kwargs):
            try:
                return await func(self, *args, **kwargs)
            except GracefulDisconnect as e:
                self.logger.log(e.log_level, f"disconnecting due to {repr(e)}")
            except aiorpcx.jsonrpc.RPCError as e:
                self.logger.warning(f"disconnecting due to {repr(e)}")
                self.logger.debug(f"(disconnect) trace for {repr(e)}", exc_info=True)
            finally:
                self.got_disconnected.set()
                await self.network.connection_down(self)
                # if was not 'ready' yet, schedule waiting coroutines:
                self.ready.cancel()
        return wrapper_func

    @ignore_exceptions  # do not kill network.taskgroup
    @log_exceptions
    @handle_disconnect
    async def run(self):
        try:
            ssl_context = await self._get_ssl_context()
        except (ErrorParsingSSLCert, ErrorGettingSSLCertFromServer) as e:
            self.logger.info(f'disconnecting due to: {repr(e)}')
            return
        try:
            await self.open_session(ssl_context)
        except (asyncio.CancelledError, ConnectError, aiorpcx.socks.SOCKSError) as e:
            # make SSL errors for main interface more visible (to help servers ops debug cert pinning issues)
            if (isinstance(e, ConnectError) and isinstance(e.__cause__, ssl.SSLError)
                    and self.is_main_server() and not self.network.auto_connect):
                self.logger.warning(f'Cannot connect to main server due to SSL error '
                                    f'(maybe cert changed compared to "{self.cert_path}"). Exc: {repr(e)}')
            else:
                self.logger.info(f'disconnecting due to: {repr(e)}')
            return

    def _mark_ready(self) -> None:
        if self.ready.cancelled():
            raise GracefulDisconnect('conn establishment was too slow; *ready* future was cancelled')
        if self.ready.done():
            return

        assert self.tip_header
        chain = blockchain.check_header(self.tip_header)
        if not chain:
            self.blockchain = blockchain.get_best_chain()
        else:
            self.blockchain = chain
        assert self.blockchain is not None

        self.logger.info(f"set blockchain with height {self.blockchain.height()}")

        self.ready.set_result(1)

    async def _save_certificate(self) -> None:
        if not os.path.exists(self.cert_path):
            # we may need to retry this a few times, in case the handshake hasn't completed
            for _ in range(10):
                dercert = await self._fetch_certificate()
                if dercert:
                    self.logger.info("succeeded in getting cert")
                    self._verify_certificate_fingerprint(dercert)
                    with open(self.cert_path, 'w') as f:
                        cert = ssl.DER_cert_to_PEM_cert(dercert)
                        # workaround android bug
                        cert = re.sub("([^\n])-----END CERTIFICATE-----","\\1\n-----END CERTIFICATE-----",cert)
                        f.write(cert)
                        # even though close flushes we can't fsync when closed.
                        # and we must flush before fsyncing, cause flush flushes to OS buffer
                        # fsync writes to OS buffer to disk
                        f.flush()
                        os.fsync(f.fileno())
                    break
                await asyncio.sleep(1)
            else:
                raise GracefulDisconnect("could not get certificate after 10 tries")

    async def _fetch_certificate(self) -> bytes:
        sslc = ssl.SSLContext()
        async with _RSClient(session_factory=RPCSession,
                             host=self.host, port=self.port,
                             ssl=sslc, proxy=self.proxy) as session:
            asyncio_transport = session.transport._asyncio_transport  # type: asyncio.BaseTransport
            ssl_object = asyncio_transport.get_extra_info("ssl_object")  # type: ssl.SSLObject
            return ssl_object.getpeercert(binary_form=True)

    def _get_expected_fingerprint(self) -> Optional[str]:
        if self.is_main_server():
            return self.network.config.get("serverfingerprint")

    def _verify_certificate_fingerprint(self, certificate):
        expected_fingerprint = self._get_expected_fingerprint()
        if not expected_fingerprint:
            return
        fingerprint = hashlib.sha256(certificate).hexdigest()
        fingerprints_match = fingerprint.lower() == expected_fingerprint.lower()
        if not fingerprints_match:
            util.trigger_callback('cert_mismatch')
            raise ErrorSSLCertFingerprintMismatch('Refusing to connect to server due to cert fingerprint mismatch')
        self.logger.info("cert fingerprint verification passed")

    async def get_block_header(self, height, assert_mode):
        self.logger.info(f'requesting block header {height} in mode {assert_mode}')
        # use lower timeout as we usually have network.bhi_lock here
        timeout = self.network.get_network_timeout_seconds(NetworkTimeout.Urgent)
        cp_height = constants.net.max_checkpoint()
        if height > cp_height:
            cp_height = 0
        res = await self.session.send_request('blockchain.block.header', [height, cp_height], timeout=timeout)
        if cp_height != 0:
            res = res["header"]
        return blockchain.deserialize_full_header(bytes.fromhex(res), height)

    async def request_chunk(self, height: int, tip=None, *, can_return_early=False):
        if not is_non_negative_integer(height):
            raise Exception(f"{repr(height)} is not a block height")
        index = height // 2016
        if can_return_early and index in self._requested_chunks:
            return
        self.logger.info(f"requesting chunk from height {height}")
        size = 2016
        if tip is not None:
            size = min(size, tip - index * 2016 + 1)
            size = max(size, 0)
        try:
            cp_height = constants.net.max_checkpoint()
            if index * 2016 + size - 1 > cp_height:
                # This chunk is later than the checkpoint.
                cp_height = 0
            self._requested_chunks.add(index)
            res = await self.session.send_request('blockchain.block.headers', [index * 2016, size, cp_height])
        finally:
            self._requested_chunks.discard(index)
        assert_dict_contains_field(res, field_name='count')
        assert_dict_contains_field(res, field_name='hex')
        assert_dict_contains_field(res, field_name='max')
        assert_non_negative_integer(res['count'])
        assert_non_negative_integer(res['max'])
        assert_hex_str(res['hex'])
        # Calculate Bitcoin-expected size
        expected_hex_size = HEADER_SIZE * 2 * res['count']
        # AuxPoW headers will cause the hex size to exceed the Bitcoin-expected
        # size by an unpredictable amount.
        if len(res['hex']) < expected_hex_size:
            raise RequestCorrupted('inconsistent chunk hex and count (AuxPoW)')
        # ElectrumX normally strips AuxPoW for checkpointed chunks, but some
        # 1.4.3 servers return full AuxPoW serialization.  Accept the latter
        # only through the authenticated chunk verifier, which checks every
        # pure header against the local chain and strips AuxPoW before storage.
        allow_checkpoint_auxpow = cp_height != 0 and len(res['hex']) > expected_hex_size
        # we never request more than 2016 headers, but we enforce those fit in a single response
        if res['max'] < 2016:
            raise RequestCorrupted(f"server uses too low 'max' count for block.headers: {res['max']} < 2016")
        if res['count'] != size:
            raise RequestCorrupted(f"expected {size} headers but only got {res['count']}")
        conn = self.blockchain.connect_chunk(
            index, res['hex'], allow_checkpoint_auxpow=allow_checkpoint_auxpow,
            expected_count=res['count'])
        if not conn:
            return conn, 0
        return conn, res['count']

    def is_main_server(self) -> bool:
        return (self.network.interface == self or
                self.network.interface is None and self.network.default_server == self.server)

    async def open_session(self, sslc, exit_early=False):
        session_factory = lambda *args, iface=self, **kwargs: NotificationSession(*args, **kwargs, interface=iface)
        async with _RSClient(session_factory=session_factory,
                             host=self.host, port=self.port,
                             ssl=sslc, proxy=self.proxy) as session:
            self.session = session  # type: NotificationSession
            self.session.set_default_timeout(self.network.get_network_timeout_seconds(NetworkTimeout.Generic))
            try:
                ver = await session.send_request(
                    'server.version',
                    [self.client_name(), [version.PROTOCOL_MIN, version.PROTOCOL_MAX]])
            except aiorpcx.jsonrpc.RPCError as e:
                raise GracefulDisconnect(e)  # probably 'unsupported protocol version'
            self.negotiated_version = validate_server_version_response(ver)
            self.generation += 1
            self.server_features = None
            self._name_proof_page_features = None
            self._name_proof_page_features_error = None
            self._name_state_proof_features = None
            self._name_state_proof_features_error = None
            self._features_generation = None
            if exit_early:
                return
            if not self.network.check_interface_against_healthy_spread_of_connected_servers(self):
                raise GracefulDisconnect(f'too many connected servers already '
                                         f'in bucket {self.bucket_based_on_ipaddress()}')
            self.logger.info(f"connection established. version: {ver}")

            try:
                async with self.taskgroup as group:
                    await group.spawn(self.ping)
                    await group.spawn(self.request_fee_estimates)
                    await group.spawn(self.run_fetch_blocks)
                    await group.spawn(self.monitor_connection)
            except aiorpcx.jsonrpc.RPCError as e:
                if e.code in (JSONRPC.EXCESSIVE_RESOURCE_USAGE,
                              JSONRPC.SERVER_BUSY,
                              JSONRPC.METHOD_NOT_FOUND):
                    raise GracefulDisconnect(e, log_level=logging.WARNING) from e
                raise

    async def monitor_connection(self):
        while True:
            await asyncio.sleep(1)
            if not self.session or self.session.is_closing():
                raise GracefulDisconnect('session was closed')

    async def ping(self):
        while True:
            await asyncio.sleep(300)
            await self.session.send_request('server.ping')

    async def request_fee_estimates(self):
        from .simple_config import FEE_ETA_TARGETS
        while True:
            async with TaskGroup() as group:
                fee_tasks = []
                for i in FEE_ETA_TARGETS:
                    fee_tasks.append((i, await group.spawn(self.get_estimatefee(i))))
            for nblock_target, task in fee_tasks:
                fee = task.result()
                if fee < 0: continue
                self.fee_estimates_eta[nblock_target] = fee
            self.network.update_fee_estimates()
            await asyncio.sleep(60)

    async def close(self, *, force_after: int = None):
        """Closes the connection and waits for it to be closed.
        We try to flush buffered data to the wire, so this can take some time.
        """
        if force_after is None:
            # We give up after a while and just abort the connection.
            # Note: specifically if the server is running Fulcrum, waiting seems hopeless,
            #       the connection must be aborted (see https://github.com/cculianu/Fulcrum/issues/76)
            force_after = 1  # seconds
        if self.session:
            await self.session.close(force_after=force_after)
        # monitor_connection will cancel tasks

    async def run_fetch_blocks(self):
        header_queue = asyncio.Queue()
        await self.session.subscribe('blockchain.headers.subscribe', [], header_queue)
        while True:
            item = await header_queue.get()
            raw_header = item[0]
            height = raw_header['height']
            header = blockchain.deserialize_full_header(bfh(raw_header['hex']), height)
            self.tip_header = header
            self.tip = height
            if self.tip < constants.net.max_checkpoint():
                raise GracefulDisconnect('server tip below max checkpoint')
            self._mark_ready()
            await self._process_header_at_tip()
            # header processing done
            util.trigger_callback('blockchain_updated')
            util.trigger_callback('network_updated')
            await self.network.switch_unwanted_fork_interface()
            await self.network.switch_lagging_interface()

    async def _process_header_at_tip(self):
        height, header = self.tip, self.tip_header
        async with self.network.bhi_lock:
            if self.blockchain.height() >= height and self.blockchain.check_header(header):
                # another interface amended the blockchain
                self.logger.info(f"skipping header {height}")
                return
            _, height = await self.step(height, header)
            # in the simple case, height == self.tip+1
            if height <= self.tip:
                await self.sync_until(height)

    async def sync_until(self, height, next_height=None):
        if next_height is None:
            next_height = self.tip
        last = None
        while last is None or height <= next_height:
            prev_last, prev_height = last, height
            if next_height > height + 10:
                could_connect, num_headers = await self.request_chunk(height, next_height)
                if not could_connect:
                    if height <= constants.net.max_checkpoint():
                        raise GracefulDisconnect('server chain conflicts with checkpoints or genesis')
                    last, height = await self.step(height)
                    continue
                util.trigger_callback('network_updated')
                height = (height // 2016 * 2016) + num_headers
                assert height <= next_height+1, (height, self.tip)
                last = 'catchup'
            else:
                last, height = await self.step(height)
            assert (prev_last, prev_height) != (last, height), 'had to prevent infinite loop in interface.sync_until'
        return last, height

    async def step(self, height, header=None):
        assert 0 <= height <= self.tip, (height, self.tip)
        if header is None:
            header = await self.get_block_header(height, 'catchup')

        chain = blockchain.check_header(header) if 'mock' not in header else header['mock']['check'](header)
        if chain:
            self.blockchain = chain if isinstance(chain, Blockchain) else self.blockchain
            # note: there is an edge case here that is not handled.
            # we might know the blockhash (enough for check_header) but
            # not have the header itself. e.g. regtest chain with only genesis.
            # this situation resolves itself on the next block
            return 'catchup', height+1

        can_connect = blockchain.can_connect(header) if 'mock' not in header else header['mock']['connect'](height)
        if not can_connect:
            self.logger.info(f"can't connect {height}")
            height, header, bad, bad_header = await self._search_headers_backwards(height, header)
            chain = blockchain.check_header(header) if 'mock' not in header else header['mock']['check'](header)
            can_connect = blockchain.can_connect(header) if 'mock' not in header else header['mock']['connect'](height)
            assert chain or can_connect
        if can_connect:
            self.logger.info(f"could connect {height}")
            height += 1
            if isinstance(can_connect, Blockchain):  # not when mocking
                self.blockchain = can_connect
                self.blockchain.save_header(header)
            return 'catchup', height

        good, bad, bad_header = await self._search_headers_binary(height, bad, bad_header, chain)
        return await self._resolve_potential_chain_fork_given_forkpoint(good, bad, bad_header)

    async def _search_headers_binary(self, height, bad, bad_header, chain):
        assert bad == bad_header['block_height']
        _assert_header_does_not_check_against_any_chain(bad_header)

        self.blockchain = chain if isinstance(chain, Blockchain) else self.blockchain
        good = height
        while True:
            assert good < bad, (good, bad)
            height = (good + bad) // 2
            self.logger.info(f"binary step. good {good}, bad {bad}, height {height}")
            header = await self.get_block_header(height, 'binary')
            chain = blockchain.check_header(header) if 'mock' not in header else header['mock']['check'](header)
            if chain:
                self.blockchain = chain if isinstance(chain, Blockchain) else self.blockchain
                good = height
            else:
                bad = height
                bad_header = header
            if good + 1 == bad:
                break

        mock = 'mock' in bad_header and bad_header['mock']['connect'](height)
        real = not mock and self.blockchain.can_connect(bad_header, check_height=False)
        if not real and not mock:
            raise Exception('unexpected bad header during binary: {}'.format(bad_header))
        _assert_header_does_not_check_against_any_chain(bad_header)

        self.logger.info(f"binary search exited. good {good}, bad {bad}")
        return good, bad, bad_header

    async def _resolve_potential_chain_fork_given_forkpoint(self, good, bad, bad_header):
        assert good + 1 == bad
        assert bad == bad_header['block_height']
        _assert_header_does_not_check_against_any_chain(bad_header)
        # 'good' is the height of a block 'good_header', somewhere in self.blockchain.
        # bad_header connects to good_header; bad_header itself is NOT in self.blockchain.

        bh = self.blockchain.height()
        assert bh >= good, (bh, good)
        if bh == good:
            height = good + 1
            self.logger.info(f"catching up from {height}")
            return 'no_fork', height

        # this is a new fork we don't yet have
        height = bad + 1
        self.logger.info(f"new fork at bad height {bad}")
        forkfun = self.blockchain.fork if 'mock' not in bad_header else bad_header['mock']['fork']
        b = forkfun(bad_header)  # type: Blockchain
        self.blockchain = b
        assert b.forkpoint == bad
        return 'fork', height

    async def _search_headers_backwards(self, height, header):
        async def iterate():
            nonlocal height, header
            checkp = False
            if height <= constants.net.max_checkpoint():
                height = constants.net.max_checkpoint()
                checkp = True
            header = await self.get_block_header(height, 'backward')
            chain = blockchain.check_header(header) if 'mock' not in header else header['mock']['check'](header)
            can_connect = blockchain.can_connect(header) if 'mock' not in header else header['mock']['connect'](height)
            if chain or can_connect:
                return False
            if checkp:
                raise GracefulDisconnect("server chain conflicts with checkpoints")
            return True

        bad, bad_header = height, header
        _assert_header_does_not_check_against_any_chain(bad_header)
        with blockchain.blockchains_lock: chains = list(blockchain.blockchains.values())
        local_max = max([0] + [x.height() for x in chains]) if 'mock' not in header else float('inf')
        height = min(local_max + 1, height - 1)
        while await iterate():
            bad, bad_header = height, header
            delta = self.tip - height
            height = self.tip - 2 * delta

        _assert_header_does_not_check_against_any_chain(bad_header)
        self.logger.info(f"exiting backward mode at {height}")
        return height, header, bad, bad_header

    @classmethod
    def client_name(cls) -> str:
        return f'electrum-nmc/{version.ELECTRUM_VERSION}'

    def is_tor(self):
        return self.host.endswith('.onion')

    def ip_addr(self) -> Optional[str]:
        session = self.session
        if not session: return None
        peer_addr = session.remote_address()
        if not peer_addr: return None
        return str(peer_addr.host)

    def bucket_based_on_ipaddress(self) -> str:
        def do_bucket():
            if self.is_tor():
                return BUCKET_NAME_OF_ONION_SERVERS
            try:
                ip_addr = ip_address(self.ip_addr())  # type: Union[IPv4Address, IPv6Address]
            except ValueError:
                return ''
            if not ip_addr:
                return ''
            if ip_addr.is_loopback:  # localhost is exempt
                return ''
            if ip_addr.version == 4:
                slash16 = IPv4Network(ip_addr).supernet(prefixlen_diff=32-16)
                return str(slash16)
            elif ip_addr.version == 6:
                slash48 = IPv6Network(ip_addr).supernet(prefixlen_diff=128-48)
                return str(slash48)
            return ''

        if not self._ipaddr_bucket:
            self._ipaddr_bucket = do_bucket()
        return self._ipaddr_bucket

    async def get_merkle_for_transaction(self, tx_hash: str, tx_height: int) -> dict:
        if not is_hash256_str(tx_hash):
            raise Exception(f"{repr(tx_hash)} is not a txid")
        if not is_non_negative_integer(tx_height):
            raise Exception(f"{repr(tx_height)} is not a block height")
        # do request
        res = await self.session.send_request('blockchain.transaction.get_merkle', [tx_hash, tx_height])
        # check response
        block_height = assert_dict_contains_field(res, field_name='block_height')
        merkle = assert_dict_contains_field(res, field_name='merkle')
        pos = assert_dict_contains_field(res, field_name='pos')
        # note: tx_height was just a hint to the server, don't enforce the response to match it
        assert_non_negative_integer(block_height)
        assert_non_negative_integer(pos)
        assert_list_or_tuple(merkle)
        for item in merkle:
            assert_hash256_str(item)
        return res

    async def get_transaction(self, tx_hash: str, *, timeout=None) -> str:
        if not is_hash256_str(tx_hash):
            raise Exception(f"{repr(tx_hash)} is not a txid")
        raw = await self.session.send_request('blockchain.transaction.get', [tx_hash], timeout=timeout)
        # validate response
        if not is_hex_str(raw):
            raise RequestCorrupted(f"received garbage (non-hex) as tx data (txid {tx_hash}): {raw!r}")
        tx = Transaction(raw)
        try:
            tx.deserialize()  # see if raises
        except Exception as e:
            raise RequestCorrupted(f"cannot deserialize received transaction (txid {tx_hash})") from e
        if tx.txid() != tx_hash:
            raise RequestCorrupted(f"received tx does not match expected txid {tx_hash} (got {tx.txid()})")
        return raw

    async def _get_features_for_generation(self) -> None:
        generation = getattr(self, 'generation', 0)
        if getattr(self, '_features_generation', None) != generation:
            features = await self.session.send_request('server.features')
            if not isinstance(features, dict):
                raise RequestCorrupted('server.features response should be a dict')
            page_capability = None
            state_capability = None
            page_error = None
            state_error = None
            try:
                page_capability = parse_name_proof_page_features(features)
            except RequestCorrupted as exc:
                page_error = exc
            try:
                state_capability = parse_name_state_proof_features(features)
            except RequestCorrupted as exc:
                state_error = exc
            # Preserve unknown generic keys; only our extensions are interpreted.
            self.server_features = dict(features)
            self._name_proof_page_features = page_capability
            self._name_proof_page_features_error = page_error
            self._name_state_proof_features = state_capability
            self._name_state_proof_features_error = state_error
            self._features_generation = generation

    async def get_name_proof_page_features(self) -> Optional[NameProofPageFeatures]:
        """Fetch and cache server.features only for this connection generation."""
        generation = getattr(self, 'generation', 0)
        await self._get_features_for_generation()
        if getattr(self, '_name_proof_page_unsupported_generation', None) == generation:
            return None
        if self._name_proof_page_features_error is not None:
            raise self._name_proof_page_features_error
        return self._name_proof_page_features

    async def get_name_state_proof_features(self) -> Optional[NameStateProofFeatures]:
        """Return this generation's independent consensus-proof capability."""
        await self._get_features_for_generation()
        if self._name_state_proof_features_error is not None:
            raise self._name_state_proof_features_error
        return self._name_state_proof_features

    async def name_get_state_proof(
            self, name_hex: str, commitment_block_hash: Optional[str] = None, *,
            max_proof_bytes: int = MAX_NAME_STATE_PROOF_BYTES,
            timeout=None) -> NameStateProof:
        """Fetch one strict NMC1 response; never retry on another interface."""
        try:
            strict_hex(name_hex, max_bytes=255, description='name_hex', allow_empty=False)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        if (commitment_block_hash is not None
                and (not isinstance(commitment_block_hash, str)
                     or re.fullmatch(r'[0-9a-f]{64}', commitment_block_hash) is None)):
            raise ValueError('commitment_block_hash must be null or canonical hash256 hex')
        if (self.negotiated_version is None
                or util.versiontuple(self.negotiated_version) < util.versiontuple('1.4.3')):
            raise NameStateUnsupported('name state proofs require negotiated protocol 1.4.3')
        if type(max_proof_bytes) is not int or not 1 <= max_proof_bytes <= MAX_NAME_STATE_PROOF_BYTES:
            raise ValueError('max_proof_bytes is outside the local NMC1 v1 ceiling')
        features = await self.get_name_state_proof_features()
        if features is None:
            raise NameStateUnsupported('server has no NMC1 name state proof capability')
        max_proof_bytes = min(max_proof_bytes, features.max_proof_bytes)
        max_wire_bytes = self._name_proof_wire_allowance(MAX_NAME_STATE_RESPONSE_BYTES)
        try:
            response, wire_bytes = await self.session.send_request_with_wire_bytes(
                'blockchain.name.get_state_proof',
                [name_hex, commitment_block_hash], timeout=timeout)
        except aiorpcx.jsonrpc.CodeMessageError as exc:
            _raise_name_state_rpc_error(exc)
        return parse_name_state_proof_response(
            response, name_hex,
            requested_commitment_hash=commitment_block_hash,
            max_proof_bytes=max_proof_bytes, wire_bytes=wire_bytes,
            max_wire_bytes=max_wire_bytes)

    def _mark_name_proof_page_unsupported(self) -> None:
        generation = getattr(self, 'generation', 0)
        self._name_proof_page_unsupported_generation = generation

    def _name_proof_result_body_allowance(self) -> Optional[int]:
        """Return the finite frame-derived result budget, or None if unlimited."""
        frame_limit = self.session.default_framer().max_size
        if type(frame_limit) is not int or frame_limit < 0:
            raise ValueError('incoming NewlineFramer limit must be a non-negative integer')
        # NewlineFramer defines zero as unlimited.  Finite frames must also
        # leave room for the JSON-RPC response envelope and trailing newline.
        if frame_limit == 0:
            return None
        if frame_limit <= NAME_PROOF_JSONRPC_ENVELOPE_RESERVE:
            raise ValueError(
                'incoming NewlineFramer limit is too small for the '
                f'{NAME_PROOF_JSONRPC_ENVELOPE_RESERVE}-byte JSON-RPC reserve')
        return frame_limit - NAME_PROOF_JSONRPC_ENVELOPE_RESERVE

    def _name_proof_wire_allowance(self, result_max_bytes: int) -> int:
        """Return the separately bounded allowance for the complete received frame."""
        wire_allowance = result_max_bytes + NAME_PROOF_JSONRPC_ENVELOPE_RESERVE
        frame_limit = self.session.default_framer().max_size
        if type(frame_limit) is not int or frame_limit < 0:
            raise ValueError('incoming NewlineFramer limit must be a non-negative integer')
        if frame_limit:
            wire_allowance = min(wire_allowance, frame_limit)
        return wire_allowance

    async def name_get_value_proof_page(
            self, sh: str, *, cp_height: int, cursor: Optional[str] = None,
            max_entries: int = DEFAULT_NAME_PROOF_PAGE_MAX_ENTRIES,
            max_bytes: int = DEFAULT_NAME_PROOF_PAGE_MAX_BYTES,
            timeout=None) -> NameProofPage:
        """Fetch one page on this exact Interface; never apply Network retry."""
        if not is_hash256_str(sh):
            raise ValueError(f'{sh!r} is not a scripthash')
        if (self.negotiated_version is None
                or util.versiontuple(self.negotiated_version) < util.versiontuple('1.4.3')):
            raise RuntimeError('name proof pages require negotiated protocol 1.4.3')
        if type(cp_height) is not int or cp_height < 0:
            raise ValueError('cp_height must be a non-negative integer')
        if type(max_entries) is not int or not 1 <= max_entries <= 100:
            raise ValueError('max_entries must be in [1, 100]')
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError('max_bytes must be a positive integer')
        if cursor is not None and (type(cursor) is not str or not cursor):
            raise ValueError('cursor must be null or a nonempty string')
        result_body_allowance = self._name_proof_result_body_allowance()
        features = await self.get_name_proof_page_features()
        if features is None:
            raise NameProofPageUnsupported(
                'server has no name proof page capability for this generation')
        max_entries = min(max_entries, features.hard_max_entries)
        max_bytes = min(max_bytes, features.hard_max_bytes)
        if result_body_allowance is not None:
            max_bytes = min(max_bytes, result_body_allowance)
        max_wire_bytes = self._name_proof_wire_allowance(max_bytes)
        max_cursor_bytes = min(MAX_NAME_PROOF_CURSOR_BYTES, features.max_cursor_bytes)
        if cursor is not None and len(cursor.encode('utf-8')) > max_cursor_bytes:
            raise ValueError('cursor exceeds the advertised/local byte ceiling')
        options = {
            'cp_height': cp_height,
            'cursor': cursor,
            'max_entries': max_entries,
            'max_bytes': max_bytes,
        }
        try:
            response, wire_bytes = await self.session.send_request_with_wire_bytes(
                'blockchain.name.get_value_proof_page', [sh, options], timeout=timeout)
        except aiorpcx.jsonrpc.CodeMessageError as e:
            if cursor is None and e.code == JSONRPC.METHOD_NOT_FOUND:
                self._mark_name_proof_page_unsupported()
                raise NameProofPageMethodNotFound(e) from e
            raise
        return parse_name_value_proof_page(
            response, sh, cp_height=cp_height, cursor=cursor,
            max_entries=max_entries, max_bytes=max_bytes,
            max_cursor_bytes=max_cursor_bytes, wire_bytes=wire_bytes,
            max_wire_bytes=max_wire_bytes)

    async def name_get_value_proof(self, sh: str, *, timeout=None) -> List[dict]:
        if not is_hash256_str(sh):
            raise ValueError(f'{sh!r} is not a scripthash')
        if (self.negotiated_version is None
                or util.versiontuple(self.negotiated_version) < util.versiontuple('1.4.3')):
            raise RuntimeError('name_get_value_proof requires negotiated protocol 1.4.3')
        proof = await self.session.send_request(
            'blockchain.name.get_value_proof',
            [sh, constants.net.max_checkpoint()], timeout=timeout)
        return parse_name_value_proof(proof, sh)

    async def get_history_for_scripthash(self, sh: str) -> List[dict]:
        if not is_hash256_str(sh):
            raise Exception(f"{repr(sh)} is not a scripthash")
        # do request
        res = await self.session.send_request('blockchain.scripthash.get_history', [sh])
        # check response
        assert_list_or_tuple(res)
        prev_height = 1
        for tx_item in res:
            height = assert_dict_contains_field(tx_item, field_name='height')
            assert_dict_contains_field(tx_item, field_name='tx_hash')
            assert_integer(height)
            assert_hash256_str(tx_item['tx_hash'])
            if height in (-1, 0):
                assert_dict_contains_field(tx_item, field_name='fee')
                assert_non_negative_integer(tx_item['fee'])
                prev_height = - float("inf")  # this ensures confirmed txs can't follow mempool txs
            else:
                # check monotonicity of heights
                if height < prev_height:
                    raise RequestCorrupted(f'heights of confirmed txs must be in increasing order')
                prev_height = height
        hashes = set(map(lambda item: item['tx_hash'], res))
        if len(hashes) != len(res):
            # Either server is sending garbage... or maybe if server is race-prone
            # a recently mined tx could be included in both last block and mempool?
            # Still, it's simplest to just disregard the response.
            raise RequestCorrupted(f"server history has non-unique txids for sh={sh}")
        return res

    async def listunspent_for_scripthash(self, sh: str) -> List[dict]:
        if not is_hash256_str(sh):
            raise Exception(f"{repr(sh)} is not a scripthash")
        # do request
        res = await self.session.send_request('blockchain.scripthash.listunspent', [sh])
        # check response
        assert_list_or_tuple(res)
        for utxo_item in res:
            assert_dict_contains_field(utxo_item, field_name='tx_pos')
            assert_dict_contains_field(utxo_item, field_name='value')
            assert_dict_contains_field(utxo_item, field_name='tx_hash')
            assert_dict_contains_field(utxo_item, field_name='height')
            assert_non_negative_integer(utxo_item['tx_pos'])
            assert_non_negative_integer(utxo_item['value'])
            assert_non_negative_integer(utxo_item['height'])
            assert_hash256_str(utxo_item['tx_hash'])
        return res

    async def get_balance_for_scripthash(self, sh: str) -> dict:
        if not is_hash256_str(sh):
            raise Exception(f"{repr(sh)} is not a scripthash")
        # do request
        res = await self.session.send_request('blockchain.scripthash.get_balance', [sh])
        # check response
        assert_dict_contains_field(res, field_name='confirmed')
        assert_dict_contains_field(res, field_name='unconfirmed')
        assert_non_negative_integer(res['confirmed'])
        assert_non_negative_integer(res['unconfirmed'])
        return res

    async def get_txid_from_txpos(self, tx_height: int, tx_pos: int, merkle: bool):
        if not is_non_negative_integer(tx_height):
            raise Exception(f"{repr(tx_height)} is not a block height")
        if not is_non_negative_integer(tx_pos):
            raise Exception(f"{repr(tx_pos)} should be non-negative integer")
        # do request
        res = await self.session.send_request(
            'blockchain.transaction.id_from_pos',
            [tx_height, tx_pos, merkle],
        )
        # check response
        if merkle:
            assert_dict_contains_field(res, field_name='tx_hash')
            assert_dict_contains_field(res, field_name='merkle')
            assert_hash256_str(res['tx_hash'])
            assert_list_or_tuple(res['merkle'])
            for node_hash in res['merkle']:
                assert_hash256_str(node_hash)
        else:
            assert_hash256_str(res)
        return res

    async def get_fee_histogram(self) -> Sequence[Tuple[Union[float, int], int]]:
        # do request
        res = await self.session.send_request('mempool.get_fee_histogram')
        # check response
        assert_list_or_tuple(res)
        prev_fee = float('inf')
        for fee, s in res:
            assert_non_negative_int_or_float(fee)
            assert_non_negative_integer(s)
            if fee >= prev_fee:  # check monotonicity
                raise RequestCorrupted(f'fees must be in decreasing order')
            prev_fee = fee
        return res

    async def get_server_banner(self) -> str:
        # do request
        res = await self.session.send_request('server.banner')
        # check response
        if not isinstance(res, str):
            raise RequestCorrupted(f'{res!r} should be a str')
        return res

    async def get_donation_address(self) -> str:
        # do request
        res = await self.session.send_request('server.donation_address')
        # check response
        if not res:  # ignore empty string
            return ''
        if not bitcoin.is_address(res):
            # note: do not hard-fail -- allow server to use future-type
            #       bitcoin address we do not recognize
            self.logger.info(f"invalid donation address from server: {repr(res)}")
            res = ''
        return res

    async def get_relay_fee(self) -> int:
        """Returns the min relay feerate in sat/kbyte."""
        # do request
        res = await self.session.send_request('blockchain.relayfee')
        # check response
        assert_non_negative_int_or_float(res)
        relayfee = int(res * bitcoin.COIN)
        relayfee = max(0, relayfee)
        return relayfee

    async def get_estimatefee(self, num_blocks: int) -> int:
        """Returns a feerate estimate for getting confirmed within
        num_blocks blocks, in sat/kbyte.
        """
        if not is_non_negative_integer(num_blocks):
            raise Exception(f"{repr(num_blocks)} is not a num_blocks")
        # do request
        res = await self.session.send_request('blockchain.estimatefee', [num_blocks])
        # check response
        if res != -1:
            assert_non_negative_int_or_float(res)
            res = int(res * bitcoin.COIN)
        return res


def _assert_header_does_not_check_against_any_chain(header: dict) -> None:
    chain_bad = blockchain.check_header(header) if 'mock' not in header else header['mock']['check'](header)
    if chain_bad:
        raise Exception('bad_header must not check!')


def check_cert(host, cert):
    try:
        b = pem.dePem(cert, 'CERTIFICATE')
        x = x509.X509(b)
    except:
        traceback.print_exc(file=sys.stdout)
        return

    try:
        x.check_date()
        expired = False
    except:
        expired = True

    m = "host: %s\n"%host
    m += "has_expired: %s\n"% expired
    util.print_msg(m)


# Used by tests
def _match_hostname(name, val):
    if val == name:
        return True

    return val.startswith('*.') and name.endswith(val[1:])


def test_certificates():
    from .simple_config import SimpleConfig
    config = SimpleConfig()
    mydir = os.path.join(config.path, "certs")
    certs = os.listdir(mydir)
    for c in certs:
        p = os.path.join(mydir,c)
        with open(p, encoding='utf-8') as f:
            cert = f.read()
        check_cert(c, cert)

if __name__ == "__main__":
    test_certificates()
