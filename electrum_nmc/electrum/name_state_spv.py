"""Pure verification for delayed NMC1 active-name state proofs.

The only trust anchors are headers already accepted by the local Electrum-NMC
blockchain. A server supplies a coinbase and a radix proof, never a trusted
root. This module performs no network I/O and has no legacy-history fallback.

The format is the experimental regtest-only NMC1 v1 format frozen in
spvtodo01.txt. No mainnet or public-testnet activation height is defined.
"""

import re
from dataclasses import dataclass
from typing import Callable, Optional, Sequence, Tuple, Union

from . import constants
from .blockchain import hash_header
from .crypto import sha256d


MAX_NAME_STATE_PROOF_BYTES = 1_048_576
MAX_NAME_STATE_COINBASE_BYTES = 1_000_000
MAX_NAME_STATE_MERKLE_BRANCH = 30
ZERO32 = bytes(32)
NMC1_MAGIC = b"NMC1"
NMC1_VERSION = 1
_HEX_RE = re.compile(r"(?:[0-9a-f]{2})*\Z")


class NameStateError(Exception):
    """Base class for explicit verified-name-state failures."""


class NameStateUnsupported(NameStateError):
    """The capability, network, or proof/commitment version is unsupported."""


class NameStatePreactivation(NameStateError):
    """The selected commitment predates the locally configured activation."""


class NameStateMissingHeader(NameStateError):
    def __init__(self, height: int):
        self.height = height
        super().__init__(f"no authenticated local header at height {height}")


class NameStateNonCanonical(NameStateError):
    """The response does not match the current locally accepted chain."""


class NameStateBadAnchor(NameStateError):
    """The header/coinbase/Merkle/NMC1 commitment anchor is invalid."""


class NameStateBadProof(NameStateError):
    """The radix proof or committed record is malformed or unauthentic."""


class NameStateStale(NameStateError):
    """A current-looking request did not finish at the required local tip."""


class NameStatePruned(NameStateError):
    """The server explicitly reports unavailable historical proof data."""


class NameStateUnavailable(NameStateError):
    """Verified proof data or the pinned operation is unavailable."""


class NameStateResourceLimit(NameStateError):
    """A configured proof/transport/work budget was exceeded."""


class NameStateTimeout(NameStateError):
    """The explicit verified operation exceeded its deadline."""


class NameStateInterfaceChanged(NameStateUnavailable):
    """The pinned interface changed or disconnected; no failover is allowed."""


@dataclass(frozen=True)
class NameStateProof:
    """Strictly parsed transport object; none of its claims are trusted yet."""

    name: bytes
    state_height: int
    state_hash: str
    commitment_height: int
    commitment_hash: str
    coinbase: bytes
    merkle_branch: Tuple[str, ...]
    proof: bytes


@dataclass(frozen=True)
class CommittedNameRecord:
    update_height: int
    txid: str
    vout: int
    value: bytes
    owner_script: bytes
    outpoint: bytes


@dataclass(frozen=True)
class ActiveNameState:
    state_height: int
    state_hash: str
    commitment_height: int
    commitment_hash: str
    value: bytes
    txid: str
    vout: int
    update_height: int
    owner_script: bytes
    commitment_version: int
    outpoint: bytes
    historical: bool = False
    local_tip_height: Optional[int] = None
    local_tip_hash: Optional[str] = None

    @property
    def status(self) -> str:
        return "active"


@dataclass(frozen=True)
class AbsentNameState:
    state_height: int
    state_hash: str
    commitment_height: int
    commitment_hash: str
    commitment_version: int
    historical: bool = False
    local_tip_height: Optional[int] = None
    local_tip_hash: Optional[str] = None

    @property
    def status(self) -> str:
        return "absent"


VerifiedNameState = Union[ActiveNameState, AbsentNameState]


def configured_name_state_activation_height(config=None, override=None) -> Optional[int]:
    """Return the explicit regtest activation, and never invent one elsewhere."""

    value = override
    if value is None and config is not None:
        value = config.get("name_state_activation_height")
    if constants.net is not constants.BitcoinRegtest:
        if value is not None:
            raise NameStateUnsupported(
                "NMC1 activation configuration is regtest-only")
        return None
    if value is None:
        return None
    if type(value) is not int or not 1 <= value < 2**31 - 1:
        raise NameStateUnsupported(
            "name_state_activation_height must be an integer in [1, 2**31)")
    return value


def strict_hex(value, *, max_bytes: int, description: str,
               allow_empty: bool = True) -> bytes:
    """Decode bounded lowercase hex without bytes.fromhex's whitespace rules."""

    if not isinstance(value, str) or len(value) > 2 * max_bytes:
        raise ValueError(f"{description} is not bounded hex")
    if not allow_empty and not value:
        raise ValueError(f"{description} is empty")
    if _HEX_RE.fullmatch(value) is None:
        raise ValueError(f"{description} is not canonical lowercase hex")
    return bytes.fromhex(value)


def _u16le(value: int) -> bytes:
    return value.to_bytes(2, "little")


def _u32le(value: int) -> bytes:
    return value.to_bytes(4, "little")


def _tagged(tag: bytes, body: bytes) -> bytes:
    assert len(tag) == 8
    return sha256d(tag + body)


def _bits(data: bytes):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def _pack_bits(values: Sequence[int]) -> bytes:
    result = bytearray((len(values) + 7) // 8)
    for index, bit in enumerate(values):
        result[index // 8] |= bit << (7 - index % 8)
    return bytes(result)


def _key_bits(key: bytes) -> Tuple[int, ...]:
    if len(key) != 32:
        raise NameStateBadProof("radix keys must be 32 bytes")
    return tuple(_bits(key))


class _Reader:
    def __init__(self, data: bytes, error_class=NameStateBadProof):
        self.data = data
        self.offset = 0
        self.error_class = error_class

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, length: int) -> bytes:
        if type(length) is not int or length < 0 or length > self.remaining:
            raise self.error_class("truncated or excessive length")
        result = self.data[self.offset:self.offset + length]
        self.offset += length
        return result

    def u8(self) -> int:
        return self.take(1)[0]

    def peek_u8(self) -> int:
        if not self.remaining:
            raise self.error_class("truncated or excessive length")
        return self.data[self.offset]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "little")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "little")

    def compact_size(self) -> int:
        first = self.u8()
        if first < 253:
            return first
        if first == 253:
            value = int.from_bytes(self.take(2), "little")
            if value < 253:
                raise self.error_class("noncanonical CompactSize")
            return value
        if first == 254:
            value = int.from_bytes(self.take(4), "little")
            if value <= 0xffff:
                raise self.error_class("noncanonical CompactSize")
            return value
        value = int.from_bytes(self.take(8), "little")
        if value <= 0xffffffff:
            raise self.error_class("noncanonical CompactSize")
        return value


def _record_body(record: CommittedNameRecord) -> bytes:
    return (_u32le(record.update_height) + record.outpoint
            + _u32le(len(record.value)) + record.value
            + _u32le(len(record.owner_script)) + record.owner_script)


def _record_hash(record: CommittedNameRecord) -> bytes:
    return _tagged(b"NMC1RCRD", _record_body(record))


def _parse_record_body(body: bytes) -> CommittedNameRecord:
    reader = _Reader(body)
    update_height = reader.u32()
    outpoint = reader.take(36)
    value = reader.take(reader.u32())
    owner_script = reader.take(reader.u32())
    if reader.remaining:
        raise NameStateBadProof("trailing committed-record bytes")
    return CommittedNameRecord(
        update_height=update_height, txid=outpoint[:32][::-1].hex(),
        vout=int.from_bytes(outpoint[32:], "little"), value=value,
        owner_script=owner_script, outpoint=outpoint)


def _leaf_hash(key: bytes, entries) -> bytes:
    body = bytearray(key)
    body += _u32le(len(entries))
    for name, record_hash in entries:
        body += _u32le(len(name)) + name + record_hash
    return _tagged(b"NMC1LEAF", bytes(body))


def _parse_prefix(reader: _Reader, bit_length: int) -> Tuple[int, ...]:
    if not 0 < bit_length <= 256:
        raise NameStateBadProof("invalid extension length")
    packed = reader.take((bit_length + 7) // 8)
    if bit_length % 8 and packed[-1] & ((1 << (8 - bit_length % 8)) - 1):
        raise NameStateBadProof("nonzero extension padding")
    return tuple(_bits(packed))[:bit_length]


def verify_radix_proof(
        proof: bytes, name: bytes, expected_root: bytes, *,
        key_hash: Callable[[bytes], bytes] = sha256d,
        max_proof_bytes: int = MAX_NAME_STATE_PROOF_BYTES
        ) -> Optional[CommittedNameRecord]:
    """Verify one NMC1 radix proof and derive inclusion only from key/name.

    A return value of None is successful cryptographic absence. Malformed or
    excessive proofs raise; they are never converted to absence. Collision
    bucket tests may inject key_hash; production callers use SHA256d.
    """

    if not isinstance(proof, bytes) or not isinstance(name, bytes):
        raise NameStateBadProof("proof and raw name must be bytes")
    if type(max_proof_bytes) is not int or max_proof_bytes < 0:
        raise ValueError("max_proof_bytes must be a non-negative integer")
    if len(proof) > max_proof_bytes:
        raise NameStateResourceLimit("NMC1 proof exceeds the configured byte limit")
    if len(expected_root) != 32:
        raise NameStateBadProof("expected root must be 32 bytes")
    reader = _Reader(proof)
    if reader.u8() != NMC1_VERSION:
        raise NameStateUnsupported("unsupported radix proof version")
    terminal = reader.u8()
    if terminal not in (0, 1, 2):
        raise NameStateBadProof("unknown radix terminal")
    frame_count = reader.u16()
    if frame_count > 256:
        raise NameStateBadProof("too many internal radix frames")
    if terminal == 0:
        if frame_count or reader.remaining or expected_root != ZERO32:
            raise NameStateBadProof("malformed empty-root proof")
        return None

    query = key_hash(name)
    query_bits = _key_bits(query)
    depth = 0
    frames = []
    for index in range(frame_count):
        kind = reader.u8()
        if kind == 0:
            if depth >= 256:
                raise NameStateBadProof("branch exceeds key depth")
            sibling = reader.take(32)
            if sibling == ZERO32:
                raise NameStateBadProof("empty branch child")
            frames.append((depth, kind, query_bits[depth], sibling, None))
            depth += 1
        elif kind == 1:
            prefix_length = reader.u16()
            prefix = _parse_prefix(reader, prefix_length)
            child = reader.take(32)
            if (child == ZERO32 or depth >= 255
                    or prefix_length > 255 - depth):
                raise NameStateBadProof("invalid extension")
            matched = prefix == query_bits[depth:depth + prefix_length]
            frames.append((depth, kind, prefix, child, matched))
            depth += prefix_length
            if not matched:
                if terminal != 1 or index != frame_count - 1:
                    raise NameStateBadProof(
                        "extension mismatch must be the final absence frame")
            elif terminal == 1 and index == frame_count - 1:
                raise NameStateBadProof("matching extension is not an absence terminal")
            if matched and index == frame_count - 1 and terminal == 2:
                raise NameStateBadProof("extension child cannot be a leaf")
            if index + 1 < frame_count and reader.peek_u8() != 0:
                raise NameStateBadProof("continuing extension child must be a branch")
        else:
            raise NameStateBadProof("unknown internal radix frame")

    included_body = None
    entries = None
    if terminal == 1:
        if not frames or frames[-1][1] != 1 or frames[-1][4] is not False:
            raise NameStateBadProof("missing extension-mismatch terminal")
        current = frames[-1][3]
        if reader.remaining:
            raise NameStateBadProof("trailing extension-mismatch data")
    else:
        key = reader.take(32)
        count = reader.u32()
        if count == 0:
            raise NameStateBadProof("empty leaves are not canonical")
        # Check minimum entry size before iterating, so work is input-bounded.
        if count > reader.remaining // 36:
            raise NameStateBadProof("impossible collision-bucket count")
        entries = []
        previous_name = None
        for unused_index in range(count):
            entry_name = reader.take(reader.u32())
            record_hash = reader.take(32)
            if previous_name is not None and entry_name <= previous_name:
                raise NameStateBadProof("noncanonical collision bucket")
            previous_name = entry_name
            if key_hash(entry_name) != key:
                raise NameStateBadProof("bucket entry has the wrong computed key")
            if entry_name == name:
                included_body = True
            entries.append((entry_name, record_hash))
        if included_body is True:
            included_body = reader.take(reader.u32())
        if reader.remaining:
            raise NameStateBadProof("trailing leaf or record data")
        other = _key_bits(key)
        if other[:depth] != query_bits[:depth]:
            raise NameStateBadProof("leaf is not on the requested key path")
        if key == query and depth < 256 and other[depth:] != query_bits[depth:]:
            raise NameStateBadProof("exact-key leaf does not absorb its remaining path")
        current = _leaf_hash(key, entries)

    for frame_depth, kind, first, second, matched in reversed(frames):
        if kind == 0:
            left, right = (current, second) if first == 0 else (second, current)
            current = _tagged(b"NMC1BRCH", left + right)
        else:
            is_terminal_mismatch = (
                terminal == 1 and frame_depth == frames[-1][0] and matched is False)
            if matched is not True and not is_terminal_mismatch:
                raise NameStateBadProof("unhandled earlier extension mismatch")
            if not is_terminal_mismatch and second != current:
                raise NameStateBadProof("extension child hash mismatch")
            current = _tagged(
                b"NMC1EXTN", _u16le(len(first)) + _pack_bits(first) + current)

    if current != expected_root:
        raise NameStateBadProof("radix root does not match the NMC1 commitment")
    if included_body is None or included_body is True:
        return None
    record = _parse_record_body(included_body)
    if _record_hash(record) != dict(entries)[name]:
        raise NameStateBadProof("committed record hash mismatch")
    return record


@dataclass(frozen=True)
class _Coinbase:
    txid: str
    outputs: Tuple[Tuple[int, bytes], ...]


def _parse_coinbase(raw: bytes) -> _Coinbase:
    """Strictly parse a full transaction and return its legacy txid and outputs."""

    if len(raw) > MAX_NAME_STATE_COINBASE_BYTES:
        raise NameStateResourceLimit("coinbase exceeds the local byte limit")
    reader = _Reader(raw, NameStateBadAnchor)
    reader.take(4)  # signed nVersion is irrelevant to coinbase shape
    legacy = bytearray(raw[:4])
    body_start = reader.offset
    input_count = reader.compact_size()
    segwit = input_count == 0
    if segwit:
        if reader.u8() != 1:
            raise NameStateBadAnchor("unsupported transaction witness flag")
        body_start = reader.offset
        input_count = reader.compact_size()
    if input_count != 1:
        raise NameStateBadAnchor("coinbase must have exactly one input")

    previous_txid = reader.take(32)
    previous_vout = int.from_bytes(reader.take(4), "little")
    script_sig = reader.take(reader.compact_size())
    reader.take(4)  # nSequence
    if previous_txid != ZERO32 or previous_vout != 0xffffffff:
        raise NameStateBadAnchor("coinbase input is not the exact null outpoint")
    if not 2 <= len(script_sig) <= 100:
        raise NameStateBadAnchor("coinbase scriptSig length is outside [2, 100]")

    output_count = reader.compact_size()
    if output_count < 1 or output_count > reader.remaining // 9:
        raise NameStateBadAnchor("invalid coinbase output count")
    outputs = []
    for unused_index in range(output_count):
        value = int.from_bytes(reader.take(8), "little", signed=True)
        script = reader.take(reader.compact_size())
        outputs.append((value, script))
    body_end = reader.offset
    legacy += raw[body_start:body_end]

    if segwit:
        for unused_index in range(input_count):
            item_count = reader.compact_size()
            if item_count > reader.remaining:
                raise NameStateBadAnchor("impossible witness item count")
            for unused_item in range(item_count):
                reader.take(reader.compact_size())
    locktime_start = reader.offset
    reader.take(4)
    legacy += raw[locktime_start:reader.offset]
    if reader.remaining:
        raise NameStateBadAnchor("trailing coinbase transaction bytes")
    return _Coinbase(
        txid=sha256d(bytes(legacy))[::-1].hex(), outputs=tuple(outputs))


def extract_nmc1_root(coinbase: _Coinbase) -> Tuple[int, bytes]:
    candidates = []
    for value, script in coinbase.outputs:
        if (len(script) >= 6 and script[0] == 0x6a and script[1] <= 75
                and script[2:6] == NMC1_MAGIC):
            candidates.append((value, script))
    if len(candidates) != 1:
        raise NameStateBadAnchor(
            f"coinbase has {len(candidates)} direct-push NMC1 candidates; expected one")
    value, script = candidates[0]
    if value != 0 or len(script) != 39 or script[1] != 37:
        raise NameStateBadAnchor("malformed or nonzero NMC1 commitment output")
    version = script[6]
    if version != NMC1_VERSION:
        raise NameStateUnsupported("unsupported NMC1 commitment version")
    return version, script[7:39]


def verify_name_state_proof(
        proof: NameStateProof, name: bytes, *,
        state_header: dict, commitment_header: dict, activation_height: Optional[int],
        expiration_depth: Optional[int] = None,
        key_hash: Callable[[bytes], bytes] = sha256d,
        max_proof_bytes: int = MAX_NAME_STATE_PROOF_BYTES) -> VerifiedNameState:
    """Verify a strict response against two locally read header dictionaries.

    The caller reads those headers under bhi_lock and repeats its
    canonicality/freshness check under the same lock after this synchronous
    function returns. No server-provided header or root is accepted here.
    """

    if not isinstance(proof, NameStateProof) or not isinstance(name, bytes):
        raise NameStateBadProof("invalid verifier arguments")
    if proof.name != name:
        raise NameStateBadProof("proof raw name differs from the requested name")
    if activation_height is None:
        raise NameStateUnsupported("NMC1 is not activated by local configuration")
    if type(activation_height) is not int or activation_height < 1:
        raise NameStateUnsupported("invalid local NMC1 activation height")
    if proof.commitment_height < activation_height:
        raise NameStatePreactivation(
            f"commitment height {proof.commitment_height} predates activation {activation_height}")
    if proof.state_height < 0 or proof.commitment_height != proof.state_height + 1:
        raise NameStateBadAnchor("state and commitment heights are not H/H+1")
    if (state_header.get("block_height") != proof.state_height
            or commitment_header.get("block_height") != proof.commitment_height):
        raise NameStateBadAnchor("local header heights do not match the proof")
    state_hash = hash_header(state_header)
    commitment_hash = hash_header(commitment_header)
    if proof.state_hash != state_hash or proof.commitment_hash != commitment_hash:
        raise NameStateBadAnchor("response block hash differs from a local header hash")
    if commitment_header.get("prev_block_hash") != state_hash:
        raise NameStateBadAnchor("commitment header is not the state header's direct child")

    # Import lazily to keep the pure wire/parser module free of the legacy
    # Interface/Network import cycle. These modules are fully loaded by call time.
    from .name_spv import name_expiration_at
    from .verifier import verify_tx_is_in_block

    coinbase = _parse_coinbase(proof.coinbase)
    try:
        # skipmerklecheck is deliberately not consulted for name state proofs.
        verify_tx_is_in_block(
            coinbase.txid, proof.merkle_branch, 0,
            commitment_header, proof.commitment_height)
    except Exception as exc:
        raise NameStateBadAnchor(
            "coinbase is not position-zero Merkle-included in the commitment header") from exc
    commitment_version, root = extract_nmc1_root(coinbase)
    record = verify_radix_proof(
        proof.proof, name, root, key_hash=key_hash,
        max_proof_bytes=max_proof_bytes)

    common = dict(
        state_height=proof.state_height, state_hash=state_hash,
        commitment_height=proof.commitment_height,
        commitment_hash=commitment_hash,
        commitment_version=commitment_version)
    if record is None:
        return AbsentNameState(**common)
    if record.update_height > proof.state_height:
        raise NameStateBadProof(
            "record update is later than state H; H+1 updates are excluded from R(H)")
    depth = (name_expiration_at(proof.commitment_height)
             if expiration_depth is None else expiration_depth)
    if type(depth) is not int or depth <= 0:
        raise ValueError("expiration_depth must be a positive integer")
    if record.update_height + depth <= proof.commitment_height:
        raise NameStateBadProof(
            "included record is expired at H+1 and cannot belong to Active(H)")
    return ActiveNameState(
        value=record.value, txid=record.txid, vout=record.vout,
        update_height=record.update_height, owner_script=record.owner_script,
        outpoint=record.outpoint, **common)
