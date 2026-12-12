"""Deterministic verification for ElectrumX blockchain.name.get_value_proof.

This is SPV, not a full Namecoin node.  Transaction inclusion in the locally
accepted valid header chain and an exact previous-name-outpoint link establish
the spend relation needed here; re-running scriptSig would add a dependency
without independently solving SPV's most-work/valid-chain assumption.

A proof authenticates a chain of updates only.  It does not prove latest value,
nonexistence, censorship resistance, or most-work chain selection.  Opaque name
values and IFA-0001 import/delegate traversal are application-layer concerns.
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence

from . import constants
from .bitcoin import COIN, TOTAL_COIN_SUPPLY_LIMIT_IN_BTC
from .blockchain import deserialize_pure_header, serialize_header
from .merkle import MerkleVerificationFailure
from .names import OP_NAME_FIRSTUPDATE, OP_NAME_UPDATE
from .transaction import NAMECOIN_VERSION, Transaction, TxOutput
from .util import bfh
from .verifier import verify_tx_is_in_block


class NameProofVerificationError(Exception):
    """The server supplied an invalid or unauthentic name proof."""


class MissingNameProofHeader(NameProofVerificationError):
    def __init__(self, height: int):
        self.height = height
        super().__init__(f'no authenticated local header for name update at {height}')


class BlockchainChangedDuringNameProof(NameProofVerificationError):
    """The local/server chain view changed while a proof was being checked."""


def name_expiration_at(height: int) -> int:
    """Return Core's expiration depth at the update being connected."""
    if constants.net.NAME_EXPIRATION == 30:  # regtest
        return 30
    # Mainnet and testnet activated the 36k rule gradually at 24k/48k.
    if height < 24_000:
        return 12_000
    if height < 48_000:
        return height - 12_000
    return constants.net.NAME_EXPIRATION


@dataclass(frozen=True)
class VerifiedNameUpdate:
    height: int
    tx: Transaction
    txid: str
    name_vout: int
    name_output: TxOutput
    header: dict
    tx_pos: int


def _validate_name_output(tx: Transaction, identifier: bytes, height: int) -> tuple:
    if tx.version != NAMECOIN_VERSION:
        raise NameProofVerificationError(
            f'transaction {tx.txid()} has non-Namecoin version {tx.version}')
    name_outputs = [output for output in tx.outputs() if output.name_op is not None]
    if len(name_outputs) != 1:
        raise NameProofVerificationError(
            f'transaction {tx.txid()} has {len(name_outputs)} name outputs; expected exactly one')
    output = name_outputs[0]
    name_op = output.name_op
    if name_op.get('op') not in (OP_NAME_FIRSTUPDATE, OP_NAME_UPDATE):
        raise NameProofVerificationError('name output is not NAME_FIRSTUPDATE or NAME_UPDATE')
    if name_op.get('name') != identifier or 'value' not in name_op:
        raise NameProofVerificationError('name output has the wrong identifier or no value')
    # Core activated the 0.01 NMC minimum at mainnet height 212500;
    # testnet and regtest have always required it.  Do not apply the modern
    # rule retroactively when authenticating historical update chains.
    minimum_amount = COIN // 100 if constants.net.TESTNET or height >= 212_500 else 0
    if (type(output.value) is not int
            or not minimum_amount <= output.value <= TOTAL_COIN_SUPPLY_LIMIT_IN_BTC * COIN):
        raise NameProofVerificationError('name output has an invalid amount')
    return tx.outputs().index(output), output


def _compare_checkpoint_header(entry: dict, local_header: dict, height: int) -> None:
    supplied = entry.get('header')
    if supplied is None:
        return
    try:
        supplied_header = deserialize_pure_header(bfh(supplied['header']), height)
    except Exception as e:
        raise NameProofVerificationError('malformed checkpoint header in name proof') from e
    # branch/root are deliberately not global checkpoint authentication.  The
    # only trusted anchor is the exact header already accepted locally.
    if serialize_header(supplied_header) != serialize_header(local_header):
        raise NameProofVerificationError(
            f'checkpoint header mismatch with local chain at height {height}')


def verify_name_proof_chain(
        entries: Sequence[dict], identifier: bytes, headers: Dict[int, dict], *,
        max_checkpoint: Optional[int] = None,
        expiration: Optional[int] = None,
        transaction_ordered: bool = False) -> List[VerifiedNameUpdate]:
    """Verify newest-first proof entries against authenticated local headers.

    Legacy mode retains strict-height ordering.  Opt-in transaction ordering
    additionally permits same-block chains only after each Merkle position is
    authenticated, and then requires strictly decreasing (height, position).
    """
    if max_checkpoint is None:
        max_checkpoint = constants.net.max_checkpoint()

    verified = []
    previous_height = None
    for entry in entries:
        height = entry['height']
        if previous_height is not None and (
                height > previous_height
                or height == previous_height and not transaction_ordered):
            raise NameProofVerificationError('name proof heights are not strictly descending')
        previous_height = height
        header = headers.get(height)
        if header is None:
            raise MissingNameProofHeader(height)
        try:
            tx = Transaction(entry['tx'])
            tx.deserialize()
            txid = tx.txid()
        except Exception as e:
            raise NameProofVerificationError('invalid raw transaction in name proof') from e
        _compare_checkpoint_header(entry, header, height)
        tx_merkle = entry['tx_merkle']
        try:
            # Never honor config skipmerklecheck for name resolution.
            verify_tx_is_in_block(
                txid, tx_merkle['merkle'], tx_merkle['pos'], header, height)
        except MerkleVerificationFailure as e:
            raise NameProofVerificationError(
                f'transaction {txid} is not included at height {height}') from e
        name_vout, name_output = _validate_name_output(tx, identifier, height)
        # A Merkle position is ordering evidence only after its proof verifies.
        tx_pos = tx_merkle['pos']
        verified.append(VerifiedNameUpdate(
            height=height, tx=tx, txid=txid, name_vout=name_vout,
            name_output=name_output, header=header, tx_pos=tx_pos))

    for newer, older in zip(verified, verified[1:]):
        if (transaction_ordered and newer.height == older.height
                and newer.tx_pos <= older.tx_pos):
            raise NameProofVerificationError(
                'same-block name updates are not in strictly decreasing transaction order')
        if newer.name_output.name_op['op'] != OP_NAME_UPDATE:
            raise NameProofVerificationError('a non-oldest linked update is not NAME_UPDATE')
        expected_prevout = (bfh(older.txid), older.name_vout)
        spending_inputs = [
            txin for txin in newer.tx.inputs()
            if (txin.prevout.txid, txin.prevout.out_idx) == expected_prevout
        ]
        if len(spending_inputs) != 1:
            raise NameProofVerificationError(
                f'update {newer.txid} does not have exactly one input spending '
                f'{older.txid}:{older.name_vout}')
        gap = newer.height - older.height
        expiration_depth = (name_expiration_at(newer.height)
                            if expiration is None else expiration)
        same_block_ordered = (
            transaction_ordered and gap == 0 and newer.tx_pos > older.tx_pos)
        if (gap < 0 or gap >= expiration_depth
                or gap == 0 and not same_block_ordered):
            raise NameProofVerificationError(
                f'name update expiration gap {gap} is outside [1, {expiration_depth})')

    if verified:
        oldest = verified[-1]
        if (oldest.height > max_checkpoint
                and oldest.name_output.name_op['op'] != OP_NAME_FIRSTUPDATE):
            raise NameProofVerificationError(
                'oldest name update is neither checkpoint-anchored nor NAME_FIRSTUPDATE')
    return verified
