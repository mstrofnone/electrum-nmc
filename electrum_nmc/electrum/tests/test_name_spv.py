import copy
import unittest

from electrum.bitcoin import COIN, TOTAL_COIN_SUPPLY_LIMIT_IN_BTC
from electrum.blockchain import serialize_header
from electrum.merkle import hash_merkle_root
from electrum.name_spv import (MissingNameProofHeader, NameProofVerificationError,
                               verify_name_proof_chain)
from electrum.names import (OP_NAME_FIRSTUPDATE, OP_NAME_NEW, OP_NAME_UPDATE,
                            name_op_to_script)
from electrum.transaction import (NAMECOIN_VERSION, Transaction, TxInput, TxOutpoint,
                                  TxOutput)
from electrum.util import bfh


IDENTIFIER = b'd/example'
SIBLING = 'ab' * 32
P2PKH = '76a914' + '00' * 20 + '88ac'


def make_name_tx(*, op=OP_NAME_FIRSTUPDATE, identifier=IDENTIFIER, value=b'initial',
                 prevout=None, version=NAMECOIN_VERSION, amount=COIN // 100,
                 multiple_name_outputs=False, duplicate_input=False):
    if prevout is None:
        prevout = ('11' * 32, 0)
    tx = Transaction(None)
    tx.version = version
    txin = TxInput(
        prevout=TxOutpoint(txid=bfh(prevout[0]), out_idx=prevout[1]),
        script_sig=b'')
    tx._inputs = [txin]
    if duplicate_input:
        tx._inputs.append(copy.deepcopy(txin))
    if op == OP_NAME_FIRSTUPDATE:
        name_op = {
            'op': op, 'name': identifier, 'salt': b'R' * 20, 'value': value,
        }
    elif op == OP_NAME_UPDATE:
        name_op = {'op': op, 'name': identifier, 'value': value}
    elif op == OP_NAME_NEW:
        name_op = {'op': op, 'commitment': b'C' * 20}
    else:
        raise AssertionError(op)
    output = TxOutput(
        scriptpubkey=bfh(name_op_to_script(name_op) + P2PKH), value=amount)
    tx._outputs = [output]
    if multiple_name_outputs:
        tx._outputs.append(copy.deepcopy(output))
    # Round-trip through actual network serialization for independently checked txids.
    return Transaction(tx.serialize())


def make_header(merkle_root, height, **kwargs):
    header = {
        'version': 1,
        'prev_block_hash': '00' * 32,
        'merkle_root': merkle_root,
        'timestamp': 1_600_000_000 + height,
        'bits': 0x1d00ffff,
        'nonce': 0,
        'block_height': height,
    }
    header.update(kwargs)
    return header


def make_entry(tx, height, *, pos=0):
    branch = [SIBLING]
    root = hash_merkle_root(branch, tx.txid(), pos)
    entry = {
        'height': height,
        'tx': tx.serialize(),
        'tx_merkle': {'merkle': branch, 'pos': pos},
    }
    return entry, make_header(root, height)


def make_same_block_entries(newest, oldest, height, *, newest_pos=1):
    oldest_pos = 1 - newest_pos
    newest_entry = {
        'height': height,
        'tx': newest.serialize(),
        'tx_merkle': {'merkle': [oldest.txid()], 'pos': newest_pos},
    }
    oldest_entry = {
        'height': height,
        'tx': oldest.serialize(),
        'tx_merkle': {'merkle': [newest.txid()], 'pos': oldest_pos},
    }
    root = hash_merkle_root(
        newest_entry['tx_merkle']['merkle'], newest.txid(), newest_pos)
    return [newest_entry, oldest_entry], make_header(root, height)


def verify(entries, headers, **kwargs):
    options = {'max_checkpoint': 50, 'expiration': 36_000}
    options.update(kwargs)
    return verify_name_proof_chain(entries, IDENTIFIER, headers, **options)


class TestNameProofVerification(unittest.TestCase):

    def test_valid_firstupdate_only(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 100)
        result = verify([entry], {100: header})
        self.assertEqual(1, len(result))
        self.assertEqual(tx.txid(), result[0].txid)
        self.assertEqual(b'initial', result[0].name_output.name_op['value'])

    def test_valid_multi_update_chain(self):
        oldest = make_name_tx()
        middle = make_name_tx(
            op=OP_NAME_UPDATE, value=b'middle', prevout=(oldest.txid(), 0))
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'newest', prevout=(middle.txid(), 0))
        entries = []
        headers = {}
        for tx, height in ((newest, 120), (middle, 110), (oldest, 100)):
            entry, header = make_entry(tx, height)
            entries.append(entry)
            headers[height] = header
        result = verify(entries, headers)
        self.assertEqual([newest.txid(), middle.txid(), oldest.txid()],
                         [update.txid for update in result])

    def test_checkpoint_anchored_update_and_header_match(self):
        oldest = make_name_tx(op=OP_NAME_UPDATE)
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'newest', prevout=(oldest.txid(), 0))
        newest_entry, newest_header = make_entry(newest, 60)
        oldest_entry, oldest_header = make_entry(oldest, 50)
        oldest_entry['header'] = {
            'header': serialize_header(oldest_header),
            'branch': ['ff' * 32],
            'root': 'ee' * 32,  # syntactically valid but not used as a trust anchor
        }
        result = verify([newest_entry, oldest_entry],
                        {60: newest_header, 50: oldest_header})
        self.assertEqual(2, len(result))

    def test_missing_and_mismatched_checkpoint_header(self):
        tx = make_name_tx()
        entry, header = make_entry(tx, 50)
        with self.assertRaises(MissingNameProofHeader):
            verify([entry], {})
        supplied = dict(header, nonce=header['nonce'] + 1)
        entry['header'] = {
            'header': serialize_header(supplied), 'branch': [], 'root': '00' * 32,
        }
        with self.assertRaisesRegex(NameProofVerificationError, 'header mismatch'):
            verify([entry], {50: header})

    def test_wrong_txid_root_position_and_branch(self):
        tx = make_name_tx()
        original_entry, original_header = make_entry(tx, 100)

        wrong_tx = make_name_tx(value=b'different')
        entry = copy.deepcopy(original_entry)
        entry['tx'] = wrong_tx.serialize()
        with self.assertRaises(NameProofVerificationError):
            verify([entry], {100: original_header})

        header = dict(original_header, merkle_root='00' * 32)
        with self.assertRaises(NameProofVerificationError):
            verify([original_entry], {100: header})

        entry = copy.deepcopy(original_entry)
        entry['tx_merkle']['pos'] = 1
        with self.assertRaises(NameProofVerificationError):
            verify([entry], {100: original_header})

        entry = copy.deepcopy(original_entry)
        entry['tx_merkle']['merkle'] = ['cd' * 32]
        with self.assertRaises(NameProofVerificationError):
            verify([entry], {100: original_header})

    def test_out_of_order_and_disconnected_chains(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, prevout=('22' * 32, 0))
        oldest_entry, oldest_header = make_entry(oldest, 100)
        newest_entry, newest_header = make_entry(newest, 110)
        headers = {100: oldest_header, 110: newest_header}
        with self.assertRaises(NameProofVerificationError):
            verify([newest_entry, oldest_entry], headers)
        with self.assertRaises(NameProofVerificationError):
            verify([oldest_entry, newest_entry], headers)

    def test_duplicate_spend_input(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, prevout=(oldest.txid(), 0), duplicate_input=True)
        oldest_entry, oldest_header = make_entry(oldest, 100)
        newest_entry, newest_header = make_entry(newest, 110)
        with self.assertRaisesRegex(NameProofVerificationError, 'exactly one input'):
            verify([newest_entry, oldest_entry],
                   {100: oldest_header, 110: newest_header})

    def test_wrong_name_version_and_multiple_outputs(self):
        transactions = [
            make_name_tx(identifier=b'd/other'),
            make_name_tx(version=2),
            make_name_tx(multiple_name_outputs=True),
            make_name_tx(op=OP_NAME_NEW),
        ]
        for tx in transactions:
            entry, header = make_entry(tx, 100)
            with self.subTest(txid=tx.txid()), self.assertRaises(NameProofVerificationError):
                verify([entry], {100: header})

        valid_tx = make_name_tx()
        entry, header = make_entry(valid_tx, 100)
        oversized = make_name_tx(amount=TOTAL_COIN_SUPPLY_LIMIT_IN_BTC * COIN + 1)
        entry['tx'] = oversized.serialize()
        with self.assertRaises(NameProofVerificationError):
            verify([entry], {100: header})

    def test_name_amount_activation_boundary(self):
        # Mainnet permitted a zero locked amount before block 212500.  Applying
        # the later 0.01 NMC rule retroactively rejects authentic old proofs.
        early_tx = make_name_tx(amount=0)
        early_entry, early_header = make_entry(early_tx, 212_499)
        result = verify([early_entry], {212_499: early_header})
        self.assertEqual(early_tx.txid(), result[0].txid)

        for amount in (0, COIN // 100 - 1):
            modern_tx = make_name_tx(amount=amount)
            modern_entry, modern_header = make_entry(modern_tx, 212_500)
            with self.subTest(amount=amount), self.assertRaisesRegex(
                    NameProofVerificationError, 'invalid amount'):
                verify([modern_entry], {212_500: modern_header})

        minimum_tx = make_name_tx(amount=COIN // 100)
        minimum_entry, minimum_header = make_entry(minimum_tx, 212_500)
        result = verify([minimum_entry], {212_500: minimum_header})
        self.assertEqual(minimum_tx.txid(), result[0].txid)

    def test_non_oldest_firstupdate_and_unanchored_update(self):
        oldest = make_name_tx()
        newest = make_name_tx(prevout=(oldest.txid(), 0))
        oldest_entry, oldest_header = make_entry(oldest, 100)
        newest_entry, newest_header = make_entry(newest, 110)
        with self.assertRaisesRegex(NameProofVerificationError, 'not NAME_UPDATE'):
            verify([newest_entry, oldest_entry],
                   {100: oldest_header, 110: newest_header})

        update = make_name_tx(op=OP_NAME_UPDATE)
        entry, header = make_entry(update, 100)
        with self.assertRaisesRegex(NameProofVerificationError, 'oldest name update'):
            verify([entry], {100: header})

    def test_exact_expiration_gap_boundary(self):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, prevout=(oldest.txid(), 0))
        oldest_entry, oldest_header = make_entry(oldest, 100)
        newest_entry, newest_header = make_entry(newest, 100 + 36_000)
        headers = {100: oldest_header, 36_100: newest_header}
        with self.assertRaisesRegex(NameProofVerificationError, 'expiration gap'):
            verify([newest_entry, oldest_entry], headers)

        newest_entry, newest_header = make_entry(newest, 100 + 35_999)
        result = verify([newest_entry, oldest_entry],
                        {100: oldest_header, 36_099: newest_header})
        self.assertEqual(2, len(result))

    def test_core_height_dependent_expiration_boundary(self):
        # At height 24,000 Core uses a 12,000-block expiration depth.  The
        # modern 36,000-block constant must not resurrect an expired update.
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, prevout=(oldest.txid(), 0))
        oldest_entry, oldest_header = make_entry(oldest, 12_000)
        newest_entry, newest_header = make_entry(newest, 24_000)
        with self.assertRaisesRegex(NameProofVerificationError, r'\[1, 12000\)'):
            verify([newest_entry, oldest_entry],
                   {12_000: oldest_header, 24_000: newest_header},
                   expiration=None)

        oldest_entry, oldest_header = make_entry(oldest, 12_001)
        result = verify([newest_entry, oldest_entry],
                        {12_001: oldest_header, 24_000: newest_header},
                        expiration=None)
        self.assertEqual(2, len(result))



class TestTransactionOrderedNameProofVerification(unittest.TestCase):

    def make_chain(self, newest_pos=1):
        oldest = make_name_tx()
        newest = make_name_tx(
            op=OP_NAME_UPDATE, value=b'newest', prevout=(oldest.txid(), 0))
        entries, header = make_same_block_entries(
            newest, oldest, 100, newest_pos=newest_pos)
        return entries, {100: header}

    def test_same_block_order_is_opt_in(self):
        entries, headers = self.make_chain()
        with self.assertRaisesRegex(NameProofVerificationError, 'strictly descending'):
            verify(entries, headers)
        verified = verify(entries, headers, transaction_ordered=True)
        self.assertEqual([1, 0], [update.tx_pos for update in verified])
        self.assertEqual(b'newest', verified[0].name_output.name_op['value'])

    def test_wrong_same_block_order_fails_after_merkle_verification(self):
        entries, headers = self.make_chain(newest_pos=0)
        with self.assertRaisesRegex(NameProofVerificationError, 'transaction order'):
            verify(entries, headers, transaction_ordered=True)

    def test_unauthenticated_position_cannot_determine_order(self):
        entries, headers = self.make_chain(newest_pos=0)
        entries[0]['tx_merkle']['merkle'] = ['ff' * 32]
        with self.assertRaisesRegex(NameProofVerificationError, 'not included'):
            verify(entries, headers, transaction_ordered=True)

    def test_ordered_mode_keeps_oldest_anchor_rule(self):
        update = make_name_tx(op=OP_NAME_UPDATE)
        entry, header = make_entry(update, 100)
        with self.assertRaisesRegex(NameProofVerificationError, 'oldest name update'):
            verify([entry], {100: header}, transaction_ordered=True)


if __name__ == '__main__':
    unittest.main()
