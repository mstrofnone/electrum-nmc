import copy
import json
import os
import unittest

from electrum import constants
from electrum.blockchain import hash_header
from electrum.name_state_spv import (
    AbsentNameState, ActiveNameState, NameStateBadAnchor, NameStateBadProof,
    NameStatePreactivation, NameStateResourceLimit, NameStateUnsupported,
    configured_name_state_activation_height, verify_radix_proof)

from .name_state_test_utils import (
    commitment_script, h, leaf_preimage, make_anchor, make_coinbase,
    make_record, prove, record_body, record_hash, u16, u32, verify_anchor)


NAME = b'd/example'
OTHER = b'd/other'
ZERO_KEY = lambda unused_name: bytes(32)


def replace_coinbase(anchor, raw):
    anchor['coinbase'] = raw
    anchor['response']['commitment']['coinbase'] = raw.hex()
    anchor['commitment_header']['merkle_root'] = h(raw)[::-1].hex()
    anchor['response']['commitment']['block_hash'] = hash_header(
        anchor['commitment_header'])


def replace_radix_proof(anchor, proof):
    anchor['proof'] = proof
    anchor['response']['proof']['bytes'] = proof.hex()


class TestCoreRadixVectors(unittest.TestCase):

    def test_all_frozen_core_radix_vectors(self):
        path = os.path.join(os.path.dirname(__file__), 'data',
                            'name_state_radix_vectors.json')
        with open(path) as vector_file:
            vectors = json.load(vector_file)
        self.assertEqual(9, len(vectors))
        for vector in vectors:
            with self.subTest(vector=vector['label']):
                kwargs = {'key_hash': ZERO_KEY} if vector['key_mode'] == 'zero' else {}
                record = verify_radix_proof(
                    bytes.fromhex(vector['proof']), bytes.fromhex(vector['query']),
                    bytes.fromhex(vector['root']), **kwargs)
                self.assertEqual(vector['included'], record is not None)
                if record is not None:
                    source = next(
                        entry['record'] for entry in vector['entries']
                        if bytes.fromhex(entry['name']) == bytes.fromhex(vector['query']))
                    self.assertEqual(source['update_height'], record.update_height)
                    self.assertEqual(source['vout'], record.vout)
                    self.assertEqual(bytes.fromhex(source['txid_raw']), record.outpoint[:32])
                    self.assertEqual(bytes.fromhex(source['value']), record.value)
                    self.assertEqual(
                        bytes.fromhex(source['owner_script']), record.owner_script)


class TestRadixProofs(unittest.TestCase):

    def test_empty_root_and_malformed_twins(self):
        self.assertIsNone(verify_radix_proof(bytes.fromhex('01000000'), NAME, bytes(32)))
        for proof, root in (
                (bytes.fromhex('01000000'), b'\x01' * 32),
                (bytes.fromhex('01000100'), bytes(32)),
                (bytes.fromhex('0100000000'), bytes(32))):
            with self.subTest(proof=proof.hex(), root=root.hex()):
                with self.assertRaises(NameStateBadProof):
                    verify_radix_proof(proof, NAME, root)

    def test_single_inclusion_and_all_record_fields(self):
        record = make_record(
            42, txid_raw=bytes(range(32)), vout=0x78563412,
            value=b'\x00NMC\xff', owner_script=b'\x6a\x04test')
        root, proof, included = prove({NAME: record}, NAME)
        self.assertTrue(included)
        verified = verify_radix_proof(proof, NAME, root)
        self.assertEqual(42, verified.update_height)
        self.assertEqual(bytes(range(32))[::-1].hex(), verified.txid)
        self.assertEqual(0x78563412, verified.vout)
        self.assertEqual(b'\x00NMC\xff', verified.value)
        self.assertEqual(b'\x6a\x04test', verified.owner_script)
        self.assertEqual(bytes(range(32)) + u32(0x78563412), verified.outpoint)

    def test_different_key_leaf_is_absence(self):
        root, proof, included = prove({OTHER: make_record()}, NAME)
        self.assertFalse(included)
        self.assertIsNone(verify_radix_proof(proof, NAME, root))

    def test_collision_bucket_with_injectable_hash_only(self):
        records = {
            b'\xff\x00': make_record(1),
            b'\x01': make_record(2),
            b'\x80': make_record(3),
        }
        for query in (b'\x01', b'\xff\x00'):
            root, proof, included = prove(records, query, ZERO_KEY)
            self.assertTrue(included)
            self.assertIsNotNone(verify_radix_proof(
                proof, query, root, key_hash=ZERO_KEY))
        root, proof, included = prove(records, b'\x02', ZERO_KEY)
        self.assertFalse(included)
        self.assertIsNone(verify_radix_proof(
            proof, b'\x02', root, key_hash=ZERO_KEY))
        # No actual SHA256d collision is claimed anywhere in these tests.

    def test_256_internal_frames_and_exact_key_leaf(self):
        # Independently encode a fully uncompressed query path. Each revealed
        # child is a branch, so 256 frames consume all bits before the leaf.
        record = make_record()
        key = h(NAME)
        leaf = leaf_preimage(key, [(NAME, record)])
        frames = [bytes((i % 255 + 1,)) * 32 for i in range(256)]
        current = h(b'NMC1LEAF' + leaf)
        for depth in reversed(range(256)):
            bit = (key[depth // 8] >> (7 - depth % 8)) & 1
            left, right = ((current, frames[depth]) if bit == 0
                           else (frames[depth], current))
            current = h(b'NMC1BRCH' + left + right)
        proof = (b'\x01\x02' + u16(256)
                 + b''.join(b'\x00' + sibling for sibling in frames) + leaf
                 + u32(len(record_body(record))) + record_body(record))
        self.assertEqual(256, int.from_bytes(proof[2:4], 'little'))
        self.assertIsNotNone(verify_radix_proof(proof, NAME, current))
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(proof[:2] + u16(257) + proof[4:], NAME, current)

    def test_extension_mismatch_absence(self):
        keys = {NAME: bytes(32), OTHER: b'\x40' + bytes(31), b'query': b'\x80' + bytes(31)}
        key_hash = lambda name: keys[name]
        records = {NAME: make_record(), OTHER: make_record()}
        # Equal first bit produces an extension; query diverges in that prefix.
        root, proof, included = prove(records, b'query', key_hash)
        self.assertFalse(included)
        self.assertEqual(1, proof[1])
        self.assertIsNone(verify_radix_proof(proof, b'query', root, key_hash=key_hash))

    def test_depth_256_terminal_extension_is_noncanonical(self):
        # Core C++ requires an extension to leave a bit for its branch child.
        proof = bytes.fromhex(
            '01010100010001767076abe2c881d27371d9f89e4e44ae3c9129fe46181c7752ae3ef99b87dd'
            '001111111111111111111111111111111111111111111111111111111111111111')
        root = bytes.fromhex(
            'f9a7e135daff54a0902e2901ef74bc7fe3df4055ec7167fc9291873bf23986e7')
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(proof, NAME, root)

        # Exercise the same malicious twin through the complete anchored API.
        anchor = make_anchor({}, NAME)
        replace_coinbase(anchor, make_coinbase(root))
        replace_radix_proof(anchor, proof)
        with self.assertRaises(NameStateBadProof):
            verify_anchor(anchor, NAME)

    def test_truncated_continuing_extension_is_bad_proof(self):
        proof = bytes.fromhex(
            '01020200010100001111111111111111111111111111111111111111111111111111111111111111')
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(proof, NAME, bytes(32))

        anchor = make_anchor({}, NAME)
        replace_coinbase(anchor, make_coinbase(b'\x11' * 32))
        replace_radix_proof(anchor, proof)
        with self.assertRaises(NameStateBadProof):
            verify_anchor(anchor, NAME)

    def test_proof_version_terminal_tag_root_and_resource_failures(self):
        root, proof, unused = prove({NAME: make_record()}, NAME)
        cases = []
        cases.append((b'\x02' + proof[1:], root, NameStateUnsupported))
        cases.append((proof[:1] + b'\x03' + proof[2:], root, NameStateBadProof))
        cases.append((proof + b'\x00', root, NameStateBadProof))
        cases.append((proof, bytes(32), NameStateBadProof))
        cases.append((proof[:2] + b'\xff\xff' + proof[4:], root, NameStateBadProof))
        for candidate, expected_root, error in cases:
            with self.subTest(candidate=candidate[:12].hex(), error=error.__name__):
                with self.assertRaises(error):
                    verify_radix_proof(candidate, NAME, expected_root)
        with self.assertRaises(NameStateResourceLimit):
            verify_radix_proof(proof, NAME, root, max_proof_bytes=len(proof) - 1)

    def test_noncanonical_path_depth_padding_and_unary_shapes(self):
        root, proof, unused = prove({NAME: make_record()}, NAME)
        # A final extension cannot have a leaf child.
        extension_leaf = (b'\x01\x02\x01\x00\x01' + u16(1) + b'\x00' + b'\x11' * 32)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(extension_leaf, NAME, root)
        # A continuing extension must reveal a branch, not another extension.
        extension_chain = (b'\x01\x02\x02\x00\x01' + u16(1) + b'\x00' + b'\x11' * 32
                           + b'\x01' + u16(1) + b'\x00' + b'\x22' * 32)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(extension_chain, NAME, root)
        zero_sibling = b'\x01\x02\x01\x00\x00' + bytes(32) + proof[4:]
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(zero_sibling, NAME, root)
        zero_prefix = b'\x01\x02\x01\x00\x01' + u16(0) + b'\x11' * 32
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(zero_prefix, NAME, root)
        bad_padding = (b'\x01\x01\x01\x00\x01' + u16(9) + b'\x00\x01' + b'\x11' * 32)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(bad_padding, NAME, root)
        unknown_frame = b'\x01\x02\x01\x00\x02'
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(unknown_frame, NAME, root)

    def test_bucket_order_duplicate_wrong_key_and_impossible_count(self):
        record = make_record()
        key = h(NAME)
        entry = u32(len(NAME)) + NAME + record_hash(record)
        for entries in (
                entry + entry,
                u32(len(OTHER)) + OTHER + record_hash(record) + entry):
            leaf = key + u32(2) + entries
            root_candidate = h(b'NMC1LEAF' + leaf)
            candidate = b'\x01\x02\x00\x00' + leaf
            with self.subTest(candidate=candidate[:50].hex()):
                with self.assertRaises(NameStateBadProof):
                    verify_radix_proof(candidate, NAME, root_candidate)
        impossible = b'\x01\x02\x00\x00' + key + u32(0xffffffff)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(impossible, NAME, bytes(32))
        empty_leaf = b'\x01\x02\x00\x00' + key + u32(0)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(empty_leaf, NAME, bytes(32))

    def test_inclusion_absence_substitution_is_not_a_result_switch(self):
        record = make_record()
        root, inclusion, unused = prove({NAME: record}, NAME)
        body = record_body(record)
        without_preimage = inclusion[:-len(body) - 4]
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(without_preimage, NAME, root)
        root, absence, included = prove({NAME: record}, OTHER)
        self.assertFalse(included)
        with self.assertRaises(NameStateBadProof):
            verify_radix_proof(absence + u32(len(body)) + body, OTHER, root)


class TestAnchoredNameState(unittest.TestCase):

    def test_active_and_absence_tagged_results(self):
        active = make_anchor({NAME: make_record(90)}, NAME)
        result = verify_anchor(active, NAME)
        self.assertIsInstance(result, ActiveNameState)
        self.assertEqual('active', result.status)
        self.assertEqual(100, result.state_height)
        self.assertEqual(101, result.commitment_height)
        self.assertEqual(active['response']['state']['block_hash'], result.state_hash)
        self.assertEqual(active['response']['commitment']['block_hash'], result.commitment_hash)
        self.assertEqual(b'current-value', result.value)
        self.assertEqual(90, result.update_height)
        self.assertEqual(7, result.vout)
        self.assertEqual(b'\x51', result.owner_script)
        self.assertEqual(1, result.commitment_version)

        absent = make_anchor({}, NAME)
        result = verify_anchor(absent, NAME)
        self.assertIsInstance(result, AbsentNameState)
        self.assertEqual('absent', result.status)
        self.assertEqual(100, result.state_height)
        self.assertEqual(101, result.commitment_height)

    def test_unsupported_and_preactivation_are_not_absence(self):
        anchor = make_anchor({}, NAME)
        with self.assertRaises(NameStateUnsupported):
            verify_anchor(anchor, NAME, activation_height=None)
        with self.assertRaises(NameStatePreactivation):
            verify_anchor(anchor, NAME, activation_height=102)

    def test_bad_response_hash_and_parent_relation(self):
        anchor = make_anchor({NAME: make_record()}, NAME)
        bad = copy.deepcopy(anchor)
        bad['response']['state']['block_hash'] = '00' * 32
        with self.assertRaises(NameStateBadAnchor):
            verify_anchor(bad, NAME)
        bad = copy.deepcopy(anchor)
        bad['commitment_header']['prev_block_hash'] = '44' * 32
        bad['response']['commitment']['block_hash'] = hash_header(
            bad['commitment_header'])
        with self.assertRaises(NameStateBadAnchor):
            verify_anchor(bad, NAME)

    def test_bad_coinbase_txid_and_merkle_commitment(self):
        anchor = make_anchor({NAME: make_record()}, NAME)
        bad = copy.deepcopy(anchor)
        bad['commitment_header']['merkle_root'] = '00' * 32
        bad['response']['commitment']['block_hash'] = hash_header(
            bad['commitment_header'])
        with self.assertRaises(NameStateBadAnchor):
            verify_anchor(bad, NAME)
        bad = copy.deepcopy(anchor)
        raw = bytearray(bad['coinbase'])
        raw[-1] ^= 1  # Changes txid without changing the committed header root.
        bad['response']['commitment']['coinbase'] = bytes(raw).hex()
        with self.assertRaises(NameStateBadAnchor):
            verify_anchor(bad, NAME)

    def test_missing_duplicate_nonzero_malformed_and_unknown_commitment(self):
        root = h(NAME)
        cases = [
            ([(0, b'\x51')], NameStateBadAnchor),
            ([(0, commitment_script(root)), (0, commitment_script(root))],
             NameStateBadAnchor),
            ([(1, commitment_script(root))], NameStateBadAnchor),
            ([(0, commitment_script(root) + b'\x00')], NameStateBadAnchor),
            ([(0, commitment_script(root, version=2))], NameStateUnsupported),
        ]
        for outputs, error in cases:
            with self.subTest(outputs=outputs, error=error.__name__):
                anchor = make_anchor({}, NAME, coinbase_outputs=outputs)
                with self.assertRaises(error):
                    verify_anchor(anchor, NAME)

    def test_noncanonical_pushdata_lookalike_is_unrelated(self):
        records = {NAME: make_record()}
        root, unused_proof, unused = prove(records, NAME)
        noncanonical = b'\x6a\x4c\x25NMC1\x01' + root
        anchor = make_anchor(records, NAME, coinbase_outputs=[
            (0, noncanonical), (0, commitment_script(root))])
        self.assertIsInstance(verify_anchor(anchor, NAME), ActiveNameState)

    def test_full_coinbase_shape_and_strict_transaction_encoding(self):
        anchor = make_anchor({NAME: make_record()}, NAME)
        for kwargs in (
                {'previous_txid': b'\x01' + bytes(31)},
                {'previous_vout': 0},
                {'script_sig': b''},
                {'script_sig': b'\x00' * 101},
                {'input_count_encoding': b'\xfd\x01\x00'}):
            with self.subTest(kwargs=kwargs):
                bad = copy.deepcopy(anchor)
                raw = make_coinbase(bad['root'], **kwargs)
                replace_coinbase(bad, raw)
                with self.assertRaises(NameStateBadAnchor):
                    verify_anchor(bad, NAME)
        bad = copy.deepcopy(anchor)
        replace_coinbase(bad, bad['coinbase'] + b'\x00')
        with self.assertRaises(NameStateBadAnchor):
            verify_anchor(bad, NAME)

    def test_wrong_name_value_outpoint_script_and_update_height(self):
        record = make_record(90)
        anchor = make_anchor({NAME: record}, NAME)
        body = record_body(record)
        mutations = {
            'update_height': 0,
            'outpoint': 4,
            'value': 44,
            'owner_script': 44 + len(record['value']) + 4,
        }
        for label, offset in mutations.items():
            with self.subTest(field=label):
                bad = copy.deepcopy(anchor)
                proof = bytearray(bad['proof'])
                proof[-len(body) + offset] ^= 1
                replace_radix_proof(bad, bytes(proof))
                with self.assertRaises(NameStateBadProof):
                    verify_anchor(bad, NAME)
        bad = copy.deepcopy(anchor)
        proof = bytearray(bad['proof'])
        proof[44] ^= 1  # Single-leaf raw-name byte, after header/key/count/length.
        replace_radix_proof(bad, bytes(proof))
        with self.assertRaises(NameStateBadProof):
            verify_anchor(bad, NAME)

    def test_expiry_reregistration_and_hplus1_update_exclusion(self):
        # At H=100, expiration is evaluated at H+1=101: 71+30 <= 101.
        expired = make_anchor({NAME: make_record(71)}, NAME)
        with self.assertRaises(NameStateBadProof):
            verify_anchor(expired, NAME)
        reregistered = make_anchor({NAME: make_record(100)}, NAME)
        self.assertEqual(100, verify_anchor(reregistered, NAME).update_height)
        future = make_anchor({NAME: make_record(101)}, NAME)
        with self.assertRaises(NameStateBadProof):
            verify_anchor(future, NAME)

    def test_requested_name_echo_is_part_of_verification(self):
        anchor = make_anchor({NAME: make_record()}, NAME)
        with self.assertRaises(NameStateBadProof):
            verify_anchor(anchor, OTHER)


class TestActivationConfiguration(unittest.TestCase):

    def tearDown(self):
        constants.set_mainnet()

    def test_only_explicit_regtest_activation_is_available(self):
        config = type('Config', (), {'get': lambda self, key: 7})()
        constants.set_mainnet()
        self.assertIsNone(configured_name_state_activation_height(
            type('Config', (), {'get': lambda self, key: None})()))
        with self.assertRaises(NameStateUnsupported):
            configured_name_state_activation_height(config)
        constants.set_regtest()
        self.assertEqual(7, configured_name_state_activation_height(config))
        self.assertIsNone(configured_name_state_activation_height(
            type('Config', (), {'get': lambda self, key: None})()))
