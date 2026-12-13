"""Independent spec-model helpers for NMC1 client tests.

This deliberately builds from a sorted complete map and uses hashlib directly,
rather than importing the production verifier's hashing or tree code.
"""

import copy
import hashlib

from electrum.blockchain import hash_header
from electrum.name_state_spv import NameStateProof


def h(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def u16(value):
    return value.to_bytes(2, 'little')


def u32(value):
    return value.to_bytes(4, 'little')


def compact_size(value):
    if value < 253:
        return bytes((value,))
    if value <= 0xffff:
        return b'\xfd' + value.to_bytes(2, 'little')
    if value <= 0xffffffff:
        return b'\xfe' + value.to_bytes(4, 'little')
    return b'\xff' + value.to_bytes(8, 'little')


def bit(key, depth):
    return (key[depth // 8] >> (7 - depth % 8)) & 1


def pack(values):
    result = bytearray((len(values) + 7) // 8)
    for index, value in enumerate(values):
        if value:
            result[index // 8] |= 0x80 >> (index % 8)
    return bytes(result)


def make_record(update_height=90, *, txid_raw=None, vout=7,
                value=b'current-value', owner_script=b'\x51'):
    if txid_raw is None:
        txid_raw = bytes(range(32))
    return {
        'update_height': update_height,
        'txid_raw': txid_raw,
        'vout': vout,
        'value': value,
        'owner_script': owner_script,
    }


def record_body(record):
    return (u32(record['update_height']) + record['txid_raw']
            + u32(record['vout']) + u32(len(record['value'])) + record['value']
            + u32(len(record['owner_script'])) + record['owner_script'])


def record_hash(record):
    return h(b'NMC1RCRD' + record_body(record))


def leaf_preimage(key, entries):
    entries = sorted(entries, key=lambda entry: entry[0])
    return key + u32(len(entries)) + b''.join(
        u32(len(name)) + name + record_hash(record) for name, record in entries)


def build_tree(records, key_hash=h, depth=0):
    groups = {}
    for name, record in records.items():
        groups.setdefault(key_hash(name), []).append((name, record))
    if not groups:
        return None
    leaves = []
    for key, entries in groups.items():
        entries.sort(key=lambda entry: entry[0])
        assert len({name for name, unused in entries}) == len(entries)
        leaf = leaf_preimage(key, entries)
        leaves.append(('leaf', h(b'NMC1LEAF' + leaf), key, entries))
    leaves.sort(key=lambda node: tuple(bit(node[2], i) for i in range(256)))

    def build(items, at_depth):
        if len(items) == 1:
            return items[0]
        first_key, last_key = items[0][2], items[-1][2]
        split = at_depth
        while bit(first_key, split) == bit(last_key, split):
            split += 1
        midpoint = next(i for i, node in enumerate(items)
                        if bit(node[2], split) != bit(first_key, split))
        left = build(items[:midpoint], split + 1)
        right = build(items[midpoint:], split + 1)
        branch_hash = h(b'NMC1BRCH' + left[1] + right[1])
        branch = ('branch', branch_hash, left, right)
        if split == at_depth:
            return branch
        prefix = [bit(first_key, i) for i in range(at_depth, split)]
        extension_hash = h(
            b'NMC1EXTN' + u16(len(prefix)) + pack(prefix) + branch_hash)
        return ('extension', extension_hash, prefix, branch)

    return build(leaves, depth)


def prove(records, name, key_hash=h):
    tree = build_tree(records, key_hash)
    root = bytes(32) if tree is None else tree[1]
    if tree is None:
        return root, bytes((1, 0)) + u16(0), False
    query = key_hash(name)
    node = tree
    depth = 0
    terminal = 2
    frames = []
    while node[0] != 'leaf':
        if node[0] == 'branch':
            left, right = node[2], node[3]
            selected, sibling = (right, left) if bit(query, depth) else (left, right)
            frames.append((0, 1, sibling[1]))
            depth += 1
            node = selected
        else:
            prefix, branch = node[2], node[3]
            frames.append((1, len(prefix), (prefix, branch[1])))
            if any(bit(query, depth + i) != value
                   for i, value in enumerate(prefix)):
                terminal = 1
                node = None
                break
            depth += len(prefix)
            node = branch
    encoded = bytearray((1, terminal)) + bytearray(u16(len(frames)))
    for tag, unused, payload in frames:
        encoded.append(tag)
        if tag == 0:
            encoded += payload
        else:
            prefix, child_hash = payload
            encoded += u16(len(prefix)) + pack(prefix) + child_hash
    included = False
    if terminal == 2:
        key, entries = node[2], node[3]
        encoded += leaf_preimage(key, entries)
        if key == query:
            for entry_name, record in entries:
                if entry_name == name:
                    body = record_body(record)
                    encoded += u32(len(body)) + body
                    included = True
                    break
    return root, bytes(encoded), included


def commitment_script(root, version=1):
    return b'\x6a\x25NMC1' + bytes((version,)) + root


def make_coinbase(root, *, outputs=None, script_sig=b'\x02\x00',
                  previous_txid=bytes(32), previous_vout=0xffffffff,
                  input_count_encoding=None, segwit=False):
    if outputs is None:
        outputs = [(0, commitment_script(root))]
    raw = bytearray((2).to_bytes(4, 'little', signed=True))
    if segwit:
        raw += b'\x00\x01'
    raw += input_count_encoding or b'\x01'
    raw += previous_txid + previous_vout.to_bytes(4, 'little')
    raw += compact_size(len(script_sig)) + script_sig + b'\xff\xff\xff\xff'
    raw += compact_size(len(outputs))
    for value, script in outputs:
        raw += value.to_bytes(8, 'little', signed=True)
        raw += compact_size(len(script)) + script
    if segwit:
        raw += b'\x01\x20' + bytes(32)
    raw += bytes(4)
    return bytes(raw)


def make_header(height, prev_hash, merkle_root, *, nonce=0):
    return {
        'version': 4,
        'prev_block_hash': prev_hash,
        'merkle_root': merkle_root,
        'timestamp': 1_700_000_000 + height,
        'bits': 0x1d00ffff,
        'nonce': nonce,
        'block_height': height,
    }


def make_anchor(records, name, *, state_height=100, key_hash=h,
                coinbase_outputs=None, merkle_branch=()):
    root, radix_proof, included = prove(records, name, key_hash)
    coinbase = make_coinbase(root, outputs=coinbase_outputs)
    txid = h(coinbase)[::-1].hex()
    state_header = make_header(state_height, '22' * 32, '33' * 32)
    state_hash = hash_header(state_header)
    commitment_header = make_header(
        state_height + 1, state_hash, txid, nonce=state_height + 1)
    commitment_hash = hash_header(commitment_header)
    response = {
        'version': 1,
        'name_hex': name.hex(),
        'state': {'height': state_height, 'block_hash': state_hash},
        'commitment': {
            'height': state_height + 1,
            'block_hash': commitment_hash,
            'coinbase': coinbase.hex(),
            'tx_merkle': {'merkle': list(merkle_branch), 'pos': 0},
        },
        'proof': {'format': 'nmc-radix-v1', 'bytes': radix_proof.hex()},
    }
    return {
        'response': response,
        'state_header': state_header,
        'commitment_header': commitment_header,
        'root': root,
        'proof': radix_proof,
        'included': included,
        'coinbase': coinbase,
    }


def as_proof_object(response):
    return NameStateProof(
        name=bytes.fromhex(response['name_hex']),
        state_height=response['state']['height'],
        state_hash=response['state']['block_hash'],
        commitment_height=response['commitment']['height'],
        commitment_hash=response['commitment']['block_hash'],
        coinbase=bytes.fromhex(response['commitment']['coinbase']),
        merkle_branch=tuple(response['commitment']['tx_merkle']['merkle']),
        proof=bytes.fromhex(response['proof']['bytes']),
    )


def verify_anchor(anchor, name, *, activation_height=1, expiration_depth=30,
                  key_hash=h):
    from electrum.name_state_spv import verify_name_state_proof
    return verify_name_state_proof(
        as_proof_object(anchor['response']), name,
        state_header=anchor['state_header'],
        commitment_header=anchor['commitment_header'],
        activation_height=activation_height,
        expiration_depth=expiration_depth,
        key_hash=key_hash)


def cloned(anchor):
    return copy.deepcopy(anchor)
