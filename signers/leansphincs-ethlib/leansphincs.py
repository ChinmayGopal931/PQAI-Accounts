#!/usr/bin/env python3
"""leanSPHINCS, as EthLib specifies it at commit f0e41b61ed6349f7ae35e8a4528c7da847bf27a8.

That commit is the one EIP-8141 (lightclient/EIPs@040e94a4) pins for LEANSPHINCS_VERIFIER:
"the Cryptography/Sphincs module of the ethereum/EthLib repository at commit f0e41b61...".
EthLib's Lean module is normative; this file transcribes it, definition by definition, and
names the Lean definition each function follows. It is checked against every EthLib test vector
at that commit (test_vectors.py).

Scheme summary (EthLib README): SLH-DSA (FIPS 205) layout on Keccak-256 truncated to n = 16,
FIPS 205 32-byte ADRS, WOTS+C (w = 4, v = 64, target sum 128, BE32 counter), FORS 24 x 2^10
with T_k over the roots, three hypertree layers of heights 8, 8, 10 (bottom up), H_msg = MGF1 of
Keccak-256 over R | PK.seed | PK.root | M. Public key PK.seed | PK.root (32 B), signature 7740 B.

CLI (used by the Forge tests through vm.ffi; the seed on the command line is for tests only):
    leansphincs.py keygen <seed_hex32>               -> 0x || pk (32 bytes)
    leansphincs.py sign   <seed_hex32> <msg_hex32>   -> 0x || abi.encode(bytes32 pk, bytes sig)
    leansphincs.py verify <pk_hex32> <msg_hex32> <sig_hex>  -> true | false
Keygen and sign cache the expanded top tree under $LEANSPHINCS_CACHE (default: no cache).
"""
from __future__ import annotations

import os
import sys
from typing import List, Optional, Tuple

from Crypto.Hash import keccak as _keccak

# ---------------------------------------------------------------- Constants.lean
N = 16
ADRS_LEN = 32
MESSAGE_LEN = 32
SEED_LEN = 32
SEED_TAG = b"leanSPHINCS"
COUNTER_LEN = 4
V = 64
W_POS = 4  # CHAIN_LENGTH
TARGET_SUM = 128
TOP_HEIGHT = 10
LOWER_HEIGHT = 8
HEIGHT = TOP_HEIGHT + 2 * LOWER_HEIGHT  # 26
FORS_TREES = 24
FORS_HEIGHT = 10
MD_BYTES = (FORS_TREES * FORS_HEIGHT + 7) // 8  # 30
TREE_INDEX_BYTES = (HEIGHT - LOWER_HEIGHT + 7) // 8  # 3
LEAF_INDEX_BYTES = (LOWER_HEIGHT + 7) // 8  # 1
DIGEST_BYTES = MD_BYTES + TREE_INDEX_BYTES + LEAF_INDEX_BYTES  # 34
TREE_OPENING_SIZE = N + FORS_HEIGHT * N  # 176


def layer_sig_size(height: int) -> int:
    return COUNTER_LEN + V * N + height * N


SIG_SIZE = N + FORS_TREES * TREE_OPENING_SIZE + 2 * layer_sig_size(LOWER_HEIGHT) + layer_sig_size(TOP_HEIGHT)
assert SIG_SIZE == 7740

# Layers, counted from the bottom (Types.lean)
BOTTOM, MIDDLE, TOP = 0, 1, 2
LAYER_HEIGHT = {BOTTOM: LOWER_HEIGHT, MIDDLE: LOWER_HEIGHT, TOP: TOP_HEIGHT}
LAYER_BELOW = {BOTTOM: 0, MIDDLE: LOWER_HEIGHT, TOP: 2 * LOWER_HEIGHT}

# Address types (Address.lean)
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF, WOTS_ENC = range(8)


def H(data: bytes) -> bytes:
    """Keccak-256 with the original 0x01 padding (the EVM's KECCAK256)."""
    return _keccak.new(digest_bits=256, data=data).digest()


# ---------------------------------------------------------------- Types.lean / Address.lean
def ots_key(layer: int, idx: int) -> Tuple[int, int, int]:
    """OtsKey.ofIndex: (layer, tree, leaf)."""
    below, h = LAYER_BELOW[layer], LAYER_HEIGHT[layer]
    return (layer, idx >> (below + h), (idx >> below) % (1 << h))


def encode_adrs(layer: int, tree: int, typ: int, key_pair: int, word2: int, word3: int) -> bytes:
    return (layer % 2**32).to_bytes(4, "big") + (tree % 2**64).to_bytes(12, "big") + typ.to_bytes(4, "big") \
        + (key_pair % 2**32).to_bytes(4, "big") + (word2 % 2**32).to_bytes(4, "big") + (word3 % 2**32).to_bytes(4, "big")


def key_adrs(typ: int, key, word2: int, word3: int) -> bytes:
    layer, tree, leaf = key
    return encode_adrs(layer, tree, typ, leaf, word2, word3)


def adrs_chain(key, i, mu): return key_adrs(WOTS_HASH, key, i, mu)
def adrs_pk(key): return key_adrs(WOTS_PK, key, 0, 0)
def adrs_node(layer, tree, z, j): return encode_adrs(layer, tree, TREE, 0, z, j)
def adrs_prf(key, i): return key_adrs(WOTS_PRF, key, i, 0)
def adrs_enc(key): return key_adrs(WOTS_ENC, key, 0, 0)
def adrs_fors(idx, z, j): return key_adrs(FORS_TREE, ots_key(BOTTOM, idx), z, j)
def adrs_roots(idx): return key_adrs(FORS_ROOTS, ots_key(BOTTOM, idx), 0, 0)
def adrs_fprf(idx, j): return key_adrs(FORS_PRF, ots_key(BOTTOM, idx), 0, j)


# ---------------------------------------------------------------- TweakableHash.lean
def th(pk_seed: bytes, adrs: bytes, payload: bytes) -> bytes:
    return H(pk_seed + adrs + payload)[:N]


def make_prf(pk_seed: bytes, sk_seed: bytes):
    return lambda adrs: th(pk_seed, adrs, sk_seed)


# ---------------------------------------------------------------- Encoding.lean
def digits(d: bytes) -> List[int]:
    return [(d[i // 4] >> (6 - 2 * (i % 4))) & 3 for i in range(V)]


def codeword(d: bytes) -> Optional[List[int]]:
    x = digits(d)
    return x if sum(x) == TARGET_SUM else None


# ---------------------------------------------------------------- Ots.lean
def chain(pk_seed, key, i, start, steps, value):
    for s in range(steps):
        value = th(pk_seed, adrs_chain(key, i, start + s), value)
    return value


def ots_leaf_hash(pk_seed, key, ends: List[bytes]) -> bytes:
    return th(pk_seed, adrs_pk(key), b"".join(ends))


def ots_public_leaf(pk_seed, prf, key) -> bytes:
    ends = [chain(pk_seed, key, i, 0, W_POS - 1, prf(adrs_prf(key, i))) for i in range(V)]
    return ots_leaf_hash(pk_seed, key, ends)


def encode(pk_seed, key, msg: bytes, counter: int) -> Optional[List[int]]:
    return codeword(th(pk_seed, adrs_enc(key), msg + counter.to_bytes(COUNTER_LEN, "big")))


def ots_sign(pk_seed, prf, key, msg) -> Tuple[int, List[bytes]]:
    # The encoding input is PK.seed | ADRS | M | BE32(c): 68 bytes, one Keccak block, so the
    # search re-hashes it whole (a midstate would not help).
    prefix = pk_seed + adrs_enc(key) + msg
    for c in range(2**32):
        x = codeword(H(prefix + c.to_bytes(4, "big"))[:N])
        if x is not None:
            break
    else:
        raise RuntimeError("no admissible encoding")
    y = [chain(pk_seed, key, i, 0, x[i], prf(adrs_prf(key, i))) for i in range(V)]
    return c, y


def ots_leaf(pk_seed, key, msg, counter, y) -> Optional[bytes]:
    x = encode(pk_seed, key, msg, counter)
    if x is None:
        return None
    ends = [chain(pk_seed, key, i, x[i], W_POS - 1 - x[i], y[i]) for i in range(V)]
    return ots_leaf_hash(pk_seed, key, ends)


# ---------------------------------------------------------------- Merkle (shared) / Tree.lean
def build(hash_fn, leaves: List[bytes]) -> List[List[bytes]]:
    """All levels of a perfect tree; levels[z][j] = X_{z,j}. hash_fn(z, j, left, right)."""
    levels = [leaves]
    z = 0
    while len(levels[-1]) > 1:
        prev = levels[-1]
        z += 1
        levels.append([hash_fn(z, j, prev[2 * j], prev[2 * j + 1]) for j in range(len(prev) // 2)])
    return levels


def path_of(levels, j: int) -> List[bytes]:
    return [levels[z][(j >> z) ^ 1] for z in range(len(levels) - 1)]


def climb(hash_fn, j: int, current: bytes, siblings: List[bytes]) -> bytes:
    z = 0
    for sib in siblings:
        left, right = (current, sib) if j % 2 == 0 else (sib, current)
        z, j = z + 1, j // 2
        current = hash_fn(z, j, left, right)
    return current


def node_hash(pk_seed, layer, tree):
    return lambda z, j, l, r: th(pk_seed, adrs_node(layer, tree, z, j), l + r)


def build_tree(pk_seed, prf, layer, tree):
    leaves = [ots_public_leaf(pk_seed, prf, (layer, tree, e)) for e in range(1 << LAYER_HEIGHT[layer])]
    return build(node_hash(pk_seed, layer, tree), leaves)


# ---------------------------------------------------------------- Fors.lean
def fors_tree_index(kappa, z, j): return kappa * 2 ** (FORS_HEIGHT - z) + j


def fors_node_hash(pk_seed, idx, kappa):
    return lambda z, j, l, r: th(pk_seed, adrs_fors(idx, z, fors_tree_index(kappa, z, j)), l + r)


def fors_leaf_hash(pk_seed, idx, kappa, s, secret):
    return th(pk_seed, adrs_fors(idx, 0, fors_tree_index(kappa, 0, s)), secret)


def fors_sign(pk_seed, prf, idx, leaves) -> Tuple[List[Tuple[bytes, List[bytes]]], bytes]:
    openings, roots = [], []
    for kappa in range(FORS_TREES):
        secrets = [prf(adrs_fprf(idx, fors_tree_index(kappa, 0, s))) for s in range(1 << FORS_HEIGHT)]
        lv = [fors_leaf_hash(pk_seed, idx, kappa, s, secrets[s]) for s in range(1 << FORS_HEIGHT)]
        levels = build(fors_node_hash(pk_seed, idx, kappa), lv)
        s = leaves[kappa]
        openings.append((secrets[s], path_of(levels, s)))
        roots.append(levels[-1][0])
    return openings, th(pk_seed, adrs_roots(idx), b"".join(roots))


def fors_recover(pk_seed, idx, leaves, openings) -> bytes:
    roots = []
    for kappa in range(FORS_TREES):
        secret, path = openings[kappa]
        leaf = fors_leaf_hash(pk_seed, idx, kappa, leaves[kappa], secret)
        roots.append(climb(fors_node_hash(pk_seed, idx, kappa), leaves[kappa], leaf, path))
    return th(pk_seed, adrs_roots(idx), b"".join(roots))


# ---------------------------------------------------------------- Digest.lean
def framed_message(msg: bytes) -> bytes:
    return bytes([0, len(SEED_TAG)]) + SEED_TAG + msg


def prf_msg(sk_prf: bytes, opt_rand: bytes, msg: bytes) -> bytes:
    return H(sk_prf + opt_rand + framed_message(msg))[:N]


def h_msg(rho, pk_seed, pk_root, msg) -> bytes:
    z = rho + pk_seed + pk_root + msg
    return (H(z + (0).to_bytes(4, "big")) + H(z + (1).to_bytes(4, "big")))[:DIGEST_BYTES]


def digest_fields(d: bytes) -> Tuple[int, List[int]]:
    """(idx, FORS leaves) per digestIndex / digestLeaves."""
    md = int.from_bytes(d[:MD_BYTES], "big")  # 240 bits
    leaves = [(md >> (240 - FORS_HEIGHT * (k + 1))) & 0x3FF for k in range(FORS_TREES)]
    tree = int.from_bytes(d[MD_BYTES:MD_BYTES + TREE_INDEX_BYTES], "big") % 2 ** (HEIGHT - LOWER_HEIGHT)
    leaf = d[MD_BYTES + TREE_INDEX_BYTES] % 2 ** LOWER_HEIGHT
    return tree * 2 ** LOWER_HEIGHT + leaf, leaves


# ---------------------------------------------------------------- KeyGen.lean
def expand_key(seed: bytes) -> Tuple[bytes, bytes]:
    pk_seed = H(SEED_TAG + seed + bytes([0]))[:N]
    sk_prf = H(SEED_TAG + seed + bytes([1]))
    return pk_seed, sk_prf


def _top_tree(seed: bytes, pk_seed: bytes, prf):
    cache = os.environ.get("LEANSPHINCS_CACHE")
    path = None
    if cache:
        os.makedirs(cache, exist_ok=True)
        path = os.path.join(cache, H(b"top-tree" + seed).hex() + ".bin")
        if os.path.exists(path):
            raw = open(path, "rb").read()
            levels, off = [], 0
            for z in range(TOP_HEIGHT + 1):
                cnt = 1 << (TOP_HEIGHT - z)
                levels.append([raw[off + N * j: off + N * (j + 1)] for j in range(cnt)])
                off += N * cnt
            return levels
    levels = build_tree(pk_seed, prf, TOP, 0)
    if path:
        tmp = path + ".tmp%d" % os.getpid()
        open(tmp, "wb").write(b"".join(b"".join(l) for l in levels))
        os.replace(tmp, path)
    return levels


def key_gen(seed: bytes) -> bytes:
    if len(seed) != SEED_LEN:
        raise ValueError("seed must be 32 bytes")
    pk_seed, _ = expand_key(seed)
    top = _top_tree(seed, pk_seed, make_prf(pk_seed, seed))
    return pk_seed + top[-1][0]


# ---------------------------------------------------------------- Sign.lean
def sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != SEED_LEN or len(msg) != MESSAGE_LEN:
        raise ValueError("seed and message must be 32 bytes")
    pk_seed, sk_prf = expand_key(seed)
    prf = make_prf(pk_seed, seed)
    top = _top_tree(seed, pk_seed, prf)
    pk_root = top[-1][0]
    rho = prf_msg(sk_prf, pk_seed, msg)
    idx, leaves = digest_fields(h_msg(rho, pk_seed, pk_root, msg))
    openings, fors_pk = fors_sign(pk_seed, prf, idx, leaves)

    out = rho + b"".join(sec + b"".join(p) for sec, p in openings)
    m = fors_pk
    for layer in (BOTTOM, MIDDLE, TOP):
        key = ots_key(layer, idx)
        levels = top if layer == TOP else build_tree(pk_seed, prf, layer, key[1])
        c, y = ots_sign(pk_seed, prf, key, m)
        out += c.to_bytes(COUNTER_LEN, "big") + b"".join(y) + b"".join(path_of(levels, key[2]))
        m = levels[-1][0]
    assert len(out) == SIG_SIZE
    return out


# ---------------------------------------------------------------- Verify.lean / Serialization.lean
def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 2 * N or len(msg) != MESSAGE_LEN or len(sig) != SIG_SIZE:
        raise ValueError("bad input length")
    pk_seed, pk_root = pk[:N], pk[N:]
    rho = sig[:N]
    idx, leaves = digest_fields(h_msg(rho, pk_seed, pk_root, msg))
    off = N
    openings = []
    for _ in range(FORS_TREES):
        o = sig[off:off + TREE_OPENING_SIZE]
        openings.append((o[:N], [o[N + N * z: N + N * (z + 1)] for z in range(FORS_HEIGHT)]))
        off += TREE_OPENING_SIZE
    m = fors_recover(pk_seed, idx, leaves, openings)
    for layer in (BOTTOM, MIDDLE, TOP):
        h = LAYER_HEIGHT[layer]
        c = int.from_bytes(sig[off:off + 4], "big")
        y = [sig[off + 4 + N * i: off + 4 + N * (i + 1)] for i in range(V)]
        p = [sig[off + 4 + V * N + N * z: off + 4 + V * N + N * (z + 1)] for z in range(h)]
        off += layer_sig_size(h)
        key = ots_key(layer, idx)
        leaf = ots_leaf(pk_seed, key, m, c, y)
        if leaf is None:
            return False
        m = climb(node_hash(pk_seed, layer, key[1]), key[2], leaf, p)
    return m == pk_root


# ---------------------------------------------------------------- CLI
def _hx(s: str) -> bytes:
    return bytes.fromhex(s[2:] if s.startswith("0x") else s)


def _abi_bytes32_bytes(word: bytes, blob: bytes) -> bytes:
    pad = (-len(blob)) % 32
    return word + (64).to_bytes(32, "big") + len(blob).to_bytes(32, "big") + blob + bytes(pad)


def main(argv: List[str]) -> int:
    if len(argv) == 2 and argv[0] == "keygen":
        sys.stdout.write("0x" + key_gen(_hx(argv[1])).hex())
        return 0
    if len(argv) == 3 and argv[0] == "sign":
        seed, msg = _hx(argv[1]), _hx(argv[2])
        pk = key_gen(seed)
        sys.stdout.write("0x" + _abi_bytes32_bytes(pk, sign(seed, msg)).hex())
        return 0
    if len(argv) == 4 and argv[0] == "verify":
        sys.stdout.write("true" if verify(_hx(argv[1]), _hx(argv[2]), _hx(argv[3])) else "false")
        return 0
    sys.stderr.write(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
