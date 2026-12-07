/**
 * leanSPHINCS, the hash-based signature that EIP-8141 enshrines as LEANSPHINCS_VERIFIER, as the
 * Cryptography/Sphincs module of ethereum/EthLib specifies it at commit
 * f0e41b61ed6349f7ae35e8a4528c7da847bf27a8: the scheme that LeanSphincsVerifier.sol verifies and the
 * reference signer (signers/leansphincs-ethlib) signs. Each part names the Lean file it follows.
 *
 * It is SLH-DSA (FIPS 205) on Keccak-256 cut to 16 bytes. A message digest picks a FORS instance of 24
 * trees of height 10. A hypertree of WOTS+C keys (64 chains of 4 positions, digit sum 128) signs its
 * public key, on three layers of heights 8, 8 and 10 from the bottom.
 *
 * The secret key is a 32-byte seed, and key generation and signing rebuild everything from it (`signer`
 * keeps the top tree). The public key is PK.seed | PK.root (32 bytes) and a signature is 7,740 bytes.
 * Signing is deterministic. Never sign more than 2^30 messages with one seed: nothing here counts them.
 */
import { keccak_256 } from "@noble/hashes/sha3.js"
import { concatBytes, isBytes } from "@noble/hashes/utils.js"

export const SEED_BYTES = 32
export const PUBLIC_KEY_BYTES = 32
export const MESSAGE_BYTES = 32
/**
 * Randomizer (16) | 24 FORS openings (176 each) | bottom, middle and top layers (1156, 1156, 1188),
 * each a big-endian counter (4), 64 chain values (1024) and a path of 8, 8 or 10 nodes
 * (Serialization.lean).
 */
export const SIGNATURE_BYTES = 7740

// Parameters (Constants.lean).
const N = 16 // bytes of every hash value: PK.seed, nodes, chain values
const ADRS_BYTES = 32
const SEED_TAG = new TextEncoder().encode("leanSPHINCS")
const CHAINS = 64 // one per 2-bit digit of a 16-byte digest
const CHAIN_END = 3 // a chain has positions 0 to 3
const TARGET_SUM = 128 // the digit sum of a WOTS+C codeword
const COUNTER_BYTES = 4
const BOTTOM = 0 // layers are numbered from the bottom
const TOP = 2
const LOWER_HEIGHT = 8 // trees of the bottom and middle layers
const TOP_HEIGHT = 10 // the top layer's one tree, whose root is PK.root
const FORS_TREES = 24
const FORS_HEIGHT = 10
const FORS_OPENING_BYTES = N + FORS_HEIGHT * N // a leaf's secret and path
const MD_BYTES = 30 // the digest bytes that hold the 24 FORS leaves
const DIGEST_BYTES = MD_BYTES + 4 // then 3 bytes of bottom tree, 1 of leaf

// Address types (Address.lean): FIPS 205's, and WOTS_ENC for the encoding.
const WOTS_HASH = 0
const WOTS_PK = 1
const TREE = 2
const FORS_TREE = 3
const FORS_ROOTS = 4
const WOTS_PRF = 5
const FORS_PRF = 6
const WOTS_ENC = 7

/** A one-time key: its layer, its tree there and its leaf (Types.lean). */
type OtsKey = { layer: number; tree: number; leaf: number }

/** PRF(PK.seed, SK.seed, ADRS) as a function of the address. */
type Prf = (adrs: Uint8Array) => Uint8Array

/** The parent at height z and index j, from its two children side by side. */
type NodeHash = (z: number, j: number, children: Uint8Array) => Uint8Array

function hasLength(bytes: Uint8Array, length: number): boolean {
  return isBytes(bytes) && bytes.length === length
}

function requireLength(bytes: Uint8Array, length: number, name: string) {
  if (!hasLength(bytes, length)) throw new RangeError(`leanSPHINCS: ${name} must be ${length} bytes`)
}

function be32(value: number): Uint8Array {
  const bytes = new Uint8Array(4)
  new DataView(bytes.buffer).setUint32(0, value)
  return bytes
}

function dataView(bytes: Uint8Array): DataView {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
}

/** Compares public values, so it need not be constant time. */
function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i])
}

// Addresses and the tweakable hash (Address.lean, TweakableHash.lean).

/**
 * ADRS: layer (4 bytes) | tree (12) | type (4) | key pair (4) | word 2 (4) | word 3 (4), big-endian as
 * in FIPS 205 §4.2. Trees are numbered below 2^18, so a tree only fills the last 4 bytes of its field.
 */
function address(layer: number, tree: number, type: number, keyPair: number, word2: number, word3: number): Uint8Array {
  const adrs = new Uint8Array(ADRS_BYTES)
  const view = new DataView(adrs.buffer)
  view.setUint32(0, layer)
  view.setUint32(12, tree)
  view.setUint32(16, type)
  view.setUint32(20, keyPair)
  view.setUint32(24, word2)
  view.setUint32(28, word3)
  return adrs
}

/** An address of a one-time key or FORS instance: the leaf is the key pair. */
function keyAddress(key: OtsKey, type: number, word2 = 0, word3 = 0) {
  return address(key.layer, key.tree, type, key.leaf, word2, word3)
}

/** Reused input of `th`; the longest payload is a key's 64 chain ends. */
const thInput = new Uint8Array(N + ADRS_BYTES + CHAINS * N)

/** Th(PK.seed, ADRS, M): Keccak-256(PK.seed | ADRS | M) cut to 16 bytes. */
function th(pkSeed: Uint8Array, adrs: Uint8Array, payload: Uint8Array) {
  thInput.set(pkSeed)
  thInput.set(adrs, N)
  thInput.set(payload, N + ADRS_BYTES)
  const length = N + ADRS_BYTES + payload.length
  return keccak_256(thInput.subarray(0, length)).subarray(0, N)
}

// WOTS+C (Encoding.lean, Ots.lean).

/** A digest's 64 two-bit digits, most significant first, if they sum to 128. */
function codeword(digest: Uint8Array): number[] | undefined {
  const digits: number[] = []
  for (const byte of digest) digits.push(byte >> 6, (byte >> 4) & 3, (byte >> 2) & 3, byte & 3)
  const sum = digits.reduce((total, digit) => total + digit)
  return sum === TARGET_SUM ? digits : undefined
}

/** Enc(K, M, c): the codeword that counter c gives message M, if any. */
function encode(pkSeed: Uint8Array, key: OtsKey, message: Uint8Array, counter: number): number[] | undefined {
  const payload = concatBytes(message, be32(counter))
  return codeword(th(pkSeed, keyAddress(key, WOTS_ENC), payload))
}

/** Walks chain i of a key `steps` positions up from position `start`. */
function chain(pkSeed: Uint8Array, key: OtsKey, i: number, start: number, steps: number, value: Uint8Array): Uint8Array {
  for (let position = start; position < start + steps; position++) {
    value = th(pkSeed, keyAddress(key, WOTS_HASH, i, position), value)
  }
  return value
}

function chainStart(prf: Prf, key: OtsKey, i: number): Uint8Array {
  return prf(keyAddress(key, WOTS_PRF, i))
}

/** T_v over a key's 64 chain ends: the key's leaf in its tree. */
function otsLeafHash(pkSeed: Uint8Array, key: OtsKey, ends: Uint8Array) {
  return th(pkSeed, keyAddress(key, WOTS_PK), ends)
}

/** A key's leaf from its secrets, every chain walked to its end. */
function otsPublicLeaf(pkSeed: Uint8Array, prf: Prf, key: OtsKey) {
  const ends = new Uint8Array(CHAINS * N)
  for (let i = 0; i < CHAINS; i++) {
    const start = chainStart(prf, key, i)
    ends.set(chain(pkSeed, key, i, 0, CHAIN_END, start), i * N)
  }
  return otsLeafHash(pkSeed, key, ends)
}

/**
 * Wots.sign(K, M): the least counter whose encoding of M is a codeword, and each chain revealed at the
 * position its digit names.
 */
function otsSign(pkSeed: Uint8Array, prf: Prf, key: OtsKey, message: Uint8Array) {
  for (let counter = 0; counter < 2 ** 32; counter++) {
    const digits = encode(pkSeed, key, message, counter)
    if (digits === undefined) continue
    const chainValues = new Uint8Array(CHAINS * N)
    digits.forEach((digit, i) => {
      const start = chainStart(prf, key, i)
      chainValues.set(chain(pkSeed, key, i, 0, digit, start), i * N)
    })
    return { counter, chainValues }
  }
  throw new Error("leanSPHINCS: no counter gives a codeword")
}

/** Wots.leaf(K, M, c, y): the leaf a one-time signature leads to, if any. */
function otsLeaf(
  pkSeed: Uint8Array, key: OtsKey, message: Uint8Array, counter: number, chainValues: Uint8Array,
): Uint8Array | undefined {
  const digits = encode(pkSeed, key, message, counter)
  if (digits === undefined) return undefined
  const ends = new Uint8Array(CHAINS * N)
  digits.forEach((digit, i) => {
    const value = chainValues.subarray(i * N, (i + 1) * N)
    ends.set(chain(pkSeed, key, i, digit, CHAIN_END - digit, value), i * N)
  })
  return otsLeafHash(pkSeed, key, ends)
}

// Merkle trees (EthLib's shared Merkle/Tree.lean).

/**
 * Every node of a perfect tree, 16 bytes each, in heap order: node j at height z is node 2^(height - z)
 * + j. The root is node 1, and the children of node i are nodes 2i and 2i + 1, side by side.
 */
function buildTree(height: number, leaf: (j: number) => Uint8Array, nodeHash: NodeHash): Uint8Array {
  const width = 1 << height
  const nodes = new Uint8Array(2 * width * N)
  for (let j = 0; j < width; j++) nodes.set(leaf(j), (width + j) * N)
  for (let z = 1; z <= height; z++) {
    const first = width >> z
    for (let j = 0; j < first; j++) {
      const i = first + j
      const children = nodes.subarray(2 * i * N, (2 * i + 2) * N)
      nodes.set(nodeHash(z, j, children), i * N)
    }
  }
  return nodes
}

function treeRoot(nodes: Uint8Array): Uint8Array {
  return nodes.subarray(N, 2 * N)
}

/** The path of leaf j: the sibling of each node from the leaf up. */
function treePath(nodes: Uint8Array, height: number, j: number) {
  const path = new Uint8Array(height * N)
  for (let z = 0; z < height; z++) {
    const sibling = (((1 << height) + j) >> z) ^ 1
    path.set(nodes.subarray(sibling * N, (sibling + 1) * N), z * N)
  }
  return path
}

/** The root that a path leads to from `node`, leaf j of its tree. */
function climb(nodeHash: NodeHash, j: number, node: Uint8Array, path: Uint8Array): Uint8Array {
  for (let z = 1; z <= path.length / N; z++, j >>= 1) {
    const sibling = path.subarray((z - 1) * N, z * N)
    const children = j % 2 === 0 ? concatBytes(node, sibling) : concatBytes(sibling, node)
    node = nodeHash(z, j >> 1, children)
  }
  return node
}

// The hypertree (Types.lean, Tree.lean).

function layerHeight(layer: number): number {
  return layer === TOP ? TOP_HEIGHT : LOWER_HEIGHT
}

/** K_l(idx): the key of a layer on the way from bottom leaf idx up. */
function otsKey(layer: number, idx: number): OtsKey {
  const below = layer * LOWER_HEIGHT // index bits of the layers under it
  const height = layerHeight(layer)
  return { layer, tree: idx >>> (below + height), leaf: (idx >>> below) & ((1 << height) - 1) }
}

function layerNodeHash(pkSeed: Uint8Array, layer: number, tree: number): NodeHash {
  return (z, j, children) => th(pkSeed, address(layer, tree, TREE, 0, z, j), children)
}

/** Every node of tree `tree` of a layer, its leaves the one-time keys. */
function buildLayerTree(pkSeed: Uint8Array, prf: Prf, layer: number, tree: number): Uint8Array {
  return buildTree(
    layerHeight(layer),
    (leaf) => otsPublicLeaf(pkSeed, prf, { layer, tree, leaf }),
    layerNodeHash(pkSeed, layer, tree),
  )
}

// FORS (Fors.lean). Instance idx has the addresses of the bottom key K_0(idx).

/** Node j at height z of tree kappa, counted across the 24 trees. */
function forsTreeIndex(kappa: number, z: number, j: number): number {
  return kappa * 2 ** (FORS_HEIGHT - z) + j
}

function forsSecret(prf: Prf, key: OtsKey, kappa: number, s: number) {
  return prf(keyAddress(key, FORS_PRF, 0, forsTreeIndex(kappa, 0, s)))
}

function forsLeafHash(pkSeed: Uint8Array, key: OtsKey, kappa: number, s: number, secret: Uint8Array): Uint8Array {
  const adrs = keyAddress(key, FORS_TREE, 0, forsTreeIndex(kappa, 0, s))
  return th(pkSeed, adrs, secret)
}

function forsNodeHash(pkSeed: Uint8Array, key: OtsKey, kappa: number): NodeHash {
  return (z, j, children) => {
    const adrs = keyAddress(key, FORS_TREE, z, forsTreeIndex(kappa, z, j))
    return th(pkSeed, adrs, children)
  }
}

/** T_k over the 24 roots, tree 0 first: the FORS public key. */
function forsPublicKey(pkSeed: Uint8Array, key: OtsKey, roots: Uint8Array[]) {
  return th(pkSeed, keyAddress(key, FORS_ROOTS), concatBytes(...roots))
}

/** Fors.sign: each tree's opening at its leaf, and the FORS public key. */
function forsSign(pkSeed: Uint8Array, prf: Prf, key: OtsKey, leaves: number[]) {
  const openings: Uint8Array[] = []
  const roots: Uint8Array[] = []
  leaves.forEach((s, kappa) => {
    const secret = (j: number) => forsSecret(prf, key, kappa, j)
    const tree = buildTree(
      FORS_HEIGHT,
      (j) => forsLeafHash(pkSeed, key, kappa, j, secret(j)),
      forsNodeHash(pkSeed, key, kappa),
    )
    openings.push(secret(s), treePath(tree, FORS_HEIGHT, s))
    roots.push(treeRoot(tree))
  })
  return { openings: concatBytes(...openings), publicKey: forsPublicKey(pkSeed, key, roots) }
}

/** Fors.recover: the FORS public key that the openings lead to. */
function forsRecover(pkSeed: Uint8Array, key: OtsKey, leaves: number[], openings: Uint8Array): Uint8Array {
  const roots = leaves.map((s, kappa) => {
    const start = kappa * FORS_OPENING_BYTES
    const secret = openings.subarray(start, start + N)
    const path = openings.subarray(start + N, start + FORS_OPENING_BYTES)
    const leaf = forsLeafHash(pkSeed, key, kappa, s, secret)
    return climb(forsNodeHash(pkSeed, key, kappa), s, leaf, path)
  })
  return forsPublicKey(pkSeed, key, roots)
}

// The message digest (Digest.lean).

/**
 * R = PRF_msg(SK.prf, PK.seed, M'), with M' = 0x00 | 11 | "leanSPHINCS" | M, the message as pure SLH-DSA
 * frames it.
 */
function prfMsg(skPrf: Uint8Array, pkSeed: Uint8Array, message: Uint8Array) {
  const header = Uint8Array.of(0, SEED_TAG.length)
  const input = concatBytes(skPrf, pkSeed, header, SEED_TAG, message)
  return keccak_256(input).subarray(0, N)
}

/** H_msg: MGF1 of Keccak-256 over R | PK.seed | PK.root | M, 34 bytes. */
function hMsg(randomizer: Uint8Array, pkSeed: Uint8Array, pkRoot: Uint8Array, message: Uint8Array): Uint8Array {
  const z = concatBytes(randomizer, pkSeed, pkRoot, message)
  const call = (i: number) => keccak_256(concatBytes(z, be32(i)))
  return concatBytes(call(0), call(1)).subarray(0, DIGEST_BYTES)
}

/**
 * The digest's fields, all big-endian: the leaf of each FORS tree, 10 bits each from the top of the
 * first 30 bytes, and idx, the bottom leaf whose FORS instance signs: 18 bits of bottom tree, then 8 of
 * leaf.
 */
function digestFields(digest: Uint8Array) {
  const view = dataView(digest)
  const leaves: number[] = []
  for (let kappa = 0; kappa < FORS_TREES; kappa++) {
    const bit = kappa * FORS_HEIGHT // the leaf's first bit
    const word = view.getUint32(bit >> 3) // 4 bytes that hold the 10 bits
    leaves.push((word >>> (32 - FORS_HEIGHT - (bit & 7))) & 0x3ff)
  }
  const tree = (view.getUint32(MD_BYTES) >>> 8) & 0x3ffff // 18 of 24 bits
  const leaf = view.getUint8(MD_BYTES + 3)
  return { idx: tree * 2 ** LOWER_HEIGHT + leaf, leaves }
}

// Key generation, signing and verification (KeyGen.lean, Sign.lean, Verify.lean, Serialization.lean).

/**
 * What SK.seed expands to: PK.seed and SK.prf, its hashes under domains 0 and 1, the PRF of every
 * secret, and the top tree, whose root is PK.root.
 */
function expandSeed(seed: Uint8Array) {
  const input = concatBytes(SEED_TAG, seed, Uint8Array.of(0))
  const pkSeed = keccak_256(input).subarray(0, N)
  input[input.length - 1] = 1
  const skPrf = keccak_256(input)
  const prf: Prf = (adrs) => th(pkSeed, adrs, seed)
  return { pkSeed, skPrf, prf, top: buildLayerTree(pkSeed, prf, TOP, 0) }
}

/**
 * The public key PK.seed | PK.root of a 32-byte seed. Builds the top tree, of about 264,000 Keccak-256
 * calls. Throws a RangeError for any other length.
 */
export function keyGen(seed: Uint8Array): Uint8Array {
  requireLength(seed, SEED_BYTES, "seed")
  const { pkSeed, top } = expandSeed(seed)
  return concatBytes(pkSeed, treeRoot(top))
}

/**
 * Signs a 32-byte message with the key of a 32-byte seed, deterministically. Throws a RangeError for
 * inputs of other lengths. Never sign more than 2^30 messages with one seed.
 */
export function sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  requireLength(seed, SEED_BYTES, "seed")
  requireLength(message, MESSAGE_BYTES, "message")
  return signWith(expandSeed(seed), message)
}

/** A key that signs, its top tree built once (see `signer`). */
export interface Signer {
  publicKey: Uint8Array
  sign: (message: Uint8Array) => Uint8Array
}

/**
 * A signer for one seed, which it copies. It builds the key's top tree once: that tree is about half of
 * what `sign` computes, so each signature takes about half as long. The signatures are the same.
 */
export function signer(seed: Uint8Array): Signer {
  requireLength(seed, SEED_BYTES, "seed")
  const key = expandSeed(seed.slice())
  return {
    publicKey: concatBytes(key.pkSeed, treeRoot(key.top)),
    sign: (message) => {
      requireLength(message, MESSAGE_BYTES, "message")
      return signWith(key, message)
    },
  }
}

function signWith(key: ReturnType<typeof expandSeed>, message: Uint8Array): Uint8Array {
  const { pkSeed, skPrf, prf, top } = key
  const randomizer = prfMsg(skPrf, pkSeed, message)
  const digest = hMsg(randomizer, pkSeed, treeRoot(top), message)
  const { idx, leaves } = digestFields(digest)
  const fors = forsSign(pkSeed, prf, otsKey(BOTTOM, idx), leaves)
  const parts = [randomizer, fors.openings]
  let signed = fors.publicKey
  for (let layer = BOTTOM; layer <= TOP; layer++) {
    const key = otsKey(layer, idx)
    const tree = layer === TOP ? top : buildLayerTree(pkSeed, prf, layer, key.tree)
    const { counter, chainValues } = otsSign(pkSeed, prf, key, signed)
    const path = treePath(tree, layerHeight(layer), key.leaf)
    parts.push(be32(counter), chainValues, path)
    signed = treeRoot(tree)
  }
  const signature = concatBytes(...parts)
  // Against faults: a signature that does not verify can show a one-time key signing a second value.
  if (!verify(concatBytes(pkSeed, treeRoot(top)), message, signature)) {
    throw new Error("leanSPHINCS: the signature does not verify")
  }
  return signature
}

/**
 * Whether `signature` signs `message` under `publicKey`. Inputs of any other length, which EthLib
 * rejects, give false: it never throws.
 */
export function verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (
    !hasLength(publicKey, PUBLIC_KEY_BYTES) ||
    !hasLength(message, MESSAGE_BYTES) ||
    !hasLength(signature, SIGNATURE_BYTES)
  ) {
    return false
  }
  let offset = 0
  const next = (length: number) => {
    offset += length
    return signature.subarray(offset - length, offset)
  }
  const pkSeed = publicKey.subarray(0, N)
  const pkRoot = publicKey.subarray(N)
  const randomizer = next(N)
  const digest = hMsg(randomizer, pkSeed, pkRoot, message)
  const { idx, leaves } = digestFields(digest)
  const openings = next(FORS_TREES * FORS_OPENING_BYTES)
  let signed = forsRecover(pkSeed, otsKey(BOTTOM, idx), leaves, openings)
  for (let layer = BOTTOM; layer <= TOP; layer++) {
    const key = otsKey(layer, idx)
    const counter = dataView(next(COUNTER_BYTES)).getUint32(0)
    const leaf = otsLeaf(pkSeed, key, signed, counter, next(CHAINS * N))
    if (leaf === undefined) return false
    const nodeHash = layerNodeHash(pkSeed, layer, key.tree)
    signed = climb(nodeHash, key.leaf, leaf, next(layerHeight(layer) * N))
  }
  return equalBytes(signed, pkRoot)
}
