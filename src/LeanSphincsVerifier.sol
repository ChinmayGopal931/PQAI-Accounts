// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

/**
 * @title leanSPHINCS verification in EVM code
 * @notice leanSPHINCS as EthLib specifies it at commit f0e41b61ed6349f7ae35e8a4528c7da847bf27a8
 *         (EthLib/Cryptography/Sphincs/Verify.lean), the commit EIP-8141 pins for its
 *         LEANSPHINCS_VERIFIER. Public key `PK.seed || PK.root` (32 bytes), message 32 bytes,
 *         signature 7740 bytes. Stateless and pure: every account shares one deployment.
 *
 *         Transcribed from the Lean definitions; the reference port signers/leansphincs-ethlib
 *         passes all EthLib test vectors at that commit, and test/LeanSphincsVerifier.t.sol runs
 *         this contract on the same vectors plus fresh signatures from that port.
 *
 *  Hash: Th(PK.seed, ADRS, M) = Keccak-256(PK.seed | ADRS | M)[0:16], ADRS the FIPS 205 32-byte
 *  address layer(4) | tree(12) | type(4) | keyPair(4) | word2(4) | word3(4), all big-endian.
 *  As a 256-bit word: layer << 224 | tree << 128 | type << 96 | keyPair << 64 | w2 << 32 | w3.
 *
 *  Memory (relative to a base B at the free memory pointer, used as scratch and never
 *  allocated): two hash windows, each `PK.seed` (16) | ADRS (32) | payload.
 *    W1 = B          small hashes: payload of 16 or 32 bytes at B + 0x30
 *    W2 = B + 0x60   wide hashes: H_msg (84 B), T_k over 24 roots (432 B), T_v over 64 chain
 *                    ends (1072 B); payload at W2 + 0x30
 *  A 16-byte value always arrives in the high half of a 32-byte word (a calldataload or a
 *  masked hash) and is stored with one mstore; the next store, or the hash length, drops the
 *  spill into the following 16 bytes.
 *
 *  Signature (calldata, from `sig`): R (16) | 24 FORS openings of secret (16) + 10 path nodes
 *  (176 each, from 16) | bottom layer at 4240 | middle at 5396 | top at 6552. A layer is
 *  BE32 counter | 64 chain values | path (8, 8 or 10 nodes), from the leaf up.
 */
abstract contract LeanSphincsVerification {
    uint256 internal constant SIG_LEN = 7740;

    /// @dev True iff `sig` (7740 bytes of calldata at `sig`) signs `message` under `pk`.
    ///      The caller checks the length.
    function _leanSphincsVerify(bytes32 pk, bytes32 message, uint256 sig) internal pure returns (bool valid) {
        assembly ("memory-safe") {
            let NMASK := not(0xffffffffffffffffffffffffffffffff) // high 128 bits
            let B := mload(0x40)
            let W2 := add(B, 0x60)
            let seed := and(pk, NMASK)
            let root := shl(128, pk)

            // ---- H_msg (Digest.lean): MGF1 over Z = R | PK.seed | PK.root | M, two calls.
            mstore(W2, calldataload(sig))          // R; the next store overwrites its spill
            mstore(add(W2, 0x10), seed)
            mstore(add(W2, 0x20), root)
            mstore(add(W2, 0x30), message)
            mstore(add(W2, 0x50), 0)                // BE32(0)
            let d0 := keccak256(W2, 84)
            mstore(add(W2, 0x50), shl(224, 1))      // BE32(1)
            let d1 := keccak256(W2, 84)
            mstore(W2, seed)                        // both windows start with PK.seed
            mstore(B, seed)

            // idx = (bytes 30..32 mod 2^18) << 8 | byte 33. The 24 FORS leaves are the top
            // 240 bits of d0, 10 bits each, most significant first.
            let idx := or(shl(8, and(or(shl(8, and(d0, 0xffff)), byte(0, d1)), 0x3ffff)), byte(1, d1))

            // Small-hash window W1 = B: ADRS word at B + 0x10, payload at B + 0x30.
            let A := add(B, 0x10)
            let P := add(B, 0x30)

            // ---- FORS (Fors.lean): instance at the bottom key, layer 0, tree idx >> 8,
            // key pair idx & 0xff. ADRS types FORS_TREE (3) and FORS_ROOTS (4).
            let forsHi := or(shl(128, shr(8, idx)), shl(64, and(idx, 0xff)))
            let forsTreeAdrs := or(forsHi, shl(96, 3))
            let ptr := add(sig, 16)
            let rootsOut := add(W2, 0x30)
            for { let k := 0 } lt(k, 24) { k := add(k, 1) } {
                let s := and(shr(sub(246, mul(10, k)), d0), 0x3ff)
                // leaf: height 0, tree index k * 2^10 + s; payload the secret
                mstore(A, or(forsTreeAdrs, add(shl(10, k), s)))
                calldatacopy(P, ptr, 16)
                let cur := and(keccak256(B, 0x40), NMASK)
                // climb (unrolled): node at height z has tree index (k 2^10 + s) >> z. The node
                // we hold goes left (P) when bit z - 1 of s is 0, else right (P + 16); the
                // sibling, path node z - 1 at ptr + 16z, fills the other half.
                let ks := add(shl(10, k), s)
                { let o := and(shl(4, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x100000000), shr(1, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 16), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shl(3, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x200000000), shr(2, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 32), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shl(2, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x300000000), shr(3, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 48), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shl(1, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x400000000), shr(4, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 64), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(ks, 16) mstore(A, or(or(forsTreeAdrs, 0x500000000), shr(5, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 80), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shr(1, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x600000000), shr(6, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 96), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shr(2, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x700000000), shr(7, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 112), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shr(3, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x800000000), shr(8, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 128), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shr(4, ks), 16) mstore(A, or(or(forsTreeAdrs, 0x900000000), shr(9, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 144), 16) cur := and(keccak256(B, 0x50), NMASK) }
                { let o := and(shr(5, ks), 16) mstore(A, or(or(forsTreeAdrs, 0xa00000000), shr(10, ks))) mstore(add(P, o), cur) calldatacopy(sub(add(P, 16), o), add(ptr, 160), 16) cur := and(keccak256(B, 0x50), NMASK) }
                mstore(add(rootsOut, shl(4, k)), cur)
                ptr := add(ptr, 176)
            }
            mstore(add(W2, 0x10), or(forsHi, shl(96, 4)))
            let m := and(keccak256(W2, 432), NMASK) // T_k over the 24 roots

            // ---- The three layers (Verify.lean layerRoot), bottom up.
            valid := 1
            let off := add(sig, 4240)
            for { let l := 0 } lt(l, 3) { l := add(l, 1) } {
                // heights 8, 8, 10; index bits below: 0, 8, 16
                let h := add(8, shl(1, eq(l, 2)))
                let below := shl(3, l)
                let tree := shr(add(below, h), idx)
                let leaf := and(shr(below, idx), sub(shl(h, 1), 1))
                let keyHi := or(or(shl(224, l), shl(128, tree)), shl(64, leaf))

                // Encoding: Th(ADRS_enc, M | BE32(c)), 68 bytes; a codeword iff its 64 2-bit
                // digits (the top 128 bits, most significant first) sum to 128.
                mstore(A, or(keyHi, shl(96, 7)))
                mstore(P, m)
                calldatacopy(add(P, 16), off, 4)
                let d := shr(128, keccak256(B, 68))
                {
                    // digit sum, SWAR: pairs of digits, then bytes, then all bytes
                    let t := add(and(d, 0x33333333333333333333333333333333),
                                 and(shr(2, d), 0x33333333333333333333333333333333))
                    t := add(and(t, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f), and(shr(4, t), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f))
                    t := shr(120, and(mul(t, 0x01010101010101010101010101010101), shl(120, 0xff)))
                    if iszero(eq(t, 128)) { valid := 0 break }
                }

                // Chains (unrolled): chain i starts at its revealed value, at position x_i (digit i
                // of d, most significant first), and steps up to 3; the step leaving position mu
                // hashes under (WOTS_HASH, keyPair, i, mu). The ends go to W2's payload for T_v.
                let y := add(off, 4)
                let ends := add(W2, 0x30)
                let CHAINB := add(B, 0x2b)
                let STEPB := add(B, 0x2f)
                // ADRS = (WOTS_HASH, keyPair, chain, step): keyHi once, then only its chain and step bytes
                mstore(A, keyHi)
                { let mu := and(shr(126, d), 3) calldatacopy(P, add(y, 0), 16) mstore8(CHAINB, 0) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 0), mload(P)) }
                { let mu := and(shr(124, d), 3) calldatacopy(P, add(y, 16), 16) mstore8(CHAINB, 1) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 16), mload(P)) }
                { let mu := and(shr(122, d), 3) calldatacopy(P, add(y, 32), 16) mstore8(CHAINB, 2) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 32), mload(P)) }
                { let mu := and(shr(120, d), 3) calldatacopy(P, add(y, 48), 16) mstore8(CHAINB, 3) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 48), mload(P)) }
                { let mu := and(shr(118, d), 3) calldatacopy(P, add(y, 64), 16) mstore8(CHAINB, 4) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 64), mload(P)) }
                { let mu := and(shr(116, d), 3) calldatacopy(P, add(y, 80), 16) mstore8(CHAINB, 5) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 80), mload(P)) }
                { let mu := and(shr(114, d), 3) calldatacopy(P, add(y, 96), 16) mstore8(CHAINB, 6) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 96), mload(P)) }
                { let mu := and(shr(112, d), 3) calldatacopy(P, add(y, 112), 16) mstore8(CHAINB, 7) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 112), mload(P)) }
                { let mu := and(shr(110, d), 3) calldatacopy(P, add(y, 128), 16) mstore8(CHAINB, 8) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 128), mload(P)) }
                { let mu := and(shr(108, d), 3) calldatacopy(P, add(y, 144), 16) mstore8(CHAINB, 9) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 144), mload(P)) }
                { let mu := and(shr(106, d), 3) calldatacopy(P, add(y, 160), 16) mstore8(CHAINB, 10) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 160), mload(P)) }
                { let mu := and(shr(104, d), 3) calldatacopy(P, add(y, 176), 16) mstore8(CHAINB, 11) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 176), mload(P)) }
                { let mu := and(shr(102, d), 3) calldatacopy(P, add(y, 192), 16) mstore8(CHAINB, 12) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 192), mload(P)) }
                { let mu := and(shr(100, d), 3) calldatacopy(P, add(y, 208), 16) mstore8(CHAINB, 13) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 208), mload(P)) }
                { let mu := and(shr(98, d), 3) calldatacopy(P, add(y, 224), 16) mstore8(CHAINB, 14) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 224), mload(P)) }
                { let mu := and(shr(96, d), 3) calldatacopy(P, add(y, 240), 16) mstore8(CHAINB, 15) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 240), mload(P)) }
                { let mu := and(shr(94, d), 3) calldatacopy(P, add(y, 256), 16) mstore8(CHAINB, 16) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 256), mload(P)) }
                { let mu := and(shr(92, d), 3) calldatacopy(P, add(y, 272), 16) mstore8(CHAINB, 17) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 272), mload(P)) }
                { let mu := and(shr(90, d), 3) calldatacopy(P, add(y, 288), 16) mstore8(CHAINB, 18) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 288), mload(P)) }
                { let mu := and(shr(88, d), 3) calldatacopy(P, add(y, 304), 16) mstore8(CHAINB, 19) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 304), mload(P)) }
                { let mu := and(shr(86, d), 3) calldatacopy(P, add(y, 320), 16) mstore8(CHAINB, 20) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 320), mload(P)) }
                { let mu := and(shr(84, d), 3) calldatacopy(P, add(y, 336), 16) mstore8(CHAINB, 21) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 336), mload(P)) }
                { let mu := and(shr(82, d), 3) calldatacopy(P, add(y, 352), 16) mstore8(CHAINB, 22) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 352), mload(P)) }
                { let mu := and(shr(80, d), 3) calldatacopy(P, add(y, 368), 16) mstore8(CHAINB, 23) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 368), mload(P)) }
                { let mu := and(shr(78, d), 3) calldatacopy(P, add(y, 384), 16) mstore8(CHAINB, 24) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 384), mload(P)) }
                { let mu := and(shr(76, d), 3) calldatacopy(P, add(y, 400), 16) mstore8(CHAINB, 25) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 400), mload(P)) }
                { let mu := and(shr(74, d), 3) calldatacopy(P, add(y, 416), 16) mstore8(CHAINB, 26) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 416), mload(P)) }
                { let mu := and(shr(72, d), 3) calldatacopy(P, add(y, 432), 16) mstore8(CHAINB, 27) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 432), mload(P)) }
                { let mu := and(shr(70, d), 3) calldatacopy(P, add(y, 448), 16) mstore8(CHAINB, 28) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 448), mload(P)) }
                { let mu := and(shr(68, d), 3) calldatacopy(P, add(y, 464), 16) mstore8(CHAINB, 29) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 464), mload(P)) }
                { let mu := and(shr(66, d), 3) calldatacopy(P, add(y, 480), 16) mstore8(CHAINB, 30) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 480), mload(P)) }
                { let mu := and(shr(64, d), 3) calldatacopy(P, add(y, 496), 16) mstore8(CHAINB, 31) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 496), mload(P)) }
                { let mu := and(shr(62, d), 3) calldatacopy(P, add(y, 512), 16) mstore8(CHAINB, 32) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 512), mload(P)) }
                { let mu := and(shr(60, d), 3) calldatacopy(P, add(y, 528), 16) mstore8(CHAINB, 33) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 528), mload(P)) }
                { let mu := and(shr(58, d), 3) calldatacopy(P, add(y, 544), 16) mstore8(CHAINB, 34) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 544), mload(P)) }
                { let mu := and(shr(56, d), 3) calldatacopy(P, add(y, 560), 16) mstore8(CHAINB, 35) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 560), mload(P)) }
                { let mu := and(shr(54, d), 3) calldatacopy(P, add(y, 576), 16) mstore8(CHAINB, 36) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 576), mload(P)) }
                { let mu := and(shr(52, d), 3) calldatacopy(P, add(y, 592), 16) mstore8(CHAINB, 37) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 592), mload(P)) }
                { let mu := and(shr(50, d), 3) calldatacopy(P, add(y, 608), 16) mstore8(CHAINB, 38) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 608), mload(P)) }
                { let mu := and(shr(48, d), 3) calldatacopy(P, add(y, 624), 16) mstore8(CHAINB, 39) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 624), mload(P)) }
                { let mu := and(shr(46, d), 3) calldatacopy(P, add(y, 640), 16) mstore8(CHAINB, 40) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 640), mload(P)) }
                { let mu := and(shr(44, d), 3) calldatacopy(P, add(y, 656), 16) mstore8(CHAINB, 41) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 656), mload(P)) }
                { let mu := and(shr(42, d), 3) calldatacopy(P, add(y, 672), 16) mstore8(CHAINB, 42) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 672), mload(P)) }
                { let mu := and(shr(40, d), 3) calldatacopy(P, add(y, 688), 16) mstore8(CHAINB, 43) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 688), mload(P)) }
                { let mu := and(shr(38, d), 3) calldatacopy(P, add(y, 704), 16) mstore8(CHAINB, 44) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 704), mload(P)) }
                { let mu := and(shr(36, d), 3) calldatacopy(P, add(y, 720), 16) mstore8(CHAINB, 45) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 720), mload(P)) }
                { let mu := and(shr(34, d), 3) calldatacopy(P, add(y, 736), 16) mstore8(CHAINB, 46) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 736), mload(P)) }
                { let mu := and(shr(32, d), 3) calldatacopy(P, add(y, 752), 16) mstore8(CHAINB, 47) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 752), mload(P)) }
                { let mu := and(shr(30, d), 3) calldatacopy(P, add(y, 768), 16) mstore8(CHAINB, 48) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 768), mload(P)) }
                { let mu := and(shr(28, d), 3) calldatacopy(P, add(y, 784), 16) mstore8(CHAINB, 49) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 784), mload(P)) }
                { let mu := and(shr(26, d), 3) calldatacopy(P, add(y, 800), 16) mstore8(CHAINB, 50) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 800), mload(P)) }
                { let mu := and(shr(24, d), 3) calldatacopy(P, add(y, 816), 16) mstore8(CHAINB, 51) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 816), mload(P)) }
                { let mu := and(shr(22, d), 3) calldatacopy(P, add(y, 832), 16) mstore8(CHAINB, 52) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 832), mload(P)) }
                { let mu := and(shr(20, d), 3) calldatacopy(P, add(y, 848), 16) mstore8(CHAINB, 53) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 848), mload(P)) }
                { let mu := and(shr(18, d), 3) calldatacopy(P, add(y, 864), 16) mstore8(CHAINB, 54) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 864), mload(P)) }
                { let mu := and(shr(16, d), 3) calldatacopy(P, add(y, 880), 16) mstore8(CHAINB, 55) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 880), mload(P)) }
                { let mu := and(shr(14, d), 3) calldatacopy(P, add(y, 896), 16) mstore8(CHAINB, 56) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 896), mload(P)) }
                { let mu := and(shr(12, d), 3) calldatacopy(P, add(y, 912), 16) mstore8(CHAINB, 57) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 912), mload(P)) }
                { let mu := and(shr(10, d), 3) calldatacopy(P, add(y, 928), 16) mstore8(CHAINB, 58) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 928), mload(P)) }
                { let mu := and(shr(8, d), 3) calldatacopy(P, add(y, 944), 16) mstore8(CHAINB, 59) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 944), mload(P)) }
                { let mu := and(shr(6, d), 3) calldatacopy(P, add(y, 960), 16) mstore8(CHAINB, 60) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 960), mload(P)) }
                { let mu := and(shr(4, d), 3) calldatacopy(P, add(y, 976), 16) mstore8(CHAINB, 61) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 976), mload(P)) }
                { let mu := and(shr(2, d), 3) calldatacopy(P, add(y, 992), 16) mstore8(CHAINB, 62) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 992), mload(P)) }
                { let mu := and(shr(0, d), 3) calldatacopy(P, add(y, 1008), 16) mstore8(CHAINB, 63) if lt(mu, 1) { mstore8(STEPB, 0) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 2) { mstore8(STEPB, 1) mstore(P, and(keccak256(B, 0x40), NMASK)) } if lt(mu, 3) { mstore8(STEPB, 2) mstore(P, and(keccak256(B, 0x40), NMASK)) } mstore(add(ends, 1008), mload(P)) }
                mstore(add(W2, 0x10), or(keyHi, shl(96, 1)))
                let cur := and(keccak256(W2, 1072), NMASK) // T_v: the key's leaf

                // Path: node at height z, index leaf >> z, ADRS (TREE, 0, z, j).
                let nodeHi := or(or(shl(224, l), shl(128, tree)), shl(96, 2))
                let sibPtr := add(y, 1024)
                for { let z := 1 } iszero(gt(z, h)) { z := add(z, 1) } {
                    let o := shl(4, and(shr(sub(z, 1), leaf), 1))
                    mstore(A, or(nodeHi, or(shl(32, z), shr(z, leaf))))
                    mstore(add(P, o), cur)
                    calldatacopy(sub(add(P, 16), o), sibPtr, 16)
                    cur := and(keccak256(B, 0x50), NMASK)
                    sibPtr := add(sibPtr, 16)
                }
                m := cur
                off := sibPtr
            }
            if valid { valid := eq(m, root) }
        }
    }
}

/// @notice ABI verifier: `verify(pk, message, signature) -> bool`, a view helper for contracts and
///         off-chain callers. The accounts use LeanSphincsProofVerifier instead, which serves
///         ERC-4337 and EIP-8141 PROOF frames alike and is about 12K gas cheaper (the optimizer
///         does better with its fixed calldata layout). Reverts on a signature that is not 7740 bytes.
contract LeanSphincsVerifier is LeanSphincsVerification {
    error InvalidSignatureLength(uint256 length);

    function verify(bytes32 publicKey, bytes32 message, bytes calldata signature) external pure returns (bool) {
        require(signature.length == SIG_LEN, InvalidSignatureLength(signature.length));
        uint256 off;
        assembly { off := signature.offset }
        return _leanSphincsVerify(publicKey, message, off);
    }
}

/**
 * @notice EIP-8141 contract verifier for PROOF frames (pure context). Its input is the frame's
 *         claim and proof, `key (32) || msg (32) || signature (7740)`, with no selector; the
 *         claim holds iff the call succeeds, so it returns nothing on a valid signature and
 *         reverts otherwise. It uses no state, no context opcodes and no calls, as the pure
 *         context requires (test/LeanSphincsVerifier.t.sol scans its bytecode for them).
 *
 *         Until leanSPHINCS is enshrined as LEANSPHINCS_VERIFIER, this lets a frame transaction
 *         prove `(this, publicKey, sigHash)` with the very same key and signature bytes.
 */
contract LeanSphincsProofVerifier is LeanSphincsVerification {
    fallback() external {
        bool ok;
        if (msg.data.length == 64 + SIG_LEN) {
            bytes32 key;
            bytes32 m;
            assembly {
                key := calldataload(0)
                m := calldataload(32)
            }
            ok = _leanSphincsVerify(key, m, 64);
        }
        assembly { if iszero(ok) { revert(0, 0) } }
    }
}
