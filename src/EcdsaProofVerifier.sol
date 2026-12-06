// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

/**
 * @title EcdsaProofVerifier
 * @notice secp256k1 ECDSA as an EIP-8141 PROOF-frame contract verifier, with exactly the input and
 *         rules of the protocol's SECP256K1_VERIFIER (lightclient/EIPs at 040e94a):
 *         `key (32: the signer address, left-padded) || msg (32) || v (1) || r (32) || s (32)`,
 *         129 bytes, with `v` the recovery id 0 or 1, `0 < r < n` and low `s` (`0 < s <= n/2`, EIP-2),
 *         so each signature has one encoding. The call succeeds iff the signature is valid; it reverts
 *         otherwise, as a contract verifier must.
 *
 *  It runs in the EIP-8141 pure context: no state, no context reads, and only a STATICCALL to the
 *  ecrecover precompile. Accounts use it to send frame transactions before SECP256K1_VERIFIER's
 *  address is assigned, and the same signature then works with either verifier.
 */
contract EcdsaProofVerifier {
    fallback() external {
        assembly {
            // n/2 for secp256k1
            let halfN := 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0
            if iszero(eq(calldatasize(), 129)) { revert(0, 0) }
            let key := calldataload(0)
            let v := byte(0, calldataload(64))
            let r := calldataload(65)
            let s := calldataload(97)
            if or(or(gt(v, 1), shr(160, key)), or(iszero(r), iszero(s))) { revert(0, 0) }
            if or(gt(s, halfN), iszero(lt(r, 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141))) {
                revert(0, 0)
            }
            mstore(0x00, calldataload(32))
            mstore(0x20, add(v, 27))
            mstore(0x40, r)
            mstore(0x60, s)
            mstore(0x80, 0)
            if iszero(staticcall(3000, 1, 0x00, 0x80, 0x80, 0x20)) { revert(0, 0) }
            let signer := mload(0x80)
            if or(iszero(signer), iszero(eq(signer, key))) { revert(0, 0) }
            return(0, 0)
        }
    }
}
