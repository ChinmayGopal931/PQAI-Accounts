/// VERIFY-frame path of LeanSphincsFrameAccount, for EIP-8141 frame transactions (spec pinned at
/// lightclient/EIPs@040e94a488a536414436b5a574ccca9355f088ce). The account DELEGATECALLs it, because
/// Solidity cannot emit TXPARAM, FRAMEPARAM, HASCLAIM or APPROVE; the same pattern as the EIP's
/// CanonicalPaymasterPay.yul.
///
/// Calldata is two words: `publicKey || contractVerifier`. The helper looks through the transaction's
/// proof frames (they lead the frame list) for a claim `(verifier, publicKey, compute_sig_hash(tx))`
/// from a verifier the account trusts:
///   - `contractVerifier`, the LeanSphincsProofVerifier contract the account was built with, which
///     verifies the very same signature bytes in EVM code; or
///   - any address in the EIP-1352 precompile range outside the RIP range (0x100-0x1ff). Only a
///     protocol verifier can make a claim hold there (a PROOF frame to an empty account or to a
///     precompile halts), so this is where LEANSPHINCS_VERIFIER, still TBD in the spec, will be.
/// If one holds, it calls APPROVE with the scope the current frame allows (FRAMEPARAM 0x06), which
/// under DELEGATECALL approves the calling account, and exits. Otherwise it reverts InvalidProof().
///
/// The helper refuses direct calls, so it can never approve itself.
///
/// The four EIP-8141 primitives are the functions txParam, frameParam, hasClaim and approve, the
/// only lines that test/frame/emulate.py rewrites for the Forge emulator build.
object "LeanSphincsFrameVerify" {
    code {
        let size := datasize("runtime")
        datacopy(0, dataoffset("runtime"), size)
        setimmutable(0, "self", address())
        return(0, size)
    }

    object "runtime" {
        code {
            if eq(address(), loadimmutable("self")) { revert(0, 0) }
            if iszero(eq(calldatasize(), 64)) { revert(0, 0) }

            let publicKey := calldataload(0)
            let contractVerifier := calldataload(32)
            let sigHash := txParam(0x08)          // TXPARAM_SIG_HASH
            let current := txParam(0x0a)          // TXPARAM_CURRENT_FRAME_INDEX

            let found := 0
            for { let i := 0 } lt(i, current) { i := add(i, 1) } {
                if iszero(eq(frameParam(0x02, i), 4)) { break }    // FRAMEPARAM_MODE: PROOF frames lead
                let v := frameParam(0x00, i)                        // FRAMEPARAM_RESOLVED_TARGET
                if trusted(v, contractVerifier) {
                    if hasClaim(v, publicKey, sigHash) { found := 1 break }
                }
            }
            if iszero(found) { invalidProof() }

            // APPROVE(scope = allowed scope of this frame, length = 0, offset = 0) approves and exits.
            approve(frameParam(0x06, current))      // FRAMEPARAM_ALLOWED_SCOPE

            function trusted(v, cv) -> ok {
                ok := or(
                    eq(v, cv),
                    and(and(iszero(iszero(v)), lt(v, 0x10000)), iszero(eq(shr(8, v), 1)))
                )
            }

            function invalidProof() {
                mstore(0, shl(224, 0x09bde339)) // InvalidProof()
                revert(0, 4)
            }

            // ---- EIP-8141 primitives
            function txParam(param) -> value {
                value := verbatim_1i_1o(hex"b0", param)
            }
            // FRAMEPARAM takes frameIndex on top of the stack, then param.
            function frameParam(param, frameIndex) -> value {
                value := verbatim_2i_1o(hex"b3", frameIndex, param)
            }
            // HASCLAIM takes verifier on top of the stack, then key, then msg.
            function hasClaim(verifier, key, msg) -> holds {
                holds := verbatim_3i_1o(hex"b4", verifier, key, msg)
            }
            // APPROVE takes offset on top of the stack, then length, then scope.
            function approve(scope) {
                verbatim_3i_0o(hex"aa", 0, 0, scope)
            }
        }
    }
}
