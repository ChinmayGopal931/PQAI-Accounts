/// EIP-8141 frame-transaction instructions for Solidity accounts (spec pinned at
/// lightclient/EIPs@040e94a488a536414436b5a574ccca9355f088ce). Solidity cannot emit TXPARAM,
/// FRAMEPARAM, FRAMEDATACOPY, HASCLAIM or APPROVE, so an account DELEGATECALLs this helper for
/// them, the same pattern as the EIP's CanonicalPaymasterPay.yul. It holds no state and reads none.
/// FrameOps.sol is the Solidity side.
///
/// Calldata is `op || args`, one 32-byte word each. Three ops:
///
///   1 FIND_CLAIM(contractVerifier, key, dataLength) -> bool
///     Whether a leading proof frame proves the claim `(verifier, key, compute_sig_hash(tx))` with
///     data of exactly `dataLength` bytes (`key || msg || proof`), from a verifier the account trusts:
///       - `contractVerifier`, the verifier contract the account was built with; or
///       - any address in the EIP-1352 precompile range outside the RIP range (0x100-0x1ff). Only a
///         protocol verifier can make a claim hold there (a proof frame to an empty account or to a
///         precompile halts), so this is where SECP256K1_VERIFIER and LEANSPHINCS_VERIFIER, still TBD
///         in the spec, will be. The data length pins the scheme: 129 bytes for secp256k1, 192 for
///         P-256, 7,804 for leanSPHINCS.
///
///   2 NEXT_ACTION() -> (exists, mode, target, atomicBatch, value, executionLimit, stateLimit, data)
///     The first frame after the current one that is not a VERIFY frame, ABI-encoded. Frames after a
///     sender's VERIFY frame that are VERIFY frames themselves are payer approvals, which cannot change
///     the sender's state, so this is the first frame that can. `exists` is 0 if there is none.
///
///   3 APPROVE()
///     APPROVE with the scope the current frame allows (FRAMEPARAM 0x06). Under DELEGATECALL it
///     approves the calling account, and it exits the call.
///
/// The helper refuses direct calls, so it can never approve itself.
///
/// The five EIP-8141 primitives are the functions under "EIP-8141 primitives", the only lines that
/// test/frame/emulate.py rewrites for the Forge emulator build.
object "FrameOps" {
    code {
        let size := datasize("runtime")
        datacopy(0, dataoffset("runtime"), size)
        setimmutable(0, "self", address())
        return(0, size)
    }

    object "runtime" {
        code {
            if eq(address(), loadimmutable("self")) { revert(0, 0) }
            switch calldataload(0)
            case 1 {
                if iszero(eq(calldatasize(), 128)) { revert(0, 0) }
                mstore(0, findClaim(calldataload(32), calldataload(64), calldataload(96)))
                return(0, 32)
            }
            case 2 {
                if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
                nextAction()
            }
            case 3 {
                if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
                // APPROVE(scope = allowed scope of this frame, length = 0, offset = 0) approves and exits.
                approve(frameParam(0x06, txParam(0x0a)))
            }
            default { revert(0, 0) }

            function findClaim(contractVerifier, key, dataLength) -> found {
                let sigHash := txParam(0x08)          // TXPARAM_SIG_HASH
                let current := txParam(0x0a)          // TXPARAM_CURRENT_FRAME_INDEX
                for { let i := 0 } lt(i, current) { i := add(i, 1) } {
                    if iszero(eq(frameParam(0x02, i), 4)) { break }    // FRAMEPARAM_MODE: proof frames lead
                    let v := frameParam(0x00, i)                        // FRAMEPARAM_RESOLVED_TARGET
                    if and(trusted(v, contractVerifier), eq(frameParam(0x04, i), dataLength)) { // FRAMEPARAM_DATA_LENGTH
                        if hasClaim(v, key, sigHash) { found := 1 break }
                    }
                }
            }

            function trusted(v, cv) -> ok {
                ok := or(
                    eq(v, cv),
                    and(and(iszero(iszero(v)), lt(v, 0x10000)), iszero(eq(shr(8, v), 1)))
                )
            }

            // Builds its output from 0x200, clear of the scratch words the emulator build uses.
            function nextAction() {
                let count := txParam(0x09)            // TXPARAM_FRAME_COUNT
                let i := add(txParam(0x0a), 1)
                for { } lt(i, count) { i := add(i, 1) } {     // skip VERIFY frames (Yul's and() does not short-circuit)
                    if iszero(eq(frameParam(0x02, i), 1)) { break }
                }
                let p := 0x200
                if iszero(lt(i, count)) {
                    calldatacopy(p, calldatasize(), 0x120) // all zero: exists = 0, ..., data empty
                    mstore(add(p, 0xe0), 0x100)
                    return(p, 0x120)
                }
                let mode := frameParam(0x02, i)       // FRAMEPARAM_MODE
                let target := frameParam(0x00, i)     // FRAMEPARAM_RESOLVED_TARGET
                let atomic := frameParam(0x07, i)     // FRAMEPARAM_ATOMIC_BATCH
                let value := frameParam(0x08, i)      // FRAMEPARAM_VALUE
                let execLimit := frameParam(0x01, i)  // FRAMEPARAM_EXECUTION_GAS_LIMIT
                let stateLimit := frameParam(0x09, i) // FRAMEPARAM_STATE_GAS_LIMIT
                let len := frameParam(0x04, i)        // FRAMEPARAM_DATA_LENGTH
                mstore(p, 1)
                mstore(add(p, 0x20), mode)
                mstore(add(p, 0x40), target)
                mstore(add(p, 0x60), atomic)
                mstore(add(p, 0x80), value)
                mstore(add(p, 0xa0), execLimit)
                mstore(add(p, 0xc0), stateLimit)
                mstore(add(p, 0xe0), 0x100)           // offset of data
                mstore(add(p, 0x100), len)
                mstore(add(add(p, 0x120), len), 0)    // zero the padding
                frameDataCopy(add(p, 0x120), 0, len, i)
                return(p, add(0x120, and(add(len, 31), not(31))))
            }

            // ---- EIP-8141 primitives
            function txParam(param) -> value {
                value := verbatim_1i_1o(hex"b0", param)
            }
            // FRAMEPARAM takes frameIndex on top of the stack, then param.
            function frameParam(param, frameIndex) -> value {
                value := verbatim_2i_1o(hex"b3", frameIndex, param)
            }
            // FRAMEDATACOPY takes memOffset on top of the stack, then dataOffset, length, frameIndex.
            function frameDataCopy(memOffset, dataOffset, length, frameIndex) {
                verbatim_4i_0o(hex"b2", memOffset, dataOffset, length, frameIndex)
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
