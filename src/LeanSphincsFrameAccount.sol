// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./LeanSphincsSimpleAccount.sol";
import "./frame/FrameOps.sol";

/**
 * @title LeanSphincsFrameAccount
 * @notice LeanSphincsSimpleAccount (one leanSPHINCS key, ERC-4337 today) that is also a sender for
 *         EIP-8141 frame transactions, as specified at lightclient/EIPs at commit 040e94a488a536414436b5a574ccca9355f088ce,
 *         with no upgrade needed when that EIP ships or when leanSPHINCS is enshrined.
 *
 *  ERC-4337: unchanged from LeanSphincsSimpleAccount (`validateUserOp`, `execute`, `executeBatch`).
 *
 *  Frame transactions: the account's VERIFY frame calls it from ENTRY_POINT (0xaa) with empty data,
 *  which lands in `receive()`. Through the EIP-8141 instructions of its helper (src/frame/FrameOps.yul,
 *  reached by DELEGATECALL), the account:
 *    1. looks through the transaction's PROOF frames for the claim
 *       `(verifier, publicKey, compute_sig_hash(tx))` from a verifier the account trusts:
 *       - the LEANSPHINCS_VERIFIER the protocol will enshrine, recognized by its address range
 *         (EIP-1352 precompile range outside the RIP range: there, only a protocol verifier can make a
 *         claim hold), since the spec has not assigned the address yet; or
 *       - `proofVerifier`, the LeanSphincsProofVerifier contract that also checks the account's
 *         UserOperations, so the account can send frame transactions before leanSPHINCS is enshrined;
 *    2. calls `APPROVE` with the scope the frame's flags allow (self_verify 0x3, only_verify 0x2, or
 *       0x1 when the account pays for another sender), and exits.
 *  SENDER frames then act as the account directly (`caller = tx.sender`), so they can call any target,
 *  or the account itself: `execute`/`executeBatch` and the owner-only functions accept `msg.sender == this`.
 *
 *  The key, the signature bytes (7,740) and the address are the same on both paths: the frame
 *  transaction's PROOF frame carries `publicKey || 0 || signature`, the same signature format a
 *  UserOperation carries, over the frame transaction's canonical signature hash.
 *
 *  Key rule: a key must not look like a left-padded address (top 96 bits zero). The secp256k1 and
 *  P-256 protocol verifiers take an address as `key`; this keeps any claim of theirs from ever
 *  matching the account's key. A random leanSPHINCS key fails this with probability 2^-96.
 */
contract LeanSphincsFrameAccount is LeanSphincsSimpleAccount {
    /// @notice EIP-8141 ENTRY_POINT: the caller of DEFAULT, VERIFY and PROOF frames.
    address public constant FRAME_ENTRY_POINT = FrameOps.ENTRY_POINT;

    /// @notice The EIP-8141 instruction helper (src/frame/FrameOps.yul), run by DELEGATECALL.
    address public immutable frameVerifyHelper;

    error AddressLikeKey();
    error InvalidProof();

    constructor(IEntryPoint anEntryPoint, address aFrameVerifyHelper, address aProofVerifier)
        LeanSphincsSimpleAccount(anEntryPoint, aProofVerifier)
    {
        require(aFrameVerifyHelper.code.length > 0, NoVerifierCode());
        frameVerifyHelper = aFrameVerifyHelper;
    }

    /// @dev From ENTRY_POINT with no data: an EIP-8141 VERIFY (or approving DEFAULT) frame. Anything
    ///      else is a plain ether transfer. No other caller can be ENTRY_POINT, and outside a frame
    ///      transaction the helper halts on its first EIP-8141 instruction.
    receive() external payable override {
        if (msg.sender == FRAME_ENTRY_POINT) _verifyFrame();
    }

    function _verifyFrame() internal virtual {
        require(FrameOps.findClaim(frameVerifyHelper, proofVerifier, owner(), FrameOps.LEANSPHINCS_DATA_LENGTH),
            InvalidProof());
        FrameOps.approve(frameVerifyHelper);
    }

    /// @dev The EntryPoint (ERC-4337), or the account itself (a SENDER frame calling the account).
    function _requireForExecute() internal view virtual override {
        if (msg.sender == address(this)) return;
        _requireFromEntryPoint();
    }

    function _setOwnerKey(bytes32 publicKey) internal virtual override {
        require(uint256(publicKey) >> 160 != 0, AddressLikeKey());
        super._setOwnerKey(publicKey);
    }
}
