// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

/**
 * @title FrameOps
 * @notice The Solidity side of src/frame/FrameOps.yul: EIP-8141 frame-transaction instructions
 *         (spec pinned at lightclient/EIPs at 040e94a488a536414436b5a574ccca9355f088ce) for accounts,
 *         reached by DELEGATECALL to the helper. Every function here is meant for an account's
 *         VERIFY frame, which the account recognizes by `msg.sender == ENTRY_POINT` (0xaa).
 *         Outside a frame transaction the helper halts on its first EIP-8141 instruction.
 */
library FrameOps {
    /// @notice EIP-8141 ENTRY_POINT: the caller of DEFAULT, VERIFY and PROOF frames.
    address internal constant ENTRY_POINT = address(0xaa);

    /// Frame modes.
    uint256 internal constant MODE_DEFAULT = 0;
    uint256 internal constant MODE_VERIFY = 1;
    uint256 internal constant MODE_SENDER = 2;
    uint256 internal constant MODE_PROOF = 4;

    /// Proof frame data lengths (`key || msg || proof`) of the protocol verifiers' schemes.
    uint256 internal constant SECP256K1_DATA_LENGTH = 64 + 65;
    uint256 internal constant LEANSPHINCS_DATA_LENGTH = 64 + 7740;

    /// The first frame after the current one that is not a VERIFY frame.
    struct Action {
        bool exists;
        uint256 mode;
        address target;
        bool atomicBatch;
        uint256 value;
        uint256 executionLimit;
        uint256 stateLimit;
        bytes data;
    }

    error FrameOpFailed();

    /// @notice Whether a leading proof frame proves `(verifier, key, compute_sig_hash(tx))` with
    ///         `dataLength` bytes of data, from `contractVerifier` or a protocol verifier.
    function findClaim(address helper, address contractVerifier, bytes32 key, uint256 dataLength)
        internal returns (bool)
    {
        (bool ok, bytes memory ret) = helper.delegatecall(
            abi.encode(uint256(1), contractVerifier, key, dataLength));
        if (!ok || ret.length != 32) _bubble(ret);
        return abi.decode(ret, (bool));
    }

    /// @notice The first frame after the current one that is not a VERIFY frame.
    function nextAction(address helper) internal returns (Action memory a) {
        (bool ok, bytes memory ret) = helper.delegatecall(abi.encode(uint256(2)));
        if (!ok) _bubble(ret);
        (uint256 exists, uint256 mode, uint256 target, uint256 atomic, uint256 value, uint256 execLimit,
            uint256 stateLimit, bytes memory data) =
            abi.decode(ret, (uint256, uint256, uint256, uint256, uint256, uint256, uint256, bytes));
        a = Action(exists == 1, mode, address(uint160(target)), atomic == 1, value, execLimit, stateLimit, data);
    }

    /// @notice APPROVE with the scope the current frame allows. Exits the VERIFY frame on success.
    function approve(address helper) internal {
        (bool ok, bytes memory ret) = helper.delegatecall(abi.encode(uint256(3)));
        if (!ok) _bubble(ret);
        // APPROVE exits the call like RETURN; the account's frame call ends with it.
        assembly ("memory-safe") {
            return(0, 0)
        }
    }

    /// @notice Whether `a` is a SENDER frame to this account with no value, outside any atomic
    ///         batch, with at least the given gas: a frame that runs and cannot be undone by
    ///         another frame, as long as its own code does not revert.
    function isPlainSelfCall(Action memory a, uint256 minExecution, uint256 minState) internal view returns (bool) {
        return a.exists && a.mode == MODE_SENDER && a.target == address(this) && !a.atomicBatch && a.value == 0
            && a.executionLimit >= minExecution && a.stateLimit >= minState;
    }

    function _bubble(bytes memory ret) private pure {
        if (ret.length == 0) revert FrameOpFailed();
        assembly ("memory-safe") {
            revert(add(ret, 0x20), mload(ret))
        }
    }
}
