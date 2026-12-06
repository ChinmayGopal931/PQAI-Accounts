// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../../src/LeanSphincsVerifier.sol";

/// @notice EIP-8141 (lightclient/EIPs 040e94a) frame-transaction context for Forge, which has no frame
///         transactions: the emulator build of the instruction helper (test/frame/emulated/FrameOpsEmu.yul)
///         asks this contract for TXPARAM, FRAMEPARAM, FRAMEDATACOPY and HASCLAIM, and applies APPROVE
///         through it.
///         It lives at EMU (vm.etch), the address emulate.py compiles into the helper.
contract FrameEmulator {
    uint8 constant DEFAULT = 0;
    uint8 constant VERIFY = 1;
    uint8 constant SENDER = 2;
    uint8 constant PROOF = 4;

    struct FrameInfo {
        uint8 mode;
        uint8 flags;
        address resolvedTarget;
        uint256 value;
        uint256 executionLimit;
        uint256 stateLimit;
        bytes data;
    }

    bytes32 public sigHash;
    address public sender;
    uint256 public current;
    FrameInfo[] internal frames;
    mapping(bytes32 => bool) internal claims;

    bool public senderApproved;
    address public payer;

    error Halt(string why);
    error ApproveReverted(string why);

    function reset(bytes32 sigHash_, address sender_) external {
        sigHash = sigHash_;
        sender = sender_;
        current = 0;
        delete frames;
        senderApproved = false;
        payer = address(0);
    }

    function pushFrame(uint8 mode, uint8 flags, address resolvedTarget, uint256 value, uint256 executionLimit,
        uint256 stateLimit, bytes calldata data) external
    {
        frames.push(FrameInfo(mode, flags, resolvedTarget, value, executionLimit, stateLimit, data));
    }

    function setCurrent(uint256 i) external { current = i; }

    function addClaim(address verifier, bytes32 key, bytes32 msg_) external {
        claims[keccak256(abi.encode(uint256(uint160(verifier)), key, msg_))] = true;
    }

    // ---- the primitives, as the helper calls them

    function txParam(uint256 p) external view returns (uint256) {
        if (p == 0x02) return uint160(sender);
        if (p == 0x08) return uint256(sigHash);
        if (p == 0x09) return frames.length;
        if (p == 0x0a) return current;
        revert Halt("TXPARAM: param not emulated");
    }

    function frameParam(uint256 p, uint256 i) external view returns (uint256) {
        if (i >= frames.length) revert Halt("FRAMEPARAM: frame index out of bounds");
        FrameInfo memory f = frames[i];
        if (p == 0x00) return uint160(f.resolvedTarget);
        if (p == 0x01) return f.executionLimit;
        if (p == 0x02) return f.mode;
        if (p == 0x03) return f.flags;
        if (p == 0x04) return f.data.length;
        if (p == 0x06) return f.flags & 3;
        if (p == 0x07) return (f.flags >> 2) & 1;
        if (p == 0x08) return f.value;
        if (p == 0x09) return f.stateLimit;
        revert Halt("FRAMEPARAM: param not emulated");
    }

    /// FRAMEDATACOPY's data source: the frame's data, never a proof frame's (nor from one).
    function frameData(uint256 i, uint256 offset, uint256 length) external view returns (bytes memory out) {
        if (frames[current].mode == PROOF || i >= frames.length) revert Halt("FRAMEDATACOPY: out of bounds");
        FrameInfo storage f = frames[i];
        if (f.mode == PROOF) revert Halt("FRAMEDATACOPY: proof frame data");
        out = new bytes(length);
        for (uint256 j = 0; j < length; j++) if (offset + j < f.data.length) out[j] = f.data[offset + j];
    }

    function hasClaim(uint256 verifier, bytes32 key, bytes32 msg_) external view returns (uint256) {
        return claims[keccak256(abi.encode(verifier, key, msg_))] ? 1 : 0;
    }

    /// APPROVE's rules, for ADDRESS = msg.sender (the helper runs by DELEGATECALL in the account).
    function approve(uint256 scope) external returns (uint256) {
        FrameInfo memory f = frames[current];
        if (msg.sender != f.resolvedTarget) revert ApproveReverted("ADDRESS != resolved_target");
        if (scope == 0 || scope & ~uint256(f.flags & 3) != 0) revert ApproveReverted("scope not allowed by flags");
        if (scope == 2) {
            if (senderApproved) revert ApproveReverted("sender already approved");
            if (f.resolvedTarget != sender) revert ApproveReverted("execution approval by non-sender");
            senderApproved = true;
        } else if (scope == 1) {
            if (payer != address(0)) revert ApproveReverted("payer already set");
            if (!senderApproved) revert ApproveReverted("payment before sender approval");
            payer = f.resolvedTarget;
        } else {
            if (senderApproved || payer != address(0)) revert ApproveReverted("already approved");
            if (f.resolvedTarget != sender) revert ApproveReverted("execution approval by non-sender");
            senderApproved = true;
            payer = f.resolvedTarget;
        }
        return 0;
    }
}

/// @notice Runs a frame transaction the way EIP-8141's Behavior section does, against FrameEmulator:
///         PROOF frames first (claims), then DEFAULT/VERIFY frames called from ENTRY_POINT and SENDER
///         frames from the sender. The canonical signature hash (RLP of the elided transaction) is
///         replaced by a stand-in hash over the same fields; the account only ever sees it through
///         TXPARAM(0x08), so its exact preimage does not matter here.
abstract contract FrameTxSim is Test {
    address constant EMU = 0x00000000000000000000000000000000008141E0;
    address constant ENTRY_POINT_8141 = address(0xaa);
    /// Stand-in for LEANSPHINCS_VERIFIER (TBD in the spec): any address in the EIP-1352 range
    /// outside the RIP range. The simulator evaluates claims to it natively (see _proofHolds).
    address constant ENSHRINED_LEANSPHINCS = address(0x12);
    /// Stand-in for SECP256K1_VERIFIER (TBD in the spec), evaluated natively as well.
    address constant ENSHRINED_SECP256K1 = address(0x13);

    uint8 constant DEFAULT = 0;
    uint8 constant VERIFY = 1;
    uint8 constant SENDER = 2;
    uint8 constant PROOF = 4;

    struct Frame {
        uint8 mode;
        uint8 flags;
        address target; // address(0): tx.sender
        bytes data;
        uint256 value; // SENDER frames only
        uint256 executionLimit; // reported through FRAMEPARAM; the simulator runs frames with all gas
        uint256 stateLimit; // reported through FRAMEPARAM only
    }

    FrameEmulator emu;
    LeanSphincsVerifier nativeLeanSphincs;
    bool lastSenderFrameOk;

    error TxInvalid(uint256 frame, string why);

    function _setUpFrames() internal {
        vm.etch(EMU, type(FrameEmulator).runtimeCode);
        emu = FrameEmulator(EMU);
        nativeLeanSphincs = new LeanSphincsVerifier();
    }

    function _resolved(Frame memory f, address sender) internal pure returns (address) {
        return f.target == address(0) ? sender : f.target;
    }

    /// Stand-in for compute_sig_hash(tx): every field, with each proof elided to its length.
    function _sigHash(address sender, uint256 nonce, Frame[] memory frames) internal view returns (bytes32) {
        bytes memory acc = abi.encode(block.chainid, nonce, sender);
        for (uint256 i = 0; i < frames.length; i++) {
            Frame memory f = frames[i];
            bytes memory d = f.data;
            if (f.mode == PROOF) {
                bytes memory claim = new bytes(64);
                for (uint256 j = 0; j < 64; j++) claim[j] = d[j];
                d = abi.encode(claim, d.length - 64);
            }
            acc = abi.encode(acc, f.mode, f.flags, f.target, d, f.value, f.executionLimit, f.stateLimit);
        }
        return keccak256(acc);
    }

    function _proofHolds(address verifier, bytes memory input) internal view returns (bool) {
        if (verifier == ENSHRINED_SECP256K1) return _secp256k1Verifier(input);
        if (verifier == ENSHRINED_LEANSPHINCS) {
            if (input.length != 7804) return false;
            (bytes32 key, bytes32 m) = abi.decode(input, (bytes32, bytes32));
            bytes memory sig = new bytes(7740);
            for (uint256 j = 0; j < 7740; j++) sig[j] = input[64 + j];
            return nativeLeanSphincs.verify(key, m, sig);
        }
        if (verifier.code.length == 0) return false; // default code: an account without code is not a verifier
        (bool ok,) = verifier.staticcall(input);
        return ok;
    }

    /// The spec's secp256k1_verifier, transcribed.
    function _secp256k1Verifier(bytes memory input) internal pure returns (bool) {
        if (input.length != 129) return false;
        bytes32 key;
        bytes32 m;
        uint8 v = uint8(input[64]);
        uint256 r;
        uint256 s;
        assembly {
            key := mload(add(input, 0x20))
            m := mload(add(input, 0x40))
            r := mload(add(input, 0x61))
            s := mload(add(input, 0x81))
        }
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        if (v > 1 || !(0 < r && r < n) || !(0 < s && s <= n / 2)) return false;
        address signer = ecrecover(m, v + 27, bytes32(r), bytes32(s));
        return signer != address(0) && key == bytes32(uint256(uint160(signer)));
    }

    /// Executes `frames` for `sender`; reverts TxInvalid where EIP-8141 makes the transaction invalid.
    function _runFrameTx(address sender, bytes32 sigHash, Frame[] memory frames) internal {
        emu.reset(sigHash, sender);
        for (uint256 i = 0; i < frames.length; i++) {
            Frame memory f = frames[i];
            emu.pushFrame(f.mode, f.flags, _resolved(f, sender), f.value, f.executionLimit, f.stateLimit, f.data);
        }

        for (uint256 i = 0; i < frames.length; i++) {
            Frame memory f = frames[i];
            address target = _resolved(f, sender);
            emu.setCurrent(i);
            if (f.mode == PROOF) {
                if (i > 0 && frames[i - 1].mode != PROOF) revert TxInvalid(i, "proof frames must lead");
                bytes memory input = f.data;
                (bytes32 key, bytes32 m) = abi.decode(input, (bytes32, bytes32));
                if (m == 0) {
                    m = sigHash;
                    assembly { mstore(add(input, 64), m) }
                }
                if (!_proofHolds(target, input)) revert TxInvalid(i, "claim does not hold");
                emu.addClaim(target, key, m);
            } else if (f.mode == SENDER) {
                if (!emu.senderApproved()) revert TxInvalid(i, "SENDER frame before sender approval");
                if (f.value > 0) vm.deal(address(this), address(this).balance + f.value);
                vm.prank(sender, sender);
                (bool ok,) = target.call{value: f.value}(f.data);
                lastSenderFrameOk = ok; // a reverted SENDER frame does not invalidate the transaction
            } else {
                vm.prank(ENTRY_POINT_8141, ENTRY_POINT_8141);
                (bool ok, bytes memory ret) = target.call(f.data);
                if (f.mode == VERIFY && !ok) {
                    assembly { revert(add(ret, 0x20), mload(ret)) } // VERIFY failure: transaction invalid
                }
            }
        }
        if (emu.payer() == address(0)) revert TxInvalid(frames.length, "no payer");
    }
}
