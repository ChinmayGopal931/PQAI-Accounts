// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "account-abstraction/core/EntryPoint.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/core/Helpers.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "../../src/LeanSphincsAsm.sol";

contract Counter {
    uint256 public count;
    function inc() external payable { count++; }
}

/// @notice Shared harness: a real EntryPoint (develop branch), the shared leanSphincs verifier,
///         and the Rust leanSphincs signer over FFI. Build the signer first:
///             (cd signers/leansphincs-keccak && cargo build --release)
abstract contract AccountTestBase is Test {
    string constant LSK = "signers/leansphincs-keccak/target/release/lsk";
    /// Height of the subtree the test signer keeps. Any b gives a valid signature for the same
    /// public key; b = 8 keeps each FFI signature well under a second.
    string constant B = "8";

    EntryPoint entryPoint;
    address verifier;
    Counter counter;

    address payable bundler;
    address payable beneficiary;
    address payable recipient;

    bytes32 constant SEED = keccak256("LeanSphincsSimpleAccount test seed");
    bytes32 constant SEED2 = keccak256("LeanSphincsSimpleAccount rotated seed");
    bytes32 pkSeed;
    bytes32 pkRoot;

    function _setUpBase() internal {
        entryPoint = new EntryPoint();
        verifier = address(new LeanSphincsAsm());
        counter = new Counter();
        bundler = payable(makeAddr("bundler"));
        beneficiary = payable(makeAddr("beneficiary"));
        recipient = payable(makeAddr("recipient"));
        (pkSeed, pkRoot) = _publicKey(SEED);
    }

    function _requireSigner() internal {
        string[] memory probe = new string[](3);
        probe[0] = "sh";
        probe[1] = "-c";
        probe[2] = string.concat("[ -x ", LSK, " ] && echo yes || echo no");
        if (keccak256(vm.ffi(probe)) != keccak256("yes")) {
            revert(string.concat(LSK, " is not built: (cd signers/leansphincs-keccak && cargo build --release)"));
        }
    }

    function _signRaw(bytes32 seed, bytes32 message) internal returns (bytes32, bytes32, bytes memory) {
        _requireSigner();
        string[] memory cmd = new string[](5);
        cmd[0] = LSK;
        cmd[1] = "sign";
        cmd[2] = vm.toString(seed);
        cmd[3] = B;
        cmd[4] = vm.toString(message);
        return abi.decode(vm.ffi(cmd), (bytes32, bytes32, bytes));
    }

    function _publicKey(bytes32 seed) internal returns (bytes32 s, bytes32 r) {
        (s, r,) = _signRaw(seed, bytes32(0));
    }

    function _sign(bytes32 seed, bytes32 message) internal returns (bytes memory sig) {
        (,, sig) = _signRaw(seed, message);
    }

    function _op(address sender, bytes memory initCode, bytes memory callData)
        internal view returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = entryPoint.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = callData;
        op.accountGasLimits = bytes32((uint256(500_000) << 128) | uint256(200_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(2 gwei));
    }

    /// Signs `op` with `seed` and runs it through handleOps.
    function _run(PackedUserOperation memory op, bytes32 seed) internal {
        op.signature = _sign(seed, entryPoint.getUserOpHash(op));
        _handle(op);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(bundler, bundler);
        entryPoint.handleOps(ops, beneficiary);
    }

    function _execute(address target, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodeCall(BaseAccount.execute, (target, value, data));
    }
}
