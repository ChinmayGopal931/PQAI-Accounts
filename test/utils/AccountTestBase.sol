// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "account-abstraction/core/EntryPoint.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/core/Helpers.sol";
import "account-abstraction/interfaces/IEntryPoint.sol";
import "../../src/LeanSphincsVerifier.sol";

contract Counter {
    uint256 public count;
    function inc() external payable { count++; }
}

/// @notice Shared harness: a real EntryPoint (develop branch), the shared verifier, and the reference leanSPHINCS
///         signer (signers/leansphincs-ethlib, a Python port of EthLib f0e41b61) over FFI.
///         The signer caches each key's top tree under cache/leansphincs, so only the first
///         signature per key pays for it.
abstract contract AccountTestBase is Test {
    string constant SIGNER = "signers/leansphincs-ethlib/leansphincs.py";
    string constant SIGNER_CACHE = "LEANSPHINCS_CACHE=cache/leansphincs";

    EntryPoint entryPoint;
    address verifier; // LeanSphincsProofVerifier, shared by every account
    Counter counter;

    address payable bundler;
    address payable beneficiary;
    address payable recipient;

    bytes32 constant SEED = keccak256("LeanSphincsSimpleAccount test seed");
    bytes32 constant SEED2 = keccak256("LeanSphincsSimpleAccount rotated seed");
    bytes32 publicKey;

    function _setUpBase() internal {
        entryPoint = new EntryPoint();
        verifier = address(new LeanSphincsProofVerifier());
        counter = new Counter();
        bundler = payable(makeAddr("bundler"));
        beneficiary = payable(makeAddr("beneficiary"));
        recipient = payable(makeAddr("recipient"));
        publicKey = _publicKey(SEED);
    }

    function _signer(string memory cmd, string memory a, string memory b) internal returns (bytes memory) {
        bool two = bytes(b).length != 0;
        string[] memory c = new string[](two ? 7 : 6);
        c[0] = "env";
        c[1] = SIGNER_CACHE;
        c[2] = "python3";
        c[3] = SIGNER;
        c[4] = cmd;
        c[5] = a;
        if (two) c[6] = b;
        return vm.ffi(c);
    }

    function _publicKey(bytes32 seed) internal returns (bytes32) {
        return bytes32(_signer("keygen", vm.toString(seed), ""));
    }

    function _sign(bytes32 seed, bytes32 message) internal returns (bytes memory sig) {
        (, sig) = abi.decode(_signer("sign", vm.toString(seed), vm.toString(message)), (bytes32, bytes));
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
