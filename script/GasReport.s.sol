// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "account-abstraction/core/EntryPoint.sol";
import "account-abstraction/accounts/SimpleAccountFactory.sol";
import "../src/LeanSphincsVerifier.sol";
import "../src/LeanSphincsSimpleAccountFactory.sol";
import "../src/LeanSphincsDualKeyAccountFactory.sol";
import "../src/LeanSphincsFrameAccountFactory.sol";

/// Real transactions on a local anvil node, so the numbers are receipt gasUsed (intrinsic gas and the
/// calldata floor included). Run with script/gas-report.sh, which labels the transactions in order.
contract GasReport is Script {
    string constant SIGNER = "signers/leansphincs-ethlib/leansphincs.py";
    bytes32 constant SEED = keccak256("gas report seed");

    EntryPoint ep;
    uint256 bundlerKey;
    address payable bundler;
    address payable constant RECIPIENT = payable(address(0xBEEF));
    bytes32 pk;

    function _sign(bytes32 m) internal returns (bytes memory sig) {
        string[] memory c = new string[](6);
        (c[0], c[1], c[2], c[3], c[4], c[5]) =
            ("env", "LEANSPHINCS_CACHE=cache/leansphincs", "python3", SIGNER, "sign", vm.toString(SEED));
        string[] memory full = new string[](7);
        for (uint256 i = 0; i < 6; i++) full[i] = c[i];
        full[6] = vm.toString(m);
        (pk, sig) = abi.decode(vm.ffi(full), (bytes32, bytes));
    }

    function _op(address sender, bytes memory initCode) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = abi.encodeCall(BaseAccount.execute, (RECIPIENT, 0.01 ether, ""));
        op.accountGasLimits = bytes32((uint256(600_000) << 128) | uint256(100_000));
        op.preVerificationGas = 50_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(10 gwei));
    }

    function _send(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.broadcast(bundlerKey);
        ep.handleOps(ops, bundler);
    }

    function _fund(address a) internal {
        vm.broadcast(bundlerKey);
        payable(a).transfer(1 ether);
    }

    /// deploy + transfer, then two transfers, each signed with leanSPHINCS
    function _leanRun(address sender, bytes memory initCode) internal {
        _fund(sender);
        PackedUserOperation memory op = _op(sender, initCode);
        op.signature = _sign(ep.getUserOpHash(op));
        _send(op);
        for (uint256 i = 0; i < 2; i++) {
            op = _op(sender, "");
            op.signature = _sign(ep.getUserOpHash(op));
            _send(op);
        }
    }

    function _ecdsaSig(uint256 key, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, h);
        return abi.encodePacked(r, s, v);
    }

    function run() external {
        bundlerKey = vm.envUint("BUNDLER_KEY");
        bundler = payable(vm.addr(bundlerKey));
        _sign(bytes32(0)); // sets pk

        vm.startBroadcast(bundlerKey);
        ep = new EntryPoint();
        LeanSphincsVerifier verifier = new LeanSphincsVerifier();
        LeanSphincsProofVerifier proofVerifier = new LeanSphincsProofVerifier();
        LeanSphincsSimpleAccountFactory f1 = new LeanSphincsSimpleAccountFactory(ep, address(proofVerifier));
        LeanSphincsDualKeyAccountFactory f2 = new LeanSphincsDualKeyAccountFactory(ep, address(proofVerifier));
        bytes memory helperCode = vm.parseJsonBytes(
            vm.readFile("out/LeanSphincsFrameVerify.yul/LeanSphincsFrameVerify.json"), ".bytecode.object");
        address helper;
        assembly { helper := create(0, add(helperCode, 0x20), mload(helperCode)) }
        LeanSphincsFrameAccountFactory f3 = new LeanSphincsFrameAccountFactory(ep, helper, address(proofVerifier));
        SimpleAccountFactory fe = new SimpleAccountFactory(ep);
        RECIPIENT.transfer(1 wei); // the recipient exists, so no transfer pays for creating it
        vm.stopBroadcast();

        // stand-alone verification, as transactions (tx 1: ABI verifier, tx 2: PROOF-frame verifier)
        bytes memory sig = _sign(keccak256("verify"));
        vm.broadcast(bundlerKey);
        (bool ok,) = address(verifier).call(abi.encodeCall(LeanSphincsVerifier.verify, (pk, keccak256("verify"), sig)));
        vm.broadcast(bundlerKey);
        (ok,) = address(proofVerifier).call(abi.encodePacked(pk, keccak256("verify"), sig));
        ok;

        // variant 1
        _leanRun(f1.getAddress(pk, 0), abi.encodePacked(address(f1), abi.encodeCall(f1.createAccount, (pk, 0))));

        // variant 2, created with an ECDSA key: leanSPHINCS-signed ops, then ECDSA-signed ops
        (address eo, uint256 ek) = makeAddrAndKey("dual-key ecdsa owner");
        _leanRun(f2.getAddress(pk, eo, 0), abi.encodePacked(address(f2), abi.encodeCall(f2.createAccount, (pk, eo, 0))));
        address d2 = f2.getAddress(pk, eo, 1);
        _fund(d2);
        PackedUserOperation memory op = _op(d2, abi.encodePacked(address(f2), abi.encodeCall(f2.createAccount, (pk, eo, 1))));
        op.signature = _ecdsaSig(ek, ep.getUserOpHash(op));
        _send(op);
        for (uint256 i = 0; i < 2; i++) {
            op = _op(d2, "");
            op.signature = _ecdsaSig(ek, ep.getUserOpHash(op));
            _send(op);
        }

        // variant 3, through ERC-4337
        _leanRun(f3.getAddress(pk, 0), abi.encodePacked(address(f3), abi.encodeCall(f3.createAccount, (pk, 0))));

        // baseline: eth-infinitism ECDSA SimpleAccount
        (address owner, uint256 key) = makeAddrAndKey("ecdsa owner");
        address es = fe.getAddress(owner, 0);
        _fund(es);
        op = _op(es, abi.encodePacked(address(fe), abi.encodeCall(fe.createAccount, (owner, 0))));
        op.signature = _ecdsaSig(key, ep.getUserOpHash(op));
        _send(op);
        for (uint256 i = 0; i < 2; i++) {
            op = _op(es, "");
            op.signature = _ecdsaSig(key, ep.getUserOpHash(op));
            _send(op);
        }
    }
}
