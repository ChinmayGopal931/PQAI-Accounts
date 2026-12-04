// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "account-abstraction/core/EntryPoint.sol";
import "account-abstraction/accounts/SimpleAccountFactory.sol";
import "../src/LeanSphincsAsm.sol";
import "../src/LeanSphincsSimpleAccountFactory.sol";

/// Real transactions on a local anvil node, so the gas numbers are receipt gasUsed (intrinsic and
/// calldata gas included). See README "Gas". Run with script/gas-report.sh.
contract GasReport is Script {
    string constant LSK = "signers/leansphincs-keccak/target/release/lsk";
    bytes32 constant SEED = keccak256("gas report seed");

    EntryPoint ep;
    address payable bundler;
    uint256 bundlerKey;

    function _sign(bytes32 m) internal returns (bytes32 s, bytes32 r, bytes memory sig) {
        string[] memory cmd = new string[](5);
        cmd[0] = LSK; cmd[1] = "sign"; cmd[2] = vm.toString(SEED); cmd[3] = "8"; cmd[4] = vm.toString(m);
        return abi.decode(vm.ffi(cmd), (bytes32, bytes32, bytes));
    }

    function _op(address sender, bytes memory initCode, bytes memory callData) internal view returns (PackedUserOperation memory op) {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = callData;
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

    function run() external {
        bundlerKey = vm.envUint("BUNDLER_KEY");
        bundler = payable(vm.addr(bundlerKey));
        address payable recipient = payable(address(0xBEEF));

        vm.startBroadcast(bundlerKey);
        ep = new EntryPoint();
        LeanSphincsAsm verifier = new LeanSphincsAsm();
        LeanSphincsSimpleAccountFactory f = new LeanSphincsSimpleAccountFactory(ep, address(verifier));
        SimpleAccountFactory ef = new SimpleAccountFactory(ep);
        vm.stopBroadcast();

        // leanSphincs account: deploy + transfer, then two plain transfers
        (bytes32 pkSeed, bytes32 pkRoot,) = _sign(bytes32(0));
        address sender = f.getAddress(pkSeed, pkRoot, 0);
        vm.broadcast(bundlerKey);
        payable(sender).transfer(1 ether);
        bytes memory transfer = abi.encodeCall(BaseAccount.execute, (recipient, 0.01 ether, ""));
        PackedUserOperation memory op =
            _op(sender, abi.encodePacked(address(f), abi.encodeCall(f.createAccount, (pkSeed, pkRoot, 0))), transfer);
        (,, op.signature) = _sign(ep.getUserOpHash(op));
        _send(op); // tx: leanSphincs deploy + transfer
        for (uint256 i = 0; i < 2; i++) {
            op = _op(sender, "", transfer);
            (,, op.signature) = _sign(ep.getUserOpHash(op));
            _send(op); // tx: leanSphincs transfer
        }

        // ECDSA SimpleAccount, same operations
        (address owner, uint256 key) = makeAddrAndKey("ecdsa owner");
        address esender = ef.getAddress(owner, 0);
        vm.broadcast(bundlerKey);
        payable(esender).transfer(1 ether);
        op = _op(esender, abi.encodePacked(address(ef), abi.encodeCall(ef.createAccount, (owner, 0))), transfer);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, ep.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
        _send(op); // tx: ECDSA deploy + transfer
        for (uint256 i = 0; i < 2; i++) {
            op = _op(esender, "", transfer);
            (v, r, s) = vm.sign(key, ep.getUserOpHash(op));
            op.signature = abi.encodePacked(r, s, v);
            _send(op); // tx: ECDSA transfer
        }
    }
}
