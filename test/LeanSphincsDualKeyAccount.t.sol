// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./utils/AccountTestBase.sol";
import "../src/LeanSphincsDualKeyAccount.sol";
import "../src/LeanSphincsDualKeyAccountFactory.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

/// @notice LeanSphincsDualKeyAccount end to end through a real EntryPoint.
contract LeanSphincsDualKeyAccountTest is AccountTestBase {
    LeanSphincsDualKeyAccountFactory factory;

    address ecdsa;
    uint256 ecdsaKey;

    function setUp() public {
        _setUpBase();
        factory = new LeanSphincsDualKeyAccountFactory(entryPoint, verifier);
        (ecdsa, ecdsaKey) = makeAddrAndKey("ecdsa owner");
    }

    // ------------------------------------------------------------------ helpers

    function _initCode(address eo, uint256 salt) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (pkSeed, pkRoot, eo, salt)));
    }

    function _ecdsaSign(uint256 key, bytes32 h) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, h);
        return abi.encodePacked(r, s, v);
    }

    function _runEcdsa(PackedUserOperation memory op) internal {
        op.signature = _ecdsaSign(ecdsaKey, entryPoint.getUserOpHash(op));
        _handle(op);
    }

    function _expectAA24(PackedUserOperation memory op) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    /// Deploys with the leanSphincs key signing the first UserOperation.
    function _deployed(address eo) internal returns (LeanSphincsDualKeyAccount account) {
        address sender = factory.getAddress(pkSeed, pkRoot, eo, 0);
        vm.deal(sender, 10 ether);
        _run(_op(sender, _initCode(eo, 0), ""), SEED);
        account = LeanSphincsDualKeyAccount(payable(sender));
        assertGt(sender.code.length, 0, "deployed");
    }

    function _transferOp(address sender) internal view returns (PackedUserOperation memory) {
        return _op(sender, "", _execute(recipient, 1 ether, ""));
    }

    // ------------------------------------------------------------------ creation

    function testCreateWithoutEcdsaKey() public {
        LeanSphincsDualKeyAccount account = _deployed(address(0));
        assertEq(account.ecdsaOwner(), address(0));

        // leanSphincs works
        _run(_transferOp(address(account)), SEED);
        assertEq(recipient.balance, 1 ether);

        // no ECDSA signature validates, whoever signs
        PackedUserOperation memory op = _transferOp(address(account));
        op.signature = _ecdsaSign(ecdsaKey, entryPoint.getUserOpHash(op));
        _expectAA24(op);

        // nothing to disable
        vm.prank(address(account));
        vm.expectRevert(LeanSphincsDualKeyAccount.NoEcdsaOwner.selector);
        account.disableEcdsaOwner();
    }

    function testCreateWithEcdsaKeyDeployedByEcdsaSignature() public {
        address sender = factory.getAddress(pkSeed, pkRoot, ecdsa, 0);
        assertTrue(sender != factory.getAddress(pkSeed, pkRoot, address(0), 0), "address commits to the ECDSA key");
        vm.deal(sender, 10 ether);
        // the very first UserOperation (with initCode) may already be signed by the ECDSA key
        _runEcdsa(_op(sender, _initCode(ecdsa, 0), _execute(recipient, 1 ether, "")));
        LeanSphincsDualKeyAccount account = LeanSphincsDualKeyAccount(payable(sender));
        assertEq(account.ecdsaOwner(), ecdsa);
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ either key, full access

    function testEitherKeyValidates() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        _run(_transferOp(address(account)), SEED);
        _runEcdsa(_transferOp(address(account)));
        assertEq(recipient.balance, 2 ether);

        // a different ECDSA key, or the right one over another hash, fails
        (, uint256 otherKey) = makeAddrAndKey("someone else");
        PackedUserOperation memory op = _transferOp(address(account));
        bytes32 h = entryPoint.getUserOpHash(op);
        op.signature = _ecdsaSign(otherKey, h);
        _expectAA24(op);
        op.signature = _ecdsaSign(ecdsaKey, h ^ bytes32(uint256(1)));
        _expectAA24(op);
        // malformed 65-byte signatures fail without reverting (bad v, high s)
        op.signature = _ecdsaSign(ecdsaKey, h);
        op.signature[64] = bytes1(uint8(5));
        _expectAA24(op);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecdsaKey, h);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        op.signature = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        _expectAA24(op);
    }

    function testEcdsaKeyActsDirectlyAsEoa() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        vm.startPrank(ecdsa);
        account.execute(recipient, 1 ether, "");
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](1);
        calls[0] = BaseAccount.Call(address(counter), 0, abi.encodeCall(Counter.inc, ()));
        account.executeBatch(calls);
        account.addDeposit{value: 0}();
        vm.stopPrank();
        assertEq(recipient.balance, 1 ether);
        assertEq(counter.count(), 1);

        vm.deal(address(this), 1 ether);
        account.addDeposit{value: 1 ether}();
        vm.prank(ecdsa);
        account.withdrawDepositTo(recipient, 0.5 ether);
        assertEq(recipient.balance, 1.5 ether);
    }

    /// Full access includes the ECDSA key replacing the leanSphincs key.
    function testEcdsaKeyCanRotateLeanSphincsKey() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        (bytes32 s2, bytes32 r2) = _publicKey(SEED2);
        _runEcdsa(_op(address(account), "", _execute(address(account), 0, abi.encodeCall(account.rotateOwnerKey, (s2, r2)))));
        (bytes32 s, bytes32 r) = account.owner();
        assertEq(s, s2);
        assertEq(r, r2);
        _run(_transferOp(address(account)), SEED2);
        assertEq(recipient.balance, 1 ether);
    }

    // ------------------------------------------------------------------ disabling ECDSA

    function _assertEcdsaDead(LeanSphincsDualKeyAccount account) internal {
        assertEq(account.ecdsaOwner(), address(0));

        _expectAA24(_withEcdsaSig(_transferOp(address(account))));

        vm.startPrank(ecdsa);
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, ecdsa, address(account), address(entryPoint)));
        account.execute(recipient, 1 ether, "");
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, ecdsa, address(account)));
        account.rotateOwnerKey(pkSeed, pkRoot);
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, ecdsa, address(account)));
        account.upgradeToAndCall(address(1), "");
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, ecdsa, address(account)));
        account.disableEcdsaOwner();
        vm.stopPrank();

        // the leanSphincs key still has full control
        uint256 before = recipient.balance;
        _run(_transferOp(address(account)), SEED);
        assertEq(recipient.balance, before + 1 ether);
    }

    function _withEcdsaSig(PackedUserOperation memory op) internal view returns (PackedUserOperation memory) {
        op.signature = _ecdsaSign(ecdsaKey, entryPoint.getUserOpHash(op));
        return op;
    }

    function testLeanSphincsKeyDisablesEcdsa() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        vm.expectEmit(address(account));
        emit LeanSphincsDualKeyAccount.EcdsaOwnerDisabled(ecdsa);
        _run(_op(address(account), "", _execute(address(account), 0, abi.encodeCall(account.disableEcdsaOwner, ()))), SEED);
        _assertEcdsaDead(account);
    }

    function testEcdsaKeyDisablesItselfThroughUserOp() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        _runEcdsa(_op(address(account), "", _execute(address(account), 0, abi.encodeCall(account.disableEcdsaOwner, ()))));
        _assertEcdsaDead(account);
    }

    function testEcdsaKeyDisablesItselfDirectly() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        vm.prank(ecdsa);
        account.disableEcdsaOwner();
        _assertEcdsaDead(account);
    }

    /// A UserOperation the ECDSA key signed before it was disabled is dead once it is.
    function testPendingEcdsaOpDiesWhenDisabled() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        PackedUserOperation memory pending = _transferOp(address(account));
        pending.nonce = entryPoint.getNonce(address(account), 1); // another nonce key, so the disable op doesn't consume it
        pending = _withEcdsaSig(pending);
        vm.prank(ecdsa);
        account.disableEcdsaOwner();
        _expectAA24(pending);
    }

    function testStrangersRejected() public {
        LeanSphincsDualKeyAccount account = _deployed(ecdsa);
        address stranger = makeAddr("stranger");
        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, address(account), address(entryPoint)));
        account.execute(recipient, 1 ether, "");
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, stranger, address(account)));
        account.disableEcdsaOwner();
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, stranger, address(account)));
        account.rotateOwnerKey(pkSeed, pkRoot);
        vm.stopPrank();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initializeDualKey(pkSeed, pkRoot, stranger);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(pkSeed, pkRoot);
    }

    /// A LeanSphincsSimpleAccount can be upgraded in place to the dual-key implementation
    /// (same slot 0); it keeps its leanSphincs key and has no ECDSA key.
    function testUpgradeFromSimpleAccountKeepsKey() public {
        LeanSphincsSimpleAccount simpleImpl = new LeanSphincsSimpleAccount(entryPoint, verifier);
        ERC1967Proxy proxy = new ERC1967Proxy(address(simpleImpl), abi.encodeCall(LeanSphincsSimpleAccount.initialize, (pkSeed, pkRoot)));
        LeanSphincsDualKeyAccount account = LeanSphincsDualKeyAccount(payable(address(proxy)));
        vm.deal(address(account), 10 ether);
        _run(_op(address(account), "", _execute(address(account), 0,
            abi.encodeCall(account.upgradeToAndCall, (address(factory.accountImplementation()), "")))), SEED);
        (bytes32 s,) = account.owner();
        assertEq(s, pkSeed);
        assertEq(account.ecdsaOwner(), address(0));
        _run(_transferOp(address(account)), SEED);
        assertEq(recipient.balance, 1 ether);
    }
}
