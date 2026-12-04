// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./utils/AccountTestBase.sol";
import "account-abstraction/accounts/SimpleAccountFactory.sol";
import "../src/LeanSphincsSimpleAccount.sol";
import "../src/LeanSphincsSimpleAccountFactory.sol";

/// @notice LeanSphincsSimpleAccount end to end through a real EntryPoint, each userOpHash signed
///         by the reference leanSPHINCS signer over FFI (see AccountTestBase).
contract LeanSphincsSimpleAccountTest is AccountTestBase {
    string constant FIXTURE = "test/fixtures/ethlib-leansphincs-verify.json";

    LeanSphincsSimpleAccountFactory factory;

    function setUp() public {
        _setUpBase();
        factory = new LeanSphincsSimpleAccountFactory(entryPoint, verifier);
    }

    // ------------------------------------------------------------------ helpers

    function _initCode(bytes32 pk, uint256 salt) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (pk, salt)));
    }

    function _deployed() internal returns (LeanSphincsSimpleAccount account) {
        address sender = factory.getAddress(publicKey, 0);
        vm.deal(sender, 10 ether);
        _run(_op(sender, _initCode(publicKey, 0), ""), SEED);
        account = LeanSphincsSimpleAccount(payable(sender));
        assertGt(sender.code.length, 0, "deployed");
    }

    // ------------------------------------------------------------------ end to end

    /// First UserOperation: initCode deploys the account, callData sends 1 ether.
    function testDeployAndTransferViaInitCode() public {
        address sender = factory.getAddress(publicKey, 0);
        assertEq(sender.code.length, 0);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory op =
            _op(sender, _initCode(publicKey, 0), _execute(recipient, 1 ether, ""));
        _run(op, SEED);

        assertEq(recipient.balance, 1 ether, "transfer executed");
        LeanSphincsSimpleAccount account = LeanSphincsSimpleAccount(payable(sender));
        assertEq(account.owner(), publicKey);
        assertEq(account.proofVerifier(), verifier);
        assertEq(address(account.entryPoint()), address(entryPoint));
        assertEq(op.signature.length, 7740, "leanSPHINCS signature size");
    }

    /// A steady-state UserOperation on a deployed account: one transfer. (Gas: script/gas-report.sh.)
    function testTransferOnDeployedAccount() public {
        LeanSphincsSimpleAccount account = _deployed();
        _run(_op(address(account), "", _execute(recipient, 1 ether, "")), SEED);
        assertEq(recipient.balance, 1 ether);
    }

    function testExecuteBatch() public {
        LeanSphincsSimpleAccount account = _deployed();
        BaseAccount.Call[] memory calls = new BaseAccount.Call[](3);
        calls[0] = BaseAccount.Call(address(counter), 0, abi.encodeCall(Counter.inc, ()));
        calls[1] = BaseAccount.Call(address(counter), 1 wei, abi.encodeCall(Counter.inc, ()));
        calls[2] = BaseAccount.Call(recipient, 0.5 ether, "");
        _run(_op(address(account), "", abi.encodeCall(BaseAccount.executeBatch, (calls))), SEED);
        assertEq(counter.count(), 2);
        assertEq(address(counter).balance, 1 wei);
        assertEq(recipient.balance, 0.5 ether);
    }

    /// A signature by another key, or by the right key over another hash, fails validation and
    /// the EntryPoint rejects the bundle with AA24 (not a revert inside the account).
    function testHandleOpsRejectsWrongSignature() public {
        LeanSphincsSimpleAccount account = _deployed();
        PackedUserOperation memory op = _op(address(account), "", _execute(recipient, 1 ether, ""));
        bytes32 h = entryPoint.getUserOpHash(op);

        op.signature = _sign(SEED2, h); // wrong key
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);

        op.signature = _sign(SEED, h ^ bytes32(uint256(1))); // right key, other message
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);

        op.signature = ""; // wrong length: SIG_VALIDATION_FAILED, not a revert
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);

        assertEq(recipient.balance, 0);
    }

    /// The same signed UserOperation cannot run twice (EntryPoint nonce), as with SimpleAccount.
    function testReplayRejected() public {
        LeanSphincsSimpleAccount account = _deployed();
        PackedUserOperation memory op = _op(address(account), "", _execute(recipient, 1 ether, ""));
        _run(op, SEED);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA25 invalid account nonce"));
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }

    function testRotateOwnerKey() public {
        LeanSphincsSimpleAccount account = _deployed();
        bytes32 pk2 = _publicKey(SEED2);

        _run(_op(address(account), "", _execute(address(account), 0, abi.encodeCall(account.rotateOwnerKey, (pk2)))), SEED);
        assertEq(account.owner(), pk2);

        // the old key no longer validates
        PackedUserOperation memory op = _op(address(account), "", _execute(recipient, 1 ether, ""));
        op.signature = _sign(SEED, entryPoint.getUserOpHash(op));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);

        // the new one does
        _run(op, SEED2);
        assertEq(recipient.balance, 1 ether);
    }

    function testWithdrawDepositThroughUserOp() public {
        LeanSphincsSimpleAccount account = _deployed();
        account.addDeposit{value: 1 ether}();
        uint256 deposit = account.getDeposit();
        assertGe(deposit, 1 ether);
        _run(_op(address(account), "", _execute(address(account), 0,
            abi.encodeCall(account.withdrawDepositTo, (recipient, 0.4 ether)))), SEED);
        assertEq(recipient.balance, 0.4 ether);
    }

    function testUpgradeThroughUserOp() public {
        LeanSphincsSimpleAccount account = _deployed();
        LeanSphincsSimpleAccount impl2 = new LeanSphincsSimpleAccount(entryPoint, verifier);
        _run(_op(address(account), "", _execute(address(account), 0,
            abi.encodeCall(account.upgradeToAndCall, (address(impl2), "")))), SEED);
        bytes32 implSlot = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
        assertEq(address(uint160(uint256(vm.load(address(account), implSlot)))), address(impl2));
        // the key survives the upgrade
        assertEq(account.owner(), publicKey);
    }

    // ------------------------------------------------------------------ access control

    function testDirectCallsRejected() public {
        LeanSphincsSimpleAccount account = _deployed();
        address stranger = makeAddr("stranger");
        vm.startPrank(stranger);

        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, address(account), address(entryPoint)));
        account.execute(recipient, 1 ether, "");

        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, address(account), address(entryPoint)));
        account.executeBatch(new BaseAccount.Call[](0));

        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, stranger, address(account)));
        account.withdrawDepositTo(payable(stranger), 1);

        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, stranger, address(account)));
        account.rotateOwnerKey(publicKey);

        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, stranger, address(account)));
        account.upgradeToAndCall(address(1), "");

        PackedUserOperation memory op;
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, address(account), address(entryPoint)));
        account.validateUserOp(op, bytes32(0), 0);
        vm.stopPrank();

        // the EntryPoint itself may not call the owner-only functions directly either
        vm.prank(address(entryPoint));
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, address(entryPoint), address(account)));
        account.rotateOwnerKey(publicKey);
    }

    function testInitializeOnlyOnce() public {
        LeanSphincsSimpleAccount account = _deployed();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        account.initialize(publicKey);
        LeanSphincsSimpleAccount impl = factory.accountImplementation();
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        impl.initialize(publicKey);
    }

    // ------------------------------------------------------------------ factory

    function testFactory() public {
        address predicted = factory.getAddress(publicKey, 7);
        assertTrue(predicted != factory.getAddress(publicKey, 8), "salt changes the address");

        vm.expectRevert(abi.encodeWithSelector(
            LeanSphincsSimpleAccountFactory.NotSenderCreator.selector, address(this), address(factory), address(entryPoint.senderCreator())));
        factory.createAccount(publicKey, 7);

        vm.startPrank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount a = factory.createAccount(publicKey, 7);
        assertEq(address(a), predicted);
        assertEq(address(factory.createAccount(publicKey, 7)), predicted, "idempotent");

        vm.expectRevert(LeanSphincsSimpleAccount.ZeroPublicKey.selector);
        factory.createAccount(bytes32(0), 7);
        vm.stopPrank();

        vm.expectRevert(LeanSphincsSimpleAccount.ZeroPublicKey.selector);
        factory.getAddress(bytes32(0), 7);
    }

    // ------------------------------------------------------------------ validateUserOp in isolation

    /// The valid EthLib f0e41b61 verify vectors (see test/LeanSphincsVerifier.t.sol).
    function _fixtures() internal view returns (bytes32[] memory pks, bytes32[] memory ms, bytes[] memory sigs) {
        string memory json = vm.readFile(FIXTURE);
        pks = new bytes32[](3);
        ms = new bytes32[](3);
        sigs = new bytes[](3);
        uint256 n;
        for (uint256 i = 0; n < 3; i++) {
            string memory v = string.concat(".vectors[", vm.toString(i), "].");
            if (!vm.parseJsonBool(json, string.concat(v, "valid"))) continue;
            pks[n] = vm.parseJsonBytes32(json, string.concat(v, "publicKey"));
            ms[n] = vm.parseJsonBytes32(json, string.concat(v, "message"));
            sigs[n] = vm.parseJsonBytes(json, string.concat(v, "signature"));
            n++;
        }
    }

    function _validate(LeanSphincsSimpleAccount account, bytes32 hash, bytes memory sig)
        internal returns (uint256 result)
    {
        PackedUserOperation memory op;
        op.sender = address(account);
        op.signature = sig;
        vm.prank(address(entryPoint));
        result = account.validateUserOp(op, hash, 0);
    }

    /// EthLib's own valid vectors validate on accounts holding their keys; any change to the
    /// signature, the hash or the key gives SIG_VALIDATION_FAILED and never a revert.
    function testValidateUserOpKnownAnswers() public {
        (bytes32[] memory pks, bytes32[] memory hashes, bytes[] memory sigs) = _fixtures();
        LeanSphincsSimpleAccount[] memory accounts = new LeanSphincsSimpleAccount[](3);
        vm.startPrank(address(entryPoint.senderCreator()));
        for (uint256 i = 0; i < 3; i++) accounts[i] = factory.createAccount(pks[i], i);
        vm.stopPrank();

        for (uint256 i = 0; i < 3; i++) {
            uint256 result = _validate(accounts[i], hashes[i], sigs[i]);
            assertEq(result, SIG_VALIDATION_SUCCESS, "known answer validates");
        }

        bytes memory sig0 = sigs[0];
        bytes memory tampered = bytes.concat(sig0);
        tampered[3000] ^= bytes1(0x01);
        uint256 res = _validate(accounts[0], hashes[0], tampered);
        assertEq(res, SIG_VALIDATION_FAILED, "tampered");

        res = _validate(accounts[0], hashes[0] ^ bytes32(uint256(1)), sig0);
        assertEq(res, SIG_VALIDATION_FAILED, "other hash");

        vm.prank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount other = factory.createAccount(publicKey, 99);
        res = _validate(other, hashes[0], sig0);
        assertEq(res, SIG_VALIDATION_FAILED, "other key");

        bytes memory truncated = new bytes(sig0.length - 1);
        for (uint256 j = 0; j < truncated.length; j++) truncated[j] = sig0[j];
        res = _validate(accounts[0], hashes[0], truncated);
        assertEq(res, SIG_VALIDATION_FAILED, "truncated");

        res = _validate(accounts[0], hashes[0], bytes.concat(sig0, hex"00"));
        assertEq(res, SIG_VALIDATION_FAILED, "one byte too long");

        res = _validate(accounts[0], hashes[0], "");
        assertEq(res, SIG_VALIDATION_FAILED, "empty");
    }

    /// Fuzzed garbage signatures never validate and never revert.
    function testFuzzGarbageSignatureFails(bytes calldata sig, bytes32 hash) public {
        vm.startPrank(address(entryPoint.senderCreator()));
        LeanSphincsSimpleAccount account = factory.createAccount(publicKey, 0);
        vm.stopPrank();
        uint256 res = _validate(account, hash, sig);
        assertEq(res, SIG_VALIDATION_FAILED);
    }

    // ------------------------------------------------------------------ baseline

    /// The same steady-state transfer on eth-infinitism's ECDSA SimpleAccount works on the same
    /// EntryPoint (sanity check for the harness).
    function testBaselineEcdsaSimpleAccount() public {
        SimpleAccountFactory f = new SimpleAccountFactory(entryPoint);
        (address owner, uint256 key) = makeAddrAndKey("ecdsa owner");
        address sender = f.getAddress(owner, 0);
        vm.deal(sender, 10 ether);

        PackedUserOperation memory op = _op(sender, abi.encodePacked(address(f), abi.encodeCall(f.createAccount, (owner, 0))), "");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, entryPoint.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
        _handle(op);

        op = _op(sender, "", _execute(recipient, 1 ether, ""));
        (v, r, s) = vm.sign(key, entryPoint.getUserOpHash(op));
        op.signature = abi.encodePacked(r, s, v);
        _handle(op);
        assertEq(recipient.balance, 1 ether);
    }
}
