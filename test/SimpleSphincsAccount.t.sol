// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./utils/AccountTestBase.sol";
import "./frame/FrameEmulator.sol";
import "../src/EcdsaProofVerifier.sol";
import "../src/SimpleSphincsAccount.sol";
import "../src/SimpleSphincsAccountFactory.sol";

/// @notice SimpleSphincsAccount through a real EntryPoint (ERC-4337) and through EIP-8141 frame
///         transactions (FrameTxSim with the emulator build of the instruction helper).
contract SimpleSphincsAccountTest is AccountTestBase, FrameTxSim {
    SimpleSphincsAccountFactory factory;
    address helper;
    address ecdsaVerifier;

    uint256 recoveryPk = uint256(keccak256("recovery key"));
    address recovery;

    function setUp() public {
        _setUpBase();
        _setUpFrames();
        helper = _create(vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-ops-emu.initcode"))));
        ecdsaVerifier = address(new EcdsaProofVerifier());
        factory = new SimpleSphincsAccountFactory(entryPoint, helper, verifier, ecdsaVerifier);
        recovery = vm.addr(recoveryPk);
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly { a := create(0, add(code, 0x20), mload(code)) }
        require(a != address(0), "deploy failed");
    }

    function _initCode(uint256 salt) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (publicKey, recovery, salt)));
    }

    function _deployed(uint256 salt) internal returns (SimpleSphincsAccount a) {
        vm.prank(address(entryPoint.senderCreator()));
        a = factory.createAccount(publicKey, recovery, salt);
        vm.deal(address(a), 10 ether);
    }

    function _runSphincs(PackedUserOperation memory op, bytes32 seed) internal {
        op.signature = bytes.concat(hex"00", _sign(seed, entryPoint.getUserOpHash(op)));
        _handle(op);
    }

    function _recoverySig(PackedUserOperation memory op, uint256 key) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, entryPoint.getUserOpHash(op));
        return abi.encodePacked(uint8(0x01), r, s, v);
    }

    function _expectAA24(PackedUserOperation memory op) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    // ------------------------------------------------------------------ ERC-4337

    function testDeployAndTransfer() public {
        address sender = factory.getAddress(publicKey, recovery, 0);
        vm.deal(sender, 10 ether);
        _runSphincs(_op(sender, _initCode(0), _execute(recipient, 1 ether, "")), SEED);
        assertEq(recipient.balance, 1 ether);
        SimpleSphincsAccount a = SimpleSphincsAccount(payable(sender));
        assertEq(a.owner(), publicKey);
        assertEq(a.recoveryKey(), recovery);
    }

    function testSignatureTypes() public {
        SimpleSphincsAccount a = _deployed(0);
        PackedUserOperation memory op = _op(address(a), "", "");
        bytes memory sig = _sign(SEED, entryPoint.getUserOpHash(op));
        op.signature = sig; // untyped
        _expectAA24(op);
        op.signature = bytes.concat(hex"01", sig); // wrong type
        _expectAA24(op);
        op.signature = bytes.concat(hex"02", sig); // no aggregator type
        _expectAA24(op);
        op.signature = bytes.concat(hex"00", _sign(SEED2, entryPoint.getUserOpHash(op))); // wrong key
        _expectAA24(op);
        op.signature = _recoverySig(op, recoveryPk + 1); // ECDSA, but not the recovery key
        _expectAA24(op);
    }

    /// The recovery key exits once: it is burned in validation, and the same operation installs a new one.
    function testRecoveryKeyExitBurnsIt() public {
        SimpleSphincsAccount a = _deployed(0);
        address newRecovery = makeAddr("new recovery key");
        PackedUserOperation memory op = _op(address(a), "", abi.encodeCall(BaseAccount.executeBatch, (_batch(
            address(a), abi.encodeCall(SimpleSphincsAccount.setRecoveryKey, (newRecovery)),
            recipient, 5 ether))));
        op.signature = _recoverySig(op, recoveryPk);
        _handle(op);
        assertEq(recipient.balance, 5 ether);
        assertEq(a.recoveryKey(), newRecovery, "burned in validation, replaced in execution");

        // the old key no longer works
        PackedUserOperation memory op2 = _op(address(a), "", _execute(recipient, 1 ether, ""));
        op2.signature = _recoverySig(op2, recoveryPk);
        _expectAA24(op2);
    }

    function testRecoveryBurnedEvenIfExecutionReverts() public {
        SimpleSphincsAccount a = _deployed(0);
        PackedUserOperation memory op = _op(address(a), "", _execute(recipient, 100 ether, ""));
        op.signature = _recoverySig(op, recoveryPk);
        _handle(op);
        assertEq(a.recoveryKey(), address(0));
        // and the leanSPHINCS key still works; it can install a new recovery key
        address newRecovery = makeAddr("new recovery key");
        _runSphincs(_op(address(a), "", _execute(address(a), 0,
            abi.encodeCall(SimpleSphincsAccount.setRecoveryKey, (newRecovery)))), SEED);
        assertEq(a.recoveryKey(), newRecovery);
    }

    function _batch(address t1, bytes memory d1, address t2, uint256 v2) internal pure returns (BaseAccount.Call[] memory c) {
        c = new BaseAccount.Call[](2);
        c[0] = BaseAccount.Call(t1, 0, d1);
        c[1] = BaseAccount.Call(t2, v2, "");
    }

    function testErc1271IsLeanSphincsOnlyAndBoundToTheAccount() public {
        SimpleSphincsAccount a = _deployed(0);
        SimpleSphincsAccount b = _deployed(1); // same key, another account
        bytes32 h = keccak256("permit2 order");
        bytes memory sig = bytes.concat(hex"00", _sign(SEED, a.replaySafeHash(h)));
        assertEq(a.isValidSignature(h, sig), IERC1271.isValidSignature.selector);
        assertEq(b.isValidSignature(h, sig), bytes4(0xffffffff), "not valid for another account");
        assertEq(a.isValidSignature(keccak256("other"), sig), bytes4(0xffffffff));
        // a signature over the raw hash is not accepted
        assertEq(a.isValidSignature(h, bytes.concat(hex"00", _sign(SEED, h))), bytes4(0xffffffff));
        // never ECDSA, not even the recovery key
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(recoveryPk, a.replaySafeHash(h));
        assertEq(a.isValidSignature(h, abi.encodePacked(uint8(1), r, s, v)), bytes4(0xffffffff));
        assertEq(a.isValidSignature(h, abi.encodePacked(r, s, v)), bytes4(0xffffffff));
    }

    function testInitialization() public {
        SimpleSphincsAccount a = _deployed(0);
        vm.expectRevert(SimpleSphincsAccount.UseInitializeWithRecoveryKey.selector);
        a.initialize(publicKey);
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        a.initialize(publicKey, recovery);
        // no recovery key is allowed
        vm.prank(address(entryPoint.senderCreator()));
        SimpleSphincsAccount c = factory.createAccount(publicKey, address(0), 3);
        assertEq(c.recoveryKey(), address(0));
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsSimpleAccount.NotOwner.selector, address(this), address(a)));
        a.setRecoveryKey(address(this));
    }

    // ------------------------------------------------------------------ EIP-8141 frame transactions

    function _f(uint8 mode, uint8 flags, address target, bytes memory data) internal pure returns (Frame memory) {
        return Frame(mode, flags, target, data, 0, 0, 0);
    }

    function _sphincsProof(address v, bytes32 key) internal pure returns (Frame memory) {
        return _f(PROOF, 0, v, bytes.concat(key, bytes32(0), new bytes(7740)));
    }

    function _ecdsaProof(address v, address key) internal pure returns (Frame memory) {
        return _f(PROOF, 0, v, bytes.concat(bytes32(uint256(uint160(key))), bytes32(0), new bytes(65)));
    }

    function _verifyFrame(uint8 flags) internal pure returns (Frame memory) {
        return _f(VERIFY, flags, address(0), "");
    }

    function _setRecoveryFrame(address newKey) internal pure returns (Frame memory f) {
        f = _f(SENDER, 0, address(0), abi.encodeCall(SimpleSphincsAccount.setRecoveryKey, (newKey)));
        f.executionLimit = 40_000;
    }

    function _incFrame() internal view returns (Frame memory) {
        return _f(SENDER, 0, address(counter), abi.encodeCall(Counter.inc, ()));
    }

    function _list(Frame memory a, Frame memory b, Frame memory c) internal pure returns (Frame[] memory f) {
        f = new Frame[](3);
        (f[0], f[1], f[2]) = (a, b, c);
    }

    function _list(Frame memory a, Frame memory b, Frame memory c, Frame memory d) internal pure returns (Frame[] memory f) {
        f = new Frame[](4);
        (f[0], f[1], f[2], f[3]) = (a, b, c, d);
    }

    /// Signs the signature hash into every proof frame, by its length: leanSPHINCS with `seed`, or
    /// secp256k1 (v || r || s) with `ecdsaKey`.
    function _signAndRun(address sender, Frame[] memory frames, bytes32 seed, uint256 ecdsaKey) internal {
        bytes32 h = _sigHash(sender, 0, frames);
        for (uint256 i = 0; i < frames.length; i++) {
            if (frames[i].mode != PROOF) continue;
            bytes memory d = frames[i].data;
            bytes memory proof;
            if (d.length == 7804) {
                proof = _sign(seed, h);
            } else {
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(ecdsaKey, h);
                proof = abi.encodePacked(v - 27, r, s);
            }
            for (uint256 j = 0; j < proof.length; j++) d[64 + j] = proof[j];
        }
        _runFrameTx(sender, h, frames);
    }

    function signAndRunExternal(address sender, Frame[] memory f, bytes32 seed, uint256 ecdsaKey) external {
        _signAndRun(sender, f, seed, ecdsaKey);
    }

    /// [proof, deploy, self_verify, user_op] with the leanSPHINCS key, before and after enshrinement.
    function testFrameTxWithLeanSphincs() public {
        address sender = factory.getAddress(publicKey, recovery, 0);
        Frame memory deploy = _f(DEFAULT, 0, address(factory), abi.encodeCall(factory.createAccount, (publicKey, recovery, 0)));
        _signAndRun(sender, _list(_sphincsProof(verifier, publicKey), deploy, _verifyFrame(3), _incFrame()), SEED, 0);
        assertEq(emu.payer(), sender);
        assertEq(counter.count(), 1);
        _signAndRun(sender, _list(_sphincsProof(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(3), _incFrame()), SEED, 0);
        assertEq(counter.count(), 2);
        assertEq(SimpleSphincsAccount(payable(sender)).recoveryKey(), recovery, "recovery key untouched");
    }

    /// The recovery key through a frame transaction: approved only together with the frame that
    /// replaces it, so it is retired once revealed. Contract verifier, then the protocol verifier.
    function testFrameTxRecovery() public {
        SimpleSphincsAccount a = _deployed(0);
        address safe = makeAddr("new home");
        _signAndRun(address(a), _list(_ecdsaProof(ecdsaVerifier, recovery), _verifyFrame(3), _setRecoveryFrame(address(0)),
            _f(SENDER, 0, address(0), _execute(safe, 1 ether, ""))), bytes32(0), recoveryPk);
        assertEq(safe.balance, 1 ether);
        assertEq(a.recoveryKey(), address(0), "burned by the SENDER frame");

        // install a new one with the leanSPHINCS key, then recover with it through the protocol verifier
        uint256 rk2 = uint256(keccak256("recovery key 2"));
        _signAndRun(address(a), _list(_sphincsProof(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(3),
            _setRecoveryFrame(vm.addr(rk2))), SEED, 0);
        assertEq(a.recoveryKey(), vm.addr(rk2));
        address rk3 = makeAddr("recovery key 3");
        _signAndRun(address(a), _list(_ecdsaProof(ENSHRINED_SECP256K1, vm.addr(rk2)), _verifyFrame(3),
            _setRecoveryFrame(rk3), _incFrame()), bytes32(0), rk2);
        assertEq(a.recoveryKey(), rk3, "replaced");
        assertEq(counter.count(), 1);
    }

    function testFrameTxRecoveryRejections() public {
        SimpleSphincsAccount a = _deployed(0);
        address s = address(a);
        Frame memory proof = _ecdsaProof(ENSHRINED_SECP256K1, recovery);
        bytes memory noFrame = abi.encodeWithSelector(SimpleSphincsAccount.NoRecoveryFrame.selector);

        // no replacing frame, or the user op before it
        vm.expectRevert(noFrame);
        this.signAndRunExternal(s, _list(proof, _verifyFrame(3), _incFrame()), bytes32(0), recoveryPk);
        vm.expectRevert(noFrame);
        this.signAndRunExternal(s, _list(proof, _verifyFrame(3), _incFrame(), _setRecoveryFrame(address(0))), bytes32(0), recoveryPk);
        // "replacing" it with itself
        vm.expectRevert(noFrame);
        this.signAndRunExternal(s, _list(proof, _verifyFrame(3), _setRecoveryFrame(recovery)), bytes32(0), recoveryPk);
        // in an atomic batch, or short of gas
        Frame memory r = _setRecoveryFrame(address(0));
        r.flags = 4;
        vm.expectRevert(noFrame);
        this.signAndRunExternal(s, _list(proof, _verifyFrame(3), r, _incFrame()), bytes32(0), recoveryPk);
        r.flags = 0;
        r.executionLimit = 39_999;
        vm.expectRevert(noFrame);
        this.signAndRunExternal(s, _list(proof, _verifyFrame(3), r, _incFrame()), bytes32(0), recoveryPk);

        // an ECDSA claim by another key
        uint256 other = uint256(keccak256("other"));
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsFrameAccount.InvalidProof.selector));
        this.signAndRunExternal(s, _list(_ecdsaProof(ENSHRINED_SECP256K1, vm.addr(other)), _verifyFrame(3),
            _setRecoveryFrame(address(0))), bytes32(0), other);

        // with no recovery key, an ECDSA claim approves nothing
        vm.prank(address(entryPoint.senderCreator()));
        SimpleSphincsAccount c = factory.createAccount(publicKey, address(0), 3);
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsFrameAccount.InvalidProof.selector));
        this.signAndRunExternal(address(c), _list(_ecdsaProof(ENSHRINED_SECP256K1, recovery), _verifyFrame(3),
            _setRecoveryFrame(address(1))), bytes32(0), recoveryPk);
    }
}
