// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./utils/AccountTestBase.sol";
import "./frame/FrameEmulator.sol";
import "../src/EcdsaProofVerifier.sol";
import "../src/SimpleBunkerModeAccount.sol";
import "../src/SimpleBunkerModeAccountFactory.sol";

/// @notice A contract verifier that accepts every proof: a claim from it proves nothing.
contract AnyProofVerifier {
    fallback() external {}
}

/// @notice A paymaster for frame transactions: its `pay` frame (VERIFY, flags 0x1) approves payment.
contract TestFramePaymaster {
    address immutable helper;

    constructor(address aHelper) { helper = aHelper; }

    fallback() external payable {
        if (msg.sender == FrameOps.ENTRY_POINT) FrameOps.approve(helper);
    }
}

/// @notice SimpleBunkerModeAccount through a real EntryPoint (ERC-4337) and through EIP-8141 frame
///         transactions (FrameTxSim with the emulator build of the instruction helper).
contract SimpleBunkerModeAccountTest is AccountTestBase, FrameTxSim {
    SimpleBunkerModeAccountFactory factory;
    address helper;
    address ecdsaVerifier;

    // keys: the wallet's rotating keys k[0], k[1], ... and the emergency key
    uint256[8] k;
    uint256 emergency;

    function setUp() public {
        _setUpBase();
        _setUpFrames();
        helper = _create(vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-ops-emu.initcode"))));
        ecdsaVerifier = address(new EcdsaProofVerifier());
        factory = new SimpleBunkerModeAccountFactory(entryPoint, helper, ecdsaVerifier);
        for (uint256 i = 0; i < k.length; i++) k[i] = uint256(keccak256(abi.encode("rotating key", i)));
        emergency = uint256(keccak256("emergency key"));
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly { a := create(0, add(code, 0x20), mload(code)) }
        require(a != address(0), "deploy failed");
    }

    function _initialKeys() internal view returns (address[] memory keys) {
        keys = new address[](2);
        (keys[0], keys[1]) = (vm.addr(k[0]), vm.addr(emergency));
    }

    function _initCode(uint256 salt) internal view returns (bytes memory) {
        return abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (_initialKeys(), salt)));
    }

    function _deployed() internal returns (SimpleBunkerModeAccount a) {
        vm.prank(address(entryPoint.senderCreator()));
        a = factory.createAccount(_initialKeys(), 0);
        vm.deal(address(a), 10 ether);
    }

    // ------------------------------------------------------------------ ERC-4337 signing

    /// The EIP-712 digest the account checks, computed independently of the account.
    function _bunkerDigest(address account, bytes32 userOpHash, address next) internal view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("SimpleBunkerModeAccount"), keccak256("1"), block.chainid, account));
        bytes32 structHash = keccak256(abi.encode(
            keccak256("BunkerUserOperation(bytes32 userOpHash,address nextSigner)"), userOpHash, next));
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    function _bunkerSig(PackedUserOperation memory op, uint256 signerKey, address next) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, _bunkerDigest(op.sender, entryPoint.getUserOpHash(op), next));
        return abi.encodePacked(next, r, s, v);
    }

    function _runBunker(PackedUserOperation memory op, uint256 signerKey, address next) internal {
        op.signature = _bunkerSig(op, signerKey, next);
        _handle(op);
    }

    function _expectAA24(PackedUserOperation memory op) internal {
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
    }

    // ------------------------------------------------------------------ ERC-4337

    function testDeployAndTransferRotatesKey() public {
        address sender = factory.getAddress(_initialKeys(), 0);
        vm.deal(sender, 10 ether);
        _runBunker(_op(sender, _initCode(0), _execute(recipient, 1 ether, "")), k[0], vm.addr(k[1]));
        SimpleBunkerModeAccount a = SimpleBunkerModeAccount(payable(sender));
        assertEq(recipient.balance, 1 ether);
        assertEq(a.keys(vm.addr(k[0])), 2, "signer retired");
        assertEq(a.keys(vm.addr(k[1])), 1, "next authorized");
        assertEq(a.keys(vm.addr(emergency)), 1, "emergency key untouched");
        // and on
        _runBunker(_op(sender, "", _execute(recipient, 1 ether, "")), k[1], vm.addr(k[2]));
        assertEq(recipient.balance, 2 ether);
        assertEq(a.keys(vm.addr(k[1])), 2);
        assertEq(a.keys(vm.addr(k[2])), 1);
    }

    function testRetiredKeyCannotSign() public {
        SimpleBunkerModeAccount a = _deployed();
        _runBunker(_op(address(a), "", ""), k[0], vm.addr(k[1]));
        PackedUserOperation memory op = _op(address(a), "", _execute(recipient, 1 ether, ""));
        op.signature = _bunkerSig(op, k[0], vm.addr(k[2]));
        _expectAA24(op);
        // a key that was never authorized cannot sign either
        op.signature = _bunkerSig(op, k[5], vm.addr(k[2]));
        _expectAA24(op);
    }

    function testNextSignerMustBeFresh() public {
        SimpleBunkerModeAccount a = _deployed();
        _runBunker(_op(address(a), "", ""), k[0], vm.addr(k[1]));
        PackedUserOperation memory op = _op(address(a), "", "");
        address[3] memory bad = [vm.addr(k[0]) /* retired */, vm.addr(emergency) /* authorized */, address(0)];
        for (uint256 i = 0; i < bad.length; i++) {
            op.signature = _bunkerSig(op, k[1], bad[i]);
            _expectAA24(op);
        }
        // signing hand-over to itself
        op.signature = _bunkerSig(op, k[1], vm.addr(k[1]));
        _expectAA24(op);
    }

    /// The signature commits to nextSigner: swapping it after signing fails.
    function testSignatureBindsNextSigner() public {
        SimpleBunkerModeAccount a = _deployed();
        PackedUserOperation memory op = _op(address(a), "", "");
        bytes memory sig = _bunkerSig(op, k[0], vm.addr(k[1]));
        address attacker = makeAddr("attacker key");
        for (uint256 i = 0; i < 20; i++) sig[i] = bytes20(attacker)[i];
        op.signature = sig;
        _expectAA24(op);
    }

    /// Rotation happens in validation: a reverting execution still retires the key.
    function testRotationSticksWhenExecutionReverts() public {
        SimpleBunkerModeAccount a = _deployed();
        // more ether than the account holds: execution reverts
        _runBunker(_op(address(a), "", _execute(recipient, 100 ether, "")), k[0], vm.addr(k[1]));
        assertEq(recipient.balance, 0);
        assertEq(a.keys(vm.addr(k[0])), 2);
        assertEq(a.keys(vm.addr(k[1])), 1);
    }

    function testMalformedSignaturesFail() public {
        SimpleBunkerModeAccount a = _deployed();
        PackedUserOperation memory op = _op(address(a), "", "");
        bytes memory sig = _bunkerSig(op, k[0], vm.addr(k[1]));
        // high s (the malleable twin of a valid signature)
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        bytes32 r;
        bytes32 s;
        assembly {
            r := mload(add(sig, 52))
            s := mload(add(sig, 84))
        }
        uint8 v = uint8(sig[84]);
        op.signature = abi.encodePacked(vm.addr(k[1]), r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        _expectAA24(op);
        // wrong lengths
        op.signature = abi.encodePacked(sig, uint8(0));
        _expectAA24(op);
        op.signature = "";
        _expectAA24(op);
    }

    /// The emergency key exits with one operation, from any plain ECDSA wallet, and is then retired.
    function testEmergencyExit() public {
        SimpleBunkerModeAccount a = _deployed();
        _runBunker(_op(address(a), "", ""), k[0], vm.addr(k[1]));
        address safe = makeAddr("new home");
        address next = makeAddr("emergency next key");
        _runBunker(_op(address(a), "", _execute(safe, 5 ether, "")), emergency, next);
        assertEq(safe.balance, 5 ether);
        assertEq(a.keys(vm.addr(emergency)), 2, "emergency key retired");
        assertEq(a.keys(vm.addr(k[1])), 1, "the rotating key still works");
    }

    function testErc1271Registry() public {
        SimpleBunkerModeAccount a = _deployed();
        bytes32 h = keccak256("permit2 order");
        assertEq(a.isValidSignature(h, ""), bytes4(0xffffffff));
        _runBunker(_op(address(a), "", _execute(address(a), 0,
            abi.encodeCall(SimpleBunkerModeAccount.addSignedHash, (h, block.timestamp + 1 days)))), k[0], vm.addr(k[1]));
        assertEq(a.isValidSignature(h, "anything"), IERC1271.isValidSignature.selector);
        assertEq(a.isValidSignature(keccak256("other"), ""), bytes4(0xffffffff));
        // expires
        vm.warp(block.timestamp + 1 days + 1);
        assertEq(a.isValidSignature(h, ""), bytes4(0xffffffff));
        // re-added, then revoked
        _runBunker(_op(address(a), "", _execute(address(a), 0,
            abi.encodeCall(SimpleBunkerModeAccount.addSignedHash, (h, type(uint256).max)))), k[1], vm.addr(k[2]));
        assertEq(a.isValidSignature(h, ""), IERC1271.isValidSignature.selector);
        _runBunker(_op(address(a), "", _execute(address(a), 0,
            abi.encodeCall(SimpleBunkerModeAccount.revokeSignedHash, (h)))), k[2], vm.addr(k[3]));
        assertEq(a.isValidSignature(h, ""), bytes4(0xffffffff));
        // nobody else can register
        vm.expectRevert(abi.encodeWithSelector(SimpleBunkerModeAccount.NotOwner.selector, address(this), address(a)));
        a.addSignedHash(h, type(uint256).max);
    }

    function testAccessControl() public {
        SimpleBunkerModeAccount a = _deployed();
        address stranger = makeAddr("stranger");
        vm.startPrank(stranger);
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, address(a), address(entryPoint)));
        a.execute(recipient, 1, "");
        vm.expectRevert(abi.encodeWithSelector(SimpleBunkerModeAccount.NotOwner.selector, stranger, address(a)));
        a.rotateSigner(vm.addr(k[0]), stranger);
        vm.expectRevert(abi.encodeWithSelector(SimpleBunkerModeAccount.NotOwner.selector, stranger, address(a)));
        a.upgradeToAndCall(address(1), "");
        vm.stopPrank();
        // keys cannot be re-initialized
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        a.initialize(_initialKeys());
    }

    function testUpgradeThroughOperation() public {
        SimpleBunkerModeAccount a = _deployed();
        SimpleBunkerModeAccount impl2 = new SimpleBunkerModeAccount(entryPoint, helper, ecdsaVerifier);
        _runBunker(_op(address(a), "", _execute(address(a), 0,
            abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (address(impl2), "")))), k[0], vm.addr(k[1]));
        bytes32 slot = vm.load(address(a), 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc);
        assertEq(address(uint160(uint256(slot))), address(impl2));
        assertEq(a.keys(vm.addr(k[1])), 1, "state kept");
    }

    function testFactory() public {
        address[] memory none = new address[](0);
        vm.startPrank(address(entryPoint.senderCreator()));
        vm.expectRevert();
        factory.createAccount(none, 0);
        address[] memory zero = new address[](1);
        vm.expectRevert();
        factory.createAccount(zero, 0);
        // idempotent, and the deploy-frame path gives the same address
        address predicted = factory.getAddress(_initialKeys(), 7);
        assertEq(address(factory.createAccount(_initialKeys(), 7)), predicted);
        assertEq(address(factory.createAccount(_initialKeys(), 7)), predicted);
        vm.stopPrank();
        vm.prank(ENTRY_POINT_8141);
        assertEq(address(factory.createAccount(_initialKeys(), 8)), factory.getAddress(_initialKeys(), 8));
        vm.expectRevert();
        factory.createAccount(_initialKeys(), 9);
    }

    // ------------------------------------------------------------------ EIP-8141 frame transactions

    uint256 constant ROT_GAS = 60_000;
    uint256 constant ROT_STATE = 100_000;

    function _f(uint8 mode, uint8 flags, address target, bytes memory data) internal pure returns (Frame memory) {
        return Frame(mode, flags, target, data, 0, 0, 0);
    }

    /// A secp256k1 proof frame for `signerKey`; msg = 0 (the signature hash), proof filled in by _signAndRun.
    function _ecdsaProof(address verifierAddr, uint256 signerKey) internal pure returns (Frame memory) {
        return _f(PROOF, 0, verifierAddr, bytes.concat(bytes32(uint256(uint160(vm.addr(signerKey)))), bytes32(0), new bytes(65)));
    }

    function _deployFrame(uint256 salt) internal view returns (Frame memory) {
        return _f(DEFAULT, 0, address(factory), abi.encodeCall(factory.createAccount, (_initialKeys(), salt)));
    }

    function _verifyFrame(uint8 flags) internal pure returns (Frame memory) {
        return _f(VERIFY, flags, address(0), "");
    }

    function _rotateFrame(uint256 signerKey, address next) internal pure returns (Frame memory f) {
        f = _f(SENDER, 0, address(0), abi.encodeCall(SimpleBunkerModeAccount.rotateSigner, (vm.addr(signerKey), next)));
        (f.executionLimit, f.stateLimit) = (ROT_GAS, ROT_STATE);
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

    function _list(Frame memory a, Frame memory b, Frame memory c, Frame memory d, Frame memory e)
        internal pure returns (Frame[] memory f)
    {
        f = new Frame[](5);
        (f[0], f[1], f[2], f[3], f[4]) = (a, b, c, d, e);
    }

    /// Signs the signature hash with `signerKey` into every proof frame (v || r || s), then runs it.
    function _signAndRun(address sender, Frame[] memory frames, uint256 signerKey) internal {
        bytes32 h = _sigHash(sender, 0, frames);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, h);
        bytes memory proof = abi.encodePacked(v - 27, r, s);
        for (uint256 i = 0; i < frames.length; i++) {
            if (frames[i].mode != PROOF) continue;
            bytes memory d = frames[i].data;
            for (uint256 j = 0; j < 65; j++) d[64 + j] = proof[j];
        }
        _runFrameTx(sender, h, frames);
    }

    function signAndRunExternal(address sender, Frame[] memory f, uint256 signerKey) external {
        _signAndRun(sender, f, signerKey);
    }

    /// [proof, deploy, self_verify, rotate, user_op] with the contract verifier (before
    /// SECP256K1_VERIFIER exists), then with the protocol verifier: no upgrade in between.
    function testFrameTxDeployRotateAndExecute() public {
        address sender = factory.getAddress(_initialKeys(), 0);
        _signAndRun(sender, _list(_ecdsaProof(ecdsaVerifier, k[0]), _deployFrame(0), _verifyFrame(3),
            _rotateFrame(k[0], vm.addr(k[1])), _incFrame()), k[0]);
        SimpleBunkerModeAccount a = SimpleBunkerModeAccount(payable(sender));
        assertEq(emu.payer(), sender, "self_verify approved execution and payment");
        assertTrue(lastSenderFrameOk);
        assertEq(counter.count(), 1, "user_op ran as the account");
        assertEq(a.keys(vm.addr(k[0])), 2, "rotated in the SENDER frame");
        assertEq(a.keys(vm.addr(k[1])), 1);

        _signAndRun(sender, _list(_ecdsaProof(ENSHRINED_SECP256K1, k[1]), _verifyFrame(3),
            _rotateFrame(k[1], vm.addr(k[2])), _incFrame()), k[1]);
        assertEq(counter.count(), 2);
        assertEq(a.keys(vm.addr(k[1])), 2);
        assertEq(a.keys(vm.addr(k[2])), 1);
    }

    /// One account, both systems, one chain of keys: 4337, then frames, then 4337.
    function testSameKeyChainAcrossErc4337AndFrames() public {
        SimpleBunkerModeAccount a = _deployed();
        _runBunker(_op(address(a), "", _execute(recipient, 1 ether, "")), k[0], vm.addr(k[1]));
        _signAndRun(address(a), _list(_ecdsaProof(ENSHRINED_SECP256K1, k[1]), _verifyFrame(3),
            _rotateFrame(k[1], vm.addr(k[2])), _f(SENDER, 0, address(0), _execute(recipient, 1 ether, ""))), k[1]);
        _runBunker(_op(address(a), "", _execute(recipient, 1 ether, "")), k[2], vm.addr(k[3]));
        assertEq(recipient.balance, 3 ether);
        assertEq(a.keys(vm.addr(k[3])), 1);
        for (uint256 i = 0; i < 3; i++) assertEq(a.keys(vm.addr(k[i])), 2);
    }

    /// With a paymaster: [proof, only_verify, pay, rotate, user_op]. The rotation is the first frame
    /// after the account's VERIFY frame that can change state.
    function testFrameTxWithPaymaster() public {
        SimpleBunkerModeAccount a = _deployed();
        address pm = address(new TestFramePaymaster(helper));
        _signAndRun(address(a), _list(_ecdsaProof(ENSHRINED_SECP256K1, k[0]), _verifyFrame(2), _f(VERIFY, 1, pm, ""),
            _rotateFrame(k[0], vm.addr(k[1])), _incFrame()), k[0]);
        assertEq(emu.payer(), pm);
        assertEq(counter.count(), 1);
        assertEq(a.keys(vm.addr(k[1])), 1);
    }

    /// The emergency key exits through a frame transaction too.
    function testFrameTxEmergencyExit() public {
        SimpleBunkerModeAccount a = _deployed();
        address safe = makeAddr("new home");
        _signAndRun(address(a), _list(_ecdsaProof(ENSHRINED_SECP256K1, emergency), _verifyFrame(3),
            _rotateFrame(emergency, makeAddr("next")), _f(SENDER, 0, address(0), _execute(safe, 10 ether, ""))), emergency);
        assertEq(safe.balance, 10 ether);
        assertEq(a.keys(vm.addr(emergency)), 2);
    }

    // ---- frame transactions the account must not approve

    function _expectRejected(address sender, Frame[] memory f, uint256 signerKey, bytes memory err) internal {
        vm.expectRevert(err);
        this.signAndRunExternal(sender, f, signerKey);
    }

    function testRejectsMissingOrUnsafeRotationFrame() public {
        SimpleBunkerModeAccount a = _deployed();
        address s = address(a);
        bytes memory noRot = abi.encodeWithSelector(SimpleBunkerModeAccount.NoRotationFrame.selector);
        Frame memory proof = _ecdsaProof(ENSHRINED_SECP256K1, k[0]);

        // no frame after VERIFY
        Frame[] memory two = new Frame[](2);
        (two[0], two[1]) = (proof, _verifyFrame(3));
        _expectRejected(s, two, k[0], noRot);
        // the user op first, the rotation after it
        _expectRejected(s, _list(proof, _verifyFrame(3), _incFrame(), _rotateFrame(k[0], vm.addr(k[1]))), k[0], noRot);

        Frame memory r = _rotateFrame(k[0], vm.addr(k[1]));
        // in an atomic batch with the user op (whose revert would undo the rotation)
        r.flags = 4;
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.flags = 0;
        // with value (an insufficient balance would revert it)
        r.value = 1;
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.value = 0;
        // too little execution gas, or state gas for the new key's slot
        r.executionLimit = ROT_GAS - 1;
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.executionLimit = ROT_GAS;
        r.stateLimit = ROT_STATE - 1;
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.stateLimit = ROT_STATE;
        // a DEFAULT frame, or a SENDER frame to another target
        r.mode = DEFAULT;
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.mode = SENDER;
        r.target = address(counter);
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.target = address(0);
        // another function, or dirty ABI words
        r.data = abi.encodeCall(SimpleBunkerModeAccount.revokeSignedHash, (bytes32(0)));
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.data = abi.encodePacked(SimpleBunkerModeAccount.rotateSigner.selector,
            uint256(uint160(vm.addr(k[0]))) | (1 << 200), uint256(uint160(vm.addr(k[1]))));
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);
        r.data = bytes.concat(abi.encodeCall(SimpleBunkerModeAccount.rotateSigner, (vm.addr(k[0]), vm.addr(k[1]))), hex"00");
        _expectRejected(s, _list(proof, _verifyFrame(3), r, _incFrame()), k[0], noRot);

        // and the well-formed one goes through
        _signAndRun(s, _list(proof, _verifyFrame(3), _rotateFrame(k[0], vm.addr(k[1])), _incFrame()), k[0]);
        assertEq(counter.count(), 1);
    }

    function testRejectsRotationTheAccountWouldRefuse() public {
        SimpleBunkerModeAccount a = _deployed();
        address s = address(a);
        _runBunker(_op(s, "", ""), k[0], vm.addr(k[1]));
        // a retired signer
        _expectRejected(s, _list(_ecdsaProof(ENSHRINED_SECP256K1, k[0]), _verifyFrame(3),
            _rotateFrame(k[0], vm.addr(k[2])), _incFrame()), k[0],
            abi.encodeWithSelector(SimpleBunkerModeAccount.CannotRotate.selector, vm.addr(k[0]), vm.addr(k[2])));
        // a used, authorized or zero next key
        address[3] memory bad = [vm.addr(k[0]), vm.addr(emergency), address(0)];
        for (uint256 i = 0; i < 3; i++) {
            _expectRejected(s, _list(_ecdsaProof(ENSHRINED_SECP256K1, k[1]), _verifyFrame(3),
                _rotateFrame(k[1], bad[i]), _incFrame()), k[1],
                abi.encodeWithSelector(SimpleBunkerModeAccount.CannotRotate.selector, vm.addr(k[1]), bad[i]));
        }
    }

    function testRejectsClaimsThatDoNotAuthorize() public {
        SimpleBunkerModeAccount a = _deployed();
        address s = address(a);
        bytes memory invalid = abi.encodeWithSelector(SimpleBunkerModeAccount.InvalidProof.selector);
        Frame memory rot = _rotateFrame(k[0], vm.addr(k[1]));

        // the rotation names k[0], but the proof is by another key (k[5] signs its own claim)
        _expectRejected(s, _list(_ecdsaProof(ENSHRINED_SECP256K1, k[5]), _verifyFrame(3), rot, _incFrame()), k[5], invalid);
        // a verifier the account does not trust
        address any = address(new AnyProofVerifier());
        _expectRejected(s, _list(_ecdsaProof(any, k[0]), _verifyFrame(3), rot, _incFrame()), k[5], invalid);
        // the RIP range
        vm.etch(address(0x150), type(AnyProofVerifier).runtimeCode);
        _expectRejected(s, _list(_ecdsaProof(address(0x150), k[0]), _verifyFrame(3), rot, _incFrame()), k[5], invalid);
        // a protocol-range claim for the signer's address, but not a 129-byte secp256k1 proof
        // (here a 7,804-byte frame to the leanSPHINCS stand-in, which the simulator would reject anyway;
        // the account must not even consider it)
        Frame memory wrongScheme = _f(PROOF, 0, address(0x14), bytes.concat(bytes32(uint256(uint160(vm.addr(k[0])))), bytes32(0), new bytes(7740)));
        vm.etch(address(0x14), type(AnyProofVerifier).runtimeCode);
        _expectRejected(s, _list(wrongScheme, _verifyFrame(3), rot, _incFrame()), k[0], invalid);
        // a valid signature by k[0], over a message other than the signature hash
        bytes32 m = keccak256("another message");
        (uint8 v, bytes32 r, bytes32 sg) = vm.sign(k[0], m);
        Frame memory explicitMsg = _f(PROOF, 0, ENSHRINED_SECP256K1,
            abi.encodePacked(bytes32(uint256(uint160(vm.addr(k[0])))), m, v - 27, r, sg));
        Frame[] memory f = _list(explicitMsg, _verifyFrame(3), rot, _incFrame());
        bytes32 h = _sigHash(s, 0, f);
        vm.expectRevert(invalid);
        this.runExternal(s, h, f);
    }

    /// A bad signature makes the proof frame fail: the transaction is invalid, whichever verifier.
    function testBadSignatureInvalidatesTransaction() public {
        SimpleBunkerModeAccount a = _deployed();
        address[2] memory verifiers = [ecdsaVerifier, ENSHRINED_SECP256K1];
        for (uint256 i = 0; i < 2; i++) {
            Frame[] memory f = _list(_ecdsaProof(verifiers[i], k[0]), _verifyFrame(3), _rotateFrame(k[0], vm.addr(k[1])), _incFrame());
            bytes32 h = _sigHash(address(a), 0, f);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(k[0], h ^ bytes32(uint256(1)));
            bytes memory proof = abi.encodePacked(v - 27, r, s);
            for (uint256 j = 0; j < 65; j++) f[0].data[64 + j] = proof[j];
            vm.expectRevert(abi.encodeWithSelector(TxInvalid.selector, 0, "claim does not hold"));
            this.runExternal(address(a), h, f);
        }
    }

    function runExternal(address sender, bytes32 h, Frame[] memory f) external {
        _runFrameTx(sender, h, f);
    }

    // ---- EcdsaProofVerifier against the spec's secp256k1_verifier

    function testEcdsaProofVerifierMatchesSpec() public {
        bytes32 m = keccak256("msg");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k[0], m);
        bytes32 key = bytes32(uint256(uint160(vm.addr(k[0]))));
        uint256 n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
        bytes[] memory inputs = new bytes[](8);
        inputs[0] = abi.encodePacked(key, m, v - 27, r, s);                       // valid
        inputs[1] = abi.encodePacked(key, m, v, r, s);                            // v not 0/1
        inputs[2] = abi.encodePacked(key, m, 28 - v, r, bytes32(n - uint256(s))); // high s twin
        inputs[3] = abi.encodePacked(key, keccak256("x"), v - 27, r, s);          // other msg
        inputs[4] = abi.encodePacked(bytes32(uint256(key) | (1 << 255)), m, v - 27, r, s); // dirty key
        inputs[5] = abi.encodePacked(key, m, v - 27, r, s, uint8(0));             // too long
        inputs[6] = abi.encodePacked(key, m, v - 27, bytes32(0), s);              // r = 0
        inputs[7] = abi.encodePacked(key, m, v - 27, bytes32(n), s);              // r = n
        for (uint256 i = 0; i < inputs.length; i++) {
            (bool ok,) = ecdsaVerifier.staticcall(inputs[i]);
            assertEq(ok, _secp256k1Verifier(inputs[i]), vm.toString(i));
            assertEq(ok, i == 0, vm.toString(i));
        }
    }

    /// The verifier must run in the pure context: no state or context reads, no calls but to precompiles.
    function testEcdsaProofVerifierIsPure() public view {
        bytes memory code = ecdsaVerifier.code;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) { i += op - 0x5f; continue; }
            bool banned = (op >= 0x30 && op <= 0x33) || (op >= 0x3a && op <= 0x3c) || op == 0x3f
                || (op >= 0x40 && op <= 0x4b) || op == 0x54 || op == 0x5c || op == 0x5a
                || op == 0xf1 || op == 0xf2 || op == 0xf4;
            assertFalse(banned, vm.toString(op));
        }
    }
}
