// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "./utils/AccountTestBase.sol";
import "./frame/FrameEmulator.sol";
import "../src/LeanSphincsFrameAccount.sol";
import "../src/LeanSphincsFrameAccountFactory.sol";

/// @notice A contract verifier that accepts every proof: a claim from it proves nothing.
contract YesVerifier {
    fallback() external {}
}

/// @notice LeanSphincsFrameAccount: ERC-4337 through a real EntryPoint, and EIP-8141 frame transactions
///         through FrameTxSim with the emulator build of the VERIFY helper (Forge has no frame
///         transactions; see test/frame/FrameEmulator.sol).
contract LeanSphincsFrameAccountTest is AccountTestBase, FrameTxSim {
    LeanSphincsFrameAccountFactory factory;
    address proofVerifier;
    address helper;

    function setUp() public {
        _setUpBase();
        _setUpFrames();
        proofVerifier = verifier;
        // the emulator build of the instruction helper, from test/frame/emulate.py
        helper = _create(vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-ops-emu.initcode"))));
        factory = new LeanSphincsFrameAccountFactory(entryPoint, helper, proofVerifier);
    }

    /// The real helper, as Forge compiles it (vm.getCode cannot read a Yul artifact).
    function _realHelper() internal returns (address) {
        string memory json = vm.readFile("out/FrameOps.yul/FrameOps.json");
        return _create(vm.parseJsonBytes(json, ".bytecode.object"));
    }

    function _create(bytes memory code) internal returns (address a) {
        assembly { a := create(0, add(code, 0x20), mload(code)) }
        require(a != address(0), "deploy failed");
    }

    // ------------------------------------------------------------------ frame transaction builders

    function _proofFrame(address verifier, bytes32 key) internal pure returns (Frame memory) {
        // msg = 0: the canonical signature hash. The proof is filled in after signing.
        return Frame(PROOF, 0, verifier, bytes.concat(key, bytes32(0), new bytes(7740)), 0, 0, 0);
    }

    function _deployFrame(bytes32 key, uint256 salt) internal view returns (Frame memory) {
        return Frame(DEFAULT, 0, address(factory), abi.encodeCall(factory.createAccount, (key, salt)), 0, 0, 0);
    }

    function _verifyFrame(uint8 flags) internal pure returns (Frame memory) {
        return Frame(VERIFY, flags, address(0), "", 0, 0, 0);
    }

    function _senderFrame(address target, bytes memory data) internal pure returns (Frame memory) {
        return Frame(SENDER, 0, target, data, 0, 0, 0);
    }

    /// Signs the transaction's signature hash with `seed` into every PROOF frame, then runs it.
    function _signAndRun(address sender, Frame[] memory frames, bytes32 seed) internal {
        bytes32 h = _sigHash(sender, 0, frames);
        bytes memory sig = _sign(seed, h);
        for (uint256 i = 0; i < frames.length; i++) {
            if (frames[i].mode != PROOF) continue;
            bytes memory d = frames[i].data;
            for (uint256 j = 0; j < 7740; j++) d[64 + j] = sig[j];
        }
        _runFrameTx(sender, h, frames);
    }

    function _frames(Frame memory a, Frame memory b, Frame memory c) internal pure returns (Frame[] memory f) {
        f = new Frame[](3);
        (f[0], f[1], f[2]) = (a, b, c);
    }

    function _frames(Frame memory a, Frame memory b, Frame memory c, Frame memory d) internal pure returns (Frame[] memory f) {
        f = new Frame[](4);
        (f[0], f[1], f[2], f[3]) = (a, b, c, d);
    }

    function _incFrame() internal view returns (Frame memory) {
        return _senderFrame(address(counter), abi.encodeCall(Counter.inc, ()));
    }

    // ------------------------------------------------------------------ frame transactions

    /// Example 1b + Example 4 of the EIP: [proof, deploy, self_verify, user_op], with the proof
    /// checked by the contract verifier, i.e. before leanSPHINCS is enshrined.
    function testFrameTxDeployAndSelfVerifyWithContractVerifier() public {
        address sender = factory.getAddress(publicKey, 0);
        _signAndRun(sender, _frames(
            _proofFrame(proofVerifier, publicKey), _deployFrame(publicKey, 0), _verifyFrame(3), _incFrame()), SEED);
        assertGt(sender.code.length, 0, "deployed by the deploy frame");
        assertEq(LeanSphincsFrameAccount(payable(sender)).owner(), publicKey);
        assertTrue(emu.senderApproved());
        assertEq(emu.payer(), sender, "self_verify approves execution and payment");
        assertEq(counter.count(), 1, "user_op ran as the account");
    }

    /// The same account, same key, same signature format, with the proof frame aimed at the
    /// enshrined LEANSPHINCS_VERIFIER: no upgrade or setting involved.
    function testFrameTxWithEnshrinedVerifier() public {
        address sender = factory.getAddress(publicKey, 0);
        _signAndRun(sender, _frames(
            _proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _deployFrame(publicKey, 0), _verifyFrame(3), _incFrame()), SEED);
        assertEq(emu.payer(), sender);
        assertEq(counter.count(), 1);
    }

    /// One account used through both systems: created by a frame transaction, then a UserOperation.
    function testSameAccountServesErc4337AndFrames() public {
        address sender = factory.getAddress(publicKey, 0);
        _signAndRun(sender, _frames(
            _proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _deployFrame(publicKey, 0), _verifyFrame(3), _incFrame()), SEED);
        vm.deal(sender, 10 ether);
        _run(_op(sender, "", _execute(recipient, 1 ether, "")), SEED);
        assertEq(recipient.balance, 1 ether);

        // and the reverse: a 4337-deployed account (initCode) sends a frame transaction
        address s2 = factory.getAddress(publicKey, 1);
        vm.deal(s2, 10 ether);
        _run(_op(s2, abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (publicKey, 1))), ""), SEED);
        Frame[] memory f = new Frame[](3);
        (f[0], f[1], f[2]) = (_proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(3), _incFrame());
        _signAndRun(s2, f, SEED);
        assertEq(counter.count(), 2);
    }

    /// SENDER frames calling the account itself: execute, and owner-only functions such as rotation.
    function testSenderFramesCallTheAccount() public {
        address sender = factory.getAddress(publicKey, 0);
        vm.deal(sender, 10 ether);
        bytes32 pk2 = _publicKey(SEED2);
        _signAndRun(sender, _frames(
            _proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _deployFrame(publicKey, 0), _verifyFrame(3),
            _senderFrame(sender, _execute(recipient, 1 ether, ""))), SEED);
        assertEq(recipient.balance, 1 ether, "execute from a SENDER frame");

        Frame[] memory f = new Frame[](3);
        (f[0], f[1], f[2]) = (_proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(3),
            _senderFrame(sender, abi.encodeCall(LeanSphincsSimpleAccount.rotateOwnerKey, (pk2))));
        _signAndRun(sender, f, SEED);
        assertEq(LeanSphincsFrameAccount(payable(sender)).owner(), pk2, "rotated from a SENDER frame");

        // the old key's claim no longer approves
        (f[0], f[1], f[2]) = (_proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(3), _incFrame());
        vm.expectRevert(abi.encodeWithSignature("InvalidProof()"));
        this.signAndRunExternal(sender, f, SEED);
        // the new one does
        (f[0], f[1], f[2]) = (_proofFrame(ENSHRINED_LEANSPHINCS, pk2), _verifyFrame(3), _incFrame());
        _signAndRun(sender, f, SEED2);
        assertEq(counter.count(), 1);
    }

    function signAndRunExternal(address sender, Frame[] memory f, bytes32 seed) external {
        _signAndRun(sender, f, seed);
    }

    /// only_verify (flags 0x2) approves execution only; a paymaster's pay frame would follow.
    function testOnlyVerifyApprovesExecutionOnly() public {
        LeanSphincsFrameAccount account = _deployedVia4337();
        Frame[] memory f = new Frame[](2);
        (f[0], f[1]) = (_proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(2));
        vm.expectRevert(abi.encodeWithSelector(TxInvalid.selector, 2, "no payer"));
        this.signAndRunExternal(address(account), f, SEED);
        // a VERIFY frame that allows no scope cannot approve
        (f[0], f[1]) = (_proofFrame(ENSHRINED_LEANSPHINCS, publicKey), _verifyFrame(0));
        vm.expectRevert(abi.encodeWithSelector(FrameEmulator.ApproveReverted.selector, "scope not allowed by flags"));
        this.signAndRunExternal(address(account), f, SEED);
    }

    function _deployedVia4337() internal returns (LeanSphincsFrameAccount) {
        vm.prank(address(entryPoint.senderCreator()));
        return factory.createAccount(publicKey, 0);
    }

    // ------------------------------------------------------------------ claims that must not approve

    function _expectNoApproval(address sender, Frame[] memory f, bytes32 seed) internal {
        vm.expectRevert(abi.encodeWithSignature("InvalidProof()"));
        this.signAndRunExternal(sender, f, seed);
    }

    function testRejectsClaimsThatDoNotAuthorize() public {
        LeanSphincsFrameAccount account = _deployedVia4337();
        address sender = address(account);
        Frame[] memory f = new Frame[](2);

        // no proof frame at all
        Frame[] memory g = new Frame[](1);
        g[0] = _verifyFrame(3);
        vm.expectRevert(abi.encodeWithSignature("InvalidProof()"));
        this.runExternal(sender, keccak256("h"), g);

        // a valid claim for another key
        bytes32 other = _publicKey(SEED2);
        (f[0], f[1]) = (_proofFrame(ENSHRINED_LEANSPHINCS, other), _verifyFrame(3));
        _expectNoApproval(sender, f, SEED2);

        // a claim from a verifier the account does not trust (accepts anything)
        address yes = address(new YesVerifier());
        (f[0], f[1]) = (_proofFrame(yes, publicKey), _verifyFrame(3));
        _expectNoApproval(sender, f, SEED);

        // the RIP range is not where protocol verifiers live
        vm.etch(address(0x150), type(YesVerifier).runtimeCode);
        (f[0], f[1]) = (_proofFrame(address(0x150), publicKey), _verifyFrame(3));
        _expectNoApproval(sender, f, SEED);

        // a real signature by the right key, but over an explicit msg rather than the tx's sig hash
        bytes32 m = keccak256("some other message");
        bytes memory proof = bytes.concat(publicKey, m, _sign(SEED, m));
        (f[0], f[1]) = (Frame(PROOF, 0, ENSHRINED_LEANSPHINCS, proof, 0, 0, 0), _verifyFrame(3));
        bytes32 h = _sigHash(sender, 0, f);
        vm.expectRevert(abi.encodeWithSignature("InvalidProof()"));
        this.runExternal(sender, h, f);
    }

    /// A bad signature makes the PROOF frame fail: the whole transaction is invalid, whichever verifier.
    function testBadSignatureInvalidatesTransaction() public {
        LeanSphincsFrameAccount account = _deployedVia4337();
        Frame[] memory f = new Frame[](2);
        address[2] memory verifiers = [proofVerifier, ENSHRINED_LEANSPHINCS];
        for (uint256 k = 0; k < 2; k++) {
            (f[0], f[1]) = (_proofFrame(verifiers[k], publicKey), _verifyFrame(3));
            bytes32 h = _sigHash(address(account), 0, f);
            bytes memory sig = _sign(SEED, h ^ bytes32(uint256(1)));
            for (uint256 j = 0; j < 7740; j++) f[0].data[64 + j] = sig[j];
            vm.expectRevert(abi.encodeWithSelector(TxInvalid.selector, 0, "claim does not hold"));
            this.runExternal(address(account), h, f);
        }
    }

    function runExternal(address sender, bytes32 h, Frame[] memory f) external {
        _runFrameTx(sender, h, f);
    }

    // ------------------------------------------------------------------ outside frame transactions

    /// Empty-calldata calls from anyone but ENTRY_POINT are plain ether transfers.
    function testPlainEtherTransfers() public {
        LeanSphincsFrameAccount account = _deployedVia4337();
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(account).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(account).balance, 1 ether);
    }

    /// With the real helper, the EIP-8141 instructions do not exist outside a frame transaction:
    /// the VERIFY entry halts, as the spec requires.
    function testRealHelperHaltsOutsideFrameTransactions() public {
        address real = _realHelper();
        LeanSphincsFrameAccountFactory f2 = new LeanSphincsFrameAccountFactory(entryPoint, real, proofVerifier);
        vm.prank(address(entryPoint.senderCreator()));
        LeanSphincsFrameAccount account = f2.createAccount(publicKey, 0);
        vm.prank(ENTRY_POINT_8141);
        (bool ok,) = address(account).call("");
        assertFalse(ok, "halts on TXPARAM");
        // and the helper refuses direct calls
        (ok,) = real.call(abi.encode(uint256(3)));
        assertFalse(ok);
    }

    /// The real helper's code uses exactly the five EIP-8141 instructions the emulator replaces.
    function testRealHelperUsesTheEip8141Instructions() public {
        bytes memory code = _realHelper().code;
        bool[256] memory seen;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            seen[op] = true;
            if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
        }
        assertTrue(seen[0xb0], "TXPARAM");
        assertTrue(seen[0xb2], "FRAMEDATACOPY");
        assertTrue(seen[0xb3], "FRAMEPARAM");
        assertTrue(seen[0xb4], "HASCLAIM");
        assertTrue(seen[0xaa], "APPROVE");
        assertFalse(seen[0x54] || seen[0x55] || seen[0xf1] || seen[0xf4] || seen[0x42], "no SLOAD/SSTORE/CALL/DELEGATECALL/TIMESTAMP");
    }

    // ------------------------------------------------------------------ ERC-4337 and factory

    function testErc4337StillWorks() public {
        address sender = factory.getAddress(publicKey, 0);
        vm.deal(sender, 10 ether);
        _run(_op(sender, abi.encodePacked(address(factory), abi.encodeCall(factory.createAccount, (publicKey, 0))),
            _execute(recipient, 1 ether, "")), SEED);
        assertEq(recipient.balance, 1 ether);
        // EntryPoint and the account itself may execute; nobody else
        address stranger = makeAddr("stranger");
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(BaseAccount.NotFromEntryPoint.selector, stranger, sender, address(entryPoint)));
        LeanSphincsFrameAccount(payable(sender)).execute(recipient, 1, "");
    }

    function testFactoryPaths() public {
        address predicted = factory.getAddress(publicKey, 5);
        // ENTRY_POINT (deploy frame) and SenderCreator (initCode) give the same address
        vm.prank(ENTRY_POINT_8141);
        assertEq(address(factory.createAccount(publicKey, 5)), predicted);
        vm.prank(address(entryPoint.senderCreator()));
        assertEq(address(factory.createAccount(publicKey, 5)), predicted, "4337 path: idempotent");
        // a deploy frame on an existing account fails (the wallet drops the deploy frame)
        vm.prank(ENTRY_POINT_8141);
        vm.expectRevert();
        factory.createAccount(publicKey, 5);
        // anyone else is refused
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsFrameAccountFactory.NotSenderCreator.selector,
            address(this), address(factory), address(entryPoint.senderCreator())));
        factory.createAccount(publicKey, 6);
        // keys that look like addresses are refused
        vm.expectRevert(LeanSphincsFrameAccount.AddressLikeKey.selector);
        factory.getAddress(bytes32(uint256(uint160(address(this)))), 0);
    }
}
