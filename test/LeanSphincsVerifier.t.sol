// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "../src/LeanSphincsVerifier.sol";

/// @notice The EVM leanSPHINCS verifiers against EthLib's own vectors (f0e41b61) and against fresh
///         signatures from the reference port (signers/leansphincs-ethlib, which passes every
///         EthLib vector).
contract LeanSphincsVerifierTest is Test {
    string constant FIXTURE = "test/fixtures/ethlib-leansphincs-verify.json";
    string constant SIGNER = "signers/leansphincs-ethlib/leansphincs.py";

    LeanSphincsVerifier verifier;
    address proofVerifier;

    function setUp() public {
        verifier = new LeanSphincsVerifier();
        proofVerifier = address(new LeanSphincsProofVerifier());
    }

    struct Vec {
        string name;
        bytes32 pk;
        bytes32 msg_;
        bytes sig;
        bool valid;
    }

    function _vec(string memory json, uint256 i) internal pure returns (Vec memory v) {
        string memory p = string.concat(".vectors[", vm.toString(i), "].");
        v.name = vm.parseJsonString(json, string.concat(p, "name"));
        v.pk = vm.parseJsonBytes32(json, string.concat(p, "publicKey"));
        v.msg_ = vm.parseJsonBytes32(json, string.concat(p, "message"));
        v.sig = vm.parseJsonBytes(json, string.concat(p, "signature"));
        v.valid = vm.parseJsonBool(json, string.concat(p, "valid"));
    }

    function _proof(bytes32 pk, bytes32 m, bytes memory sig) internal returns (bool ok) {
        (ok,) = proofVerifier.call(abi.encodePacked(pk, m, sig));
    }

    function testEthLibVectors() public {
        string memory json = vm.readFile(FIXTURE);
        uint256 n;
        while (vm.keyExistsJson(json, string.concat(".vectors[", vm.toString(n), "]"))) n++;
        assertEq(n, 22, "vector count");
        uint256 valid;
        for (uint256 i = 0; i < n; i++) {
            Vec memory v = _vec(json, i);
            assertEq(verifier.verify(v.pk, v.msg_, v.sig), v.valid, v.name);
            assertEq(_proof(v.pk, v.msg_, v.sig), v.valid, string.concat("proof verifier: ", v.name));
            if (v.valid) {
                valid++;
                emit log_named_uint(string.concat("verify gas, ", v.name), vm.lastCallGas().gasTotalUsed);
            }
        }
        assertEq(valid, 3, "valid vectors");
    }

    function testRejectsWrongLength() public {
        string memory json = vm.readFile(FIXTURE);
        Vec memory v;
        for (uint256 i = 0; ; i++) {
            v = _vec(json, i);
            if (v.valid) break;
        }
        bytes memory longer = bytes.concat(v.sig, hex"00");
        vm.expectRevert(abi.encodeWithSelector(LeanSphincsVerifier.InvalidSignatureLength.selector, 7741));
        verifier.verify(v.pk, v.msg_, longer);
        assertFalse(_proof(v.pk, v.msg_, longer));
        assertFalse(_proof(v.pk, v.msg_, ""));
        assertTrue(_proof(v.pk, v.msg_, v.sig));
    }

    function _sign(bytes32 seed, bytes32 m) internal returns (bytes32 pk, bytes memory sig) {
        string[] memory cmd = new string[](5);
        cmd[0] = "python3";
        cmd[1] = SIGNER;
        cmd[2] = "sign";
        cmd[3] = vm.toString(seed);
        cmd[4] = vm.toString(m);
        return abi.decode(vm.ffi(cmd), (bytes32, bytes));
    }

    /// Fresh signatures over random messages, and every single-bit flip class we can afford:
    /// one bit in each region of the signature must make it invalid.
    function testFreshSignatures() public {
        bytes32 seed = keccak256("verifier fresh key");
        for (uint256 r = 0; r < 2; r++) {
            bytes32 m = keccak256(abi.encode("message", r));
            (bytes32 pk, bytes memory sig) = _sign(seed, m);
            assertTrue(verifier.verify(pk, m, sig), "fresh signature");
            assertTrue(_proof(pk, m, sig), "fresh signature, proof verifier");
            assertFalse(verifier.verify(pk, m ^ bytes32(uint256(1)), sig), "other message");
            assertFalse(verifier.verify(pk ^ bytes32(uint256(1)), m, sig), "other root");
            assertFalse(verifier.verify(pk ^ bytes32(uint256(1) << 255), m, sig), "other PK.seed");
            uint16[9] memory at = [uint16(0), 16, 4239, 4240, 4300, 5300, 5396, 6552, 7739];
            for (uint256 k = 0; k < at.length; k++) {
                bytes memory t = bytes.concat(sig);
                t[at[k]] ^= bytes1(0x01);
                assertFalse(verifier.verify(pk, m, t), string.concat("flip at ", vm.toString(at[k])));
            }
        }
    }

    /// The pure context (EIP-8141 PROOF frames) bans state, context, call and create opcodes;
    /// the proof verifier's runtime code must contain none of them outside PUSH data.
    function testProofVerifierUsesNoBannedOpcodes() public view {
        bytes memory code = proofVerifier.code;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) { i += op - 0x5f; continue; } // PUSH1..PUSH32
            bool banned = (op >= 0x30 && op <= 0x33) || (op >= 0x3a && op <= 0x3c) || op == 0x3f
                || (op >= 0x40 && op <= 0x4b) || op == 0x54 || op == 0x55 || op == 0x5c || op == 0x5d
                || (op >= 0xa0 && op <= 0xa4) || (op >= 0xaa && op <= 0xb5)
                || op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa || op == 0xff;
            assertFalse(banned, string.concat("banned opcode ", vm.toString(op), " at ", vm.toString(i)));
        }
    }
}
