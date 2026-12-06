// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "forge-std/Script.sol";
import "account-abstraction/core/EntryPoint.sol";
import "../src/LeanSphincsVerifier.sol";
import "../src/EcdsaProofVerifier.sol";
import "../src/LeanSphincsFrameAccountFactory.sol";
import "../src/SimpleBunkerModeAccountFactory.sol";
import "../src/SimpleSphincsAccountFactory.sol";

/// Stand-in for the frame context of [proof, VERIFY (current, scope 3), next], configured per
/// account by script/verify-frame-gas.sh, so a trace shows the account's own VERIFY-frame cost.
/// Its own gas (call depth 4) is not part of a real frame, where each primitive is one opcode.
contract CheapEmu {
    address public proofTarget;
    uint256 public proofLen;
    address public account;
    uint256 public nextExec;
    uint256 public nextState;
    bytes public nextData;

    function set(address t, uint256 l, address a, uint256 e, uint256 s, bytes calldata d) external {
        (proofTarget, proofLen, account, nextExec, nextState, nextData) = (t, l, a, e, s, d);
    }

    function txParam(uint256 p) external pure returns (uint256) {
        if (p == 0x0a) return 1;
        if (p == 0x09) return 3;
        return 0x1234;
    }

    function frameParam(uint256 p, uint256 i) external view returns (uint256) {
        if (i == 0) {
            if (p == 0x02) return 4;
            if (p == 0x00) return uint160(proofTarget);
            if (p == 0x04) return proofLen;
            return 0;
        }
        if (i == 1) return p == 0x02 ? 1 : 3;
        if (p == 0x02) return 2;
        if (p == 0x00) return uint160(account);
        if (p == 0x01) return nextExec;
        if (p == 0x09) return nextState;
        if (p == 0x04) return nextData.length;
        return 0;
    }

    function frameData(uint256, uint256, uint256) external view returns (bytes memory) { return nextData; }
    function hasClaim(uint256, bytes32, bytes32) external pure returns (uint256) { return 1; }
    function approve(uint256) external pure returns (uint256) { return 0; }
}

/// Deploys the three frame-capable accounts (emulator helper) for script/verify-frame-gas.sh.
contract VerifyFrameTrace is Script {
    function run() external {
        uint256 k = vm.envUint("BUNDLER_KEY");
        vm.startBroadcast(k);
        EntryPoint ep = new EntryPoint();
        address v = address(new LeanSphincsProofVerifier());
        address ev = address(new EcdsaProofVerifier());
        bytes memory code = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-ops-emu.initcode")));
        address helper;
        assembly { helper := create(0, add(code, 0x20), mload(code)) }
        address emu = address(new CheapEmu());
        LeanSphincsFrameAccountFactory f3 = new LeanSphincsFrameAccountFactory(ep, helper, v);
        SimpleBunkerModeAccountFactory fb = new SimpleBunkerModeAccountFactory(ep, helper, ev);
        SimpleSphincsAccountFactory fs = new SimpleSphincsAccountFactory(ep, helper, v, ev);
        vm.stopBroadcast();
        console.log("emu", emu);
        console.log("v3factory", address(f3));
        console.log("bunkerfactory", address(fb));
        console.log("sphincsfactory", address(fs));
        console.log("senderCreator", address(ep.senderCreator()));
    }
}
