// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "forge-std/Script.sol";
import "account-abstraction/core/EntryPoint.sol";
import "../src/LeanSphincsVerifier.sol";
import "../src/LeanSphincsFrameAccountFactory.sol";

/// Stateless stand-in for the frame context (frame 0 a PROOF frame to 0x12 whose claim holds, the
/// current frame 1 allowing scope 3), so the trace shows the account's own VERIFY-frame cost.
contract CheapEmu {
    function txParam(uint256 p) external pure returns (uint256) { return p == 0x0a ? 1 : 0x1234; }
    function frameParam(uint256 p, uint256) external pure returns (uint256) {
        if (p == 0x02) return 4;
        if (p == 0x00) return 0x12;
        return 3;
    }
    function hasClaim(uint256, bytes32, bytes32) external pure returns (uint256) { return 1; }
    function approve(uint256) external pure returns (uint256) { return 0; }
}

/// Deploys a LeanSphincsFrameAccount stack (emulator helper) for script/verify-frame-gas.sh.
contract VerifyFrameTrace is Script {
    function run() external {
        uint256 k = vm.envUint("BUNDLER_KEY");
        vm.startBroadcast(k);
        EntryPoint ep = new EntryPoint();
        address v = address(new LeanSphincsProofVerifier());
        bytes memory code = vm.parseBytes(vm.trim(vm.readFile("test/fixtures/frame-verify-emu.initcode")));
        address helper;
        assembly { helper := create(0, add(code, 0x20), mload(code)) }
        address emu = address(new CheapEmu());
        LeanSphincsFrameAccountFactory f = new LeanSphincsFrameAccountFactory(ep, helper, v);
        vm.stopBroadcast();
        console.log("emu", emu);
        console.log("factory", address(f));
        console.log("senderCreator", address(ep.senderCreator()));
    }
}
