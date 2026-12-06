// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Script.sol";
import "../src/Sweeper7702.sol";
import "../test/mocks/SweepTokens.sol";

/// Real transactions on anvil for script/sweeper-gas.sh, in this order:
///   1-6. baseline: an EOA moves 2 ERC-20s, 2 ERC-721s, 2 ERC-1155 ids and its ETH one transaction each
///   7.   the same holdings moved by one type-4 transaction: delegate to Sweeper7702 + sweep
///   8.   the same, from an EOA already delegated (plain transaction to itself)
///   9.   a rotating-EOA step: fresh EOA delegates, pays a payee in tokens, sweeps all to the next EOA
contract SweeperGas is Script {
    Sweeper7702 sweeper;
    TestToken token;
    NoReturnToken usdtLike;
    TestNft nft;
    TestMulti multi;
    uint256 funderKey;
    uint256 nextNftId = 1;

    function _key(string memory name) internal pure returns (uint256) {
        return uint256(keccak256(bytes(name))) % 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141;
    }

    function _fund(address eoa) internal returns (uint256 a, uint256 b) {
        vm.startBroadcast(funderKey);
        payable(eoa).transfer(1 ether);
        token.mint(eoa, 1000e18);
        usdtLike.mint(eoa, 500e6);
        (a, b) = (nextNftId, nextNftId + 1);
        nextNftId += 2;
        nft.mint(eoa, a);
        nft.mint(eoa, b);
        multi.mint(eoa, 7, 10);
        multi.mint(eoa, 8, 1);
        vm.stopBroadcast();
    }

    function _sweep(address to, uint256 a, uint256 b) internal view returns (Sweeper7702.Sweep memory s) {
        s.to = to;
        s.eth = true;
        s.erc20s = new address[](2);
        (s.erc20s[0], s.erc20s[1]) = (address(token), address(usdtLike));
        s.erc721s = new Sweeper7702.NftHoldings[](1);
        s.erc721s[0].token = address(nft);
        s.erc721s[0].ids = new uint256[](2);
        (s.erc721s[0].ids[0], s.erc721s[0].ids[1]) = (a, b);
        s.erc1155s = new Sweeper7702.NftHoldings[](1);
        s.erc1155s[0].token = address(multi);
        s.erc1155s[0].ids = new uint256[](2);
        (s.erc1155s[0].ids[0], s.erc1155s[0].ids[1]) = (7, 8);
    }

    function run() external {
        funderKey = vm.envUint("BUNDLER_KEY");
        vm.startBroadcast(funderKey);
        sweeper = new Sweeper7702();
        token = new TestToken();
        usdtLike = new NoReturnToken();
        nft = new TestNft();
        multi = new TestMulti();
        vm.stopBroadcast();
        address dest = vm.addr(_key("destination"));
        address payee = vm.addr(_key("payee"));
        // recipients that already hold each asset, so no row pays for first-time balances
        (uint256 x, uint256 y) = _fund(dest);
        (x, y) = _fund(payee);

        // 1-6: baseline, one transaction per asset
        uint256 k0 = _key("baseline EOA");
        address e0 = vm.addr(k0);
        (uint256 a, uint256 b) = _fund(e0);
        vm.startBroadcast(k0);
        token.transfer(dest, 1000e18);
        (bool ok,) = address(usdtLike).call(abi.encodeCall(IERC20.transfer, (dest, 500e6))); // returns nothing
        require(ok);
        nft.transferFrom(e0, dest, a);
        nft.transferFrom(e0, dest, b);
        uint256[] memory ids = new uint256[](2);
        uint256[] memory amts = new uint256[](2);
        (ids[0], ids[1], amts[0], amts[1]) = (7, 8, 10, 1);
        multi.safeBatchTransferFrom(e0, dest, ids, amts, "");
        payable(dest).transfer(0.9 ether);
        vm.stopBroadcast();

        // 7: one type-4 transaction
        uint256 k1 = _key("sweeping EOA");
        address e1 = vm.addr(k1);
        (a, b) = _fund(e1);
        vm.startBroadcast(k1);
        vm.signAndAttachDelegation(address(sweeper), k1);
        Sweeper7702(payable(e1)).sweep(_sweep(dest, a, b));
        vm.stopBroadcast();

        // 8: already delegated
        (a, b) = _fund(e1);
        vm.broadcast(k1);
        Sweeper7702(payable(e1)).sweep(_sweep(dest, a, b));

        // 9: rotating-EOA step
        uint256 k2 = _key("fresh EOA");
        address e2 = vm.addr(k2);
        (a, b) = _fund(e2);
        Sweeper7702.Call[] memory calls = new Sweeper7702.Call[](1);
        calls[0] = Sweeper7702.Call(address(token), 0, abi.encodeCall(IERC20.transfer, (payee, 10e18)));
        vm.startBroadcast(k2);
        vm.signAndAttachDelegation(address(sweeper), k2);
        Sweeper7702(payable(e2)).executeAndSweep(calls, _sweep(vm.addr(_key("next fresh EOA")), a, b));
        vm.stopBroadcast();
        x; y;
    }
}
