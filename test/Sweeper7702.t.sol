// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "forge-std/Test.sol";
import "./mocks/SweepTokens.sol";
import "../src/Sweeper7702.sol";

/// @notice Sweeper7702 on real EIP-7702 delegations (Forge's signAndAttachDelegation): the EOA sends
///         a transaction to itself, which runs the delegated code with `msg.sender == address(this)`.
contract Sweeper7702Test is Test {
    Sweeper7702 sweeper;
    TestToken token;
    NoReturnToken usdtLike;
    TestNft nft;
    TestMulti multi;
    Counter7702 counter;

    uint256 oldKey = uint256(keccak256("existing EOA"));
    address oldEoa;
    address pqAccount = makeAddr("counterfactual PQ account");

    function setUp() public {
        sweeper = new Sweeper7702();
        token = new TestToken();
        usdtLike = new NoReturnToken();
        nft = new TestNft();
        multi = new TestMulti();
        counter = new Counter7702();
        oldEoa = vm.addr(oldKey);
    }

    function _fund(address eoa) internal {
        vm.deal(eoa, 3 ether);
        token.mint(eoa, 1000e18);
        usdtLike.mint(eoa, 500e6);
        nft.mint(eoa, 1);
        nft.mint(eoa, 2);
        multi.mint(eoa, 7, 10);
        multi.mint(eoa, 8, 1);
    }

    function _all(address to) internal view returns (Sweeper7702.Sweep memory s) {
        s.to = to;
        s.eth = true;
        s.erc20s = new address[](2);
        (s.erc20s[0], s.erc20s[1]) = (address(token), address(usdtLike));
        s.erc721s = new Sweeper7702.NftHoldings[](1);
        s.erc721s[0].token = address(nft);
        s.erc721s[0].ids = new uint256[](2);
        (s.erc721s[0].ids[0], s.erc721s[0].ids[1]) = (1, 2);
        s.erc1155s = new Sweeper7702.NftHoldings[](1);
        s.erc1155s[0].token = address(multi);
        s.erc1155s[0].ids = new uint256[](2);
        (s.erc1155s[0].ids[0], s.erc1155s[0].ids[1]) = (7, 8);
    }

    function _assertHoldsAll(address a, uint256 eth) internal view {
        assertEq(a.balance, eth, "eth");
        assertEq(token.balanceOf(a), 1000e18, "erc20");
        assertEq(usdtLike.balanceOf(a), 500e6, "no-return erc20");
        assertEq(nft.ownerOf(1), a, "nft 1");
        assertEq(nft.ownerOf(2), a, "nft 2");
        assertEq(multi.balanceOf(a, 7), 10, "1155 id 7");
        assertEq(multi.balanceOf(a, 8), 1, "1155 id 8");
    }

    function _assertEmpty(address a) internal view {
        assertEq(a.balance, 0);
        assertEq(token.balanceOf(a), 0);
        assertEq(usdtLike.balanceOf(a), 0);
        assertEq(multi.balanceOf(a, 7), 0);
        assertEq(multi.balanceOf(a, 8), 0);
    }

    /// An existing EOA moves everything into a PQ account (not deployed yet) in one transaction.
    function testSweepIntoPqAccount() public {
        _fund(oldEoa);
        vm.signAndAttachDelegation(address(sweeper), oldKey);
        vm.prank(oldEoa, oldEoa);
        Sweeper7702(payable(oldEoa)).sweep(_all(pqAccount));
        _assertHoldsAll(pqAccount, 3 ether);
        _assertEmpty(oldEoa);
    }

    /// Bunker mode with rotating EOAs: each fresh EOA acts once and hands everything to the next.
    function testRotatingEoas() public {
        uint256[4] memory keys;
        for (uint256 i = 0; i < 4; i++) keys[i] = uint256(keccak256(abi.encode("fresh EOA", i)));
        address payee = makeAddr("payee");
        _fund(vm.addr(keys[0]));

        for (uint256 i = 0; i < 3; i++) {
            address me = vm.addr(keys[i]);
            address next = vm.addr(keys[i + 1]);
            Sweeper7702.Call[] memory calls = new Sweeper7702.Call[](2);
            calls[0] = Sweeper7702.Call(address(counter), 0, abi.encodeCall(Counter7702.inc, ()));
            calls[1] = Sweeper7702.Call(payee, 0.1 ether, "");
            vm.signAndAttachDelegation(address(sweeper), keys[i]);
            vm.prank(me, me);
            Sweeper7702(payable(me)).executeAndSweep(calls, _all(next));
            _assertEmpty(me);
            assertEq(nft.ownerOf(1), next);
        }
        assertEq(counter.count(), 3);
        assertEq(payee.balance, 0.3 ether);
        assertEq(vm.addr(keys[3]).balance, 2.7 ether);
        assertEq(token.balanceOf(vm.addr(keys[3])), 1000e18);
    }

    /// Only the EOA itself can drive its delegated code.
    function testOnlySelf() public {
        _fund(oldEoa);
        vm.signAndAttachDelegation(address(sweeper), oldKey);
        address attacker = makeAddr("attacker");
        Sweeper7702.Call[] memory calls = new Sweeper7702.Call[](0);
        vm.startPrank(attacker, attacker);
        vm.expectRevert(abi.encodeWithSelector(Sweeper7702.NotSelf.selector, attacker));
        Sweeper7702(payable(oldEoa)).sweep(_all(attacker));
        vm.expectRevert(abi.encodeWithSelector(Sweeper7702.NotSelf.selector, attacker));
        Sweeper7702(payable(oldEoa)).execute(calls);
        vm.expectRevert(abi.encodeWithSelector(Sweeper7702.NotSelf.selector, attacker));
        Sweeper7702(payable(oldEoa)).executeAndSweep(calls, _all(attacker));
        vm.stopPrank();
        // and the implementation itself holds nothing and can only call itself
        vm.expectRevert(abi.encodeWithSelector(Sweeper7702.NotSelf.selector, address(this)));
        sweeper.execute(calls);
    }

    /// All or nothing: a failing call, or a token that cannot be moved, reverts everything.
    function testAllOrNothing() public {
        _fund(oldEoa);
        vm.signAndAttachDelegation(address(sweeper), oldKey);
        Sweeper7702.Call[] memory calls = new Sweeper7702.Call[](1);
        calls[0] = Sweeper7702.Call(address(token), 0, abi.encodeCall(IERC20.transfer, (pqAccount, 2000e18)));
        vm.prank(oldEoa, oldEoa);
        vm.expectRevert();
        Sweeper7702(payable(oldEoa)).executeAndSweep(calls, _all(pqAccount));
        _assertHoldsAll(oldEoa, 3 ether);

        // an NFT the EOA does not own
        Sweeper7702.Sweep memory s = _all(pqAccount);
        s.erc721s[0].ids[1] = 99;
        vm.prank(oldEoa, oldEoa);
        vm.expectRevert();
        Sweeper7702(payable(oldEoa)).sweep(s);
        _assertHoldsAll(oldEoa, 3 ether);

        // no recipient, or itself
        vm.startPrank(oldEoa, oldEoa);
        vm.expectRevert(Sweeper7702.ZeroRecipient.selector);
        Sweeper7702(payable(oldEoa)).sweep(_all(address(0)));
        vm.expectRevert(Sweeper7702.ZeroRecipient.selector);
        Sweeper7702(payable(oldEoa)).sweep(_all(oldEoa));
        vm.stopPrank();
    }

    /// A partial sweep leaves unlisted assets alone; ETH only if asked.
    function testPartialSweep() public {
        _fund(oldEoa);
        vm.signAndAttachDelegation(address(sweeper), oldKey);
        Sweeper7702.Sweep memory s;
        s.to = pqAccount;
        s.erc20s = new address[](1);
        s.erc20s[0] = address(token);
        vm.prank(oldEoa, oldEoa);
        Sweeper7702(payable(oldEoa)).sweep(s);
        assertEq(token.balanceOf(pqAccount), 1000e18);
        assertEq(oldEoa.balance, 3 ether, "eth stays");
        assertEq(usdtLike.balanceOf(oldEoa), 500e6, "unlisted token stays");
    }

    /// While delegated, the EOA still accepts safe NFT transfers and plain ETH.
    function testDelegatedEoaStillReceives() public {
        vm.signAndAttachDelegation(address(sweeper), oldKey);
        address minter = makeAddr("minter");
        nft.mint(minter, 5);
        multi.mint(minter, 9, 3);
        vm.startPrank(minter);
        nft.safeTransferFrom(minter, oldEoa, 5);
        multi.safeTransferFrom(minter, oldEoa, 9, 3, "");
        vm.stopPrank();
        assertEq(nft.ownerOf(5), oldEoa);
        assertEq(multi.balanceOf(oldEoa, 9), 3);
        vm.deal(minter, 1 ether);
        vm.prank(minter);
        (bool ok,) = oldEoa.call{value: 1 ether}("");
        assertTrue(ok);
    }

    /// No storage writes or reads: nothing to collide with the EOA's other delegations.
    function testNoStorage() public view {
        bytes memory code = address(sweeper).code;
        for (uint256 i = 0; i < code.length; i++) {
            uint8 op = uint8(code[i]);
            if (op >= 0x60 && op <= 0x7f) { i += op - 0x5f; continue; }
            assertTrue(op != 0x54 && op != 0x55 && op != 0xff && op != 0xf4, vm.toString(op));
        }
    }
}
