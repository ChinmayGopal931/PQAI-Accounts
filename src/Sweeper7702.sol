// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/token/ERC721/IERC721.sol";
import "@openzeppelin/contracts/token/ERC1155/IERC1155.sol";
import "account-abstraction/accounts/callback/TokenCallbackHandler.sol";

/**
 * @title Sweeper7702
 * @notice An EIP-7702 delegation target that lets an EOA batch calls and sweep everything it holds
 *         to another address, in one ordinary transaction the EOA sends to itself. No bundler or
 *         relayer is involved.
 *
 *  Two uses:
 *   - **Moving into a PQ account:** one transaction moves ETH, ERC-20s, ERC-721s and ERC-1155s from
 *     an existing EOA into a SimpleSphincsAccount, a SimpleBunkerModeAccount or any other address
 *     (a counterfactual account address works: nothing needs to be deployed there yet).
 *   - **Bunker mode with rotating EOAs:** every action is sent by a fresh EOA that has never signed
 *     anything. One transaction (type 4, authorizing this delegation) does the intended calls, then
 *     sweeps everything to the next fresh EOA. The key that signed is left holding nothing.
 *
 *  Rules:
 *   - Every entry point requires `msg.sender == address(this)`: only the EOA itself, sending a
 *     transaction to its own address. Under 7702, `address(this)` is the EOA.
 *   - No storage at all, so it cannot collide with whatever the EOA delegated to before or after.
 *   - Any failed call or transfer reverts the whole transaction, so a sweep is all or nothing. The
 *     wallet leaves out tokens that cannot be transferred.
 *   - The sweep sends the ETH balance at the end of execution. Gas is prepaid from the sender, and
 *     the unused part is refunded to it after execution, so a little ETH (the refund) always stays
 *     behind. A tight gas limit keeps it small.
 *   - It accepts ERC-721 and ERC-1155 safe transfers (TokenCallbackHandler), so the EOA can still
 *     receive tokens while it stays delegated.
 */
contract Sweeper7702 is TokenCallbackHandler {
    using SafeERC20 for IERC20;

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    struct NftHoldings {
        address token;
        uint256[] ids;
    }

    /// What to sweep, and where. Each ERC-20 and ERC-1155 id goes in full (its balance at sweep time).
    struct Sweep {
        address to;
        bool eth;
        address[] erc20s;
        NftHoldings[] erc721s;
        NftHoldings[] erc1155s;
    }

    event Swept(address indexed to, uint256 eth);

    error NotSelf(address msgSender);
    error CallFailed(uint256 index, bytes result);
    error EthTransferFailed(address to, uint256 amount);
    error ZeroRecipient();

    modifier onlySelf() {
        require(msg.sender == address(this), NotSelf(msg.sender));
        _;
    }

    receive() external payable {}

    /// @notice Run `calls` in order, from this EOA.
    function execute(Call[] calldata calls) external payable onlySelf {
        _execute(calls);
    }

    /// @notice Move everything listed in `s` to `s.to`.
    function sweep(Sweep calldata s) external payable onlySelf {
        _sweep(s);
    }

    /// @notice Run `calls`, then sweep: an action from a fresh EOA, handing everything to the next one.
    function executeAndSweep(Call[] calldata calls, Sweep calldata s) external payable onlySelf {
        _execute(calls);
        _sweep(s);
    }

    function _execute(Call[] calldata calls) internal {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) revert CallFailed(i, ret);
        }
    }

    function _sweep(Sweep calldata s) internal {
        address to = s.to;
        require(to != address(0) && to != address(this), ZeroRecipient());
        for (uint256 i = 0; i < s.erc20s.length; i++) {
            IERC20 t = IERC20(s.erc20s[i]);
            uint256 bal = t.balanceOf(address(this));
            if (bal > 0) t.safeTransfer(to, bal);
        }
        for (uint256 i = 0; i < s.erc721s.length; i++) {
            IERC721 t = IERC721(s.erc721s[i].token);
            uint256[] calldata ids = s.erc721s[i].ids;
            // transferFrom, not safeTransferFrom: the recipient may be an account not deployed yet
            for (uint256 j = 0; j < ids.length; j++) t.transferFrom(address(this), to, ids[j]);
        }
        for (uint256 i = 0; i < s.erc1155s.length; i++) {
            IERC1155 t = IERC1155(s.erc1155s[i].token);
            uint256[] calldata ids = s.erc1155s[i].ids;
            uint256[] memory amounts = new uint256[](ids.length);
            address[] memory owners = new address[](ids.length);
            for (uint256 j = 0; j < ids.length; j++) owners[j] = address(this);
            uint256[] memory bals = t.balanceOfBatch(owners, ids);
            for (uint256 j = 0; j < ids.length; j++) amounts[j] = bals[j];
            t.safeBatchTransferFrom(address(this), to, ids, amounts, "");
        }
        uint256 eth;
        if (s.eth) {
            eth = address(this).balance;
            if (eth > 0) {
                (bool ok,) = to.call{value: eth}("");
                require(ok, EthTransferFailed(to, eth));
            }
        }
        emit Swept(to, eth);
    }
}
