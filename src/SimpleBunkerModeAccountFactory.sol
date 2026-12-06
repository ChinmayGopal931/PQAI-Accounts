// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import "account-abstraction/interfaces/ISenderCreator.sol";
import "./SimpleBunkerModeAccount.sol";

/**
 * Factory for SimpleBunkerModeAccount. The address commits to the initial keys and the salt, and is
 * the same whichever way the account is deployed:
 *  - ERC-4337: from a UserOperation's initCode, through the EntryPoint's SenderCreator;
 *  - EIP-8141: from a `deploy` frame (caller ENTRY_POINT = 0xaa), which skips the "already deployed"
 *    check, as LeanSphincsFrameAccountFactory does.
 */
contract SimpleBunkerModeAccountFactory {
    SimpleBunkerModeAccount public immutable accountImplementation;
    ISenderCreator public immutable senderCreator;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint _entryPoint, address frameHelper, address ecdsaVerifier) {
        accountImplementation = new SimpleBunkerModeAccount(_entryPoint, frameHelper, ecdsaVerifier);
        senderCreator = _entryPoint.senderCreator();
    }

    /// @param keys the initial keys, usually the first rotating key and the emergency key
    function createAccount(address[] calldata keys, uint256 salt) public returns (SimpleBunkerModeAccount ret) {
        if (msg.sender != FrameOps.ENTRY_POINT) {
            require(msg.sender == address(senderCreator),
                NotSenderCreator(msg.sender, address(this), address(senderCreator)));
            address addr = getAddress(keys, salt);
            if (addr.code.length > 0) return SimpleBunkerModeAccount(payable(addr));
        }
        ret = SimpleBunkerModeAccount(payable(new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation), abi.encodeCall(SimpleBunkerModeAccount.initialize, (keys))
        )));
    }

    function getAddress(address[] calldata keys, uint256 salt) public view returns (address) {
        return Create2.computeAddress(bytes32(salt), keccak256(abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(address(accountImplementation), abi.encodeCall(SimpleBunkerModeAccount.initialize, (keys)))
        )));
    }
}
