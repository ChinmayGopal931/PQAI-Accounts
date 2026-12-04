// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import "account-abstraction/interfaces/ISenderCreator.sol";
import "./LeanSphincsSimpleAccount.sol";

/**
 * Factory for LeanSphincsSimpleAccount, the same shape as SimpleAccountFactory (develop branch):
 * an ERC1967 proxy per account over one implementation, CREATE2 on a caller-chosen salt, callable
 * only through the EntryPoint's SenderCreator (i.e. from a UserOperation's initCode), and
 * returning the existing account when it is already deployed so getSenderAddress keeps working.
 * All accounts share one stateless leanSphincs verifier, fixed in the implementation.
 */
contract LeanSphincsSimpleAccountFactory {
    LeanSphincsSimpleAccount public immutable accountImplementation;
    ISenderCreator public immutable senderCreator;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint _entryPoint, address _verifier) {
        accountImplementation = new LeanSphincsSimpleAccount(_entryPoint, _verifier);
        senderCreator = _entryPoint.senderCreator();
    }

    /**
     * create an account, and return its address.
     * returns the address even if the account is already deployed.
     */
    function createAccount(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) public returns (LeanSphincsSimpleAccount ret) {
        require(msg.sender == address(senderCreator),
            NotSenderCreator(msg.sender, address(this), address(senderCreator))
        );
        address addr = getAddress(pkSeed, pkRoot, salt);
        if (addr.code.length > 0) {
            return LeanSphincsSimpleAccount(payable(addr));
        }
        ret = LeanSphincsSimpleAccount(payable(new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation),
            abi.encodeCall(LeanSphincsSimpleAccount.initialize, (pkSeed, pkRoot))
        )));
    }

    /**
     * the counterfactual address of this account as createAccount() would return it.
     * reverts for a key the account would refuse, so it never predicts an address that
     * can't be deployed.
     */
    function getAddress(bytes32 pkSeed, bytes32 pkRoot, uint256 salt) public view returns (address) {
        accountImplementation.requireCanonicalKey(pkSeed, pkRoot);
        return Create2.computeAddress(bytes32(salt), keccak256(abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(
                address(accountImplementation),
                abi.encodeCall(LeanSphincsSimpleAccount.initialize, (pkSeed, pkRoot))
            )
        )));
    }
}
