// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import "account-abstraction/interfaces/ISenderCreator.sol";
import "./LeanSphincsDualKeyAccount.sol";

/**
 * Factory for LeanSphincsDualKeyAccount; same shape as LeanSphincsSimpleAccountFactory.
 * `ecdsaOwner` may be address(0) for an account with only the leanSPHINCS key. The address
 * commits to both keys and the salt.
 */
contract LeanSphincsDualKeyAccountFactory {
    LeanSphincsDualKeyAccount public immutable accountImplementation;
    ISenderCreator public immutable senderCreator;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint _entryPoint, address proofVerifier) {
        accountImplementation = new LeanSphincsDualKeyAccount(_entryPoint, proofVerifier);
        senderCreator = _entryPoint.senderCreator();
    }

    function createAccount(bytes32 publicKey, address ecdsaOwner, uint256 salt)
    public returns (LeanSphincsDualKeyAccount ret) {
        require(msg.sender == address(senderCreator),
            NotSenderCreator(msg.sender, address(this), address(senderCreator))
        );
        address addr = getAddress(publicKey, ecdsaOwner, salt);
        if (addr.code.length > 0) {
            return LeanSphincsDualKeyAccount(payable(addr));
        }
        ret = LeanSphincsDualKeyAccount(payable(new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation),
            abi.encodeCall(LeanSphincsDualKeyAccount.initializeDualKey, (publicKey, ecdsaOwner))
        )));
    }

    function getAddress(bytes32 publicKey, address ecdsaOwner, uint256 salt)
    public view returns (address) {
        require(publicKey != 0, LeanSphincsSimpleAccount.ZeroPublicKey());
        return Create2.computeAddress(bytes32(salt), keccak256(abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(
                address(accountImplementation),
                abi.encodeCall(LeanSphincsDualKeyAccount.initializeDualKey, (publicKey, ecdsaOwner))
            )
        )));
    }
}
