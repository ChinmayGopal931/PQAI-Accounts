// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import "account-abstraction/interfaces/ISenderCreator.sol";
import "./SimpleSphincsAccount.sol";

/**
 * Factory for SimpleSphincsAccount, with the same two deployment paths as
 * LeanSphincsFrameAccountFactory: a UserOperation's initCode (SenderCreator) or an EIP-8141 deploy
 * frame (ENTRY_POINT). The address commits to the leanSPHINCS key, the recovery key and the salt.
 */
contract SimpleSphincsAccountFactory {
    SimpleSphincsAccount public immutable accountImplementation;
    ISenderCreator public immutable senderCreator;

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint _entryPoint, address frameHelper, address proofVerifier, address ecdsaVerifier) {
        accountImplementation = new SimpleSphincsAccount(_entryPoint, frameHelper, proofVerifier, ecdsaVerifier);
        senderCreator = _entryPoint.senderCreator();
    }

    function createAccount(bytes32 publicKey, address recoveryKey, uint256 salt)
        public returns (SimpleSphincsAccount ret)
    {
        if (msg.sender != FrameOps.ENTRY_POINT) {
            require(msg.sender == address(senderCreator),
                NotSenderCreator(msg.sender, address(this), address(senderCreator)));
            address addr = getAddress(publicKey, recoveryKey, salt);
            if (addr.code.length > 0) return SimpleSphincsAccount(payable(addr));
        }
        ret = SimpleSphincsAccount(payable(new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation), _initCall(publicKey, recoveryKey)
        )));
    }

    /// The counterfactual address. Reverts for a key the account refuses.
    function getAddress(bytes32 publicKey, address recoveryKey, uint256 salt) public view returns (address) {
        require(publicKey != 0, LeanSphincsSimpleAccount.ZeroPublicKey());
        require(uint256(publicKey) >> 160 != 0, LeanSphincsFrameAccount.AddressLikeKey());
        return Create2.computeAddress(bytes32(salt), keccak256(abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(address(accountImplementation), _initCall(publicKey, recoveryKey))
        )));
    }

    function _initCall(bytes32 publicKey, address recoveryKey) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("initialize(bytes32,address)", publicKey, recoveryKey);
    }
}
