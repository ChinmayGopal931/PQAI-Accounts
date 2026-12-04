// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/Create2.sol";
import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

import "account-abstraction/interfaces/ISenderCreator.sol";
import "./LeanSphincsFrameAccount.sol";

/**
 * Factory for LeanSphincsFrameAccount; the same shape as LeanSphincsSimpleAccountFactory, and the
 * same address for an account whichever way it is deployed:
 *  - ERC-4337: from a UserOperation's initCode, through the EntryPoint's SenderCreator;
 *  - EIP-8141: from a `deploy` frame (DEFAULT mode, caller ENTRY_POINT = 0xaa). The public mempool
 *    lets a deploy frame touch nothing but `tx.sender`, so this path skips the "already deployed"
 *    check (an EXTCODESIZE of an empty address) and just creates the account; if it already exists,
 *    the CREATE2 fails and the wallet resends the transaction without the deploy frame.
 */
contract LeanSphincsFrameAccountFactory {
    LeanSphincsFrameAccount public immutable accountImplementation;
    ISenderCreator public immutable senderCreator;

    address public constant FRAME_ENTRY_POINT = address(0xaa);

    error NotSenderCreator(address msgSender, address entity, address senderCreator);

    constructor(IEntryPoint _entryPoint, address frameVerifyHelper, address proofVerifier) {
        accountImplementation = new LeanSphincsFrameAccount(_entryPoint, frameVerifyHelper, proofVerifier);
        senderCreator = _entryPoint.senderCreator();
    }

    function createAccount(bytes32 publicKey, uint256 salt) public returns (LeanSphincsFrameAccount ret) {
        if (msg.sender != FRAME_ENTRY_POINT) {
            require(msg.sender == address(senderCreator),
                NotSenderCreator(msg.sender, address(this), address(senderCreator))
            );
            address addr = getAddress(publicKey, salt);
            if (addr.code.length > 0) {
                return LeanSphincsFrameAccount(payable(addr));
            }
        }
        ret = LeanSphincsFrameAccount(payable(new ERC1967Proxy{salt: bytes32(salt)}(
            address(accountImplementation),
            abi.encodeCall(LeanSphincsSimpleAccount.initialize, (publicKey))
        )));
    }

    /// The counterfactual address. Reverts for a key the account refuses.
    function getAddress(bytes32 publicKey, uint256 salt) public view returns (address) {
        require(publicKey != 0, LeanSphincsSimpleAccount.ZeroPublicKey());
        require(uint256(publicKey) >> 160 != 0, LeanSphincsFrameAccount.AddressLikeKey());
        return Create2.computeAddress(bytes32(salt), keccak256(abi.encodePacked(
            type(ERC1967Proxy).creationCode,
            abi.encode(
                address(accountImplementation),
                abi.encodeCall(LeanSphincsSimpleAccount.initialize, (publicKey))
            )
        )));
    }
}
