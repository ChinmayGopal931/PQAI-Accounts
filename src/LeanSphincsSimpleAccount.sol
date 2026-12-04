// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/core/Helpers.sol";
import "account-abstraction/accounts/callback/TokenCallbackHandler.sol";

/**
 * @title LeanSphincsSimpleAccount
 * @notice eth-infinitism's SimpleAccount (develop branch) with the ECDSA owner replaced by a
 *         leanSphincs public key (post-quantum, hash-based, stateless).
 *
 *  Differences from SimpleAccount, and why:
 *  - The "owner" is a leanSphincs public key (pkSeed, pkRoot), 16 bytes each, packed into one
 *    storage slot. `userOp.signature` is the raw 5,684-byte leanSphincs signature over
 *    `userOpHash`, checked by a shared, stateless verifier contract (LeanSphincsAsm).
 *  - There is no owner EOA, so nothing can call the account directly. `execute` and
 *    `executeBatch` are EntryPoint-only, and the owner-only functions (`withdrawDepositTo`,
 *    `rotateOwnerKey`, UUPS upgrades) are reachable only from the account itself, i.e. through a
 *    validated UserOperation that calls `execute(address(this), 0, ...)`.
 *  - `_validateSignature` never reverts on a bad signature: a malformed or wrong signature
 *    returns SIG_VALIDATION_FAILED, as ERC-4337 asks.
 *  - `rotateOwnerKey` is added. A leanSphincs key has a finite (if large) signature budget, so
 *    moving to a fresh key without redeploying is useful. SimpleAccount itself can only change
 *    owners by upgrading.
 *
 *  leanSphincs is stateless: the signer does not have to track which one-time keys it used.
 *  Its security is rated by how many signatures one key makes (2^26 or more for a full key,
 *  less for a pruned "Light" key); see the README.
 */
contract LeanSphincsSimpleAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable {
    /// @dev The owner key: the high 16 bytes of each key word (the low 16 bytes are always zero).
    bytes16 private _pkSeed;
    bytes16 private _pkRoot;

    IEntryPoint private immutable _entryPoint;

    /// @notice The shared leanSphincs verifier, `verify(bytes32,bytes32,bytes32,bytes) -> bool`.
    address public immutable verifier;

    /// @dev Key words are 16-byte values, high aligned: the low 128 bits must be zero.
    bytes32 private constant LOW_128 = bytes32(uint256(type(uint128).max));

    /// @dev bytes4(keccak256("verify(bytes32,bytes32,bytes32,bytes)"))
    bytes4 private constant VERIFY_SELECTOR = 0x2bf6eda8;

    event LeanSphincsAccountInitialized(IEntryPoint indexed entryPoint, bytes32 pkSeed, bytes32 pkRoot);
    event OwnerKeyRotated(bytes32 pkSeed, bytes32 pkRoot);

    error NotOwner(address msgSender, address entity);
    error NonCanonicalKey();
    error ZeroRoot();

    modifier onlyOwner() {
        _onlyOwner();
        _;
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _entryPoint;
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable {}

    constructor(IEntryPoint anEntryPoint, address aVerifier) {
        _entryPoint = anEntryPoint;
        verifier = aVerifier;
        _disableInitializers();
    }

    /// @notice The owner's leanSphincs public key, as the verifier takes it (high-aligned words).
    function owner() public view returns (bytes32 pkSeed, bytes32 pkRoot) {
        return (bytes32(_pkSeed), bytes32(_pkRoot));
    }

    /// @dev The owner is the account itself: a validated UserOperation calling back into it.
    function _onlyOwner() internal view virtual {
        require(msg.sender == address(this), NotOwner(msg.sender, address(this)));
    }

    /**
     * @param pkSeed the leanSphincs public seed P, as `P || 0^16`
     * @param pkRoot the leanSphincs XMSS root, as `root || 0^16`
     */
    function initialize(bytes32 pkSeed, bytes32 pkRoot) public virtual initializer {
        _setOwnerKey(pkSeed, pkRoot);
        emit LeanSphincsAccountInitialized(entryPoint(), pkSeed, pkRoot);
    }

    /// @notice Replace the owner key. Only through a UserOperation signed by the current key.
    function rotateOwnerKey(bytes32 pkSeed, bytes32 pkRoot) external onlyOwner {
        _setOwnerKey(pkSeed, pkRoot);
        emit OwnerKeyRotated(pkSeed, pkRoot);
    }

    /// @dev A key the verifier can never accept would brick the account, since changing it needs
    ///      a valid signature. The verifier rejects non-zero low halves, and a zero root is
    ///      unreachable (and almost certainly an unset value).
    function _setOwnerKey(bytes32 pkSeed, bytes32 pkRoot) internal {
        requireCanonicalKey(pkSeed, pkRoot);
        _pkSeed = bytes16(pkSeed);
        _pkRoot = bytes16(pkRoot);
    }

    function requireCanonicalKey(bytes32 pkSeed, bytes32 pkRoot) public pure {
        require(pkRoot != 0, ZeroRoot());
        require(((pkSeed | pkRoot) & LOW_128) == 0, NonCanonicalKey());
    }

    /// @dev Only the EntryPoint: there is no owner EOA to call directly.
    function _requireForExecute() internal view override virtual {
        _requireFromEntryPoint();
    }

    /// implement template method of BaseAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
    internal override virtual returns (uint256 validationData) {
        if (!_leanSphincsVerify(_pkSeed, _pkRoot, userOpHash, userOp.signature)) {
            return SIG_VALIDATION_FAILED;
        }
        return SIG_VALIDATION_SUCCESS;
    }

    /**
     * @dev `verifier.verify(seed, root, m, sig)` with `sig` copied straight from calldata (no
     *      memory decode of the 5.7 KB signature). True only if the call succeeds, returns at
     *      least 32 bytes, and the first word is exactly 1. A wrong-length signature makes the
     *      verifier revert, which becomes `false` here instead of a revert.
     *      Pattern from SPHINCS-'s SphincsAccount._sphincsVerify (MIT, Nicolas Consigny).
     */
    function _leanSphincsVerify(bytes16 seed, bytes16 root, bytes32 m, bytes calldata sig)
    internal view returns (bool valid) {
        address v = verifier;
        bytes4 sel = VERIFY_SELECTOR;
        assembly ("memory-safe") {
            let p := mload(0x40)
            let l := sig.length
            mstore(p, sel)
            mstore(add(p, 0x04), seed)
            mstore(add(p, 0x24), root)
            mstore(add(p, 0x44), m)
            mstore(add(p, 0x64), 0x80)
            mstore(add(p, 0x84), l)
            mstore(add(add(p, 0xa4), and(l, not(31))), 0) // zero the tail padding
            calldatacopy(add(p, 0xa4), sig.offset, l)
            let ok := staticcall(gas(), v, p, add(0xa4, and(add(l, 31), not(31))), 0x00, 0x20)
            valid := and(ok, and(iszero(lt(returndatasize(), 0x20)), eq(mload(0x00), 1)))
        }
    }

    /**
     * check current account deposit in the entryPoint
     */
    function getDeposit() public virtual view returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    /**
     * deposit more funds for this account in the entryPoint
     */
    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    /**
     * withdraw value from the account's deposit
     * @param withdrawAddress target to send to
     * @param amount to withdraw
     */
    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) public virtual onlyOwner {
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    function _authorizeUpgrade(address newImplementation) internal view override {
        (newImplementation);
        _onlyOwner();
    }
}
