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
 *         leanSPHINCS public key (post-quantum, hash-based, stateless), in the exact scheme
 *         EIP-8141 pins for its LEANSPHINCS_VERIFIER (EthLib f0e41b61, see LeanSphincsVerifier.sol).
 *
 *  Differences from SimpleAccount, and why:
 *  - The "owner" is a 32-byte leanSPHINCS public key `PK.seed || PK.root` in one storage slot.
 *    `userOp.signature` is the raw 7,740-byte leanSPHINCS signature over `userOpHash`, checked by
 *    a shared, stateless LeanSphincsProofVerifier: the same contract (and input format,
 *    `key || msg || signature`) that serves as an EIP-8141 PROOF-frame verifier.
 *  - There is no owner EOA, so nothing can call the account directly. `execute` and
 *    `executeBatch` are EntryPoint-only, and the owner-only functions (`withdrawDepositTo`,
 *    `rotateOwnerKey`, UUPS upgrades) are reachable only from the account itself, i.e. through a
 *    validated UserOperation that calls `execute(address(this), 0, ...)`.
 *  - `_validateSignature` never reverts on a bad signature: a malformed or wrong signature
 *    returns SIG_VALIDATION_FAILED, as ERC-4337 asks.
 *  - `rotateOwnerKey` is added. A leanSPHINCS key is rated for a bounded number of signatures
 *    (2^30 at full security for this parameter set), so moving to a fresh key without
 *    redeploying is useful. SimpleAccount itself can only change owners by upgrading.
 *
 *  leanSPHINCS is stateless: the signer does not have to remember which keys it has used, so
 *  the same key can sign from several devices and backups without coordination.
 */
contract LeanSphincsSimpleAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable {
    /// @dev The owner key, `PK.seed (16) || PK.root (16)`.
    bytes32 private _publicKey;

    IEntryPoint private immutable _entryPoint;

    /// @notice The shared leanSPHINCS verifier (LeanSphincsProofVerifier): a call with input
    ///         `publicKey || message || signature` succeeds iff the signature is valid.
    address public immutable proofVerifier;

    uint256 internal constant SIG_LEN = 7740;

    event LeanSphincsAccountInitialized(IEntryPoint indexed entryPoint, bytes32 publicKey);
    event OwnerKeyRotated(bytes32 publicKey);

    error NotOwner(address msgSender, address entity);
    error ZeroPublicKey();
    error NoVerifierCode();

    modifier onlyOwner() {
        _onlyOwner();
        _;
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _entryPoint;
    }

    // solhint-disable-next-line no-empty-blocks
    receive() external payable virtual {}

    constructor(IEntryPoint anEntryPoint, address aProofVerifier) {
        // A call to an address without code succeeds: that "verifier" would accept anything.
        require(aProofVerifier.code.length > 0, NoVerifierCode());
        _entryPoint = anEntryPoint;
        proofVerifier = aProofVerifier;
        _disableInitializers();
    }

    /// @notice The owner's leanSPHINCS public key, `PK.seed || PK.root`.
    function owner() public view returns (bytes32 publicKey) {
        return _publicKey;
    }

    /// @dev The owner is the account itself: a validated UserOperation calling back into it.
    function _onlyOwner() internal view virtual {
        require(msg.sender == address(this), NotOwner(msg.sender, address(this)));
    }

    /// @param publicKey the leanSPHINCS public key, `PK.seed (16) || PK.root (16)`
    function initialize(bytes32 publicKey) public virtual initializer {
        _setOwnerKey(publicKey);
        emit LeanSphincsAccountInitialized(entryPoint(), publicKey);
    }

    /// @notice Replace the owner key. Only through a UserOperation the current key signed.
    function rotateOwnerKey(bytes32 publicKey) external onlyOwner {
        _setOwnerKey(publicKey);
        emit OwnerKeyRotated(publicKey);
    }

    /// @dev Every 32-byte value is a well-formed key; zero is refused as the likely unset value.
    function _setOwnerKey(bytes32 publicKey) internal virtual {
        require(publicKey != 0, ZeroPublicKey());
        _publicKey = publicKey;
    }

    /// @dev Only the EntryPoint: there is no owner EOA to call directly.
    function _requireForExecute() internal view override virtual {
        _requireFromEntryPoint();
    }

    /// implement template method of BaseAccount
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
    internal override virtual returns (uint256 validationData) {
        return _checkLeanSphincs(userOpHash, userOp.signature) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }

    /// @dev True iff `sig` is a valid leanSPHINCS signature of `hash` under the owner key: the
    ///      verifier call succeeds. A signature of the wrong length is false, never a revert.
    function _checkLeanSphincs(bytes32 hash, bytes calldata sig) internal view returns (bool ok) {
        if (sig.length != SIG_LEN) return false;
        address v = proofVerifier;
        bytes32 pk = _publicKey;
        assembly ("memory-safe") {
            let p := mload(0x40)
            mstore(p, pk)
            mstore(add(p, 0x20), hash)
            calldatacopy(add(p, 0x40), sig.offset, SIG_LEN)
            ok := staticcall(gas(), v, p, add(0x40, SIG_LEN), 0, 0)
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
