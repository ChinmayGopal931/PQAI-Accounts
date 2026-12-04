// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "./LeanSphincsSimpleAccount.sol";

/**
 * @title LeanSphincsDualKeyAccount
 * @notice LeanSphincsSimpleAccount plus an optional ECDSA key. Either key alone has full control
 *         of the account. The ECDSA key is optional at creation, and once set it can be disabled
 *         at any time by the account owner (either key). Disabling is permanent: this contract
 *         has no way to set an ECDSA key again (an upgrade could add one).
 *
 *  Which key signed a UserOperation is told by the signature length: exactly 65 bytes
 *  (r || s || v, as SimpleAccount takes it) is ECDSA, anything else goes to the leanSphincs
 *  verifier. A leanSphincs signature is thousands of bytes, so the two never overlap.
 *
 *  As in SimpleAccount, the ECDSA key can also act directly, as an EOA: it may call
 *  execute/executeBatch and the owner-only functions without going through the EntryPoint.
 *  That stops the moment the key is disabled.
 *
 *  Security note: "either key gives complete access" includes the ECDSA key replacing the
 *  leanSphincs key and upgrading the account. So until the ECDSA key is disabled, the account
 *  is only as strong as ECDSA (not post-quantum). Disabling it is what makes the account
 *  post-quantum.
 *
 *  Storage: slot 0 is the leanSphincs key (as in LeanSphincsSimpleAccount), slot 1 the ECDSA
 *  key, so a LeanSphincsSimpleAccount proxy can be upgraded to this implementation.
 */
contract LeanSphincsDualKeyAccount is LeanSphincsSimpleAccount {
    /// @notice The ECDSA owner, or address(0) when none was set or it was disabled.
    address public ecdsaOwner;

    event EcdsaOwnerSet(address indexed ecdsaOwner);
    event EcdsaOwnerDisabled(address indexed ecdsaOwner);

    error NoEcdsaOwner();

    uint256 private constant ECDSA_SIG_LENGTH = 65;

    constructor(IEntryPoint anEntryPoint, address aVerifier) LeanSphincsSimpleAccount(anEntryPoint, aVerifier) {}

    /**
     * @param pkSeed leanSphincs public seed (high-aligned word)
     * @param pkRoot leanSphincs root (high-aligned word)
     * @param anEcdsaOwner the optional ECDSA owner; address(0) for none
     */
    function initializeDualKey(bytes32 pkSeed, bytes32 pkRoot, address anEcdsaOwner) public virtual initializer {
        _setOwnerKey(pkSeed, pkRoot);
        emit LeanSphincsAccountInitialized(entryPoint(), pkSeed, pkRoot);
        if (anEcdsaOwner != address(0)) {
            ecdsaOwner = anEcdsaOwner;
            emit EcdsaOwnerSet(anEcdsaOwner);
        }
    }

    /// @notice Permanently remove the ECDSA key. Callable by the owner: a UserOperation signed
    ///         by either key (calling back into the account), or the ECDSA key directly.
    function disableEcdsaOwner() external onlyOwner {
        address current = ecdsaOwner;
        require(current != address(0), NoEcdsaOwner());
        ecdsaOwner = address(0);
        emit EcdsaOwnerDisabled(current);
    }

    function _isEcdsaOwner(address a) internal view returns (bool) {
        address o = ecdsaOwner;
        return o != address(0) && a == o;
    }

    /// @dev The account itself (a validated UserOperation), or the ECDSA owner directly.
    function _onlyOwner() internal view virtual override {
        require(msg.sender == address(this) || _isEcdsaOwner(msg.sender), NotOwner(msg.sender, address(this)));
    }

    /// @dev The EntryPoint, or the ECDSA owner directly (as SimpleAccount allows its owner).
    function _requireForExecute() internal view virtual override {
        if (_isEcdsaOwner(msg.sender)) return;
        _requireFromEntryPoint();
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
    internal virtual override returns (uint256 validationData) {
        if (userOp.signature.length == ECDSA_SIG_LENGTH) {
            address o = ecdsaOwner;
            if (o == address(0)) return SIG_VALIDATION_FAILED;
            // tryRecover, not recover: a malformed signature must fail validation, not revert.
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(userOpHash, userOp.signature);
            if (err != ECDSA.RecoverError.NoError || recovered != o) return SIG_VALIDATION_FAILED;
            return SIG_VALIDATION_SUCCESS;
        }
        return super._validateSignature(userOp, userOpHash);
    }
}
