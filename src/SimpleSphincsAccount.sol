// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "@openzeppelin/contracts/interfaces/IERC1271.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "./LeanSphincsFrameAccount.sol";

/**
 * @title SimpleSphincsAccount
 * @notice The leanSPHINCS account in the shape of Yoav Weiss's Emergency PQ account plan, on top of
 *         LeanSphincsFrameAccount (ERC-4337 today, EIP-8141 frame transactions with no upgrade):
 *         a leanSPHINCS key for everything, plus an ECDSA recovery key for one emergency exit.
 *
 *  ERC-4337: `userOp.signature = type (1) || signature`:
 *    0x00 || leanSPHINCS signature (7,740 bytes) over `userOpHash`, by the owner key: normal use.
 *    0x01 || r || s || v (65 bytes, low s) over `userOpHash`, by the recovery key: emergency exit,
 *         for example with a hardware wallet that cannot sign leanSPHINCS. The key is burned in
 *         validation (set to zero), so its revealed public key cannot be used again. The same
 *         operation may install a new recovery key by calling `setRecoveryKey`.
 *  There is no aggregator type.
 *
 *  EIP-8141 frame transactions: the VERIFY frame approves on
 *    - a leanSPHINCS claim for the owner key (as LeanSphincsFrameAccount), or
 *    - an ECDSA claim for the recovery key (SECP256K1_VERIFIER, recognized by address range and the
 *      129-byte proof frame, or `ecdsaVerifier`), if the first frame after it that can change state
 *      is a SENDER frame to the account calling `setRecoveryKey(k)` with `k` not the used key, no
 *      value, outside any atomic batch and with RECOVERY_EXECUTION_GAS: the frame-transaction form
 *      of the burn, which cannot fail once the transaction is valid.
 *
 *  EIP-1271: leanSPHINCS only, never ECDSA. `signature = 0x00 || leanSPHINCS signature` over the
 *  EIP-712 digest of `SimpleSphincsAccountMessage(bytes32 hash)` in this account's domain, so a
 *  signature for one account is never valid for another account that has the same key.
 */
contract SimpleSphincsAccount is LeanSphincsFrameAccount, IERC1271 {
    /// @notice The ECDSA recovery key, or zero when there is none (never set, burned or removed).
    address public recoveryKey;

    /// @notice EcdsaProofVerifier: frame transactions' ECDSA claims before SECP256K1_VERIFIER exists.
    address public immutable ecdsaVerifier;

    uint8 public constant SIG_TYPE_SPHINCS = 0x00;
    uint8 public constant SIG_TYPE_RECOVERY = 0x01;

    /// @notice Execution gas a frame transaction's `setRecoveryKey` frame must carry (no new storage).
    uint256 public constant RECOVERY_EXECUTION_GAS = 40_000;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("SimpleSphincsAccount");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    bytes32 public constant MESSAGE_TYPEHASH = keccak256("SimpleSphincsAccountMessage(bytes32 hash)");

    event RecoveryKeySet(address recoveryKey);
    event RecoveryKeyUsed(address recoveryKey);

    error UseInitializeWithRecoveryKey();
    error NoRecoveryFrame();

    constructor(IEntryPoint anEntryPoint, address aFrameHelper, address aProofVerifier, address anEcdsaVerifier)
        LeanSphincsFrameAccount(anEntryPoint, aFrameHelper, aProofVerifier)
    {
        require(anEcdsaVerifier.code.length > 0, NoVerifierCode());
        ecdsaVerifier = anEcdsaVerifier;
    }

    /// @param publicKey the leanSPHINCS owner key
    /// @param aRecoveryKey the ECDSA recovery key; zero for none
    function initialize(bytes32 publicKey, address aRecoveryKey) public initializer {
        _setOwnerKey(publicKey);
        recoveryKey = aRecoveryKey;
        emit LeanSphincsAccountInitialized(entryPoint(), publicKey);
        emit RecoveryKeySet(aRecoveryKey);
    }

    function initialize(bytes32) public pure override {
        revert UseInitializeWithRecoveryKey();
    }

    /// @notice Change or remove (zero) the recovery key.
    function setRecoveryKey(address aRecoveryKey) external onlyOwner {
        recoveryKey = aRecoveryKey;
        emit RecoveryKeySet(aRecoveryKey);
    }

    // ------------------------------------------------------------------ ERC-4337

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal override returns (uint256 validationData)
    {
        bytes calldata sig = userOp.signature;
        if (sig.length == 1 + SIG_LEN && uint8(sig[0]) == SIG_TYPE_SPHINCS) {
            return _checkLeanSphincs(userOpHash, sig[1:]) ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
        }
        if (sig.length == 66 && uint8(sig[0]) == SIG_TYPE_RECOVERY) {
            address rk = recoveryKey;
            (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(userOpHash, sig[1:]);
            if (rk == address(0) || err != ECDSA.RecoverError.NoError || signer != rk) return SIG_VALIDATION_FAILED;
            recoveryKey = address(0);
            emit RecoveryKeyUsed(rk);
            return SIG_VALIDATION_SUCCESS;
        }
        return SIG_VALIDATION_FAILED;
    }

    // ------------------------------------------------------------------ EIP-8141 frame transactions

    function _verifyFrame() internal override {
        if (FrameOps.findClaim(frameVerifyHelper, proofVerifier, owner(), FrameOps.LEANSPHINCS_DATA_LENGTH)) {
            FrameOps.approve(frameVerifyHelper);
        }
        address rk = recoveryKey;
        require(rk != address(0), InvalidProof());
        FrameOps.Action memory a = FrameOps.nextAction(frameVerifyHelper);
        require(FrameOps.isPlainSelfCall(a, RECOVERY_EXECUTION_GAS, 0) && a.data.length == 36, NoRecoveryFrame());
        bytes memory d = a.data;
        uint256 w0;
        uint256 w1;
        assembly ("memory-safe") {
            w0 := mload(add(d, 0x20))
            w1 := mload(add(d, 0x24))
        }
        require(bytes4(bytes32(w0)) == this.setRecoveryKey.selector && w1 >> 160 == 0 && address(uint160(w1)) != rk,
            NoRecoveryFrame());
        require(FrameOps.findClaim(frameVerifyHelper, ecdsaVerifier, bytes32(uint256(uint160(rk))),
            FrameOps.SECP256K1_DATA_LENGTH), InvalidProof());
        FrameOps.approve(frameVerifyHelper);
    }

    // ------------------------------------------------------------------ EIP-1271

    /// @notice The digest the owner key signs for EIP-1271: `hash` bound to this account.
    function replaySafeHash(bytes32 hash) public view returns (bytes32) {
        bytes32 domainSeparator =
            keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, keccak256(abi.encode(MESSAGE_TYPEHASH, hash))));
    }

    /// @inheritdoc IERC1271
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bool ok = signature.length == 1 + SIG_LEN && uint8(signature[0]) == SIG_TYPE_SPHINCS
            && _checkLeanSphincs(replaySafeHash(hash), signature[1:]);
        return ok ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }
}
