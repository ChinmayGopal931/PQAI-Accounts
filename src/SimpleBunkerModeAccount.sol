// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/* solhint-disable no-inline-assembly */

import "@openzeppelin/contracts/interfaces/IERC1271.sol";
import "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "account-abstraction/core/BaseAccount.sol";
import "account-abstraction/core/Helpers.sol";
import "account-abstraction/accounts/callback/TokenCallbackHandler.sol";
import "./frame/FrameOps.sol";

/**
 * @title SimpleBunkerModeAccount
 * @notice "Bunker mode" from Yoav Weiss's Emergency PQ account plan: an ERC-4337 account owned by
 *         ECDSA keys that are each used exactly once. Every signature names the next key and retires
 *         its own, so no key stays authorized after its public key has been revealed on chain, and a
 *         quantum attacker who recovers a private key from a revealed public key finds it useless.
 *         It works with today's hardware wallets and seed phrases.
 *
 *  Keys: `keys[addr]` is 0 (never authorized), 1 (authorized) or 2 (retired, forever). Any number of
 *  keys can be authorized; `initialize` usually gets two, the first rotating key and an emergency
 *  key that is never used except to exit with any plain ECDSA wallet.
 *
 *  ERC-4337: `userOp.signature = nextSigner (20) || r (32) || s (32) || v (1)`, an ECDSA signature
 *  (low s) over the EIP-712 digest of `BunkerUserOperation(bytes32 userOpHash, address nextSigner)`
 *  in this account's domain. Validation requires `keys[signer] == 1`, `nextSigner != 0` and
 *  `keys[nextSigner] == 0`, then retires the signer and authorizes `nextSigner`. The rotation happens
 *  in validation, so it sticks even if execution reverts.
 *
 *  EIP-8141 frame transactions (spec pinned at lightclient/EIPs at 040e94a): a VERIFY frame cannot
 *  write state, so the rotation moves into a SENDER frame. The transaction is
 *      [proof] [deploy] self_verify (or only_verify + pay) [rotate] [user_op...]
 *  where `proof` proves `(secp256k1 verifier, signer, sig_hash)`, and `rotate` is a SENDER frame that
 *  calls `rotateSigner(signer, nextSigner)` on the account. The VERIFY frame approves only if
 *    - the claim holds, from SECP256K1_VERIFIER (recognized by address range and the 129-byte proof
 *      frame, its address being TBD in the spec) or from `ecdsaVerifier` (EcdsaProofVerifier, the
 *      same check in EVM code, usable before SECP256K1_VERIFIER exists);
 *    - the first frame after it that can change state is that `rotate` frame: SENDER mode, target
 *      the account, no value, outside any atomic batch, with at least ROTATION_EXECUTION_GAS and
 *      ROTATION_STATE_GAS; and `rotateSigner` will succeed (`keys[signer] == 1`, `keys[nextSigner] == 0`).
 *  Nothing runs between the two frames, so the rotation cannot fail: once the signature is
 *  revealed in a valid transaction, the key is retired, as on the 4337 path. The canonical signature
 *  hash covers every non-proof frame, so the signer commits to `nextSigner` as well.
 *
 *  EIP-1271: an ECDSA signature would reveal a key without retiring it, so `isValidSignature`
 *  ignores the signature bytes and checks a registry the account writes itself:
 *  `addSignedHash(hash, validUntil)` and `revokeSignedHash(hash)`, both through a validated
 *  operation. A registered hash is valid until `validUntil` (inclusive).
 *
 *  `execute`, `executeBatch` and the owner-only functions accept the EntryPoint (4337) or the
 *  account itself (a frame transaction's SENDER frame, or a 4337 call back into the account).
 *  Upgrades are UUPS `upgradeToAndCall`, owner-only.
 */
contract SimpleBunkerModeAccount is BaseAccount, TokenCallbackHandler, UUPSUpgradeable, Initializable, IERC1271 {
    uint8 internal constant NEVER = 0;
    uint8 internal constant AUTHORIZED = 1;
    uint8 internal constant RETIRED = 2;

    /// @notice 0: never authorized, 1: authorized, 2: retired.
    mapping(address => uint8) public keys;

    /// @notice EIP-1271 registry: the last timestamp at which each hash counts as signed, 0 if none.
    mapping(bytes32 => uint256) public signedUntil;

    IEntryPoint private immutable _entryPoint;

    /// @notice EcdsaProofVerifier: frame transactions' ECDSA claims before SECP256K1_VERIFIER exists.
    address public immutable ecdsaVerifier;

    /// @notice The EIP-8141 instruction helper (src/frame/FrameOps.yul), run by DELEGATECALL.
    address public immutable frameHelper;

    /// @notice Gas a frame transaction's rotation frame must carry: execution gas covers the call and
    ///         its two storage writes with margin; state gas covers one new storage slot under
    ///         EIP-8037 with margin. Unused gas is refunded.
    uint256 public constant ROTATION_EXECUTION_GAS = 60_000;
    uint256 public constant ROTATION_STATE_GAS = 100_000;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("SimpleBunkerModeAccount");
    bytes32 internal constant VERSION_HASH = keccak256("1");
    bytes32 public constant BUNKER_USEROP_TYPEHASH =
        keccak256("BunkerUserOperation(bytes32 userOpHash,address nextSigner)");

    event BunkerAccountInitialized(IEntryPoint indexed entryPoint, address[] keys);
    event SignerRotated(address indexed signer, address indexed nextSigner);
    event SignedHashAdded(bytes32 indexed hash, uint256 validUntil);
    event SignedHashRevoked(bytes32 indexed hash);

    error NotOwner(address msgSender, address entity);
    error NoKeys();
    error ZeroKey();
    error CannotRotate(address signer, address nextSigner);
    error NoRotationFrame();
    error InvalidProof();
    error NoVerifierCode();

    modifier onlyOwner() {
        _onlyOwner();
        _;
    }

    constructor(IEntryPoint anEntryPoint, address aFrameHelper, address anEcdsaVerifier) {
        require(aFrameHelper.code.length > 0 && anEcdsaVerifier.code.length > 0, NoVerifierCode());
        _entryPoint = anEntryPoint;
        frameHelper = aFrameHelper;
        ecdsaVerifier = anEcdsaVerifier;
        _disableInitializers();
    }

    /// @inheritdoc BaseAccount
    function entryPoint() public view virtual override returns (IEntryPoint) {
        return _entryPoint;
    }

    /// @param initialKeys the keys to authorize, usually the first rotating key and the emergency key
    function initialize(address[] calldata initialKeys) public virtual initializer {
        require(initialKeys.length > 0, NoKeys());
        for (uint256 i = 0; i < initialKeys.length; i++) {
            require(initialKeys[i] != address(0), ZeroKey());
            keys[initialKeys[i]] = AUTHORIZED;
        }
        emit BunkerAccountInitialized(entryPoint(), initialKeys);
    }

    // ------------------------------------------------------------------ ERC-4337

    /// @dev `nextSigner (20) || r || s || v`. Never reverts on a bad signature.
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal virtual override returns (uint256 validationData)
    {
        bytes calldata sig = userOp.signature;
        if (sig.length != 85) return SIG_VALIDATION_FAILED;
        address nextSigner = address(bytes20(sig[0:20]));
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(bunkerDigest(userOpHash, nextSigner), sig[20:85]);
        if (err != ECDSA.RecoverError.NoError || !canRotate(signer, nextSigner)) return SIG_VALIDATION_FAILED;
        _rotate(signer, nextSigner);
        return SIG_VALIDATION_SUCCESS;
    }

    /// @notice The digest a key signs for a UserOperation: EIP-712 `BunkerUserOperation` in this
    ///         account's domain, binding the operation and the next key.
    function bunkerDigest(bytes32 userOpHash, address nextSigner) public view returns (bytes32) {
        bytes32 domainSeparator =
            keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
        bytes32 structHash = keccak256(abi.encode(BUNKER_USEROP_TYPEHASH, userOpHash, nextSigner));
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    /// @notice Whether `signer` may sign now and hand over to `nextSigner`.
    function canRotate(address signer, address nextSigner) public view returns (bool) {
        return keys[signer] == AUTHORIZED && nextSigner != address(0) && keys[nextSigner] == NEVER;
    }

    function _rotate(address signer, address nextSigner) internal {
        keys[signer] = RETIRED;
        keys[nextSigner] = AUTHORIZED;
        emit SignerRotated(signer, nextSigner);
    }

    // ------------------------------------------------------------------ EIP-8141 frame transactions

    /// @dev From ENTRY_POINT with no data: an EIP-8141 VERIFY frame. Anything else is a plain ether
    ///      transfer. Outside a frame transaction the helper halts on its first EIP-8141 instruction.
    receive() external payable {
        if (msg.sender == FrameOps.ENTRY_POINT) _verifyFrame();
    }

    function _verifyFrame() internal {
        FrameOps.Action memory a = FrameOps.nextAction(frameHelper);
        require(FrameOps.isPlainSelfCall(a, ROTATION_EXECUTION_GAS, ROTATION_STATE_GAS) && a.data.length == 68,
            NoRotationFrame());
        bytes memory d = a.data;
        uint256 w0;
        uint256 w1;
        uint256 w2;
        assembly ("memory-safe") {
            w0 := mload(add(d, 0x20))
            w1 := mload(add(d, 0x24))
            w2 := mload(add(d, 0x44))
        }
        // clean ABI words, so the call cannot fail to decode
        require(bytes4(bytes32(w0)) == this.rotateSigner.selector && w1 >> 160 == 0 && w2 >> 160 == 0, NoRotationFrame());
        address signer = address(uint160(w1));
        address nextSigner = address(uint160(w2));
        require(canRotate(signer, nextSigner), CannotRotate(signer, nextSigner));
        require(FrameOps.findClaim(frameHelper, ecdsaVerifier, bytes32(w1), FrameOps.SECP256K1_DATA_LENGTH),
            InvalidProof());
        FrameOps.approve(frameHelper);
    }

    /// @notice A frame transaction's rotation frame: retire `signer`, authorize `nextSigner`.
    ///         Also callable through a 4337 operation, to retire a key early.
    function rotateSigner(address signer, address nextSigner) external onlyOwner {
        require(canRotate(signer, nextSigner), CannotRotate(signer, nextSigner));
        _rotate(signer, nextSigner);
    }

    // ------------------------------------------------------------------ EIP-1271

    /// @notice Treat `hash` as signed by this account until `validUntil` (a timestamp, inclusive).
    function addSignedHash(bytes32 hash, uint256 validUntil) external onlyOwner {
        signedUntil[hash] = validUntil;
        emit SignedHashAdded(hash, validUntil);
    }

    function revokeSignedHash(bytes32 hash) external onlyOwner {
        delete signedUntil[hash];
        emit SignedHashRevoked(hash);
    }

    /// @inheritdoc IERC1271
    /// @dev The signature bytes are ignored: only the registry counts.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return block.timestamp <= signedUntil[hash] ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    // ------------------------------------------------------------------ ownership

    /// @dev The owner is the account itself: a validated operation calling back into it.
    function _onlyOwner() internal view {
        require(msg.sender == address(this), NotOwner(msg.sender, address(this)));
    }

    /// @dev The EntryPoint (ERC-4337), or the account itself (a SENDER frame).
    function _requireForExecute() internal view virtual override {
        if (msg.sender == address(this)) return;
        _requireFromEntryPoint();
    }

    function getDeposit() public view returns (uint256) {
        return entryPoint().balanceOf(address(this));
    }

    function addDeposit() public payable {
        entryPoint().depositTo{value: msg.value}(address(this));
    }

    function withdrawDepositTo(address payable withdrawAddress, uint256 amount) public onlyOwner {
        entryPoint().withdrawTo(withdrawAddress, amount);
    }

    function _authorizeUpgrade(address) internal view override {
        _onlyOwner();
    }
}
