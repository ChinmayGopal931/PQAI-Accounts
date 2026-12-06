# Post-quantum smart accounts: leanSPHINCS and bunker mode

ERC-4337 smart accounts modeled on eth-infinitism's
[`SimpleAccount`](https://github.com/eth-infinitism/account-abstraction/blob/develop/contracts/accounts/SimpleAccount.sol)
(develop branch, EntryPoint v0.9), for the two routes of Yoav Weiss's "Emergency PQ account plan":
a **leanSPHINCS** account (post-quantum signatures) and a **bunker mode** account (ECDSA keys that
are each used once). Both also send EIP-8141 frame transactions, with no upgrade needed when 8141
ships or when its protocol verifiers get addresses.

| Account | Contract | What it is |
|---|---|---|
| **Bunker mode** | `SimpleBunkerModeAccount` + factory | Rotating ECDSA keys: each signature names the next key and retires its own. An emergency key exits from any plain ECDSA wallet. Works with today's hardware wallets |
| **leanSPHINCS** | `SimpleSphincsAccount` + factory | A leanSPHINCS key for everything, plus an ECDSA recovery key for one emergency exit, burned when used. Type-byte signatures, EIP-1271 |
| **7702 sweeper** | `Sweeper7702` | An EIP-7702 delegation target: an EOA batches calls and sweeps ETH, ERC-20s, ERC-721s and ERC-1155s to another address in one ordinary transaction. Moves an EOA into a PQ account, and powers bunker mode with rotating EOAs |
| V1. Single key | `LeanSphincsSimpleAccount` + factory | SimpleAccount with a leanSPHINCS owner key |
| V2. Dual key | `LeanSphincsDualKeyAccount` + factory | V1 plus an optional ECDSA key. Either key has full control, and the owner can disable the ECDSA key at any time |
| V3. Frame-ready | `LeanSphincsFrameAccount` + factory | V1, and also a sender of EIP-8141 frame transactions. `SimpleSphincsAccount` builds on it |

V1 to V3 came first; `SimpleSphincsAccount` is V3 reshaped to the plan, and is the one to use.

Not audited. The verifier is hand-written EVM assembly, so treat this as a prototype.

## The scheme: pinned to EIP-8141

EIP-8141 (lightclient/EIPs at `040e94a488a536414436b5a574ccca9355f088ce`) enshrines leanSPHINCS as
`LEANSPHINCS_VERIFIER`. It defines the scheme as the Cryptography/Sphincs module of
ethereum/EthLib at commit **`f0e41b61ed6349f7ae35e8a4528c7da847bf27a8`**. All the leanSPHINCS accounts use
exactly that scheme, so the key and the signature bytes that sign a UserOperation today are the
same ones a frame transaction carries later.

| | |
|---|---|
| Public key | 32 bytes, `PK.seed (16) ‖ PK.root (16)` |
| Signature | 7,740 bytes |
| Hash | Keccak-256 truncated to 16 bytes, FIPS 205 32-byte addresses |
| Structure | FORS (24 trees of height 10), then a 3-layer hypertree (heights 8, 8, 10) with WOTS+C (w = 4, 64 chains, target sum 128) |
| Rated use | 2^30 signatures per key (EIP-8141, "leanSPHINCS Signature Limit") |

**Verifier** (`src/LeanSphincsVerifier.sol`):
- I transcribed it from the Lean definitions. It is **not** derived from nconsigny/SPHINCS-: that
  repository's verifiers implement an earlier EthLib draft and fail the f0e41b61 vectors.
- The core is `LeanSphincsVerification._leanSphincsVerify`. Two contracts expose it:
  - `LeanSphincsProofVerifier` is the one the accounts use. Its input is `key ‖ msg ‖ signature`
    with no selector, and the call succeeds iff the signature is valid. That is exactly the
    contract-verifier interface of an EIP-8141 PROOF frame. It uses no state, context or call
    opcodes, so it runs in the PROOF frame's pure context; a test scans its bytecode for this.
  - `LeanSphincsVerifier` offers `verify(bytes32 pk, bytes32 msg, bytes sig) → bool` as a
    convenience view for other callers.

**Reference signer** (`signers/leansphincs-ethlib/leansphincs.py`):
- A Python port of EthLib f0e41b61 (keygen, sign, verify). The tests call it over `vm.ffi`.
- It passes all 35 of EthLib's own vectors (`python3 test_vectors.py`; the vectors are copied from
  EthLib at that commit).
- It is for tests only: it takes the seed on the command line.

## Variant 1: `LeanSphincsSimpleAccount`

It keeps SimpleAccount's structure: `BaseAccount`, `execute`/`executeBatch`, EntryPoint deposit
helpers, token callbacks, a UUPS proxy per account, and a SenderCreator-gated CREATE2 factory.

What changes:
- **Owner = leanSPHINCS public key** (one storage slot). `userOp.signature` is the raw 7,740-byte
  signature over `userOpHash`.
- **Verification:** `_validateSignature` staticcalls the shared `LeanSphincsProofVerifier` with
  `pk ‖ userOpHash ‖ sig`.
  - A wrong-length or invalid signature returns `SIG_VALIDATION_FAILED`; it never reverts.
  - The constructor refuses a verifier address with no code, since a call to an empty address
    would "succeed".
- **No owner EOA:**
  - `execute`/`executeBatch` are EntryPoint-only.
  - Owner-only functions (`withdrawDepositTo`, upgrades, `rotateOwnerKey`) require
    `msg.sender == address(this)`, which means a validated UserOperation calling back into the
    account.
- **`rotateOwnerKey(bytes32)`** is new. A key has a signature budget, so moving to a fresh key
  without redeploying is useful.

## Variant 2: `LeanSphincsDualKeyAccount`

It extends variant 1 with `address ecdsaOwner` (storage slot 1). A `LeanSphincsSimpleAccount` can
therefore be upgraded in place to it; a test covers this.

- **Choosing the key per UserOperation:** a 65-byte signature is ECDSA (`r ‖ s ‖ v`, checked with
  `ECDSA.tryRecover`, so malformed input fails instead of reverting). Anything else goes to
  leanSPHINCS.
- **ECDSA is optional at creation.** `createAccount(pk, ecdsaOwner, salt)` takes `address(0)` for
  none, and the address commits to both keys.
- **Either key has full access.** As in SimpleAccount, the ECDSA key can also act directly as an
  EOA (`execute`, `executeBatch`, and the owner-only functions).
- **`disableEcdsaOwner()`** can be called by the owner at any time: either key, through a
  UserOperation or directly.
  - Disabling is permanent.
  - A UserOperation the ECDSA key already signed fails validation once the key is disabled.

> **Security note.** "Either key gives complete access" includes the ECDSA key replacing the
> leanSPHINCS key or upgrading the account. Until the ECDSA key is disabled, the account is only as
> strong as ECDSA. Disabling it is what makes the account post-quantum.

## Variant 3: `LeanSphincsFrameAccount` (EIP-8141 forward compatible)

It is variant 1, unchanged on the ERC-4337 path, plus the pieces a frame-transaction sender needs.
The account and its address are the same on both paths.

- **VERIFY frame:** the frame calls the account from `ENTRY_POINT` (`0xaa`) with empty data, which
  lands in `receive()`. Solidity cannot emit the EIP-8141 instructions, so the account DELEGATECALLs
  a small stateless Yul helper for them, `src/frame/FrameOps.yul` (see "The frame helper" below);
  this is the same pattern as the EIP's `CanonicalPaymasterPay.yul`. The account:
  1. Walks the leading PROOF frames and looks for a claim
     `(verifier, storedPublicKey, TXPARAM(0x08))`, with a 7,804-byte proof frame (the leanSPHINCS
     encoding), from a verifier the account trusts:
     - the **enshrined `LEANSPHINCS_VERIFIER`**. Its address is still TBD in the spec, so the
       helper recognizes it by range: the EIP-1352 precompile range, outside the RIP range
       0x100–0x1ff. The spec puts protocol verifiers there, and nothing else in that range can make
       a claim hold: a PROOF frame to an empty account or to a precompile halts.
     - **`proofVerifier`**, the same `LeanSphincsProofVerifier` the 4337 path uses. Frame
       transactions therefore work from day one of 8141, before leanSPHINCS is enshrined.
  2. Calls `APPROVE` with the scope the frame's flags allow: `self_verify` 0x3, `only_verify` 0x2,
     or 0x1 to pay for another sender.
- **SENDER frames** act as the account. They can call any target, or the account itself:
  `execute`/`executeBatch` and the owner-only functions accept `msg.sender == address(this)`.
- **Deploy frame:** the factory also accepts `ENTRY_POINT` as caller. On that path it skips the
  "already deployed" EXTCODESIZE check, because the mempool rules let a deploy frame touch only
  `tx.sender`.
- **Key rule:** a key whose top 96 bits are zero is refused. The secp256k1 and P-256 protocol
  verifiers take a left-padded address as `key`, so this rule means their claims can never match.
  A random key hits it with probability 2^-96.

What a frame transaction looks like (EIP Example 4):

```
[PROOF  → LEANSPHINCS_VERIFIER, data = pk ‖ 0 ‖ signature(7740)]   (msg 0 = canonical sig hash)
[DEFAULT → factory.createAccount(pk, salt)]                            (first transaction only)
[VERIFY → sender, flags 3, empty data]
[SENDER → anything]
```

## Bunker mode: `SimpleBunkerModeAccount`

The plan's bunker route. It assumes quantum attackers first break public keys that have been
exposed for a while, before they can break one in the seconds between a signature's broadcast and
its inclusion. So no key may stay authorized once its public key is on chain.

- **Keys:** `keys[addr]` is 0 (never authorized), 1 (authorized) or 2 (retired, forever). Any number
  can be authorized. The factory's `createAccount(keys, salt)` usually gets two: the first rotating
  key and the **emergency key**, which is never used except to exit.
- **ERC-4337:** `userOp.signature = nextSigner (20) ‖ r ‖ s ‖ v`, signed (low s) over the EIP-712
  digest of `BunkerUserOperation(bytes32 userOpHash, address nextSigner)` in the account's domain
  (`bunkerDigest`). Validation requires `keys[signer] == 1`, `nextSigner != 0` and
  `keys[nextSigner] == 0`, then retires the signer and authorizes `nextSigner`.
  - The rotation happens **in validation**, so it sticks even if execution reverts.
  - The mapping refuses any key that has ever been authorized, so a wallet bug cannot bring an
    exposed key back.
  - The emergency key signs like any other key, from any ECDSA wallet. It is retired by that one use.
- **EIP-1271:** an ECDSA signature would expose the current key without retiring it, so
  `isValidSignature` ignores the signature and checks a registry the account writes through a
  validated operation: `addSignedHash(hash, validUntil)` and `revokeSignedHash(hash)`. Hashes expire
  at `validUntil` (inclusive); `type(uint256).max` means never. Each off-chain signature therefore
  costs one small operation first.
- **Execution and ownership:** `execute`/`executeBatch` accept the EntryPoint or the account itself.
  Owner-only functions (`rotateSigner`, the 1271 registry, `withdrawDepositTo`, UUPS
  `upgradeToAndCall`) require `msg.sender == address(this)`.

**Frame transactions.** A VERIFY frame runs as a STATICCALL, so the account cannot rotate there.
The rotation moves into a SENDER frame, and the VERIFY frame makes sure that frame cannot fail:

```
[PROOF   → secp256k1 verifier, data = signer ‖ 0 ‖ v ‖ r ‖ s]       (129 bytes)
[DEFAULT → factory.createAccount(keys, salt)]                        (first transaction only)
[VERIFY  → sender, flags 3]                       (or only_verify, then a paymaster's pay frame)
[SENDER  → sender.rotateSigner(signer, nextSigner)]   ≥ 60,000 execution gas, ≥ 100,000 state gas
[SENDER  → anything]
```

The VERIFY frame approves only if all of these hold:
- the claim `(verifier, signer, sig_hash)` holds, from `SECP256K1_VERIFIER` (recognized by address
  range and the 129-byte proof frame, since its address is TBD in the spec) or from
  `ecdsaVerifier`, an `EcdsaProofVerifier` contract with the protocol verifier's exact input and
  rules, so frame transactions work on day one of 8141;
- the first frame after it that can change state (later VERIFY frames are payer approvals, which
  cannot) is a SENDER frame to the account, with no value, outside any atomic batch, with enough
  gas, calling exactly `rotateSigner(signer, nextSigner)` with clean ABI words;
- that call will succeed: `keys[signer] == 1` and `keys[nextSigner] == 0`.

Nothing runs between the two frames, so once the transaction is valid, the signer is retired. The
canonical signature hash covers every non-proof frame, so the signer also commits to `nextSigner`.
The same key chain works across both paths: a 4337 operation, then a frame transaction, then 4337.

## leanSPHINCS: `SimpleSphincsAccount`

The plan's SPHINCS route, built on V3 (so frame transactions work the same way).

- **Signature types** (`userOp.signature = type ‖ signature`):
  - `0x00 ‖ leanSPHINCS signature (7,740 bytes)` over `userOpHash`, by the owner key: normal use.
  - `0x01 ‖ r ‖ s ‖ v` (low s) over `userOpHash`, by the **recovery key**: an emergency exit, for
    example from a hardware wallet that cannot sign leanSPHINCS yet. Validation **burns** the key
    (sets it to zero), even if execution reverts. The same operation can install a new one with
    `setRecoveryKey`.
  - Nothing else; there is no aggregator type.
- **Recovery key:** `createAccount(pk, recoveryKey, salt)`, zero for none. `setRecoveryKey` (owner)
  changes or removes it.
- **EIP-1271:** leanSPHINCS only, never ECDSA. `signature = 0x00 ‖ leanSPHINCS signature` over
  `replaySafeHash(hash)`, the EIP-712 digest of `SimpleSphincsAccountMessage(bytes32 hash)` in the
  account's domain, so a signature for one account never works for another account with the same key.
- **Frame transactions:** the VERIFY frame approves on a leanSPHINCS claim for the owner key, as V3.
  It also approves on an ECDSA claim for the recovery key, but only together with a following
  SENDER frame that calls `setRecoveryKey(k)` with `k` different from the used key (zero burns it),
  with the same checks as the bunker rotation frame. That is the frame-transaction form of the burn.
- `rotateOwnerKey`, the deposit helpers and UUPS upgrades work as in V1.

## 7702 sweeper: `Sweeper7702`

Wallet side: `js/` (`@ethlabs/pq-sweeper`, viem) reads holdings, sends the sweep (type 4 on first
use) and runs rotating-EOA bunker mode. See `js/README.md`.

An EOA delegates to it with EIP-7702 and sends a transaction **to its own address**. No bundler,
relayer or smart account is needed, and the public mempool carries it like any other transaction.

- `execute(calls)`, `sweep(spec)` and `executeAndSweep(calls, spec)`, each only for
  `msg.sender == address(this)`, i.e. the EOA itself.
- `spec` lists the recipient, whether to send the ETH balance, the ERC-20s (full balance each, via
  SafeERC20 so USDT-style tokens work), ERC-721 ids (`transferFrom`, so a not-yet-deployed account
  can receive them) and ERC-1155 ids (full balance each, one batch per token).
- All or nothing: any failed call or transfer reverts the whole transaction.
- No storage at all (a test scans the bytecode), so it cannot collide with the EOA's other
  delegations. It keeps accepting safe NFT transfers and ETH while delegated.

Two uses:
- **Moving into a PQ account:** one type-4 transaction (authorize the delegation + `sweep`) moves
  everything from an existing EOA to a `SimpleSphincsAccount`, a `SimpleBunkerModeAccount` or any
  counterfactual address.
- **Bunker mode with rotating EOAs:** each action comes from a fresh EOA, as one type-4 transaction
  that authorizes the delegation and calls `executeAndSweep(action, everything → next fresh EOA)`.
  The key that signed is then left holding nothing. The address changes every time.

Limits the wallet has to handle:
- **ETH dust.** Gas is prepaid and the unused part is refunded to the sender after execution, so
  the refund stays behind. A tight gas limit keeps it small.
- **The asset list** comes from the wallet (an indexer); the contract cannot discover holdings.
- **Address-bound positions** (Aave debt, LP positions held by address, ENS records, allowlists)
  cannot be swept. They need their own migration call in `calls`, where the protocol has one.
- Signing the 7702 authorization and the transaction reveals the EOA's public key, which is fine
  only because the EOA is emptied in the same transaction.

Gas (`script/sweeper-gas.sh`, anvil receipts, the same holdings each time: 2 ERC-20s, 2 ERC-721s,
2 ERC-1155 ids and ETH, to a recipient that already holds each asset):

| | gasUsed |
|---|---:|
| One transaction per asset (6 transactions) | 204,228 |
| **Sweep, one type-4 transaction** (delegate + sweep) | **137,043** |
| Sweep, EOA already delegated | 122,303 |
| Rotating-EOA step: delegate + one token payment + sweep all to a fresh EOA | 256,367 |

The rotating step costs more mainly because the fresh EOA has never held these assets: every
balance it receives is a new storage slot (about 20K each).

## The frame helper and how frames are tested

`src/frame/FrameOps.yul` is the only code that uses EIP-8141 instructions. It is stateless, refuses
direct calls, and has three operations, which `src/frame/FrameOps.sol` wraps for the accounts:
- `findClaim(contractVerifier, key, dataLength)`: whether a leading proof frame proves
  `(verifier, key, TXPARAM(0x08))` with that data length, from `contractVerifier` or the protocol
  range. The data length pins the scheme: 129 bytes for secp256k1, 7,804 for leanSPHINCS.
- `nextAction()`: the first frame after the current one that is not a VERIFY frame, with its mode,
  target, atomic-batch flag, value, gas limits and data (`FRAMEDATACOPY`).
- `approve()`: `APPROVE` with the scope the current frame allows.

**Testing without an 8141 client.** `test/frame/emulate.py` derives an emulator build of the helper:
- It replaces only the five primitive functions (`TXPARAM`, `FRAMEPARAM`, `FRAMEDATACOPY`,
  `HASCLAIM`, `APPROVE`) with calls to `test/frame/FrameEmulator.sol`. Everything else is byte for
  byte, and the script fails if the primitives section changes.
- `FrameTxSim` executes frame lists the way the spec's Behavior section does:
  - PROOF frames are verified first. A contract verifier is called; the enshrined leanSPHINCS and
    secp256k1 verifiers are evaluated natively (the secp256k1 one is a transcription of the spec's
    `secp256k1_verifier`).
  - DEFAULT and VERIFY frames are called from 0xaa, and SENDER frames from the sender.
  - APPROVE rules are enforced, and the transaction is invalid without a payer.
  - Frame values, gas limits, flags and data are reported through `FRAMEPARAM`/`FRAMEDATACOPY`.
    Gas limits are not enforced in execution; the accounts' own checks of them are what is tested.
- The canonical signature hash (an RLP of the elided transaction) is replaced by a stand-in hash.
  The accounts only see it through `TXPARAM(0x08)`.
- Separately, tests check that the **real** helper contains the five instructions and no state or
  call opcodes, that it halts outside a frame transaction, and that `EcdsaProofVerifier` uses no
  opcode the pure context forbids and agrees with the spec's `secp256k1_verifier` on edge cases.

## Statelessness

leanSPHINCS is stateless: the signer keeps no counter or used-leaf index. Signing is deterministic
(`R = PRF_msg(SK.prf, PK.seed, M)`), so one key can sign from several devices or a restored backup
with no coordination. There is no catastrophic "reused one-time key" failure as with XMSS/LMS. On
chain, the accounts keep no signature state at all, just the 32-byte key.

The limit is statistical. Each distinct message reuses one of the key's few-time FORS instances,
and security degrades slowly past 2^30 signatures per key. Nothing on chain counts. A wallet that
signs a lot should rotate (`rotateOwnerKey`) well before that.

## Gas

Every number below comes from these scripts:
- `script/gas-report.sh`: real transactions on anvil, so receipt `gasUsed` includes intrinsic
  gas and the calldata floor. `validateUserOp` is the account's call, from a callTracer trace.
  Hardfork Bpo1, so the EIP-7623 calldata floor applies.
- `script/verify-frame-gas.sh`: a VERIFY-frame trace.
- `script/frame-tx-gas.py`: the EIP-8141 gas formulas.

### Verification alone

| | execution gas |
|---|---|
| `LeanSphincsProofVerifier` (used by every leanSPHINCS account and PROOF frames) | **98,624** |
| `LeanSphincsVerifier.verify()` (ABI view helper) | 111,188 |
| EIP-8141 enshrined `LEANSPHINCS_VERIFIER` (spec constant) | 13,200 |

### ERC-4337, one UserOperation per `handleOps` (anvil receipts)

| Account | deploy + transfer | transfer | `validateUserOp` | calldata |
|---|---:|---:|---:|---:|
| V1 single-key | 480,504 | **339,190** | 123,664 | 8,452 B |
| V2 dual-key, leanSPHINCS signature | 504,895 | **339,340** | 123,892 | 8,452 B |
| V2 dual-key, ECDSA signature | 280,593 | **93,847** | 23,348 | 804 B |
| V3 frame-ready (4337 path) | 480,708 | **339,340** | 123,692 | 8,452 B |
| **Bunker mode** (rotating ECDSA) | 308,070 | **121,927** | 51,254 | 804 B |
| **`SimpleSphincsAccount`**, type 0x00 | 505,278 | **339,130** | 123,929 | 8,452 B |
| `SimpleSphincsAccount`, recovery-key exit (type 0x01) | | 93,095 | 27,428 | 804 B |
| ECDSA `SimpleAccount` (baseline) | 256,321 | **93,392** | 23,100 | 804 B |

How to read this:
- A leanSPHINCS transfer costs about **3.6× an ECDSA one**.
  - It is **bound by the calldata floor**: 8.45 KB × 40 gas ≈ 338K.
  - The roughly 100K of verification is effectively free under that floor: execution, about 270K,
    stays below it.
  - So shrinking calldata is what would lower the cost, not optimizing the verifier.
- `validateUserOp` breaks down as 98.6K of verification plus about 25K: a cold call to the
  verifier, the calldata copy, the account's SLOAD, and the prefund that every account pays.
- Variant 2's extra code adds about 230 gas to `validateUserOp`.
- An ECDSA-signed operation on variant 2 costs within 0.5% of plain SimpleAccount.
- **Bunker mode costs about 28.5K more than plain ECDSA per operation**, almost all of it the
  rotation's storage: reading both key slots (4.2K cold), a brand-new slot for `nextSigner` (20K) and retiring the
  signer (2.9K), plus an event. It is about 2.8× cheaper than leanSPHINCS. Under EIP-8037 the new
  slot becomes state gas, so this gap grows with state pricing. A single overwritten
  `currentSigner` slot would save about 22K, at the cost of the on-chain no-reuse guarantee.
- `SimpleSphincsAccount` costs the same as V1-V3 (the type byte adds 64 bytes of floor gas at most).
  Its recovery exit costs about as much as plain ECDSA.
- Deploying costs about 141K over a transfer, compared with 163K for ECDSA SimpleAccount. The
  first UserOperation's floor-bound calldata absorbs part of the proxy deployment. V2 deploys cost
  24K more because they store the ECDSA owner: both V2 rows create the account with an ECDSA key.

### EIP-8141 frame transactions (estimates from the spec's formulas)

The account side of the VERIFY frame, from `script/verify-frame-gas.sh` with the emulator's own
code and calls removed (each emulator call stands in for one 2-3 gas opcode):

| Account | VERIFY frame | validation prefix, protocol verifier | validation prefix, contract verifier |
|---|---:|---:|---:|
| V3 / `SimpleSphincsAccount` (leanSPHINCS claim) | about 12.3K | about 25.6K (public mempool OK) | about 113.6K (**over** the 100K `MAX_VERIFY_GAS`) |
| `SimpleBunkerModeAccount` (secp256k1 claim + rotation-frame checks) | about 19K | about 22K | about 25K |

The VERIFY frame went from 10.6K to 12.3K for V3 when the helper became a shared, generic one
(two helper calls instead of one). The bunker frame also reads the two key slots and checks the
rotation frame. Its rotation frame then runs the same two storage writes as on the 4337 path.

For a leanSPHINCS plain ETH transfer `[proof, self_verify, user_op]`:

| | enshrined verifier | contract verifier (before enshrinement) |
|---|---:|---:|
| intrinsic (proof data priced as non-zero: 124,480) | 143,905 | 143,905 |
| frame execution (proof + verify + transfer) | 28,200 | 116,224 |
| standard total | 172,105 | 260,129 |
| calldata floor (EIP-7976: 64 gas/byte) | 518,881 | 518,881 |
| **gas_used** | **518,881** | **518,881** |
| validation prefix vs `MAX_VERIFY_GAS` (100,000) | 25,600, public mempool OK | 113,624, **over**: private mempool / direct to builder |

How to read this:
- Frame transactions are floor-bound too.
- Under the same EIP-7976 pricing, a 4337 `handleOps` with one leanSPHINCS UserOperation would
  cost 561,928. So frames are about 8% cheaper, and they skip the bundler.
- Before enshrinement, the leanSPHINCS contract-verifier path is valid but exceeds the
  public-mempool verification cap. The bunker account fits the cap with either verifier, so it can
  use the public mempool from day one of 8141.

## Open design choices

New accounts:

1. **What a bunker key signs.** An EIP-712 `BunkerUserOperation(userOpHash, nextSigner)` digest in
   the account's domain, so hardware wallets can display it as typed data. Signing the raw
   `userOpHash` cannot work, because it does not cover `nextSigner`. The plan leaves this open.
2. **The rotation frame's gas floors** (`ROTATION_EXECUTION_GAS` 60,000, `ROTATION_STATE_GAS`
   100,000; `RECOVERY_EXECUTION_GAS` 40,000) are constants with margin. If EIP-8037's final
   state-gas price for a new slot exceeded 100,000, a rotation frame could run out of gas after the
   signature is revealed; the floor would need raising before 8141 ships. Unused gas is refunded.
3. **Storage per rotation (bunker).** The `keys` mapping writes a new slot per operation, the
   plan's choice. The alternative is a single `currentSigner` slot (cheaper, no on-chain no-reuse).
4. **EIP-1271 for bunker mode** needs an on-chain registration per signature. Registered hashes
   expire or can be revoked.
5. **Recovery-key burn (`SimpleSphincsAccount`)** is enforced on chain in both paths; the plan left
   it to wallet policy.
6. **Upgrade function name.** The accounts keep OpenZeppelin's UUPS `upgradeToAndCall` (with its
   `proxiableUUID` check) where the plan names `setImplementation()`. Both are callable only by the
   account itself.
7. **Protocol verifiers by address range.** All frame paths trust any verifier in the EIP-1352 range
   outside the RIP range, narrowed by the proof frame's data length. See also 1 below.

Variants 1-3:

1. **Trusting the enshrined verifier by address range (variant 3).** This is what makes the account
   work with no upgrade once `LEANSPHINCS_VERIFIER` gets an address.
   - The cost: the account also trusts any *future* protocol verifier another EIP adds, as long as
     it takes a 32-byte key.
   - Such a verifier could only hurt the account if it accepted a proof for a key equal to this
     account's leanSPHINCS public key without its secret key.
   - The alternative is an owner-settable verifier slot. That is safer against unknown future
     verifiers, but it needs one transaction once the address is assigned.
2. **The pre-enshrinement contract verifier (variant 3)** is pinned in the implementation
   (immutable) and trusted forever. Removing it later means an upgrade.
3. **ECDSA key semantics (variant 2).**
   - Disabling is permanent and cannot be undone without an upgrade. A "re-enable" or "replace
     ECDSA key" function would be easy to add.
   - The ECDSA key keeps full powers until disabled, including rotating the PQ key.
   - A stricter variant would let ECDSA execute but not rotate or upgrade.
4. **Key choice by signature length (variant 2):** 65 bytes means ECDSA, anything else means
   leanSPHINCS. This is simple and unambiguous, but it rules out other ECDSA encodings (64-byte
   EIP-2098).
5. **One shared verifier contract.** It is immutable per implementation, and changing it requires
   a UUPS upgrade.
6. **`rotateOwnerKey`** is an addition over SimpleAccount. Key rotation is otherwise only possible
   by upgrading.
7. **Calldata dominates gas.**
   - Options outside this repository: signature aggregation (EIP-8141 "Aggregation"), a
     compressed signature format, or L2 calldata pricing.
   - The verifier could also get faster. The ABI path is about 12K slower than the fixed-layout
     path for optimizer reasons. But as shown above, that does not change the receipt cost.

## Layout and commands

```
src/LeanSphincsVerifier.sol            verifier core + LeanSphincsProofVerifier + LeanSphincsVerifier
src/LeanSphincsSimpleAccount.sol       variant 1   (+ Factory)
src/LeanSphincsDualKeyAccount.sol      variant 2   (+ Factory)
src/LeanSphincsFrameAccount.sol        variant 3   (+ Factory)
src/SimpleBunkerModeAccount.sol        bunker mode (+ Factory)
src/SimpleSphincsAccount.sol           leanSPHINCS account per the plan (+ Factory)
src/EcdsaProofVerifier.sol             secp256k1 PROOF-frame contract verifier
src/Sweeper7702.sol                    EIP-7702 batch-and-sweep delegation target
js/                                    TypeScript (viem) wallet library for the sweeper and rotating EOAs
src/frame/FrameOps.yul, FrameOps.sol   EIP-8141 instruction helper (real opcodes) and its Solidity side
signers/leansphincs-ethlib/            Python reference signer, EthLib vectors, fixture generator
test/                                  Forge tests (78); test/frame/ holds the 8141 emulator
script/                                gas-report.sh, verify-frame-gas.sh, frame-tx-gas.py, sweeper-gas.sh
```

Requirements: Foundry with solc 0.8.33, plus Python 3 with `pycryptodome`.

```sh
git submodule update --init
forge test                           # 78 tests; signing goes through the Python signer (cached under cache/)
python3 signers/leansphincs-ethlib/test_vectors.py
python3 test/frame/emulate.py        # after any change to the Yul helper
./script/gas-report.sh && ./script/verify-frame-gas.sh && python3 script/frame-tx-gas.py && ./script/sweeper-gas.sh
```
