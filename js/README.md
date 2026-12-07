# @ethlabs/pq-sweeper

A TypeScript ([viem](https://viem.sh)) wallet library for `Sweeper7702` (`../src/Sweeper7702.sol`).
It covers two flows:

- **Moving an EOA into a PQ account.** Everything the EOA holds goes to a `SimpleSphincsAccount`,
  a `SimpleBunkerModeAccount` or any other address, in one transaction.
- **Bunker mode with rotating EOAs.** Every action is sent by a fresh EOA, which hands everything to
  the next fresh EOA in the same transaction.

In both flows the EOA sends an ordinary transaction to its own address: they need no bundler or
relayer.

It also has a viem smart account for `SimpleSphincsAccount` (`../src/SimpleSphincsAccount.sol`),
with a leanSPHINCS signer. That account does send its UserOperations through a bundler: see
[below](#a-smart-account-for-simplesphincsaccount).

```sh
npm install
npm test        # needs anvil on PATH (or in ~/.foundry/bin) and `forge build` run in the repository root
npm run build   # to dist/
```

## Moving into a PQ account

```ts
import { createPublicClient, createWalletClient, http } from "viem"
import { mainnet } from "viem/chains"
import { readHoldings, sendSweep } from "@ethlabs/pq-sweeper"

const publicClient = createPublicClient({ chain: mainnet, transport: http() })
const wallet = createWalletClient({ account, chain: mainnet, transport: http() })

// candidates come from your indexer; readHoldings keeps only what the EOA holds right now
const { holdings, unreadable } = await readHoldings(publicClient, account.address, {
  erc20s: [USDC, WETH],
  erc721s: [{ token: ENS_REGISTRAR, ids: [tokenId] }],
  erc1155s: [{ token: SOME_1155, ids: [1n, 2n] }],
})

const { hash, delegated, dust } = await sendSweep({
  wallet, publicClient, sweeper: SWEEPER_7702, to: pqAccountAddress, holdings,
})
```

- If the EOA is not yet delegated to the sweeper, `sendSweep` signs the EIP-7702 authorization
  (`executor: "self"`) and sends a type-4 transaction. Otherwise it sends a plain one.
- It estimates gas first, and throws without sending if any call or transfer would revert. A sweep
  is all or nothing.
- `to` can be a counterfactual account address. Nothing has to be deployed there yet.
- Pass `calls` to run calls before the sweep, for example to close a position. Leave out
  `to`/`holdings` to only run `calls`.

## Bunker mode with rotating EOAs

```ts
import { rotate, findCurrentIndex, rotatingAccount } from "@ethlabs/pq-sweeper"

const opts = { mnemonic, chainId: 1, accountId: 0 }
// fund the first EOA once
const first = rotatingAccount(opts, await findCurrentIndex(publicClient, opts)).address

// each action: the current EOA runs `calls` and sweeps everything to the next unused EOA
const res = await rotate({
  ...opts, publicClient, transport: http(), chain: mainnet, sweeper: SWEEPER_7702,
  calls: [{ target: USDC, data: transferCalldata }],
  candidates: { erc20s: [USDC, WETH] },
})
// res.from (now empty), res.next (now holds everything), res.index, res.nextIndex
```

- **Keys** are derived at `m/44'/60'/9999'/<chain>'/<account>'/<index>'` (`bunkerPath`), with every
  segment hardened. This is the path the ERC-4337 PQ Path group converged on, still a draft until
  the hardware wallet teams weigh in.
  - `<chain>` is the chain ID when it is below 2^31. Larger IDs are hashed to 31 bits.
  - Index 0 is reserved for an emergency key, so rotating EOAs start at 1.
  - Never export an extended public key at or above `m/44'/60'/9999'`.
- **The current EOA** is the first index whose address has never sent a transaction (nonce 0). Every
  used EOA sent exactly one, so an index with any history is skipped, as Yoav's plan asks.
- `rotate` throws if a candidate token cannot be read, rather than leave it behind in an EOA whose
  key is about to be revealed.

## Limits

- **ETH dust.** Gas is prepaid and the unused part is refunded to the sender after execution, so the
  refund stays in the old EOA. Part of it is unavoidable: execution needs gas that storage-clearing
  refunds and the 7702 authorization refund later return. In the test sweep that was about 65K gas
  worth, against 245K used. `gasMarginPercent` (default 10) adds to it; keep a margin anyway,
  because an out-of-gas sweep in bunker mode would reveal the key and move nothing.
- **The asset list** comes from the wallet. The contract cannot discover holdings.
- **Address-bound positions** (Aave debt, LP positions held by address, ENS records, allowlists)
  cannot be swept. Unwind them in `calls` where the protocol allows it.
- **Off-chain signatures** made by a rotating EOA (permits, logins) also reveal its key. Bunker
  wallets should not sign them.

## A smart account for `SimpleSphincsAccount`

`toSimpleSphincsAccount` is a viem smart account for `SimpleSphincsAccount` on EntryPoint v0.9. It
signs with the leanSPHINCS owner key, and viem's bundler client sends its UserOperations.

```ts
import { createPublicClient, http, parseEther } from "viem"
import { createBundlerClient } from "viem/account-abstraction"
import { leanSphincsOwner, toSimpleSphincsAccount } from "@ethlabs/pq-sweeper"

const client = createPublicClient({ chain, transport: http() })
const account = await toSimpleSphincsAccount({
  client, owner: leanSphincsOwner(seed), factory: SIMPLE_SPHINCS_ACCOUNT_FACTORY,
})
const bundler = createBundlerClient({ account, client, transport: http(BUNDLER_URL) })

// the first UserOperation also deploys the account, at account.address
const hash = await bundler.sendUserOperation({ calls: [{ to, value: parseEther("0.1") }] })

// EIP-1271, once the account is deployed
const signature = await account.signMessage({ message: "hello" })
```

- **Address.** `account.address` is the factory's `getAddress(publicKey, recoveryKey, salt)`. Pass
  `recoveryKey` (default: none) and `salt` (default 0) as the account is created with them. The
  address commits to the first owner key, so after `rotateOwnerKey` pass the new owner and
  `address`.
- **Calls** go through `execute`, or `executeBatch` when there are several. Owner-only functions
  (`rotateOwnerKey`, `setRecoveryKey`, `withdrawDepositTo`) are calls to `account.address`;
  `account.abi` has them.
- **Signatures** are `0x00 ‖ leanSPHINCS signature` (7,741 bytes): over the EntryPoint's hash for
  a UserOperation, and over `replaySafeHash(hash)` for `signMessage` and `signTypedData`
  (EIP-1271).
- **The owner** is `{ publicKey, sign }`. `leanSphincsOwner(seed)` makes one from a 32-byte seed
  with the signer in `src/leansphincs.ts`, also exported as `leanSphincs` (`keyGen`, `sign`,
  `signer`, `verify`).
  - The signer is a TypeScript port of EthLib f0e41b61. It passes all 35 vectors in
    `../signers/leansphincs-ethlib/vectors`, and the tests verify its signatures on chain.
  - `leanSphincsOwner` builds the key's top tree once, about 1.6 s in Node. Each signature then
    takes about 1.5 s, on the calling thread, and is verified before it is returned.
    (`leanSphincs.sign` rebuilds the top tree for every signature: about 3.2 s.) A wallet that
    signs in a worker passes its own owner.
- **Verification gas.** viem asks the account for its gas limits before it asks the bundler, and
  uses the account's `verificationGasLimit` instead of the bundler's estimate. So every
  UserOperation carries the limit the account sets, unless you pass a higher
  `verificationGasLimit` to `sendUserOperation`. viem's standalone `estimateUserOperationGas`
  does not apply it: it returns the bundler's estimate.

  The account sets `VERIFICATION_GAS_FLOOR`, 250,000, or `DEPLOY_VERIFICATION_GAS_FLOOR`,
  450,000, when the UserOperation deploys the account, plus 2 gas per byte of callData. It stops
  at 499,999: ERC-7562 wants the limit lower than its `MAX_VERIFICATION_GAS` of 500,000 (LIM-060).

  The least `verificationGasLimit` that `handleOps` accepts for a signed UserOperation, on anvil,
  with viem's nonce (a new nonce key for every operation), next to the limit the account sets. It
  varies by a few gas with the signature.

  | | needed | set |
  |---|---:|---:|
  | Later operation: an ETH transfer, the EntryPoint deposit covers the prefund | 149,275 | 250,264 |
  | Later operation: an ETH transfer, the account tops up a deposit of zero | 175,135 | 250,264 |
  | The same, with 24 KB of callData | 195,241 | 299,416 |
  | The same, with 48 KB of callData | 219,961 | 348,568 |
  | The same, with 96 KB of callData | 283,215 | 446,872 |
  | First operation (deploys the account): an ETH transfer | 306,474 | 450,264 |
  | First operation, with a recovery key | 326,372 | 450,264 |
  | First operation, recovery key, 30-call batch (7.7 KB of callData) | 332,119 | 465,496 |
  | First operation, recovery key, 48 KB of callData | 371,250 | 499,999 |

  - The bundler's estimate would be too low anyway. A bundler estimates with the stub signature,
    which the verifier rejects at its first WOTS+C digit-sum check, about 51,500 gas before it
    accepts a real one. For the second row it measures 123,605, or 160,686 with 30% added.
  - A new nonce key costs 17,100 of this. Topping up the deposit costs 8,760, and 17,100 more
    when the deposit starts at zero. The first-operation rows include all three. callData costs
    about 1 gas per byte: 0.8 up to 24 KB, 1.3 from 48 KB to 96 KB.
  - Unused verification gas is not charged; it only raises the prefund.

Limits:

- **Not audited**, like the contracts. There are no deployments yet: `factory` is one you deployed,
  for the canonical EntryPoint v0.9 or for the one you pass as `entryPoint`.
- **A seed, not a phrase.** `leanSphincsOwner` takes the raw seed, which is the whole secret key.
  Nothing derives it from a mnemonic (`bunkerPath` is for ECDSA keys), and nothing counts
  signatures: a key is rated for 2^30.
- **Signatures before deployment do not verify.** viem wraps them as ERC-6492, but the factory
  only deploys for the EntryPoint's SenderCreator, so a verifier cannot deploy the account first.
- **Over ERC-7562's size limit.** A UserOperation from this account is about 8,400 bytes, packed
  and ABI-encoded: 8,352 for an ETH transfer and 8,480 when it also deploys the account, 7,741
  of them the signature. ERC-7562's `MAX_USEROP_SIZE` is 8,192 (LIM-010), so a bundler or mempool
  that enforces it will refuse the UserOperation.
- **No bundler has run it.** The tests bundle each UserOperation themselves, with `handleOps`.
  Where they send through viem's bundler client, a test transport stands in for the bundler.
- **The recovery-key exit** (type `0x01`) and frame transactions are not covered.

Not covered here: UserOperation builders and signers for `SimpleBunkerModeAccount`.
