# @ethlabs/pq-sweeper

A TypeScript ([viem](https://viem.sh)) wallet library for `Sweeper7702` (`../src/Sweeper7702.sol`).
It covers two flows:

- **Moving an EOA into a PQ account.** Everything the EOA holds goes to a `SimpleSphincsAccount`,
  a `SimpleBunkerModeAccount` or any other address, in one transaction.
- **Bunker mode with rotating EOAs.** Every action is sent by a fresh EOA, which hands everything to
  the next fresh EOA in the same transaction.

The EOA sends an ordinary transaction to its own address. There is no bundler or relayer.

It also has a viem smart account for `SimpleSphincsAccount` (`../src/SimpleSphincsAccount.sol`),
with a leanSPHINCS signer: see [below](#a-smart-account-for-simplesphincsaccount).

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
  (`rotateOwnerKey`, `setRecoveryKey`) are calls to `account.address`; `account.abi` has them.
- **Signatures** are `0x00 ‖ leanSPHINCS signature` (7,741 bytes): over the EntryPoint's hash for
  a UserOperation, and over `replaySafeHash(hash)` for `signMessage` and `signTypedData`
  (EIP-1271).
- **The owner** is `{ publicKey, sign }`. `leanSphincsOwner(seed)` makes one from a 32-byte seed
  with the signer in `src/leansphincs.ts`, also exported as `leanSphincs` (`keyGen`, `sign`,
  `verify`).
  - The signer is a TypeScript port of EthLib f0e41b61. It passes all 35 vectors in
    `../signers/leansphincs-ethlib/vectors`, and the tests verify its signatures on chain.
  - A signature is several hundred thousand Keccak calls: about 3 s in Node, on the calling
    thread. A wallet that signs in a worker passes its own owner.
- **Verification gas.** The verifier rejects a stub signature at its first WOTS+C digit-sum check,
  about 51,500 gas before it accepts a real one, and a bundler estimates with the stub. The least
  `verificationGasLimit` that `handleOps` accepts, on anvil, for one ETH transfer:

  | | stub signature | real signature |
  |---|---:|---:|
  | Later operation, paid from the account's EntryPoint deposit | 80,645 | **132,174** |
  | Later operation, the account tops up its deposit | 89,405 | **140,934** |
  | First operation (deploys the account) | 254,943 | **306,471** |
  | First operation, with a recovery key | 274,843 | **326,376** |
  | First operation, recovery key, 30-call batch (7.7 KB of callData) | 280,591 | **332,118** |

  - With 30% added to the stub estimate, a later operation is still about 25,000 short. A first
    operation needs about 20% added.
  - So the account sets `verificationGasLimit` in viem's `userOperation.estimateGas` hook, as
    viem's Coinbase account does for WebAuthn owners: `DEPLOY_VERIFICATION_GAS_FLOOR`, 450,000,
    when the UserOperation deploys the account, and `VERIFICATION_GAS_FLOOR`, 200,000, after it.
    Each is 35-42% above its rows, and both are below ERC-7562's `MAX_VERIFICATION_GAS` of
    500,000. A higher limit passed to `sendUserOperation` is kept.
  - Unused verification gas is not charged; it only raises the prefund. Keeping the limit near the
    gas used keeps the prefund small, and passes bundlers that refuse a UserOperation using too
    little of its verification gas.

Limits:

- **Not audited**, like the contracts. There are no deployments yet: `factory` is one you deployed,
  for the canonical EntryPoint v0.9 or for the one you pass as `entryPoint`.
- **A seed, not a phrase.** `leanSphincsOwner` takes the raw seed, which is the whole secret key.
  Nothing derives it from a mnemonic (`bunkerPath` is for ECDSA keys), and nothing counts
  signatures: a key is rated for 2^30.
- **Signatures before deployment do not verify.** viem wraps them as ERC-6492, but the factory
  only deploys for the EntryPoint's SenderCreator, so a verifier cannot deploy the account first.
- **No bundler has run it.** The tests bundle each UserOperation themselves, with `handleOps`.
- **The recovery-key exit** (type `0x01`) and frame transactions are not covered.

Not covered here: UserOperation builders and signers for `SimpleBunkerModeAccount`.
