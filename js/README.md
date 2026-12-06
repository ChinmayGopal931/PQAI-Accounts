# @ethlabs/pq-sweeper

A TypeScript ([viem](https://viem.sh)) wallet library for `Sweeper7702` (`../src/Sweeper7702.sol`).
It covers two flows:

- **Moving an EOA into a PQ account.** Everything the EOA holds goes to a `SimpleSphincsAccount`,
  a `SimpleBunkerModeAccount` or any other address, in one transaction.
- **Bunker mode with rotating EOAs.** Every action is sent by a fresh EOA, which hands everything to
  the next fresh EOA in the same transaction.

The EOA sends an ordinary transaction to its own address. There is no bundler or relayer.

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

Not covered here: UserOperation builders and signers for `SimpleSphincsAccount` and
`SimpleBunkerModeAccount`, and a leanSPHINCS signer.
