import { type Address, type Chain, type HDAccount, type PublicClient, type Transport, createWalletClient, encodeAbiParameters, keccak256 } from "viem"
import { mnemonicToAccount } from "viem/accounts"
import { type Candidates, readHoldings } from "./holdings.ts"
import { type Call, type SendSweepResult, sendSweep } from "./sweep.ts"

/**
 * Bunker-mode derivation path, as converged on in the ERC-4337 PQ Path group (draft: pending hardware
 * wallet input): `m/44'/60'/9999'/<chain>'/<account>'/<index>'`, every segment hardened, so a leaked
 * key or extended public key below the namespace reveals no sibling. Never export an extended public
 * key at or above `m/44'/60'/9999'`.
 *
 * `<chain>` is the chain id when it is below 2^31, otherwise a 31-bit hash of it (hardened segments
 * hold values below 2^31). Index 0 is reserved for an emergency key; rotating keys start at 1.
 */
export function bunkerPath(chainId: number | bigint, accountId: number, index: number): `m/44'/60'/${string}` {
  if (!Number.isInteger(accountId) || accountId < 0 || accountId >= 2 ** 31) throw new Error("accountId out of range")
  if (!Number.isInteger(index) || index < 0 || index >= 2 ** 31) throw new Error("index out of range")
  return `m/44'/60'/9999'/${chainSegment(chainId)}'/${accountId}'/${index}'`
}

export function chainSegment(chainId: number | bigint): number {
  const id = BigInt(chainId)
  if (id < 0n) throw new Error("negative chain id")
  if (id < 2n ** 31n) return Number(id)
  return Number(BigInt(keccak256(encodeAbiParameters([{ type: "uint256" }], [id]))) % 2n ** 31n)
}

export interface RotatingEoaOptions {
  mnemonic: string
  chainId: number | bigint
  /** Which rotating-EOA wallet on this seed (default 0). */
  accountId?: number
}

/** The rotating EOA at `index` (1, 2, ...). */
export function rotatingAccount(o: RotatingEoaOptions, index: number): HDAccount {
  return mnemonicToAccount(o.mnemonic, { path: bunkerPath(o.chainId, o.accountId ?? 0, index) })
}

/**
 * The current rotating EOA: the first index from `from` (default 1) whose address has never sent a
 * transaction (nonce 0). Every used EOA sent exactly one, which emptied it, so everything sits at
 * the first unused index. Scans at most `max` indices.
 */
export async function findCurrentIndex(client: PublicClient, o: RotatingEoaOptions, from = 1, max = 10_000): Promise<number> {
  for (let i = from; i < from + max; i++) {
    const nonce = await client.getTransactionCount({ address: rotatingAccount(o, i).address })
    if (nonce === 0) return i
  }
  throw new Error(`no unused rotating EOA in ${max} indices from ${from}`)
}

export interface RotateParameters extends RotatingEoaOptions {
  publicClient: PublicClient
  transport: Transport
  chain: Chain
  sweeper: Address
  /** The action: calls the current EOA makes before handing everything to the next one. */
  calls: Call[]
  /** Assets the EOA may hold (from an indexer); only those it holds are swept. */
  candidates: Candidates
  gasMarginPercent?: number
}

export interface RotateResult extends SendSweepResult {
  index: number
  from: Address
  next: Address
  nextIndex: number
}

/**
 * One bunker-mode step with rotating EOAs: the current EOA (never used before) delegates to
 * Sweeper7702 and, in the same type-4 transaction, runs `calls` and sweeps everything it holds to
 * the next unused EOA. Afterwards the EOA whose key was revealed holds only the gas refund.
 */
export async function rotate(p: RotateParameters): Promise<RotateResult> {
  const index = await findCurrentIndex(p.publicClient, p)
  const nextIndex = await findCurrentIndex(p.publicClient, p, index + 1)
  const current = rotatingAccount(p, index)
  const next = rotatingAccount(p, nextIndex).address
  const { holdings, unreadable } = await readHoldings(p.publicClient, current.address, p.candidates)
  if (unreadable.length) throw new Error(`unreadable tokens, sweep would be incomplete: ${unreadable.join(", ")}`)
  const wallet = createWalletClient({ account: current, chain: p.chain, transport: p.transport })
  const res = await sendSweep({
    wallet, publicClient: p.publicClient, sweeper: p.sweeper, calls: p.calls, to: next, holdings,
    gasMarginPercent: p.gasMarginPercent,
  })
  return { ...res, index, from: current.address, next, nextIndex }
}
