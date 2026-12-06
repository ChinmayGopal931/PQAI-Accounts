import {
  type Account, type Address, type Chain, type Hex, type PublicClient, type TransactionReceipt, type Transport,
  type WalletClient, concat, encodeFunctionData, getAddress,
} from "viem"
import { sweeper7702Abi } from "./abi.ts"
import type { Holdings } from "./holdings.ts"

/** A call the EOA makes before the sweep (the "action" of a rotating-EOA step). */
export interface Call {
  target: Address
  value?: bigint
  data?: Hex
}

export type SweeperClient = WalletClient<Transport, Chain, Account>

/** The `Sweep` struct of Sweeper7702. */
export function sweepStruct(to: Address, h: Holdings) {
  return {
    to,
    eth: h.eth,
    erc20s: h.erc20s,
    erc721s: h.erc721s.map((x) => ({ token: x.token, ids: x.ids })),
    erc1155s: h.erc1155s.map((x) => ({ token: x.token, ids: x.ids })),
  }
}

const callStructs = (calls: Call[]) => calls.map((c) => ({ target: c.target, value: c.value ?? 0n, data: c.data ?? "0x" }))

/** Calldata for the EOA's transaction to itself: `sweep`, `execute`, or `executeAndSweep`. */
export function encodeSweeperCall(opts: { calls?: Call[]; to?: Address; holdings?: Holdings }): Hex {
  const calls = opts.calls ?? []
  if (opts.to && opts.holdings) {
    return calls.length
      ? encodeFunctionData({ abi: sweeper7702Abi, functionName: "executeAndSweep", args: [callStructs(calls), sweepStruct(opts.to, opts.holdings)] })
      : encodeFunctionData({ abi: sweeper7702Abi, functionName: "sweep", args: [sweepStruct(opts.to, opts.holdings)] })
  }
  if (opts.to || opts.holdings) throw new Error("sweep needs both `to` and `holdings`")
  return encodeFunctionData({ abi: sweeper7702Abi, functionName: "execute", args: [callStructs(calls)] })
}

/** Whether `eoa` is currently delegated to `sweeper` (code = 0xef0100 || sweeper). */
export async function isDelegatedTo(client: PublicClient, eoa: Address, sweeper: Address): Promise<boolean> {
  const code = await client.getCode({ address: eoa })
  return !!code && code.toLowerCase() === concat(["0xef0100", sweeper]).toLowerCase()
}

export interface SendSweepParameters {
  wallet: SweeperClient
  publicClient: PublicClient
  /** The deployed Sweeper7702. */
  sweeper: Address
  /** Calls to run first, from the EOA. */
  calls?: Call[]
  /** Recipient of the sweep. Leave out (with `holdings`) to only run `calls`. */
  to?: Address
  holdings?: Holdings
  /**
   * Extra gas over the estimate, in percent (default 10). Unused gas is refunded to the EOA after
   * execution and stays there as dust, so keep it small.
   */
  gasMarginPercent?: number
}

export interface SendSweepResult {
  hash: Hex
  receipt: TransactionReceipt
  /** Whether the transaction was type 4, authorizing the delegation. */
  delegated: boolean
  /** ETH left in the EOA afterwards: the refund of unused gas, when the sweep includes ETH. */
  dust: bigint
}

/**
 * Sends one transaction from the wallet's EOA to itself that runs `calls` and/or sweeps `holdings`
 * to `to`. If the EOA is not yet delegated to `sweeper`, the transaction is type 4 and carries the
 * EIP-7702 authorization (signed by the same EOA, `executor: "self"`). The gas limit is the
 * estimate plus a small margin, to keep the refunded dust small. Throws, without sending, if the
 * estimate fails (a call or transfer would revert).
 */
export async function sendSweep(p: SendSweepParameters): Promise<SendSweepResult> {
  const account = p.wallet.account
  const eoa = account.address
  const data = encodeSweeperCall({ calls: p.calls, to: p.to, holdings: p.holdings })
  if (p.to && getAddress(p.to) === getAddress(eoa)) throw new Error("cannot sweep to the sending EOA itself")

  const delegated = !(await isDelegatedTo(p.publicClient, eoa, p.sweeper))
  const authorizationList = delegated
    ? [await p.wallet.signAuthorization({ account, contractAddress: p.sweeper, executor: "self" })]
    : undefined

  const estimate = await p.publicClient.estimateGas({ account: eoa, to: eoa, data, authorizationList })
  const gas = (estimate * BigInt(100 + (p.gasMarginPercent ?? 10))) / 100n
  const hash = await p.wallet.sendTransaction({ account, chain: p.wallet.chain, to: eoa, data, gas, authorizationList })
  const receipt = await p.publicClient.waitForTransactionReceipt({ hash })
  if (receipt.status !== "success") throw new Error(`sweep transaction ${hash} reverted`)
  const dust = await p.publicClient.getBalance({ address: eoa })
  return { hash, receipt, delegated, dust }
}
