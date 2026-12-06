import { type Address, type PublicClient, erc20Abi, erc721Abi, getAddress } from "viem"
import { erc1155BalanceAbi } from "./abi.ts"

/** Assets to sweep. ERC-20s and ERC-1155 ids move in full (their balance at sweep time). */
export interface Holdings {
  /** Send the ETH balance left at the end of execution. */
  eth: boolean
  erc20s: Address[]
  erc721s: { token: Address; ids: bigint[] }[]
  erc1155s: { token: Address; ids: bigint[] }[]
}

/** What the wallet thinks the EOA may hold, typically from an indexer. */
export interface Candidates {
  erc20s?: Address[]
  erc721s?: { token: Address; ids: bigint[] }[]
  erc1155s?: { token: Address; ids: bigint[] }[]
}

export interface HoldingsReport {
  /** Only what `owner` actually holds now: safe to pass to a sweep. */
  holdings: Holdings
  /** Tokens whose balance or owner could not be read. They are left out of `holdings`. */
  unreadable: Address[]
}

export const emptyHoldings = (): Holdings => ({ eth: true, erc20s: [], erc721s: [], erc1155s: [] })

/**
 * Checks `candidates` against the chain and keeps only what `owner` holds now, so a sweep does not
 * revert on an NFT that moved or waste gas on empty balances. A sweep is all or nothing, so a token
 * whose reads revert is reported in `unreadable` and left out.
 */
export async function readHoldings(client: PublicClient, owner: Address, candidates: Candidates): Promise<HoldingsReport> {
  const unreadable: Address[] = []
  const holdings = emptyHoldings()

  const erc20 = await Promise.all((candidates.erc20s ?? []).map(async (token) => {
    try {
      return { token, bal: await client.readContract({ address: token, abi: erc20Abi, functionName: "balanceOf", args: [owner] }) }
    } catch {
      unreadable.push(token)
      return { token, bal: 0n }
    }
  }))
  holdings.erc20s = erc20.filter((x) => x.bal > 0n).map((x) => x.token)

  for (const { token, ids: listed } of candidates.erc721s ?? []) {
    const ids = [...new Set(listed)] // a duplicate id would make the sweep revert
    const owned: bigint[] = []
    try {
      const owners = await Promise.all(ids.map((id) =>
        client.readContract({ address: token, abi: erc721Abi, functionName: "ownerOf", args: [id] }).catch(() => null)))
      ids.forEach((id, i) => { if (owners[i] && getAddress(owners[i]!) === getAddress(owner)) owned.push(id) })
    } catch {
      unreadable.push(token)
      continue
    }
    if (owned.length) holdings.erc721s.push({ token, ids: owned })
  }

  for (const { token, ids: listed } of candidates.erc1155s ?? []) {
    const ids = [...new Set(listed)]
    if (!ids.length) continue
    try {
      const bals = await client.readContract({
        address: token, abi: erc1155BalanceAbi, functionName: "balanceOfBatch", args: [ids.map(() => owner), ids],
      })
      const held = ids.filter((_, i) => bals[i]! > 0n)
      if (held.length) holdings.erc1155s.push({ token, ids: held })
    } catch {
      unreadable.push(token)
    }
  }
  return { holdings, unreadable }
}
