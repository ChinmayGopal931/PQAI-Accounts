import { after, before, describe, it } from "node:test"
import assert from "node:assert/strict"
import { type Address, createWalletClient, encodeFunctionData, erc20Abi, erc721Abi, parseEther } from "viem"
import { generatePrivateKey, mnemonicToAccount, privateKeyToAccount } from "viem/accounts"
import {
  bunkerPath, chainSegment, findCurrentIndex, isDelegatedTo, readHoldings, rotate, rotatingAccount, sendSweep,
} from "../src/index.ts"
import { artifact, startAnvil } from "./anvil.ts"

const MNEMONIC = "test test test test test test test test test test test junk"
const multiAbi = artifact("SweepTokens.sol", "TestMulti").abi
const mintAbi = artifact("SweepTokens.sol", "TestToken").abi
const nftAbi = artifact("SweepTokens.sol", "TestNft").abi

let env: Awaited<ReturnType<typeof startAnvil>>
let sweeper: Address, token: Address, usdtLike: Address, nft: Address, multi: Address
let nftId = 1n

before(async () => {
  env = await startAnvil()
  sweeper = await env.deploy("Sweeper7702.sol", "Sweeper7702")
  token = await env.deploy("SweepTokens.sol", "TestToken")
  usdtLike = await env.deploy("SweepTokens.sol", "NoReturnToken")
  nft = await env.deploy("SweepTokens.sol", "TestNft")
  multi = await env.deploy("SweepTokens.sol", "TestMulti")
})
after(() => env.stop())

/** Gives `who` 1 ETH, two ERC-20s, two NFTs and two ERC-1155 ids. Returns the NFT ids. */
async function fund(who: Address): Promise<[bigint, bigint]> {
  const ids: [bigint, bigint] = [nftId++, nftId++]
  const hash = await env.funder.sendTransaction({ to: who, value: parseEther("1") })
  await env.publicClient.waitForTransactionReceipt({ hash })
  await env.send(token, mintAbi, "mint", [who, 1000n])
  await env.send(usdtLike, mintAbi, "mint", [who, 500n])
  await env.send(nft, nftAbi, "mint", [who, ids[0]])
  await env.send(nft, nftAbi, "mint", [who, ids[1]])
  await env.send(multi, multiAbi, "mint", [who, 7n, 10n])
  await env.send(multi, multiAbi, "mint", [who, 8n, 1n])
  return ids
}

const bal = (t: Address, who: Address) => env.publicClient.readContract({ address: t, abi: erc20Abi, functionName: "balanceOf", args: [who] })
const owner = (id: bigint) => env.publicClient.readContract({ address: nft, abi: erc721Abi, functionName: "ownerOf", args: [id] })
const multiBal = (who: Address, id: bigint) =>
  env.publicClient.readContract({ address: multi, abi: multiAbi, functionName: "balanceOf", args: [who, id] }) as Promise<bigint>

const candidates = (ids: bigint[]) => ({
  erc20s: [token, usdtLike],
  erc721s: [{ token: nft, ids }],
  erc1155s: [{ token: multi, ids: [7n, 8n, 9n] }],
})

describe("readHoldings", () => {
  it("keeps only what the owner holds and reports unreadable tokens", async () => {
    const eoa = privateKeyToAccount(generatePrivateKey()).address
    const [other] = await fund(privateKeyToAccount(generatePrivateKey()).address)
    const [a, b] = await fund(eoa)
    const { holdings, unreadable } = await readHoldings(env.publicClient, eoa, {
      erc20s: [token, usdtLike, multi /* not an ERC-20: reverts */],
      erc721s: [{ token: nft, ids: [a, b, a /* listed twice */, 999n /* not minted */, other /* someone else's */] }],
      erc1155s: [{ token: multi, ids: [7n, 8n, 9n /* none */] }],
    })
    assert.deepEqual(holdings.erc20s, [token, usdtLike])
    assert.deepEqual(holdings.erc721s, [{ token: nft, ids: [a, b] }])
    assert.deepEqual(holdings.erc1155s, [{ token: multi, ids: [7n, 8n] }])
    assert.deepEqual(unreadable, [multi])
  })
})

describe("sendSweep: moving an EOA into a PQ account", () => {
  it("moves everything in one type-4 transaction, then in plain ones once delegated", async () => {
    const account = privateKeyToAccount(generatePrivateKey())
    const wallet = createWalletClient({ account, chain: env.chain, transport: env.transport })
    const pq = privateKeyToAccount(generatePrivateKey()).address // stands in for a counterfactual account
    const ids = await fund(account.address)
    const { holdings } = await readHoldings(env.publicClient, account.address, candidates(ids))

    const res = await sendSweep({ wallet, publicClient: env.publicClient, sweeper, to: pq, holdings })
    assert.equal(res.delegated, true)
    assert.equal(res.receipt.type, "eip7702")
    assert.ok(await isDelegatedTo(env.publicClient, account.address, sweeper))
    assert.equal(await bal(token, pq), 1000n)
    assert.equal(await bal(usdtLike, pq), 500n)
    assert.equal(await owner(ids[0]), pq)
    assert.equal(await owner(ids[1]), pq)
    assert.equal(await multiBal(pq, 7n), 10n)
    assert.ok((await env.publicClient.getBalance({ address: pq })) > parseEther("0.99"))
    // only the gas refund stays behind
    const fee = res.receipt.gasUsed * res.receipt.effectiveGasPrice
    console.log(`gasUsed ${res.receipt.gasUsed} fee ${fee} dust ${res.dust} (${Number(res.dust) / Number(res.receipt.effectiveGasPrice)} gas)`)
    assert.ok(res.dust < fee, `dust ${res.dust}`)

    // later deposits: already delegated, a plain transaction
    const more = await fund(account.address)
    const h2 = (await readHoldings(env.publicClient, account.address, candidates(more))).holdings
    const res2 = await sendSweep({ wallet, publicClient: env.publicClient, sweeper, to: pq, holdings: h2 })
    assert.equal(res2.delegated, false)
    assert.equal(res2.receipt.type, "eip1559")
    assert.equal(await bal(token, pq), 2000n)
  })

  it("refuses, without sending, a sweep that would revert", async () => {
    const account = privateKeyToAccount(generatePrivateKey())
    const wallet = createWalletClient({ account, chain: env.chain, transport: env.transport })
    const ids = await fund(account.address)
    const { holdings } = await readHoldings(env.publicClient, account.address, candidates(ids))
    const bad = { ...holdings, erc721s: [{ token: nft, ids: [ids[0], 999n] }] }
    await assert.rejects(sendSweep({ wallet, publicClient: env.publicClient, sweeper, to: wallet.account.address === account.address ? env.funder.account.address : account.address, holdings: bad }))
    assert.equal(await env.publicClient.getTransactionCount({ address: account.address }), 0)
    await assert.rejects(sendSweep({ wallet, publicClient: env.publicClient, sweeper, to: account.address, holdings }), /itself/)
  })
})

describe("rotating EOAs (bunker mode)", () => {
  it("derives hardened bunker paths, hashing chain ids of 2^31 or more", () => {
    assert.equal(bunkerPath(1, 0, 1), "m/44'/60'/9999'/1'/0'/1'")
    assert.equal(chainSegment(8453), 8453)
    const palm = chainSegment(11297108109n)
    assert.ok(palm < 2 ** 31)
    assert.notEqual(palm, chainSegment(11297108099n))
    assert.equal(bunkerPath(11297108109n, 2, 5), `m/44'/60'/9999'/${palm}'/2'/5'`)
    const opts = { mnemonic: MNEMONIC, chainId: 1 }
    assert.equal(rotatingAccount(opts, 3).address, mnemonicToAccount(MNEMONIC, { path: "m/44'/60'/9999'/1'/0'/3'" }).address)
    assert.notEqual(rotatingAccount(opts, 3).address, rotatingAccount({ ...opts, accountId: 1 }, 3).address)
    assert.notEqual(rotatingAccount(opts, 3).address, rotatingAccount({ ...opts, chainId: 10 }, 3).address)
    assert.throws(() => bunkerPath(1, 2 ** 31, 0))
  })

  it("acts from a fresh EOA each time and hands everything to the next one", async () => {
    const opts = { mnemonic: MNEMONIC, chainId: env.chain.id, accountId: 7 }
    const payee = privateKeyToAccount(generatePrivateKey()).address
    assert.equal(await findCurrentIndex(env.publicClient, opts), 1)
    const ids = await fund(rotatingAccount(opts, 1).address)

    for (let step = 1; step <= 3; step++) {
      const res = await rotate({
        ...opts, publicClient: env.publicClient, transport: env.transport, chain: env.chain, sweeper,
        candidates: candidates(ids),
        calls: [{ target: token, data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [payee, 10n] }) }],
      })
      assert.equal(res.index, step)
      assert.equal(res.nextIndex, step + 1)
      assert.equal(res.receipt.type, "eip7702")
      assert.equal(await bal(token, res.from), 0n)
      assert.equal(await owner(ids[0]), res.next)
      assert.equal(await findCurrentIndex(env.publicClient, opts), step + 1)
    }
    const last = rotatingAccount(opts, 4).address
    assert.equal(await bal(token, payee), 30n)
    assert.equal(await bal(token, last), 970n)
    assert.equal(await bal(usdtLike, last), 500n)
    assert.equal(await multiBal(last, 7n), 10n)
  })

  it("skips an index that already has history", async () => {
    const opts = { mnemonic: MNEMONIC, chainId: env.chain.id, accountId: 8 }
    // index 1 sent a transaction outside this library: it is used
    const used = createWalletClient({ account: rotatingAccount(opts, 1), chain: env.chain, transport: env.transport })
    const h = await env.funder.sendTransaction({ to: used.account.address, value: parseEther("1") })
    await env.publicClient.waitForTransactionReceipt({ hash: h })
    const h2 = await used.sendTransaction({ to: used.account.address, value: 0n })
    await env.publicClient.waitForTransactionReceipt({ hash: h2 })
    assert.equal(await findCurrentIndex(env.publicClient, opts), 2)
  })
})
