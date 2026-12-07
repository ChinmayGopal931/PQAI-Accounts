import { after, before, describe, it } from "node:test"
import assert from "node:assert/strict"
import {
  type Address, type Hex, createPublicClient, createTestClient, custom, encodeFunctionData, erc20Abi, hashMessage, hashTypedData,
  hexToBytes, keccak256, pad, parseEther, parseEventLogs, parseGwei, size, slice, toHex, walletActions, zeroAddress,
} from "viem"
import {
  type RpcUserOperation, type UserOperation, createBundlerClient, entryPoint09Abi, formatUserOperation, toPackedUserOperation,
} from "viem/account-abstraction"
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts"
import {
  DEPLOY_VERIFICATION_GAS_FLOOR, type LeanSphincsOwner, type SimpleSphincsAccount, VERIFICATION_GAS_FLOOR, leanSphincs, leanSphincsOwner, replaySafeHash,
  simpleSphincsAccountAbi, simpleSphincsAccountFactoryAbi, toSimpleSphincsAccount,
} from "../src/index.ts"
import { artifact, startAnvil } from "./anvil.ts"

// the seeds of the Forge tests (test/utils/AccountTestBase.sol)
const SEED = keccak256(toHex("LeanSphincsSimpleAccount test seed"))
const NEXT_SEED = keccak256(toHex("LeanSphincsSimpleAccount rotated seed"))
const mintAbi = artifact("SweepTokens.sol", "TestToken").abi
const payee = privateKeyToAccount(generatePrivateKey()).address

type Op = UserOperation<"0.9">

let env: Awaited<ReturnType<typeof startAnvil>>
let entryPoint: Address, factory: Address, token: Address
let owner: LeanSphincsOwner, nextOwner: LeanSphincsOwner
let account: SimpleSphincsAccount
/** The same account with the key it rotates to in the last test: the wrong key until then. */
let next: SimpleSphincsAccount
/** The operation that deploys the account. */
let first: Op
/** An operation the next key signs before the rotation, on a nonce key of its own so it stays current. */
let early: Op
/** Signatures of `message` by the two keys. */
let ownerSignature: Hex, nextSignature: Hex

const message = "permit2 order"

const config = () => ({ client: env.publicClient, factory, entryPoint: { address: entryPoint, version: "0.9" } } as const)

before(async () => {
  env = await startAnvil()
  entryPoint = await env.deploy("EntryPoint.sol", "EntryPoint")
  const verifier = await env.deploy("LeanSphincsVerifier.sol", "LeanSphincsProofVerifier")
  const ecdsaVerifier = await env.deploy("EcdsaProofVerifier.sol", "EcdsaProofVerifier")
  const frameHelper = await env.deploy("FrameOps.yul", "FrameOps")
  // the factory deploys the SimpleSphincsAccount implementation itself
  factory = await env.deploy("SimpleSphincsAccountFactory.sol", "SimpleSphincsAccountFactory", [entryPoint, frameHelper, verifier, ecdsaVerifier])
  token = await env.deploy("SweepTokens.sol", "TestToken")

  owner = leanSphincsOwner(SEED)
  nextOwner = leanSphincsOwner(hexToBytes(NEXT_SEED))
  account = await toSimpleSphincsAccount({ ...config(), owner })
  next = await toSimpleSphincsAccount({ ...config(), owner: nextOwner, address: account.address })
  const hash = await env.funder.sendTransaction({ to: account.address, value: parseEther("1") })
  await env.publicClient.waitForTransactionReceipt({ hash })
  await env.send(token, mintAbi, "mint", [account.address, 1000n])
})
after(() => env.stop())

/**
 * An unsigned UserOperation for `calls`. There is no bundler: the call and pre-verification gas are
 * fixed, and the verification gas is what the account asks for.
 */
async function prepare(from: SimpleSphincsAccount, calls: { to: Address; value?: bigint; data?: Hex }[], key = 0n): Promise<Op> {
  const op = {
    sender: from.address, nonce: await from.getNonce({ key }), ...(await from.getFactoryArgs()),
    callData: await from.encodeCalls(calls), callGasLimit: 100_000n, preVerificationGas: 100_000n,
    maxFeePerGas: parseGwei("2"), maxPriorityFeePerGas: parseGwei("1"), signature: await from.getStubSignature(),
  }
  const gas = await from.userOperation!.estimateGas!(op)
  return { ...op, verificationGasLimit: gas!.verificationGasLimit! }
}

const signed = async (from: SimpleSphincsAccount, op: Op): Promise<Op> => ({ ...op, signature: await from.signUserOperation(op) })

/** The verification gas the account asks for `op`. */
const floor = (op: Op) => (op.factory ? DEPLOY_VERIFICATION_GAS_FLOOR : VERIFICATION_GAS_FLOOR) + 2n * BigInt(size(op.callData))

const handleOps = (op: Op) => ({
  address: entryPoint, abi: entryPoint09Abi, functionName: "handleOps",
  args: [[toPackedUserOperation(op)], env.funder.account.address], gas: 5_000_000n,
} as const)

/** Sends `op` alone in a bundle from the funded anvil account. Returns its UserOperationEvent. */
async function bundle(op: Op) {
  const hash = await env.funder.writeContract(handleOps(op))
  const receipt = await env.publicClient.waitForTransactionReceipt({ hash })
  const [event] = parseEventLogs({ abi: entryPoint09Abi, eventName: "UserOperationEvent", logs: receipt.logs })
  return event!.args
}

/** Sends `op` as `bundle` does. Returns whether its calls succeeded. */
const send = async (op: Op) => (await bundle(op)).success

/** The UserOperations the bundler below sent, by hash, and whether their calls succeeded. */
const bundled = new Map<Hex, { op: Op; success: boolean }>()

/**
 * A bundler for viem's bundler client: it estimates as one does with the stub signature, too low for the
 * signed operation, and sends each UserOperation the EntryPoint accepts with `bundle`.
 */
const bundlerTransport = custom({
  async request({ method, params }: { method: string; params: [RpcUserOperation<"0.9">] }) {
    if (method === "eth_estimateUserOperationGas") {
      return { preVerificationGas: toHex(100_000n), verificationGasLimit: toHex(100_000n), callGasLimit: toHex(100_000n) }
    }
    if (method === "eth_sendUserOperation") {
      const op = formatUserOperation(params[0]) as Op
      const reason = await refusal(op)
      if (reason) throw new Error(reason)
      const { userOpHash, success } = await bundle(op)
      bundled.set(userOpHash, { op, success })
      return userOpHash
    }
    throw new Error(`the test bundler has no ${method}`)
  },
})

/** Empties the account's EntryPoint deposit. Only the account can, so anvil sends the transaction as the account. */
async function withdrawDeposit() {
  const client = createTestClient({ chain: env.chain, transport: env.transport, mode: "anvil" }).extend(walletActions)
  await client.impersonateAccount({ address: account.address })
  const hash = await client.writeContract({
    account: account.address, address: account.address, abi: account.abi, functionName: "withdrawDepositTo",
    args: [account.address, await read("getDeposit")],
  })
  await env.publicClient.waitForTransactionReceipt({ hash })
}

/** The EntryPoint's reason for refusing `op` in validation, or undefined if it accepts it. */
const refusal = (op: Op) => env.publicClient.simulateContract({ account: env.funder.account, ...handleOps(op) })
  .then(() => undefined, (e: Error) => /AA\d\d[^,)\n]*/.exec(e.message)?.[0] ?? e.message)

const read = <name extends "owner" | "recoveryKey" | "getDeposit">(functionName: name) =>
  env.publicClient.readContract({ address: account.address, abi: simpleSphincsAccountAbi, functionName })
const balance = (who: Address) => env.publicClient.readContract({ address: token, abi: erc20Abi, functionName: "balanceOf", args: [who] })
const isValidSignature = (hash: Hex, signature: Hex) => env.publicClient.readContract({
  address: account.address, abi: simpleSphincsAccountAbi, functionName: "isValidSignature", args: [hash, signature],
})

describe("toSimpleSphincsAccount", () => {
  it("has the factory's counterfactual address", async () => {
    const getAddress = (recoveryKey: Address, salt: bigint) => env.publicClient.readContract({
      address: factory, abi: simpleSphincsAccountFactoryAbi, functionName: "getAddress", args: [owner.publicKey, recoveryKey, salt],
    })
    assert.equal(account.address, await getAddress(zeroAddress, 0n))
    const withRecovery = await toSimpleSphincsAccount({ ...config(), owner, recoveryKey: payee, salt: 7n })
    assert.equal(withRecovery.address, await getAddress(payee, 7n))
    assert.notEqual(withRecovery.address, account.address)
    // the factory refuses a key that could be a left-padded address
    await assert.rejects(toSimpleSphincsAccount({ ...config(), owner: { ...owner, publicKey: pad(payee) } }), /AddressLikeKey/)
  })

  it("refuses a client without a chain, and an owner's signature of the wrong length", async () => {
    const client = createPublicClient({ transport: env.transport })
    await assert.rejects(toSimpleSphincsAccount({ ...config(), client, owner }), /needs a client with a `chain`/)
    const short = await toSimpleSphincsAccount({ ...config(), owner: { ...owner, sign: async () => "0x00" } })
    await assert.rejects(short.signMessage({ message }), /must be 7740 bytes, not 1/)
  })

  it("signs the hash the EntryPoint computes for the UserOperation", async () => {
    first = await signed(account, await prepare(account, [{ to: payee, value: parseEther("0.1") }]))
    const hash = await env.publicClient.readContract({
      address: entryPoint, abi: entryPoint09Abi, functionName: "getUserOpHash", args: [toPackedUserOperation(first)],
    })
    assert.equal(size(first.signature), 1 + leanSphincs.SIGNATURE_BYTES)
    assert.equal(slice(first.signature, 0, 1), "0x00")
    assert.ok(leanSphincs.verify(hexToBytes(owner.publicKey), hexToBytes(hash), hexToBytes(slice(first.signature, 1))))
  })

  it("deploys the account and transfers ETH in one UserOperation", async () => {
    assert.equal(first.factory, factory)
    assert.equal(first.verificationGasLimit, floor(first))
    assert.equal(await account.isDeployed(), false)
    assert.equal(await send(first), true)
    assert.equal(await account.isDeployed(), true)
    assert.equal(await env.publicClient.getBalance({ address: payee }), parseEther("0.1"))
    assert.equal(await read("owner"), owner.publicKey)
    assert.equal(await read("recoveryKey"), zeroAddress)
  })

  it("batches calls", async () => {
    const op = await signed(account, await prepare(account, [
      { to: token, data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [payee, 10n] }) },
      { to: payee, value: 5n },
    ]))
    assert.equal(op.factory, undefined)
    assert.equal(op.verificationGasLimit, floor(op))
    assert.equal(await send(op), true)
    assert.equal(await balance(payee), 10n)
    assert.equal(await balance(account.address), 990n)
    assert.equal(await env.publicClient.getBalance({ address: payee }), parseEther("0.1") + 5n)
  })

  it("signs messages and typed data for EIP-1271, bound to the account", async () => {
    const hash = hashMessage(message)
    const typedData = {
      domain: { name: "Orders", version: "1", chainId: env.chain.id, verifyingContract: token },
      types: { Order: [{ name: "maker", type: "address" }, { name: "amount", type: "uint256" }] },
      primaryType: "Order",
      message: { maker: account.address, amount: 10n },
    } as const

    assert.equal(replaySafeHash(account.address, env.chain.id, hash), await env.publicClient.readContract({
      address: account.address, abi: simpleSphincsAccountAbi, functionName: "replaySafeHash", args: [hash],
    }))
    ownerSignature = await account.signMessage({ message })
    assert.equal(size(ownerSignature), 1 + leanSphincs.SIGNATURE_BYTES)
    assert.equal(await isValidSignature(hash, ownerSignature), "0x1626ba7e")
    assert.equal(await isValidSignature(hashMessage("another order"), ownerSignature), "0xffffffff")
    assert.equal(await isValidSignature(hashTypedData(typedData), await account.signTypedData(typedData)), "0x1626ba7e")
    // the same digest, signed by another key
    nextSignature = await next.signMessage({ message })
    assert.equal(await isValidSignature(hash, nextSignature), "0xffffffff")
  })

  it("fails validation for a UserOperation signed by another key", async () => {
    early = await signed(next, await prepare(next, [{ to: payee, value: 1n }], 1n))
    assert.equal(await refusal(early), "AA24 signature error")
  })

  it("needs the verification gas floor: an estimate made with the stub signature is too low", async () => {
    // with the prefund already deposited, validation costs the same at every limit
    const hash = await env.funder.writeContract({
      address: entryPoint, abi: entryPoint09Abi, functionName: "depositTo", args: [account.address], value: parseEther("1"),
    })
    await env.publicClient.waitForTransactionReceipt({ hash })
    const unsigned = await prepare(account, [{ to: payee, value: 1n }])
    assert.equal(size(unsigned.signature), size(first.signature))
    assert.equal(hexToBytes(slice(unsigned.signature, 1)).includes(0), false)

    // what a bundler measures: the least limit at which validation runs to its end with the stub, a signature error
    let low = 0n, high = VERIFICATION_GAS_FLOOR
    while (high - low > 1n) {
      const mid = (low + high) / 2n
      if ((await refusal({ ...unsigned, verificationGasLimit: mid })) === "AA24 signature error") high = mid
      else low = mid
    }
    const padded = (high * 130n) / 100n
    console.log(`verificationGasLimit: ${high} with the stub signature, ${padded} with 30% added, floor ${VERIFICATION_GAS_FLOOR}`)
    assert.ok(padded < VERIFICATION_GAS_FLOOR)
    assert.equal(await refusal(await signed(account, { ...unsigned, verificationGasLimit: padded })), "AA26 over verificationGasLimit")
  })

  it("sends through viem's bundler client at the floors: a new nonce key, no deposit, 48 KB of callData", async () => {
    const bundler = createBundlerClient({ account, client: env.publicClient, transport: bundlerTransport })
    for (const data of [undefined, `0x${"ab".repeat(48 * 1024)}`] as const) {
      await withdrawDeposit()
      assert.equal(await read("getDeposit"), 0n)
      const { op, success } = bundled.get(await bundler.sendUserOperation({ calls: [{ to: payee, value: 1n, data }] }))!
      assert.equal(success, true)
      // viem's nonce key, the time in milliseconds, at its first nonce
      assert.ok(op.nonce >> 64n > 0n)
      assert.equal(BigInt.asUintN(64, op.nonce), 0n)
      // the account's limit, not the bundler's
      assert.equal(op.verificationGasLimit, floor(op))
    }
    // a caller's higher limit is kept, and the account's own stays under ERC-7562's MAX_VERIFICATION_GAS
    const higher = await bundler.prepareUserOperation({ calls: [{ to: payee, value: 1n }], verificationGasLimit: 400_000n })
    assert.equal(higher.verificationGasLimit, 400_000n)
    const large = await prepare(account, [{ to: payee, data: `0x${"ab".repeat(128 * 1024)}` }])
    assert.equal(large.verificationGasLimit, 499_999n)
  })

  it("rotates the owner key: the new owner signs for the same address", async () => {
    const data = encodeFunctionData({ abi: account.abi, functionName: "rotateOwnerKey", args: [nextOwner.publicKey] })
    assert.equal(await send(await signed(account, await prepare(account, [{ to: account.address, data }]))), true)
    assert.equal(await read("owner"), nextOwner.publicKey)
    // the signatures made before the rotation swap roles
    assert.equal(await isValidSignature(hashMessage(message), nextSignature), "0x1626ba7e")
    assert.equal(await isValidSignature(hashMessage(message), ownerSignature), "0xffffffff")
    // and so do UserOperations: the one the new owner signed then succeeds, and the old key's are refused
    assert.equal(await send(early), true)
    assert.equal(await refusal(await signed(account, await prepare(account, [{ to: payee, value: 1n }]))), "AA24 signature error")
  })
})
