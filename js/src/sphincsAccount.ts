import {
  type Address, type Hex, type TypedDataDefinition, bytesToHex, concat, encodeFunctionData, hashMessage, hashTypedData,
  hexToBytes, keccak256, size, toHex, zeroAddress,
} from "viem"
import {
  type SmartAccount, type SmartAccountImplementation, entryPoint09Abi, entryPoint09Address, getUserOperationHash, toSmartAccount,
} from "viem/account-abstraction"
import { readContract } from "viem/actions"
import { simpleSphincsAccountAbi, simpleSphincsAccountFactoryAbi } from "./abi.ts"
import { SIGNATURE_BYTES, signer } from "./leansphincs.ts"

/** A leanSPHINCS key that can sign: the owner key of a SimpleSphincsAccount. */
export interface LeanSphincsOwner {
  /** `PK.seed || PK.root` (32 bytes). */
  publicKey: Hex
  /** The 7,740-byte signature of a 32-byte hash. */
  sign: (parameters: { hash: Hex }) => Promise<Hex>
}

/**
 * The owner for a 32-byte seed. The seed is the whole secret key: key generation (done here) builds the
 * key's top tree once, and every signature rebuilds the trees under it, on the calling thread. A wallet
 * that signs elsewhere (a worker, other custody) passes its own `LeanSphincsOwner` instead.
 */
export function leanSphincsOwner(seed: Hex | Uint8Array): LeanSphincsOwner {
  const key = signer(typeof seed === "string" ? hexToBytes(seed) : seed)
  return {
    publicKey: bytesToHex(key.publicKey),
    sign: async ({ hash }) => bytesToHex(key.sign(hexToBytes(hash))),
  }
}

/**
 * Floors for `verificationGasLimit`. viem keeps the account's limit over the bundler's estimate, which is
 * too low anyway: the verifier rejects a stub signature at its first WOTS+C digit-sum check, about 51,500
 * gas before it accepts a real one. Measured on anvil with viem's nonce, a new key for each operation, a
 * signed operation needs 149,275 when the account's EntryPoint deposit covers the prefund, 175,135 when
 * the account tops it up from zero, and up to 332,119 when it also deploys the account. callData adds
 * about 1 gas per byte (219,961 with 48 KB), so the limit is a floor plus `CALLDATA_BYTE_GAS` per byte,
 * kept below ERC-7562's MAX_VERIFICATION_GAS of 500,000 (LIM-060).
 */
export const VERIFICATION_GAS_FLOOR = 250_000n
/** The floor when the UserOperation also deploys the account. */
export const DEPLOY_VERIFICATION_GAS_FLOOR = 450_000n

const CALLDATA_BYTE_GAS = 2n
const MAX_VERIFICATION_GAS = 500_000n

const SIG_TYPE_SPHINCS = "0x00"

// Pseudorandom bytes, none of them zero, so a bundler prices the calldata as it does a real signature's,
// also when it prices it compressed.
const STUB_SIGNATURE = (() => {
  const blocks = Array.from({ length: Math.ceil(SIGNATURE_BYTES / 32) }, (_, i) => keccak256(toHex(i, { size: 32 }), "bytes"))
  const stream = concat(blocks).subarray(0, SIGNATURE_BYTES).map((byte) => byte || 1)
  return concat([SIG_TYPE_SPHINCS, bytesToHex(stream)])
})()

/**
 * The digest the owner key signs for EIP-1271, as the account's `replaySafeHash`: `hash` bound to the
 * account and the chain.
 */
export function replaySafeHash(account: Address, chainId: number, hash: Hex): Hex {
  return hashTypedData({
    domain: { name: "SimpleSphincsAccount", version: "1", chainId, verifyingContract: account },
    types: { SimpleSphincsAccountMessage: [{ name: "hash", type: "bytes32" }] },
    primaryType: "SimpleSphincsAccountMessage",
    message: { hash },
  })
}

export interface ToSimpleSphincsAccountParameters {
  /** A viem `Client` with a `chain`, as viem's own smart accounts take. */
  client: SimpleSphincsAccountImplementation["client"]
  owner: LeanSphincsOwner
  /** The deployed SimpleSphincsAccountFactory. */
  factory: Address
  /** The EntryPoint the factory was deployed with (default: the canonical v0.9). */
  entryPoint?: { address: Address; version: "0.9" }
  /** The ECDSA recovery key the account is created with (default: none). */
  recoveryKey?: Address
  salt?: bigint
  /**
   * The account's address. It commits to the owner key, recovery key and salt the account was created
   * with, so pass it once `owner` is a later key (after `rotateOwnerKey`).
   */
  address?: Address
}

export type SimpleSphincsAccountImplementation = SmartAccountImplementation<
  typeof entryPoint09Abi, "0.9",
  { abi: typeof simpleSphincsAccountAbi; factory: { abi: typeof simpleSphincsAccountFactoryAbi; address: Address } }
>

export type SimpleSphincsAccount = SmartAccount<SimpleSphincsAccountImplementation>

/**
 * A viem smart account for SimpleSphincsAccount on EntryPoint v0.9, signing with the leanSPHINCS owner
 * key (signature type 0x00): UserOperations over the EntryPoint's hash, messages and typed data over
 * `replaySafeHash` (EIP-1271). The address is the factory's counterfactual one, and the first
 * UserOperation deploys the account.
 */
export async function toSimpleSphincsAccount(p: ToSimpleSphincsAccountParameters): Promise<SimpleSphincsAccount> {
  const { client, owner } = p
  const { chain } = client
  if (!chain) throw new Error("toSimpleSphincsAccount needs a client with a `chain`")
  const entryPoint = { abi: entryPoint09Abi, address: p.entryPoint?.address ?? entryPoint09Address, version: "0.9" } as const
  const factory = { abi: simpleSphincsAccountFactoryAbi, address: p.factory } as const
  const creation = [owner.publicKey, p.recoveryKey ?? zeroAddress, p.salt ?? 0n] as const
  let address = p.address

  async function getAddress() {
    address ??= await readContract(client, { ...factory, functionName: "getAddress", args: creation })
    return address
  }
  async function signWithType(hash: Hex) {
    const signature = await owner.sign({ hash })
    const length = size(signature)
    if (length !== SIGNATURE_BYTES) throw new Error(`the owner's signature must be ${SIGNATURE_BYTES} bytes, not ${length}`)
    return concat([SIG_TYPE_SPHINCS, signature])
  }
  const signReplaySafe = async (hash: Hex) => signWithType(replaySafeHash(await getAddress(), chain.id, hash))

  return toSmartAccount({
    client,
    entryPoint,
    extend: { abi: simpleSphincsAccountAbi, factory },
    getAddress,

    async getFactoryArgs() {
      const factoryData = encodeFunctionData({ abi: factory.abi, functionName: "createAccount", args: creation })
      return { factory: factory.address, factoryData }
    },

    async encodeCalls(calls) {
      const [call] = calls
      if (call && calls.length === 1) {
        return encodeFunctionData({
          abi: simpleSphincsAccountAbi, functionName: "execute", args: [call.to, call.value ?? 0n, call.data ?? "0x"],
        })
      }
      return encodeFunctionData({
        abi: simpleSphincsAccountAbi, functionName: "executeBatch",
        args: [calls.map((c) => ({ target: c.to, value: c.value ?? 0n, data: c.data ?? "0x" }))],
      })
    },

    async getStubSignature() {
      return STUB_SIGNATURE
    },

    async signMessage({ message }) {
      return signReplaySafe(hashMessage(message))
    },

    async signTypedData(typedData) {
      return signReplaySafe(hashTypedData(typedData as TypedDataDefinition))
    },

    async signUserOperation(parameters) {
      const { chainId = chain.id, ...userOperation } = parameters
      return signWithType(getUserOperationHash({
        chainId, entryPointAddress: entryPoint.address, entryPointVersion: entryPoint.version,
        userOperation: { ...userOperation, sender: await getAddress() },
      }))
    },

    userOperation: {
      // viem asks before the bundler, and keeps this over the bundler's estimate
      async estimateGas({ callData = "0x", factory, verificationGasLimit: requested = 0n }) {
        const base = factory ? DEPLOY_VERIFICATION_GAS_FLOOR : VERIFICATION_GAS_FLOOR
        const floor = base + CALLDATA_BYTE_GAS * BigInt(size(callData))
        const limit = floor < MAX_VERIFICATION_GAS ? floor : MAX_VERIFICATION_GAS - 1n
        return { verificationGasLimit: requested > limit ? requested : limit }
      },
    },
  })
}
