import {
  type Address, type Hex, type PublicClient, type TypedDataDefinition, bytesToHex, concat, encodeFunctionData, hashMessage,
  hashTypedData, hexToBytes, zeroAddress,
} from "viem"
import {
  type SmartAccount, type SmartAccountImplementation, entryPoint09Abi, entryPoint09Address, getUserOperationHash, toSmartAccount,
} from "viem/account-abstraction"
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
 * Floors for `verificationGasLimit`. The verifier rejects a stub signature at its first WOTS+C digit-sum
 * check, about 51,500 gas before it accepts a real one, so a limit estimated with the stub is too low for
 * the signed operation. Measured on anvil, a signed operation needs up to 140,934, and up to 332,118 when
 * it also deploys the account. Each floor is 35-42% above its case, so the limit stays near the gas used,
 * and both are below ERC-7562's MAX_VERIFICATION_GAS of 500,000.
 */
export const VERIFICATION_GAS_FLOOR = 200_000n
/** The floor when the UserOperation also deploys the account. */
export const DEPLOY_VERIFICATION_GAS_FLOOR = 450_000n

const SIG_TYPE_SPHINCS = "0x00"

// Non-zero bytes, as in a real signature, so a bundler prices the calldata the same.
const STUB_SIGNATURE = concat([SIG_TYPE_SPHINCS, `0x${"ff".repeat(SIGNATURE_BYTES)}`])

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
  client: PublicClient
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
  const entryPoint = { abi: entryPoint09Abi, address: p.entryPoint?.address ?? entryPoint09Address, version: "0.9" } as const
  const factory = { abi: simpleSphincsAccountFactoryAbi, address: p.factory } as const
  const creation = [owner.publicKey, p.recoveryKey ?? zeroAddress, p.salt ?? 0n] as const
  let address = p.address

  async function getAddress() {
    address ??= await client.readContract({ ...factory, functionName: "getAddress", args: creation })
    return address
  }
  const signWithType = async (hash: Hex) => concat([SIG_TYPE_SPHINCS, await owner.sign({ hash })])
  const signReplaySafe = async (hash: Hex) => signWithType(replaySafeHash(await getAddress(), client.chain!.id, hash))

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
      const { chainId = client.chain!.id, ...userOperation } = parameters
      return signWithType(getUserOperationHash({
        chainId, entryPointAddress: entryPoint.address, entryPointVersion: entryPoint.version,
        userOperation: { ...userOperation, sender: await getAddress() },
      }))
    },

    userOperation: {
      // viem asks before the bundler, and keeps this over the bundler's estimate
      async estimateGas({ factory, verificationGasLimit: requested = 0n }) {
        const floor = factory ? DEPLOY_VERIFICATION_GAS_FLOOR : VERIFICATION_GAS_FLOOR
        return { verificationGasLimit: requested > floor ? requested : floor }
      },
    },
  })
}
