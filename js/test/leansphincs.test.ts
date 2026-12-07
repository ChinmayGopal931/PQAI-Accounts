import { describe, it } from "node:test"
import assert from "node:assert/strict"
import { readFileSync, readdirSync } from "node:fs"
import { fileURLToPath } from "node:url"
import { type Hex, bytesToHex, hexToBytes } from "viem"
import { leanSphincs } from "../src/index.ts"

/** EthLib's test vectors at f0e41b61, the ones the Python reference signer is checked against. */
const VECTORS = fileURLToPath(new URL("../../signers/leansphincs-ethlib/vectors/", import.meta.url))

interface Vector {
  name: string
  input: Record<string, Uint8Array>
  /** null when EthLib rejects the input. */
  output: Uint8Array | boolean | null
}

/** The cases of one operation. A data.yaml is `input:`, its fields indented, then `output:`. */
function vectors(operation: "key_gen" | "sign" | "verify"): Vector[] {
  const cases = readdirSync(`${VECTORS}${operation}`, { withFileTypes: true }).filter((e) => e.isDirectory())
  return cases.map(({ name }) => {
    const v: Vector = { name, input: {}, output: null }
    const yaml = readFileSync(`${VECTORS}${operation}/${name}/data.yaml`, "utf8")
    for (const [, indent, key, hex, literal] of yaml.matchAll(/^( *)(\w+): (?:'(0x[0-9a-f]*)'|(true|false|null))$/gm)) {
      const value = hex ? hexToBytes(hex as Hex) : literal === "null" ? null : literal === "true"
      if (indent) v.input[key!] = value as Uint8Array
      else v.output = value
    }
    return v
  })
}

describe("leanSPHINCS signer: EthLib vectors at f0e41b61", () => {
  const keyGenCases = vectors("key_gen")
  const signCases = vectors("sign")
  const verifyCases = vectors("verify")

  it("reads all 35 cases", () => {
    assert.deepEqual([keyGenCases.length, signCases.length, verifyCases.length], [4, 5, 26])
  })

  it("key_gen: derives each public key, and refuses a seed of the wrong length", () => {
    for (const { name, input, output } of keyGenCases) {
      if (output === null) assert.throws(() => leanSphincs.keyGen(input.seed!), RangeError, name)
      else assert.equal(bytesToHex(leanSphincs.keyGen(input.seed!)), bytesToHex(output as Uint8Array), name)
    }
  })

  it("sign: produces each signature byte for byte, and refuses inputs of the wrong length", () => {
    for (const { name, input, output } of signCases) {
      if (output === null) assert.throws(() => leanSphincs.sign(input.seed!, input.message!), RangeError, name)
      else assert.equal(bytesToHex(leanSphincs.sign(input.seed!, input.message!)), bytesToHex(output as Uint8Array), name)
    }
  })

  it("signer: the same public key and signatures, from its own copy of the seed", () => {
    const { input, output } = signCases.find(({ name }) => name === "sign_known_answer")!
    const seed = input.seed!.slice()
    const key = leanSphincs.signer(seed)
    assert.equal(bytesToHex(key.publicKey), bytesToHex(leanSphincs.keyGen(seed)))
    assert.equal(bytesToHex(key.sign(input.message!)), bytesToHex(output as Uint8Array))
    seed.fill(0)
    assert.equal(bytesToHex(key.sign(input.message!)), bytesToHex(output as Uint8Array))
    assert.throws(() => leanSphincs.signer(seed.subarray(1)), RangeError)
    assert.throws(() => key.sign(seed.subarray(1)), RangeError)
  })

  it("verify: accepts the valid cases and rejects the tampered and malformed ones", () => {
    for (const { name, input, output } of verifyCases) {
      assert.equal(leanSphincs.verify(input.public_key!, input.message!, input.signature!), output ?? false, name)
    }
  })
})
