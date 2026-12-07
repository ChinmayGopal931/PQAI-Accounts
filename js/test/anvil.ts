import { spawn, type ChildProcess } from "node:child_process"
import { readFileSync } from "node:fs"
import { type AddressInfo, createServer } from "node:net"
import { fileURLToPath } from "node:url"
import { type Abi, type Address, type Hex, createPublicClient, createWalletClient, defineChain, http } from "viem"
import { privateKeyToAccount } from "viem/accounts"

const OUT = fileURLToPath(new URL("../../out/", import.meta.url))

/** Bytecode and ABI from `forge build` (run it in the repository root first). */
export function artifact(file: string, name: string): { abi: Abi; bytecode: Hex } {
  const j = JSON.parse(readFileSync(`${OUT}${file}/${name}.json`, "utf8"))
  return { abi: j.abi, bytecode: j.bytecode.object }
}

export const FUNDER_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" as const

/** A port the system picks, so test files that start anvil at the same time get different ones. */
function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer().on("error", reject).listen(0, "127.0.0.1", () => {
      const { port } = server.address() as AddressInfo
      server.close(() => resolve(port))
    })
  })
}

export async function startAnvil() {
  const port = await freePort()
  const proc: ChildProcess = spawn(`${process.env.HOME}/.foundry/bin/anvil`, ["--port", String(port), "--silent"], { stdio: "ignore" })
  const chain = defineChain({
    id: 31337, name: "anvil", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [`http://127.0.0.1:${port}`] } },
  })
  const transport = http(`http://127.0.0.1:${port}`)
  const publicClient = createPublicClient({ chain, transport, pollingInterval: 50 })
  for (let i = 0; ; i++) {
    try { await publicClient.getBlockNumber(); break } catch { if (i > 100) throw new Error("anvil did not start"); await new Promise((r) => setTimeout(r, 100)) }
  }
  const funder = createWalletClient({ account: privateKeyToAccount(FUNDER_KEY), chain, transport })
  async function deploy(file: string, name: string, args: unknown[] = []): Promise<Address> {
    const { abi, bytecode } = artifact(file, name)
    const hash = await funder.deployContract({ abi, bytecode, args })
    const r = await publicClient.waitForTransactionReceipt({ hash })
    return r.contractAddress!
  }
  async function send(address: Address, abi: Abi, functionName: string, args: unknown[]) {
    const hash = await funder.writeContract({ address, abi, functionName, args } as never)
    await publicClient.waitForTransactionReceipt({ hash })
  }
  return { proc, chain, transport, publicClient, funder, deploy, send, stop: () => proc.kill() }
}
