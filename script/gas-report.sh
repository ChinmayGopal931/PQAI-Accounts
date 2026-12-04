#!/usr/bin/env bash
# Runs script/GasReport.s.sol against a fresh anvil and prints each handleOps receipt's gasUsed.
set -euo pipefail
cd "$(dirname "$0")/.."
(cd signers/leansphincs-keccak && cargo build --release -q)
PORT=8547
PATH=$HOME/.foundry/bin:$PATH anvil --port $PORT --silent ${ANVIL_ARGS:-} & ANVIL=$!
trap 'kill $ANVIL' EXIT
sleep 1
echo "anvil hardfork: $(cast rpc --rpc-url http://127.0.0.1:$PORT anvil_nodeInfo | jq -r .hardFork)"
export BUNDLER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil account 0
rm -rf broadcast/GasReport.s.sol cache/GasReport.s.sol
forge script script/GasReport.s.sol --rpc-url http://127.0.0.1:$PORT --broadcast --slow --gas-estimate-multiplier 200 ${FORGE_ARGS:-} >/dev/null 2>&1
RUN=broadcast/GasReport.s.sol/31337/run-latest.json
python3 - "$RUN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
labels = ["leanSphincs deploy + transfer", "leanSphincs transfer", "leanSphincs transfer",
          "ECDSA SimpleAccount deploy + transfer", "ECDSA SimpleAccount transfer", "ECDSA SimpleAccount transfer"]
hops = [(t, r) for t, r in zip(d["transactions"], d["receipts"]) if t.get("function", "") and t["function"].startswith("handleOps")]
for (t, r), label in zip(hops, labels):
    data = bytes.fromhex(t["transaction"]["input"][2:])
    z = data.count(0); nz = len(data) - z
    std = 21000 + 4 * z + 16 * nz          # intrinsic gas, standard calldata pricing
    floor = 21000 + 10 * (z + 4 * nz)      # EIP-7623 calldata floor
    print(f"{label:40s} gasUsed {int(r['gasUsed'], 16):>8,}  calldata {len(data):>5,} B  "
          f"intrinsic {std:>8,}  EIP-7623 floor {floor:>8,}")
PY
