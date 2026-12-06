#!/usr/bin/env bash
# Runs script/SweeperGas.s.sol on a fresh anvil and prints receipt gasUsed for the sweep
# transactions against moving the same assets one transaction at a time.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=8553
anvil --port $PORT --silent ${ANVIL_ARGS:-} & ANVIL=$!
trap 'kill $ANVIL' EXIT
sleep 1
export BUNDLER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
rm -rf broadcast/SweeperGas.s.sol
forge script script/SweeperGas.s.sol --offline --rpc-url http://127.0.0.1:$PORT --broadcast --slow --non-interactive \
  >/tmp/sweeper-gas-forge.log 2>&1 || { tail -30 /tmp/sweeper-gas-forge.log; exit 1; }
python3 - broadcast/SweeperGas.s.sol/31337/run-latest.json "$BUNDLER_KEY" <<'PY'
import json, sys
run = json.load(open(sys.argv[1]))
funder = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
rows = [(t, r) for t, r in zip(run["transactions"], run["receipts"])
        if t["transaction"]["from"].lower() != funder]
labels = ["baseline: ERC-20 transfer", "baseline: no-return ERC-20 transfer", "baseline: ERC-721 transferFrom",
          "baseline: ERC-721 transferFrom", "baseline: ERC-1155 batch (2 ids)", "baseline: ETH transfer",
          "sweep all, type 4 (delegate + sweep)", "sweep all, already delegated",
          "rotating EOA step: delegate + pay + sweep all"]
base = 0
for (t, r), l in zip(rows, labels):
    g = int(r["gasUsed"], 16)
    if l.startswith("baseline"): base += g
    print(f"{l:48s} {g:>9,}  type {int(r.get('type', '0x0'), 16)}")
print(f"{'baseline total (6 transactions)':48s} {base:>9,}")
PY
