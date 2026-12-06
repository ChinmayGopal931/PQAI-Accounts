#!/usr/bin/env bash
# Runs script/GasReport.s.sol against a fresh anvil and prints, per transaction: receipt gasUsed,
# calldata, intrinsic gas, the calldata floor, and (callTracer) the gas of the account's
# validateUserOp call. Needs anvil/forge on PATH, python3, and `forge build` done.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=8547
anvil --port $PORT --silent ${ANVIL_ARGS:-} & ANVIL=$!
trap 'kill $ANVIL' EXIT
sleep 1
RPC=http://127.0.0.1:$PORT
echo "anvil hardfork: $(cast rpc --rpc-url $RPC anvil_nodeInfo | python3 -c 'import json,sys; print(json.load(sys.stdin)["hardFork"])')"
export BUNDLER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80 # anvil account 0
rm -rf broadcast/GasReport.s.sol cache/GasReport.s.sol
forge script script/GasReport.s.sol --offline --rpc-url $RPC --broadcast --slow --non-interactive \
  --gas-estimate-multiplier 200 ${FORGE_ARGS:-} >/tmp/gas-report-forge.log 2>&1 || { tail -30 /tmp/gas-report-forge.log; exit 1; }
python3 - "broadcast/GasReport.s.sol/31337/run-latest.json" "$RPC" <<'PY'
import json, sys, urllib.request
run, rpc = json.load(open(sys.argv[1])), sys.argv[2]

def call(method, params):
    req = urllib.request.Request(rpc, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req))["result"]

def find(node, sel):
    if node.get("input", "").startswith(sel):
        return node
    for c in node.get("calls", []):
        r = find(c, sel)
        if r: return r

VALIDATE = "0x19822f7c"  # validateUserOp
labels = ["leanSPHINCS verify(), ABI verifier", "leanSPHINCS PROOF-frame verifier (fallback)"]
for name in ["V1 single-key", "V2 dual-key, leanSPHINCS sig", "V2 dual-key, ECDSA sig", "V3 frame-ready, via 4337",
             "Bunker mode (rotating ECDSA)", "SimpleSphincsAccount"]:
    labels += [f"{name}: deploy + transfer", f"{name}: transfer", f"{name}: transfer"]
labels += ["SimpleSphincsAccount: recovery-key exit"]
name = "ECDSA SimpleAccount (baseline)"
labels += [f"{name}: deploy + transfer", f"{name}: transfer", f"{name}: transfer"]

txs = [(t, r) for t, r in zip(run["transactions"], run["receipts"])
       if t["transactionType"] == "CALL" and len(t["transaction"].get("input") or "0x") > 2]  # not CREATEs or fundings
print(f"{'transaction':48s} {'gasUsed':>9s} {'calldata':>9s} {'intrinsic':>9s} {'7623 floor':>10s} {'validateUserOp':>14s}")
for (t, r), label in zip(txs, labels):
    data = bytes.fromhex(t["transaction"]["input"][2:])
    z = data.count(0); nz = len(data) - z
    std = 21000 + 4 * z + 16 * nz          # intrinsic gas, standard calldata pricing
    floor = 21000 + 10 * (z + 4 * nz)      # EIP-7623 calldata floor (Prague)
    v = ""
    if "handleOps" in (t.get("function") or ""):
        tr = call("debug_traceTransaction", [r["transactionHash"], {"tracer": "callTracer"}])
        node = find(tr, VALIDATE)
        if node: v = f"{int(node['gasUsed'], 16):,}"
    else:
        v = f"exec {int(r['gasUsed'], 16) - std:,}" if int(r['gasUsed'], 16) > floor else "floor-bound"
    print(f"{label:48s} {int(r['gasUsed'], 16):>9,} {len(data):>8,}B {std:>9,} {floor:>10,} {v:>14s}")
PY
