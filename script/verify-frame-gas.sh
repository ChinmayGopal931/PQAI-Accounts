#!/usr/bin/env bash
# Gas of the account's side of an EIP-8141 VERIFY frame (proxy -> receive -> helper), from a
# debug_traceCall on anvil with the emulator build of the helper and a stateless emulator. Prints
# the execution gas by call depth; depth 4 is the emulator itself and the helper's calls into it
# (one cold, six warm) stand in for seven 2-3 gas EIP-8141 opcodes.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=8551; R=http://127.0.0.1:$PORT
anvil --port $PORT --silent & AP=$!
trap 'kill $AP' EXIT
sleep 1
export BUNDLER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
OUT=$(forge script script/VerifyFrameTrace.s.sol --tc VerifyFrameTrace --offline --rpc-url $R --broadcast --non-interactive 2>&1)
EMU=$(echo "$OUT" | awk '/emu /{print $2}'); F=$(echo "$OUT" | awk '/factory /{print $2}'); SC=$(echo "$OUT" | awk '/senderCreator/{print $2}')
cast rpc --rpc-url $R anvil_setCode 0x00000000000000000000000000000000008141E0 "$(cast code --rpc-url $R $EMU)" >/dev/null
PK=$(LEANSPHINCS_CACHE=cache/leansphincs python3 signers/leansphincs-ethlib/leansphincs.py keygen 0x$(printf "%064x" 1))
cast rpc --rpc-url $R anvil_impersonateAccount $SC >/dev/null
cast rpc --rpc-url $R anvil_setBalance $SC 0xde0b6b3a7640000 >/dev/null
cast send --rpc-url $R --unlocked --from $SC $F "createAccount(bytes32,uint256)" $PK 0 >/dev/null
A=$(cast call --rpc-url $R $F "getAddress(bytes32,uint256)(address)" $PK 0)
python3 - $R $A <<'PY'
import json, sys, urllib.request, collections
R, A = sys.argv[1:3]
req = {"jsonrpc": "2.0", "id": 1, "method": "debug_traceCall", "params": [
    {"from": "0x00000000000000000000000000000000000000aa", "to": A, "data": "0x", "gas": "0x100000"}, "latest",
    {"disableStorage": True, "disableMemory": True, "disableStack": True}]}
r = json.load(urllib.request.urlopen(urllib.request.Request(R, json.dumps(req).encode(), {"Content-Type": "application/json"})))["result"]
assert not r["failed"]
by = collections.Counter()
for l in r["structLogs"]:
    if l["op"] not in ("CALL", "DELEGATECALL", "STATICCALL"):
        by[l["depth"]] += l["gasCost"]
total = r["gas"] - 21000
names = {1: "proxy (ERC1967)", 2: "LeanSphincsFrameAccount.receive", 3: "LeanSphincsFrameVerify helper", 4: "emulator (absent in a real frame)"}
print(f"exec gas, without the 21000 intrinsic: {total:,}")
for d in sorted(by): print(f"  depth {d}  {names.get(d, ''):36s} {by[d]:>6,}  (opcodes other than calls)")
print(f"  calls (2 cold delegatecalls; 7 calls to the emulator)  {total - sum(by.values()):>6,}")
PY
