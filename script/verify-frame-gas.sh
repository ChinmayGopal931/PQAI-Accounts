#!/usr/bin/env bash
# Gas of the account's side of an EIP-8141 VERIFY frame (proxy -> receive -> helper), from a
# debug_traceCall on anvil with the emulator build of the helper and a stateless emulator, for:
#   V3 (LeanSphincsFrameAccount) and SimpleSphincsAccount, approving on a leanSPHINCS claim;
#   SimpleBunkerModeAccount, approving on a secp256k1 claim after checking the rotation frame.
# Prints the execution gas by call depth; depth 4 is the emulator, which stands in for the
# 2-3 gas EIP-8141 opcodes of a real frame.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=8551; R=http://127.0.0.1:$PORT
anvil --port $PORT --silent & AP=$!
trap 'kill $AP' EXIT
sleep 1
export BUNDLER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
OUT=$(forge script script/VerifyFrameTrace.s.sol --tc VerifyFrameTrace --offline --rpc-url $R --broadcast --non-interactive 2>&1)
get() { echo "$OUT" | awk -v k="$1" '$1==k{print $2}'; }
EMU=$(get emu); F3=$(get v3factory); FB=$(get bunkerfactory); FS=$(get sphincsfactory); SC=$(get senderCreator)
E=0x00000000000000000000000000000000008141E0
cast rpc --rpc-url $R anvil_setCode $E "$(cast code --rpc-url $R $EMU)" >/dev/null
PK=$(LEANSPHINCS_CACHE=cache/leansphincs python3 signers/leansphincs-ethlib/leansphincs.py keygen 0x$(printf "%064x" 1))
cast rpc --rpc-url $R anvil_impersonateAccount $SC >/dev/null
cast rpc --rpc-url $R anvil_setBalance $SC 0xde0b6b3a7640000 >/dev/null
KEY=$(cast wallet address 0x$(printf "%064x" 7)); NEXT=$(cast wallet address 0x$(printf "%064x" 8)); EMERG=$(cast wallet address 0x$(printf "%064x" 9))
RK=$(cast wallet address 0x$(printf "%064x" 10))

cast send --rpc-url $R --unlocked --from $SC $F3 "createAccount(bytes32,uint256)" $PK 0 >/dev/null
A3=$(cast call --rpc-url $R $F3 "getAddress(bytes32,uint256)(address)" $PK 0)
cast send --rpc-url $R --unlocked --from $SC $FB "createAccount(address[],uint256)" "[$KEY,$EMERG]" 0 >/dev/null
AB=$(cast call --rpc-url $R $FB "getAddress(address[],uint256)(address)" "[$KEY,$EMERG]" 0)
cast send --rpc-url $R --unlocked --from $SC $FS "createAccount(bytes32,address,uint256)" $PK $RK 0 >/dev/null
AS=$(cast call --rpc-url $R $FS "getAddress(bytes32,address,uint256)(address)" $PK $RK 0)

trace() { # name account proofTarget proofLen nextExec nextState nextData
  cast send --rpc-url $R --unlocked --from $SC $E "set(address,uint256,address,uint256,uint256,bytes)" $3 $4 $2 $5 $6 $7 >/dev/null
  python3 - $R $2 "$1" <<'PY'
import json, sys, urllib.request, collections
R, A, name = sys.argv[1:4]
req = {"jsonrpc": "2.0", "id": 1, "method": "debug_traceCall", "params": [
    {"from": "0x00000000000000000000000000000000000000aa", "to": A, "data": "0x", "gas": "0x100000"}, "latest",
    {"disableStorage": True, "disableMemory": True, "disableStack": True}]}
r = json.load(urllib.request.urlopen(urllib.request.Request(R, json.dumps(req).encode(), {"Content-Type": "application/json"})))["result"]
assert not r["failed"], name
by = collections.Counter(); emu_calls = 0
for l in r["structLogs"]:
    if l["op"] in ("CALL", "DELEGATECALL", "STATICCALL"):
        if l["depth"] == 3: emu_calls += 1
    else:
        by[l["depth"]] += l["gasCost"]
total = r["gas"] - 21000
print(f"{name}: exec gas without the 21000 intrinsic {total:,}; emulator (depth 4, absent in a real frame) {by[4]:,}; "
      f"{emu_calls} emulator calls (1 cold, rest warm) stand in for as many 2-3 gas opcodes")
for d in (1, 2, 3): print(f"  depth {d}  {by[d]:>6,}  (opcodes other than calls)")
PY
}
trace "V3 LeanSphincsFrameAccount" $A3 0x0000000000000000000000000000000000000012 7804 0 0 0x
trace "SimpleSphincsAccount (leanSPHINCS claim)" $AS 0x0000000000000000000000000000000000000012 7804 0 0 0x
trace "SimpleBunkerModeAccount (secp256k1 claim + rotation frame)" $AB 0x0000000000000000000000000000000000000013 129 60000 100000 \
  $(cast calldata "rotateSigner(address,address)" $KEY $NEXT)
