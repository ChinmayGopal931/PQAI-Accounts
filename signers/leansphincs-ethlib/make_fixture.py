#!/usr/bin/env python3
"""Write test/fixtures/ethlib-leansphincs-verify.json from the EthLib verify vectors whose
inputs have the right lengths (the others are length rejections, which the Solidity verifier
handles by reverting)."""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_vectors import load, HERE  # noqa: E402
out = []
d = os.path.join(HERE, "verify")
for case in sorted(os.listdir(d)):
    if not os.path.isdir(os.path.join(d, case)):
        continue
    v = load(os.path.join(d, case, "data.yaml"))
    if v["output"] == "null":
        continue
    out.append({"name": case, "publicKey": v["public_key"], "message": v["message"],
                "signature": v["signature"], "valid": v["output"] == "true"})
json.dump({"source": "ethereum/EthLib@f0e41b61ed6349f7ae35e8a4528c7da847bf27a8 tests/cryptography/sphincs/verify (CC0-1.0)",
           "vectors": out}, open(sys.argv[1], "w"), indent=1)
print(len(out), "vectors")
