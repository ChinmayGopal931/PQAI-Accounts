#!/usr/bin/env python3
"""Check leansphincs.py against EthLib's test vectors at f0e41b61 (vectors/, CC0-1.0,
copied from ethereum/EthLib tests/cryptography/sphincs/). null output = input rejected."""
import os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import leansphincs as L

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")

def load(path):
    d = {}
    for line in open(path):
        m = re.match(r"\s*(\w+): (?:'(0x[0-9a-f]*)'|(null|true|false))", line)
        if m:
            d[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    return d

def hx(s): return bytes.fromhex(s[2:])

def main():
  ok = True
  for op in ("key_gen", "verify", "sign"):
      for case in sorted(os.listdir(os.path.join(HERE, op))):
          p = os.path.join(HERE, op, case, "data.yaml")
          if not os.path.exists(p): continue
          v = load(p); t = time.time()
          try:
              if op == "key_gen": got = "0x" + L.key_gen(hx(v["seed"])).hex()
              elif op == "sign": got = "0x" + L.sign(hx(v["seed"]), hx(v["message"])).hex()
              else: got = "true" if L.verify(hx(v["public_key"]), hx(v["message"]), hx(v["signature"])) else "false"
          except ValueError:
              got = "null"
          res = got == v["output"]
          ok &= res
          print(f"{'ok  ' if res else 'FAIL'} {op}/{case} ({time.time()-t:.1f}s)")
  print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)


if __name__ == "__main__":
  main()
