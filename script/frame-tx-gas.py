#!/usr/bin/env python3
"""Gas of a leanSPHINCS frame transaction from LeanSphincsFrameAccount, by the formulas of EIP-8141
(lightclient/EIPs 040e94a, "Gas Accounting"), for a plain ETH transfer:

    [proof: PROOF -> verifier, data = pk || 0 || sig(7740)]
    [self_verify: VERIFY -> sender, flags 3, empty data]
    [user_op: SENDER -> recipient, value > 0, empty data]

Frame execution figures are inputs: the PROOF frame is charged its whole limit; the VERIFY figure
is the account side measured by script/verify-frame-gas.sh less the emulator's share; a transfer
to an existing account costs its cold access.
"""
FRAME_TX_INTRINSIC_COST, FRAME_TX_PER_FRAME_COST, TX_VALUE_COST = 12000, 475, 6000
STANDARD_TOKEN_COST, TOTAL_COST_FLOOR_PER_TOKEN = 4, 16
MAX_VERIFY_GAS = 100_000

pk = bytes(range(1, 33))            # any key: 32 non-zero bytes
claim = pk + bytes(32)              # msg = 0: the canonical signature hash
proof_len = 7740

def tokens_in(data):
    z = data.count(0)
    return z + 4 * (len(data) - z)

frames = 3
frame_data_cost = STANDARD_TOKEN_COST * (tokens_in(claim) + 4 * proof_len)   # proof priced as all non-zero
intrinsic = FRAME_TX_INTRINSIC_COST + frames * FRAME_TX_PER_FRAME_COST + frame_data_cost + TX_VALUE_COST
floor = (FRAME_TX_INTRINSIC_COST + frames * FRAME_TX_PER_FRAME_COST + TX_VALUE_COST
         + TOTAL_COST_FLOOR_PER_TOKEN * 4 * (len(claim) + proof_len))

VERIFY = 12_300     # account side of the VERIFY frame, script/verify-frame-gas.sh less the emulator (see README "Gas")
TRANSFER = 2_600    # SENDER frame: cold access to an existing recipient
cases = {
    "enshrined LEANSPHINCS_VERIFIER": 13_200 + 100,      # protocol cost + warm entry access
    "contract verifier (LeanSphincsProofVerifier)": 98_624 + 2_600 + 100,  # exec + cold entry + slack
}
print(f"intrinsic {intrinsic:,}  (proof frame data {frame_data_cost:,})   calldata floor {floor:,}")
for name, proof in cases.items():
    standard = intrinsic + proof + VERIFY + TRANSFER
    prefix = proof + VERIFY
    print(f"{name}:")
    print(f"  standard {standard:,}  floor {floor:,}  -> gas_used {max(standard, floor):,}"
          f"   validation prefix {prefix:,} ({'within' if prefix <= MAX_VERIFY_GAS else 'over'} MAX_VERIFY_GAS {MAX_VERIFY_GAS:,})")

# the same calldata pricing applied to a ERC-4337 handleOps carrying one leanSPHINCS UserOperation
handle_ops_bytes = 8452
print(f"ERC-4337 handleOps ({handle_ops_bytes:,} B) at the EIP-7976 floor (64 gas/byte): {21000 + 64 * handle_ops_bytes:,}")
