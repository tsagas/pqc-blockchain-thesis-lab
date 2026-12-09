#!/usr/bin/env python3
"""
Experiment 4: Parametric Network Impact Model for Bitcoin (BIP-360 P2MR) and
Ethereum Account Abstraction (Osaka EIP-7623 vs. Glamsterdam EIP-7976 Calldata Floors)
"""
# 1-in-2-out SegWit tx non-witness bytes:
# 4B version + 1B vin_cnt + 41B vin + 1B vout_cnt + 2*43B P2TR/P2MR vouts + 4B locktime = 137 B
BASE_NO_WITNESS_BYTES = 137
MARKER_FLAG_BYTES = 2
BTC_MAX_BLOCK_WEIGHT = 4_000_000
BTQ_MAX_BLOCK_WEIGHT = 8_000_000

print("=== EXPERIMENT 4A: BITCOIN MAINNET BLOCK-WEIGHT & TPS RESCALING (4M WU LIMIT, 600s BLOCKS) ===")
print(f"{'Scheme / Output Type':<48} | {'Wit B':>6} | {'vSize':>8} | {'BTC WU':>7} | {'BTQ WU':>7} | {'Max Tx/Blk':>10} | {'Mainnet TPS':>11}")
print("-" * 112)

btc_schemes = [
    ("P2TR Key-Path Baseline (BIP-341)", 66),
    ("P2MR Pure Schnorr (Depth-1, SIGHASH_DEFAULT)", 135),
    ("P2MR Pure Schnorr (Depth-1, Explicit Sighash)", 136),
    ("P2MR SHRINCS Stateful Min (Depth-1, 548B sig)", 650),
    ("P2MR Pure ML-DSA-44 (Depth-1, 2421B sig)", 3778),
    ("P2MR Hybrid AND: ML-DSA-44 + Schnorr (Depth-1)", 3878),
    ("P2MR SHRINCS Stateful Max (Depth-1, 4619B sig)", 4721),
    ("P2MR Hybrid AND: ML-DSA-65 + Schnorr (Depth-1)", 5407),
    ("P2MR SHRINCS Stateless Fallback (Depth-1, 5777B)", 5879),
]

for name, wit_bytes in btc_schemes:
    total_wit = MARKER_FLAG_BYTES + wit_bytes
    btc_weight = BASE_NO_WITNESS_BYTES * 4 + total_wit * 1
    btc_vsize = btc_weight / 4.0
    btq_weight = BASE_NO_WITNESS_BYTES * 16 + total_wit * 1
    max_tx_per_block = BTC_MAX_BLOCK_WEIGHT // btc_weight
    btc_tps = max_tx_per_block / 600.0
    print(f"{name:<48} | {wit_bytes:6d} | {btc_vsize:6.1f}vB | {btc_weight:7d} | {btq_weight:7d} | {max_tx_per_block:10d} | {btc_tps:11.2f}")

print("\n=== EXPERIMENT 4B: ETHEREUM L1 CALLDATA & L2 BLOB IMPACT (OSAKA VS. GLAMSTERDAM EIP-7976) ===")
print(f"{'Ethereum AA Signature & Key Payload':<56} | {'Total B':>7} | {'Std Calldata Gas':>16} | {'Osaka EIP-7623 Floor':>20} | {'Glamsterdam EIP-7976':>20}")
print("-" * 130)

BASE_USEROP_BYTES = 320
eth_payloads = [
    ("Classical ECDSA UserOp (65B sig)", BASE_USEROP_BYTES + 65),
    ("Hybrid AND: ECDSA + ML-DSA-44 (EIP-8051 20.5KB pkBlob)", BASE_USEROP_BYTES + 65 + 2420),
    ("Hybrid AND: ECDSA + ML-DSA-44 (EIP-8355 + 1312B pk)", BASE_USEROP_BYTES + 65 + 2420 + 1312),
    ("Hybrid AND: ECDSA + ML-DSA-65 (EIP-8355 + 1952B pk)", BASE_USEROP_BYTES + 65 + 3309 + 1952),
    ("Hybrid AND: ECDSA + ML-DSA-87 (EIP-8355 + 2592B pk)", BASE_USEROP_BYTES + 65 + 4627 + 2592),
]

for label, total_b in eth_payloads:
    nonzero_b = int(round(total_b * 0.96))
    zero_b = total_b - nonzero_b
    tokens = nonzero_b * 4 + zero_b * 1
    std_gas = tokens * 4
    osaka_floor = 21000 + tokens * 10
    glam_floor = 21000 + tokens * 15
    print(f"{label:<56} | {total_b:7d} | {std_gas:12,d} gas | {osaka_floor:16,d} gas | {glam_floor:16,d} gas")
