#!/usr/bin/env python3
"""
Experiment 4A (Dec 2026 Aligned):
Matches canonical BASE_NO_WITNESS_BYTES = 137 (550 WU SegWit base) from Exp 4A
and adds the Dec 7, 2026 Delving Bitcoin P2MR design (P-521 transitional leaf +
SHRINCS backup leaf + soft-fork Tripwire).
"""

BLOCK_WEIGHT_LIMIT = 4_000_000
BLOCK_INTERVAL_SEC = 600.0
BASE_NO_WITNESS_BYTES = 137
BASE_WU = BASE_NO_WITNESS_BYTES * 4 + 2  # 548 + 2 B SegWit marker/flag = 550 WU

# Depth-1 P2MR control block = 1 B leaf version + 32 B sibling hash = 33 B
# P-521 raw: 132 B sig + 67 B compressed pk + 33 B ctrl + 8 B script/varints = 240 B (247 B w/ DER sig)
SCENARIOS = [
    ("P2TR Key-Path Baseline (BIP-341)",                   66),
    ("P2MR Pure Schnorr (Depth-1, SIGHASH_DEFAULT)",      135),
    ("P2MR + P-521 Leaf (Dec 7 pre-Tripwire, raw sig)",   240),
    ("P2MR + P-521 Leaf (Dec 7 pre-Tripwire, DER sig)",   247),
    ("P2MR SHRINCS Stateful Min (Depth-1, 548B sig)",     650),
    ("P2MR Pure ML-DSA-44 (Depth-1, 2421B sig)",        3_778),
    ("P2MR Hybrid AND: ML-DSA-44 + Schnorr (Depth-1)",  3_878),
    ("P2MR SHRINCS Stateful Max (Depth-1, 4619B sig)",  4_721),
    ("P2MR Hybrid AND: ML-DSA-65 + Schnorr (Depth-1)",  5_407),
    ("P2MR SHRINCS Stateless Fallback (post-Tripwire)", 5_879),
]

print(f"{'Scheme / Output Type':50s} | {'Wit B':>5s} | {'vSize':>8s} | {'BTC WU':>6s} | {'Tx/Blk':>6s} | {'TPS':>5s}")
print("-" * 95)
for name, wit_b in SCENARIOS:
    tx_wu = BASE_WU + wit_b
    vb = tx_wu / 4.0
    tx_per_blk = BLOCK_WEIGHT_LIMIT // tx_wu
    tps = tx_per_blk / BLOCK_INTERVAL_SEC
    print(f"{name:50s} | {wit_b:5d} | {vb:6.1f}vB | {tx_wu:6d} | {tx_per_blk:6d} | {tps:5.2f}")
