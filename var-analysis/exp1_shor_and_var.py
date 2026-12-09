#!/usr/bin/env python3
"""
Experiment 1: Shor's Algorithm Resource Sensitivity & On-Chain Value-at-Risk (VaR) Model
Target Curve: secp256k1 (256-bit ECDLP)
"""
import math

print("=== EXPERIMENT 1A: SHOR'S ALGORITHM RESOURCE & SENSITIVITY MODEL (secp256k1) ===")
models = [
    ("Roetteler et al. (2017) [Baseline]", 2330, 1.26e11, None, None),
    ("Schrottenloher (June 2026)", 1462, 5.80e7, None, None),
    ("Google QAI (March 2026) - Low-Qubit", 1200, 9.00e7, 23.0, 12.0),
    ("Google QAI (March 2026) - Low-Gate", 1450, 7.00e7, 18.0, 9.0),
    ("IonQ (Sept 2026) - Walking Cat", 1457, 3.90e7, 25.7 * 24 * 60, 25.7 * 24 * 60),
]

print(f"{'Model':<38} | {'Logical Q':>9} | {'Toffoli Gates':>13} | {'E2E Time (min)':>14} | {'Online Pre-Primed (min)':>23}")
print("-" * 108)
for name, lq, toff, e2e, online in models:
    e2e_s = f"{e2e:14.1f}" if e2e is not None else f"{'N/A':>14}"
    on_s = f"{online:23.1f}" if online is not None else f"{'N/A':>23}"
    print(f"{name:<38} | {lq:9,d} | {toff:13.2e} | {e2e_s} | {on_s}")

print("\n--- Surface-Code Physical Qubit Sensitivity ---")
for p_phys, d_est in [(1e-3, 25), (1e-3, 27), (5e-4, 21), (1e-4, 15)]:
    for variant, lq, toff in [
        ("Google Low-Qubit (1200 LQ, 90M Toff)", 1200, 9.0e7),
        ("Google Low-Gate  (1450 LQ, 70M Toff)", 1450, 7.0e7),
    ]:
        phys_data = int(lq * 1.25 * 2 * (d_est ** 2))
        phys_fact = int(4 * 18000 * ((d_est / 27.0) ** 2))
        phys_total = phys_data + phys_fact
        e2e_min = (toff * 10.0e-6 * (d_est / 27.0) * 1.38) / 60.0
        online_min = e2e_min * 0.50
        p_btc_mempool = math.exp(-online_min / 10.0) * 100.0
        print(
            f"p={p_phys:.1e}, d={d_est:2d} | {variant} -> Phys Qubits: {phys_total:9,d} | "
            f"E2E: {e2e_min:5.1f}m | Online: {online_min:5.1f}m | BTC Mempool Win Prob: {p_btc_mempool:5.1f}%"
        )

print("\n--- Trapped-Ion qLDPC Sensitivity ---")
ion_cases = [
    ("IonQ Baseline (p_2Q=1e-4, high-rate qLDPC, 40ms meas)", 19397, 25.7),
    ("Optimistic Ion Trap (p_2Q=5e-5, faster shuttling, 15ms)", 16756, 9.6),
    ("Conservative Ion Trap (p_2Q=3e-4, lower rate qLDPC, 80ms)", 32054, 51.4),
]
for label, phys_q, days in ion_cases:
    p_win = math.exp(-(days * 24.0 * 60.0) / 10.0) * 100.0
    print(f"{label:<57} -> Phys Qubits: {phys_q:6,d} | Runtime: {days:5.1f} days | BTC Mempool Win Prob: {p_win:.2e}%")

print("\n=== EXPERIMENT 1B: ON-CHAIN VALUE AT RISK (VaR) SEGMENTATION (OCTOBER 2026) ===")
total_btc = 20_080_000  # Circulating supply ~Oct 2026 (block ~965,600; matches Glassnode 6.26M = 31.2%)
p2pk_btc = 1_720_000
p2tr_btc = 220_000
reused_btc = 4_325_000
v1_sum = p2pk_btc + p2tr_btc + reused_btc
v2_residual = total_btc - v1_sum

categories = [
    ("P2PK (Satoshi-era / early coinbase, raw pubkey in scriptPubKey)", p2pk_btc, "Vector 1 (At-Rest Immediate)"),
    ("P2TR (Taproot SegWit v1, 32B x-only tweaked pubkey in scriptPubKey)", p2tr_btc, "Vector 1 (At-Rest Immediate)"),
    ("Reused P2PKH / P2WPKH / P2SH (Pubkey revealed in prior spend input)", reused_btc, "Vector 1 (At-Rest Immediate)"),
    ("Residual Unexposed Supply (Single-Use P2PKH/P2WPKH/P2WSH/etc.)", v2_residual, "Vector 2 (On-Spend Mempool Only)"),
]
print(f"Total Circulating BTC Supply Analysed (Oct 2026): {total_btc:,d} BTC")
print(f"Total Vector 1 (Immediately Exposed Public Keys): {v1_sum:,d} BTC ({v1_sum / total_btc * 100:.2f}%)")
print("-" * 115)
for desc, btc, vec in categories:
    pct = (btc / total_btc) * 100.0
    print(f"{desc:<68} | {btc:10,d} BTC ({pct:5.2f}%) | {vec:<32}")
