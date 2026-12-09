#!/usr/bin/env python3
"""
Experiment 2 (Phase A Glamsterdam Projection):
Compares Osaka (EIP-170 24 KiB, 200 gas/B code deposit) vs. Glamsterdam
(EIP-7954 64 KiB cap, EIP-8037 CPSB = 1,530 state gas/B, 195,600 CREATE base)
for pkBlob contract deployment vs. EIP-8355 compressed keys.
"""

OSAKA_CAP = 24_576
GLAM_CAP = 65_536          # EIP-7954 (64 KiB)
OSAKA_DEPOSIT_PER_B = 200
OSAKA_CREATE_BASE = 32_000
GLAM_CPSB = 1_530          # EIP-8037 state gas per byte
GLAM_CREATE_EXEC = 12_000
GLAM_NEW_ACC_STATE = 120 * GLAM_CPSB  # 183,600 state gas

# (Label, runtime_bytes, layout_note)
TARGETS = [
    ("ML-DSA-44 pkBlob (64B tr + 0x00)",       20_545, "Unpacked 32-bit"),
    ("ML-DSA-65 pkBlob (64B tr + 0x00)",       36_929, "Unpacked 32-bit"),
    ("ML-DSA-87 pkBlob (23-bit packed 64B tr)",47_168, "23-bit packed"),
    ("ML-DSA-87 pkBlob (64B tr unpacked)",     65_600, "Unpacked 32-bit"),
    ("ML-DSA-87 pkBlob (64B tr + 0x00)",       65_601, "Unpacked 32-bit"),
    ("EIP-8355 ML-DSA-44 compressed (cached)",  1_312, "Optional SSTORE2"),
    ("EIP-8355 ML-DSA-65 compressed (cached)",  1_952, "Optional SSTORE2"),
    ("EIP-8355 ML-DSA-87 compressed (cached)",  2_592, "Optional SSTORE2"),
]

print(f"{'Artifact':40s} | {'Bytes':>6s} | {'Osaka':>7s} | {'Osaka Dep.Gas':>13s} | {'EIP-7954':>8s} | {'Glam State+Create Gas':>21s}")
print("-" * 108)
for label, sz, _ in TARGETS:
    o_ok = "PASS" if sz <= OSAKA_CAP else "FAIL"
    g_ok = "PASS" if sz <= GLAM_CAP else f"FAIL(+{sz-GLAM_CAP}B)"
    o_gas = OSAKA_CREATE_BASE + sz * OSAKA_DEPOSIT_PER_B
    g_gas = GLAM_CREATE_EXEC + GLAM_NEW_ACC_STATE + sz * GLAM_CPSB
    print(f"{label:40s} | {sz:6,d} | {o_ok:>7s} | {o_gas:13,d} | {g_ok:>8s} | {g_gas:21,d}")
