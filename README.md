# Quantum-Hardened Blockchains — Thesis Lab Artefacts

Reproducibility scripts, smart contracts, native benchmarks, and archived raw logs for the MSc thesis:
*Quantum-Hardened Blockchains: Evaluation of a Backwards-Compatible Hybrid PQC Migration Design for Bitcoin and Ethereum* (International Hellenic University, December 2026 baseline).

## Layout
- `var-analysis/` — Experiment 1 (Shor resource sensitivity & VaR), Experiment 2 Phase A Glamsterdam projection (`EIP-7954` + `EIP-8037`), and Experiment 4 (Bitcoin 4M-WU rescaling & Ethereum `EIP-7623`/`EIP-7976` calldata floors).
- `eth-hybrid-wallet/` — `HybridPQAccount.sol` and `HybridPQAccount.t.sol` (drop into `fireblocks/evm-ml-dsa-verifier` at commit `cca262b5` and run `forge test --match-path test/HybridPQAccount.t.sol --gas-report -vv`).
- `native-bench/` — Core-pinned (`taskset -c 2`) C/ASM and RustCrypto latency calibration harnesses.
- `btc-p2mr-test/` — `feature_p2mr_hybrid_leaf.py` functional test suite targeting `btq-ag/btq-core` at `v0.5.0-testnet` (`14752190a5e5`) and `v0.6.0` master (`d97b87bffc`).
- `logs/` — Archived raw laboratory outputs and `SHA256SUMS.txt` matching Appendix A (Table A.3).

## Integrity Check
```bash
cd logs && sha256sum -c SHA256SUMS.txt
```
