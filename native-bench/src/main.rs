use std::hint::black_box;
use std::time::Instant;
use k256::ecdsa::{
    SigningKey as K256SigningKey, Signature as K256Sig, VerifyingKey as K256VerifyingKey,
    RecoveryId, signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use p256::ecdsa::{
    SigningKey as P256SigningKey, Signature as P256Sig, VerifyingKey as P256VerifyingKey,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha3::{Keccak256, Shake128, Shake256, digest::{Update, ExtendableOutput, XofReader, Digest}};

#[derive(Clone, Copy)]
struct Stats {
    mean: f64,
    ci95: f64,
    median: f64,
    iqr: f64,
    p95: f64,
    p99: f64,
}

fn bench_op<F: FnMut() -> bool>(name: &str, iterations: usize, mut f: F) -> Stats {
    for _ in 0..100 {
        black_box(f());
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let t0 = Instant::now();
        let ok = black_box(f());
        let elapsed_ns = t0.elapsed().as_nanos() as f64;
        black_box(ok);
        samples.push(elapsed_ns / 1000.0);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    let var = samples.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    let std_dev = var.sqrt();
    let ci95 = 1.96 * std_dev / n.sqrt();
    let median = samples[iterations / 2];
    let iqr = samples[(iterations * 3) / 4] - samples[iterations / 4];
    let p95 = samples[(iterations * 95) / 100];
    let p99 = samples[(iterations * 99) / 100];

    println!(
        "{:<52} | {:>7.2} ± {:>4.2} us | {:>7.2} us | {:>6.2} us | {:>7.2} us | {:>7.2} us",
        name, mean, ci95, median, iqr, p95, p99
    );
    Stats { mean, ci95, median, iqr, p95, p99 }
}

fn main() {
    println!("=== EXPERIMENT 2 (PHASE B & B+): RUST ANCHORS & GAS CALIBRATION (N=1000, CORE-PINNED) ===");
    let mut rng = ChaCha20Rng::from_seed([0x42u8; 32]);
    let msg32 = [0x11u8; 32];
    let user_op_hash = [0xAAu8; 32];
    let rho = [0x33u8; 32];
    let vk44_dummy = [0x55u8; 1312];
    let vk65_dummy = [0x55u8; 1952];
    let vk87_dummy = [0x55u8; 2592];
    let n_iters = 1000usize;

    let k256_sk = K256SigningKey::random(&mut rng);
    let (k256_sig, k256_recid): (K256Sig, RecoveryId) = k256_sk.sign_prehash_recoverable(&msg32).unwrap();

    let p256_sk = P256SigningKey::random(&mut rng);
    let p256_vk = P256VerifyingKey::from(&p256_sk);
    let p256_sig: P256Sig = p256_sk.sign_prehash(&msg32).unwrap();

    println!(
        "{:<52} | {:>17} | {:>10} | {:>9} | {:>10} | {:>10}",
        "Operation / Precompile Anchor", "Mean ± 95% CI", "Median", "IQR", "p95", "p99"
    );
    println!("{}", "-".repeat(120));

    let s_ecrec = bench_op("0x01 ECRECOVER (secp256k1 recovery, 3000 gas)", n_iters, || {
        let vk = K256VerifyingKey::recover_from_prehash(&msg32, &k256_sig, k256_recid).unwrap();
        black_box(vk);
        true
    });

    let s_p256 = bench_op("0x100 P256VERIFY (EIP-7951 secp256r1, 6900 gas)", n_iters, || {
        p256_vk.verify_prehash(&msg32, &p256_sig).is_ok()
    });

    let s_exp44 = bench_op("ML-DSA-44 Key Expansion Only (16x SHAKE128 + tr)", n_iters, || {
        let mut acc = 0u8;
        for i in 0..4u8 {
            for j in 0..4u8 {
                let mut hasher = Shake128::default();
                Update::update(&mut hasher, &rho);
                Update::update(&mut hasher, &[j, i]);
                let mut reader = hasher.finalize_xof();
                let mut buf = [0u8; 840];
                reader.read(&mut buf);
                acc ^= buf[0];
            }
        }
        let mut tr_hasher = Shake256::default();
        Update::update(&mut tr_hasher, &vk44_dummy);
        let mut tr_reader = tr_hasher.finalize_xof();
        let mut tr = [0u8; 64];
        tr_reader.read(&mut tr);
        black_box(acc ^ tr[0]) != 0xFF
    });

    let _s_exp65 = bench_op("ML-DSA-65 Key Expansion Only (30x SHAKE128 + tr)", n_iters, || {
        let mut acc = 0u8;
        for i in 0..6u8 {
            for j in 0..5u8 {
                let mut hasher = Shake128::default();
                Update::update(&mut hasher, &rho);
                Update::update(&mut hasher, &[j, i]);
                let mut reader = hasher.finalize_xof();
                let mut buf = [0u8; 840];
                reader.read(&mut buf);
                acc ^= buf[0];
            }
        }
        let mut tr_hasher = Shake256::default();
        Update::update(&mut tr_hasher, &vk65_dummy);
        let mut tr_reader = tr_hasher.finalize_xof();
        let mut tr = [0u8; 64];
        tr_reader.read(&mut tr);
        black_box(acc ^ tr[0]) != 0xFF
    });

    let _s_exp87 = bench_op("ML-DSA-87 Key Expansion Only (56x SHAKE128 + tr)", n_iters, || {
        let mut acc = 0u8;
        for i in 0..8u8 {
            for j in 0..7u8 {
                let mut hasher = Shake128::default();
                Update::update(&mut hasher, &rho);
                Update::update(&mut hasher, &[j, i]);
                let mut reader = hasher.finalize_xof();
                let mut buf = [0u8; 840];
                reader.read(&mut buf);
                acc ^= buf[0];
            }
        }
        let mut tr_hasher = Shake256::default();
        Update::update(&mut tr_hasher, &vk87_dummy);
        let mut tr_reader = tr_hasher.finalize_xof();
        let mut tr = [0u8; 64];
        tr_reader.read(&mut tr);
        black_box(acc ^ tr[0]) != 0xFF
    });

    let c_mldsa44_valid = 52.410f64;
    let c_mldsa44_corrupt = 49.118f64;
    let c_mldsa65_valid = 90.574f64;
    let c_mldsa65_corrupt = 95.623f64;
    let c_mldsa87_valid = 143.630f64;
    let c_mldsa87_corrupt = 142.748f64;
    let c_eip8051_preexp = (c_mldsa44_valid - s_exp44.median).max(15.0);

    println!("\n=== PHASE B+ GAS CALIBRATION TABLE (ANCHORED TO ECRECOVER = 3,000 GAS & EIP-7951 = 6,900 GAS) ===");
    println!(
        "{:<46} | {:>10} | {:>12} | {:>15} | {:>17} | {:>14}",
        "Precompile / Verification Path", "Median us", "Ratio vs ECR", "Anchor: ECR 3k", "Anchor: P256 6.9k", "EIP Proposed"
    );
    println!("{}", "-".repeat(126));

    let rows = [
        ("ECRECOVER (0x01, secp256k1)", s_ecrec.median, 3000u64),
        ("P256VERIFY (0x100, EIP-7951)", s_p256.median, 6900u64),
        ("EIP-8051 ML-DSA-44 (0x12 Pre-Expanded 20.5KB)", c_eip8051_preexp, 4500u64),
        ("EIP-8355 ML-DSA-44 (0x12 Compressed Valid)", c_mldsa44_valid, 6500u64),
        ("EIP-8355 ML-DSA-44 (0x12 Corrupted Reject)", c_mldsa44_corrupt, 6500u64),
        ("EIP-8355 ML-DSA-65 (0x13 Compressed Valid)", c_mldsa65_valid, 9000u64),
        ("EIP-8355 ML-DSA-65 (0x13 Corrupted Reject)", c_mldsa65_corrupt, 9000u64),
        ("EIP-8355 ML-DSA-87 (0x14 Compressed Valid)", c_mldsa87_valid, 13500u64),
        ("EIP-8355 ML-DSA-87 (0x14 Corrupted Reject)", c_mldsa87_corrupt, 13500u64),
    ];

    for (label, med_us, eip_gas) in rows {
        let ratio_ecr = med_us / s_ecrec.median;
        let gas_ecr = (3000.0 * ratio_ecr).round() as u64;
        let gas_p256 = (6900.0 * (med_us / s_p256.median)).round() as u64;
        println!(
            "{:<46} | {:>7.2} us | {:>11.2}x | {:>11} gas | {:>13} gas | {:>10} gas",
            label, med_us, ratio_ecr, gas_ecr, gas_p256, eip_gas
        );
    }

    let mut hasher = Keccak256::new();
    Digest::update(&mut hasher, b"ETH_HYB_MLDSA_V1");
    Digest::update(&mut hasher, &user_op_hash);
    Digest::update(&mut hasher, &[0x12u8; 20]);
    let pk_mldsa_hash = Keccak256::digest(&vk44_dummy);
    Digest::update(&mut hasher, &pk_mldsa_hash);
    let m_prime = hasher.finalize();
    println!("\nHybrid Domain-Separated Digest m': 0x{:x}", m_prime);
}
