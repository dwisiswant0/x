//! Times rust-uov the way bench_internal_test.go times the Go port, and prints
//! the results as Go benchmark lines for benchstat.
//!
//! Usage: uov-bench KEYGEN_ITERATIONS ITERATIONS
//!
//! Key generation runs KEYGEN_ITERATIONS times per set from a seed of zeros.
//! Signing and verifying a 256-byte message of zeros, as rust-uov's
//! benches/benchmark.rs does, and loading a compressed public key run
//! ITERATIONS times. Each operation runs once untimed first.

use std::hint::black_box;
use std::time::Instant;

use uov_signatures::{Params, PublicKey, UOV_III, UOV_IP, UOV_IS, UOV_V};

const MSG: &[u8] = &[0; 256];

/// Prints the mean time of `iterations` calls of `f` as a Go benchmark line.
fn time(name: &str, iterations: u32, mut f: impl FnMut()) {
    f();
    let start = Instant::now();
    for _ in 0..iterations {
        f();
    }
    let ns = start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations);
    println!("{name} {iterations} {ns:.0} ns/op");
}

fn main() {
    let args: Vec<u32> = std::env::args()
        .skip(1)
        .map(|arg| arg.parse().expect("an iteration count"))
        .collect();
    let [keygen_iterations, iterations] = args[..] else {
        panic!("usage: uov-bench KEYGEN_ITERATIONS ITERATIONS");
    };
    let sets: [(&str, &'static Params); 4] =
        [("UOV-Is", &UOV_IS), ("UOV-Ip", &UOV_IP), ("UOV-III", &UOV_III), ("UOV-V", &UOV_V)];
    let mut rng = rand::rng();

    for (name, params) in sets {
        time(&format!("BenchmarkKeyGen/{name}"), keygen_iterations, || {
            black_box(params.keypair_from_seed(&[0; 32]));
        });

        let (pk, sk) = params.keypair_from_seed(&[7; 32]);
        time(&format!("BenchmarkSign/{name}"), iterations, || {
            black_box(sk.sign(MSG, &mut rng).unwrap());
        });

        let sig = sk.sign(MSG, &mut rng).unwrap();
        time(&format!("BenchmarkVerify/{name}"), iterations, || {
            pk.verify(black_box(MSG), &sig).unwrap();
        });

        let compressed = sk.compressed_public_key();
        time(&format!("BenchmarkNewPublicKeyCompressed/{name}"), iterations, || {
            black_box(PublicKey::from_bytes(params, &compressed).unwrap());
        });
    }
}
