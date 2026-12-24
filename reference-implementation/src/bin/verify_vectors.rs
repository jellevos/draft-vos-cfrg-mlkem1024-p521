//! Test vector verification binary

use mlkem1024_p521::test_vectors::{
    TestVectors, verify_hybrid_vector, verify_invalid_element_vector, verify_random_scalar_vector,
};
use std::{env, fs, process};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <test_vectors.json>", args[0]);
        process::exit(1);
    }

    let content = fs::read_to_string(&args[1]).unwrap_or_else(|err| {
        eprintln!("Error reading file {}: {}", args[1], err);
        process::exit(1);
    });
    let vectors: TestVectors = serde_json::from_str(&content).unwrap_or_else(|err| {
        eprintln!("Error parsing JSON: {}", err);
        process::exit(1);
    });

    let mut failures = 0;

    for (i, v) in vectors.mlkem1024_p521.iter().enumerate() {
        if let Err(err) = verify_hybrid_vector(v) {
            println!("MLKEM1024-P521 vector #{} failed: {:?}", i, err);
            failures += 1;
        }
    }

    for (i, v) in vectors.p521_random_scalar.iter().enumerate() {
        if let Err(err) = verify_random_scalar_vector(v) {
            println!("P-521 RandomScalar vector #{} failed: {}", i, err);
            failures += 1;
        }
    }

    for (i, v) in vectors.p521_invalid_element.iter().enumerate() {
        if let Err(err) = verify_invalid_element_vector(v) {
            println!("P-521 invalid element vector #{} failed: {}", i, err);
            failures += 1;
        }
    }

    let total = vectors.mlkem1024_p521.len()
        + vectors.p521_random_scalar.len()
        + vectors.p521_invalid_element.len();
    if failures == 0 {
        println!("All {} test vectors verified successfully", total);
    } else {
        println!("{} of {} test vectors failed verification", failures, total);
        process::exit(1);
    }
}
