//! Test vector to Markdown converter binary

use mlkem1024_p521::test_vectors::TestVectors;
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

    println!("## MLKEM1024-P521 Test Vectors");
    println!();
    for v in &vectors.mlkem1024_p521 {
        println!("~~~");
        print_field("seed", &v.seed);
        print_field("randomness", &v.randomness);
        print_field("encapsulation_key", &v.encapsulation_key);
        print_field("decapsulation_key", &v.decapsulation_key);
        print_field("decapsulation_key_pq", &v.decapsulation_key_pq);
        print_field("decapsulation_key_t", &v.decapsulation_key_t);
        print_field("ciphertext", &v.ciphertext);
        print_field("shared_secret", &v.shared_secret);
        println!("~~~");
        println!();
    }

    println!("## P-521 RandomScalar Test Vectors");
    println!();
    for v in &vectors.p521_random_scalar {
        println!("{}:", v.description);
        println!();
        println!("~~~");
        print_field("seed", &v.seed);
        match &v.scalar {
            Some(scalar) => println!("{}", format_hex_field("scalar", scalar)),
            None => println!("scalar = (RandomScalar fails)"),
        }
        println!("~~~");
        println!();
    }

    println!("## P-521 Invalid Element Test Vectors");
    println!();
    for v in &vectors.p521_invalid_element {
        println!("{}:", v.description);
        println!();
        println!("~~~");
        print_field("element", &v.element);
        println!("~~~");
        println!();
    }
}

fn print_field(label: &str, value: &[u8]) {
    println!("{}", format_hex_field(label, &hex::encode(value)));
}

/// Format a hex string as `label = hex`, wrapped at 64 columns.  This matches
/// the formatting of the test vectors in draft-irtf-cfrg-concrete-hybrid-kems.
fn format_hex_field(label: &str, hex_str: &str) -> String {
    const WIDTH: usize = 64;
    let prefix = format!("{} = ", label);
    let indent = " ".repeat(prefix.len());

    let mut result = prefix.clone();
    let mut remaining = hex_str;
    let mut line_len = WIDTH - prefix.len();
    loop {
        let take = remaining.len().min(line_len);
        result.push_str(&remaining[..take]);
        remaining = &remaining[take..];
        if remaining.is_empty() {
            break;
        }
        result.push('\n');
        result.push_str(&indent);
        line_len = WIDTH - indent.len();
    }
    result
}
