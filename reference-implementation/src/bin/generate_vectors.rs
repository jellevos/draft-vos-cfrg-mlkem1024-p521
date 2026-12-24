//! Test vector generation binary

fn main() {
    eprintln!("Generating test vectors for MLKEM1024-P521...");
    let vectors = mlkem1024_p521::test_vectors::generate();
    println!("{}", serde_json::to_string_pretty(&vectors).unwrap());
}
