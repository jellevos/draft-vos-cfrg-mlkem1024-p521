//! Test vector formats, generation, and validation.

use crate::MlKem1024P521;
use crate::group::{FIELD_PRIME, P521, add_be};
use concrete_hybrid_kem::group::NominalGroup;
use concrete_hybrid_kem::test_vectors::{HybridKemTestVector, VerifyError};
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Number of MLKEM1024-P521 test vectors to generate.
pub const N_HYBRID_VECTORS: u8 = 3;

/// Test vector for the P-521 RandomScalar function.  A `scalar` of `None`
/// means that RandomScalar must fail on this seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RandomScalarTestVector {
    pub description: String,

    #[serde(with = "hex::serde")]
    pub seed: Vec<u8>,

    pub scalar: Option<String>,
}

/// Test vector for P-521 element validation.  Exp must fail on `element`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvalidElementTestVector {
    pub description: String,

    #[serde(with = "hex::serde")]
    pub element: Vec<u8>,
}

/// Complete test vector collection for this document.
#[derive(Debug, Serialize, Deserialize)]
pub struct TestVectors {
    pub mlkem1024_p521: Vec<HybridKemTestVector>,
    pub p521_random_scalar: Vec<RandomScalarTestVector>,
    pub p521_invalid_element: Vec<InvalidElementTestVector>,
}

/// Derive `len` pseudorandom test inputs from a label and an index.  The exact
/// derivation does not matter to implementations, since the resulting bytes are
/// published in the test vectors.  It only serves to avoid repeated-byte inputs,
/// which cannot detect errors such as an incorrect split point.
fn test_input(label: &str, index: u8, len: usize) -> Vec<u8> {
    let mut hasher = sha3::Shake256::default();
    hasher.update(b"MLKEM1024-P521 test vector ");
    hasher.update(label.as_bytes());
    hasher.update(&[index]);
    let mut out = vec![0u8; len];
    hasher.finalize_xof().read(&mut out);
    out
}

pub fn generate_hybrid_vector(index: u8) -> HybridKemTestVector {
    use concrete_hybrid_kem::kem::{EncapsDerand, Kem, SeedSize};

    let seed = test_input("seed", index, MlKem1024P521::SEED_SIZE);
    let randomness = test_input("randomness", index, MlKem1024P521::RANDOMNESS_SIZE);
    let (dk, ek, info) = MlKem1024P521::derive_key_pair(&seed);
    let (ss, ct) = MlKem1024P521::encaps_derand(&ek, &randomness);

    HybridKemTestVector {
        seed,
        randomness,
        encapsulation_key: ek,
        decapsulation_key: dk,
        decapsulation_key_pq: info.dk_pq,
        decapsulation_key_t: info.dk_t,
        ciphertext: ct,
        shared_secret: ss,
    }
}

fn random_scalar_vector(description: &str, seed: Vec<u8>) -> RandomScalarTestVector {
    RandomScalarTestVector {
        description: description.to_string(),
        scalar: P521::try_random_scalar(&seed).map(hex::encode),
        seed,
    }
}

pub fn generate_random_scalar_vectors() -> Vec<RandomScalarTestVector> {
    let order = crate::group::ORDER.to_vec();

    let mut n_minus_one = order.clone();
    n_minus_one[65] -= 1; // the low byte of the order is 0x09, so no borrow

    let mut masks_to_zero = vec![0u8; 66];
    masks_to_zero[0] = 0xfe;

    let mut masks_to_order = order.clone();
    masks_to_order[0] = 0xff;

    let mut high_bits_set = test_input("random scalar", 0, 66);
    high_bits_set[0] = 0xff;

    let vectors = vec![
        random_scalar_vector("Top seven bits set; succeeds after masking", high_bits_set),
        random_scalar_vector("Largest valid scalar, order - 1; succeeds", n_minus_one),
        random_scalar_vector("Zero; fails", vec![0u8; 66]),
        random_scalar_vector("Nonzero, but zero after masking; fails", masks_to_zero),
        random_scalar_vector("Equal to the order; fails", order),
        random_scalar_vector("Equal to the order after masking; fails", masks_to_order),
    ];

    // Guard against accidental changes to the intended outcomes
    let expected_success = [true, true, false, false, false, false];
    for (v, expected) in vectors.iter().zip(expected_success) {
        assert_eq!(v.scalar.is_some(), expected, "{}", v.description);
    }

    vectors
}

pub fn generate_invalid_element_vectors() -> Vec<InvalidElementTestVector> {
    use p521::elliptic_curve::sec1::ToEncodedPoint;

    // A pseudorandom valid point, rather than the generator, so that
    // implementations with a special case for the generator are still tested.
    let scalar = P521::random_scalar(&test_input("invalid element base", 0, 66));
    let point = P521::exp(&P521::generator(), &scalar);
    let (x, y) = (&point[1..67], &point[67..133]);

    let compressed = P521::decode_element(&point)
        .expect("valid point")
        .to_encoded_point(true)
        .as_bytes()
        .to_vec();

    let mut hybrid = point.clone();
    hybrid[0] = 0x06 | (y[65] & 0x01);

    let mut x_equals_p = vec![0x04];
    x_equals_p.extend_from_slice(&FIELD_PRIME);
    x_equals_p.extend_from_slice(y);

    let mut y_plus_p = y.to_vec();
    add_be(&mut y_plus_p, &FIELD_PRIME);
    let mut non_canonical = vec![0x04];
    non_canonical.extend_from_slice(x);
    non_canonical.extend_from_slice(&y_plus_p);

    let mut off_curve = point.clone();
    off_curve[132] ^= 0x01;

    let vector = |description: &str, element: Vec<u8>| InvalidElementTestVector {
        description: description.to_string(),
        element,
    };

    let vectors = vec![
        vector("Point at infinity, encoded as the single byte 0x00", vec![0x00]),
        vector("Compressed encoding of a valid point", compressed),
        vector("Hybrid encoding (prefix 0x06 or 0x07) of a valid point", hybrid),
        vector("X coordinate equal to the field prime", x_equals_p),
        vector(
            "Y coordinate not reduced: y + p, where (x, y) is a valid point",
            non_canonical,
        ),
        vector("Not on the curve: the last bit of y is flipped", off_curve),
    ];

    for v in &vectors {
        assert!(P521::decode_element(&v.element).is_none(), "{}", v.description);
    }

    vectors
}

pub fn generate() -> TestVectors {
    TestVectors {
        mlkem1024_p521: (0..N_HYBRID_VECTORS).map(generate_hybrid_vector).collect(),
        p521_random_scalar: generate_random_scalar_vectors(),
        p521_invalid_element: generate_invalid_element_vectors(),
    }
}

pub fn verify_hybrid_vector(vector: &HybridKemTestVector) -> Result<(), VerifyError> {
    vector.verify::<MlKem1024P521>()
}

pub fn verify_invalid_element_vector(vector: &InvalidElementTestVector) -> Result<(), String> {
    let scalar = P521::random_scalar(&test_input("invalid element check", 0, 66));
    match P521::try_exp(&vector.element, &scalar) {
        None => Ok(()),
        Some(_) => Err("Exp accepted an invalid element".to_string()),
    }
}

pub fn verify_random_scalar_vector(vector: &RandomScalarTestVector) -> Result<(), String> {
    let actual = P521::try_random_scalar(&vector.seed).map(hex::encode);
    if actual == vector.scalar {
        Ok(())
    } else {
        Err(format!("expected {:?}, got {:?}", vector.scalar, actual))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::BITMASK;
    use concrete_hybrid_kem::prg::{Prg, Shake256};

    #[test]
    fn round_trip() {
        let vectors = generate();
        let serialized = serde_json::to_string_pretty(&vectors).unwrap();
        let deserialized: TestVectors = serde_json::from_str(&serialized).unwrap();

        for v in &deserialized.mlkem1024_p521 {
            verify_hybrid_vector(v).expect("hybrid vector failed");
        }
        for v in &deserialized.p521_random_scalar {
            verify_random_scalar_vector(v).expect("RandomScalar vector failed");
        }
        for v in &deserialized.p521_invalid_element {
            verify_invalid_element_vector(v).expect("invalid element vector failed");
        }
    }

    /// Each invalid element must differ from the valid point it was derived
    /// from in exactly the intended way, so that the vectors test what their
    /// descriptions say.
    #[test]
    fn invalid_elements_are_near_misses() {
        let v: Vec<Vec<u8>> = generate_invalid_element_vectors()
            .into_iter()
            .map(|v| v.element)
            .collect();
        let point = {
            let scalar = P521::random_scalar(&test_input("invalid element base", 0, 66));
            P521::exp(&P521::generator(), &scalar)
        };
        let (x, y) = (&point[1..67], &point[67..133]);

        // Compressed: prefix 0x02 or 0x03 followed by the x coordinate
        assert_eq!(v[1].len(), 67);
        assert_eq!(v[1][0] & !0x01, 0x02);
        assert_eq!(&v[1][1..], x);

        // Hybrid: prefix 0x06 or 0x07 followed by both coordinates
        assert_eq!(v[2][0] & !0x01, 0x06);
        assert_eq!(&v[2][1..], &point[1..]);

        // X coordinate equal to p, valid y
        assert_eq!(&v[3][1..67], &FIELD_PRIME[..]);
        assert_eq!(&v[3][67..], y);

        // Y coordinate equal to y + p, valid x
        let mut y_plus_p = y.to_vec();
        add_be(&mut y_plus_p, &FIELD_PRIME);
        assert_eq!(&v[4][1..67], x);
        assert_eq!(&v[4][67..], &y_plus_p[..]);

        // Off the curve: only the last bit differs
        let diff: Vec<usize> = (0..133).filter(|&i| v[5][i] != point[i]).collect();
        assert_eq!(diff, vec![132]);
        assert_eq!(v[5][132] ^ point[132], 0x01);
    }

    /// The hybrid vectors only discriminate implementations that forget the
    /// bitmask if some P-521 seed actually has its top seven bits set, and only
    /// catch an over-aggressive mask if the low bit of the first byte is used.
    #[test]
    fn hybrid_vectors_exercise_masking() {
        let mut all_first_bytes = vec![];
        for (i, v) in generate().mlkem1024_p521.iter().enumerate() {
            // Key generation: the P-521 seed is the last 66 bytes of PRG output
            let mut expanded = vec![0u8; 64 + 66];
            Shake256::generate(&v.seed, &mut expanded);

            // Encapsulation: the P-521 seed follows the 32 bytes for ML-KEM
            let first_bytes = [expanded[64], v.randomness[32]];

            // The draft states that every vector has this property
            assert!(
                first_bytes.iter().any(|b| b & !BITMASK != 0),
                "vector {} does not exercise the RandomScalar bitmask",
                i
            );
            all_first_bytes.extend(first_bytes);
        }

        assert!(all_first_bytes.iter().any(|b| b & BITMASK != 0));
    }
}
