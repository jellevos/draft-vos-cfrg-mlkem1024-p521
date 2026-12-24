//! Reference implementation of MLKEM1024-P521, as specified in
//! draft-vos-cfrg-mlkem1024-p521.
//!
//! Only the P-521 nominal group is implemented here.  The CG framework,
//! ML-KEM-1024, SHAKE256, and SHA3-256 are taken unchanged from the reference
//! implementation of draft-irtf-cfrg-concrete-hybrid-kems.

/// The P-521 nominal group
pub mod group;

/// Test vector formats, generation, and validation
pub mod test_vectors;

use concrete_hybrid_kem::{hybrid, kdf, kem, prg};

pub use group::P521;

pub struct MlKem1024P521Constants;

impl kem::SeedSize for MlKem1024P521Constants {
    const SEED_SIZE: usize = 32;
}

impl kem::SharedSecretSize for MlKem1024P521Constants {
    const SHARED_SECRET_SIZE: usize = 32;
}

impl hybrid::HybridKemConstants for MlKem1024P521Constants {
    const LABEL: &'static [u8] = b"MLKEM1024-P521";
}

/// MLKEM1024-P521: ML-KEM-1024 and P-521 combined with the CG framework, using
/// SHAKE256 as the PRG and SHA3-256 as the KDF.
pub type MlKem1024P521 =
    hybrid::GC<kem::MlKem1024, P521, prg::Shake256, kdf::Sha3_256, MlKem1024P521Constants>;

#[cfg(test)]
mod test {
    use super::*;
    use concrete_hybrid_kem::kem::{EncapsDerand, Kem, SeedSize, SharedSecretSize};
    use hex_literal::hex;

    #[test]
    fn label() {
        use hybrid::HybridKemConstants;
        assert_eq!(
            MlKem1024P521Constants::LABEL,
            &hex!("4d4c4b454d313032342d50353231")
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(MlKem1024P521::SEED_SIZE, 32);
        assert_eq!(MlKem1024P521::ENCAPSULATION_KEY_SIZE, 1701);
        assert_eq!(MlKem1024P521::DECAPSULATION_KEY_SIZE, 32);
        assert_eq!(MlKem1024P521::CIPHERTEXT_SIZE, 1701);
        assert_eq!(MlKem1024P521::SHARED_SECRET_SIZE, 32);
        assert_eq!(MlKem1024P521::RANDOMNESS_SIZE, 98);
    }

    #[test]
    fn round_trip() {
        for i in 0..4u8 {
            let seed: Vec<u8> = (0..32u8).map(|j| j.wrapping_mul(29).wrapping_add(i)).collect();
            let randomness: Vec<u8> =
                (0..98u8).map(|j| j.wrapping_mul(53).wrapping_add(i)).collect();

            let (dk, ek, _) = MlKem1024P521::derive_key_pair(&seed);
            let (ss, ct) = MlKem1024P521::encaps_derand(&ek, &randomness);

            assert_eq!(ek.len(), MlKem1024P521::ENCAPSULATION_KEY_SIZE);
            assert_eq!(ct.len(), MlKem1024P521::CIPHERTEXT_SIZE);
            assert_eq!(MlKem1024P521::decaps(&dk, &ct), ss);
        }
    }
}
