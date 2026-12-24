//! P-521 nominal group, as specified in draft-vos-cfrg-mlkem1024-p521.

use concrete_hybrid_kem::group::{Element, NominalGroup, Scalar};
use concrete_hybrid_kem::kem::{Seed, SeedSize, SharedSecret, SharedSecretSize};
use hex_literal::hex;
use p521::elliptic_curve::Group;
use p521::elliptic_curve::ff::PrimeField;
use p521::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p521::{AffinePoint, EncodedPoint, FieldBytes, ProjectivePoint};

/// The order of the P-521 group, as a 66-byte big-endian integer.
pub const ORDER: [u8; 66] = hex!(
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
);

/// The P-521 field prime p = 2^521 - 1, as a 66-byte big-endian integer.
pub const FIELD_PRIME: [u8; 66] = {
    let mut p = [0xff; 66];
    p[0] = 0x01;
    p
};

/// In-place big-endian addition of equal-length integers; panics on overflow.
pub(crate) fn add_be(acc: &mut [u8], x: &[u8]) {
    assert_eq!(acc.len(), x.len());
    let mut carry = 0u16;
    for (a, b) in acc.iter_mut().rev().zip(x.iter().rev()) {
        let sum = *a as u16 + *b as u16 + carry;
        *a = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0, "overflow");
}

/// The bitmask applied to the first byte of a candidate scalar.  This clears the
/// top seven bits of the 528-bit candidate, leaving a 521-bit integer.  This is
/// the same bitmask that RFC 9180 uses for DHKEM(P-521, HKDF-SHA512).
pub const BITMASK: u8 = 0x01;

pub struct P521;

fn field_bytes(bytes: &[u8]) -> FieldBytes {
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(bytes);
    repr
}

impl SeedSize for P521 {
    const SEED_SIZE: usize = 66;
}

impl SharedSecretSize for P521 {
    const SHARED_SECRET_SIZE: usize = 66;
}

impl P521 {
    /// RandomScalar, returning `None` on failure instead of panicking.
    ///
    /// This follows the pseudocode in the draft literally: mask the first byte,
    /// interpret the result as a big-endian integer, and reject it if it is zero
    /// or not less than the group order.
    pub fn try_random_scalar(seed: &[u8]) -> Option<Scalar> {
        assert_eq!(seed.len(), Self::SEED_SIZE);

        let mut candidate = seed[..Self::SCALAR_SIZE].to_vec();
        candidate[0] &= BITMASK;

        // For equal-length big-endian byte strings, lexicographic order is
        // numeric order.
        let is_zero = candidate.iter().all(|&b| b == 0);
        let too_large = candidate.as_slice() >= ORDER.as_slice();
        if is_zero || too_large {
            return None;
        }

        Some(candidate)
    }

    /// Decode and validate an uncompressed SEC1 point.  Returns `None` if the
    /// encoding has the wrong length or prefix, if a coordinate is not a
    /// canonical field element, or if the point is not on the curve.
    pub fn decode_element(element: &[u8]) -> Option<AffinePoint> {
        if element.len() != Self::ELEMENT_SIZE || element[0] != 0x04 {
            return None;
        }

        let encoded = EncodedPoint::from_bytes(element).ok()?;
        AffinePoint::from_encoded_point(&encoded).into_option()
    }

    /// Exp, returning `None` on failure instead of panicking.
    pub fn try_exp(element: &[u8], scalar: &[u8]) -> Option<Element> {
        assert_eq!(scalar.len(), Self::SCALAR_SIZE);

        let point = Self::decode_element(element)?;
        let scalar = p521::Scalar::from_repr(field_bytes(scalar)).into_option()?;

        let result: AffinePoint = (ProjectivePoint::from(point) * scalar).into();
        let encoded = result.to_encoded_point(false);

        // The identity has no uncompressed encoding.  It cannot occur here,
        // since the input point is valid and the group has prime order, but
        // fail closed regardless.
        if encoded.as_bytes().len() != Self::ELEMENT_SIZE {
            return None;
        }

        Some(encoded.as_bytes().to_vec())
    }
}

impl NominalGroup for P521 {
    const SCALAR_SIZE: usize = 66;
    const ELEMENT_SIZE: usize = 133;

    fn generator() -> Element {
        let generator: AffinePoint = ProjectivePoint::generator().into();
        generator.to_encoded_point(false).as_bytes().to_vec()
    }

    fn random_scalar(seed: &Seed) -> Scalar {
        Self::try_random_scalar(seed).expect("RandomScalar failure")
    }

    fn exp(element: &Element, scalar: &Scalar) -> Element {
        Self::try_exp(element, scalar).expect("Exp failure: invalid element or scalar")
    }

    fn element_to_shared_secret(element: &Element) -> SharedSecret {
        let point = Self::decode_element(element).expect("Invalid element");
        let encoded = point.to_encoded_point(false);
        encoded.x().expect("Point at infinity").to_vec()
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn constants() {
        assert_eq!(P521::generator().len(), P521::ELEMENT_SIZE);
        assert_eq!(P521::ELEMENT_SIZE, 1 + 2 * P521::SCALAR_SIZE);

        // ORDER matches the order used by the p521 crate
        let order_minus_one = p521::Scalar::ZERO - p521::Scalar::ONE;
        let mut expected = ORDER;
        expected[65] -= 1; // the low byte of the order is 0x09, so no borrow
        assert_eq!(&order_minus_one.to_repr()[..], &expected[..]);
    }

    #[test]
    fn random_scalar_matches_crate_range_check() {
        // For any masked candidate, try_random_scalar must accept exactly the
        // values that the p521 crate considers canonical and nonzero.
        let mut seeds: Vec<Vec<u8>> = vec![vec![0x00; 66], vec![0xff; 66], ORDER.to_vec()];
        let mut n_minus_one = ORDER.to_vec();
        n_minus_one[65] -= 1;
        seeds.push(n_minus_one);
        for i in 0..64u8 {
            seeds.push((0..66u8).map(|j| j.wrapping_mul(37).wrapping_add(i)).collect());
        }

        for seed in seeds {
            let mut masked = seed.clone();
            masked[0] &= BITMASK;
            let crate_scalar =
                p521::Scalar::from_repr(field_bytes(&masked)).into_option();
            let crate_ok = crate_scalar.map(|s| !bool::from(s.is_zero())).unwrap_or(false);

            assert_eq!(P521::try_random_scalar(&seed).is_some(), crate_ok);
        }
    }

    #[test]
    fn diffie_hellman() {
        let a = P521::random_scalar(&vec![0x11; 66]);
        let b = P521::random_scalar(&vec![0x22; 66]);
        let g = P521::generator();
        let pa = P521::exp(&g, &a);
        let pb = P521::exp(&g, &b);
        assert_eq!(
            P521::element_to_shared_secret(&P521::exp(&pb, &a)),
            P521::element_to_shared_secret(&P521::exp(&pa, &b)),
        );
    }

    #[test]
    fn invalid_elements_rejected() {
        let scalar = P521::random_scalar(&vec![0x33; 66]);
        let g = P521::generator();

        // Wrong prefix
        let mut bad = g.clone();
        bad[0] = 0x02;
        assert!(P521::try_exp(&bad, &scalar).is_none());

        // Not on the curve
        let mut bad = g.clone();
        bad[132] ^= 0x01;
        assert!(P521::try_exp(&bad, &scalar).is_none());

        // Coordinate out of range (all ones is larger than p = 2^521 - 1)
        let mut bad = g.clone();
        bad[1..67].fill(0xff);
        assert!(P521::try_exp(&bad, &scalar).is_none());

        // Non-canonical y coordinate: y + p encodes the same field element as
        // y, so this point would be on the curve if coordinates were reduced
        // modulo p.  It must be rejected because y + p is not less than p.
        let mut y_plus_p = g[67..133].to_vec();
        add_be(&mut y_plus_p, &FIELD_PRIME);
        let mut bad = g[..67].to_vec();
        bad.extend_from_slice(&y_plus_p);
        assert!(P521::try_exp(&bad, &scalar).is_none());

        // Wrong length
        assert!(P521::try_exp(&g[..132], &scalar).is_none());
    }
}
