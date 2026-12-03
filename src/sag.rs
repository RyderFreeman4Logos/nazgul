use crate::prelude::*;
use crate::scalar as curve;

use curve25519_dalek::constants;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::MultiscalarMul;
use digest::generic_array::typenum::U64;
use digest::Digest;
use rand_core::{CryptoRng, RngCore};

use crate::traits::{Sign, Verify};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// Spontaneous Anonymous Group (SAG) signatures
/// > This non-linkable ring signature that allows spontaneous groups, provided here for conceptual clarity
///
/// Please read tests at the bottom of the source code for this module for examples on how to use
/// it
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[derive(Clone)]
pub struct SAG {
    pub challenge: Scalar,
    pub responses: Vec<Scalar>,
    pub ring: Vec<RistrettoPoint>,
}

impl SAG {
    /// Signs a message using an externally provided RNG.
    ///
    /// This is the core signing implementation that accepts an external `rng` source,
    /// enabling use on embedded devices with hardware TRNGs or deterministic testing
    /// with seeded RNGs.
    pub fn sign_with_rng<
        Hash: Digest<OutputSize = U64> + Clone + Default,
        R: CryptoRng + RngCore,
    >(
        k: Scalar,
        mut ring: Vec<RistrettoPoint>,
        secret_index: usize,
        message: &[u8],
        rng: &mut R,
    ) -> SAG {
        let k_point: RistrettoPoint = k * constants::RISTRETTO_BASEPOINT_POINT;
        let n = ring.len() + 1;
        ring.insert(secret_index, k_point);
        let a: Scalar = curve::random_scalar(rng);
        let mut rs: Vec<Scalar> = (0..n).map(|_| curve::random_scalar(rng)).collect();
        let mut cs: Vec<Scalar> = (0..n).map(|_| Scalar::ZERO).collect();
        let mut group_and_message_hash = Hash::new();
        group_and_message_hash.update(b"nazgul-chal-v3");
        for k_point in &ring {
            group_and_message_hash.update(k_point.compress().as_bytes());
        }
        group_and_message_hash.update(message);
        let mut hashes: Vec<Hash> = (0..n).map(|_| group_and_message_hash.clone()).collect();
        hashes[(secret_index + 1) % n].update(
            (a * constants::RISTRETTO_BASEPOINT_POINT)
                .compress()
                .as_bytes(),
        );
        cs[(secret_index + 1) % n] = curve::hash_to_scalar(hashes[(secret_index + 1) % n].clone());
        let mut i = (secret_index + 1) % n;
        loop {
            hashes[(i + 1) % n].update(
                RistrettoPoint::multiscalar_mul(
                    &[rs[i % n], cs[i % n]],
                    &[constants::RISTRETTO_BASEPOINT_POINT, ring[i % n]],
                )
                .compress()
                .as_bytes(),
            );
            cs[(i + 1) % n] = curve::hash_to_scalar(hashes[(i + 1) % n].clone());
            if (secret_index >= 1 && i % n == (secret_index - 1) % n)
                || (secret_index == 0 && i % n == n - 1)
            {
                break;
            } else {
                i = (i + 1) % n;
            }
        }
        rs[secret_index] = a - (cs[secret_index] * k);
        SAG {
            challenge: cs[0],
            responses: rs,
            ring,
        }
    }
}

impl Sign<Scalar, Vec<RistrettoPoint>> for SAG {
    /// Convenience wrapper that creates a CSPRNG via `Default` and delegates to
    /// [`SAG::sign_with_rng`].
    fn sign<
        Hash: Digest<OutputSize = U64> + Clone + Default,
        CSPRNG: CryptoRng + RngCore + Default,
    >(
        k: Scalar,
        ring: Vec<RistrettoPoint>,
        secret_index: usize,
        message: &[u8],
    ) -> SAG {
        let mut csprng = CSPRNG::default();
        SAG::sign_with_rng::<Hash, CSPRNG>(k, ring, secret_index, message, &mut csprng)
    }
}

impl Verify for SAG {
    /// To verify a `signature` you need the `message` too
    fn verify<Hash: Digest<OutputSize = U64> + Clone + Default>(
        signature: SAG,
        message: &[u8],
    ) -> bool {
        let n = signature.ring.len();
        let mut reconstructed_c: Scalar = signature.challenge;
        let mut group_and_message_hash = Hash::new();
        group_and_message_hash.update(b"nazgul-chal-v3");
        for k_point in &signature.ring {
            group_and_message_hash.update(k_point.compress().as_bytes());
        }
        group_and_message_hash.update(message);
        for j in 0..n {
            let mut h: Hash = group_and_message_hash.clone();
            h.update(
                RistrettoPoint::multiscalar_mul(
                    &[signature.responses[j], reconstructed_c],
                    &[constants::RISTRETTO_BASEPOINT_POINT, signature.ring[j]],
                )
                .compress()
                .as_bytes(),
            );
            reconstructed_c = curve::hash_to_scalar(h);
        }

        signature.challenge == reconstructed_c
    }
}

#[cfg(test)]
mod test {
    #[cfg(feature = "std")]
    mod std_tests {
        use super::super::*;
        use blake2::Blake2b512;
        use curve25519_dalek::ristretto::RistrettoPoint;
        use curve25519_dalek::scalar::Scalar;
        use rand::rngs::OsRng;
        use sha2::Sha512;
        use sha3::Keccak512;

        #[test]
        fn sag() {
            let mut csprng = OsRng;
            let k: Scalar = curve::random_scalar(&mut csprng);
            let secret_index = 1;
            let n = 2;
            let ring: Vec<RistrettoPoint> =
                (0..(n - 1)) // Prover is going to add our key into this mix
                    .map(|_| curve::random_point(&mut csprng))
                    .collect();
            let message: Vec<u8> = b"This is the message".to_vec();

            {
                let signature = SAG::sign::<Sha512, OsRng>(k, ring.clone(), secret_index, &message);
                let result = SAG::verify::<Sha512>(signature, &message);
                assert!(result);
            }

            {
                let signature =
                    SAG::sign::<Keccak512, OsRng>(k, ring.clone(), secret_index, &message);
                let result = SAG::verify::<Keccak512>(signature, &message);
                assert!(result);
            }

            {
                let signature =
                    SAG::sign::<Blake2b512, OsRng>(k, ring.clone(), secret_index, &message);
                let result = SAG::verify::<Blake2b512>(signature, &message);
                assert!(result);
            }
        }
    }
}
