#![cfg(feature = "serde-derive")]

#[cfg(feature = "blake3")]
use nazgul::blake3_compat::Blake3_512;
use nazgul::blsag::{ContextualBLSAG, BLSAG};
use nazgul::clsag::CLSAG;
use nazgul::keypair::KeyPair;
use nazgul::mlsag::MLSAG;
use nazgul::ring::{Ring, RingContext};
use nazgul::sag::SAG;
use nazgul::scalar as curve;
use nazgul::traits::{Sign, SignRef, Verify, VerifyRef};

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;
use sha2::Sha512;

#[test]
fn dalek4_signature_serializations_are_stable() {
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use sha2::{Digest, Sha256};

    let message = b"Nazgul Dalek migration";
    let keys = vec![Scalar::from(1u64), Scalar::from(2u64)];
    let point = |n: u64| Scalar::from(n) * curve::RISTRETTO_BASEPOINT_POINT;
    let rows = vec![vec![point(3), point(4)], vec![point(5), point(6)]];
    let ring = Ring::new(vec![point(1), point(3), point(5)]);
    let sample = || ChaCha20Rng::from_seed([7; 32]);

    let signatures = serde_json::json!({
        "sag": SAG::sign_with_rng::<Sha512, _>(keys[0], vec![point(3), point(5)], 1, message, &mut sample()),
        "blsag": BLSAG::sign_with_rng::<Sha512, _>(keys[0], &ring, None, message, &mut sample()).unwrap(),
        "mlsag": MLSAG::sign_with_rng::<Sha512, _>(keys.clone(), rows.clone(), 1, message, &mut sample()),
        "clsag": CLSAG::sign_with_rng::<Sha512, _>(keys, rows, 1, message, &mut sample()),
    });

    // Produced by Nazgul 307e764 with curve25519-dalek 4.1.3.
    let digest = Sha256::digest(serde_json::to_vec(&signatures).unwrap());
    assert_eq!(
        format!("{digest:x}"),
        "c844ae7ffc39d3f0d0c67c031630c370b49244e9801d5b09c8c5e6e8d631cb90"
    );
}

#[test]
fn test_sag_serde() {
    let mut csprng = OsRng;
    let k: Scalar = curve::random_scalar(&mut csprng);
    let secret_index = 1;
    let n = 2;
    let ring: Vec<RistrettoPoint> = (0..(n - 1))
        .map(|_| curve::random_point(&mut csprng))
        .collect();
    let message: Vec<u8> = b"This is the message".to_vec();

    let signature = SAG::sign::<Sha512, OsRng>(k, ring.clone(), secret_index, &message);

    // Serialize to JSON
    let serialized = serde_json::to_string(&signature).unwrap();

    // Deserialize from JSON
    let deserialized: SAG = serde_json::from_str(&serialized).unwrap();

    // Verify the deserialized signature works
    let result = SAG::verify::<Sha512>(deserialized, &message);
    assert!(result);
}

#[test]
fn test_blsag_serde() {
    let mut csprng = OsRng;
    let k: Scalar = curve::random_scalar(&mut csprng);
    let k_point: RistrettoPoint = k * curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    let n = 2;
    let mut public_keys: Vec<RistrettoPoint> = (0..(n - 1))
        .map(|_| curve::random_point(&mut csprng))
        .collect();
    public_keys.push(k_point);
    let ring = Ring::new(public_keys);
    let message: Vec<u8> = b"This is the message".to_vec();

    let signature = BLSAG::sign::<Sha512, OsRng>(k, &ring, None, &message).unwrap();

    let serialized = serde_json::to_string(&signature).unwrap();
    let deserialized: BLSAG = serde_json::from_str(&serialized).unwrap();

    let result = BLSAG::verify::<Sha512>(&deserialized, &ring, None, &message);
    assert!(result);
}

#[test]
fn test_clsag_serde() {
    let mut csprng = OsRng;
    let secret_index = 1;
    let nr = 2;
    let nc = 2;
    let ks: Vec<Scalar> = (0..nc).map(|_| curve::random_scalar(&mut csprng)).collect();
    let ring: Vec<Vec<RistrettoPoint>> = (0..(nr - 1))
        .map(|_| (0..nc).map(|_| curve::random_point(&mut csprng)).collect())
        .collect();
    let message: Vec<u8> = b"This is the message".to_vec();

    let signature = CLSAG::sign::<Sha512, OsRng>(ks.clone(), ring.clone(), secret_index, &message);

    let serialized = serde_json::to_string(&signature).unwrap();
    let deserialized: CLSAG = serde_json::from_str(&serialized).unwrap();

    let result = CLSAG::verify::<Sha512>(deserialized, &message);
    assert!(result);
}

#[test]
fn test_mlsag_serde() {
    let mut csprng = OsRng;
    let secret_index = 1;
    let nr = 2;
    let nc = 2;
    let ks: Vec<Scalar> = (0..nc).map(|_| curve::random_scalar(&mut csprng)).collect();
    let ring: Vec<Vec<RistrettoPoint>> = (0..(nr - 1))
        .map(|_| (0..nc).map(|_| curve::random_point(&mut csprng)).collect())
        .collect();
    let message: Vec<u8> = b"This is the message".to_vec();

    let signature = MLSAG::sign::<Sha512, OsRng>(ks.clone(), ring.clone(), secret_index, &message);

    let serialized = serde_json::to_string(&signature).unwrap();
    let deserialized: MLSAG = serde_json::from_str(&serialized).unwrap();

    let result = MLSAG::verify::<Sha512>(deserialized, &message);
    assert!(result);
}

#[test]
fn test_ring_serde_compressed_roundtrip() {
    let mut csprng = OsRng;
    let n = 5;
    let public_keys: Vec<RistrettoPoint> =
        (0..n).map(|_| curve::random_point(&mut csprng)).collect();

    let ring = Ring::new(public_keys.clone());
    let original_hash = ring.canonical_hash();

    // Serialize (always outputs compressed format)
    let serialized = serde_json::to_string(&ring).expect("Failed to serialize ring");

    // Deserialize produces Compressed variant
    let deserialized_ring: Ring =
        serde_json::from_str(&serialized).expect("Failed to deserialize ring");

    // Deserialized ring is in Compressed state
    assert!(
        !deserialized_ring.is_decompressed(),
        "Deserialized ring should be in Compressed state"
    );

    // Canonical hash is preserved even in Compressed state
    assert_eq!(
        original_hash,
        deserialized_ring.canonical_hash(),
        "Hash mismatch after serde roundtrip"
    );

    // After decompress(), ring is Full and usable
    let decompressed_ring = deserialized_ring
        .decompress()
        .expect("Decompression failed");
    assert!(decompressed_ring.is_decompressed());
    assert_eq!(
        original_hash,
        decompressed_ring.canonical_hash(),
        "Hash mismatch after decompress"
    );
    assert_eq!(
        ring.members(),
        decompressed_ring.members(),
        "Members mismatch after serde roundtrip + decompress"
    );
}

#[test]
fn test_ring_serde_consensus_hash_determinism() {
    let mut csprng = OsRng;
    let n = 5;
    let public_keys: Vec<RistrettoPoint> =
        (0..n).map(|_| curve::random_point(&mut csprng)).collect();

    let ring = Ring::new(public_keys.clone());
    let original_hash = ring.canonical_hash();

    // Different order input produces the same hash
    let mut shuffled_keys = public_keys;
    shuffled_keys.swap(0, 1);
    let ring_shuffled = Ring::new(shuffled_keys);

    assert_eq!(
        original_hash,
        ring_shuffled.canonical_hash(),
        "Consensus hash should be deterministic regardless of input order"
    );
}

#[test]
fn contextual_blsag_archival_verify_after_serde_roundtrip() {
    let mut csprng = OsRng;
    let signer = KeyPair::generate(&mut csprng);
    let mut public_keys: Vec<RistrettoPoint> = (0..4)
        .map(|_| *KeyPair::generate(&mut csprng).public())
        .collect();
    public_keys.push(*signer.public());
    let ring = Ring::new(public_keys);
    let message = b"Archival auto-decompress after serde";

    // Sign in Archival mode (stores full ring)
    let sig = ContextualBLSAG::sign_archival::<Sha512, OsRng>(
        *signer.secret().unwrap(),
        &ring,
        None,
        message,
    )
    .unwrap();

    // Serde roundtrip — ring inside Archival context becomes Compressed
    let json = serde_json::to_string(&sig).unwrap();
    let deserialized: ContextualBLSAG = serde_json::from_str(&json).unwrap();

    // Confirm the internal ring is now in Compressed state
    match deserialized.context_ref() {
        RingContext::Archival(r) => assert!(
            !r.is_decompressed(),
            "Internal ring should be Compressed after serde roundtrip"
        ),
        _ => panic!("Expected Archival context after deserialization"),
    }

    // verify() should auto-decompress and succeed without caller intervention
    assert!(
        deserialized.verify::<Sha512>(None, None, message),
        "Archival verify must auto-decompress after serde roundtrip"
    );
}

#[test]
fn contextual_blsag_compact_verify_after_serde_roundtrip() {
    let mut csprng = OsRng;
    let signer = KeyPair::generate(&mut csprng);
    let mut public_keys: Vec<RistrettoPoint> = (0..4)
        .map(|_| *KeyPair::generate(&mut csprng).public())
        .collect();
    public_keys.push(*signer.public());
    let ring = Ring::new(public_keys);
    let message = b"Compact auto-decompress after serde";

    // Sign in Compact mode (stores only hash)
    let sig = ContextualBLSAG::sign_compact::<Sha512, OsRng>(
        *signer.secret().unwrap(),
        &ring,
        None,
        message,
    )
    .unwrap();

    // Serde roundtrip for the signature
    let sig_json = serde_json::to_string(&sig).unwrap();
    let deserialized_sig: ContextualBLSAG = serde_json::from_str(&sig_json).unwrap();

    // Serde roundtrip for the external ring — becomes Compressed
    let ring_json = serde_json::to_string(&ring).unwrap();
    let deserialized_ring: Ring = serde_json::from_str(&ring_json).unwrap();
    assert!(
        !deserialized_ring.is_decompressed(),
        "External ring should be Compressed after serde roundtrip"
    );

    // verify() should auto-decompress the external ring and succeed
    assert!(
        deserialized_sig.verify::<Sha512>(Some(&deserialized_ring), None, message),
        "Compact verify must auto-decompress external ring after serde roundtrip"
    );
    assert_eq!(
        deserialized_sig.context().selected_compact_hash(),
        Some(ring.canonical_hash_with::<Sha512>()),
        "Compact serde roundtrip must preserve the suite-specific context hash"
    );
}

#[test]
fn contextual_blsag_compact_legacy_payload_without_selected_hash_still_verifies() {
    let mut csprng = OsRng;
    let signer = KeyPair::generate(&mut csprng);
    let mut public_keys: Vec<RistrettoPoint> = (0..4)
        .map(|_| *KeyPair::generate(&mut csprng).public())
        .collect();
    public_keys.push(*signer.public());
    let ring = Ring::new(public_keys);
    let message = b"Compact legacy payload fallback";

    let sig = ContextualBLSAG::sign_compact::<Sha512, OsRng>(
        *signer.secret().unwrap(),
        &ring,
        None,
        message,
    )
    .unwrap();

    let sig_json = serde_json::to_value(&sig).unwrap();
    let mut sig_object = sig_json.as_object().unwrap().clone();
    sig_object.remove("compact_selected_hash");
    let legacy_sig: ContextualBLSAG = serde_json::from_value(sig_object.into()).unwrap();

    assert!(
        legacy_sig.verify::<Sha512>(Some(&ring), None, message),
        "Legacy compact payloads without suite metadata must remain verifiable"
    );
    assert_eq!(
        legacy_sig.context().selected_compact_hash(),
        None,
        "Legacy payloads should deserialize without synthetic suite metadata"
    );
}

#[cfg(feature = "blake3")]
#[test]
fn contextual_blsag_compact_blake3_verify_after_serde_roundtrip() {
    let mut csprng = OsRng;
    let signer = KeyPair::generate(&mut csprng);
    let mut public_keys: Vec<RistrettoPoint> = (0..4)
        .map(|_| *KeyPair::generate(&mut csprng).public())
        .collect();
    public_keys.push(*signer.public());
    let ring = Ring::new(public_keys);
    let message = b"Compact Blake3 serde roundtrip";

    let sig = ContextualBLSAG::sign_compact::<Blake3_512, OsRng>(
        *signer.secret().unwrap(),
        &ring,
        None,
        message,
    )
    .unwrap();

    let sig_json = serde_json::to_string(&sig).unwrap();
    let deserialized_sig: ContextualBLSAG = serde_json::from_str(&sig_json).unwrap();

    assert!(deserialized_sig.verify::<Blake3_512>(Some(&ring), None, message));
    assert_eq!(
        deserialized_sig
            .context()
            .canonical_hash_with::<Blake3_512>(),
        ring.canonical_hash_with::<Blake3_512>()
    );
}
