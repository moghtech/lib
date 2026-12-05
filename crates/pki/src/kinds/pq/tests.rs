use aws_lc_rs::digest;
use data_encoding::{BASE64, HEXLOWER};

use super::*;
use crate::{EncodedKeyPair, Pkcs8PrivateKey};

/// The Ed25519 key of RFC 8410, section 10.3.
const ED25519_PRIVATE: &str =
  "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
const ED25519_PUBLIC: &str =
  "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
const ED25519_SEED: &str =
  "d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842";

/// The seed of the ML-DSA-65 key of [ED25519_PRIVATE]: the same from
/// aws-lc, Go (`crypto/hkdf`) and WebCrypto (node, deno).
const ML_DSA_SEED: &str =
  "854d84c23e86835835d43acd2bdfc6311815611769475f59266c8933e9ff993c";

/// The SHA-256 of the 1952 bytes of its public key, as Go
/// (`crypto/mldsa`) and WebCrypto make it from the seed.
const ML_DSA_PUBLIC_SHA256: &str =
  "dadd5599e6809025ab2838a5e82cec54fe0f2ad70dfd0b4981bb155b9ba86902";

/// Its fingerprint.
const ML_DSA_FINGERPRINT: &str =
  "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";

/// What the signatures in `vectors/` were made over with that key:
/// one by Go 1.27 (`crypto/mldsa`), one by WebCrypto (node 26).
const VECTOR_MESSAGE: &[u8] = b"mogh_pki ML-DSA-65 test vector";
const GO_SIGNATURE: &str = include_str!("vectors/go.sig.b64");
const WEBCRYPTO_SIGNATURE: &str =
  include_str!("vectors/webcrypto.sig.b64");

fn seed(hex: &str) -> [u8; 32] {
  HEXLOWER.decode(hex.as_bytes()).unwrap().try_into().unwrap()
}

fn vector_key() -> PqSigningKey {
  PqSigningKey::from_seed(&seed(ML_DSA_SEED)).unwrap()
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(
  result: anyhow::Result<T>,
  expected: &str,
) {
  let e = result.unwrap_err();
  assert!(format!("{e:#}").contains(expected), "{e:#}");
}

#[test]
fn the_seed_of_a_signature_key_is_the_documented_derivation() {
  let derived = seed_of_signature_key(&seed(ED25519_SEED)).unwrap();
  assert_eq!(HEXLOWER.encode(&derived[..]), ML_DSA_SEED);
  // The same seed, the same key. Another seed, another key.
  assert_eq!(
    *seed_of_signature_key(&seed(ED25519_SEED)).unwrap(),
    *derived
  );
  let mut other = seed(ED25519_SEED);
  other[31] ^= 1;
  assert_ne!(*seed_of_signature_key(&other).unwrap(), *derived);
  // Not the Ed25519 seed itself.
  assert_ne!(*derived, seed(ED25519_SEED));
}

#[test]
fn the_key_of_a_seed_is_the_one_other_implementations_make() {
  let key = vector_key();
  let public = key.public_key();
  assert_eq!(public.as_str().len(), PqPublicKey::ENCODED_LEN);
  assert_eq!(PqPublicKey::ENCODED_LEN, 2632);
  let der = public.to_der().unwrap();
  assert_eq!(der.len(), 1974);
  assert_eq!(SPKI_LEN, 1974);
  assert!(der.starts_with(&SPKI_PREFIX));
  let raw = &der[SPKI_PREFIX.len()..];
  assert_eq!(raw.len(), PUBLIC_KEY_LEN);
  assert_eq!(
    HEXLOWER.encode(digest::digest(&digest::SHA256, raw).as_ref()),
    ML_DSA_PUBLIC_SHA256
  );
  assert_eq!(public.fingerprint().as_str(), ML_DSA_FINGERPRINT);
  assert_eq!(public.fingerprint().to_string(), ML_DSA_FINGERPRINT);

  // The key of the Ed25519 key, through the key types.
  let private = Pkcs8PrivateKey::from(ED25519_PRIVATE.to_string());
  let through_key = private
    .post_quantum_key(PkiKind::Signature)
    .unwrap()
    .unwrap();
  assert_eq!(through_key.public_key(), public);
  let pair = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    ED25519_PRIVATE,
  )
  .unwrap();
  assert_eq!(pair.public.as_str(), ED25519_PUBLIC);
  assert_eq!(
    pair
      .hybrid_public_key(PkiKind::Signature)
      .unwrap()
      .to_string(),
    format!("{ED25519_PUBLIC}.{ML_DSA_FINGERPRINT}")
  );

  // The same key from any of its forms.
  assert_eq!(&PqPublicKey::from_raw_bytes(raw).unwrap(), public);
  assert_eq!(&PqPublicKey::from_der(&der).unwrap(), public);
  let pem = public.as_pem();
  assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"), "{pem}");
  for form in [
    public.as_str().to_string(),
    format!("  {public}\n"),
    pem.clone(),
    format!("\n{pem}\n\n"),
  ] {
    assert_eq!(&PqPublicKey::from_maybe_pem(&form).unwrap(), public);
  }
  assert_eq!(public.clone().into_inner(), public.as_str());

  // Nothing of the key in the debug output.
  let debug = format!("{key:?}");
  assert!(debug.contains(ML_DSA_FINGERPRINT), "{debug}");
  assert!(!debug.contains(ML_DSA_SEED), "{debug}");
  assert!(debug.len() < 200, "{debug}");
}

#[test]
fn signatures_of_other_implementations_verify() {
  let key = vector_key();
  let public = key.public_key();
  for (name, signature) in
    [("go", GO_SIGNATURE), ("webcrypto", WEBCRYPTO_SIGNATURE)]
  {
    let signature =
      BASE64.decode(signature.trim().as_bytes()).unwrap();
    assert_eq!(signature.len(), SIGNATURE_LEN, "{name}");
    public.verify(VECTOR_MESSAGE, &signature).unwrap();
    // Of that message, by that key.
    assert_err(
      public.verify(b"mogh_pki ML-DSA-65 test vectors", &signature),
      "does not verify",
    );
    let other = PqSigningKey::from_seed(&[7; 32]).unwrap();
    assert_err(
      other.public_key().verify(VECTOR_MESSAGE, &signature),
      "does not verify",
    );
    // Every part of the signature counts: the commitment hash, the
    // response, the hints.
    for position in [0, 31, 32, 1600, 3200, 3300, 3308] {
      let mut tampered = signature.clone();
      tampered[position] ^= 1;
      assert_err(
        public.verify(VECTOR_MESSAGE, &tampered),
        "does not verify",
      );
    }
  }
}

#[test]
fn a_signature_is_new_every_time_and_verifies() {
  let key = vector_key();
  let message = b"a message";
  let first = key.sign(message).unwrap();
  let second = key.sign(message).unwrap();
  assert_eq!(first.len(), SIGNATURE_LEN);
  assert_eq!(SIGNATURE_LEN, 3309);
  // Randomized: nothing to compare a signature with but the key.
  assert_ne!(first, second);
  key.public_key().verify(message, &first).unwrap();
  key.public_key().verify(message, &second).unwrap();
  key
    .public_key()
    .verify(b"", &key.sign(b"").unwrap())
    .unwrap();

  assert_err(
    key.public_key().verify(b"another message", &first),
    "does not verify",
  );
  // Only whole signatures.
  for signature in [
    &first[..SIGNATURE_LEN - 1],
    &[&first[..], &[0][..]].concat(),
    &[],
  ] {
    assert_err(
      key.public_key().verify(message, signature),
      "An ML-DSA-65 signature has 3309 bytes",
    );
  }
}

#[test]
fn only_ml_dsa_65_public_keys_are_public_keys() {
  let key = vector_key();
  let der = key.public_key().to_der().unwrap();
  let raw = &der[SPKI_PREFIX.len()..];

  for length in [0, 32, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
    assert_err(
      PqPublicKey::from_raw_bytes(&vec![1; length]),
      "An ML-DSA-65 public key has 1952 bytes",
    );
  }

  // Another algorithm in the header (ML-DSA-44, ML-DSA-87), a key
  // which is short or long, the raw key, an Ed25519 key.
  let mut ml_dsa_44 = der.clone();
  ml_dsa_44[16] = 0x11;
  let mut ml_dsa_87 = der.clone();
  ml_dsa_87[16] = 0x13;
  let ed25519 = BASE64.decode(ED25519_PUBLIC.as_bytes()).unwrap();
  for der in [
    &ml_dsa_44[..],
    &ml_dsa_87,
    &der[..SPKI_LEN - 1],
    &[&der[..], &[0][..]].concat(),
    raw,
    &ed25519,
    &[],
  ] {
    assert_err(
      PqPublicKey::from_der(der),
      "Not an ML-DSA-65 public key",
    );
    assert_err(
      PqPublicKey::from_maybe_pem(&BASE64.encode(der)),
      "Not an ML-DSA-65 public key",
    );
  }
  assert!(PqPublicKey::from_maybe_pem("not a key").is_err());
  assert!(PqPublicKey::from_maybe_pem("").is_err());

  // A key wrapped unchecked is refused where it is used.
  for unchecked in [
    String::new(),
    "not a key".to_string(),
    ED25519_PUBLIC.to_string(),
    BASE64.encode(&ml_dsa_87),
  ] {
    let unchecked = PqPublicKey::from(unchecked);
    assert!(unchecked.to_der().is_err());
    assert!(
      unchecked.verify(b"message", &[0; SIGNATURE_LEN]).is_err()
    );
    // And has the fingerprint of no key that is one.
    assert_ne!(
      unchecked.fingerprint(),
      key.public_key().fingerprint()
    );
  }
}

#[test]
fn a_fingerprint_is_the_base64_of_32_bytes() {
  let fingerprint = PqFingerprint::parse(ML_DSA_FINGERPRINT).unwrap();
  assert_eq!(fingerprint.as_str(), ML_DSA_FINGERPRINT);
  assert_eq!(fingerprint.clone().into_inner(), ML_DSA_FINGERPRINT);
  assert_eq!(fingerprint, vector_key().public_key().fingerprint());
  // What `openssl dgst -sha256 -binary | base64` prints for the
  // spki der.
  let der = vector_key().public_key().to_der().unwrap();
  assert_eq!(
    BASE64.encode(digest::digest(&digest::SHA256, &der).as_ref()),
    ML_DSA_FINGERPRINT
  );

  // The same bytes and as long, with padding after the first group:
  // as a pin it would be another fingerprint, which no key has.
  let padded_in_the_middle =
    crate::kinds::tests::padded_in_the_middle(ML_DSA_FINGERPRINT, 2);
  assert_eq!(padded_in_the_middle.len(), ML_DSA_FINGERPRINT.len());
  for no_fingerprint in [
    &*padded_in_the_middle,
    "",
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM",
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM==",
    // Another string for the same bytes: bits past the last byte.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LN=",
    // The url safe alphabet.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye-H65uG-LM=",
    // 33 bytes, 31 bytes.
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LMA",
    "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+A==",
    " LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=",
    ED25519_PUBLIC,
  ] {
    assert_err(
      PqFingerprint::parse(no_fingerprint),
      "Not the fingerprint of a post-quantum key",
    );
  }

  // What that command prints when the step before it failed and
  // gave it nothing to hash: the fingerprint of no key, refused
  // with what happened.
  let of_nothing =
    BASE64.encode(digest::digest(&digest::SHA256, b"").as_ref());
  assert_eq!(
    of_nothing,
    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
  );
  assert_err(PqFingerprint::parse(&of_nothing), "SHA-256 of nothing");
  assert_err(
    HybridPublicKey::parse(
      PkiKind::Signature,
      &format!("{ED25519_PUBLIC}.{of_nothing}"),
    ),
    "SHA-256 of nothing",
  );
}

#[test]
fn a_hybrid_public_key_is_the_public_key_and_a_fingerprint() {
  for kind in [PkiKind::Signature, PkiKind::Mutual] {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let public = keys.public.as_str();
    let pem = keys.public.as_pem();

    // The public key alone, in every form it had before.
    for form in
      [public.to_string(), format!(" {public}\n"), pem.clone()]
    {
      let key = HybridPublicKey::parse(kind, &form).unwrap();
      assert_eq!(key.public_key, keys.public);
      assert_eq!(key.post_quantum, None);
      assert!(!key.is_post_quantum());
      assert_eq!(key.to_string(), public);
      assert_eq!(
        key,
        HybridPublicKey::classical(keys.public.clone())
      );
      assert_eq!(key, HybridPublicKey::from(keys.public.clone()));
      assert_eq!(key.to_classical(), key);
    }

    // With a fingerprint.
    let hybrid = format!("{public}.{ML_DSA_FINGERPRINT}");
    assert_eq!(hybrid.len(), 60 + 1 + 44);
    for form in [
      hybrid.clone(),
      format!("\n{hybrid} \n"),
      format!("{pem}.{ML_DSA_FINGERPRINT}"),
    ] {
      let key = HybridPublicKey::parse(kind, &form).unwrap();
      assert_eq!(key.public_key, keys.public);
      assert_eq!(
        key.post_quantum.as_ref().map(PqFingerprint::as_str),
        Some(ML_DSA_FINGERPRINT)
      );
      assert!(key.is_post_quantum());
      // One string form.
      assert_eq!(key.to_string(), hybrid);
      assert_eq!(
        HybridPublicKey::parse(kind, &key.to_string()).unwrap(),
        key
      );
      assert_eq!(
        key.to_classical(),
        HybridPublicKey::classical(keys.public.clone())
      );
    }

    // What is neither.
    for (form, expected) in [
      (format!("{public}."), "Not the fingerprint"),
      (format!("{public}.{public}"), "Not the fingerprint"),
      (
        format!("{public}.{ML_DSA_FINGERPRINT}.{ML_DSA_FINGERPRINT}"),
        "",
      ),
      (format!(".{ML_DSA_FINGERPRINT}"), ""),
      (ML_DSA_FINGERPRINT.to_string(), ""),
      (
        format!("{public} .{ML_DSA_FINGERPRINT}x"),
        "Not the fingerprint",
      ),
      (String::new(), ""),
    ] {
      assert_err(HybridPublicKey::parse(kind, &form), expected);
    }

    // A key of the other algorithm is refused as it is without a
    // fingerprint.
    let other = match kind {
      PkiKind::Signature => PkiKind::Mutual,
      PkiKind::Mutual => PkiKind::Signature,
    };
    for form in [public.to_string(), hybrid.clone()] {
      let e = HybridPublicKey::parse(other, &form).unwrap_err();
      assert!(e.is::<crate::WrongKeyAlgorithm>(), "{e:#}");
    }
  }
}

#[test]
fn hybrid_public_key_specs_read_files_and_inline_keys() {
  let dir = std::env::temp_dir().join(format!(
    "mogh_pki_hybrid_public_key_specs_{}",
    std::process::id()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  let classical = HybridPublicKey::classical(keys.public.clone());
  let hybrid = keys.hybrid_public_key(PkiKind::Mutual).unwrap();
  assert!(hybrid.is_post_quantum());

  // Inline.
  assert_eq!(
    HybridPublicKey::from_spec(PkiKind::Mutual, keys.public.as_str())
      .unwrap(),
    classical
  );
  assert_eq!(
    HybridPublicKey::from_spec(PkiKind::Mutual, &hybrid.to_string())
      .unwrap(),
    hybrid
  );

  // A file as it was before: the pem of the public key.
  let path = dir.join("classical.pub");
  keys.public.write_pem_sync(&path).unwrap();
  let spec = format!("file:{}", path.display());
  assert_eq!(
    HybridPublicKey::from_spec(PkiKind::Mutual, &spec).unwrap(),
    classical
  );
  assert_eq!(
    HybridPublicKey::from_file(PkiKind::Mutual, &path).unwrap(),
    classical
  );

  // A file with the string form, with or without a line break.
  let path = dir.join("hybrid.pub");
  for contents in [hybrid.to_string(), format!("{hybrid}\n")] {
    std::fs::write(&path, contents).unwrap();
    assert_eq!(
      HybridPublicKey::from_spec(
        PkiKind::Mutual,
        &format!("file:{}", path.display())
      )
      .unwrap(),
      hybrid
    );
  }

  // What can't be read says which file.
  let missing = dir.join("missing.pub");
  assert_err(
    HybridPublicKey::from_file(PkiKind::Mutual, &missing),
    "Failed to read public key at",
  );
  std::fs::write(&path, [0xff, 0xfe, 0x00]).unwrap();
  assert_err(
    HybridPublicKey::from_file(PkiKind::Mutual, &path),
    "it is not UTF-8 text",
  );
  std::fs::write(&path, format!("{}.nothing", keys.public)).unwrap();
  let e =
    HybridPublicKey::from_file(PkiKind::Mutual, &path).unwrap_err();
  let e = format!("{e:#}");
  assert!(e.contains("Invalid public key file at"), "{e}");
  assert!(e.contains("hybrid.pub"), "{e}");
  assert!(e.contains("Not the fingerprint"), "{e}");

  std::fs::remove_dir_all(dir).unwrap();
}

/// What a pin makes of the key somebody proved to hold: every pair
/// of a pin and a proof.
#[test]
fn a_pin_with_a_fingerprint_requires_the_post_quantum_key() {
  let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  let other_keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  let classical = HybridPublicKey::classical(keys.public.clone());
  let hybrid = keys.hybrid_public_key(PkiKind::Mutual).unwrap();
  // The same X25519 key with another ML-DSA-65 key.
  let other_post_quantum = HybridPublicKey {
    public_key: keys.public.clone(),
    post_quantum: other_keys
      .hybrid_public_key(PkiKind::Mutual)
      .unwrap()
      .post_quantum,
  };
  assert_ne!(hybrid.post_quantum, other_post_quantum.post_quantum);

  use PinVerdict::*;
  for (pin, proved, verdict) in [
    (&classical, &classical, Match),
    (&classical, &hybrid, MatchUnpinned),
    (&classical, &other_post_quantum, MatchUnpinned),
    (&hybrid, &hybrid, Match),
    (&hybrid, &classical, PostQuantumRequired),
    (&hybrid, &other_post_quantum, PostQuantumRequired),
    (&other_post_quantum, &hybrid, PostQuantumRequired),
  ] {
    assert_eq!(pin.check(proved), verdict, "{pin} / {proved}");
    assert_eq!(
      verdict.accepted(),
      matches!(verdict, Match | MatchUnpinned)
    );
  }

  // Another classical key is another key, whatever comes with it:
  // also the ML-DSA-65 key of the pin.
  let stolen_fingerprint = HybridPublicKey {
    public_key: other_keys.public.clone(),
    post_quantum: hybrid.post_quantum.clone(),
  };
  for pin in [&classical, &hybrid] {
    for proved in [
      &HybridPublicKey::classical(other_keys.public.clone()),
      &other_keys.hybrid_public_key(PkiKind::Mutual).unwrap(),
      &stolen_fingerprint,
    ] {
      assert_eq!(pin.check(proved), OtherKey, "{pin} / {proved}");
      assert!(!pin.check(proved).accepted());
    }
  }
}
