use data_encoding::BASE64;
use der::Encode as _;

use super::{
  EncodedKeyPair, Pkcs8PrivateKey, SpkiPublicKey,
  private::UnreadKeyAttributes,
};
use crate::{PkiKind, WrongKeyAlgorithm};

const KINDS: [PkiKind; 2] = [PkiKind::Signature, PkiKind::Mutual];

/// The oid the keys of `pki_kind` are encoded with.
fn oid(pki_kind: PkiKind) -> &'static str {
  match pki_kind {
    PkiKind::Signature => "1.3.101.112",
    PkiKind::Mutual => "1.3.101.110",
  }
}

/// The kind whose keys are of the other algorithm.
fn other(pki_kind: PkiKind) -> PkiKind {
  match pki_kind {
    PkiKind::Signature => PkiKind::Mutual,
    PkiKind::Mutual => PkiKind::Signature,
  }
}

/// `err` refuses a key of the other algorithm than `used_as` uses.
#[track_caller]
fn assert_wrong_algorithm(err: &anyhow::Error, used_as: PkiKind) {
  assert_eq!(
    err.downcast_ref::<WrongKeyAlgorithm>(),
    Some(&WrongKeyAlgorithm {
      expected: used_as.key_algorithm(),
      found: other(used_as).key_algorithm(),
    }),
    "{err:#}"
  );
}

fn encode_pkcs8_b64(oid: &str, raw_private_key: &[u8]) -> String {
  let octet =
    der::asn1::OctetStringRef::new(raw_private_key).unwrap();
  let mut buf = [0u8; 128];
  let octet_der = octet.encode_to_slice(&mut buf).unwrap();
  let pki = pkcs8::PrivateKeyInfoRef {
    algorithm: spki::AlgorithmIdentifier {
      oid: spki::ObjectIdentifier::new_unwrap(oid),
      parameters: None,
    },
    private_key: der::asn1::OctetStringRef::new(octet_der).unwrap(),
    public_key: None,
  };
  let mut buf = [0u8; 128];
  BASE64.encode(pki.encode_to_slice(&mut buf).unwrap())
}

fn encode_spki_der(
  oid: &str,
  raw_public_key: &[u8],
  unused_bits: u8,
) -> Vec<u8> {
  let spki = spki::SubjectPublicKeyInfo {
    algorithm: spki::AlgorithmIdentifier::<der::AnyRef<'_>> {
      oid: spki::ObjectIdentifier::new_unwrap(oid),
      parameters: None,
    },
    subject_public_key: der::asn1::BitStringRef::new(
      unused_bits,
      raw_public_key,
    )
    .unwrap(),
  };
  let mut buf = [0u8; 128];
  spki.encode_to_slice(&mut buf).unwrap().to_vec()
}

#[test]
fn generate_private_key_raw_bytes_round_trip() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let raw = keys.private.as_raw_bytes(kind).unwrap();
    let restored =
      Pkcs8PrivateKey::from_raw_bytes(kind, &raw).unwrap();
    assert_eq!(restored.as_raw_bytes(kind).unwrap(), raw);
    // The raw bytes are the key of the kind alone: the ML-DSA-65
    // seed a mutual key carries is not in them.
    assert!(!restored.carries_post_quantum_key());
    assert_eq!(restored.as_str().len(), 64);
    if !keys.private.carries_post_quantum_key() {
      assert_eq!(keys.private.as_str(), restored.as_str());
    }
  }
}

#[test]
fn generate_private_key_pem_round_trip() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let pem = keys.private.as_pem();
    let restored =
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &pem).unwrap();
    assert_eq!(keys.private.as_str(), restored.as_str());
    assert_eq!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, &pem).unwrap(),
      keys.private.as_raw_bytes(kind).unwrap()
    );
  }
}

#[test]
fn generate_private_key_base64_round_trip() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    // Stored format is 64 character base64 der, 132 characters with
    // an ML-DSA-65 seed.
    assert_eq!(
      keys.private.as_str().len(),
      if keys.private.carries_post_quantum_key() {
        132
      } else {
        64
      }
    );
    let restored = Pkcs8PrivateKey::from_maybe_raw_bytes(
      kind,
      keys.private.as_str(),
    )
    .unwrap();
    assert_eq!(keys.private.as_str(), restored.as_str());
  }
}

#[test]
fn private_key_constant_time_eq_matches_expected() {
  let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let same = Pkcs8PrivateKey::from(keys.private.as_str().to_string());
  // Pkcs8PrivateKey has no Debug impl (it is secret
  // material), so use plain boolean assertions.
  assert!(keys.private == same);
  assert!(keys.private == keys.private.clone());

  let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  assert!(keys.private != other.private);

  // Differing lengths must compare unequal
  let truncated =
    Pkcs8PrivateKey::from(keys.private.as_str()[..32].to_string());
  assert!(keys.private != truncated);
}

#[test]
fn generate_public_key_pem_round_trip() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let pem = keys.public.as_pem();
    let restored = SpkiPublicKey::from_maybe_pem(kind, &pem).unwrap();
    assert_eq!(keys.public, restored);
  }
}

/// The stored public key names its algorithm: its first 16
/// characters tell the keys of the two kinds apart.
#[test]
fn public_key_strings_name_their_algorithm() {
  for (kind, prefix) in [
    (PkiKind::Signature, "MCowBQYDK2VwAyEA"),
    (PkiKind::Mutual, "MCowBQYDK2VuAyEA"),
  ] {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    assert_eq!(keys.public.as_str().len(), 60);
    assert!(
      keys.public.as_str().starts_with(prefix),
      "{}",
      keys.public
    );
  }
}

#[test]
fn generate_public_key_der_and_raw_bytes_round_trip() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let der =
      SpkiPublicKey::maybe_pem_to_der(keys.public.as_str()).unwrap();
    assert_eq!(
      SpkiPublicKey::from_der(kind, &der).unwrap(),
      keys.public
    );
    let raw = SpkiPublicKey::der_to_raw_bytes(kind, &der).unwrap();
    assert_eq!(
      SpkiPublicKey::from_raw_bytes(kind, &raw).unwrap(),
      keys.public
    );
    assert_eq!(
      SpkiPublicKey::maybe_pem_to_raw_bytes(
        kind,
        keys.public.as_str()
      )
      .unwrap(),
      raw
    );
  }
}

#[test]
fn public_key_derivation_is_consistent() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let computed = keys.private.compute_public_key(kind).unwrap();
    assert_eq!(keys.public, computed);
    assert_eq!(
      SpkiPublicKey::from_private_key(kind, keys.private.as_str())
        .unwrap(),
      keys.public
    );
    // Not as a key of the other kind: the algorithm is another.
    let err =
      keys.private.compute_public_key(other(kind)).unwrap_err();
    assert_wrong_algorithm(&err, other(kind));
  }
}

#[test]
fn from_private_key_derives_matching_public_key() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let restored =
      EncodedKeyPair::from_private_key(kind, keys.private.as_str())
        .unwrap();
    assert_eq!(keys.private.as_str(), restored.private.as_str());
    assert_eq!(keys.public, restored.public);
  }
}

#[test]
fn short_raw_private_key_is_zero_padded() {
  let mut expected = [0u8; 32];
  expected[..5].copy_from_slice(b"hello");
  for kind in KINDS {
    let key =
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, "hello").unwrap();
    assert_eq!(key.as_raw_bytes(kind).unwrap(), expected);
    assert_eq!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, "hello").unwrap(),
      expected
    );
    // Derivation must agree between the raw and pkcs8 forms
    let from_raw =
      SpkiPublicKey::from_private_key(kind, "hello").unwrap();
    let from_pkcs8 = key.compute_public_key(kind).unwrap();
    assert_eq!(from_raw, from_pkcs8);
  }
}

/// Raw key bytes name no algorithm: they are the key of whichever
/// kind they are used as, and so another key for each.
#[test]
fn raw_private_key_is_the_key_of_the_kind_it_is_used_as() {
  // 32 characters, as an onboarding key is.
  let raw = "O_abcdefghijklmnopqrstuvwxyz01_O";
  assert_eq!(raw.len(), 32);
  let signature =
    EncodedKeyPair::from_private_key(PkiKind::Signature, raw)
      .unwrap();
  let mutual =
    EncodedKeyPair::from_private_key(PkiKind::Mutual, raw).unwrap();
  assert_ne!(signature.public.as_str(), mutual.public.as_str());
  assert!(signature.private != mutual.private);

  // For signatures it is the Ed25519 seed.
  let seed: [u8; 32] = raw.as_bytes().try_into().unwrap();
  let expected = ed25519_dalek::SigningKey::from_bytes(&seed)
    .verifying_key()
    .to_bytes();
  assert_eq!(
    SpkiPublicKey::maybe_pem_to_raw_bytes(
      PkiKind::Signature,
      signature.public.as_str()
    )
    .unwrap(),
    expected
  );

  // Once encoded, the key names its algorithm.
  let err = EncodedKeyPair::from_private_key(
    PkiKind::Mutual,
    signature.private.as_str(),
  )
  .err()
  .unwrap();
  assert_wrong_algorithm(&err, PkiKind::Mutual);

  // One character more is no raw key.
  let longer = format!("{raw}x");
  for kind in KINDS {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &longer).is_err()
    );
  }
}

/// The example key of RFC 8410 (section 10.3), in the form
/// `openssl genpkey -algorithm ed25519` writes one.
#[test]
fn signature_keys_are_rfc8410_ed25519_keys() {
  let private = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
  let public =
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
  let private_pem = format!(
    "-----BEGIN PRIVATE KEY-----\n{private}\n-----END PRIVATE KEY-----\n"
  );
  let public_pem = format!(
    "-----BEGIN PUBLIC KEY-----\n{public}\n-----END PUBLIC KEY-----\n"
  );

  let keys = EncodedKeyPair::from_private_key(
    PkiKind::Signature,
    &private_pem,
  )
  .unwrap();
  assert_eq!(keys.private.as_str(), private);
  assert_eq!(keys.public.as_str(), public);
  assert_eq!(keys.private.as_pem(), private_pem);
  assert_eq!(keys.public.as_pem(), public_pem);
  assert_eq!(
    SpkiPublicKey::from_maybe_pem(PkiKind::Signature, &public_pem)
      .unwrap(),
    keys.public
  );
}

/// The second example key of RFC 8410 (section 10.3): the key of
/// the test above as pkcs8 v2 (OneAsymmetricKey), with an attribute
/// (`[0]`, the friendlyName "Curdle Chairs") before its public key
/// (`[1]`). Since pkcs8 0.11 the parser decodes the attributes field
/// itself, where 0.10 skipped every field before the public key, so
/// a key exported with attributes (`openssl pkcs8` keeps those of a
/// PKCS#12 key) is pinned here: it loads as the same key as its v1
/// form, in each way a key is given.
#[test]
fn signature_keys_with_attributes_load_as_their_v1_form() {
  let v2 = "MHICAQEwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhCoB8wHQYKKoZIhvcNAQkJFDEPDA1DdXJkbGUgQ2hhaXJzgSEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
  let private = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
  let public =
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
  let v2_pem = super::encode_pem("PRIVATE KEY", v2);

  for input in [v2, v2_pem.as_str()] {
    let keys =
      EncodedKeyPair::from_private_key(PkiKind::Signature, input)
        .unwrap();
    assert_eq!(keys.private.as_str(), private);
    assert_eq!(keys.public.as_str(), public);
    // The form of a node's own key, written down in its config.
    assert_eq!(
      Pkcs8PrivateKey::from_inline_key(PkiKind::Signature, input)
        .unwrap()
        .as_str(),
      private
    );
    // The algorithm is still read past the attributes.
    assert_wrong_algorithm(
      &Pkcs8PrivateKey::from_maybe_raw_bytes(PkiKind::Mutual, input)
        .unwrap_err(),
      PkiKind::Mutual,
    );
  }

  let dir = scratch_dir("rfc8410_attributes");
  let path = dir.join("key.pem");
  std::fs::write(&path, &v2_pem).unwrap();
  let on_disk =
    EncodedKeyPair::from_file(PkiKind::Signature, &path).unwrap();
  assert_eq!(on_disk.private.as_str(), private);
  assert_eq!(on_disk.public.as_str(), public);
  let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn private_key_rejects_oversized_input() {
  let too_long = "a".repeat(65);
  for kind in KINDS {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &too_long).is_err()
    );
    assert!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, &too_long).is_err()
    );
    assert!(
      Pkcs8PrivateKey::from_raw_bytes(kind, &[0u8; 33]).is_err()
    );
  }
}

#[test]
fn private_key_rejects_invalid_base64() {
  let invalid = "!".repeat(64);
  for kind in KINDS {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &invalid).is_err()
    );
    assert!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, &invalid).is_err()
    );
  }
}

#[test]
fn private_key_rejects_garbage_pem() {
  let pem =
    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
  for kind in KINDS {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, pem).is_err()
    );
    assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, pem).is_err());
  }
}

#[test]
fn private_key_rejects_truncated_der() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let mut der = BASE64.decode(keys.private.as_bytes()).unwrap();
    der.truncate(der.len() - 4);
    let truncated = BASE64.encode(&der);
    assert!(
      Pkcs8PrivateKey::raw_bytes(kind, truncated.as_bytes()).is_err()
    );
  }
}

/// A key names its algorithm, and is only a key of the kind using
/// it: an X25519 key is no signature key, an Ed25519 key no mutual
/// handshake key. Refused with an error callers can tell from a
/// malformed key.
#[test]
fn keys_of_the_other_algorithm_are_refused() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(other(kind)).unwrap();

    let private = keys.private.as_str();
    let private_pem = keys.private.as_pem();
    for input in [private, private_pem.as_str()] {
      assert_wrong_algorithm(
        &Pkcs8PrivateKey::from_maybe_raw_bytes(kind, input)
          .unwrap_err(),
        kind,
      );
      assert_wrong_algorithm(
        &Pkcs8PrivateKey::maybe_raw_bytes(kind, input).unwrap_err(),
        kind,
      );
      assert_wrong_algorithm(
        &EncodedKeyPair::from_private_key(kind, input).err().unwrap(),
        kind,
      );
      assert_wrong_algorithm(
        &SpkiPublicKey::from_private_key(kind, input).unwrap_err(),
        kind,
      );
    }
    assert_wrong_algorithm(
      &Pkcs8PrivateKey::raw_bytes(kind, private.as_bytes())
        .unwrap_err(),
      kind,
    );
    assert_wrong_algorithm(
      &keys.private.as_raw_bytes(kind).unwrap_err(),
      kind,
    );

    let public = keys.public.as_str();
    let public_pem = keys.public.as_pem();
    for input in [public, public_pem.as_str()] {
      assert_wrong_algorithm(
        &SpkiPublicKey::from_maybe_pem(kind, input).unwrap_err(),
        kind,
      );
      assert_wrong_algorithm(
        &SpkiPublicKey::maybe_pem_to_raw_bytes(kind, input)
          .unwrap_err(),
        kind,
      );
      assert_wrong_algorithm(
        &SpkiPublicKey::from_spec(kind, input).unwrap_err(),
        kind,
      );
    }
    let der = SpkiPublicKey::maybe_pem_to_der(public).unwrap();
    assert_wrong_algorithm(
      &SpkiPublicKey::from_der(kind, &der).unwrap_err(),
      kind,
    );
    assert_wrong_algorithm(
      &SpkiPublicKey::der_to_raw_bytes(kind, &der).unwrap_err(),
      kind,
    );

    // The message names both algorithms.
    for message in [
      SpkiPublicKey::from_maybe_pem(kind, public)
        .unwrap_err()
        .to_string(),
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, private)
        .unwrap_err()
        .to_string(),
    ] {
      assert!(
        message.contains(&kind.key_algorithm().to_string()),
        "{message}"
      );
      assert!(
        message.contains(&other(kind).key_algorithm().to_string()),
        "{message}"
      );
    }
  }
}

#[test]
fn keys_of_an_unsupported_algorithm_are_refused() {
  // X448 and Ed448: neither of the two, so no WrongKeyAlgorithm.
  for unsupported in ["1.3.101.111", "1.3.101.113"] {
    let private = encode_pkcs8_b64(unsupported, &[7u8; 32]);
    let public = encode_spki_der(unsupported, &[7u8; 32], 0);
    for kind in KINDS {
      for err in [
        Pkcs8PrivateKey::raw_bytes(kind, private.as_bytes())
          .unwrap_err(),
        Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &private)
          .unwrap_err(),
        SpkiPublicKey::from_der(kind, &public).unwrap_err(),
        SpkiPublicKey::der_to_raw_bytes(kind, &public).unwrap_err(),
      ] {
        assert!(
          err.downcast_ref::<WrongKeyAlgorithm>().is_none(),
          "{err:#}"
        );
        assert!(
          format!("{err:#}").contains("not supported"),
          "{err:#}"
        );
      }
    }
  }
}

#[test]
fn private_key_rejects_oversized_inner_octet_without_panic() {
  // Well formed pkcs8 with a 48 byte inner key must
  // error (not panic) on conversion to raw bytes.
  for kind in KINDS {
    let b64 = encode_pkcs8_b64(oid(kind), &[7u8; 48]);
    assert!(
      Pkcs8PrivateKey::raw_bytes(kind, b64.as_bytes()).is_err()
    );
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64).is_err()
    );
  }
}

#[test]
fn public_key_rejects_invalid_input() {
  for kind in KINDS {
    assert!(
      SpkiPublicKey::from_maybe_pem(kind, "not-base-64!").is_err()
    );
    assert!(
      SpkiPublicKey::from_maybe_pem(
        kind,
        "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"
      )
      .is_err()
    );
    assert!(SpkiPublicKey::from_raw_bytes(kind, &[0u8; 16]).is_err());
    assert!(SpkiPublicKey::from_raw_bytes(kind, &[0u8; 33]).is_err());
  }
}

#[test]
fn public_key_rejects_truncated_der() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let mut der =
      SpkiPublicKey::maybe_pem_to_der(keys.public.as_str()).unwrap();
    der.truncate(der.len() - 4);
    assert!(SpkiPublicKey::from_der(kind, &der).is_err());
    assert!(SpkiPublicKey::der_to_raw_bytes(kind, &der).is_err());
  }
}

#[test]
fn public_key_rejects_wrong_length_bit_string() {
  for kind in KINDS {
    let der = encode_spki_der(oid(kind), &[7u8; 16], 0);
    assert!(SpkiPublicKey::from_der(kind, &der).is_err());
    assert!(SpkiPublicKey::der_to_raw_bytes(kind, &der).is_err());
  }
}

#[test]
fn public_key_rejects_unaligned_bit_string() {
  for kind in KINDS {
    // A real key, so only the unused bits are wrong with it.
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let raw = SpkiPublicKey::maybe_pem_to_raw_bytes(
      kind,
      keys.public.as_str(),
    )
    .unwrap();
    let der = encode_spki_der(oid(kind), &raw, 0);
    assert!(SpkiPublicKey::from_der(kind, &der).is_ok());
    let der = encode_spki_der(oid(kind), &raw, 3);
    let err = SpkiPublicKey::from_der(kind, &der).unwrap_err();
    assert!(format!("{err:#}").contains("byte-aligned"), "{err:#}");
    assert!(SpkiPublicKey::der_to_raw_bytes(kind, &der).is_err());
  }
}

#[test]
fn pem_wrapping_matches_rfc7468() {
  // A 96 character base64 body must wrap at 64 characters,
  // or pem_rfc7468 will reject it on re-parse.
  let long = SpkiPublicKey::from("A".repeat(96));
  let pem = long.as_pem();
  for line in pem.lines() {
    assert!(line.len() <= 64);
  }
  assert!(pem_rfc7468::decode_vec(pem.as_bytes()).is_ok());
}

#[test]
fn generate_write_and_load_round_trip() {
  for kind in KINDS {
    let dir = std::env::temp_dir().join(format!(
      "mogh_pki_test_{kind:?}_{}_{}",
      std::process::id(),
      std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos()
    ));
    let path = dir.join("test.key");

    let keys =
      EncodedKeyPair::generate_write_sync(kind, &path).unwrap();

    let private = Pkcs8PrivateKey::from_file(kind, &path).unwrap();
    assert_eq!(keys.private.as_str(), private.as_str());

    let public =
      SpkiPublicKey::from_file(kind, path.with_extension("pub"))
        .unwrap();
    assert_eq!(keys.public, public);

    // Loading with existing file must return the same pair
    let loaded =
      EncodedKeyPair::load_maybe_generate(kind, &path).unwrap();
    assert_eq!(keys.private.as_str(), loaded.private.as_str());
    assert_eq!(keys.public, loaded.public);

    let spec =
      format!("file:{}", path.with_extension("pub").display());
    assert_eq!(
      SpkiPublicKey::from_spec(kind, &spec).unwrap(),
      keys.public
    );

    // The key file of one kind is not loaded as the other, and not
    // replaced by a new key either.
    let before = std::fs::read(&path).unwrap();
    let err = EncodedKeyPair::load_maybe_generate(other(kind), &path)
      .err()
      .unwrap();
    assert_wrong_algorithm(&err, other(kind));
    assert_eq!(std::fs::read(&path).unwrap(), before);

    std::fs::remove_dir_all(&dir).ok();
  }
}

/// A fresh scratch directory per test (no tempfile dependency).
/// A key file's text which holds no key: a short text (`garbage`)
/// would read as a raw key (up to 32 bytes, see
/// `Pkcs8PrivateKey::from_maybe_raw_bytes`).
const NO_KEY: &str = "not a key: longer than a raw key's 32 bytes";

fn scratch_dir(name: &str) -> std::path::PathBuf {
  let dir = std::env::temp_dir().join(format!(
    "mogh_pki_{name}_{}_{}",
    std::process::id(),
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_nanos()
  ));
  std::fs::create_dir_all(&dir).unwrap();
  dir
}

/// A path given without `file:` (or with it misspelled) would be
/// taken for the key itself, as up to 32 bytes are: one anybody can
/// derive from where key files usually are.
#[test]
fn a_private_key_spec_which_looks_like_a_path_is_refused() {
  use super::RotatableKeyPair;

  for pki_kind in [PkiKind::Signature, PkiKind::Mutual] {
    for spec in [
      "/config/keys/periphery.key",
      "/etc/cicada/keys/cperiphery.key",
      "./keys/device.key",
      "../device.key",
      "~/.config/komodo/core.key",
      " /config/keys/periphery.key",
      // The prefix in another case, not as it is taken.
      "File:/etc/cicada/key",
      "FILE:/k",
      // Whatever its length.
      "/a/path/which/is/longer/than/a/raw/key/could/be/device.key",
      // Made of what base64 is made of, at a length base64 has: a
      // path all the same, not what a random key reads like.
      "/config/keys/corekey",
      "/run/secrets/key",
      "/run/secrets/passkey",
      "/etc/app/key",
      "/var/lib/app/private",
      "/path/to/key",
      // Without anything a path starts with, by how it ends.
      "keys/device.key",
      "device.key",
      "config/core.PEM",
      "signing.pk8",
      // On Windows.
      "C:\\keys\\core",
      "c:/keys/core",
      ".\\core",
    ] {
      let err =
        match RotatableKeyPair::from_private_key_spec(pki_kind, spec)
        {
          Ok(_) => panic!("{spec:?} was taken as a key"),
          Err(e) => format!("{e:#}"),
        };
      assert!(
        err.contains("looks like a file path"),
        "{spec}: {err}"
      );
    }
    // A raw key (exactly 32 bytes) is still one, also with a slash
    // in it, or at its start where the rest reads as random base64
    // (as one in 64 of the keys `openssl rand -base64 24` prints
    // do).
    let random = format!("/{}", "aB3+".repeat(8).split_at(31).0);
    let raw = |start: &str| format!("{start:-<32}");
    for spec in [
      raw("a-raw-key"),
      raw("pass/word"),
      raw("file"),
      raw("files:1"),
      random,
      "/Zk8+Q2xw9AaQm5vR3hLp0Z7Tw1Yc2Ux".to_string(),
    ] {
      assert_eq!(spec.len(), 32);
      let pair =
        RotatableKeyPair::from_private_key_spec(pki_kind, &spec)
          .unwrap_or_else(|e| panic!("{spec:?}: {e:#}"));
      assert!(pair.path().is_none());
    }
    // The name of a file which is there (the tests run in the
    // directory of the crate) is never looked up as one: as a raw
    // key, it is too short.
    for spec in ["Cargo.toml", "key", ".key"] {
      let err =
        RotatableKeyPair::from_private_key_spec(pki_kind, spec)
          .err()
          .unwrap_or_else(|| panic!("{spec:?} was taken"));
      assert!(
        format!("{err:#}").contains("exactly 32 raw bytes"),
        "{spec}: {err:#}"
      );
    }
    // And so is a key in either pkcs8 form.
    let keys = EncodedKeyPair::generate(pki_kind).unwrap();
    for spec in [
      keys.private.as_str().to_string(),
      keys.private.as_pem().to_string(),
    ] {
      let pair =
        RotatableKeyPair::from_private_key_spec(pki_kind, &spec)
          .unwrap();
      assert_eq!(pair.load().public, keys.public);
    }
  }
}

/// A key given inline (the key of a node's own identity in its
/// config) is pkcs8 (pem, or base64 der) or exactly 32 raw bytes. A
/// shorter raw value is the key itself, zero padded, with no key
/// derivation: `changeme` or the node's name is a key anybody can
/// find from its public key, so it is refused, with an error naming
/// the accepted forms and never the value. The entry points of keys
/// given on purpose as raw values (onboarding and recovery keys,
/// [Pkcs8PrivateKey::from_maybe_raw_bytes]) still take them.
#[test]
fn a_short_raw_inline_key_is_refused() {
  use super::RotatableKeyPair;

  for kind in KINDS {
    for short in [
      "changeme",
      "komodo-periphery-1",
      "a",
      // 31 bytes.
      "0123456789012345678901234567890",
    ] {
      for err in [
        RotatableKeyPair::from_private_key_spec(kind, short)
          .err()
          .map(|e| format!("{e:#}")),
        EncodedKeyPair::from_inline_key(kind, short)
          .err()
          .map(|e| format!("{e:#}")),
        Pkcs8PrivateKey::from_inline_key(kind, short)
          .err()
          .map(|e| format!("{e:#}")),
      ] {
        let err =
          err.unwrap_or_else(|| panic!("{short:?} was taken"));
        assert!(err.contains("shorter than 32 bytes"), "{err}");
        assert!(
          err.contains("pkcs8 encoded (pem, or base64 der)")
            && err.contains("exactly 32 raw bytes"),
          "{err}"
        );
        // (Not checked for a one letter value: messages have letters.)
        assert!(short.len() < 2 || !err.contains(short), "{err}");
      }
      // Onboarding and recovery keys are still read as given.
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, short).unwrap();
      EncodedKeyPair::from_private_key(kind, short).unwrap();
    }

    // Exactly 32 raw bytes, as given (a trailing line break is a
    // byte of the key).
    let raw = "0123456789012345678901234567890\n";
    assert_eq!(raw.len(), 32);
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, raw).unwrap();
    assert_eq!(
      pair.load().public,
      EncodedKeyPair::from_private_key(kind, raw).unwrap().public
    );
    assert_eq!(
      EncodedKeyPair::from_inline_key(kind, raw).unwrap().public,
      pair.load().public
    );

    // Pkcs8, in either form, whatever its length.
    let keys = EncodedKeyPair::generate(kind).unwrap();
    for key in
      [keys.private.as_str().to_string(), keys.private.as_pem()]
    {
      assert_eq!(
        Pkcs8PrivateKey::from_inline_key(kind, &key).unwrap(),
        keys.private
      );
      assert_eq!(
        RotatableKeyPair::from_private_key_spec(kind, &key)
          .unwrap()
          .load()
          .public,
        keys.public
      );
    }

    // Longer, and no pkcs8: the accepted forms, never the value.
    let long = "this-is-not-a-key-but-a-passphrase-of-some-length";
    for err in [
      RotatableKeyPair::from_private_key_spec(kind, long)
        .err()
        .map(|e| format!("{e:#}")),
      Pkcs8PrivateKey::from_inline_key(kind, long)
        .err()
        .map(|e| format!("{e:#}")),
    ] {
      let err = err.expect("a passphrase was taken");
      assert!(
        err.contains("pkcs8 encoded (pem, or base64 der)")
          && err.contains("exactly 32 raw bytes"),
        "{err}"
      );
      assert!(!err.contains(long), "{err}");
      assert!(!err.contains("32 characters or less"), "{err}");
    }

    // A path, whatever its length, also for a chosen key.
    let path = "/etc/komodo/keys/periphery-01.key";
    let err = Pkcs8PrivateKey::from_inline_key(kind, path)
      .err()
      .map(|e| format!("{e:#}"))
      .expect("a path was taken");
    assert!(err.contains("looks like a file path"), "{err}");
    assert!(!err.contains(path), "{err}");
    // A key of the other algorithm says so.
    let other_keys = EncodedKeyPair::generate(other(kind)).unwrap();
    let err = Pkcs8PrivateKey::from_inline_key(
      kind,
      other_keys.private.as_str(),
    )
    .unwrap_err();
    assert_wrong_algorithm(&err, kind);
  }
}

/// A `file:` spec as an environment variable or a config line gives
/// it: whitespace around the spec, or after `file:`, is no part of
/// the path. Taken with it, the path named another file, where a
/// new key was generated in place of the configured one.
#[test]
fn a_file_spec_is_read_without_surrounding_whitespace() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("trimmed_spec");
  for kind in KINDS {
    let key_path = dir.join(format!("{kind:?}.key"));
    let keys =
      EncodedKeyPair::generate_write_sync(kind, &key_path).unwrap();
    let path = key_path.display();
    for spec in [
      format!("file:{path} "),
      format!("file:{path}\r"),
      format!("file: {path}"),
      format!(" file:{path}\r\n"),
      format!("\tfile:\t{path}\n"),
    ] {
      let pair = RotatableKeyPair::from_private_key_spec(kind, &spec)
        .unwrap_or_else(|e| panic!("{spec:?}: {e:#}"));
      assert_eq!(pair.load().public, keys.public, "{spec:?}");
      // Resolved: the same file (temp dirs may sit behind a link).
      assert_eq!(
        pair.path(),
        Some(std::fs::canonicalize(&*key_path).unwrap().as_path())
      );
      assert_eq!(
        super::key_spec_path(&spec)
          .unwrap()
          .map(|path| path.display().to_string()),
        Some(path.to_string())
      );
    }
    let public = dir.join(format!("{kind:?}.pub"));
    let public = public.display();
    for spec in
      [format!("file:{public} "), format!(" file: {public}\n")]
    {
      assert_eq!(
        SpkiPublicKey::from_spec(kind, &spec)
          .unwrap_or_else(|e| panic!("{spec:?}: {e:#}")),
        keys.public
      );
    }
  }
  // No key was generated anywhere else.
  let mut names = std::fs::read_dir(&dir)
    .unwrap()
    .map(|entry| entry.unwrap().file_name())
    .collect::<Vec<_>>();
  names.sort();
  assert_eq!(
    names,
    ["Mutual.key", "Mutual.pub", "Signature.key", "Signature.pub"]
  );
  // An inline key is not a spec of a file.
  assert!(super::key_spec_path(" MC4CAQ ").unwrap().is_none());
  std::fs::remove_dir_all(dir).unwrap();
}

/// `file:` naming no file is an error saying so, never a key file
/// at an empty or blank path.
#[test]
fn a_file_spec_without_a_path_is_refused() {
  use super::RotatableKeyPair;

  for spec in ["file:", "file: ", " file:\r\n", "file:\t"] {
    for kind in KINDS {
      let err =
        match RotatableKeyPair::from_private_key_spec(kind, spec) {
          Ok(_) => panic!("{spec:?} was taken"),
          Err(e) => format!("{e:#}"),
        };
      assert!(err.contains("names no key file"), "{spec:?}: {err}");
      let err = SpkiPublicKey::from_spec(kind, spec)
        .err()
        .map(|e| format!("{e:#}"))
        .unwrap_or_else(|| panic!("{spec:?} was taken"));
      assert!(err.contains("names no key file"), "{spec:?}: {err}");
    }
    assert!(super::key_spec_path(spec).is_err());
  }
}

/// The public key is written beside the private key, at
/// `path.with_extension("pub")`: for a private key path ending in
/// `.pub`, the private key file itself, which then held only the
/// public key. Refused wherever a private key is written, or loaded
/// to be used (in any case, as case insensitive filesystems take
/// it), and nothing is written.
#[tokio::test]
async fn a_private_key_path_ending_in_pub_is_refused() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("pub_extension");
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    for name in ["device.pub", "device.PUB", "device.Pub"] {
      let path = dir.join(name);
      let spec = format!("file:{}", path.display());
      for err in [
        RotatableKeyPair::from_private_key_spec(kind, &spec)
          .err()
          .map(|e| format!("{e:#}")),
        EncodedKeyPair::load_maybe_generate(kind, &path)
          .err()
          .map(|e| format!("{e:#}")),
        EncodedKeyPair::generate_write_sync(kind, &path)
          .err()
          .map(|e| format!("{e:#}")),
        EncodedKeyPair::generate_write_async(kind, &path)
          .await
          .err()
          .map(|e| format!("{e:#}")),
        keys
          .private
          .write_pem_sync(&path)
          .err()
          .map(|e| format!("{e:#}")),
        keys
          .private
          .write_pem_async(&path)
          .await
          .err()
          .map(|e| format!("{e:#}")),
      ] {
        let err = err.unwrap_or_else(|| panic!("{name}: taken"));
        assert!(err.contains("ends in `.pub`"), "{name}: {err}");
      }
      assert!(!path.exists(), "{name}");
      // A key file there already is refused all the same (a
      // rotation would write its public key over it), and left as
      // it is.
      std::fs::write(&path, keys.private.as_pem()).unwrap();
      for err in [
        RotatableKeyPair::from_private_key_spec(kind, &spec)
          .err()
          .map(|e| format!("{e:#}")),
        EncodedKeyPair::load_maybe_generate(kind, &path)
          .err()
          .map(|e| format!("{e:#}")),
      ] {
        let err = err.unwrap_or_else(|| panic!("{name}: taken"));
        assert!(err.contains("ends in `.pub`"), "{name}: {err}");
      }
      assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        keys.private.as_pem()
      );
      // Reading it is fine, eg. to compute its public key.
      assert_eq!(
        EncodedKeyPair::from_file(kind, &path).unwrap().public,
        keys.public
      );
      std::fs::remove_file(&path).unwrap();
    }
    // `.pub` elsewhere in the name is no public key file name.
    let path = dir.join(format!("{kind:?}.pub.key"));
    let pair = RotatableKeyPair::from_private_key_spec(
      kind,
      &format!("file:{}", path.display()),
    )
    .unwrap();
    assert_eq!(
      SpkiPublicKey::from_file(kind, path.with_extension("pub"))
        .unwrap(),
      pair.load().public
    );
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// A pair rotates within its algorithm, so a rotation file beside
/// the key file (`<key>.next`, `<key>.old`) holding a key of the
/// other algorithm was left by a rotation of an earlier key (one
/// moved away for a new key of this kind), and no rotation of this
/// key can resume or finish with it there. Refused at load as a key
/// of the other algorithm, naming the file, which is left as it is.
/// Checked before a key is generated, so a refused start writes no
/// key.
#[test]
fn a_rotation_file_of_the_other_algorithm_is_refused() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotation_file_algorithm");
  for kind in KINDS {
    let path = dir.join(format!("{kind:?}.key"));
    let spec = format!("file:{}", path.display());
    for suffix in [".next", ".old"] {
      let file = super::sibling(&path, suffix);
      let left = EncodedKeyPair::generate(other(kind)).unwrap();
      left.private.write_pem_sync(&file).unwrap();
      // Without a key file yet, then with one.
      for live in [false, true] {
        if live {
          EncodedKeyPair::generate_write_sync(kind, &path).unwrap();
        }
        let err =
          RotatableKeyPair::from_private_key_spec(kind, &spec)
            .err()
            .unwrap_or_else(|| panic!("{suffix}, {live}: taken"));
        assert_wrong_algorithm(&err, kind);
        let message = format!("{err:#}");
        assert!(message.contains("left by a rotation"), "{message}");
        assert!(
          message.contains(&format!("{kind:?}.key{suffix}")),
          "{message}"
        );
        assert!(
          Pkcs8PrivateKey::from_file(other(kind), &file).unwrap()
            == left.private
        );
        assert_eq!(path.exists(), live, "{suffix}");
      }
      std::fs::remove_file(&file).unwrap();
      // Moved away, the key loads.
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
      std::fs::remove_file(&path).unwrap();
    }
    // A rotation file of the same algorithm is one of this key's,
    // left to the rotation (a candidate to resume), and so is one
    // which holds no key.
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    let candidate =
      pair.begin_rotation().unwrap().candidate().clone();
    std::fs::write(super::sibling(&path, ".old"), NO_KEY).unwrap();
    let reloaded =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert!(reloaded.rotation_pending());
    std::fs::remove_file(super::sibling(&path, ".old")).unwrap();
    assert_eq!(
      reloaded.begin_rotation().unwrap().candidate().public,
      candidate.public
    );
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// Whether the key was generated at load, as nothing can know it
/// yet (eg. a server it has to be registered with).
#[tokio::test]
async fn a_pair_tells_whether_its_key_was_generated() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("generated");
  for kind in KINDS {
    let spec =
      format!("file:{}", dir.join(format!("{kind:?}.key")).display());
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert!(pair.generated());
    // What the load did, whatever happens to the key after.
    pair.rotate().await.unwrap();
    assert!(pair.generated());
    // The next load finds the key file.
    let reloaded =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert!(!reloaded.generated());
    assert_eq!(reloaded.load().public, pair.load().public);
    // A key given inline is never generated.
    let inline = RotatableKeyPair::from_private_key_spec(
      kind,
      reloaded.load().private.as_str(),
    )
    .unwrap();
    assert!(!inline.generated());
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// A key file another process created between the look for one and
/// the write of a new one (two processes starting at once on the
/// same missing key file): its key is loaded, never replaced, so no
/// process runs on a key which is no longer on disk.
#[test]
fn a_key_file_created_meanwhile_is_loaded_not_replaced() {
  let dir = scratch_dir("created_meanwhile");
  for kind in KINDS {
    let path = dir.join(format!("{kind:?}.key"));
    // Found missing ...
    assert!(
      EncodedKeyPair::load_existing(kind, &path)
        .unwrap()
        .is_none()
    );
    // ... then created by the other process, which writes its
    // public key file next.
    let winner = EncodedKeyPair::generate(kind).unwrap();
    winner.private.write_pem_sync(&path).unwrap();
    let (keys, generated) =
      EncodedKeyPair::generate_missing(kind, &path).unwrap();
    assert!(!generated);
    assert_eq!(keys.public, winner.public);
    assert!(keys.private == winner.private);
    assert!(
      Pkcs8PrivateKey::from_file(kind, &path).unwrap()
        == winner.private
    );
    assert!(!path.with_extension("pub").exists());
  }
  // Nothing else was written: no public key file, no temp file.
  let mut names = std::fs::read_dir(&dir)
    .unwrap()
    .map(|entry| entry.unwrap().file_name())
    .collect::<Vec<_>>();
  names.sort();
  assert_eq!(names, ["Mutual.key", "Signature.key"]);
  std::fs::remove_dir_all(dir).unwrap();
}

/// Processes starting at once on the same missing key file (threads
/// here, racing on the file system the same way) end up on one key,
/// the one on disk, and only the start which wrote it tells it
/// generated it.
#[test]
fn starts_racing_on_a_missing_key_file_share_one_key() {
  use std::sync::{Arc, Barrier};

  use super::RotatableKeyPair;

  const STARTS: usize = 8;
  /// Runs `start` on `STARTS` threads at once.
  fn race<T: Send + 'static>(
    start: impl Fn() -> T + Send + Sync + 'static,
  ) -> Vec<T> {
    let start = Arc::new(start);
    let barrier = Arc::new(Barrier::new(STARTS));
    let threads = (0..STARTS)
      .map(|_| {
        let (start, barrier) = (start.clone(), barrier.clone());
        std::thread::spawn(move || {
          barrier.wait();
          start()
        })
      })
      .collect::<Vec<_>>();
    threads
      .into_iter()
      .map(|thread| thread.join().unwrap())
      .collect()
  }

  let dir = scratch_dir("racing_starts");
  for kind in KINDS {
    let path = dir.join(format!("{kind:?}.key"));
    let spec = format!("file:{}", path.display());
    let started = race(move || {
      let pair =
        RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
      (pair.load().public.clone(), pair.generated())
    });
    let on_disk = EncodedKeyPair::from_file(kind, &path).unwrap();
    for (public, _) in &started {
      assert_eq!(*public, on_disk.public);
    }
    let generated =
      started.iter().filter(|(_, generated)| *generated).count();
    assert_eq!(generated, 1);
    assert_eq!(
      SpkiPublicKey::from_file(kind, path.with_extension("pub"))
        .unwrap(),
      on_disk.public
    );

    let path = dir.join(format!("{kind:?}-loaded.key"));
    let loaded = race({
      let path = path.clone();
      move || {
        EncodedKeyPair::load_maybe_generate(kind, &path)
          .unwrap()
          .public
      }
    });
    let on_disk = EncodedKeyPair::from_file(kind, &path).unwrap();
    for public in &loaded {
      assert_eq!(*public, on_disk.public);
    }
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// A symlink at the key path to a file which does not exist is
/// refused, the link and where it points left alone: a new key file
/// is created, never written over anything at the path (as a race
/// with another start could have it), nor through a link.
#[cfg(unix)]
#[test]
fn a_symlink_to_a_missing_key_file_is_refused() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("dangling_link");
  for kind in KINDS {
    let target = dir.join(format!("{kind:?}-target.key"));
    let path = dir.join(format!("{kind:?}.key"));
    std::os::unix::fs::symlink(&target, &path).unwrap();
    let spec = format!("file:{}", path.display());
    for err in [
      RotatableKeyPair::from_private_key_spec(kind, &spec)
        .err()
        .map(|e| format!("{e:#}")),
      EncodedKeyPair::load_maybe_generate(kind, &path)
        .err()
        .map(|e| format!("{e:#}")),
    ] {
      let err = err.unwrap_or_else(|| panic!("{kind:?}: generated"));
      assert!(
        err.contains("is a symlink to a file which does not exist"),
        "{err}"
      );
    }
    assert!(path.is_symlink());
    assert!(!target.exists());
    assert!(!path.with_extension("pub").exists());
    // With the key file it points to in place, the key loads
    // through the link, as before.
    let keys =
      EncodedKeyPair::generate_write_sync(kind, &target).unwrap();
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert_eq!(pair.load().public, keys.public);
    assert!(!pair.generated());
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// A key file reached through a symlink (eg. a key path in the
/// config directory pointing into a persistent volume) is rotated
/// where the link points: the link stays, the file it points to holds
/// the new key, and the rotation files and the public key file are
/// written beside that file. A rotation used to replace the link with
/// a file of its own, leaving the previous key where the link pointed:
/// recreated (re-provisioning), the link brought the retired key back.
#[cfg(unix)]
#[tokio::test]
async fn a_symlinked_key_file_is_rotated_where_the_link_points() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("symlinked_key");
  let volume = dir.join("volume");
  let config = dir.join("config");
  std::fs::create_dir_all(&volume).unwrap();
  std::fs::create_dir_all(&config).unwrap();
  let kind = PkiKind::Signature;
  let target = volume.join("device.key");
  let original =
    EncodedKeyPair::generate_write_sync(kind, &target).unwrap();
  let link = config.join("device.key");
  // A relative link, as `ln -s` makes them.
  let points_to = std::path::Path::new("../volume/device.key");
  std::os::unix::fs::symlink(points_to, &link).unwrap();
  let link_intact = || {
    assert!(link.is_symlink(), "the link was replaced");
    assert_eq!(std::fs::read_link(&link).unwrap(), points_to);
  };
  let spec = format!("file:{}", link.display());
  let pair =
    RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
  assert_eq!(pair.load().public, original.public);
  assert!(!pair.generated());
  // The file the link points to, absolute.
  let resolved = std::fs::canonicalize(&target).unwrap();
  assert_eq!(pair.path(), Some(resolved.as_path()));

  // In one step.
  let rotated = pair.rotate().await.unwrap();
  assert_ne!(rotated, original.public);
  link_intact();
  assert_eq!(
    EncodedKeyPair::from_file(kind, &target).unwrap().public,
    rotated
  );
  assert_eq!(
    SpkiPublicKey::from_file(kind, volume.join("device.pub"))
      .unwrap(),
    rotated
  );
  // A restart through the link loads it.
  let reloaded =
    RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
  assert_eq!(reloaded.load().public, rotated);

  // In two phases.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  assert!(volume.join("device.key.next").exists());
  rotation.commit().unwrap();
  link_intact();
  assert_eq!(
    EncodedKeyPair::from_file(kind, &link).unwrap().public,
    candidate.public
  );
  assert_eq!(pair.retired().unwrap().unwrap().public, rotated);
  assert!(volume.join("device.key.old").exists());
  pair.finish_rotation().unwrap();
  assert!(!volume.join("device.key.old").exists());
  assert!(!pair.rotation_pending());

  // Nothing was written beside the link.
  let names = std::fs::read_dir(&config)
    .unwrap()
    .map(|entry| entry.unwrap().file_name())
    .collect::<Vec<_>>();
  assert_eq!(names, ["device.key"]);
  std::fs::remove_dir_all(dir).unwrap();
}

/// A symlink to a key file named `*.pub` is refused as such a path
/// is: the public key file written beside it would be the key file.
#[cfg(unix)]
#[test]
fn a_symlink_to_a_key_file_named_pub_is_refused() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("link_to_pub");
  let kind = PkiKind::Signature;
  let keys = EncodedKeyPair::generate(kind).unwrap();
  let target = dir.join("device.pub");
  std::fs::write(&target, keys.private.as_pem()).unwrap();
  let link = dir.join("device.key");
  std::os::unix::fs::symlink(&target, &link).unwrap();
  let err = RotatableKeyPair::from_private_key_spec(
    kind,
    &format!("file:{}", link.display()),
  )
  .err()
  .expect("a key file named .pub was taken");
  assert!(format!("{err:#}").contains("ends in `.pub`"), "{err:#}");
  assert_eq!(
    Pkcs8PrivateKey::from_file(kind, &target).unwrap(),
    keys.private
  );
  std::fs::remove_dir_all(dir).unwrap();
}

/// The rotation files an earlier version left beside a symlinked key
/// file (it rotated the link's path) are refused, naming where they
/// belong now: ignored, a candidate the caller registered, or a
/// retired key waiting to be revoked, would stay registered.
#[cfg(unix)]
#[test]
fn rotation_files_beside_a_symlinked_key_file_are_refused() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("link_rotation_files");
  let volume = dir.join("volume");
  std::fs::create_dir_all(&volume).unwrap();
  let kind = PkiKind::Signature;
  let target = volume.join("device.key");
  EncodedKeyPair::generate_write_sync(kind, &target).unwrap();
  let link = dir.join("device.key");
  std::os::unix::fs::symlink(&target, &link).unwrap();
  let spec = format!("file:{}", link.display());
  for suffix in [".next", ".old"] {
    let left = dir.join(format!("device.key{suffix}"));
    let candidate = EncodedKeyPair::generate(kind).unwrap();
    candidate.private.write_pem_sync(&left).unwrap();
    let err = RotatableKeyPair::from_private_key_spec(kind, &spec)
      .err()
      .unwrap_or_else(|| panic!("{suffix} beside the link ignored"));
    let err = format!("{err:#}");
    let belongs = std::fs::canonicalize(&volume)
      .unwrap()
      .join(format!("device.key{suffix}"));
    assert!(err.contains(&format!("{left:?}")), "{err}");
    assert!(err.contains(&format!("{belongs:?}")), "{err}");
    // Moved where it belongs, the pair loads (and sees it).
    std::fs::rename(&left, &belongs).unwrap();
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert!(pair.rotation_pending());
    std::fs::remove_file(&belongs).unwrap();
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// [SpkiPublicKey::from_spec] covers what apps read a list of
/// public key specs for (eg. the Periphery keys Komodo Core
/// accepts): a key file in pem or base64 der, or the key inline in
/// either form. An error names the file it is about.
#[test]
fn public_key_specs_read_files_and_inline_keys() {
  let dir = scratch_dir("public_key_spec");
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let pem = dir.join(format!("{kind:?}.pem.pub"));
    std::fs::write(&pem, keys.public.as_pem()).unwrap();
    let der = dir.join(format!("{kind:?}.der.pub"));
    std::fs::write(&der, format!("{}\n", keys.public)).unwrap();
    for spec in [
      format!("file:{}", pem.display()),
      format!("file:{}", der.display()),
      keys.public.to_string(),
      format!(" {}\n", keys.public),
      keys.public.as_pem(),
    ] {
      assert_eq!(
        SpkiPublicKey::from_spec(kind, &spec)
          .unwrap_or_else(|e| panic!("{spec:?}: {e:#}")),
        keys.public
      );
    }
    let garbage = dir.join("garbage.pub");
    std::fs::write(&garbage, "not a key").unwrap();
    let missing = dir.join("missing.pub");
    for (file, name) in
      [(&garbage, "garbage.pub"), (&missing, "missing.pub")]
    {
      let spec = format!("file:{}", file.display());
      let err = SpkiPublicKey::from_spec(kind, &spec).unwrap_err();
      let err = format!("{err:#}");
      assert!(err.contains(name), "{err}");
    }
    assert_wrong_algorithm(
      &SpkiPublicKey::from_spec(
        other(kind),
        &keys.public.to_string(),
      )
      .unwrap_err(),
      other(kind),
    );
  }
  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotation_commit_swaps_the_live_key_and_keeps_the_old_one() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_commit");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();
  assert!(pair.retired().unwrap().is_none());

  assert!(!pair.rotation_pending());
  let rotation = pair.begin_rotation().unwrap();
  assert!(pair.rotation_pending());
  let candidate = rotation.candidate().clone();
  assert_ne!(candidate.public, original.public);
  // Nothing live changed before commit.
  assert_eq!(pair.load().public, original.public);
  assert!(dir.join("test.key.next").exists());
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &path).unwrap()
      == original.private
  );

  rotation.commit().unwrap();
  // The candidate is live, on disk and in memory; the previous
  // key waits for revocation.
  assert_eq!(pair.load().public, candidate.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &path).unwrap()
      == candidate.private
  );
  assert_eq!(
    SpkiPublicKey::from_file(
      PkiKind::Signature,
      dir.join("test.pub")
    )
    .unwrap(),
    candidate.public
  );
  assert!(!dir.join("test.key.next").exists());
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, original.public);
  // Until finished, no new rotation may start.
  assert!(pair.begin_rotation().is_err());

  pair.finish_rotation().unwrap();
  assert!(pair.retired().unwrap().is_none());
  assert!(!pair.rotation_pending());
  // Idempotent.
  pair.finish_rotation().unwrap();

  // A restart loads the committed key.
  let reloaded = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  assert_eq!(reloaded.load().public, candidate.public);

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotation_resumes_and_aborts_a_candidate() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_resume");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // A candidate left behind (crash before commit) is resumed, not
  // replaced: the caller may already have registered it.
  let first = pair.begin_rotation().unwrap();
  let candidate = first.candidate().clone();
  drop(first);
  let resumed = pair.begin_rotation().unwrap();
  assert_eq!(resumed.candidate().public, candidate.public);
  assert_eq!(resumed.previous().public, original.public);

  // Abort leaves the live key alone and drops the candidate.
  resumed.abort().unwrap();
  assert!(!dir.join("test.key.next").exists());
  assert_eq!(pair.load().public, original.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &path).unwrap()
      == original.private
  );

  // An unreadable leftover is replaced.
  std::fs::write(dir.join("test.key.next"), NO_KEY).unwrap();
  let fresh = pair.begin_rotation().unwrap();
  assert_ne!(fresh.candidate().public, candidate.public);
  fresh.abort().unwrap();

  // Not file backed: no rotation.
  let inline = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    original.private.as_str(),
  )
  .unwrap();
  assert!(!inline.rotatable());
  assert!(inline.begin_rotation().is_err());
  assert!(inline.retired().unwrap().is_none());
  inline.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

/// candidate_waiting tells beforehand what begin_rotation does with
/// `<path>.next`: true exactly when it resumes the candidate there.
#[test]
fn candidate_waiting_tells_whether_begin_rotation_resumes() {
  use super::RotatableKeyPair;

  // Asks candidate_waiting, then begin_rotation (dropped, so the
  // candidate stays as an interrupted rotation leaves it), and
  // checks they agree. Returns the answer.
  fn waiting_then_begin(
    pair: &RotatableKeyPair,
    next: &std::path::Path,
  ) -> bool {
    let waiting = pair.candidate_waiting();
    let before = EncodedKeyPair::from_file(pair.kind(), next)
      .ok()
      .map(|keys| keys.public);
    let rotation = pair.begin_rotation().unwrap();
    let resumed =
      before.as_ref() == Some(&rotation.candidate().public);
    assert_eq!(waiting, resumed, "{next:?}");
    // Never the live key.
    assert_ne!(rotation.candidate().public, pair.load().public);
    waiting
  }

  for kind in KINDS {
    let dir = scratch_dir("candidate_waiting");
    let path = dir.join("test.key");
    let next = dir.join("test.key.next");
    let spec = format!("file:{}", path.display());
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    let live = pair.load().clone();

    // None: a new candidate.
    assert!(!next.exists());
    assert!(!waiting_then_begin(&pair, &next), "{kind:?}");
    // The one left by the interrupted rotation above: resumed (of
    // the pair's kind, whichever).
    assert!(next.exists());
    assert!(waiting_then_begin(&pair, &next), "{kind:?}");
    assert!(waiting_then_begin(&pair, &next), "{kind:?}");

    // The live key (a commit which switched to it): replaced.
    live.private.write_pem_sync(&next).unwrap();
    assert!(!waiting_then_begin(&pair, &next), "{kind:?}");
    assert!(waiting_then_begin(&pair, &next), "{kind:?}");

    // Unreadable: replaced.
    std::fs::write(&next, NO_KEY).unwrap();
    assert!(!waiting_then_begin(&pair, &next), "{kind:?}");
    // A key of the other kind (never usable as this pair's):
    // replaced.
    EncodedKeyPair::generate(other(kind))
      .unwrap()
      .private
      .write_pem_sync(&next)
      .unwrap();
    assert!(!waiting_then_begin(&pair, &next), "{kind:?}");
    assert!(waiting_then_begin(&pair, &next), "{kind:?}");

    // Aborted: none left.
    pair.begin_rotation().unwrap().abort().unwrap();
    assert!(!pair.candidate_waiting(), "{kind:?}");

    // Not file backed: never.
    let inline = RotatableKeyPair::from_private_key_spec(
      kind,
      live.private.as_str(),
    )
    .unwrap();
    assert!(!inline.candidate_waiting(), "{kind:?}");

    std::fs::remove_dir_all(dir).unwrap();
  }
}

/// A raw key of exactly 32 bytes in a key file may be followed by
/// one line break (`echo`, most editors): the same key as without
/// it, and the key a `_FILE` variable handed over trimmed. Nothing
/// else about raw key files changes: a line break inside the 32
/// bytes is a byte of the key, and other lengths are as before.
#[test]
fn a_raw_key_file_may_end_with_one_line_break() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("raw_key_line_break");
  for kind in KINDS {
    let raw = "0123456789abcdef0123456789abcdef";
    assert_eq!(raw.len(), 32);
    let public =
      EncodedKeyPair::from_private_key(kind, raw).unwrap().public;
    for (name, contents) in [
      ("plain", raw.to_string()),
      ("lf", format!("{raw}\n")),
      ("crlf", format!("{raw}\r\n")),
    ] {
      let path = dir.join(format!("{kind:?}.{name}.key"));
      std::fs::write(&path, &contents).unwrap();
      assert!(
        EncodedKeyPair::from_file(kind, &path).unwrap().public
          == public,
        "{kind:?} {name}"
      );
      let spec = format!("file:{}", path.display());
      assert!(
        RotatableKeyPair::from_private_key_spec(kind, &spec)
          .unwrap()
          .load()
          .public
          == public,
        "{kind:?} {name}"
      );
      // Read only: the file is left as it was written.
      assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
    }

    // Still no key: two line breaks, a space, half a line break.
    for (name, contents) in [
      ("two", format!("{raw}\n\n")),
      ("space", format!("{raw} \n")),
      ("cr", format!("{raw}\r")),
      ("short-crlf", format!("{}\r\n", &raw[..31])),
    ] {
      let path = dir.join(format!("{kind:?}.{name}.key"));
      std::fs::write(&path, &contents).unwrap();
      assert!(
        EncodedKeyPair::from_file(kind, &path).is_err(),
        "{kind:?} {name}"
      );
    }

    // Unchanged: 32 bytes whose last one is a line break are the
    // key as written, and a shorter raw key is zero padded.
    for contents in
      [format!("{}\n", &raw[..31]), "short\n".to_string()]
    {
      let path = dir.join(format!("{kind:?}.as-written.key"));
      std::fs::write(&path, &contents).unwrap();
      assert!(
        EncodedKeyPair::from_file(kind, &path).unwrap().public
          == EncodedKeyPair::from_private_key(kind, &contents)
            .unwrap()
            .public,
        "{kind:?} {contents:?}"
      );
    }
  }
  std::fs::remove_dir_all(dir).unwrap();
}

/// Key files are read as text. A binary one (a DER file as `openssl
/// genpkey -outform DER` writes it, 32 random bytes) is refused with
/// an error naming the forms a key file holds and how to convert it,
/// never its bytes.
#[test]
fn a_binary_key_file_is_refused_naming_the_text_forms() {
  use super::{RotatableKeyPair, SpkiPublicKey};

  let dir = scratch_dir("binary_key_file");
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let der = data_encoding::BASE64
      .decode(keys.private.as_str().as_bytes())
      .unwrap();
    // Binary DER, and raw random bytes, neither of them UTF-8.
    let raw = [0xffu8; 32];
    for (name, bytes) in
      [("key.der", &der[..]), ("key.raw", &raw[..])]
    {
      let path = dir.join(format!("{kind:?}.{name}"));
      std::fs::write(&path, bytes).unwrap();
      let spec = format!("file:{}", path.display());
      for err in [
        Pkcs8PrivateKey::from_file(kind, &path).err().unwrap(),
        EncodedKeyPair::from_file(kind, &path).err().unwrap(),
        RotatableKeyPair::from_private_key_spec(kind, &spec)
          .err()
          .unwrap(),
      ] {
        let message = format!("{err:#}");
        assert!(message.contains("not UTF-8 text"), "{message}");
        assert!(
          message.contains(
            "pem, base64 pkcs8 der, or a raw key of up to 32 characters"
          ),
          "{message}"
        );
        assert!(
          message.contains("openssl pkey -inform DER"),
          "{message}"
        );
        assert!(message.contains(name), "{message}");
      }
      // Left as it is: it may be the key the node is known by.
      assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }
    // The pem body of the same key, as text, is read.
    let path = dir.join(format!("{kind:?}.key.b64"));
    std::fs::write(&path, keys.private.as_str()).unwrap();
    assert!(
      EncodedKeyPair::from_file(kind, &path).unwrap().public
        == keys.public
    );

    // A binary public key file alike.
    let path = dir.join(format!("{kind:?}.pub.der"));
    let der = data_encoding::BASE64
      .decode(keys.public.as_str().as_bytes())
      .unwrap();
    std::fs::write(&path, der).unwrap();
    let message = format!(
      "{:#}",
      SpkiPublicKey::from_file(kind, &path).err().unwrap()
    );
    assert!(message.contains("not UTF-8 text"), "{message}");
    assert!(message.contains("pem or base64 spki der"), "{message}");
    assert!(
      message.contains("openssl pkey -pubin -inform DER"),
      "{message}"
    );
  }
  std::fs::remove_dir_all(dir).unwrap();
}

// ---- Empty and well known private keys ----

#[test]
#[allow(deprecated)]
fn empty_private_key_is_refused_everywhere() {
  use super::RotatableKeyPair;
  use crate::mutual::MutualNoiseHandshake;

  for empty in ["", " ", "\n", "\t\r\n"] {
    for kind in KINDS {
      assert!(
        Pkcs8PrivateKey::from_maybe_raw_bytes(kind, empty).is_err()
      );
      assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, empty).is_err());
      assert!(EncodedKeyPair::from_private_key(kind, empty).is_err());
      assert!(
        RotatableKeyPair::from_private_key_spec(kind, empty).is_err()
      );
      assert!(SpkiPublicKey::from_private_key(kind, empty).is_err());
      assert!(
        Pkcs8PrivateKey::from(empty.to_string())
          .compute_public_key(kind)
          .is_err()
      );
    }
    assert!(
      MutualNoiseHandshake::new_initiator(empty, b"p").is_err()
    );
    assert!(
      MutualNoiseHandshake::new_responder(empty, b"p").is_err()
    );
    assert!(
      crate::signature::sign(
        &Pkcs8PrivateKey::from(empty.to_string()),
        b"m"
      )
      .is_err()
    );
  }
  for kind in KINDS {
    assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &[]).is_err());
  }
}

#[test]
fn all_zero_private_key_is_refused() {
  let kind = PkiKind::Mutual;
  // The all zero scalar, and inputs X25519 clamps to it.
  assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &[0; 32]).is_err());
  assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &[7]).is_err());
  let mut clamped_away = [0u8; 32];
  clamped_away[0] = 0x07;
  clamped_away[31] = 0xc0;
  assert!(
    Pkcs8PrivateKey::from_raw_bytes(kind, &clamped_away).is_err()
  );
  for raw in ["\u{1}", "\u{7}", "\0\0\0"] {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, raw).is_err()
    );
    assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, raw).is_err());
  }
  // Also when pkcs8 wraps it.
  let zero = encode_pkcs8_b64(oid(kind), &[0; 32]);
  assert!(Pkcs8PrivateKey::raw_bytes(kind, zero.as_bytes()).is_err());
  assert!(
    Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &zero).is_err()
  );
  let pem = super::encode_pem("PRIVATE KEY", &zero);
  assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, &pem).is_err());
  // A key one bit away is fine.
  let mut one_bit = [0u8; 32];
  one_bit[0] = 0x08;
  assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &one_bit).is_ok());
}

#[test]
fn all_zero_signature_key_is_refused() {
  let kind = PkiKind::Signature;
  // The all zero seed.
  assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &[0; 32]).is_err());
  assert!(Pkcs8PrivateKey::from_raw_bytes(kind, &[0]).is_err());
  for raw in ["\0", "\0\0\0"] {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, raw).is_err()
    );
    assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, raw).is_err());
  }
  // Also when pkcs8 wraps it.
  let zero = encode_pkcs8_b64(oid(kind), &[0; 32]);
  assert!(Pkcs8PrivateKey::raw_bytes(kind, zero.as_bytes()).is_err());
  assert!(
    Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &zero).is_err()
  );
  let pem = super::encode_pem("PRIVATE KEY", &zero);
  assert!(Pkcs8PrivateKey::maybe_raw_bytes(kind, &pem).is_err());
  // A seed is hashed, not clamped: the inputs X25519 clamps to its
  // zero key are seeds of their own here.
  let mut clamped_away = [0u8; 32];
  clamped_away[0] = 0x07;
  clamped_away[31] = 0xc0;
  let seeds: [&[u8]; 3] = [&[7], &[1], &clamped_away];
  let mut public_keys = Vec::new();
  for seed in seeds {
    let key = Pkcs8PrivateKey::from_raw_bytes(kind, seed).unwrap();
    public_keys.push(key.compute_public_key(kind).unwrap());
  }
  assert_ne!(public_keys[0], public_keys[1]);
  assert_ne!(public_keys[0], public_keys[2]);
  assert_ne!(public_keys[1], public_keys[2]);
}

#[test]
fn empty_private_key_file_is_refused_not_replaced() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("empty_key_file");
  for kind in KINDS {
    for (name, contents) in [("empty.key", ""), ("newline.key", "\n")]
    {
      let path = dir.join(name);
      std::fs::write(&path, contents).unwrap();
      let spec = format!("file:{}", path.display());
      let err = RotatableKeyPair::from_private_key_spec(kind, &spec)
        .err()
        .expect("an empty key file must be refused");
      let err = format!("{err:#}");
      assert!(err.contains("empty"), "{err}");
      assert!(err.contains(name), "{err}");
      assert!(Pkcs8PrivateKey::from_file(kind, &path).is_err());
      assert!(EncodedKeyPair::from_file(kind, &path).is_err());
      // Left as it is for the operator, not replaced by a new key.
      assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
    }
  }
  std::fs::remove_dir_all(dir).unwrap();
}

// ---- Encodings ----

#[test]
fn private_key_encodings_tolerate_surrounding_whitespace() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let raw = keys.private.as_raw_bytes(kind).unwrap();
    let pem = keys.private.as_pem();
    for input in [
      format!("{}\n", keys.private.as_str()),
      format!("  {}\r\n", keys.private.as_str()),
      format!("\n{pem}"),
      format!("{pem}\n\n"),
    ] {
      let parsed =
        Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &input).unwrap();
      assert_eq!(parsed.as_str(), keys.private.as_str());
      assert_eq!(
        Pkcs8PrivateKey::maybe_raw_bytes(kind, &input).unwrap(),
        raw
      );
    }

    // A key file written by hand (`echo`) ends in a newline.
    let dir = scratch_dir("key_newline");
    let path = dir.join("hand.key");
    std::fs::write(&path, format!("{}\n", keys.private.as_str()))
      .unwrap();
    let loaded = EncodedKeyPair::from_file(kind, &path).unwrap();
    assert_eq!(loaded.private.as_str(), keys.private.as_str());
    assert_eq!(loaded.public, keys.public);
    let pub_path = dir.join("hand.pub");
    std::fs::write(&pub_path, format!("{}\n", keys.public.as_str()))
      .unwrap();
    let spec = format!("file:{}", pub_path.display());
    assert_eq!(
      SpkiPublicKey::from_spec(kind, &spec).unwrap(),
      keys.public
    );
    assert_eq!(
      SpkiPublicKey::from_maybe_pem(
        kind,
        &format!(" {}\n", keys.public)
      )
      .unwrap(),
      keys.public
    );
    std::fs::remove_dir_all(dir).unwrap();
  }
}

#[test]
fn raw_private_keys_are_used_exactly_as_given() {
  // Raw input is not trimmed, so a raw key keeps deriving the same
  // public key it always did.
  let mut expected = [0u8; 32];
  expected[..6].copy_from_slice(b"hello\n");
  for kind in KINDS {
    assert_eq!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, "hello\n").unwrap(),
      expected
    );
    assert_ne!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, "hello\n").unwrap(),
      Pkcs8PrivateKey::maybe_raw_bytes(kind, "hello").unwrap()
    );
  }
}

#[test]
fn pkcs8_v2_private_key_is_normalized_to_v1() {
  for kind in KINDS {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    let raw = keys.private.as_raw_bytes(kind).unwrap();
    // The key of the kind alone (a generated mutual key may carry an
    // ML-DSA-65 seed, which the v2 form below doesn't).
    let keys = EncodedKeyPair {
      private: Pkcs8PrivateKey::from_raw_bytes(kind, &raw).unwrap(),
      public: keys.public,
    };
    let public_raw = SpkiPublicKey::maybe_pem_to_raw_bytes(
      kind,
      keys.public.as_str(),
    )
    .unwrap();
    // OneAsymmetricKey (pkcs8 v2), carrying the public key.
    let octet = der::asn1::OctetStringRef::new(&raw).unwrap();
    let mut buf = [0u8; 128];
    let octet_der = octet.encode_to_slice(&mut buf).unwrap();
    let v2 = pkcs8::PrivateKeyInfoRef {
      algorithm: super::algorithm(kind),
      private_key: der::asn1::OctetStringRef::new(octet_der).unwrap(),
      public_key: Some(
        der::asn1::BitStringRef::from_bytes(&public_raw).unwrap(),
      ),
    };
    assert_eq!(v2.version(), pkcs8::Version::V2);
    let mut buf = [0u8; 128];
    let v2 = BASE64.encode(v2.encode_to_slice(&mut buf).unwrap());
    assert_ne!(v2.len(), 64);
    let v2_pem = super::encode_pem("PRIVATE KEY", &v2);

    for input in [&v2, &v2_pem] {
      let parsed =
        Pkcs8PrivateKey::from_maybe_raw_bytes(kind, input).unwrap();
      // Stored in the canonical v1 form, which every consumer reads.
      assert_eq!(parsed.as_str(), keys.private.as_str());
      assert_eq!(
        Pkcs8PrivateKey::maybe_raw_bytes(kind, input).unwrap(),
        raw
      );
      let pair =
        EncodedKeyPair::from_private_key(kind, input).unwrap();
      assert_eq!(pair.public, keys.public);
      assert_eq!(pair.private.as_str(), keys.private.as_str());
    }
  }
}

#[test]
fn private_key_debug_is_redacted() {
  let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let debug = format!("{:?}", keys.private);
  assert!(!debug.contains(keys.private.as_str()), "{debug}");
  assert!(debug.contains("redacted"), "{debug}");
  // into_inner hands the key out (the Drop impl must not wipe it).
  let expected = keys.private.as_str().to_string();
  assert_eq!(keys.private.clone().into_inner(), expected);
}

// ---- Public key validation ----

/// Canonical low order X25519 points (see public::LOW_ORDER_POINTS).
fn low_order_points() -> Vec<[u8; 32]> {
  let hex = |s: &str| -> [u8; 32] {
    data_encoding::HEXLOWER
      .decode(s.as_bytes())
      .unwrap()
      .try_into()
      .unwrap()
  };
  vec![
    [0; 32],
    hex(
      "0100000000000000000000000000000000000000000000000000000000000000",
    ),
    hex(
      "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    ),
    hex(
      "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    ),
    hex(
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
  ]
}

#[test]
fn low_order_points_give_an_all_zero_shared_secret() {
  use snow::resolvers::{CryptoResolver as _, DefaultResolver};
  // The blocklist is right: with any private key, the DH output is
  // all zero, so no private key is needed to complete a handshake.
  let params: snow::params::NoiseParams =
    PkiKind::MUTUAL.parse().unwrap();
  let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  let mut dh = DefaultResolver.resolve_dh(&params.dh).unwrap();
  dh.set(&keys.private.as_raw_bytes(PkiKind::Mutual).unwrap());
  for point in low_order_points() {
    let mut out = [0xffu8; 32];
    dh.dh(&point, &mut out).unwrap();
    assert_eq!(out, [0; 32], "{point:?}");
  }
}

#[test]
fn low_order_and_non_canonical_public_keys_are_refused() {
  let kind = PkiKind::Mutual;
  for point in low_order_points() {
    assert!(SpkiPublicKey::from_raw_bytes(kind, &point).is_err());
    let der = encode_spki_der(oid(kind), &point, 0);
    assert!(SpkiPublicKey::from_der(kind, &der).is_err());
    assert!(SpkiPublicKey::der_to_raw_bytes(kind, &der).is_err());
    let b64 = BASE64.encode(&der);
    assert!(SpkiPublicKey::from_maybe_pem(kind, &b64).is_err());
    assert!(
      SpkiPublicKey::maybe_pem_to_raw_bytes(kind, &b64).is_err()
    );
  }
  // The all zero key, as a client would register it.
  assert!(
    SpkiPublicKey::from_maybe_pem(
      kind,
      "MCowBQYDK2VuAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    .is_err()
  );

  let keys = EncodedKeyPair::generate(kind).unwrap();
  let raw =
    SpkiPublicKey::maybe_pem_to_raw_bytes(kind, keys.public.as_str())
      .unwrap();
  // The same key with the ignored top bit set: another string for
  // the same key.
  let mut high_bit = raw;
  high_bit[31] |= 0x80;
  assert!(SpkiPublicKey::from_raw_bytes(kind, &high_bit).is_err());
  let der = encode_spki_der(oid(kind), &high_bit, 0);
  assert!(SpkiPublicKey::from_der(kind, &der).is_err());
  // u >= p: p itself (= 0), p + 1 (= 1) and 2^255 - 1.
  for first in [0xed, 0xee, 0xff] {
    let mut at_least_p = [0xffu8; 32];
    at_least_p[0] = first;
    at_least_p[31] = 0x7f;
    assert!(
      SpkiPublicKey::from_raw_bytes(kind, &at_least_p).is_err()
    );
  }
  // The largest canonical u (p - 2) is fine.
  let mut largest = [0xffu8; 32];
  largest[0] = 0xeb;
  largest[31] = 0x7f;
  assert!(SpkiPublicKey::from_raw_bytes(kind, &largest).is_ok());
  // Generated keys always pass.
  for _ in 0..32 {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    assert!(
      SpkiPublicKey::from_maybe_pem(kind, keys.public.as_str())
        .is_ok()
    );
  }
}

#[test]
fn low_order_signature_public_keys_are_refused() {
  let kind = PkiKind::Signature;
  // The 8 points of low order: a signature can be made for them
  // without a private key (see the signature tests).
  let low_order = curve25519_dalek::constants::EIGHT_TORSION
    .map(|point| point.compress().to_bytes());
  for (i, point) in low_order.iter().enumerate() {
    // All different, so these are the 8.
    assert!(!low_order[..i].contains(point));
    let err = SpkiPublicKey::from_raw_bytes(kind, point).unwrap_err();
    assert!(format!("{err:#}").contains("low order"), "{err:#}");
    let der = encode_spki_der(oid(kind), point, 0);
    assert!(SpkiPublicKey::from_der(kind, &der).is_err());
    assert!(SpkiPublicKey::der_to_raw_bytes(kind, &der).is_err());
    let b64 = BASE64.encode(&der);
    assert!(SpkiPublicKey::from_maybe_pem(kind, &b64).is_err());
    assert!(
      SpkiPublicKey::maybe_pem_to_raw_bytes(kind, &b64).is_err()
    );
  }
  // The identity, as a client would register it.
  assert!(
    SpkiPublicKey::from_maybe_pem(
      kind,
      "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    )
    .is_err()
  );
  // Generated keys always pass.
  for _ in 0..32 {
    let keys = EncodedKeyPair::generate(kind).unwrap();
    assert!(
      SpkiPublicKey::from_maybe_pem(kind, keys.public.as_str())
        .is_ok()
    );
  }
}

/// A key has one string: the encodings ed25519 decoding also takes
/// for a point (it reduces y mod p = 2^255 - 19, and takes the sign
/// bit of x = 0) are refused.
#[test]
fn non_canonical_signature_public_keys_are_refused() {
  let kind = PkiKind::Signature;
  // The points with y < 19 also decode from y + p.
  let mut aliased = 0;
  let mut off_curve = 0;
  for y in 0u8..19 {
    let mut canonical = [0u8; 32];
    canonical[0] = y;
    let mut alias = [0xffu8; 32];
    alias[0] = 0xed + y;
    alias[31] = 0x7f;
    let Ok(point) =
      ed25519_dalek::VerifyingKey::from_bytes(&canonical)
    else {
      // Not every y is on the curve.
      off_curve += 1;
      let err =
        SpkiPublicKey::from_raw_bytes(kind, &canonical).unwrap_err();
      assert!(format!("{err:#}").contains("not a point"), "{err:#}");
      assert!(SpkiPublicKey::from_raw_bytes(kind, &alias).is_err());
      continue;
    };
    // The alias decodes to the same point...
    let decoded =
      ed25519_dalek::VerifyingKey::from_bytes(&alias).unwrap();
    assert_eq!(decoded.to_edwards(), point.to_edwards(), "{y}");
    // ...and is refused, while the canonical encoding is a key
    // (unless it is of low order).
    let err =
      SpkiPublicKey::from_raw_bytes(kind, &alias).unwrap_err();
    assert!(format!("{err:#}").contains("canonical"), "{err:#}");
    let der = encode_spki_der(oid(kind), &alias, 0);
    assert!(SpkiPublicKey::from_der(kind, &der).is_err());
    assert_eq!(
      SpkiPublicKey::from_raw_bytes(kind, &canonical).is_ok(),
      !point.is_weak(),
      "{y}"
    );
    if !point.is_weak() {
      aliased += 1;
    }
  }
  // Both cases were met, with keys which are fine otherwise.
  assert!(aliased > 0);
  assert!(off_curve > 0);

  // x = 0 (y = 1 and y = -1) with the sign bit set.
  let mut identity = [0u8; 32];
  identity[0] = 1;
  identity[31] = 0x80;
  let mut minus_one = [0xffu8; 32];
  minus_one[0] = 0xec;
  for alias in [identity, minus_one] {
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&alias).is_ok());
    let err =
      SpkiPublicKey::from_raw_bytes(kind, &alias).unwrap_err();
    assert!(format!("{err:#}").contains("canonical"), "{err:#}");
  }
}

// ---- Rotation ----

#[test]
fn a_failed_commit_leaves_no_retired_key() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_failed_commit");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();
  let original_file = std::fs::read(&path).unwrap();

  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  // Writing the live path fails: make it a non empty directory.
  std::fs::remove_file(&path).unwrap();
  std::fs::create_dir(&path).unwrap();
  std::fs::write(path.join("occupied"), "").unwrap();
  assert!(rotation.commit().is_err());

  // Nothing switched, and nothing offers the live key for
  // revocation. The live file can't be read, so `.old` keeps the
  // key in use rather than dropping its only copy on disk.
  assert_eq!(pair.load().public, original.public);
  assert!(dir.join("test.key.old").exists());
  assert!(pair.retired().unwrap().is_none());

  // Once the live file is back, the candidate resumes.
  std::fs::remove_dir_all(&path).unwrap();
  std::fs::write(&path, &original_file).unwrap();
  let resumed = pair.begin_rotation().unwrap();
  assert_eq!(resumed.candidate().public, candidate.public);
  resumed.commit().unwrap();
  assert_eq!(pair.load().public, candidate.public);
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, original.public);
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_old_key_equal_to_the_live_one_is_not_retired() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_interrupted_commit");
  let path = dir.join("test.key");
  let old = dir.join("test.key.old");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let live = pair.load().clone();

  // A crash between keeping the previous key and the switch.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  drop(rotation);
  live.private.write_pem_sync(&old).unwrap();
  assert!(pair.rotation_pending());
  // Never handed out for revocation: it is the key in use. Only
  // read, so it stays until begin_rotation.
  assert!(pair.retired().unwrap().is_none());
  assert!(old.exists());
  assert!(pair.rotation_pending());

  // begin_rotation settles it, and resumes the candidate.
  let resumed = pair.begin_rotation().unwrap();
  assert!(!old.exists());
  assert_eq!(resumed.candidate().public, candidate.public);
  resumed.abort().unwrap();

  // A real retired key (another key) still blocks a new rotation.
  EncodedKeyPair::generate(PkiKind::Signature)
    .unwrap()
    .private
    .write_pem_sync(&old)
    .unwrap();
  assert!(pair.retired().unwrap().is_some());
  assert!(pair.begin_rotation().is_err());
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn one_rotation_at_a_time() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_exclusive");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  let rotation = pair.begin_rotation().unwrap();
  let err = pair.begin_rotation().err().unwrap();
  assert!(err.to_string().contains("in progress"), "{err:#}");
  assert!(pair.rotate().await.is_err());
  assert!(pair.finish_rotation().is_err());
  // Nothing changed meanwhile.
  assert_eq!(pair.load().public, original.public);

  // Dropping ends it.
  drop(rotation);
  let rotation = pair.begin_rotation().unwrap();
  rotation.abort().unwrap();
  let rotated = pair.rotate().await.unwrap();
  assert_eq!(pair.load().public, rotated);
  let rotation = pair.begin_rotation().unwrap();
  rotation.commit().unwrap();
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn commit_refuses_a_replaced_candidate() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_replaced_candidate");
  let path = dir.join("test.key");
  let next = dir.join("test.key.next");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  let rotation = pair.begin_rotation().unwrap();
  // Another writer replaced the candidate file meanwhile.
  let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  other.private.write_pem_sync(&next).unwrap();
  let err = rotation.commit().err().unwrap();
  assert!(err.to_string().contains("changed"), "{err:#}");

  // Nothing changed: memory and disk agree on the previous key.
  assert_eq!(pair.load().public, original.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &path).unwrap()
      == original.private
  );
  assert!(!dir.join("test.key.old").exists());
  assert!(pair.retired().unwrap().is_none());

  std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn rotate_switches_memory_with_the_key_file() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_pub_fails");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // The `.pub` sidecar can't be written (a directory in its place).
  let pub_path = dir.join("test.pub");
  std::fs::remove_file(&pub_path).unwrap();
  std::fs::create_dir(&pub_path).unwrap();
  std::fs::write(pub_path.join("occupied"), "").unwrap();

  // The private key file switched, so memory must switch with it.
  let public = pair.rotate().await.unwrap();
  assert_ne!(public, original.public);
  assert_eq!(pair.load().public, public);
  let on_disk =
    EncodedKeyPair::from_file(PkiKind::Signature, &path).unwrap();
  assert_eq!(on_disk.public, public);

  // Not file backed: nothing to rotate.
  let inline = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    original.private.as_str(),
  )
  .unwrap();
  assert_eq!(inline.rotate().await.unwrap(), original.public);

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rotate_follows_the_key_file_when_the_write_errors() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_write_errors");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // Fails before touching the file: nothing switched.
  let err = pair
    .rotate_with(|_, _| Err(anyhow::anyhow!("create failed")))
    .err()
    .unwrap();
  assert!(err.to_string().contains("create failed"), "{err:#}");
  assert_eq!(pair.load().public, original.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &path).unwrap()
      == original.private
  );

  // Fails midway through an in place write: the file holds no key
  // memory could switch to, so the error stands.
  let err = pair
    .rotate_with(|_, path| {
      std::fs::write(path, "-----BEGIN PRIVATE KEY-----\nMC4C")
        .unwrap();
      Err(anyhow::anyhow!("write failed"))
    })
    .err()
    .unwrap();
  assert!(err.to_string().contains("write failed"), "{err:#}");
  assert_eq!(pair.load().public, original.public);
  original.private.write_pem_sync(&path).unwrap();

  // Fails after the new key is in place (syncing the directory):
  // the file switched, so memory switches with it.
  let public = pair
    .rotate_with(|private, path| {
      private.write_pem_sync(path)?;
      Err(anyhow::anyhow!("directory sync failed"))
    })
    .unwrap();
  assert_ne!(public, original.public);
  assert_eq!(pair.load().public, public);
  let on_disk =
    EncodedKeyPair::from_file(PkiKind::Signature, &path).unwrap();
  assert_eq!(on_disk.public, public);
  assert_eq!(
    SpkiPublicKey::from_file(
      PkiKind::Signature,
      dir.join("test.pub")
    )
    .unwrap(),
    public
  );

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn reading_the_retired_key_never_blocks_a_rotation() {
  use super::{RotatableKeyPair, RotationGuard};

  let dir = scratch_dir("retired_unguarded");
  let path = dir.join("test.key");
  let old = dir.join("test.key.old");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  // While one thread keeps reading `.old`, a rotation starting on
  // another is never refused as already in progress: the number of
  // refusals.
  let race = |expected: Option<&SpkiPublicKey>| {
    std::thread::scope(|scope| {
      let reader = scope.spawn(|| {
        for _ in 0..500 {
          let loaded = pair.retired().unwrap();
          assert_eq!(loaded.map(|k| k.public).as_ref(), expected);
        }
      });
      let mut refused = 0;
      while !reader.is_finished() {
        if RotationGuard::acquire(&pair.rotating).is_err() {
          refused += 1;
        }
      }
      refused
    })
  };

  // A retired key.
  let retired = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  retired.private.write_pem_sync(&old).unwrap();
  assert_eq!(race(Some(&retired.public)), 0);
  pair.finish_rotation().unwrap();

  // An `.old` holding the live key (a commit that did not switch):
  // not retired, and never removed by a read, which would need the
  // guard.
  let live = pair.load().clone();
  live.private.write_pem_sync(&old).unwrap();
  assert_eq!(race(None), 0);
  assert!(old.exists());
  // Nor while a rotation is in flight (a commit writes it before
  // its switch).
  let rotation = pair.begin_rotation().unwrap();
  // begin_rotation removed it, under the guard.
  assert!(!old.exists());
  live.private.write_pem_sync(&old).unwrap();
  assert!(pair.retired().unwrap().is_none());
  assert!(old.exists());
  rotation.abort().unwrap();
  assert!(pair.retired().unwrap().is_none());
  assert!(old.exists());
  let rotation = pair.begin_rotation().unwrap();
  assert!(!old.exists());
  rotation.abort().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_an_empty_key_file_suggests_deleting_it() {
  let dir = scratch_dir("load_hint");

  for kind in KINDS {
    let empty = dir.join("empty.key");
    std::fs::write(&empty, " \n").unwrap();
    let err = EncodedKeyPair::load_maybe_generate(kind, &empty)
      .err()
      .unwrap();
    assert!(
      format!("{err:#}")
        .contains("delete it to have a new key generated"),
      "{err:#}"
    );

    // A real key in a form this can't load (a key of the other
    // algorithm), garbage, and an unreadable file (a directory) are
    // refused without the hint: deleting would throw away a
    // registered identity.
    let other_algorithm = dir.join(format!("{kind:?}_other.key"));
    std::fs::write(
      &other_algorithm,
      encode_pkcs8_b64(oid(other(kind)), &[7u8; 32]) + "\n",
    )
    .unwrap();
    let garbage = dir.join(format!("{kind:?}_garbage.key"));
    std::fs::write(
      &garbage,
      "this is not a private key, not at all\n",
    )
    .unwrap();
    let unreadable = dir.join(format!("{kind:?}_unreadable.key"));
    std::fs::create_dir(&unreadable).unwrap();
    for path in [&other_algorithm, &garbage, &unreadable] {
      let before = std::fs::symlink_metadata(path).unwrap();
      let err = EncodedKeyPair::load_maybe_generate(kind, path)
        .err()
        .unwrap();
      // Only the key of the other algorithm says so.
      if path == &other_algorithm {
        assert_wrong_algorithm(&err, kind);
      } else {
        assert!(err.downcast_ref::<WrongKeyAlgorithm>().is_none());
      }
      let err = format!("{err:#}");
      assert!(
        err.contains("Failed to load the private key"),
        "{err}"
      );
      assert!(!err.contains("new key generated"), "{err}");
      // Left as it is.
      let after = std::fs::symlink_metadata(path).unwrap();
      assert_eq!(before.len(), after.len());
      assert_eq!(before.is_dir(), after.is_dir());
    }
  }

  std::fs::remove_dir_all(dir).unwrap();
}

/// A pair keeps the kind it was loaded as: every key it rotates to
/// is of that kind's algorithm, never the other's.
#[tokio::test]
async fn a_pair_rotates_within_its_algorithm() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_algorithm");
  for kind in KINDS {
    let path = dir.join(format!("{kind:?}.key"));
    let spec = format!("file:{}", path.display());
    let pair =
      RotatableKeyPair::from_private_key_spec(kind, &spec).unwrap();
    assert_eq!(pair.kind(), kind);
    let original = pair.load().clone();
    let is_of_kind = |keys: &EncodedKeyPair| {
      keys.private.as_raw_bytes(kind).unwrap();
      assert_eq!(
        keys.private.compute_public_key(kind).unwrap(),
        keys.public
      );
      assert_wrong_algorithm(
        &keys.private.as_raw_bytes(other(kind)).unwrap_err(),
        other(kind),
      );
      assert_wrong_algorithm(
        &SpkiPublicKey::from_maybe_pem(
          other(kind),
          keys.public.as_str(),
        )
        .unwrap_err(),
        other(kind),
      );
    };
    is_of_kind(&original);

    // In one step.
    let rotated = pair.rotate().await.unwrap();
    assert_ne!(rotated, original.public);
    is_of_kind(&pair.load());
    is_of_kind(&EncodedKeyPair::from_file(kind, &path).unwrap());

    // In two phases.
    let rotation = pair.begin_rotation().unwrap();
    let candidate = rotation.candidate().clone();
    is_of_kind(&candidate);
    rotation.commit().unwrap();
    assert_eq!(pair.load().public, candidate.public);
    let retired = pair.retired().unwrap().unwrap();
    assert_eq!(retired.public, rotated);
    is_of_kind(&retired);
    pair.finish_rotation().unwrap();
    assert!(!pair.rotation_pending());

    // The key file is not loaded as the other kind.
    let err =
      RotatableKeyPair::from_private_key_spec(other(kind), &spec)
        .err()
        .unwrap();
    assert_wrong_algorithm(&err, other(kind));
  }
  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_commit_whose_write_errors_follows_the_live_file() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_commit_write_errors");
  let path = dir.join("test.key");
  let old = dir.join("test.key.old");
  let next = dir.join("test.key.next");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // The write fails outright: nothing switched, `.old` (a copy of
  // the live key) is removed, the candidate resumes.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  let err = rotation
    .commit_with(|_, _| Err(anyhow::anyhow!("write failed")))
    .err()
    .unwrap();
  assert!(format!("{err:#}").contains("write failed"), "{err:#}");
  assert_eq!(pair.load().public, original.public);
  assert!(!old.exists());
  assert!(next.exists());

  // The write reports an error but happened (syncing the directory
  // after the replace, a retried NFS rename): memory switches with
  // the file, and the previous key is kept at `.old` for
  // revocation.
  let rotation = pair.begin_rotation().unwrap();
  assert_eq!(rotation.candidate().public, candidate.public);
  rotation
    .commit_with(|private, live| {
      // The candidate, over the live key file.
      assert!(*private == candidate.private);
      assert_eq!(live, path);
      private.write_pem_sync(live)?;
      Err(anyhow::anyhow!("reported after the write"))
    })
    .unwrap();
  assert_eq!(pair.load().public, candidate.public);
  let on_disk =
    EncodedKeyPair::from_file(PkiKind::Signature, &path).unwrap();
  assert_eq!(on_disk.public, candidate.public);
  assert!(!next.exists());
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, original.public);
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_commit_interrupted_mid_write_is_retried() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_commit_mid_write");
  let path = dir.join("test.key");
  let old = dir.join("test.key.old");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // An in place write (a bind mounted key file) fails midway: the
  // live file holds no key, so `.old` keeps the key in use.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  let err = rotation
    .commit_with(|_, live| {
      std::fs::write(live, "-----BEGIN PRIVATE KEY-----\nMC4C")
        .unwrap();
      Err(anyhow::anyhow!("write failed midway"))
    })
    .err()
    .unwrap();
  assert!(format!("{err:#}").contains("midway"), "{err:#}");
  assert_eq!(pair.load().public, original.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &old).unwrap()
      == original.private
  );
  // Not a retired key: it is the key in use.
  assert!(pair.retired().unwrap().is_none());
  assert!(pair.rotation_pending());

  // The retry resumes the candidate, and its commit writes the live
  // file again (`.old` holding the key in use doesn't block it).
  let rotation = pair.begin_rotation().unwrap();
  assert_eq!(rotation.candidate().public, candidate.public);
  rotation.commit().unwrap();
  assert_eq!(pair.load().public, candidate.public);
  let on_disk =
    EncodedKeyPair::from_file(PkiKind::Signature, &path).unwrap();
  assert_eq!(on_disk.public, candidate.public);
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, original.public);
  pair.finish_rotation().unwrap();
  assert!(!pair.rotation_pending());

  std::fs::remove_dir_all(dir).unwrap();
}

/// The resume flow (revoke [RotatableKeyPair::retired], then
/// [RotatableKeyPair::finish_rotation]) after a commit whose write
/// failed midway never deletes the only copy of the key in use.
#[test]
fn finishing_after_a_failed_commit_keeps_the_key_in_use() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_finish_failed_commit");
  let path = dir.join("test.key");
  let old = dir.join("test.key.old");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();
  let fail_midway = |_: &Pkcs8PrivateKey, live: &std::path::Path| {
    std::fs::write(live, "-----BEGIN PRIVATE KEY-----\nMC4C")
      .unwrap();
    Err(anyhow::anyhow!("write failed midway"))
  };
  let old_holds_original = || {
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &old)
      .is_ok_and(|old| old == original.private)
  };

  // An in place write fails midway: the live file holds no key, and
  // `.old` is the only copy of the key in use on disk.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  assert!(rotation.commit_with(fail_midway).is_err());
  assert!(pair.retired().unwrap().is_none());
  // Nothing retired to revoke, so the caller finishes: `.old` stays.
  pair.finish_rotation().unwrap();
  assert!(old_holds_original());
  assert!(pair.rotation_pending());
  // Nor while the live file holds another key.
  EncodedKeyPair::generate(PkiKind::Signature)
    .unwrap()
    .private
    .write_pem_sync(&path)
    .unwrap();
  pair.finish_rotation().unwrap();
  assert!(old_holds_original());
  // Once the live file holds the key in use again, `.old` is a
  // spare copy, and finishing removes it.
  original.private.write_pem_sync(&path).unwrap();
  pair.finish_rotation().unwrap();
  assert!(!old.exists());
  // The candidate still waits.
  assert!(pair.rotation_pending());

  // Again, resumed the way a caller does after finishing: the
  // candidate resumes, and its commit writes the live file again.
  let rotation = pair.begin_rotation().unwrap();
  assert_eq!(rotation.candidate().public, candidate.public);
  assert!(rotation.commit_with(fail_midway).is_err());
  pair.finish_rotation().unwrap();
  assert!(old_holds_original());
  let rotation = pair.begin_rotation().unwrap();
  assert_eq!(rotation.candidate().public, candidate.public);
  rotation.commit().unwrap();
  assert_eq!(pair.load().public, candidate.public);
  // Now `.old` is a retired key, which finishing removes.
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, original.public);
  pair.finish_rotation().unwrap();
  assert!(!old.exists());
  assert!(!pair.rotation_pending());
  let reloaded = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  assert_eq!(reloaded.load().public, candidate.public);

  std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_candidate_holding_the_live_key_is_not_resumed() {
  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_switched_candidate");
  let path = dir.join("test.key");
  let next = dir.join("test.key.next");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  let original = pair.load().clone();

  // A commit interrupted after its switch, before removing `.next`.
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  rotation.commit().unwrap();
  pair.finish_rotation().unwrap();
  candidate.private.write_pem_sync(&next).unwrap();
  // A restart loads the switched key.
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();
  assert_eq!(pair.load().public, candidate.public);

  // That rotation is done: nothing to resume.
  assert!(!pair.rotation_pending());
  // The next one starts over, never offering the live key as its
  // candidate (committing it would retire the key in use).
  let rotation = pair.begin_rotation().unwrap();
  let fresh = rotation.candidate().clone();
  assert_ne!(fresh.public, candidate.public);
  assert_ne!(fresh.public, original.public);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &next).unwrap()
      == fresh.private
  );
  assert!(pair.rotation_pending());
  rotation.commit().unwrap();
  assert_eq!(pair.load().public, fresh.public);
  let retired = pair.retired().unwrap().unwrap();
  assert_eq!(retired.public, candidate.public);
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

/// A key file which can't simply be replaced (a single file bind
/// mount, a hard link) is written in place by the commit, keeping
/// its owner, group and mode, as [RotatableKeyPair::rotate] does.
#[cfg(unix)]
#[test]
fn a_commit_writes_the_live_file_like_rotate() {
  use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

  use super::RotatableKeyPair;

  let dir = scratch_dir("rotate_commit_identity");
  let path = dir.join("test.key");
  let link = dir.join("linked.key");
  let spec = format!("file:{}", path.display());
  let pair = RotatableKeyPair::from_private_key_spec(
    PkiKind::Signature,
    &spec,
  )
  .unwrap();

  // A key file shared with a group this process is in.
  std::fs::set_permissions(
    &path,
    std::fs::Permissions::from_mode(0o640),
  )
  .unwrap();
  let group =
    supplementary_group(std::fs::metadata(&path).unwrap().gid());
  if let Some(gid) = group {
    std::os::unix::fs::chown(&path, None, Some(gid)).unwrap();
  }

  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  rotation.commit().unwrap();
  assert_eq!(pair.load().public, candidate.public);
  let meta = std::fs::metadata(&path).unwrap();
  assert_eq!(meta.mode() & 0o7777, 0o640);
  if let Some(gid) = group {
    assert_eq!(meta.gid(), gid);
  }
  pair.finish_rotation().unwrap();

  // A hard linked key file in a directory only its owner can write
  // to is written in place, as a bind mounted one is: the same
  // file, which the other link sees switch too.
  std::fs::set_permissions(
    &dir,
    std::fs::Permissions::from_mode(0o700),
  )
  .unwrap();
  std::fs::hard_link(&path, &link).unwrap();
  let inode = std::fs::metadata(&path).unwrap().ino();
  let rotation = pair.begin_rotation().unwrap();
  let candidate = rotation.candidate().clone();
  rotation.commit().unwrap();
  assert_eq!(pair.load().public, candidate.public);
  assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
  assert!(
    Pkcs8PrivateKey::from_file(PkiKind::Signature, &link).unwrap()
      == candidate.private
  );
  assert!(!dir.join("test.key.next").exists());
  pair.finish_rotation().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

/// A group this process is in, other than `gid` (linux only).
#[cfg(unix)]
fn supplementary_group(gid: u32) -> Option<u32> {
  let status = std::fs::read_to_string("/proc/self/status").ok()?;
  let groups = status
    .lines()
    .find_map(|line| line.strip_prefix("Groups:"))?;
  groups
    .split_whitespace()
    .filter_map(|group| group.parse().ok())
    .find(|group| *group != gid)
}

/// An X25519 key (bytes 1 to 32) which carries the seed of an
/// ML-DSA-65 key (bytes 101 to 132): 99 bytes of pkcs8 der.
const HYBRID_PRIVATE: &str = "MGECAQAwBQYDK2VuBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8goDEwLwYJYIZIAWUDBAMSMSIEIGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoOE";

/// The X25519 key of [HYBRID_PRIVATE] alone: what
/// `openssl pkey -in <file>` prints for it.
const HYBRID_PRIVATE_CLASSICAL: &str =
  "MC4CAQAwBQYDK2VuBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g";

/// The public key of both.
const HYBRID_PUBLIC: &str =
  "MCowBQYDK2VuAyEAB6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9/AsrhtHHw=";

fn hybrid_raw() -> [u8; 32] {
  std::array::from_fn(|i| i as u8 + 1)
}

/// The ML-DSA-65 seed of [HYBRID_PRIVATE].
fn hybrid_seed() -> [u8; 32] {
  std::array::from_fn(|i| i as u8 + 101)
}

/// The der of `tag` with `body` (of up to 255 bytes).
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
  let mut der = vec![tag];
  if body.len() >= 128 {
    der.push(0x81);
  }
  der.push(u8::try_from(body.len()).unwrap());
  der.extend_from_slice(body);
  der
}

/// The pkcs8 der of the key `raw` of `pki_kind`, written out field
/// by field: `version` (0: v1, 1: v2), the algorithm, the key, and
/// whatever `fields` follow it.
fn pkcs8_der(
  pki_kind: PkiKind,
  version: u8,
  raw: &[u8; 32],
  fields: &[u8],
) -> Vec<u8> {
  let algorithm = match pki_kind {
    PkiKind::Signature => 0x70,
    PkiKind::Mutual => 0x6e,
  };
  let mut body = vec![
    0x02, 0x01, version, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
    algorithm, 0x04, 0x22, 0x04, 0x20,
  ];
  body.extend_from_slice(raw);
  body.extend_from_slice(fields);
  tlv(0x30, &body)
}

/// A pkcs8 attribute of type `2.16.840.1.101.3.4.3.<number>` (18:
/// ML-DSA-65) with one value, the octet string `value`.
fn ml_dsa_attribute(number: u8, value: &[u8]) -> Vec<u8> {
  let mut attribute = vec![
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    number,
  ];
  attribute.extend(tlv(0x31, &tlv(0x04, value)));
  tlv(0x30, &attribute)
}

/// The attributes field (`[0]`) of a pkcs8, holding `attributes`.
fn attributes_field(attributes: &[&[u8]]) -> Vec<u8> {
  tlv(0xa0, &attributes.concat())
}

/// The public key field (`[1]`) of a pkcs8 v2.
fn public_key_field(raw: &[u8; 32]) -> Vec<u8> {
  [&[0x81, 0x21, 0x00][..], raw].concat()
}

/// The pkcs8 fields after an X25519 key which hold attributes in
/// another way than the one encoding with the ML-DSA-65 seed
/// ([HYBRID_PRIVATE]), each with what it is. `public` is the public
/// key of the key they follow, for the pkcs8 v2 ones (`true`).
fn unread_attributes(
  public: &[u8; 32],
) -> Vec<(&'static str, bool, Vec<u8>)> {
  let seed = hybrid_seed();
  let ml_dsa_65 = ml_dsa_attribute(18, &seed);
  let (ml_dsa_44, ml_dsa_87) =
    (ml_dsa_attribute(17, &seed), ml_dsa_attribute(19, &seed));
  let public_key = public_key_field(public);
  let field = attributes_field;
  vec![
    ("an attribute of another type", false, field(&[&ml_dsa_87])),
    (
      "another attribute before the seed",
      false,
      field(&[&ml_dsa_44, &ml_dsa_65]),
    ),
    (
      "another attribute after the seed",
      false,
      field(&[&ml_dsa_65, &ml_dsa_87]),
    ),
    ("the seed twice", false, field(&[&ml_dsa_65, &ml_dsa_65])),
    (
      "a seed of 31 bytes",
      false,
      field(&[&ml_dsa_attribute(18, &seed[..31])]),
    ),
    (
      "a seed of 33 bytes",
      false,
      field(&[&ml_dsa_attribute(18, &[&seed[..], &[7]].concat())]),
    ),
    ("no attribute in the field", false, field(&[])),
    (
      "pkcs8 v2: the seed, then the public key",
      true,
      [field(&[&ml_dsa_65]), public_key.clone()].concat(),
    ),
    (
      "pkcs8 v2: the public key, then the seed",
      true,
      [public_key.clone(), field(&[&ml_dsa_65])].concat(),
    ),
    (
      "pkcs8 v2: no attribute in the field",
      true,
      [field(&[]), public_key].concat(),
    ),
  ]
}

/// The ML-DSA-65 seed a mutual key carries is part of the key in
/// every form it has: read, kept and written with it.
#[test]
fn a_mutual_key_keeps_the_post_quantum_seed_it_carries() {
  let kind = PkiKind::Mutual;
  let der = BASE64.decode(HYBRID_PRIVATE.as_bytes()).unwrap();
  assert_eq!(der.len(), 99);
  assert_eq!(der[16..48], hybrid_raw());
  assert_eq!(
    der[67..],
    std::array::from_fn::<u8, 32, _>(|i| i as u8 + 101)
  );
  let pem = super::encode_pem("PRIVATE KEY", HYBRID_PRIVATE);
  // 132 characters: three lines.
  assert_eq!(pem.lines().count(), 5);

  for input in [
    HYBRID_PRIVATE.to_string(),
    format!("\n  {HYBRID_PRIVATE}\n"),
    pem.clone(),
    format!("\n{pem}\n"),
  ] {
    let key =
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &input).unwrap();
    assert_eq!(key.as_str(), HYBRID_PRIVATE);
    assert!(key.carries_post_quantum_key());
    assert_eq!(key.as_raw_bytes(kind).unwrap(), hybrid_raw());
    assert_eq!(
      Pkcs8PrivateKey::maybe_raw_bytes(kind, &input).unwrap(),
      hybrid_raw()
    );
    assert_eq!(key.as_pem(), pem);
    assert_eq!(
      key.compute_public_key(kind).unwrap().as_str(),
      HYBRID_PUBLIC
    );
    assert_eq!(
      Pkcs8PrivateKey::from_inline_key(kind, &input)
        .unwrap()
        .as_str(),
      HYBRID_PRIVATE
    );
    let pair =
      EncodedKeyPair::from_private_key(kind, &input).unwrap();
    assert_eq!(pair.private.as_str(), HYBRID_PRIVATE);
    assert_eq!(pair.public.as_str(), HYBRID_PUBLIC);
    let pair = EncodedKeyPair::from_inline_key(kind, &input).unwrap();
    assert_eq!(pair.private.as_str(), HYBRID_PRIVATE);
    // An X25519 key like any to a signature user: refused.
    assert_wrong_algorithm(
      &Pkcs8PrivateKey::from_maybe_raw_bytes(
        PkiKind::Signature,
        &input,
      )
      .unwrap_err(),
      PkiKind::Signature,
    );
  }
  assert_eq!(
    Pkcs8PrivateKey::raw_bytes(kind, HYBRID_PRIVATE.as_bytes())
      .unwrap(),
    hybrid_raw()
  );

  // Through a key file, and the pair loaded from it.
  let dir = scratch_dir("hybrid_private_key_file");
  let path = dir.join("test.key");
  let key = Pkcs8PrivateKey::from(HYBRID_PRIVATE.to_string());
  key.write_pem_sync(&path).unwrap();
  assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
  assert!(Pkcs8PrivateKey::from_file(kind, &path).unwrap() == key);
  let pair = EncodedKeyPair::from_file(kind, &path).unwrap();
  assert_eq!(pair.private.as_str(), HYBRID_PRIVATE);
  assert_eq!(pair.public.as_str(), HYBRID_PUBLIC);
  let pair =
    EncodedKeyPair::load_maybe_generate(kind, &path).unwrap();
  assert_eq!(pair.private.as_str(), HYBRID_PRIVATE);
  let pair = super::RotatableKeyPair::from_private_key_spec(
    kind,
    &format!("file:{}", path.display()),
  )
  .unwrap();
  assert_eq!(pair.load().private.as_str(), HYBRID_PRIVATE);
  assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
  std::fs::remove_dir_all(dir).unwrap();

  // The X25519 key alone is the key without the seed: the same
  // public key.
  let classical =
    Pkcs8PrivateKey::from_raw_bytes(kind, &hybrid_raw()).unwrap();
  assert_eq!(classical.as_str(), HYBRID_PRIVATE_CLASSICAL);
  assert!(!classical.carries_post_quantum_key());
  assert_eq!(
    classical.compute_public_key(kind).unwrap().as_str(),
    HYBRID_PUBLIC
  );
  assert!(classical != key);

  // The debug output holds nothing of either part.
  let debug = format!("{key:?}");
  assert!(!debug.contains("MGEC"), "{debug}");
  assert!(!debug.contains("ZWZn"), "{debug}");
}

/// The seed is read in the one encoding it is written in, on an
/// X25519 key, and is a seed like any: checked, and with nothing
/// missing or left over. (Attributes in any other encoding: see
/// [an_x25519_key_with_other_attributes_is_refused].)
#[test]
fn only_the_one_encoding_carries_a_post_quantum_seed() {
  let kind = PkiKind::Mutual;
  let der = BASE64.decode(HYBRID_PRIVATE.as_bytes()).unwrap();
  let b64 = |der: &[u8]| BASE64.encode(der);

  // The attribute on an Ed25519 key: that key derives its ML-DSA-65
  // key, it carries none.
  let mut ed25519 = der.clone();
  assert_eq!(ed25519[11], 0x6e);
  ed25519[11] = 0x70;
  let key = Pkcs8PrivateKey::from_maybe_raw_bytes(
    PkiKind::Signature,
    &b64(&ed25519),
  )
  .unwrap();
  assert_eq!(
    key.as_str(),
    encode_pkcs8_b64(oid(PkiKind::Signature), &hybrid_raw())
  );
  assert!(!key.carries_post_quantum_key());
  assert_wrong_algorithm(
    &Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64(&ed25519))
      .unwrap_err(),
    kind,
  );

  // A seed of all zero is a key everybody has.
  let mut zero_seed = der.clone();
  zero_seed[67..].fill(0);
  let err =
    Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64(&zero_seed))
      .unwrap_err();
  assert!(format!("{err:#}").contains("all zero"), "{err:#}");
  // One bit away is a seed.
  zero_seed[98] = 1;
  assert!(
    Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64(&zero_seed))
      .unwrap()
      .carries_post_quantum_key()
  );

  // The X25519 key is checked as without a seed.
  let mut zero_key = der.clone();
  zero_key[16..48].fill(0);
  assert!(
    Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64(&zero_key))
      .is_err()
  );
  assert!(
    Pkcs8PrivateKey::raw_bytes(kind, b64(&zero_key).as_bytes())
      .is_err()
  );

  // Cut short, or with something behind it.
  for broken in
    [&der[..98], &der[..67], &[&der[..], &[0][..]].concat()]
  {
    assert!(
      Pkcs8PrivateKey::from_maybe_raw_bytes(kind, &b64(broken))
        .is_err(),
      "{} bytes",
      broken.len()
    );
    assert!(
      !Pkcs8PrivateKey::from(b64(broken)).carries_post_quantum_key()
    );
  }

  // A key wrapped unchecked which is nothing of the kind.
  for unchecked in
    ["", "not a key", HYBRID_PRIVATE_CLASSICAL, HYBRID_PUBLIC]
  {
    assert!(
      !Pkcs8PrivateKey::from(unchecked.to_string())
        .carries_post_quantum_key()
    );
  }
  // 132 characters of something else.
  assert!(
    !Pkcs8PrivateKey::from(b64(&[7; 99])).carries_post_quantum_key()
  );
}

/// An X25519 key keeps its ML-DSA-65 seed in an attribute of its
/// pkcs8, which is read in the one encoding it is written in. With
/// attributes in any other, the key is refused in each way a key is
/// given: loaded as the X25519 key alone, it would pass for a key
/// without an ML-DSA-65 key, and be given a new one in place of its
/// own.
#[test]
fn an_x25519_key_with_other_attributes_is_refused() {
  use super::RotatableKeyPair;

  let kind = PkiKind::Mutual;
  let raw = hybrid_raw();
  let public =
    SpkiPublicKey::maybe_pem_to_raw_bytes(kind, HYBRID_PUBLIC)
      .unwrap();
  let b64 = |der: &[u8]| BASE64.encode(der);

  // The fields as they are put together here: the one encoding
  // with a seed, and the key alone.
  let seed =
    attributes_field(&[&ml_dsa_attribute(18, &hybrid_seed())]);
  assert_eq!(b64(&pkcs8_der(kind, 0, &raw, &seed)), HYBRID_PRIVATE);
  assert_eq!(
    b64(&pkcs8_der(kind, 0, &raw, &[])),
    HYBRID_PRIVATE_CLASSICAL
  );

  #[track_caller]
  fn assert_unread(err: &anyhow::Error, what: &str) {
    assert!(err.is::<UnreadKeyAttributes>(), "{what}: {err:#}");
    // It says what the key is, and how to get the X25519 key
    // alone, not that this is no private key.
    let message = format!("{err:#}");
    assert!(
      message.contains("carries pkcs8 attributes"),
      "{what}: {message}"
    );
    assert!(
      message.contains("`openssl pkey -in <file> -out <file>.plain`"),
      "{what}: {message}"
    );
    assert!(!message.contains("must be"), "{what}: {message}");
  }

  let dir = scratch_dir("unread_attributes");
  let path = dir.join("test.key");
  let spec = format!("file:{}", path.display());
  for (what, v2, fields) in unread_attributes(&public) {
    let der = pkcs8_der(kind, u8::from(v2), &raw, &fields);
    let b64 = b64(&der);
    let pem = super::encode_pem("PRIVATE KEY", &b64);
    for input in [&b64, &pem] {
      for err in [
        Pkcs8PrivateKey::from_maybe_raw_bytes(kind, input)
          .unwrap_err(),
        Pkcs8PrivateKey::from_inline_key(kind, input).unwrap_err(),
        Pkcs8PrivateKey::maybe_raw_bytes(kind, input).unwrap_err(),
        SpkiPublicKey::from_private_key(kind, input).unwrap_err(),
        EncodedKeyPair::from_private_key(kind, input).err().unwrap(),
        EncodedKeyPair::from_inline_key(kind, input).err().unwrap(),
        RotatableKeyPair::from_private_key_spec(kind, input)
          .err()
          .unwrap(),
      ] {
        assert_unread(&err, what);
      }
    }
    // Wrapped unchecked: no key to use, and none with a seed.
    let unchecked = Pkcs8PrivateKey::from(b64.clone());
    assert_unread(&unchecked.as_raw_bytes(kind).unwrap_err(), what);
    assert_unread(
      &unchecked.compute_public_key(kind).unwrap_err(),
      what,
    );
    assert!(!unchecked.carries_post_quantum_key(), "{what}");

    // A key file: the error names it, and nothing touches it.
    std::fs::write(&path, &pem).unwrap();
    for err in [
      Pkcs8PrivateKey::from_file(kind, &path).unwrap_err(),
      EncodedKeyPair::from_file(kind, &path).err().unwrap(),
      EncodedKeyPair::load_maybe_generate(kind, &path)
        .err()
        .unwrap(),
      RotatableKeyPair::from_private_key_spec(kind, &spec)
        .err()
        .unwrap(),
    ] {
      assert_unread(&err, what);
      assert!(
        format!("{err:#}").contains(&format!("{path:?}")),
        "{what}: {err:#}"
      );
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
    assert!(!path.with_extension("pub").exists());

    // The algorithm is told first: to a signature user this is an
    // X25519 key like any.
    assert_wrong_algorithm(
      &Pkcs8PrivateKey::from_maybe_raw_bytes(
        PkiKind::Signature,
        &b64,
      )
      .unwrap_err(),
      PkiKind::Signature,
    );

    // An Ed25519 key carries no seed: it derives its ML-DSA-65
    // key. Its attributes are dropped, as they always were.
    let signature =
      pkcs8_der(PkiKind::Signature, u8::from(v2), &raw, &fields);
    let key = Pkcs8PrivateKey::from_maybe_raw_bytes(
      PkiKind::Signature,
      &BASE64.encode(&signature),
    )
    .unwrap();
    assert_eq!(
      key.as_str(),
      encode_pkcs8_b64(oid(PkiKind::Signature), &raw),
      "{what}"
    );
    assert_wrong_algorithm(
      &Pkcs8PrivateKey::from_maybe_raw_bytes(
        kind,
        &BASE64.encode(&signature),
      )
      .unwrap_err(),
      kind,
    );
  }

  // Without the attributes field the key is the X25519 key alone,
  // as before: v1, v2 with its public key (as ring writes an
  // Ed25519 key), and with a field which is neither.
  let extension = tlv(0xa2, &tlv(0x04, &[7; 4]));
  for (what, v2, fields) in [
    ("v1", false, vec![]),
    ("v2", true, public_key_field(&public)),
    ("v1 with another field", false, extension.clone()),
    (
      "v2 with another field",
      true,
      [public_key_field(&public), extension.clone()].concat(),
    ),
  ] {
    for pki_kind in KINDS {
      let der = pkcs8_der(pki_kind, u8::from(v2), &raw, &fields);
      let key =
        Pkcs8PrivateKey::from_maybe_raw_bytes(pki_kind, &b64(&der))
          .unwrap();
      assert_eq!(
        key.as_str(),
        encode_pkcs8_b64(oid(pki_kind), &raw),
        "{what}"
      );
      assert!(!key.carries_post_quantum_key(), "{what}");
      std::fs::write(
        &path,
        super::encode_pem("PRIVATE KEY", &b64(&der)),
      )
      .unwrap();
      assert!(
        Pkcs8PrivateKey::from_file(pki_kind, &path).unwrap() == key,
        "{what}"
      );
    }
  }

  std::fs::remove_dir_all(dir).unwrap();
}

/// A rotation candidate (`<path>.next`) which holds an X25519 key
/// with attributes this version doesn't read is a key, which
/// whoever wrote it may have registered: begin_rotation fails on it
/// and leaves it as it is, where it replaces a file which holds no
/// key.
#[test]
fn a_candidate_with_unread_attributes_is_left_as_it_is() {
  use super::RotatableKeyPair;

  let kind = PkiKind::Mutual;
  let dir = scratch_dir("unread_attributes_candidate");
  let path = dir.join("test.key");
  let next = dir.join("test.key.next");
  let pair = RotatableKeyPair::from_private_key_spec(
    kind,
    &format!("file:{}", path.display()),
  )
  .unwrap();
  let live = std::fs::read(&path).unwrap();

  let candidate = EncodedKeyPair::generate(kind).unwrap();
  let public = SpkiPublicKey::maybe_pem_to_raw_bytes(
    kind,
    candidate.public.as_str(),
  )
  .unwrap();
  let raw = candidate.private.as_raw_bytes(kind).unwrap();
  for (what, v2, fields) in unread_attributes(&public) {
    let pem = super::encode_pem(
      "PRIVATE KEY",
      &BASE64.encode(&pkcs8_der(kind, u8::from(v2), &raw, &fields)),
    );
    std::fs::write(&next, &pem).unwrap();

    assert!(!pair.candidate_waiting(), "{what}");
    assert!(pair.rotation_pending(), "{what}");
    let err = pair.begin_rotation().err().unwrap();
    assert!(err.is::<UnreadKeyAttributes>(), "{what}: {err:#}");
    assert!(
      format!("{err:#}").contains(&format!("{next:?}")),
      "{what}: {err:#}"
    );
    assert_eq!(std::fs::read_to_string(&next).unwrap(), pem);
    assert_eq!(std::fs::read(&path).unwrap(), live);
  }

  // Moved away, the next rotation begins: the failed ones hold
  // nothing back.
  std::fs::remove_file(&next).unwrap();
  let rotation = pair.begin_rotation().unwrap();
  assert_ne!(rotation.candidate().public, candidate.public);
  rotation.abort().unwrap();

  std::fs::remove_dir_all(dir).unwrap();
}

/// Where Docker puts secrets is told by the resolved path's
/// components, whatever the file.
#[test]
fn docker_secrets_are_told_by_the_path() {
  use super::under_docker_secrets;
  use std::path::Path;

  for path in ["/run/secrets/core_key", "/run/secrets/keys/core.key"]
  {
    assert!(under_docker_secrets(Path::new(path)), "{path}");
  }
  for path in [
    "/run/core.key",
    "/run/secrets2/core.key",
    "/run/secrets.key",
    "/etc/komodo/keys/core.key",
    // As resolved: where /var/run is a link to /run (Debian, Alpine)
    // this is /run/secrets/core.key, else Docker never put it there.
    "/var/run/secrets/core.key",
    "/config/run/secrets/core.key",
  ] {
    assert!(!under_docker_secrets(Path::new(path)), "{path}");
  }
}

/// Where Docker puts secrets, as the tests know it: the real path,
/// which [tmpfs_over_run] makes in a namespace of the test's own.
#[cfg(target_os = "linux")]
const RUN_SECRETS: &str = "/run/secrets";

/// Env var marking the process as running in the user and mount
/// namespace which [run_with_a_tmpfs_over_run] sets up, naming a
/// scratch directory outside `/run`.
#[cfg(target_os = "linux")]
const RUN_SECRETS_TEST_DIR: &str = "MOGH_PKI_RUN_SECRETS_TEST_DIR";

/// Runs the ignored test `test` (its full name) as root of a new user
/// and mount namespace, where [tmpfs_over_run] mounts a tmpfs over
/// `/run`: real files at the real `/run/secrets/` path, which no other
/// process sees. Skipped where unshare or user namespaces aren't
/// available.
#[cfg(target_os = "linux")]
fn run_with_a_tmpfs_over_run(test: &str) {
  let dir = scratch_dir("run_secrets");
  let output = std::process::Command::new("unshare")
    .args(["--user", "--map-root-user", "--mount", "--"])
    .arg(std::env::current_exe().unwrap())
    .args([
      "--exact",
      test,
      "--ignored",
      "--nocapture",
      "--test-threads=1",
    ])
    .env(RUN_SECRETS_TEST_DIR, &dir)
    .output();
  let _ = std::fs::remove_dir_all(&dir);
  let output = match output {
    Ok(output) => output,
    Err(e) => {
      eprintln!("Can't run unshare, skipping: {e}");
      return;
    }
  };
  let stdout = String::from_utf8_lossy(&output.stdout);
  let stderr = String::from_utf8_lossy(&output.stderr);
  if !output.status.success() && stdout.is_empty() {
    eprintln!("No user namespaces, skipping: {stderr}");
    return;
  }
  assert!(
    output.status.success()
      && stdout.contains("1 passed")
      && !stdout.contains("skipping")
      && !stderr.contains("skipping"),
    "{stdout}\n{stderr}"
  );
}

/// In the namespace of [run_with_a_tmpfs_over_run]: mounts a tmpfs
/// over `/run`, as a container has its own, and makes
/// [RUN_SECRETS] there, owned by root. The scratch directory outside
/// `/run`, or `None` (skipping) when not run there.
#[cfg(target_os = "linux")]
fn tmpfs_over_run() -> Option<std::path::PathBuf> {
  use std::os::unix::fs::MetadataExt as _;

  let Some(dir) = std::env::var_os(RUN_SECRETS_TEST_DIR) else {
    eprintln!("Not in a mount namespace, skipping");
    return None;
  };
  let status = std::process::Command::new("mount")
    .args(["-t", "tmpfs", "tmpfs", "/run"])
    .status()
    .unwrap();
  assert!(status.success());
  std::fs::create_dir(RUN_SECRETS).unwrap();
  // Root, which writes each file there whatever its mode.
  assert_eq!(std::fs::metadata(RUN_SECRETS).unwrap().uid(), 0);
  Some(dir.into())
}

/// A rotation refuses a key file under `/run/secrets/`, whatever its
/// mode, by root too, before it writes or removes anything: Docker
/// Compose copies a secret from `environment:` there each time it
/// starts the container, and the copy would bring back the previous
/// key, which the other side no longer accepts after the rotation.
/// Runs [rotation_under_run_secrets_in_namespace] with real files at
/// the real path ([run_with_a_tmpfs_over_run]).
#[cfg(target_os = "linux")]
#[test]
fn a_rotation_refuses_a_key_file_under_run_secrets() {
  run_with_a_tmpfs_over_run(
    "key::tests::rotation_under_run_secrets_in_namespace",
  );
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run in a user and mount namespace by a_rotation_refuses_a_key_file_under_run_secrets"]
async fn rotation_under_run_secrets_in_namespace() {
  use std::{
    ffi::OsString,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::Path,
  };

  use super::RotatableKeyPair;

  let Some(dir) = tmpfs_over_run() else {
    return;
  };
  let secrets = Path::new(RUN_SECRETS);
  let set_mode = |path: &Path, mode: u32| {
    std::fs::set_permissions(
      path,
      std::fs::Permissions::from_mode(mode),
    )
    .unwrap()
  };
  let load = |pki_kind: PkiKind, path: &Path| {
    RotatableKeyPair::from_private_key_spec(
      pki_kind,
      &format!("file:{}", path.display()),
    )
    .unwrap()
  };
  let refused = |e: anyhow::Error, path: &Path| {
    let e = format!("{e:#}");
    assert!(
      e.contains(&format!(
        "The private key file at {path:?} is under /run/secrets/, where Docker puts secrets, so it is not rotated"
      )),
      "{e}"
    );
    // What to do about it.
    assert!(e.contains("Rotate the secret itself"), "{e}");
    assert!(e.contains("outside /run/secrets/"), "{e}");
  };
  let listing = || {
    let mut names = std::fs::read_dir(secrets)
      .unwrap()
      .map(|entry| entry.unwrap().file_name())
      .collect::<Vec<OsString>>();
    names.sort();
    names
  };

  for pki_kind in KINDS {
    // A writable copy, as a compose file may give, and the default.
    for mode in [0o600, 0o444] {
      let path = secrets.join("test.key");
      let keys = EncodedKeyPair::generate(pki_kind).unwrap();
      keys.private.write_pem_sync(&path).unwrap();
      set_mode(&path, mode);
      let pair = load(pki_kind, &path);
      let names = listing();
      let contents = std::fs::read(&path).unwrap();
      let before = std::fs::metadata(&path).unwrap();

      refused(pair.rotate().await.unwrap_err(), &path);
      let Err(e) = pair.begin_rotation() else {
        panic!("A rotation began under /run/secrets");
      };
      refused(e, &path);

      // Nothing written or removed (no candidate, retired key or
      // public key file), and memory keeps the key.
      assert_eq!(listing(), names);
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      let after = std::fs::metadata(&path).unwrap();
      assert_eq!(after.ino(), before.ino());
      assert_eq!(after.mtime(), before.mtime());
      assert_eq!(after.mtime_nsec(), before.mtime_nsec());
      assert_eq!(after.mode() & 0o7777, mode);
      assert_eq!(pair.load().public, keys.public);
      assert!(!pair.rotation_pending());

      // Reached by a symlink from elsewhere: the file it points to
      // is what counts.
      let link = dir.join("link.key");
      std::os::unix::fs::symlink(&path, &link).unwrap();
      let linked = load(pki_kind, &link);
      refused(linked.rotate().await.unwrap_err(), &path);
      let Err(e) = linked.begin_rotation() else {
        panic!("A rotation began under /run/secrets by a link");
      };
      refused(e, &path);
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      assert_eq!(listing(), names);
      std::fs::remove_file(link).unwrap();

      // A retired key an earlier version left there is still
      // removed: finishing writes nothing.
      let old = secrets.join("test.key.old");
      EncodedKeyPair::generate(pki_kind)
        .unwrap()
        .private
        .write_pem_sync(&old)
        .unwrap();
      assert!(pair.retired().unwrap().is_some());
      pair.finish_rotation().unwrap();
      assert!(!old.exists());

      for name in listing() {
        std::fs::remove_file(secrets.join(name)).unwrap();
      }
    }
  }

  // Elsewhere such a file rotates: beside the directory, and in one
  // whose name only starts the same.
  for parent in ["/run", "/run/secrets2"] {
    let parent = Path::new(parent);
    std::fs::create_dir_all(parent).unwrap();
    for (i, pki_kind) in KINDS.into_iter().enumerate() {
      let path = parent.join(format!("test{i}.key"));
      EncodedKeyPair::generate(pki_kind)
        .unwrap()
        .private
        .write_pem_sync(&path)
        .unwrap();
      set_mode(&path, 0o600);
      let pair = load(pki_kind, &path);
      let rotated = pair.rotate().await.unwrap();
      assert_eq!(
        EncodedKeyPair::from_file(pki_kind, &path).unwrap().public,
        rotated,
        "{path:?}"
      );
      let rotation = pair.begin_rotation().unwrap();
      let candidate = rotation.candidate().public.clone();
      rotation.commit().unwrap();
      assert_eq!(
        EncodedKeyPair::from_file(pki_kind, &path).unwrap().public,
        candidate,
        "{path:?}"
      );
      pair.finish_rotation().unwrap();
    }
  }
}

/// What needs the ML-DSA-65 key itself: the `hybrid` feature.
#[cfg(feature = "hybrid")]
mod post_quantum {
  use super::super::RotatableKeyPair;
  use super::*;
  use crate::pq::PqSigningKey;

  fn fingerprint_of(seed: &[u8; 32]) -> String {
    PqSigningKey::from_seed(seed)
      .unwrap()
      .public_key()
      .fingerprint()
      .into_inner()
  }

  /// A file backed mutual pair as a version before 4.2 left it: the
  /// X25519 key alone in the key file, the public key beside it.
  fn classical_pair(
    dir: &std::path::Path,
  ) -> (RotatableKeyPair, std::path::PathBuf, EncodedKeyPair) {
    let path = dir.join("test.key");
    let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let classical = EncodedKeyPair {
      private: Pkcs8PrivateKey::from_raw_bytes(
        PkiKind::Mutual,
        &keys.private.as_raw_bytes(PkiKind::Mutual).unwrap(),
      )
      .unwrap(),
      public: keys.public,
    };
    classical.private.write_pem_sync(&path).unwrap();
    classical
      .public
      .write_pem_sync(path.with_extension("pub"))
      .unwrap();
    let pair = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      &format!("file:{}", path.display()),
    )
    .unwrap();
    assert!(pair.load().private == classical.private);
    (pair, path, classical)
  }

  #[test]
  fn the_post_quantum_key_of_a_key() {
    // The one a mutual key carries.
    let key = Pkcs8PrivateKey::from(HYBRID_PRIVATE.to_string());
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8 + 101);
    let post_quantum =
      key.post_quantum_key(PkiKind::Mutual).unwrap().unwrap();
    assert_eq!(
      post_quantum.public_key().fingerprint().as_str(),
      fingerprint_of(&seed)
    );
    let pair = EncodedKeyPair::from_private_key(
      PkiKind::Mutual,
      HYBRID_PRIVATE,
    )
    .unwrap();
    assert_eq!(
      pair.hybrid_public_key(PkiKind::Mutual).unwrap().to_string(),
      format!("{HYBRID_PUBLIC}.{}", fingerprint_of(&seed))
    );

    // None for a mutual key without.
    let classical =
      Pkcs8PrivateKey::from(HYBRID_PRIVATE_CLASSICAL.to_string());
    assert!(
      classical
        .post_quantum_key(PkiKind::Mutual)
        .unwrap()
        .is_none()
    );
    let pair = EncodedKeyPair::from_private_key(
      PkiKind::Mutual,
      HYBRID_PRIVATE_CLASSICAL,
    )
    .unwrap();
    assert_eq!(
      pair.hybrid_public_key(PkiKind::Mutual).unwrap().to_string(),
      HYBRID_PUBLIC
    );

    // Derived for a signature key: every one has it, the same each
    // time, another for another key.
    let signature =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    assert!(!signature.private.carries_post_quantum_key());
    let first =
      signature.hybrid_public_key(PkiKind::Signature).unwrap();
    assert!(first.is_post_quantum());
    assert_eq!(
      first,
      signature.hybrid_public_key(PkiKind::Signature).unwrap()
    );
    let seed = crate::pq::seed_of_signature_key(
      &signature.private.as_raw_bytes(PkiKind::Signature).unwrap(),
    )
    .unwrap();
    assert_eq!(
      first.post_quantum.unwrap().as_str(),
      fingerprint_of(&seed)
    );
    assert_ne!(
      EncodedKeyPair::generate(PkiKind::Signature)
        .unwrap()
        .hybrid_public_key(PkiKind::Signature)
        .unwrap()
        .post_quantum
        .unwrap()
        .as_str(),
      fingerprint_of(&seed)
    );

    // A key is only asked as the kind it is.
    for (key, used_as) in [
      (&key, PkiKind::Signature),
      (&classical, PkiKind::Signature),
      (&signature.private, PkiKind::Mutual),
    ] {
      assert_wrong_algorithm(
        &key.post_quantum_key(used_as).unwrap_err(),
        used_as,
      );
      assert_wrong_algorithm(
        &key.with_post_quantum_key(used_as).unwrap_err(),
        used_as,
      );
    }
  }

  #[test]
  fn a_new_mutual_key_carries_a_new_post_quantum_key() {
    let first = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let second = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    for keys in [&first, &second] {
      assert!(keys.private.carries_post_quantum_key());
      assert_eq!(keys.private.as_str().len(), 132);
      assert!(
        keys
          .hybrid_public_key(PkiKind::Mutual)
          .unwrap()
          .is_post_quantum()
      );
      // The public key is the X25519 key's, as ever.
      assert_eq!(keys.public.as_str().len(), 60);
      assert_eq!(
        keys.private.compute_public_key(PkiKind::Mutual).unwrap(),
        keys.public
      );
    }
    assert_ne!(
      first
        .hybrid_public_key(PkiKind::Mutual)
        .unwrap()
        .post_quantum,
      second
        .hybrid_public_key(PkiKind::Mutual)
        .unwrap()
        .post_quantum
    );

    // Written and loaded with it.
    let dir = scratch_dir("generate_hybrid");
    let path = dir.join("test.key");
    let written =
      EncodedKeyPair::generate_write_sync(PkiKind::Mutual, &path)
        .unwrap();
    assert!(written.private.carries_post_quantum_key());
    let loaded =
      EncodedKeyPair::load_maybe_generate(PkiKind::Mutual, &path)
        .unwrap();
    assert!(loaded.private == written.private);
    // The public key file is what it always was.
    assert_eq!(
      std::fs::read_to_string(path.with_extension("pub")).unwrap(),
      written.public.as_pem()
    );
    std::fs::remove_dir_all(dir).unwrap();
  }

  #[test]
  fn a_post_quantum_key_is_added_once() {
    let classical =
      Pkcs8PrivateKey::from(HYBRID_PRIVATE_CLASSICAL.to_string());
    let first =
      classical.with_post_quantum_key(PkiKind::Mutual).unwrap();
    let second =
      classical.with_post_quantum_key(PkiKind::Mutual).unwrap();
    for key in [&first, &second] {
      assert!(key.carries_post_quantum_key());
      // The X25519 key is the same.
      assert_eq!(
        key.as_raw_bytes(PkiKind::Mutual).unwrap(),
        hybrid_raw()
      );
      assert_eq!(
        key.compute_public_key(PkiKind::Mutual).unwrap().as_str(),
        HYBRID_PUBLIC
      );
      // A key which has one keeps it.
      assert!(
        &key.with_post_quantum_key(PkiKind::Mutual).unwrap() == key
      );
    }
    // A new one each time.
    assert!(first != second);

    // A signature key stays what it is.
    let signature =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    assert!(
      signature
        .private
        .with_post_quantum_key(PkiKind::Signature)
        .unwrap()
        == signature.private
    );
  }

  #[test]
  fn add_post_quantum_key_upgrades_the_key_file_in_place() {
    let dir = scratch_dir("add_post_quantum_key");
    let (pair, path, classical) = classical_pair(&dir);
    let public_file =
      std::fs::read_to_string(path.with_extension("pub")).unwrap();

    assert!(pair.add_post_quantum_key().unwrap());

    // Memory and the file hold the same key: the X25519 key as
    // before, with an ML-DSA-65 key.
    let loaded = pair.load().clone();
    assert!(loaded.private.carries_post_quantum_key());
    assert_eq!(loaded.public, classical.public);
    assert_eq!(
      loaded.private.as_raw_bytes(PkiKind::Mutual).unwrap(),
      classical.private.as_raw_bytes(PkiKind::Mutual).unwrap()
    );
    let on_disk =
      EncodedKeyPair::from_file(PkiKind::Mutual, &path).unwrap();
    assert!(on_disk.private == loaded.private);
    assert_eq!(on_disk.public, classical.public);
    // The public key file is untouched.
    assert_eq!(
      std::fs::read_to_string(path.with_extension("pub")).unwrap(),
      public_file
    );
    // Nothing is left beside the two files.
    let mut files: Vec<_> = std::fs::read_dir(&dir)
      .unwrap()
      .map(|entry| entry.unwrap().file_name().into_string().unwrap())
      .collect();
    files.sort();
    assert_eq!(files, ["test.key", "test.pub"]);
    // No rotation happened: nothing retired, nothing pending.
    assert!(pair.retired().unwrap().is_none());
    assert!(!pair.rotation_pending());

    // Once: the key stays the one it got.
    assert!(!pair.add_post_quantum_key().unwrap());
    assert!(pair.load().private == loaded.private);
    assert!(
      Pkcs8PrivateKey::from_file(PkiKind::Mutual, &path).unwrap()
        == loaded.private
    );

    // The next start loads the same hybrid key.
    let restarted = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      &format!("file:{}", path.display()),
    )
    .unwrap();
    assert!(restarted.load().private == loaded.private);
    assert!(!restarted.add_post_quantum_key().unwrap());
    assert_eq!(
      restarted.load().hybrid_public_key(PkiKind::Mutual).unwrap(),
      loaded.hybrid_public_key(PkiKind::Mutual).unwrap()
    );

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// A unix key file keeps its mode and stays the same file where
  /// it can't be replaced.
  #[cfg(unix)]
  #[test]
  fn add_post_quantum_key_keeps_the_key_file_as_it_is_shared() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = scratch_dir("add_post_quantum_key_mode");
    let (pair, path, _) = classical_pair(&dir);
    std::fs::set_permissions(
      &path,
      std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    assert!(pair.add_post_quantum_key().unwrap());
    assert_eq!(
      std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
      0o640
    );
    std::fs::remove_dir_all(dir).unwrap();
  }

  #[test]
  fn add_post_quantum_key_leaves_other_keys_alone() {
    let dir = scratch_dir("add_post_quantum_key_others");

    // A key given inline has no file to write: it stays as it is.
    let inline = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      HYBRID_PRIVATE_CLASSICAL,
    )
    .unwrap();
    assert!(!inline.add_post_quantum_key().unwrap());
    assert_eq!(
      inline.load().private.as_str(),
      HYBRID_PRIVATE_CLASSICAL
    );
    // An inline key with one keeps it.
    let inline = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      HYBRID_PRIVATE,
    )
    .unwrap();
    assert!(!inline.add_post_quantum_key().unwrap());
    assert_eq!(inline.load().private.as_str(), HYBRID_PRIVATE);

    // A new key file has one from the start.
    let path = dir.join("new.key");
    let new = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      &format!("file:{}", path.display()),
    )
    .unwrap();
    assert!(new.generated());
    assert!(new.load().private.carries_post_quantum_key());
    let before = std::fs::read(&path).unwrap();
    assert!(!new.add_post_quantum_key().unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), before);

    // A signature key derives its own.
    let path = dir.join("signature.key");
    let signature = RotatableKeyPair::from_private_key_spec(
      PkiKind::Signature,
      &format!("file:{}", path.display()),
    )
    .unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(!signature.add_post_quantum_key().unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(!signature.load().private.carries_post_quantum_key());

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// The file decides: it is what the next start loads.
  #[test]
  fn add_post_quantum_key_follows_the_key_file() {
    // Another key in the file than the one in use (replaced by
    // hand, say): left alone, and so is memory.
    let dir = scratch_dir("add_post_quantum_key_changed");
    let (pair, path, classical) = classical_pair(&dir);
    let other = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    other.private.write_pem_sync(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    let err = pair.add_post_quantum_key().unwrap_err();
    assert!(
      format!("{err:#}")
        .contains("holds another key than the one in use"),
      "{err:#}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(pair.load().private == classical.private);

    // The same X25519 key, given an ML-DSA-65 key meanwhile (by
    // another process which shares the file): that one is taken,
    // not replaced by a second.
    let upgraded = classical
      .private
      .with_post_quantum_key(PkiKind::Mutual)
      .unwrap();
    upgraded.write_pem_sync(&path).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(!pair.add_post_quantum_key().unwrap());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(pair.load().private == upgraded);
    assert_eq!(pair.load().public, classical.public);

    // No key in the file, or no file.
    let (pair, path, classical) = classical_pair(&dir);
    std::fs::write(&path, NO_KEY).unwrap();
    let err = pair.add_post_quantum_key().unwrap_err();
    assert!(
      format!("{err:#}")
        .contains("Failed to read the private key at"),
      "{err:#}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), NO_KEY);
    assert!(pair.load().private == classical.private);
    std::fs::remove_file(&path).unwrap();
    assert!(pair.add_post_quantum_key().is_err());
    assert!(!path.exists());
    assert!(pair.load().private == classical.private);

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// A key file without write permission for anyone is left as it
  /// is, by root too, which could write it: a Docker Compose secret
  /// from `environment:` is such a file (0444), and each container
  /// gets a new copy of it. Each copy would get an ML-DSA-65 key of
  /// its own, which whoever pinned the one before refuses.
  #[cfg(unix)]
  #[tokio::test]
  async fn add_post_quantum_key_leaves_a_file_without_write_permission()
   {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = scratch_dir("add_post_quantum_key_no_write_permission");
    let set_mode = |path: &std::path::Path, mode: u32| {
      std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(mode),
      )
      .unwrap()
    };
    let refused = |pair: &RotatableKeyPair,
                   path: &std::path::Path| {
      let err = pair.add_post_quantum_key().unwrap_err();
      let err = format!("{err:#}");
      assert!(
        err.contains(&format!(
          "The private key file at {path:?} has no write permission"
        )),
        "{err}"
      );
      // What to do about it.
      assert!(err.contains("`chmod u+w`"), "{err}");
    };

    // The directory can be written, so an owner who isn't root
    // could replace the file as well.
    for mode in [0o444, 0o440, 0o400] {
      let (pair, path, classical) = classical_pair(&dir);
      set_mode(&path, mode);
      let contents = std::fs::read(&path).unwrap();
      let before = std::fs::metadata(&path).unwrap();

      refused(&pair, &path);

      // The same file, and memory has the key it holds.
      let after = std::fs::metadata(&path).unwrap();
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      assert_eq!(after.ino(), before.ino());
      assert_eq!(after.mtime_nsec(), before.mtime_nsec());
      assert_eq!(after.mode() & 0o7777, mode);
      assert!(pair.load().private == classical.private);

      // Reached by a symlink, which has permissions of its own.
      let link = dir.join("link.key");
      std::os::unix::fs::symlink(&path, &link).unwrap();
      let linked = RotatableKeyPair::from_private_key_spec(
        PkiKind::Mutual,
        &format!("file:{}", link.display()),
      )
      .unwrap();
      refused(&linked, &path);
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      std::fs::remove_file(link).unwrap();

      // The post-quantum key the file was given meanwhile is taken
      // over: nothing has to be written for it.
      let upgraded = classical
        .private
        .with_post_quantum_key(PkiKind::Mutual)
        .unwrap();
      upgraded.write_pem_sync(&path).unwrap();
      assert_eq!(
        std::fs::metadata(&path).unwrap().mode() & 0o7777,
        mode
      );
      assert!(!pair.add_post_quantum_key().unwrap());
      assert!(pair.load().private == upgraded);
      std::fs::remove_file(&path).unwrap();

      // Only adding the key is held back: a rotation replaces the
      // key on purpose, and writes the file as before.
      let (pair, path, classical) = classical_pair(&dir);
      set_mode(&path, mode);
      refused(&pair, &path);
      pair.rotate().await.unwrap();
      let rotated = pair.load().clone();
      assert_ne!(rotated.public, classical.public);
      assert!(rotated.private.carries_post_quantum_key());
      assert!(
        Pkcs8PrivateKey::from_file(PkiKind::Mutual, &path).unwrap()
          == rotated.private
      );
      std::fs::remove_file(&path).unwrap();

      // With write permission, the next try adds it.
      let (pair, path, _) = classical_pair(&dir);
      set_mode(&path, mode);
      refused(&pair, &path);
      set_mode(&path, mode | 0o200);
      assert!(pair.add_post_quantum_key().unwrap());
      assert!(pair.load().private.carries_post_quantum_key());
      std::fs::remove_file(&path).unwrap();
    }

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// A key file under `/run/secrets/` is left as it is whatever its
  /// mode, by root too: Docker Compose copies a secret from
  /// `environment:` there each time it starts the container, with
  /// the `mode` of the compose file. A writable copy (`mode: 0600`)
  /// comes again without the ML-DSA-65 key just as a `0444` one does.
  /// Runs [add_post_quantum_key_under_run_secrets_in_namespace] as
  /// root of a new user and mount namespace with a tmpfs over `/run`
  /// ([run_with_a_tmpfs_over_run]), so the files are real ones at the
  /// real path.
  #[cfg(target_os = "linux")]
  #[test]
  fn add_post_quantum_key_leaves_a_key_file_under_run_secrets() {
    run_with_a_tmpfs_over_run(
      "key::tests::post_quantum::add_post_quantum_key_under_run_secrets_in_namespace",
    );
  }

  #[cfg(target_os = "linux")]
  #[test]
  #[ignore = "run in a user and mount namespace by add_post_quantum_key_leaves_a_key_file_under_run_secrets"]
  fn add_post_quantum_key_under_run_secrets_in_namespace() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    let Some(dir) = tmpfs_over_run() else {
      return;
    };
    let secrets = Path::new(RUN_SECRETS);

    let set_mode = |path: &Path, mode: u32| {
      std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(mode),
      )
      .unwrap()
    };
    let refused = |pair: &RotatableKeyPair, path: &Path| {
      let err = pair.add_post_quantum_key().unwrap_err();
      let err = format!("{err:#}");
      assert!(
        err.contains(&format!(
          "The private key file at {path:?} is under /run/secrets/, where Docker puts secrets, so it is left as it is, whatever its mode"
        )),
        "{err}"
      );
      // What to do about it.
      assert!(err.contains("outside /run/secrets/"), "{err}");
    };

    // Writable modes, as a compose file may give, and its default
    // (0444), which is told as this case too.
    for mode in [0o600, 0o644, 0o640, 0o700, 0o444] {
      let (pair, path, classical) = classical_pair(secrets);
      assert_eq!(path, secrets.join("test.key"));
      set_mode(&path, mode);
      let contents = std::fs::read(&path).unwrap();
      let before = std::fs::metadata(&path).unwrap();

      refused(&pair, &path);

      // The same file, and memory has the key it holds.
      let after = std::fs::metadata(&path).unwrap();
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      assert_eq!(after.ino(), before.ino());
      assert_eq!(after.mtime(), before.mtime());
      assert_eq!(after.mtime_nsec(), before.mtime_nsec());
      assert_eq!(after.mode() & 0o7777, mode);
      assert!(pair.load().private == classical.private);
      assert!(!pair.load().private.carries_post_quantum_key());

      // Reached by a symlink from elsewhere: the file it points to
      // is what counts.
      let link = dir.join("link.key");
      std::os::unix::fs::symlink(&path, &link).unwrap();
      let linked = RotatableKeyPair::from_private_key_spec(
        PkiKind::Mutual,
        &format!("file:{}", link.display()),
      )
      .unwrap();
      refused(&linked, &path);
      assert_eq!(std::fs::read(&path).unwrap(), contents);
      std::fs::remove_file(link).unwrap();

      // A secret which holds the key with its ML-DSA-65 key is used
      // as it is: nothing has to be written.
      classical
        .private
        .with_post_quantum_key(PkiKind::Mutual)
        .unwrap()
        .write_pem_sync(&path)
        .unwrap();
      let hybrid = RotatableKeyPair::from_private_key_spec(
        PkiKind::Mutual,
        &format!("file:{}", path.display()),
      )
      .unwrap();
      assert!(hybrid.load().private.carries_post_quantum_key());
      assert!(!hybrid.add_post_quantum_key().unwrap());

      std::fs::remove_file(&path).unwrap();
      std::fs::remove_file(path.with_extension("pub")).unwrap();
    }

    // Elsewhere a writable key file gets the key: beside the
    // directory, and in one whose name only starts the same.
    for parent in ["/run", "/run/secrets2"] {
      let parent = Path::new(parent);
      std::fs::create_dir_all(parent).unwrap();
      let (pair, path, _) = classical_pair(parent);
      set_mode(&path, 0o600);
      assert!(pair.add_post_quantum_key().unwrap(), "{parent:?}");
      assert!(
        Pkcs8PrivateKey::from_file(PkiKind::Mutual, &path)
          .unwrap()
          .carries_post_quantum_key()
      );
    }
  }

  /// A key file which can't be written (a read only mount): the
  /// error says so, and the pair keeps the key it has.
  #[cfg(unix)]
  #[test]
  fn add_post_quantum_key_fails_where_the_key_file_is_read_only() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = scratch_dir("add_post_quantum_key_read_only");
    if std::fs::metadata(&dir).unwrap().uid() == 0 {
      // Root writes anyway.
      std::fs::remove_dir_all(dir).unwrap();
      return;
    }
    let (pair, path, classical) = classical_pair(&dir);
    let before = std::fs::read(&path).unwrap();
    // Write permission for the group, but not for the owner, who
    // runs this: the write is tried, and fails.
    std::fs::set_permissions(
      &path,
      std::fs::Permissions::from_mode(0o420),
    )
    .unwrap();
    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o500),
    )
    .unwrap();

    let err = pair.add_post_quantum_key().unwrap_err();

    std::fs::set_permissions(
      &dir,
      std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let err = format!("{err:#}");
    assert!(
      err.contains(
        "Failed to add a post-quantum key to the private key at"
      ),
      "{err}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(pair.load().private == classical.private);
    assert!(!pair.load().private.carries_post_quantum_key());
    // Still usable: the next try, with a file which can be written,
    // works.
    std::fs::set_permissions(
      &path,
      std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(pair.add_post_quantum_key().unwrap());
    assert!(pair.load().private.carries_post_quantum_key());

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// Not while a rotation is in flight, and a rotation gives a key
  /// which has one already.
  #[test]
  fn rotations_and_the_post_quantum_key() {
    let dir = scratch_dir("add_post_quantum_key_rotation");
    let (pair, path, classical) = classical_pair(&dir);

    let rotation = pair.begin_rotation().unwrap();
    assert!(rotation.candidate().private.carries_post_quantum_key());
    let err = pair.add_post_quantum_key().unwrap_err();
    assert!(!format!("{err:#}").is_empty());
    assert!(pair.load().private == classical.private);
    assert!(
      Pkcs8PrivateKey::from_file(PkiKind::Mutual, &path).unwrap()
        == classical.private
    );
    rotation.abort().unwrap();

    // After it, the key in use gets one.
    assert!(pair.add_post_quantum_key().unwrap());
    let upgraded = pair.load().clone();
    assert_eq!(upgraded.public, classical.public);

    // A committed rotation: the new key is hybrid, the retired one
    // is the upgraded one.
    let rotation = pair.begin_rotation().unwrap();
    let candidate = rotation.candidate().clone();
    rotation.commit().unwrap();
    assert!(pair.load().private == candidate.private);
    assert!(pair.load().private.carries_post_quantum_key());
    assert!(
      pair.retired().unwrap().unwrap().private == upgraded.private
    );
    assert!(!pair.add_post_quantum_key().unwrap());
    pair.finish_rotation().unwrap();

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// A key file whose ML-DSA-65 seed is in another layout than the
  /// one which is read is no key without an ML-DSA-65 key: nothing
  /// loads it, and it is never given a new seed in place of its
  /// own.
  #[test]
  fn a_seed_which_is_not_read_is_never_replaced() {
    let dir = scratch_dir("add_post_quantum_key_unread");

    // pkcs8 v2: the seed, then the public key.
    let v2 = |keys: &EncodedKeyPair, seed: &[u8; 32]| {
      let raw = keys.private.as_raw_bytes(PkiKind::Mutual).unwrap();
      let public = SpkiPublicKey::maybe_pem_to_raw_bytes(
        PkiKind::Mutual,
        keys.public.as_str(),
      )
      .unwrap();
      let fields = [
        attributes_field(&[&ml_dsa_attribute(18, seed)]),
        public_key_field(&public),
      ]
      .concat();
      crate::key::encode_pem(
        "PRIVATE KEY",
        &BASE64.encode(&pkcs8_der(PkiKind::Mutual, 1, &raw, &fields)),
      )
    };

    // At the start: no pair, so nothing to add a key to.
    let path = dir.join("v2.key");
    let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let pem = v2(&keys, &hybrid_seed());
    std::fs::write(&path, &pem).unwrap();
    let err = RotatableKeyPair::from_private_key_spec(
      PkiKind::Mutual,
      &format!("file:{}", path.display()),
    )
    .err()
    .unwrap();
    assert!(err.is::<UnreadKeyAttributes>(), "{err:#}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);

    // A key file which got its seed that way while the pair runs
    // on the X25519 key alone: left as it is, and so is the pair.
    let (pair, path, classical) = classical_pair(&dir);
    let pem = v2(&classical, &hybrid_seed());
    std::fs::write(&path, &pem).unwrap();
    let err = pair.add_post_quantum_key().unwrap_err();
    assert!(err.is::<UnreadKeyAttributes>(), "{err:#}");
    assert!(
      format!("{err:#}").contains(&format!("{path:?}")),
      "{err:#}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), pem);
    assert!(pair.load().private == classical.private);

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// Processes which share a key file from before 4.2 and add its
  /// ML-DSA-65 key at the same moment (here two pairs on the file,
  /// each with its own rotation guard and its own handle on the
  /// file, as two processes have) end up on one key, the one the
  /// file holds: one of them writes it, the other takes it over.
  /// Both where the key file is replaced, and where it is written
  /// in place.
  #[cfg(unix)]
  #[test]
  fn add_post_quantum_key_at_once_gives_one_key() {
    use std::{
      os::unix::fs::{MetadataExt as _, PermissionsExt as _},
      sync::{Arc, Barrier},
    };

    const ROUNDS: usize = 200;

    for in_place in [false, true] {
      let dir = scratch_dir("add_post_quantum_key_at_once");
      let path = dir.join("test.key");
      let spec = format!("file:{}", path.display());
      for round in 0..ROUNDS {
        let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
        let raw = keys.private.as_raw_bytes(PkiKind::Mutual).unwrap();
        Pkcs8PrivateKey::from_raw_bytes(PkiKind::Mutual, &raw)
          .unwrap()
          .write_pem_sync(&path)
          .unwrap();
        if in_place && round == 0 {
          // A hard linked key file in a directory only its owner
          // can write to is written in place, as a single file
          // mount is.
          std::fs::set_permissions(
            &dir,
            std::fs::Permissions::from_mode(0o700),
          )
          .unwrap();
          std::fs::hard_link(&path, dir.join("linked.key")).unwrap();
        }
        let inode = std::fs::metadata(&path).unwrap().ino();

        let barrier = Arc::new(Barrier::new(2));
        let processes = [(); 2].map(|()| {
          let pair = RotatableKeyPair::from_private_key_spec(
            PkiKind::Mutual,
            &spec,
          )
          .unwrap();
          assert!(!pair.load().private.carries_post_quantum_key());
          let barrier = barrier.clone();
          std::thread::spawn(move || {
            barrier.wait();
            let added = pair.add_post_quantum_key().unwrap();
            (added, pair.load().private.clone())
          })
        });
        let processes =
          processes.map(|process| process.join().unwrap());

        let on_disk =
          Pkcs8PrivateKey::from_file(PkiKind::Mutual, &path).unwrap();
        assert!(on_disk.carries_post_quantum_key());
        assert_eq!(
          on_disk.as_raw_bytes(PkiKind::Mutual).unwrap(),
          raw
        );
        for (_, private) in &processes {
          assert!(
            *private == on_disk,
            "round {round} (in place: {in_place}): a process runs on another key than the file holds"
          );
        }
        // One wrote the key, the other found it.
        assert_eq!(
          processes.iter().filter(|(added, _)| *added).count(),
          1,
          "round {round} (in place: {in_place})"
        );
        assert_eq!(
          std::fs::metadata(&path).unwrap().ino() == inode,
          in_place,
          "round {round}"
        );
      }
      std::fs::remove_dir_all(dir).unwrap();
    }
  }

  /// The lock on the key file is waited for. Whoever held it may
  /// have replaced the key file meanwhile, which leaves the lock on
  /// the file from before: the key at the path is taken over, and
  /// no second one is written.
  #[cfg(unix)]
  #[test]
  fn add_post_quantum_key_waits_for_the_lock_on_the_key_file() {
    use std::{
      os::unix::fs::MetadataExt as _,
      sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
      },
    };

    let dir = scratch_dir("add_post_quantum_key_lock");
    let (pair, path, classical) = classical_pair(&dir);
    let pair = Arc::new(pair);
    let inode = std::fs::metadata(&path).unwrap().ino();

    // Another process, in the middle of the same step.
    let locked = std::fs::File::open(&path).unwrap();
    locked.lock().unwrap();
    let returned = Arc::new(AtomicBool::new(false));
    let adding = std::thread::spawn({
      let (pair, returned) = (pair.clone(), returned.clone());
      move || {
        let added = pair.add_post_quantum_key();
        returned.store(true, Ordering::SeqCst);
        added
      }
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(!returned.load(Ordering::SeqCst));
    assert!(pair.load().private == classical.private);

    // It writes the key it made, which replaces the file, and lets
    // go of the lock.
    let upgraded = classical
      .private
      .with_post_quantum_key(PkiKind::Mutual)
      .unwrap();
    upgraded.write_pem_sync(&path).unwrap();
    assert_ne!(std::fs::metadata(&path).unwrap().ino(), inode);
    let written = std::fs::read(&path).unwrap();
    drop(locked);

    assert!(!adding.join().unwrap().unwrap());
    assert!(pair.load().private == upgraded);
    assert_eq!(std::fs::read(&path).unwrap(), written);

    std::fs::remove_dir_all(dir).unwrap();
  }

  /// A rotation file which holds the live X25519 key without the
  /// ML-DSA-65 key it was given since holds the live key: the keys
  /// compare, not their text.
  #[test]
  fn rotation_files_without_the_post_quantum_key_hold_the_live_key() {
    let dir = scratch_dir("add_post_quantum_key_rotation_files");
    let (pair, path, classical) = classical_pair(&dir);
    let next = dir.join("test.key.next");
    let old = dir.join("test.key.old");
    let old_holds_the_key = || {
      Pkcs8PrivateKey::from_file(PkiKind::Mutual, &old)
        .is_ok_and(|old| old == classical.private)
    };

    // `.next` holding the live key (a commit which switched to it
    // and did not get to remove the file): nothing to resume, also
    // once the live key has its ML-DSA-65 key.
    classical.private.write_pem_sync(&next).unwrap();
    assert!(!pair.rotation_pending());
    assert!(!pair.candidate_waiting());
    assert!(pair.add_post_quantum_key().unwrap());
    let upgraded = pair.load().clone();
    assert!(upgraded.private != classical.private);
    assert_eq!(upgraded.public, classical.public);
    assert!(!pair.rotation_pending());
    assert!(!pair.candidate_waiting());
    // The next rotation starts over.
    let rotation = pair.begin_rotation().unwrap();
    assert_ne!(rotation.candidate().public, classical.public);
    rotation.abort().unwrap();
    assert!(!next.exists());

    // `.old` holding the key in use (a commit which did not
    // switch) is no retired key. Finishing removes it while the
    // live file holds the key too.
    classical.private.write_pem_sync(&old).unwrap();
    assert!(pair.retired().unwrap().is_none());
    assert!(pair.rotation_pending());
    pair.finish_rotation().unwrap();
    assert!(!old.exists());
    assert!(!pair.rotation_pending());

    // And keeps it while the live file doesn't (a write which
    // failed midway): it is the only copy of the X25519 key on
    // disk then.
    classical.private.write_pem_sync(&old).unwrap();
    std::fs::write(&path, "-----BEGIN PRIVATE KEY-----\nMGEC")
      .unwrap();
    pair.finish_rotation().unwrap();
    assert!(old_holds_the_key());
    assert!(pair.retired().unwrap().is_none());
    assert!(pair.rotation_pending());
    // Nor does beginning a rotation remove it.
    drop(pair.begin_rotation().unwrap());
    assert!(old_holds_the_key());
    pair.begin_rotation().unwrap().abort().unwrap();
    // Until the live file holds the key in use again.
    upgraded.private.write_pem_sync(&path).unwrap();
    pair.finish_rotation().unwrap();
    assert!(!old.exists());
    assert!(!pair.rotation_pending());

    std::fs::remove_dir_all(dir).unwrap();
  }
}
