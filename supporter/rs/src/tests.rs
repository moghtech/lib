use std::{
  sync::{Arc, Mutex, OnceLock},
  thread::ThreadId,
};

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use tracing::Level;

use crate::{
  CborError, CborValue, NonceError, ParseError, Payload,
  PayloadError, RootKeyError, SupporterKey, Tier, VerifyError,
  api::SupporterKeySource, decode_cbor, decode_nonce, fixture,
  nonce_message, root_key_bytes, root_key_id,
};

fn key() -> SupporterKey {
  SupporterKey::parse(fixture::APP, fixture::KEY).unwrap()
}

fn parts() -> [&'static str; 3] {
  let mut parts = fixture::KEY.split('.');
  let parts = [
    parts.next().unwrap(),
    parts.next().unwrap(),
    parts.next().unwrap(),
  ];
  assert_eq!(fixture::KEY.split('.').count(), 3);
  parts
}

fn nonce() -> [u8; 32] {
  decode_nonce(fixture::NONCE).unwrap()
}

#[test]
fn fixture_parses_and_derives_the_instance_key() {
  let key = key();
  assert_eq!(key.app(), "komodo");
  assert_eq!(HEXLOWER.encode(key.payload()), fixture::PAYLOAD_HEX);
  assert_eq!(
    BASE64URL_NOPAD.encode(key.payload_sig()),
    fixture::PAYLOAD_SIG
  );
  assert_eq!(
    BASE64URL_NOPAD.encode(key.instance_public_key()),
    fixture::INSTANCE_PUBLIC_KEY
  );
}

#[test]
fn whitespace_anywhere_is_removed() {
  let text = fixture::KEY;
  let variants = [
    format!("  {text}\n"),
    text.replace('.', " .\n\t"),
    // Inside every part, every 20 characters.
    text
      .chars()
      .enumerate()
      .flat_map(|(i, c)| {
        if i % 20 == 0 {
          vec![' ', c, '\n']
        } else {
          vec![c]
        }
      })
      .collect::<String>(),
    // Unicode whitespace too (no-break space, line separator).
    text.replacen('.', "\u{a0}.\u{2028}", 1),
  ];
  for variant in variants {
    let parsed = SupporterKey::parse(fixture::APP, &variant)
      .unwrap_or_else(|e| panic!("{variant:?}: {e}"));
    assert_eq!(parsed.payload(), key().payload());
    assert_eq!(
      parsed.instance_public_key(),
      key().instance_public_key()
    );
  }
}

#[test]
fn malformed_keys_are_rejected() {
  let [p, sp, i1] = parts();
  let err =
    |key: &str| SupporterKey::parse(fixture::APP, key).unwrap_err();

  assert_eq!(err(""), ParseError::Empty);
  assert_eq!(err(" \n"), ParseError::Empty);
  assert_eq!(err(&format!("{p}.{sp}")), ParseError::Parts(2));
  // A fourth part is the post-quantum root signature.
  assert_eq!(
    err(&format!("{p}.{sp}.{i1}.{i1}")),
    ParseError::Length {
      part: "post-quantum root signature",
      expected: 3309,
      got: 32
    }
  );
  assert_eq!(
    err(&format!("{p}.{sp}.{i1}.")),
    ParseError::EmptyPart("post-quantum root signature")
  );
  assert!(matches!(
    err(&format!("{p}.{sp}.{i1}.=")),
    ParseError::Base64 {
      part: "post-quantum root signature",
      ..
    }
  ));
  assert_eq!(
    err(&format!("{p}.{sp}.{i1}.{i1}.{i1}")),
    ParseError::Parts(5)
  );
  assert_eq!(
    err("a.b").to_string(),
    "The key has 2 parts separated by `.`, expected 3, or 4 with a post-quantum signature"
  );
  assert_eq!(
    err(&format!("{p}..{i1}")),
    ParseError::EmptyPart("root signature")
  );
  assert_eq!(
    err(&format!(".{sp}.{i1}")),
    ParseError::EmptyPart("payload")
  );
  assert_eq!(
    err(&format!("{p}.{sp}.")),
    ParseError::EmptyPart("instance private key")
  );

  // Padding, and the characters of standard base64.
  for (key, part) in [
    (format!("{p}=.{sp}.{i1}"), "payload"),
    (format!("{p}.{sp}==.{i1}"), "root signature"),
    (format!("{p}.{sp}.{i1}="), "instance private key"),
    (format!("{}+{}.{sp}.{i1}", &p[..10], &p[11..]), "payload"),
    (
      format!("{p}.{}/{}.{i1}", &sp[..10], &sp[11..]),
      "root signature",
    ),
    (
      format!("{p}.{sp}.{}*{}", &i1[..10], &i1[11..]),
      "instance private key",
    ),
  ] {
    match err(&key) {
      ParseError::Base64 { part: got, .. } => {
        assert_eq!(got, part, "{key}")
      }
      other => panic!("{key}: {other:?}"),
    }
  }

  // Wrong lengths: 60 and 69 bytes of signature, 31 and 33 of seed.
  assert_eq!(
    err(&format!("{p}.{}.{i1}", &sp[..sp.len() - 6])),
    ParseError::Length {
      part: "root signature",
      expected: 64,
      got: 60
    }
  );
  assert_eq!(
    err(&format!("{p}.{sp}AAAAAA.{i1}")),
    ParseError::Length {
      part: "root signature",
      expected: 64,
      got: 69
    }
  );
  assert_eq!(
    err(&format!("{p}.{sp}.{}", BASE64URL_NOPAD.encode(&[1; 31]))),
    ParseError::Length {
      part: "instance private key",
      expected: 32,
      got: 31
    }
  );
  assert_eq!(
    err(&format!("{p}.{sp}.{}", BASE64URL_NOPAD.encode(&[1; 33]))),
    ParseError::Length {
      part: "instance private key",
      expected: 32,
      got: 33
    }
  );

  // A payload over 4 KiB.
  let long = BASE64URL_NOPAD.encode(&[0xa0; 4097]);
  assert_eq!(
    err(&format!("{long}.{sp}.{i1}")),
    ParseError::PayloadTooLong(4097)
  );
  // Exactly 4 KiB parses (the payload isn't decoded by `parse`).
  let max = BASE64URL_NOPAD.encode(&[0xa0; 4096]);
  SupporterKey::parse(fixture::APP, &format!("{max}.{sp}.{i1}"))
    .unwrap();

  // Errors never carry the key.
  for key in [format!("{p}=.{sp}.{i1}"), format!("{p}.{sp}")] {
    let text = format!("{:?} {}", err(&key), err(&key));
    assert!(!text.contains(&i1[..8]), "{text}");
    assert!(!text.contains(&p[..8]), "{text}");
  }
}

#[test]
fn responds_with_the_fixture_signature() {
  let response = key().respond(&nonce()).unwrap();
  assert_eq!(response, fixture::response());
  assert_eq!(response.nonce_sig, fixture::NONCE_SIG);
  // Deterministic.
  assert_eq!(key().respond(&nonce()).unwrap(), response);
  // Another nonce, another signature.
  assert_ne!(
    key().respond(&[2; 32]).unwrap().nonce_sig,
    response.nonce_sig
  );
  // The same key for another app signs another message.
  let cicada = SupporterKey::parse("cicada", fixture::KEY).unwrap();
  assert_ne!(
    cicada.respond(&nonce()).unwrap().nonce_sig,
    response.nonce_sig
  );
  assert_eq!(
    cicada.respond(&nonce()).unwrap().payload,
    response.payload
  );
}

#[test]
fn response_json_shape_is_pinned() {
  // The typescript package reads these names.
  let json = serde_json::to_value(fixture::response()).unwrap();
  assert_eq!(
    json,
    serde_json::json!({
      "payload": fixture::PAYLOAD,
      "payload_sig": fixture::PAYLOAD_SIG,
      "instance_public_key": fixture::INSTANCE_PUBLIC_KEY,
      "nonce_sig": fixture::NONCE_SIG,
    })
  );
}

#[test]
fn nonce_message_layout() {
  let message = nonce_message("komodo", &nonce(), key().payload());
  assert_eq!(message.len(), 19 + 32 + 32);
  assert_eq!(&message[..19], b"komodo-supporter-v1");
  assert_eq!(&message[19..51], &[1; 32]);
  assert_eq!(
    HEXLOWER.encode(&message[51..]),
    HEXLOWER.encode(&<sha2::Sha256 as sha2::Digest>::digest(
      key().payload()
    ))
  );
}

#[test]
fn nonce_must_be_32_bytes_base64url() {
  assert_eq!(nonce(), [1; 32]);
  assert_eq!(
    decode_nonce(&BASE64URL_NOPAD.encode(&[1; 31])),
    Err(NonceError::Length(31))
  );
  assert_eq!(
    decode_nonce(&BASE64URL_NOPAD.encode(&[1; 33])),
    Err(NonceError::Length(33))
  );
  assert_eq!(decode_nonce(""), Err(NonceError::Length(0)));
  for nonce in [
    format!("{}=", fixture::NONCE),
    fixture::NONCE.replacen('A', "+", 1),
    format!(" {}", fixture::NONCE),
    // Non canonical trailing bits.
    format!("{}B", &fixture::NONCE[..fixture::NONCE.len() - 1]),
  ] {
    assert!(
      matches!(decode_nonce(&nonce), Err(NonceError::Base64(_))),
      "{nonce:?}"
    );
  }
}

#[test]
fn payload_decodes() {
  let payload = key().decode_payload().unwrap();
  assert_eq!(
    payload,
    Payload {
      version: 1,
      root_key_id: HEXLOWER
        .decode(b"fe812c12f3ab4ce6")
        .unwrap()
        .try_into()
        .unwrap(),
      id: HEXLOWER
        .decode(b"0190a3c27b6a7cc2b1f04a5d9e3c8f21")
        .unwrap()
        .try_into()
        .unwrap(),
      app: "komodo".into(),
      name: fixture::NAME.into(),
      tier: fixture::TIER,
      since: fixture::SINCE.into(),
      covers: fixture::COVERS.into(),
    }
  );
  assert_eq!(payload.id_string(), fixture::ID);
  assert_eq!(payload.root_key_id_hex(), fixture::ROOT_KEY_ID);
  assert_eq!(Tier::Organization.to_string(), "organization");
  assert_eq!("sponsor".parse::<Tier>(), Ok(Tier::Sponsor));
  assert_eq!("Sponsor".parse::<Tier>(), Err(PayloadError::Tier));
}

/// The fixture payload with `field` replaced by `value` (diagnostic
/// notation is not available, so the map is rebuilt by hand).
fn payload_with(field: &str, value: &[u8]) -> Vec<u8> {
  let fields: [(&str, &[u8]); 8] = [
    ("v", &[0x01]),
    ("k", &[0x48, 0xfe, 0x81, 0x2c, 0x12, 0xf3, 0xab, 0x4c, 0xe6]),
    (
      "i",
      &[
        0x50, 0x01, 0x90, 0xa3, 0xc2, 0x7b, 0x6a, 0x7c, 0xc2, 0xb1,
        0xf0, 0x4a, 0x5d, 0x9e, 0x3c, 0x8f, 0x21,
      ],
    ),
    ("a", b"\x66komodo"),
    ("n", b"\x69Acme Corp"),
    ("t", b"\x6corganization"),
    ("s", b"\x6a2025-01-15"),
    ("c", b"\x6a2027-09-30"),
  ];
  let mut out = vec![0xa8];
  for (name, encoded) in fields {
    out.push(0x61);
    out.push(name.as_bytes()[0]);
    out.extend_from_slice(if name == field {
      value
    } else {
      encoded
    });
  }
  out
}

#[test]
fn payload_fields_are_checked() {
  // The rebuilt payload is the fixture.
  assert_eq!(
    HEXLOWER.encode(&payload_with("", &[])),
    fixture::PAYLOAD_HEX
  );
  let err = |field, value: &[u8]| {
    Payload::decode(&payload_with(field, value)).unwrap_err()
  };
  assert_eq!(
    err("v", &[0x61, 0x31]),
    PayloadError::Type("v", "an unsigned integer")
  );
  assert_eq!(
    err("v", &[0x20]),
    PayloadError::Type("v", "an unsigned integer")
  );
  assert_eq!(
    err("k", &[0x47, 1, 2, 3, 4, 5, 6, 7]),
    PayloadError::Length {
      field: "k",
      expected: 8,
      got: 7
    }
  );
  assert_eq!(
    err("k", &[0x68, b'f', b'e', b'8', b'1', b'2', b'c', b'1', b'2']),
    PayloadError::Type("k", "a byte string")
  );
  assert_eq!(
    err("i", &[0x40]),
    PayloadError::Length {
      field: "i",
      expected: 16,
      got: 0
    }
  );
  assert_eq!(err("a", &[0x01]), PayloadError::Type("a", "text"));
  assert_eq!(err("t", b"\x66patron"), PayloadError::Tier);
  assert_eq!(err("c", b"\x6a2027/09/30"), PayloadError::Date("c"));
  assert_eq!(err("c", b"\x692027-9-30"), PayloadError::Date("c"));
  assert_eq!(err("s", b"\x6a2025-01-1x"), PayloadError::Date("s"));
  // All digits in their places, but one too few or too many: the
  // dates compare as strings, so the length counts.
  assert_eq!(err("c", b"\x692027-09-3"), PayloadError::Date("c"));
  assert_eq!(err("c", b"\x6b2027-09-300"), PayloadError::Date("c"));
  assert_eq!(err("n", &[0xf6]), PayloadError::Type("n", "text"));
  // A missing field: 7 pairs.
  let mut short = payload_with("", &[]);
  short[0] = 0xa7;
  short.truncate(short.len() - 13);
  assert_eq!(
    Payload::decode(&short),
    Err(PayloadError::Missing("c"))
  );
  // Unknown fields are ignored, whatever their type.
  let mut extended = payload_with("", &[]);
  extended[0] = 0xaa;
  extended
    .extend_from_slice(&[0x61, b'x', 0x82, 0x01, 0xa1, 0x01, 0xf5]);
  extended.extend_from_slice(&[0x01, 0x40]);
  assert_eq!(Payload::decode(&extended), key().decode_payload());
  // Not a map.
  assert_eq!(Payload::decode(&[0x80]), Err(PayloadError::NotAMap));
  assert_eq!(
    Payload::decode(&[0xa0]),
    Err(PayloadError::Missing("v"))
  );
  assert_eq!(
    Payload::decode(&vec![0; 4097]),
    Err(PayloadError::TooLong(4097))
  );
  assert!(matches!(Payload::decode(&[]), Err(PayloadError::Cbor(_))));
}

#[test]
fn verifies_under_the_fixture_root() {
  let key = key();
  let payload = key.verify(&[fixture::ROOT]).unwrap();
  assert_eq!(payload.name, fixture::NAME);
  // Several roots, this one among them, next to another key (the
  // example key of RFC 8410).
  let other =
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
  for roots in [[other, fixture::ROOT], [fixture::ROOT, other]] {
    assert_eq!(key.verify(&roots).unwrap().name, fixture::NAME);
  }
  // The list is read as a whole: an entry which is no key at all
  // fails every key, wherever it stands, and is named by its
  // position.
  for (roots, position) in [
    (["not a key", fixture::ROOT, other], 1),
    ([other, "not a key", fixture::ROOT], 2),
    ([other, fixture::ROOT, "not a key"], 3),
  ] {
    assert_eq!(
      key.verify(&roots),
      Err(VerifyError::RootKey {
        position,
        error: RootKeyError::Base64
      })
    );
  }
  assert_eq!(
    key.verify(&[fixture::ROOT, ""]).unwrap_err().to_string(),
    "The root key at position 2 of this build is not valid | The root key is not the SPKI DER of an Ed25519 key"
  );

  // The root is found by the id derived from its key: without it,
  // no other key stands in.
  assert_eq!(
    key.verify(&[]),
    Err(VerifyError::UnknownRoot(fixture::ROOT_KEY_ID.into()))
  );
  assert_eq!(
    key.verify(&[other]),
    Err(VerifyError::UnknownRoot(fixture::ROOT_KEY_ID.into()))
  );
  // An entry copied wrong is another key, or none: here a point of
  // small order.
  assert_eq!(
    key.verify(&[
      "MCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ]),
    Err(VerifyError::RootKey {
      position: 1,
      error: RootKeyError::Invalid
    })
  );

  let cicada = SupporterKey::parse("cicada", fixture::KEY).unwrap();
  assert_eq!(
    cicada.verify(&[fixture::ROOT]),
    Err(VerifyError::OtherApp {
      key_app: "komodo".into(),
      app: "cicada".into()
    })
  );
}

#[test]
fn tampering_fails_the_root_signature() {
  let [p, sp, i1] = parts();
  // A byte of the payload: the `A` of `Acme Corp`.
  let mut payload = BASE64URL_NOPAD.decode(p.as_bytes()).unwrap();
  let at = payload.windows(4).position(|w| w == b"Acme").unwrap();
  payload[at] = b'B';
  let tampered =
    format!("{}.{sp}.{i1}", BASE64URL_NOPAD.encode(&payload));
  let tampered =
    SupporterKey::parse(fixture::APP, &tampered).unwrap();
  assert_eq!(tampered.decode_payload().unwrap().name, "Bcme Corp");
  assert_eq!(
    tampered.verify(&[fixture::ROOT]),
    Err(VerifyError::Signature)
  );

  // Another instance key with the same payload and root signature.
  let other =
    format!("{p}.{sp}.{}", BASE64URL_NOPAD.encode(&[7; 32]));
  let other = SupporterKey::parse(fixture::APP, &other).unwrap();
  assert_ne!(
    other.instance_public_key(),
    key().instance_public_key()
  );
  assert_eq!(
    other.verify(&[fixture::ROOT]),
    Err(VerifyError::Signature)
  );

  // A bit of the signature.
  let mut sig = BASE64URL_NOPAD.decode(sp.as_bytes()).unwrap();
  sig[0] ^= 1;
  let bad_sig = format!("{p}.{}.{i1}", BASE64URL_NOPAD.encode(&sig));
  let bad_sig = SupporterKey::parse(fixture::APP, &bad_sig).unwrap();
  assert_eq!(
    bad_sig.verify(&[fixture::ROOT]),
    Err(VerifyError::Signature)
  );
}

#[test]
fn test_keys_are_minted_under_the_test_root() {
  // For another app, name and tier than the fixture key has.
  let key = fixture::mint("cicada", "Ada Lovelace", Tier::Individual);
  let parsed = SupporterKey::parse("cicada", &key).unwrap();
  let payload = parsed.verify(&[fixture::ROOT]).unwrap();
  assert_eq!(payload.app, "cicada");
  assert_eq!(payload.name, "Ada Lovelace");
  assert_eq!(payload.tier, Tier::Individual);
  assert_eq!(payload.since, fixture::SINCE);
  assert_eq!(payload.covers, fixture::COVERS);
  assert_eq!(payload.root_key_id_hex(), fixture::ROOT_KEY_ID);
  // Under the test root alone, and for its app alone.
  assert_eq!(
    parsed.verify(&[]),
    Err(VerifyError::UnknownRoot(fixture::ROOT_KEY_ID.into()))
  );
  assert!(matches!(
    SupporterKey::parse("komodo", &key)
      .unwrap()
      .verify(&[fixture::ROOT]),
    Err(VerifyError::OtherApp { .. })
  ));
  // The same input mints the same key, another input another one.
  assert_eq!(
    key,
    fixture::mint("cicada", "Ada Lovelace", Tier::Individual)
  );
  let other =
    fixture::mint("cicada", "Ada Lovelace", Tier::Organization);
  assert_ne!(key, other);
  let other = SupporterKey::parse("cicada", &other)
    .unwrap()
    .verify(&[fixture::ROOT])
    .unwrap();
  assert_ne!(other.id, payload.id);
  // Long names too: a text of 24 bytes and more.
  let long = "International Business Machines of Northern Europe";
  let key = fixture::mint("komodo", long, Tier::Sponsor);
  let payload = SupporterKey::parse("komodo", &key)
    .unwrap()
    .verify(&[fixture::ROOT])
    .unwrap();
  assert_eq!(payload.name, long);
  // It answers a nonce like any key.
  let nonce = decode_nonce(fixture::NONCE).unwrap();
  let answer = SupporterKey::parse("komodo", &key)
    .unwrap()
    .respond(&nonce)
    .unwrap();
  assert_eq!(answer.nonce_sig.len(), 86);
}

#[test]
fn an_apps_root_keys_are_checked() {
  use crate::{RootKeysError, check_root_keys};

  // No root keys yet: no key verifies, which is fine.
  assert_eq!(check_root_keys(&[]), Ok(Vec::new()));
  // Another key than the fixture's test root (whose seed is 32
  // bytes of 0x07): 32 bytes of 0x09 as the seed.
  let other = {
    use ed25519_dalek::SigningKey;
    let raw =
      SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
    let mut der = vec![
      0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03,
      0x21, 0x00,
    ];
    der.extend_from_slice(&raw);
    data_encoding::BASE64.encode(&der)
  };
  let other_id = root_key_id(&other).unwrap();
  // Their ids, in order: to compare with what the platform published.
  let rfc =
    "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
  assert_eq!(
    check_root_keys(&[&other, rfc]),
    Ok(vec![other_id.clone(), root_key_id(rfc).unwrap()])
  );
  // The test root of the fixture is public.
  assert_eq!(
    check_root_keys(&[&other, fixture::ROOT]),
    Err(RootKeysError::Fixture(fixture::ROOT_KEY_ID.into()))
  );
  // Not a key at all: named by its position.
  assert_eq!(
    check_root_keys(&[&other, "MCowBQYDK2VwAyEA"]),
    Err(RootKeysError::Key {
      position: 2,
      error: RootKeyError::Spki,
    })
  );
  // Listed twice, also when written another way.
  assert_eq!(
    check_root_keys(&[&other, &format!(" {other}\n")]),
    Err(RootKeysError::Duplicate(other_id))
  );
}

#[test]
fn root_key_ids_are_derived_from_the_raw_key() {
  assert_eq!(
    root_key_id(fixture::ROOT).unwrap(),
    fixture::ROOT_KEY_ID
  );
  assert_eq!(
    root_key_id(&format!(" {}\n", fixture::ROOT)).unwrap(),
    fixture::ROOT_KEY_ID
  );
  assert_eq!(root_key_bytes(fixture::ROOT).unwrap().len(), 32);
  assert_eq!(root_key_id("not base64!"), Err(RootKeyError::Base64));
  // An X25519 key.
  assert_eq!(
    root_key_id(
      "MCowBQYDK2VuAyEA6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw="
    ),
    Err(RootKeyError::Spki)
  );
  // The identity point: low order.
  assert_eq!(
    root_key_id(
      "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    ),
    Err(RootKeyError::Invalid)
  );
}

#[test]
fn debug_is_redacted() {
  let [_, _, i1] = parts();
  let seed = BASE64URL_NOPAD.decode(i1.as_bytes()).unwrap();
  let debug = format!("{:?}", key());
  assert!(debug.contains(fixture::INSTANCE_PUBLIC_KEY), "{debug}");
  assert!(!debug.contains(i1), "{debug}");
  assert!(!debug.contains(&HEXLOWER.encode(&seed)), "{debug}");
  assert!(!debug.contains(&format!("{seed:?}")), "{debug}");
}

#[test]
fn set_supporter_key_debug_leaves_the_key_out() {
  let request = crate::api::SetSupporterKey {
    key: fixture::KEY.into(),
  };
  let [payload, _, i1] = parts();
  for debug in [format!("{request:?}"), format!("{request:#?}")] {
    assert!(!debug.contains(i1), "{debug}");
    assert!(!debug.contains(payload), "{debug}");
  }
  assert_eq!(format!("{request:?}"), "SetSupporterKey { .. }");
  // Also as the request the server resolves.
  #[cfg(feature = "server")]
  {
    let request =
      crate::server::SupporterWriteRequest::SetSupporterKey(request);
    let debug = format!("{request:?}");
    assert!(!debug.contains(i1), "{debug}");
    assert_eq!(debug, "SetSupporterKey(SetSupporterKey { .. })");
  }
}

#[test]
fn load_ignores_what_does_not_parse() {
  assert!(SupporterKey::load(fixture::APP, "", &[]).is_none());
  assert!(SupporterKey::load(fixture::APP, " \n", &[]).is_none());
  assert!(SupporterKey::load(fixture::APP, "garbage", &[]).is_none());
  // Kept even when it does not verify (no root here): it stays in
  // use, and the server, which verifies it, doesn't serve it.
  let key =
    SupporterKey::load(fixture::APP, fixture::KEY, &[]).unwrap();
  assert!(key.verify(&[]).is_err());
  assert_eq!(key.respond(&nonce()).unwrap(), fixture::response());
  let key =
    SupporterKey::load(fixture::APP, fixture::KEY, &[fixture::ROOT])
      .unwrap();
  assert_eq!(key.respond(&nonce()).unwrap(), fixture::response());
}

/// The startup lines used to call every key "configured", the stored
/// one too: Komodo and Cicada have no config key (the key is set in
/// the UI alone), so the operator was sent to look for one which is
/// not there.
#[test]
fn load_names_where_the_key_comes_from() {
  let [p, _, i1] = parts();
  // The secret part is there, the root signature is not.
  let unparsed = format!("{p}..{i1}");
  let stored = |key: &str, roots: &[&str]| {
    logged_by(|| {
      SupporterKey::load_from(
        fixture::APP,
        key,
        roots,
        SupporterKeySource::Stored,
      )
    })
  };

  let (key, logged) = stored(&unparsed, &[fixture::ROOT]);
  assert!(key.is_none());
  let [(level, message)] = &logged[..] else {
    panic!("{logged:?}");
  };
  assert_eq!(*level, Level::WARN);
  assert!(
    message.starts_with(
      "Ignoring the stored supporter key, which could not be parsed | "
    ),
    "{message}"
  );
  assert!(!message.contains("configured"), "{message}");
  assert!(!message.contains(i1), "{message}");

  let (key, logged) = stored(fixture::KEY, &[fixture::ROOT]);
  assert!(key.is_some());
  assert_eq!(
    logged,
    [(
      Level::INFO,
      "Supporter key stored for Acme Corp (organization), covers releases up to 2027-09-30".to_string()
    )]
  );
  let (key, logged) =
    stored(fixture::HYBRID_KEY, &[fixture::HYBRID_ROOT]);
  assert!(key.is_some());
  assert_eq!(
    logged,
    [(
      Level::INFO,
      "Supporter key stored for Acme Corp (organization), covers releases up to 2027-09-30, post-quantum signature verified".to_string()
    )]
  );
  // Kept, as it does not verify (no root here), and not served.
  let (key, logged) = stored(fixture::KEY, &[]);
  assert!(key.is_some());
  let [(level, message)] = &logged[..] else {
    panic!("{logged:?}");
  };
  assert_eq!(*level, Level::WARN);
  assert!(
    message.starts_with(
      "Supporter key stored, but it is not served and the badge will not show | "
    ),
    "{message}"
  );

  // The config's key is the configured one, through the public load.
  let (key, logged) = logged_by(|| {
    SupporterKey::load(fixture::APP, &unparsed, &[fixture::ROOT])
  });
  assert!(key.is_none());
  let [(level, message)] = &logged[..] else {
    panic!("{logged:?}");
  };
  assert_eq!(*level, Level::WARN);
  assert!(
    message.starts_with(
      "Ignoring the configured supporter key, which could not be parsed | "
    ),
    "{message}"
  );
  assert!(!message.contains(i1), "{message}");
  let (key, logged) = logged_by(|| {
    SupporterKey::load(fixture::APP, fixture::KEY, &[fixture::ROOT])
  });
  assert!(key.is_some());
  assert_eq!(
    logged,
    [(
      Level::INFO,
      "Supporter key configured for Acme Corp (organization), covers releases up to 2027-09-30".to_string()
    )]
  );

  // Nothing loads from no source, and nothing is logged.
  let (key, logged) = logged_by(|| {
    SupporterKey::load_from(
      fixture::APP,
      fixture::KEY,
      &[fixture::ROOT],
      SupporterKeySource::None,
    )
  });
  assert!(key.is_none());
  assert_eq!(logged, []);
}

/// Runs `f`, returning the events this thread logged meanwhile, by
/// level and message.
///
/// The subscriber is the global default, set by the first call. A
/// scoped one would miss events: a callsite which another test
/// registers first, while the scoped one is set, asks only the other
/// test's subscriber (none) whether it is on, and stays off.
fn logged_by<T>(f: impl FnOnce() -> T) -> (T, Vec<(Level, String)>) {
  static LOGGED: OnceLock<Logged> = OnceLock::new();
  let logged = LOGGED.get_or_init(|| {
    let logged = Logged::default();
    tracing::subscriber::set_global_default(logged.clone())
      .expect("no other global subscriber in the tests");
    // Callsites registered while it was being set asked no one.
    tracing::callsite::rebuild_interest_cache();
    logged
  });
  let thread = std::thread::current().id();
  // The tests share the subscriber, and run on a thread each, or one
  // after another on the same thread: only what follows is this run's.
  let start = logged.0.lock().unwrap().len();
  let out = f();
  let events = logged.0.lock().unwrap()[start..]
    .iter()
    .filter(|(by, ..)| *by == thread)
    .map(|(_, level, message)| (*level, message.clone()))
    .collect();
  (out, events)
}

/// Every event logged in the tests: the thread which logged it, its
/// level and its message.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<(ThreadId, Level, String)>>>);

impl tracing::Subscriber for Logged {
  fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
    true
  }
  fn new_span(
    &self,
    _: &tracing::span::Attributes<'_>,
  ) -> tracing::span::Id {
    tracing::span::Id::from_u64(1)
  }
  fn record(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Record<'_>,
  ) {
  }
  fn record_follows_from(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Id,
  ) {
  }
  fn event(&self, event: &tracing::Event<'_>) {
    struct Message(String);
    impl tracing::field::Visit for Message {
      fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
      ) {
        if field.name() == "message" {
          self.0 = format!("{value:?}");
        }
      }
    }
    let mut message = Message(String::new());
    event.record(&mut message);
    self.0.lock().unwrap().push((
      std::thread::current().id(),
      *event.metadata().level(),
      message.0,
    ));
  }
  fn enter(&self, _: &tracing::span::Id) {}
  fn exit(&self, _: &tracing::span::Id) {}
}

#[test]
fn cbor_decodes_the_subset() {
  let payload =
    HEXLOWER.decode(fixture::PAYLOAD_HEX.as_bytes()).unwrap();
  let CborValue::Map(pairs) = decode_cbor(&payload).unwrap() else {
    panic!()
  };
  assert_eq!(pairs.len(), 8);
  assert_eq!(
    pairs[0],
    (CborValue::Text("v".into()), CborValue::Unsigned(1))
  );
  assert_eq!(
    pairs[4],
    (
      CborValue::Text("n".into()),
      CborValue::Text("Acme Corp".into())
    )
  );

  let ok = |bytes: &[u8]| decode_cbor(bytes).unwrap();
  assert_eq!(ok(&[0x17]), CborValue::Unsigned(23));
  assert_eq!(ok(&[0x18, 0x18]), CborValue::Unsigned(24));
  assert_eq!(ok(&[0x19, 0x01, 0x00]), CborValue::Unsigned(256));
  assert_eq!(ok(&[0x1a, 0, 1, 0, 0]), CborValue::Unsigned(65536));
  assert_eq!(
    ok(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]),
    CborValue::Unsigned(1 << 32)
  );
  assert_eq!(ok(&[0x20]), CborValue::Negative(0));
  assert_eq!(ok(&[0x38, 0x63]), CborValue::Negative(99));
  assert_eq!(ok(&[0x42, 1, 2]), CborValue::Bytes(vec![1, 2]));
  assert_eq!(ok(&[0x60]), CborValue::Text(String::new()));
  assert_eq!(
    ok(&[0x63, 0xe2, 0x82, 0xac]),
    CborValue::Text("€".into())
  );
  assert_eq!(
    ok(&[0x82, 0x01, 0xf6]),
    CborValue::Array(vec![CborValue::Unsigned(1), CborValue::Null])
  );
  assert_eq!(
    ok(&[0xa2, 0x01, 0xf4, 0x61, 0x61, 0xf5]),
    CborValue::Map(vec![
      (CborValue::Unsigned(1), CborValue::Bool(false)),
      (CborValue::Text("a".into()), CborValue::Bool(true)),
    ])
  );
  assert_eq!(ok(&[0xa0]), CborValue::Map(vec![]));
  // Text keys only in `get`.
  assert_eq!(
    ok(&[0xa1, 0x61, 0x61, 0x02]).get("a"),
    Some(&CborValue::Unsigned(2))
  );
  assert_eq!(ok(&[0xa1, 0x01, 0x02]).get("1"), None);
  assert_eq!(ok(&[0x01]).get("a"), None);
}

#[test]
fn cbor_rejects_the_rest() {
  let err = |bytes: &[u8]| decode_cbor(bytes).unwrap_err();
  assert_eq!(err(&[]), CborError::UnexpectedEnd(0));
  assert_eq!(err(&[0x18]), CborError::UnexpectedEnd(1));
  assert_eq!(err(&[0x42, 1]), CborError::UnexpectedEnd(1));
  // Two items can't fit in one byte: refused before the first is read.
  assert_eq!(err(&[0x82, 1]), CborError::UnexpectedEnd(1));
  assert_eq!(err(&[0xa1, 1]), CborError::UnexpectedEnd(2));
  assert_eq!(
    err(&[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    CborError::UnexpectedEnd(9)
  );
  assert_eq!(err(&[0x9f, 0x01, 0xff]), CborError::Indefinite(0));
  assert_eq!(
    err(&[0x5f, 0x41, 0x01, 0xff]),
    CborError::Indefinite(0)
  );
  assert_eq!(err(&[0xbf, 0xff]), CborError::Indefinite(0));
  assert_eq!(err(&[0x81, 0xff]), CborError::Indefinite(1));
  assert_eq!(err(&[0xc0, 0x61, 0x61]), CborError::Tag(0));
  assert_eq!(err(&[0xd8, 0x18, 0x01]), CborError::Tag(0));
  assert_eq!(err(&[0xf9, 0x3c, 0x00]), CborError::Float(0));
  assert_eq!(err(&[0xfa, 0, 0, 0, 0]), CborError::Float(0));
  assert_eq!(
    err(&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0]),
    CborError::Float(0)
  );
  // `undefined`, a one byte simple value, reserved additional info.
  assert_eq!(
    err(&[0xf7]),
    CborError::Unsupported {
      major: 7,
      info: 23,
      at: 0
    }
  );
  assert_eq!(
    err(&[0xf8, 0x20]),
    CborError::Unsupported {
      major: 7,
      info: 24,
      at: 0
    }
  );
  assert_eq!(
    err(&[0x1c]),
    CborError::Unsupported {
      major: 0,
      info: 28,
      at: 0
    }
  );
  assert_eq!(err(&[0x61, 0xff]), CborError::Utf8(0));
  assert_eq!(
    err(&[0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),
    CborError::DuplicateKey(4)
  );
  assert_eq!(
    err(&[0xa2, 0x01, 0x01, 0x01, 0x02]),
    CborError::DuplicateKey(3)
  );
  // Keys which are neither text nor an integer: a byte string, an
  // array, a map, null, a boolean.
  for key in [&[0x41, 0x01][..], &[0x80], &[0xa0], &[0xf6], &[0xf5]] {
    let mut map = vec![0xa1];
    map.extend_from_slice(key);
    map.push(0x01);
    assert_eq!(err(&map), CborError::MapKey(1), "{map:02x?}");
  }
  assert_eq!(
    err(&[0xa2, 0x01, 0x01, 0x41, 0x02, 0x01]),
    CborError::MapKey(3)
  );
  assert_eq!(
    err(&[0x01, 0x02]),
    CborError::TrailingBytes { count: 1, at: 1 }
  );
  assert_eq!(
    err(&[0xa0, 0x00, 0x00]),
    CborError::TrailingBytes { count: 2, at: 1 }
  );
  // 16 nested arrays decode, 17 don't.
  let mut nested = vec![0x81; 15];
  nested.push(0x80);
  decode_cbor(&nested).unwrap();
  nested.insert(0, 0x81);
  assert_eq!(err(&nested), CborError::TooDeep(16));
  let mut maps = vec![0xa1, 0x01];
  for _ in 0..15 {
    maps.extend_from_slice(&[0xa1, 0x01]);
  }
  maps.push(0xa0);
  assert_eq!(err(&maps), CborError::TooDeep(32));
  // Errors never echo the input.
  assert!(!format!("{}", err(&[0x61, 0xff])).contains("ff"));
}

#[test]
fn compact_key_strips_whitespace() {
  assert_eq!(
    *crate::compact_key(" a b\nc\t\u{a0}d "),
    "abcd".to_string()
  );
  assert_eq!(*crate::compact_key(""), String::new());
}

#[test]
fn api_json_shapes_are_pinned() {
  use crate::api::*;
  // The typescript package reads these.
  let info = SupporterKeyInfo {
    source: SupporterKeySource::Stored,
    config_key: true,
    supporter: Some(key().decode_payload().unwrap().into()),
    problem: None,
  };
  assert_eq!(
    serde_json::to_value(&info).unwrap(),
    serde_json::json!({
      "source": "Stored",
      "config_key": true,
      "supporter": {
        "version": 1,
        "root_key_id": fixture::ROOT_KEY_ID,
        "id": fixture::ID,
        "app": "komodo",
        "name": fixture::NAME,
        "tier": "organization",
        "since": fixture::SINCE,
        "covers": fixture::COVERS,
      },
      "problem": null,
    })
  );
  assert_eq!(
    serde_json::to_string(&SupporterKeySource::None).unwrap(),
    "\"None\""
  );
  assert_eq!(
    serde_json::to_string(&SetSupporterKey { key: "k".into() })
      .unwrap(),
    r#"{"key":"k"}"#
  );
  assert_eq!(
    serde_json::from_str::<Tier>("\"sponsor\"").unwrap(),
    Tier::Sponsor
  );
  assert!(serde_json::from_str::<Tier>("\"Sponsor\"").is_err());
}

#[test]
fn branding_icons_are_checked() {
  use crate::{
    BrandingError, MAX_ICON_BYTES, MAX_ICON_URL_LENGTH, check_icon,
  };
  use data_encoding::BASE64;

  for icon in [
    "https://example.com/logo.png",
    "http://10.0.0.5:9120/logo.svg?v=2#x",
    "https://example.com",
    "/icons/acme.png",
    "/logo",
    "data:image/png;base64,AQID",
    "data:image/svg+xml;base64,PHN2Zy8+",
    "data:image/jpeg;base64,AQ==",
    "data:image/webp;base64,AQI=",
    "data:image/gif;base64,AQID",
  ] {
    assert_eq!(check_icon(icon), Ok(()), "{icon}");
  }
  for icon in [
    "",
    "logo.png",
    "./logo.png",
    "//evil.example/logo.png",
    "/\\evil.example/logo.png",
    "javascript:alert(1)",
    "ftp://example.com/logo.png",
    "HTTPS://example.com/logo.png",
    "https://",
    "https:///logo.png",
    "https://example.com/a logo.png",
    "https://example.com/logo.png\n",
    "/icons/\u{7}.png",
    "data:image/png,AQID",
    "data:text/html;base64,AQID",
    "data:;base64,AQID",
  ] {
    let got = check_icon(icon);
    assert!(
      matches!(
        got,
        Err(BrandingError::IconForm | BrandingError::IconMediaType)
      ),
      "{icon:?}: {got:?}"
    );
  }
  assert_eq!(
    check_icon("data:text/html;base64,AQID"),
    Err(BrandingError::IconMediaType)
  );
  assert_eq!(
    check_icon("data:image/png;base64,AQI"),
    Err(BrandingError::IconEncoding)
  );
  assert_eq!(
    check_icon("data:image/png;base64,A-_D"),
    Err(BrandingError::IconEncoding)
  );
  assert_eq!(
    check_icon("data:image/png;base64,"),
    Err(BrandingError::IconEmpty)
  );
  // The image itself is bounded, not its base64.
  let most = BASE64.encode(&vec![7u8; MAX_ICON_BYTES]);
  assert_eq!(
    check_icon(&format!("data:image/png;base64,{most}")),
    Ok(())
  );
  let over = BASE64.encode(&vec![7u8; MAX_ICON_BYTES + 1]);
  assert_eq!(
    check_icon(&format!("data:image/png;base64,{over}")),
    Err(BrandingError::IconBytes(MAX_ICON_BYTES + 1))
  );
  let far_over = "A".repeat(4 * MAX_ICON_BYTES);
  assert!(matches!(
    check_icon(&format!("data:image/png;base64,{far_over}")),
    Err(BrandingError::IconBytes(_))
  ));
  let long = format!(
    "https://example.com/{}",
    "a".repeat(MAX_ICON_URL_LENGTH)
  );
  assert_eq!(
    check_icon(&long),
    Err(BrandingError::IconUrlLength(long.len()))
  );
  // Errors never echo the icon.
  let text =
    check_icon("javascript:alert(1)").unwrap_err().to_string();
  assert!(!text.contains("alert"), "{text}");
}

#[test]
fn branding_is_validated_and_normalized() {
  use crate::{
    BrandingError, MAX_ICON_HEIGHT, MAX_ICON_WIDTH, MIN_ICON_SIZE,
    SupporterBranding,
  };

  assert!(SupporterBranding::default().is_default());
  assert_eq!(
    SupporterBranding::default().validated(),
    Ok(SupporterBranding::default())
  );
  // The icon trimmed, an empty one as none.
  let branding = SupporterBranding {
    icon: Some(" /icons/acme.png\n".into()),
    icon_width: Some(120),
    icon_height: Some(32),
    link: Some(" https://acme.example/about\n".into()),
    replace_home: true,
    hide_name: true,
    uppercase_name: true,
  };
  let valid = branding.clone().validated().unwrap();
  assert_eq!(valid.icon.as_deref(), Some("/icons/acme.png"));
  // So is the link.
  assert_eq!(
    valid.link.as_deref(),
    Some("https://acme.example/about")
  );
  let blank_link = SupporterBranding {
    link: Some("  ".into()),
    ..Default::default()
  };
  assert!(blank_link.validated().unwrap().is_default());
  assert!(
    !SupporterBranding {
      link: Some("https://acme.example".into()),
      ..Default::default()
    }
    .is_default()
  );
  assert_eq!(
    SupporterBranding {
      link: Some("javascript:alert(1)".into()),
      ..Default::default()
    }
    .validated(),
    Err(BrandingError::LinkForm)
  );
  assert_eq!(
    (valid.icon_width, valid.icon_height),
    (Some(120), Some(32))
  );
  assert!(valid.replace_home && !valid.is_default());
  // The name is hidden with an icon, which stands for it.
  assert!(valid.hide_name);
  // In capitals, with or without an icon.
  assert!(valid.uppercase_name);
  let capitals = SupporterBranding {
    uppercase_name: true,
    ..Default::default()
  };
  assert_eq!(capitals.clone().validated(), Ok(capitals.clone()));
  assert!(!capitals.is_default());
  // Never without one: nothing would name the supporter.
  for icon in [None, Some(String::new()), Some("  ".into())] {
    let without = SupporterBranding {
      icon,
      hide_name: true,
      ..Default::default()
    }
    .validated()
    .unwrap();
    assert!(!without.hide_name);
    assert!(without.is_default());
  }
  assert!(
    !SupporterBranding {
      hide_name: true,
      ..Default::default()
    }
    .is_default()
  );
  assert_eq!(valid.icon_kind(), "url");
  let blank = SupporterBranding {
    icon: Some("  ".into()),
    ..Default::default()
  };
  assert!(blank.validated().unwrap().is_default());
  let uploaded = SupporterBranding {
    icon: Some("data:image/png;base64,AQID".into()),
    ..Default::default()
  };
  assert_eq!(uploaded.icon_kind(), "uploaded");
  assert_eq!(SupporterBranding::default().icon_kind(), "none");

  assert_eq!(
    SupporterBranding {
      icon: Some("logo.png".into()),
      ..Default::default()
    }
    .validated(),
    Err(BrandingError::IconForm)
  );
  // The size, in both directions.
  for (width, height, ok) in [
    (Some(MIN_ICON_SIZE), Some(MIN_ICON_SIZE), true),
    (Some(MAX_ICON_WIDTH), Some(MAX_ICON_HEIGHT), true),
    (None, Some(40), true),
    (Some(MIN_ICON_SIZE - 1), None, false),
    (Some(0), None, false),
    (Some(MAX_ICON_WIDTH + 1), None, false),
    (None, Some(MIN_ICON_SIZE - 1), false),
    (None, Some(MAX_ICON_HEIGHT + 1), false),
  ] {
    let result = SupporterBranding {
      icon_width: width,
      icon_height: height,
      ..Default::default()
    }
    .validated();
    assert_eq!(
      result.is_ok(),
      ok,
      "{width:?} x {height:?}: {result:?}"
    );
  }
  assert_eq!(
    SupporterBranding {
      icon_height: Some(MAX_ICON_HEIGHT + 1),
      ..Default::default()
    }
    .validated(),
    Err(BrandingError::IconSize {
      dimension: "height",
      got: MAX_ICON_HEIGHT + 1,
      max: MAX_ICON_HEIGHT
    })
  );
}

#[test]
fn branding_links_are_web_addresses() {
  use crate::{BrandingError, MAX_LINK_LENGTH, check_link};

  for link in [
    "https://acme.example",
    "https://acme.example/about?from=komodo#team",
    "http://intranet.acme.example:8080/",
    "https://xn--mnchen-3ya.example",
  ] {
    assert_eq!(check_link(link), Ok(()), "{link}");
  }
  // Nothing but a web address is opened by a click on the badge.
  for link in [
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "data:text/html;base64,PHNjcmlwdD4=",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "ftp://acme.example",
    "//acme.example",
    "/settings",
    "acme.example",
    "www.acme.example",
    "https://",
    "https:///path",
    "https://?query",
    "HTTPS://acme.example",
    "https://acme.example/a b",
    "https://acme.example/\n",
    " https://acme.example",
    "https://acme.example\u{0}",
    "",
  ] {
    assert_eq!(
      check_link(link),
      Err(BrandingError::LinkForm),
      "{link:?}"
    );
  }
  // Its length.
  let longest = format!(
    "https://acme.example/{}",
    "a".repeat(MAX_LINK_LENGTH - 21)
  );
  assert_eq!(longest.len(), MAX_LINK_LENGTH);
  assert_eq!(check_link(&longest), Ok(()));
  assert_eq!(
    check_link(&format!("{longest}a")),
    Err(BrandingError::LinkLength(MAX_LINK_LENGTH + 1))
  );
  // Errors never echo the link.
  let text =
    check_link("javascript:alert(1)").unwrap_err().to_string();
  assert!(!text.contains("alert"), "{text}");
}

#[test]
fn branding_json_shape_is_pinned() {
  use crate::{SupporterBranding, api::SetSupporterBranding};
  // The typescript package reads these. Unset fields are left out.
  assert_eq!(
    serde_json::to_string(&SupporterBranding::default()).unwrap(),
    r#"{"replace_home":false,"hide_name":false,"uppercase_name":false}"#
  );
  let branding = SupporterBranding {
    icon: Some("/icons/acme.png".into()),
    icon_width: Some(120),
    icon_height: Some(32),
    link: Some("https://acme.example".into()),
    replace_home: true,
    hide_name: true,
    uppercase_name: true,
  };
  assert_eq!(
    serde_json::to_value(&branding).unwrap(),
    serde_json::json!({
      "icon": "/icons/acme.png",
      "icon_width": 120,
      "icon_height": 32,
      "link": "https://acme.example",
      "replace_home": true,
      "hide_name": true,
      "uppercase_name": true,
    })
  );
  // Everything is optional when read, also `null`.
  for json in [
    "{}",
    r#"{"icon":null,"icon_width":null,"icon_height":null,"link":null}"#,
  ] {
    assert_eq!(
      serde_json::from_str::<SupporterBranding>(json).unwrap(),
      SupporterBranding::default(),
      "{json}"
    );
  }
  let request: SetSupporterBranding =
    serde_json::from_str(r#"{"branding":{"replace_home":true}}"#)
      .unwrap();
  assert!(request.branding.replace_home);
  // A branding kept before the name could be hidden reads as it was.
  assert!(!request.branding.hide_name);
  assert!(!request.branding.uppercase_name);
}

/// The vectors both implementations run, `supporter/test_vectors.json`
/// (see its `description`): the typescript package's
/// `tests/vectors.test.ts` reads the same file, so the two decoders
/// and checks give the same verdict, and the same reason, on the same
/// input. The file sits outside the crate, read by the tests only,
/// which a publish doesn't build.
mod shared_vectors {
  use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
  use serde_json::{Value, json};

  use crate::{
    CborValue, SignedSupporterKey, SupporterBranding, SupporterKey,
    check_root_keys, decode_cbor, fixture, root_key_id,
    root_key_post_quantum,
  };

  const VECTORS: &str = include_str!("../../test_vectors.json");

  fn entries(name: &str) -> Vec<Value> {
    let vectors: Value = serde_json::from_str(VECTORS).unwrap();
    let entries = vectors[name].as_array().unwrap().clone();
    assert!(!entries.is_empty(), "no {name} vectors");
    entries
  }

  fn text<'a>(entry: &'a Value, field: &str) -> &'a str {
    entry[field]
      .as_str()
      .unwrap_or_else(|| panic!("no {field} in {entry}"))
  }

  /// The expected error of an entry, `None` for one which passes. An
  /// entry has the one or the other.
  fn expected_error<'a>(
    entry: &'a Value,
    ok_field: &str,
  ) -> Option<&'a str> {
    let error = entry.get("error").map(|error| {
      error.as_str().unwrap_or_else(|| panic!("error of {entry}"))
    });
    assert_ne!(
      error.is_some(),
      entry.get(ok_field).is_some(),
      "{entry} needs either `error` or `{ok_field}`"
    );
    error
  }

  /// A decoded value as the vectors write it.
  fn to_json(value: &CborValue) -> Value {
    match value {
      CborValue::Unsigned(n) => json!({ "int": n.to_string() }),
      CborValue::Negative(n) => {
        json!({ "int": (-1 - i128::from(*n)).to_string() })
      }
      CborValue::Bytes(bytes) => {
        json!({ "bytes": HEXLOWER.encode(bytes) })
      }
      CborValue::Text(text) => json!({ "text": text }),
      CborValue::Array(items) => {
        json!({ "array": items.iter().map(to_json).collect::<Vec<_>>() })
      }
      CborValue::Map(pairs) => json!({
        "map": pairs
          .iter()
          .map(|(key, value)| json!([to_json(key), to_json(value)]))
          .collect::<Vec<_>>()
      }),
      CborValue::Bool(value) => json!(value),
      CborValue::Null => Value::Null,
    }
  }

  #[test]
  fn cbor() {
    for entry in entries("cbor") {
      let bytes =
        HEXLOWER.decode(text(&entry, "hex").as_bytes()).unwrap();
      match (decode_cbor(&bytes), expected_error(&entry, "value")) {
        (Ok(value), None) => {
          assert_eq!(to_json(&value), entry["value"], "{entry}")
        }
        (Err(e), Some(error)) => {
          assert_eq!(e.to_string(), error, "{entry}")
        }
        (Ok(value), Some(_)) => {
          panic!("{entry} decoded to {}", to_json(&value))
        }
        (Err(e), None) => panic!("{entry} failed: {e}"),
      }
    }
  }

  #[test]
  fn base64() {
    for (name, encoding) in
      [("base64", &BASE64), ("base64url", &BASE64URL_NOPAD)]
    {
      for entry in entries(name) {
        let decoded =
          encoding.decode(text(&entry, "text").as_bytes());
        match (decoded, expected_error(&entry, "hex")) {
          (Ok(bytes), None) => assert_eq!(
            HEXLOWER.encode(&bytes),
            text(&entry, "hex"),
            "{name} {entry}"
          ),
          (Err(_), Some(_)) => {}
          (Ok(bytes), Some(_)) => panic!(
            "{name} {entry} decoded to {}",
            HEXLOWER.encode(&bytes)
          ),
          (Err(e), None) => panic!("{name} {entry} failed: {e}"),
        }
      }
    }
  }

  #[test]
  fn root_keys() {
    for entry in entries("root_keys") {
      match (
        root_key_id(text(&entry, "key")),
        expected_error(&entry, "id"),
      ) {
        (Ok(id), None) => {
          assert_eq!(id, text(&entry, "id"), "{entry}");
          // Whether the entry gives the ML-DSA-65 key too.
          assert_eq!(
            root_key_post_quantum(text(&entry, "key"))
              .unwrap()
              .is_some(),
            entry["post_quantum"].as_bool().unwrap_or(false),
            "{entry}"
          );
        }
        (Err(e), Some(error)) => {
          assert_eq!(e.to_string(), error, "{entry}");
          assert_eq!(
            root_key_post_quantum(text(&entry, "key"))
              .unwrap_err()
              .to_string(),
            error,
            "{entry}"
          );
        }
        (Ok(id), Some(_)) => panic!("{entry} has the id {id}"),
        (Err(e), None) => panic!("{entry} failed: {e}"),
      }
    }
  }

  /// The check of the list an app hardcodes: the typescript
  /// package's `checkRootKeys` passes and refuses the same lists.
  #[test]
  fn root_key_lists() {
    for entry in entries("root_key_lists") {
      let keys = entry["keys"]
        .as_array()
        .unwrap_or_else(|| panic!("no keys in {entry}"))
        .iter()
        .map(|key| key.as_str().unwrap())
        .collect::<Vec<_>>();
      match (check_root_keys(&keys), expected_error(&entry, "ids")) {
        (Ok(ids), None) => {
          assert_eq!(json!(ids), entry["ids"], "{entry}")
        }
        (Err(e), Some(error)) => {
          assert_eq!(e.to_string(), error, "{entry}")
        }
        (Ok(ids), Some(_)) => panic!("{entry} passed: {ids:?}"),
        (Err(e), None) => panic!("{entry} failed: {e}"),
      }
    }
  }

  /// The fixture the typescript tests verify is the one of this
  /// crate.
  #[test]
  fn hybrid_fixture() {
    let entries = entries("hybrid_fixture");
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(text(entry, "app"), fixture::APP);
    assert_eq!(text(entry, "root"), fixture::ROOT);
    assert_eq!(text(entry, "hybrid_root"), fixture::HYBRID_ROOT);
    assert_eq!(text(entry, "key"), fixture::HYBRID_KEY);
    assert_eq!(
      text(entry, "payload_hex"),
      fixture::HYBRID_PAYLOAD_HEX
    );
    assert_eq!(text(entry, "nonce"), fixture::NONCE);
    let response: SignedSupporterKey =
      serde_json::from_value(entry["response"].clone()).unwrap();
    assert_eq!(response, fixture::hybrid_response());
  }

  /// What other implementations of ML-DSA-65 signed, the one of this
  /// crate verifies (aws-lc, through mogh_pki), and nothing near it.
  #[test]
  fn ml_dsa_65() {
    use mogh_pki::pq::PqPublicKey;

    for entry in entries("ml_dsa_65") {
      let raw = BASE64URL_NOPAD
        .decode(text(&entry, "public_key").as_bytes())
        .unwrap();
      let key = PqPublicKey::from_raw_bytes(&raw).unwrap();
      let signatures = entry["signatures"].as_array().unwrap();
      assert!(!signatures.is_empty());
      for signed in signatures {
        let why = text(signed, "why");
        let message = HEXLOWER
          .decode(text(signed, "message_hex").as_bytes())
          .unwrap();
        let signature = BASE64URL_NOPAD
          .decode(text(signed, "signature").as_bytes())
          .unwrap();
        key
          .verify(&message, &signature)
          .unwrap_or_else(|e| panic!("{why} does not verify: {e:#}"));

        // Nothing near it verifies: another message,
        let mut longer = message.clone();
        longer.push(0);
        assert!(key.verify(&longer, &signature).is_err(), "{why}");
        assert!(key.verify(&[], &signature).is_err(), "{why}");
        // a signature changed by one bit, shortened, lengthened,
        // empty,
        for at in [0, 100, signature.len() - 1] {
          let mut changed = signature.clone();
          changed[at] ^= 1;
          assert!(
            key.verify(&message, &changed).is_err(),
            "{why} {at}"
          );
        }
        assert!(
          key
            .verify(&message, &signature[..signature.len() - 1])
            .is_err(),
          "{why}"
        );
        let mut longer = signature.clone();
        longer.push(0);
        assert!(key.verify(&message, &longer).is_err(), "{why}");
        assert!(key.verify(&message, &[]).is_err(), "{why}");
        // or a key changed by one bit, or shortened.
        let mut changed = raw.clone();
        changed[1000] ^= 1;
        assert!(
          PqPublicKey::from_raw_bytes(&changed)
            .unwrap()
            .verify(&message, &signature)
            .is_err(),
          "{why}"
        );
        assert!(
          PqPublicKey::from_raw_bytes(&raw[..raw.len() - 1]).is_err(),
          "{why}"
        );
      }
    }
  }

  /// Why a root key's ML-DSA-65 key is checked: under these, the
  /// algorithm itself verifies a signature anyone writes.
  #[test]
  fn ml_dsa_65_weak_keys() {
    use mogh_pki::pq::PqPublicKey;

    let (ed25519, _) = fixture::HYBRID_ROOT.split_once('.').unwrap();
    for entry in entries("ml_dsa_65_weak_keys") {
      let why = text(&entry, "why");
      let raw = BASE64URL_NOPAD
        .decode(text(&entry, "public_key").as_bytes())
        .unwrap();
      let message = HEXLOWER
        .decode(text(&entry, "message_hex").as_bytes())
        .unwrap();
      // The signature anyone writes: the challenge, `z` = 0 (each
      // coefficient written as 2^19 less it, 20 bits) and no hints.
      let mut signature = HEXLOWER
        .decode(text(&entry, "challenge_hex").as_bytes())
        .unwrap();
      for _ in 0..640 {
        signature.extend_from_slice(&[0, 0, 0x08, 0, 0x80]);
      }
      signature.extend_from_slice(&[0; 61]);
      let key = PqPublicKey::from_raw_bytes(&raw).unwrap();
      // If this fails, the ML-DSA-65 implementation refuses the key
      // or the signature itself now, and the entry can go.
      key.verify(&message, &signature).unwrap_or_else(|e| {
        panic!("{why}: the signature does not verify: {e:#}")
      });
      // As the ML-DSA-65 key of a root, it is refused.
      assert_eq!(
        root_key_id(&format!("{ed25519}.{key}")),
        Err(crate::RootKeyError::PostQuantumWeak),
        "{why}"
      );
    }
  }

  /// Keys another implementation issued: what it signs, this crate
  /// verifies, and both derive the same ML-DSA-65 instance key.
  #[test]
  fn issued_keys() {
    for entry in entries("issued_keys") {
      let key =
        SupporterKey::parse(text(&entry, "app"), text(&entry, "key"))
          .unwrap_or_else(|e| panic!("{entry} does not parse: {e}"));
      for root in [fixture::ROOT, fixture::HYBRID_ROOT] {
        let payload = key
          .verify(&[root])
          .unwrap_or_else(|e| panic!("{entry} does not verify: {e}"));
        assert_eq!(payload.name, text(&entry, "name"));
        assert_eq!(payload.version, crate::HYBRID_FORMAT_VERSION);
      }
      assert_eq!(
        BASE64URL_NOPAD
          .encode(key.instance_public_key_post_quantum().unwrap()),
        text(&entry, "instance_public_key_post_quantum")
      );
    }
  }

  #[test]
  fn branding() {
    for (name, field) in [("icons", "icon"), ("links", "link")] {
      for entry in entries(name) {
        let value = Some(text(&entry, field).to_string());
        let branding = if field == "icon" {
          SupporterBranding {
            icon: value,
            ..Default::default()
          }
        } else {
          SupporterBranding {
            link: value,
            ..Default::default()
          }
        };
        match (branding.validated(), expected_error(&entry, "kept")) {
          (Ok(kept), None) => {
            let kept = if field == "icon" {
              kept.icon
            } else {
              kept.link
            };
            assert_eq!(
              kept.as_deref(),
              entry["kept"].as_str(),
              "{entry}"
            )
          }
          (Err(e), Some(error)) => {
            assert_eq!(e.to_string(), error, "{entry}")
          }
          (Ok(_), Some(_)) => panic!("{entry} was kept"),
          (Err(e), None) => panic!("{entry} failed: {e}"),
        }
      }
    }
  }
}

/// Keys with a post-quantum signature, and root keys given with
/// their ML-DSA-65 key.
mod post_quantum {
  use data_encoding::{BASE64, BASE64URL_NOPAD, HEXLOWER};
  use ed25519_dalek::{Signer as _, SigningKey};
  use mogh_pki::pq::{self, PqPublicKey, PqSigningKey};

  use crate::{
    FORMAT_VERSION, HYBRID_FORMAT_VERSION, ParseError, RootKeyError,
    RootKeysError, SupporterKey, Tier, VerifyError, check_root_keys,
    decode_nonce, fixture, hybrid_root_key_of_seed, issue_key,
    nonce_message, post_quantum_fingerprint, root_key_bytes,
    root_key_id, root_key_post_quantum, root_message,
  };

  fn key() -> SupporterKey {
    SupporterKey::parse(fixture::APP, fixture::KEY).unwrap()
  }

  fn hybrid_key() -> SupporterKey {
    SupporterKey::parse(fixture::APP, fixture::HYBRID_KEY).unwrap()
  }

  fn hybrid_parts() -> [&'static str; 4] {
    let parts = fixture::HYBRID_KEY.split('.').collect::<Vec<_>>();
    parts.try_into().expect("the hybrid key has 4 parts")
  }

  fn nonce() -> [u8; 32] {
    decode_nonce(fixture::NONCE).unwrap()
  }

  /// The instance private key of both fixture keys.
  fn instance_seed() -> [u8; 32] {
    BASE64URL_NOPAD
      .decode(hybrid_parts()[2].as_bytes())
      .unwrap()
      .try_into()
      .unwrap()
  }

  /// The payload of the fixture keys with another format version.
  fn payload_with_version(version: u8) -> Vec<u8> {
    let mut payload =
      HEXLOWER.decode(fixture::PAYLOAD_HEX.as_bytes()).unwrap();
    // `a8` the map, `61 76` the key `v`, then its value.
    assert_eq!(payload[..4], [0xa8, 0x61, 0x76, 0x01]);
    payload[3] = version;
    payload
  }

  /// A key signed with Ed25519 alone under the test root, as the
  /// platform signs one: over `P || I2`.
  fn classical_key(payload: &[u8]) -> String {
    let seed = instance_seed();
    let instance = SigningKey::from_bytes(&seed).verifying_key();
    let signature = SigningKey::from_bytes(&fixture::ROOT_SEED)
      .sign(&root_message(payload, instance.as_bytes(), None));
    format!(
      "{}.{}.{}",
      BASE64URL_NOPAD.encode(payload),
      BASE64URL_NOPAD.encode(&signature.to_bytes()),
      BASE64URL_NOPAD.encode(&seed)
    )
  }

  #[test]
  fn the_hybrid_fixture_parses_and_derives_both_instance_keys() {
    let [p, sp, i1, spq] = hybrid_parts();
    assert_eq!(p, fixture::HYBRID_PAYLOAD);
    assert_eq!(sp, fixture::HYBRID_PAYLOAD_SIG);
    assert_eq!(spq, fixture::HYBRID_PAYLOAD_SIG_POST_QUANTUM);
    // The same supporter and instance key as the key without a
    // post-quantum signature, with the other format version.
    assert_eq!(i1, fixture::KEY.rsplit('.').next().unwrap());
    assert_eq!(
      HEXLOWER
        .decode(fixture::HYBRID_PAYLOAD_HEX.as_bytes())
        .unwrap(),
      payload_with_version(2)
    );

    let key = hybrid_key();
    assert!(key.has_post_quantum_signature());
    assert!(!self::key().has_post_quantum_signature());
    assert_eq!(key.payload(), payload_with_version(2));
    assert_eq!(
      BASE64URL_NOPAD.encode(key.instance_public_key()),
      fixture::INSTANCE_PUBLIC_KEY
    );
    assert_eq!(key.payload_sig_post_quantum().unwrap().len(), 3309);
    let instance_public_key =
      key.instance_public_key_post_quantum().unwrap();
    assert_eq!(instance_public_key.len(), 1952);
    assert_eq!(
      BASE64URL_NOPAD.encode(instance_public_key),
      fixture::INSTANCE_PUBLIC_KEY_POST_QUANTUM
    );
    assert_eq!(self::key().payload_sig_post_quantum(), None);
    assert_eq!(self::key().instance_public_key_post_quantum(), None);

    // The ML-DSA-65 instance key is the one mogh_pki derives from
    // the Ed25519 seed of a signing key.
    let derived = PqSigningKey::from_seed(
      &pq::seed_of_signature_key(&instance_seed()).unwrap(),
    )
    .unwrap();
    let der = derived.public_key().to_der().unwrap();
    assert_eq!(&der[der.len() - 1952..], instance_public_key);

    let payload = key.decode_payload().unwrap();
    assert_eq!(payload.version, HYBRID_FORMAT_VERSION);
    assert_eq!(payload.name, fixture::NAME);
    assert_eq!(payload.id_string(), fixture::ID);
    assert_eq!(payload.root_key_id_hex(), fixture::ROOT_KEY_ID);
  }

  #[test]
  fn the_root_message_ends_in_the_fingerprint() {
    let key = hybrid_key();
    let instance_public_key =
      key.instance_public_key_post_quantum().unwrap();
    let fingerprint =
      post_quantum_fingerprint(instance_public_key).unwrap();
    // The fingerprint mogh_pki gives the key, there in base64.
    assert_eq!(
      BASE64.encode(&fingerprint),
      PqPublicKey::from_raw_bytes(instance_public_key)
        .unwrap()
        .fingerprint()
        .as_str()
    );
    let mut expected = payload_with_version(2);
    expected.extend_from_slice(key.instance_public_key());
    expected.extend_from_slice(&fingerprint);
    assert_eq!(key.root_message(), expected);
    assert_eq!(
      root_message(
        key.payload(),
        key.instance_public_key(),
        Some(&fingerprint)
      ),
      expected
    );
    // Without a post-quantum signature: `P || I2`.
    let classical = self::key();
    let mut expected = payload_with_version(1);
    expected.extend_from_slice(classical.instance_public_key());
    assert_eq!(classical.root_message(), expected);

    // Not a key: any other length.
    assert!(post_quantum_fingerprint(&[0; 1951]).is_err());
    assert!(post_quantum_fingerprint(&[]).is_err());
  }

  #[test]
  fn how_a_root_key_is_given_decides_which_signatures_a_key_needs() {
    let id = fixture::ROOT_KEY_ID.to_string();
    // Without a post-quantum signature: under the root key given as
    // its Ed25519 key alone.
    assert_eq!(
      key().verify(&[fixture::ROOT]).unwrap().version,
      FORMAT_VERSION
    );
    assert_eq!(
      key().verify(&[fixture::HYBRID_ROOT]),
      Err(VerifyError::PostQuantumRequired(id.clone()))
    );
    assert_eq!(
      VerifyError::PostQuantumRequired(id.clone()).to_string(),
      "The key has no post-quantum signature, which the root key fe812c12f3ab4ce6 requires here: get the current key from mogh.tech"
    );
    // With one: both ways. A build which does not know the
    // ML-DSA-65 key of the root still takes the key.
    for roots in [[fixture::ROOT], [fixture::HYBRID_ROOT]] {
      let payload = hybrid_key().verify(&roots).unwrap();
      assert_eq!(payload.version, HYBRID_FORMAT_VERSION);
      assert_eq!(payload.name, fixture::NAME);
      assert_eq!(payload.tier, fixture::TIER);
    }
    // A root key listed both ways: the entry with the ML-DSA-65 key
    // counts, in either order.
    for roots in [
      [fixture::ROOT, fixture::HYBRID_ROOT],
      [fixture::HYBRID_ROOT, fixture::ROOT],
    ] {
      assert_eq!(
        key().verify(&roots),
        Err(VerifyError::PostQuantumRequired(id.clone()))
      );
      hybrid_key().verify(&roots).unwrap();
    }
    // Another root, with or without its post-quantum key, stands in
    // for neither.
    let other = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    for key in [key(), hybrid_key()] {
      assert_eq!(
        key.verify(&[&other]),
        Err(VerifyError::UnknownRoot(id.clone()))
      );
    }
    // The app is checked as before.
    let cicada =
      SupporterKey::parse("cicada", fixture::HYBRID_KEY).unwrap();
    assert_eq!(
      cicada.verify(&[fixture::HYBRID_ROOT]),
      Err(VerifyError::OtherApp {
        key_app: "komodo".into(),
        app: "cicada".into()
      })
    );
  }

  #[test]
  fn tampering_fails_the_post_quantum_signature() {
    let [p, sp, i1, spq] = hybrid_parts();
    let parse =
      |key: String| SupporterKey::parse(fixture::APP, &key).unwrap();

    // A bit of the ML-DSA-65 signature, first, middle and last byte.
    let sig = BASE64URL_NOPAD.decode(spq.as_bytes()).unwrap();
    for at in [0, sig.len() / 2, sig.len() - 1] {
      let mut sig = sig.clone();
      sig[at] ^= 1;
      let key = parse(format!(
        "{p}.{sp}.{i1}.{}",
        BASE64URL_NOPAD.encode(&sig)
      ));
      assert_eq!(
        key.verify(&[fixture::HYBRID_ROOT]),
        Err(VerifyError::PostQuantumSignature),
        "byte {at}"
      );
      // Where the root is given without its ML-DSA-65 key, that
      // signature can't be checked: the Ed25519 one decides.
      key.verify(&[fixture::ROOT]).unwrap();
    }

    // A signature of another message by the same root key.
    let other = issue_key(
      &fixture::ROOT_SEED,
      &payload_with_version(2),
      &[5; 32],
    )
    .unwrap();
    let other_sig = other.rsplit('.').next().unwrap();
    assert_eq!(
      parse(format!("{p}.{sp}.{i1}.{other_sig}"))
        .verify(&[fixture::HYBRID_ROOT]),
      Err(VerifyError::PostQuantumSignature)
    );

    // The right signature, under a root given with another
    // ML-DSA-65 key.
    let other_root = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    let (_, other_post_quantum) = other_root.split_once('.').unwrap();
    let swapped = format!("{}.{other_post_quantum}", fixture::ROOT);
    assert_eq!(root_key_id(&swapped).unwrap(), fixture::ROOT_KEY_ID);
    assert_eq!(
      hybrid_key().verify(&[&swapped]),
      Err(VerifyError::PostQuantumSignature)
    );

    // The payload, the Ed25519 signature or the instance key
    // changed: the Ed25519 signature fails first.
    let mut payload = BASE64URL_NOPAD.decode(p.as_bytes()).unwrap();
    let at = payload.windows(4).position(|w| w == b"Acme").unwrap();
    payload[at] = b'B';
    let mut ed25519 = BASE64URL_NOPAD.decode(sp.as_bytes()).unwrap();
    ed25519[0] ^= 1;
    for key in [
      format!("{}.{sp}.{i1}.{spq}", BASE64URL_NOPAD.encode(&payload)),
      format!("{p}.{}.{i1}.{spq}", BASE64URL_NOPAD.encode(&ed25519)),
      format!("{p}.{sp}.{}.{spq}", BASE64URL_NOPAD.encode(&[7; 32])),
    ] {
      for root in [fixture::ROOT, fixture::HYBRID_ROOT] {
        assert_eq!(
          parse(key.clone()).verify(&[root]),
          Err(VerifyError::Signature)
        );
      }
    }
  }

  #[test]
  fn one_form_never_verifies_as_the_other() {
    let [p, sp, i1, spq] = hybrid_parts();
    let roots = [[fixture::ROOT], [fixture::HYBRID_ROOT]];
    // The post-quantum signature left out: the Ed25519 signature was
    // made over `P || I2 || F`, not over `P || I2`.
    let stripped =
      SupporterKey::parse(fixture::APP, &format!("{p}.{sp}.{i1}"))
        .unwrap();
    for roots in roots {
      assert_eq!(
        stripped.verify(&roots),
        Err(VerifyError::Signature)
      );
    }
    // A post-quantum signature added to a key signed without one.
    let added = format!("{}.{spq}", fixture::KEY);
    let added = SupporterKey::parse(fixture::APP, &added).unwrap();
    for roots in roots {
      assert_eq!(added.verify(&roots), Err(VerifyError::Signature));
    }
  }

  #[test]
  fn the_format_version_goes_with_the_form() {
    // Signed by the root, in each form, with the version of the
    // other form and with one nobody knows.
    for version in [2, 3] {
      let key = classical_key(&payload_with_version(version));
      assert_eq!(
        SupporterKey::parse(fixture::APP, &key)
          .unwrap()
          .verify(&[fixture::ROOT]),
        Err(VerifyError::Version {
          version: version.into(),
          expected: 1
        })
      );
    }
    for version in [1, 3] {
      let key = issue_key(
        &fixture::ROOT_SEED,
        &payload_with_version(version),
        &instance_seed(),
      )
      .unwrap();
      for root in [fixture::ROOT, fixture::HYBRID_ROOT] {
        assert_eq!(
          SupporterKey::parse(fixture::APP, &key)
            .unwrap()
            .verify(&[root]),
          Err(VerifyError::Version {
            version: version.into(),
            expected: 2
          })
        );
      }
    }
    assert_eq!(
      VerifyError::Version {
        version: 2,
        expected: 1
      }
      .to_string(),
      "The key has the format version 2, a key without a post-quantum signature has 1"
    );
    assert_eq!(
      VerifyError::Version {
        version: 1,
        expected: 2
      }
      .to_string(),
      "The key has the format version 1, a key with a post-quantum signature has 2"
    );
  }

  #[test]
  fn a_hybrid_key_answers_with_both_signatures() {
    let key = hybrid_key();
    let response = key.respond(&nonce()).unwrap();
    let fixture = fixture::hybrid_response();
    assert_eq!(response.payload, fixture.payload);
    assert_eq!(response.payload_sig, fixture.payload_sig);
    assert_eq!(
      response.instance_public_key,
      fixture.instance_public_key
    );
    assert_eq!(response.nonce_sig, fixture::HYBRID_NONCE_SIG);
    assert_eq!(
      response.payload_sig_post_quantum,
      fixture.payload_sig_post_quantum
    );
    assert_eq!(
      response.instance_public_key_post_quantum,
      fixture.instance_public_key_post_quantum
    );

    // The ML-DSA-65 signature of the nonce is another every time,
    // and each verifies, the fixture's too.
    let again = key.respond(&nonce()).unwrap();
    assert_ne!(
      response.nonce_sig_post_quantum,
      again.nonce_sig_post_quantum
    );
    assert_eq!(response.nonce_sig, again.nonce_sig);
    let instance = PqPublicKey::from_raw_bytes(
      key.instance_public_key_post_quantum().unwrap(),
    )
    .unwrap();
    let message =
      nonce_message(fixture::APP, &nonce(), key.payload());
    for answer in [&response, &again, &fixture] {
      let sig = BASE64URL_NOPAD
        .decode(
          answer.nonce_sig_post_quantum.as_ref().unwrap().as_bytes(),
        )
        .unwrap();
      assert_eq!(sig.len(), 3309);
      instance.verify(&message, &sig).unwrap();
      // For this nonce alone.
      let other =
        nonce_message(fixture::APP, &[2; 32], key.payload());
      assert!(instance.verify(&other, &sig).is_err());
    }

    // The payload differs from the key without a post-quantum
    // signature, so the Ed25519 signature of the nonce does too.
    assert_ne!(response.nonce_sig, fixture::NONCE_SIG);
    // That key answers as before, without the three fields.
    let classical = self::key().respond(&nonce()).unwrap();
    assert_eq!(classical, fixture::response());
    assert_eq!(classical.payload_sig_post_quantum, None);
    assert_eq!(classical.instance_public_key_post_quantum, None);
    assert_eq!(classical.nonce_sig_post_quantum, None);
  }

  #[test]
  fn an_answer_is_compared_with_the_hybrid_fixture() {
    let key = hybrid_key();
    // The fixture's own answer, and what the key answers now: two
    // ML-DSA-65 signatures of the nonce, both the answer.
    assert!(fixture::is_hybrid_response(&fixture::hybrid_response()));
    let response = key.respond(&nonce()).unwrap();
    assert_ne!(response, fixture::hybrid_response());
    assert!(fixture::is_hybrid_response(&response));

    // Not the answer: for another nonce, of the key without a
    // post-quantum signature, with a field changed or left out.
    let other = key.respond(&[2; 32]).unwrap();
    assert!(!fixture::is_hybrid_response(&other));
    // The ML-DSA-65 signature of the other nonce alone.
    assert!(!fixture::is_hybrid_response(
      &crate::SignedSupporterKey {
        nonce_sig_post_quantum: other.nonce_sig_post_quantum.clone(),
        ..response.clone()
      }
    ));
    assert!(!fixture::is_hybrid_response(&fixture::response()));
    let flip = |text: &str| {
      let mut flipped = text.to_string();
      let first = if text.starts_with('A') { "B" } else { "A" };
      flipped.replace_range(..1, first);
      flipped
    };
    for changed in [
      crate::SignedSupporterKey {
        payload: fixture::PAYLOAD.into(),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        payload_sig: flip(&response.payload_sig),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        instance_public_key: flip(&response.instance_public_key),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        nonce_sig: fixture::NONCE_SIG.into(),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        payload_sig_post_quantum: response
          .payload_sig_post_quantum
          .as_deref()
          .map(flip),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        instance_public_key_post_quantum: None,
        ..response.clone()
      },
      crate::SignedSupporterKey {
        nonce_sig_post_quantum: response
          .nonce_sig_post_quantum
          .as_deref()
          .map(flip),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        nonce_sig_post_quantum: None,
        ..response.clone()
      },
      crate::SignedSupporterKey {
        nonce_sig_post_quantum: Some("not base64url".into()),
        ..response.clone()
      },
      crate::SignedSupporterKey {
        nonce_sig_post_quantum: Some(String::new()),
        ..response.clone()
      },
    ] {
      assert!(!fixture::is_hybrid_response(&changed), "{changed:?}");
    }
  }

  #[test]
  fn the_hybrid_response_json_shape_is_pinned() {
    // The typescript package reads these names.
    let json =
      serde_json::to_value(fixture::hybrid_response()).unwrap();
    assert_eq!(
      json,
      serde_json::json!({
        "payload": fixture::HYBRID_PAYLOAD,
        "payload_sig": fixture::HYBRID_PAYLOAD_SIG,
        "instance_public_key": fixture::INSTANCE_PUBLIC_KEY,
        "nonce_sig": fixture::HYBRID_NONCE_SIG,
        "payload_sig_post_quantum":
          fixture::HYBRID_PAYLOAD_SIG_POST_QUANTUM,
        "instance_public_key_post_quantum":
          fixture::INSTANCE_PUBLIC_KEY_POST_QUANTUM,
        "nonce_sig_post_quantum":
          fixture::HYBRID_NONCE_SIG_POST_QUANTUM,
      })
    );
    // And back, also from an answer without the three fields.
    let back: crate::SignedSupporterKey =
      serde_json::from_value(json).unwrap();
    assert_eq!(back, fixture::hybrid_response());
    let back: crate::SignedSupporterKey = serde_json::from_value(
      serde_json::to_value(fixture::response()).unwrap(),
    )
    .unwrap();
    assert_eq!(back, fixture::response());
  }

  #[test]
  fn root_keys_are_given_with_or_without_their_post_quantum_key() {
    // The test root both ways: one id.
    assert_eq!(
      hybrid_root_key_of_seed(&fixture::ROOT_SEED).unwrap(),
      fixture::HYBRID_ROOT
    );
    assert_eq!(fixture::HYBRID_ROOT.len(), 60 + 1 + 2632);
    assert_eq!(
      root_key_id(fixture::HYBRID_ROOT).unwrap(),
      fixture::ROOT_KEY_ID
    );
    assert_eq!(
      root_key_bytes(fixture::HYBRID_ROOT).unwrap(),
      root_key_bytes(fixture::ROOT).unwrap()
    );
    assert_eq!(root_key_post_quantum(fixture::ROOT).unwrap(), None);
    let (ed25519, post_quantum) =
      fixture::HYBRID_ROOT.split_once('.').unwrap();
    assert_eq!(ed25519, fixture::ROOT);
    assert_eq!(
      root_key_post_quantum(fixture::HYBRID_ROOT)
        .unwrap()
        .as_deref(),
      Some(post_quantum)
    );
    // Whitespace around the entry is ignored, inside it is not.
    assert_eq!(
      root_key_id(&format!(" {}\n", fixture::HYBRID_ROOT)).unwrap(),
      fixture::ROOT_KEY_ID
    );
    assert_eq!(
      root_key_id(&format!("{ed25519} .{post_quantum}")),
      Err(RootKeyError::Base64)
    );
    assert_eq!(
      root_key_id(&format!("{ed25519}. {post_quantum}")),
      Err(RootKeyError::PostQuantumBase64)
    );

    // What is behind the `.` has to be an ML-DSA-65 public key.
    for (post_quantum, error) in [
      ("", RootKeyError::PostQuantumSpki),
      ("AAAA", RootKeyError::PostQuantumSpki),
      ("not base64", RootKeyError::PostQuantumBase64),
      // The Ed25519 key again.
      (ed25519, RootKeyError::PostQuantumSpki),
      // Two keys behind it.
      (
        &format!("{post_quantum}.{post_quantum}"),
        RootKeyError::PostQuantumBase64,
      ),
      // A byte short.
      (&post_quantum[..2628], RootKeyError::PostQuantumSpki),
    ] {
      let entry = format!("{ed25519}.{post_quantum}");
      assert_eq!(root_key_id(&entry), Err(error.clone()), "{entry}");
      assert_eq!(root_key_bytes(&entry), Err(error.clone()));
      assert_eq!(root_key_post_quantum(&entry), Err(error.clone()));
      // No key at all: nothing verifies under it, and the reason
      // names the entry of the build.
      assert_eq!(
        hybrid_key().verify(&[&entry]),
        Err(VerifyError::RootKey { position: 1, error })
      );
    }
    // The Ed25519 key is checked first.
    assert_eq!(
      root_key_id(&format!("not a key.{post_quantum}")),
      Err(RootKeyError::Base64)
    );
    assert_eq!(
      root_key_id(&format!("{post_quantum}.{ed25519}")),
      Err(RootKeyError::Spki)
    );
    // The ML-DSA-44 and ML-DSA-87 headers are not the one of
    // ML-DSA-65: the algorithm is the last byte of the oid.
    let der = BASE64.decode(post_quantum.as_bytes()).unwrap();
    assert_eq!(der[16], 0x12);
    for oid in [0x11, 0x13] {
      let mut der = der.clone();
      der[16] = oid;
      assert_eq!(
        root_key_id(&format!("{ed25519}.{}", BASE64.encode(&der))),
        Err(RootKeyError::PostQuantumSpki)
      );
    }
  }

  /// The root keys are read as a whole: an entry which is no root
  /// key fails every key. It may be the one which gives a root with
  /// its ML-DSA-65 key, mistyped: passed over, the root given as its
  /// Ed25519 key alone next to it would take keys signed with
  /// Ed25519 alone.
  #[test]
  fn an_entry_which_is_no_root_key_refuses_every_key() {
    let classical = key();
    let hybrid = hybrid_key();
    let (ed25519, post_quantum) =
      fixture::HYBRID_ROOT.split_once('.').unwrap();
    let pem = format!(
      "-----BEGIN PUBLIC KEY-----\n{ed25519}\n-----END PUBLIC KEY-----.{post_quantum}"
    );
    // The entry of the test root with its ML-DSA-65 key, each
    // mistyped another way.
    let mistyped = [
      // The second half: cut short, not base64, missing.
      (format!("{ed25519}.AAAA"), RootKeyError::PostQuantumSpki),
      (
        format!("{ed25519}.{}", &post_quantum[..2628]),
        RootKeyError::PostQuantumSpki,
      ),
      (
        format!("{ed25519}.not base64"),
        RootKeyError::PostQuantumBase64,
      ),
      (
        format!("{ed25519}. {post_quantum}"),
        RootKeyError::PostQuantumBase64,
      ),
      (format!("{ed25519}."), RootKeyError::PostQuantumSpki),
      // The separator.
      (format!("{ed25519} .{post_quantum}"), RootKeyError::Base64),
      (format!("{ed25519}\n.{post_quantum}"), RootKeyError::Base64),
      (format!("{ed25519},{post_quantum}"), RootKeyError::Base64),
      (format!("{ed25519}:{post_quantum}"), RootKeyError::Base64),
      (format!("{ed25519}{post_quantum}"), RootKeyError::Spki),
      // The first half.
      (
        format!("{}.{post_quantum}", ed25519.trim_end_matches('=')),
        RootKeyError::Base64,
      ),
      (format!("AAAA.{post_quantum}"), RootKeyError::Spki),
      (pem, RootKeyError::Base64),
      (format!("{post_quantum}.{ed25519}"), RootKeyError::Spki),
    ];
    for (entry, error) in &mistyped {
      assert_eq!(root_key_id(entry).as_ref(), Err(error), "{entry}");
      // Alone, and next to the root given as its Ed25519 key alone
      // or with its ML-DSA-65 key, wherever it stands: no key
      // verifies, whichever signatures it has.
      for (roots, position) in [
        (vec![entry.as_str()], 1),
        (vec![fixture::ROOT, entry.as_str()], 2),
        (vec![entry.as_str(), fixture::ROOT], 1),
        (vec![fixture::ROOT, fixture::ROOT, entry.as_str()], 3),
        (vec![fixture::HYBRID_ROOT, entry.as_str()], 2),
        (vec![entry.as_str(), fixture::HYBRID_ROOT], 1),
      ] {
        for key in [&classical, &hybrid] {
          assert_eq!(
            key.verify(&roots),
            Err(VerifyError::RootKey {
              position,
              error: error.clone()
            }),
            "{roots:?}"
          );
        }
      }
    }
    // The first such entry gives the reason.
    assert_eq!(
      classical.verify(&[
        fixture::ROOT,
        &mistyped[2].0,
        &mistyped[0].0
      ]),
      Err(VerifyError::RootKey {
        position: 2,
        error: RootKeyError::PostQuantumBase64
      })
    );
    assert_eq!(
      classical
        .verify(&[fixture::ROOT, &mistyped[0].0])
        .unwrap_err()
        .to_string(),
      "The root key at position 2 of this build is not valid | The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key"
    );

    // Also the entry of another root: nothing says which root an
    // entry which is no key was meant to be.
    let other = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    let (other_ed25519, _) = other.split_once('.').unwrap();
    let other_no_key = format!("{other_ed25519}.AAAA");
    for key in [&classical, &hybrid] {
      assert_eq!(
        key.verify(&[fixture::HYBRID_ROOT, &other_no_key]),
        Err(VerifyError::RootKey {
          position: 2,
          error: RootKeyError::PostQuantumSpki
        })
      );
    }
    // Every entry a root key: as before.
    classical.verify(&[&other, fixture::ROOT]).unwrap();
    hybrid.verify(&[fixture::HYBRID_ROOT, &other]).unwrap();
  }

  /// An ML-DSA-65 public key is any 1952 bytes to FIPS 204, also
  /// ones under which anyone signs. As the post-quantum key of a
  /// root, those are refused.
  #[test]
  fn a_post_quantum_root_key_anyone_signs_under_is_refused() {
    use mogh_pki::pq::PqPublicKey;

    let (ed25519, post_quantum) =
      fixture::HYBRID_ROOT.split_once('.').unwrap();
    let real = BASE64.decode(post_quantum.as_bytes()).unwrap();
    // The header of the algorithm, then the key: `rho`, 32 bytes,
    // and `t1`.
    let (header, real) = real.split_at(real.len() - 1952);
    let entry = |raw: &[u8]| {
      format!("{ed25519}.{}", BASE64.encode(&[header, raw].concat()))
    };
    let weak = RootKeyError::PostQuantumWeak;
    assert_eq!(
      root_key_id(&entry(real)).unwrap(),
      fixture::ROOT_KEY_ID
    );

    // The placeholders: zeros, ones, zeros behind a real `rho`, and
    // 512 in every coefficient of `t1` (`00 02 08 20 80`, 4 of them).
    let mut zero_t1 = real.to_vec();
    zero_t1[32..].fill(0);
    let mut all_512 = real.to_vec();
    for bytes in all_512[32..].as_chunks_mut::<5>().0 {
      *bytes = [0x00, 0x02, 0x08, 0x20, 0x80];
    }
    for raw in [vec![0; 1952], vec![0xff; 1952], zero_t1, all_512] {
      let entry = entry(&raw);
      assert_eq!(root_key_id(&entry), Err(weak.clone()));
      assert_eq!(root_key_post_quantum(&entry), Err(weak.clone()));
      assert_eq!(root_key_bytes(&entry), Err(weak.clone()));
      assert_eq!(
        check_root_keys(&[&entry]),
        Err(RootKeysError::Key {
          position: 1,
          error: weak.clone()
        })
      );
      // No key verifies under it: not the one the root signed, and
      // not next to the root given as its Ed25519 key alone.
      for roots in [vec![entry.as_str()], vec![fixture::ROOT, &entry]]
      {
        for supporter_key in [key(), hybrid_key()] {
          assert_eq!(
            supporter_key.verify(&roots),
            Err(VerifyError::RootKey {
              position: roots.len(),
              error: weak.clone()
            })
          );
        }
      }
      // mogh_pki takes the bytes as FIPS 204 does: this check is
      // the one of a root key.
      PqPublicKey::from_raw_bytes(&raw).unwrap();
    }
    assert_eq!(
      weak.to_string(),
      "The post-quantum key of the root key is no generated ML-DSA-65 key: anyone signs under it"
    );

    // `rho` is not looked at: zeroed, the key is still one.
    let mut zero_rho = real.to_vec();
    zero_rho[..32].fill(0);
    assert_eq!(
      root_key_id(&entry(&zero_rho)).unwrap(),
      fixture::ROOT_KEY_ID
    );
    // A part of `t1` zeroed: refused once more than half of its
    // 1536 coefficients are near 0, 512 or 1024 (the shared vectors
    // have the exact count). 600 bytes are 480 coefficients, 1200
    // are 960, and one in 8 of the others is there too.
    let mut partly = real.to_vec();
    partly[32..32 + 600].fill(0);
    assert_eq!(
      root_key_id(&entry(&partly)).unwrap(),
      fixture::ROOT_KEY_ID
    );
    partly[32..32 + 1200].fill(0);
    assert_eq!(root_key_id(&entry(&partly)), Err(weak));
  }

  #[test]
  fn an_apps_hybrid_root_keys_are_checked() {
    let one = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    let two = hybrid_root_key_of_seed(&[10; 32]).unwrap();
    let (one_ed25519, _) = one.split_once('.').unwrap();
    let ids = check_root_keys(&[&one, &two]).unwrap();
    assert_eq!(
      ids,
      [root_key_id(&one).unwrap(), root_key_id(&two).unwrap()]
    );
    assert_eq!(ids[0], root_key_id(one_ed25519).unwrap());
    // A root key is listed one way.
    assert_eq!(
      check_root_keys(&[&one, one_ed25519]),
      Err(RootKeysError::Duplicate(ids[0].clone()))
    );
    assert_eq!(
      check_root_keys(&[one_ed25519, &one]),
      Err(RootKeysError::Duplicate(ids[0].clone()))
    );
    // The test root is refused given either way.
    assert_eq!(
      check_root_keys(&[&one, fixture::HYBRID_ROOT]),
      Err(RootKeysError::Fixture(fixture::ROOT_KEY_ID.into()))
    );
    assert_eq!(
      check_root_keys(&[&format!("{one_ed25519}.AAAA")]),
      Err(RootKeysError::Key {
        position: 1,
        error: RootKeyError::PostQuantumSpki
      })
    );
    // The ML-DSA-65 key of the test root is as public as its Ed25519
    // key: behind another root's Ed25519 key it is refused too.
    let (_, fixture_post_quantum) =
      fixture::HYBRID_ROOT.split_once('.').unwrap();
    let spliced = format!("{one_ed25519}.{fixture_post_quantum}");
    assert_eq!(root_key_id(&spliced).unwrap(), ids[0]);
    assert_eq!(
      check_root_keys(&[&two, &spliced]),
      Err(RootKeysError::FixturePostQuantum(ids[0].clone()))
    );
    assert_eq!(
      check_root_keys(&[&spliced]).unwrap_err().to_string(),
      format!(
        "The post-quantum key of the root key {} is the one of the test root of the fixture, which is public: a release never trusts it",
        ids[0]
      )
    );
    // What the server logs of a list: each root once, by what
    // verifies under it, and nothing while an entry is no key.
    use crate::root::root_keys_in_use;
    assert_eq!(
      root_keys_in_use(&[&one, fixture::ROOT, &two]).unwrap(),
      [
        format!("{} (Ed25519 and ML-DSA-65)", ids[0]),
        format!("{} (Ed25519)", fixture::ROOT_KEY_ID),
        format!("{} (Ed25519 and ML-DSA-65)", ids[1]),
      ]
    );
    for roots in [
      [fixture::ROOT, fixture::HYBRID_ROOT],
      [fixture::HYBRID_ROOT, fixture::ROOT],
    ] {
      assert_eq!(
        root_keys_in_use(&roots).unwrap(),
        [format!("{} (Ed25519 and ML-DSA-65)", fixture::ROOT_KEY_ID)]
      );
    }
    assert!(root_keys_in_use(&[]).unwrap().is_empty());
    assert_eq!(
      root_keys_in_use(&[fixture::ROOT, "not a key", ""]),
      Err((2, RootKeyError::Base64))
    );
    assert_eq!(
      RootKeyError::PostQuantumSpki.to_string(),
      "The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key"
    );
    assert_eq!(
      RootKeyError::PostQuantumBase64.to_string(),
      "The post-quantum key of the root key is not base64"
    );
  }

  /// A key names its root, and a root given as its Ed25519 key alone
  /// takes keys signed with Ed25519 alone, which a quantum computer
  /// signs for any name, whatever the other entries require. So the
  /// list of an app gives every root key with its ML-DSA-65 key, or
  /// none.
  #[test]
  fn an_apps_root_keys_have_an_ml_dsa_65_key_all_or_none() {
    let one = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    let two = hybrid_root_key_of_seed(&[10; 32]).unwrap();
    let (one_ed25519, _) = one.split_once('.').unwrap();
    let (two_ed25519, _) = two.split_once('.').unwrap();
    let rfc =
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    let [one_id, two_id, rfc_id] = [one.as_str(), &two, rfc]
      .map(|entry| root_key_id(entry).unwrap());
    // Every one with it, or none.
    assert_eq!(
      check_root_keys(&[&one, &two]),
      Ok(vec![one_id.clone(), two_id.clone()])
    );
    assert_eq!(
      check_root_keys(&[one_ed25519, two_ed25519, rfc]),
      Ok(vec![one_id.clone(), two_id.clone(), rfc_id.clone()])
    );
    // Only some: the others are named, in the order of the list,
    // wherever the ones with it stand.
    for (roots, without) in [
      (vec![one.as_str(), rfc], vec![rfc_id.clone()]),
      (vec![rfc, &one], vec![rfc_id.clone()]),
      (vec![rfc, &one, &two], vec![rfc_id.clone()]),
      (
        vec![two_ed25519, &one, rfc],
        vec![two_id.clone(), rfc_id.clone()],
      ),
    ] {
      assert_eq!(
        check_root_keys(&roots),
        Err(RootKeysError::PostQuantumMissing(without)),
        "{roots:?}"
      );
    }
    assert_eq!(
      check_root_keys(&[&one, two_ed25519])
        .unwrap_err()
        .to_string(),
      format!(
        "Only some root keys of the list have a post-quantum key: under the others ({two_id}) a quantum computer signs supporter keys for the whole app"
      )
    );
    // What is wrong with an entry itself is said first: a root key
    // given both ways is listed twice,
    assert_eq!(
      check_root_keys(&[&one, rfc, one_ed25519]),
      Err(RootKeysError::Duplicate(one_id))
    );
    // an entry is no key, wherever it stands,
    assert_eq!(
      check_root_keys(&[rfc, &one, "MCowBQYDK2VwAyEA"]),
      Err(RootKeysError::Key {
        position: 3,
        error: RootKeyError::Spki,
      })
    );
    // or the test root of the fixture.
    assert_eq!(
      check_root_keys(&[&one, fixture::ROOT]),
      Err(RootKeysError::Fixture(fixture::ROOT_KEY_ID.into()))
    );
  }

  #[test]
  fn keys_with_a_post_quantum_signature_are_minted_and_issued() {
    let minted = fixture::mint_hybrid(
      "cicada",
      "Ada Lovelace",
      Tier::Individual,
    );
    assert_eq!(minted.split('.').count(), 4);
    let key = SupporterKey::parse("cicada", &minted).unwrap();
    for root in [fixture::ROOT, fixture::HYBRID_ROOT] {
      let payload = key.verify(&[root]).unwrap();
      assert_eq!(payload.version, HYBRID_FORMAT_VERSION);
      assert_eq!(payload.app, "cicada");
      assert_eq!(payload.name, "Ada Lovelace");
      assert_eq!(payload.tier, Tier::Individual);
    }
    // The same supporter, id and instance key as the key minted
    // without the signature.
    let classical = SupporterKey::parse(
      "cicada",
      &fixture::mint("cicada", "Ada Lovelace", Tier::Individual),
    )
    .unwrap();
    assert_eq!(
      key.instance_public_key(),
      classical.instance_public_key()
    );
    assert_eq!(
      key.decode_payload().unwrap().id,
      classical.decode_payload().unwrap().id
    );
    // The signature is randomized: another string, the same key.
    let again = fixture::mint_hybrid(
      "cicada",
      "Ada Lovelace",
      Tier::Individual,
    );
    assert_ne!(minted, again);
    assert_eq!(
      minted.rsplitn(2, '.').last(),
      again.rsplitn(2, '.').last()
    );
    SupporterKey::parse("cicada", &again)
      .unwrap()
      .verify(&[fixture::HYBRID_ROOT])
      .unwrap();
    // It answers a nonce with both signatures.
    let answer = key.respond(&nonce()).unwrap();
    assert_eq!(answer.nonce_sig.len(), 86);
    assert_eq!(answer.nonce_sig_post_quantum.unwrap().len(), 4412);
    assert_eq!(answer.payload_sig_post_quantum.unwrap().len(), 4412);
    assert_eq!(
      answer.instance_public_key_post_quantum.unwrap().len(),
      2603
    );

    // Issued under another root: for that root alone.
    let root = hybrid_root_key_of_seed(&[9; 32]).unwrap();
    let mut payload = payload_with_version(2);
    // `61 6b 48` the key `k` and its 8 bytes: the id of that root.
    let at = payload.windows(3).position(|w| w == [0x61, 0x6b, 0x48]);
    let at = at.unwrap() + 3;
    payload[at..at + 8].copy_from_slice(
      &HEXLOWER
        .decode(root_key_id(&root).unwrap().as_bytes())
        .unwrap(),
    );
    let issued = issue_key(&[9; 32], &payload, &[3; 32]).unwrap();
    let issued = SupporterKey::parse(fixture::APP, &issued).unwrap();
    assert_eq!(issued.verify(&[&root]).unwrap().name, fixture::NAME);
    assert!(matches!(
      issued.verify(&[fixture::HYBRID_ROOT]),
      Err(VerifyError::UnknownRoot(_))
    ));
  }

  #[test]
  fn the_debug_of_a_hybrid_key_is_redacted() {
    let [_, _, i1, _] = hybrid_parts();
    let debug = format!("{:?}", hybrid_key());
    assert!(
      debug.contains("post_quantum_signature: true"),
      "{debug}"
    );
    assert!(!debug.contains(i1), "{debug}");
    assert!(
      !debug.contains(&HEXLOWER.encode(&instance_seed())),
      "{debug}"
    );
    assert!(
      format!("{:?}", key())
        .contains("post_quantum_signature: false")
    );
    // A fourth part which is no signature: the error names the
    // part, never the key.
    let error = SupporterKey::parse(
      fixture::APP,
      &format!("{}.AAAA", fixture::KEY),
    )
    .unwrap_err();
    assert_eq!(
      error,
      ParseError::Length {
        part: "post-quantum root signature",
        expected: 3309,
        got: 3
      }
    );
    assert!(!error.to_string().contains(i1));
  }
}
