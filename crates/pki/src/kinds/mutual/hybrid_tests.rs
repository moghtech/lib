use aws_lc_rs::kem::{
  Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768,
};

use crate::{
  EncodedKeyPair, Pkcs8PrivateKey, PkiKind, SpkiPublicKey,
  pq::PinVerdict,
};

use super::*;

const PROLOGUE: &[u8] = b"prologue";

/// A new key pair, with an ML-DSA-65 key.
fn keys() -> EncodedKeyPair {
  let keys = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  assert!(keys.private.carries_post_quantum_key());
  keys
}

/// A key pair as before 4.2: the X25519 key alone.
fn classical_keys() -> EncodedKeyPair {
  let keys = keys();
  let private = Pkcs8PrivateKey::from_raw_bytes(
    PkiKind::Mutual,
    &keys.private.as_raw_bytes(PkiKind::Mutual).unwrap(),
  )
  .unwrap();
  assert!(!private.carries_post_quantum_key());
  EncodedKeyPair {
    private,
    public: keys.public,
  }
}

/// What a raw snow side seals in place of a proof: that it has no
/// ML-DSA-65 key.
const NO_KEY_PROOF: &[u8] = &[0];

/// What a proof is authenticated with.
const PROOF_AD: &[u8] = &[2];

/// The proof of a side with an ML-DSA-65 key: the key, and what it
/// signed, which is the text of the side's role followed by the
/// handshake hash. The tests write the text out, not the constants
/// of the handshake: the other side may run another version, which
/// has to sign and check the same.
#[track_caller]
fn assert_proves(
  proof: &[u8],
  keys: &EncodedKeyPair,
  role: &str,
  handshake_hash: &[u8],
) {
  assert_eq!(proof.len(), 1 + 1974 + 3309);
  assert_eq!(proof[0], 1);
  let (key, signature) = proof[1..].split_at(1974);
  let key = PqPublicKey::from_der(key).unwrap();
  let expected = keys.hybrid_public_key(PkiKind::Mutual).unwrap();
  assert_eq!(expected.post_quantum, Some(key.fingerprint()));
  let signed = [role.as_bytes(), handshake_hash].concat();
  key.verify(&signed, signature).unwrap();
}

/// The five messages of a handshake.
fn finish(
  initiator: &mut HybridNoiseHandshake,
  responder: &mut HybridNoiseHandshake,
) {
  for _ in 0..2 {
    responder
      .read_message(&initiator.next_message().unwrap())
      .unwrap();
    initiator
      .read_message(&responder.next_message().unwrap())
      .unwrap();
  }
  responder
    .read_message(&initiator.next_message().unwrap())
    .unwrap();
}

fn initiator(keys: &EncodedKeyPair) -> HybridNoiseHandshake {
  HybridNoiseHandshake::new_initiator(keys.private.as_str(), PROLOGUE)
    .unwrap()
}

fn responder(keys: &EncodedKeyPair) -> HybridNoiseHandshake {
  HybridNoiseHandshake::new_responder(keys.private.as_str(), PROLOGUE)
    .unwrap()
}

/// The sessions of a finished handshake: the initiator's, the
/// responder's.
fn sessions() -> (NoiseSession, NoiseSession) {
  let mut initiator = initiator(&keys());
  let mut responder = responder(&keys());
  finish(&mut initiator, &mut responder);
  (
    initiator.into_session().unwrap(),
    responder.into_session().unwrap(),
  )
}

fn public_key(raw: &[u8]) -> SpkiPublicKey {
  SpkiPublicKey::from_raw_bytes(PkiKind::Mutual, raw).unwrap()
}

/// A raw snow handshake of the documented parameters, for the tests
/// which do one side by hand.
fn raw_builder() -> snow::Builder<'static> {
  snow::Builder::new(
    "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s".parse().unwrap(),
  )
}

#[test]
fn hybrid_handshake_exchanges_public_keys_and_starts_a_session() {
  let (client, server) = (keys(), keys());
  let mut initiator = initiator(&client);
  let mut responder = responder(&server);

  // No session, and no key of the other side, before its time.
  assert!(!initiator.is_finished());
  assert!(initiator.remote_public_key().is_err());
  assert!(responder.remote_public_key().is_err());

  // An X25519 key, and the ML-KEM-768 key behind a tag.
  let m1 = initiator.next_message().unwrap();
  assert_eq!(m1.len(), 32 + 1184 + 16);
  responder.read_message(&m1).unwrap();
  assert!(responder.remote_public_key().is_err());

  // An X25519 key, the static key and the ML-KEM-768 ciphertext,
  // each behind a tag.
  let m2 = responder.next_message().unwrap();
  assert_eq!(m2.len(), 32 + (32 + 16) + (1088 + 16));
  initiator.read_message(&m2).unwrap();
  // The initiator has the responder's public key after m2.
  assert_eq!(
    public_key(initiator.remote_public_key().unwrap()),
    server.public
  );
  assert!(!initiator.is_finished());

  // The static key and an empty payload, each behind a tag.
  let m3 = initiator.next_message().unwrap();
  assert_eq!(m3.len(), (32 + 16) + 16);
  responder.read_message(&m3).unwrap();
  // The responder has the initiator's public key after m3.
  assert_eq!(
    public_key(responder.remote_public_key().unwrap()),
    client.public
  );
  // Neither side is finished, or knows who the other one is,
  // before the proofs.
  assert!(!initiator.is_finished());
  assert!(!responder.is_finished());
  assert!(initiator.remote_hybrid_public_key().is_err());
  assert!(responder.remote_hybrid_public_key().is_err());

  // The responder's proof: a byte for its form, the spki der of
  // its ML-DSA-65 key and the signature, behind a tag.
  let m4 = responder.next_message().unwrap();
  assert_eq!(m4.len(), 1 + 1974 + 3309 + 16);
  initiator.read_message(&m4).unwrap();
  assert_eq!(
    initiator.remote_hybrid_public_key().unwrap(),
    server.hybrid_public_key(PkiKind::Mutual).unwrap()
  );
  assert!(responder.remote_hybrid_public_key().is_err());
  assert!(!initiator.is_finished());

  // The initiator's proof.
  let m5 = initiator.next_message().unwrap();
  assert_eq!(m5.len(), 1 + 1974 + 3309 + 16);
  assert!(initiator.is_finished());
  assert!(!responder.is_finished());
  responder.read_message(&m5).unwrap();
  assert!(responder.is_finished());
  assert_eq!(
    responder.remote_hybrid_public_key().unwrap(),
    client.hybrid_public_key(PkiKind::Mutual).unwrap()
  );
  // The X25519 keys are still there.
  assert_eq!(
    public_key(initiator.remote_public_key().unwrap()),
    server.public
  );
  assert_eq!(
    public_key(responder.remote_public_key().unwrap()),
    client.public
  );

  let mut initiator = initiator.into_session().unwrap();
  let mut responder = responder.into_session().unwrap();
  for round in 0..3u8 {
    let sealed = initiator.seal(&[round, 1]).unwrap();
    assert_ne!(&sealed[..2], &[round, 1]);
    assert_eq!(responder.open(&sealed).unwrap(), [round, 1]);
    let sealed = responder.seal(&[round, 2, 3]).unwrap();
    assert_eq!(initiator.open(&sealed).unwrap(), [round, 2, 3]);
  }
}

/// The handshake holds its state across the awaits of a login, and
/// the two directions of a session go to the two halves of a socket.
#[test]
fn handshake_and_session_are_send() {
  fn assert_send<T: Send>() {}
  fn assert_send_sync<T: Send + Sync>() {}
  assert_send::<HybridNoiseHandshake>();
  assert_send_sync::<NoiseSession>();
  assert_send_sync::<SessionSealer>();
  assert_send_sync::<SessionOpener>();
}

#[test]
fn hybrid_handshake_keeps_its_order() {
  let (client, server) = (keys(), keys());
  let mut initiator = initiator(&client);
  let mut responder = responder(&server);

  // The initiator writes first, the responder reads first.
  assert!(responder.next_message().is_err());
  assert!(initiator.read_message(&[0; 64]).is_err());
  assert!(initiator.into_session().is_err());

  let mut initiator = self::initiator(&client);
  let m1 = initiator.next_message().unwrap();
  // Not twice in a row.
  assert!(initiator.next_message().is_err());
  responder.read_message(&m1).unwrap();
  assert!(responder.read_message(&m1).is_err());
  let m2 = responder.next_message().unwrap();
  assert!(responder.next_message().is_err());
  initiator.read_message(&m2).unwrap();
  let m3 = initiator.next_message().unwrap();
  // The initiator reads the responder's proof before it writes its
  // own.
  assert!(initiator.next_message().is_err());
  // The responder writes its proof once it read the third message.
  assert!(responder.next_message().is_err());
  responder.read_message(&m3).unwrap();
  assert!(responder.read_message(&m3).is_err());
  let m4 = responder.next_message().unwrap();
  assert!(responder.next_message().is_err());
  initiator.read_message(&m4).unwrap();
  assert!(initiator.read_message(&m4).is_err());
  let m5 = initiator.next_message().unwrap();
  responder.read_message(&m5).unwrap();

  // Nothing after the fifth message.
  assert!(initiator.next_message().is_err());
  assert!(responder.next_message().is_err());
  assert!(initiator.read_message(&m4).is_err());
  assert!(responder.read_message(&m5).is_err());
  initiator.into_session().unwrap();
  responder.into_session().unwrap();
}

/// A session only starts after the fifth message, on both sides:
/// not after the Noise messages, and not for a side which did not
/// read the other's proof.
#[test]
fn no_session_before_the_handshake_is_finished() {
  // How many messages went both ways before the session is asked
  // for.
  for messages in 0..5 {
    let mut initiator = initiator(&keys());
    let mut responder = responder(&keys());
    for message in 0..messages {
      if message % 2 == 0 {
        responder
          .read_message(&initiator.next_message().unwrap())
          .unwrap();
      } else {
        initiator
          .read_message(&responder.next_message().unwrap())
          .unwrap();
      }
    }
    for side in [initiator, responder] {
      assert!(!side.is_finished(), "after {messages} messages");
      let e = side.into_session().unwrap_err();
      assert!(
        format!("{e:#}").contains("not finished"),
        "after {messages} messages: {e:#}"
      );
    }
  }
  // The initiator wrote its last message, the responder did not
  // read it.
  let mut initiator = initiator(&keys());
  let mut responder = responder(&keys());
  for _ in 0..2 {
    responder
      .read_message(&initiator.next_message().unwrap())
      .unwrap();
    initiator
      .read_message(&responder.next_message().unwrap())
      .unwrap();
  }
  initiator.next_message().unwrap();
  assert!(initiator.is_finished());
  assert!(responder.into_session().is_err());
}

#[test]
fn hybrid_handshake_rejects_tampered_messages() {
  let (client, server) = (keys(), keys());
  // Every part of every message: the X25519 keys, the ML-KEM key
  // and ciphertext, the static keys, the tags.
  // And of the proofs: the byte for the form, the ML-DSA-65 key,
  // the signature, the tag.
  for (message, positions) in [
    (1, vec![0, 31, 32, 600, 1215, 1216, 1231]),
    (2, vec![0, 31, 32, 79, 80, 600, 1167, 1168, 1183]),
    (3, vec![0, 31, 47, 48, 63]),
    (4, vec![0, 1, 1000, 1974, 1975, 3000, 5283, 5284, 5299]),
    (5, vec![0, 1, 1000, 1974, 1975, 3000, 5283, 5284, 5299]),
  ] {
    for position in positions {
      let mut initiator = initiator(&client);
      let mut responder = responder(&server);
      let tamper = |mut bytes: Vec<u8>| {
        bytes[position] ^= 0x01;
        bytes
      };
      let m1 = initiator.next_message().unwrap();
      if message == 1 {
        let e = responder.read_message(&tamper(m1)).unwrap_err();
        assert!(e.downcast_ref::<LegacyHandshake>().is_none());
        continue;
      }
      responder.read_message(&m1).unwrap();
      let m2 = responder.next_message().unwrap();
      if message == 2 {
        assert!(
          initiator.read_message(&tamper(m2)).is_err(),
          "m2 at {position}"
        );
        continue;
      }
      initiator.read_message(&m2).unwrap();
      let m3 = initiator.next_message().unwrap();
      if message == 3 {
        assert!(
          responder.read_message(&tamper(m3)).is_err(),
          "m3 at {position}"
        );
        assert!(responder.into_session().is_err());
        continue;
      }
      responder.read_message(&m3).unwrap();
      let m4 = responder.next_message().unwrap();
      if message == 4 {
        assert!(
          initiator.read_message(&tamper(m4.clone())).is_err(),
          "m4 at {position}"
        );
        // Over: the genuine proof is no longer taken either.
        assert!(initiator.read_message(&m4).is_err());
        assert!(initiator.next_message().is_err());
        assert!(initiator.into_session().is_err());
        continue;
      }
      initiator.read_message(&m4).unwrap();
      let m5 = initiator.next_message().unwrap();
      assert!(
        responder.read_message(&tamper(m5.clone())).is_err(),
        "m5 at {position}"
      );
      assert!(responder.read_message(&m5).is_err());
      assert!(responder.into_session().is_err());
    }
  }

  // Cut short, or with something added.
  let mut initiator = initiator(&client);
  let m1 = initiator.next_message().unwrap();
  for wrong in [&m1[..m1.len() - 1], &[m1.as_slice(), &[0]].concat()]
  {
    assert!(responder(&server).read_message(wrong).is_err());
  }
  assert!(
    responder(&server).read_message(&vec![0u8; 65536]).is_err()
  );
  assert!(responder(&server).read_message(&[]).is_err());
}

/// The prologue binds the handshake to what both sides know of the
/// connection: a responder given another one fails on the first
/// message, which is no message of the handshake before 4.2.
#[test]
fn hybrid_handshake_needs_the_same_prologue() {
  let (client, server) = (keys(), keys());
  let mut initiator = initiator(&client);
  let mut responder = HybridNoiseHandshake::new_responder(
    server.private.as_str(),
    b"another prologue",
  )
  .unwrap();
  let e = responder
    .read_message(&initiator.next_message().unwrap())
    .unwrap_err();
  assert!(e.downcast_ref::<LegacyHandshake>().is_none(), "{e:#}");
}

/// The handshake before 4.2 and this one don't speak to each other:
/// the responder here names the first message of the old one, and
/// the old responder can't read the first message of this one.
#[test]
#[allow(deprecated)]
fn the_handshake_before_4_2_is_told_apart() {
  use crate::mutual::MutualNoiseHandshake;
  let (client, server) = (keys(), keys());

  let mut legacy = MutualNoiseHandshake::new_initiator(
    client.private.as_str(),
    PROLOGUE,
  )
  .unwrap();
  let m1 = legacy.next_message().unwrap();
  assert_eq!(m1.len(), 32);
  let e = responder(&server).read_message(&m1).unwrap_err();
  assert_eq!(
    e.downcast_ref::<LegacyHandshake>(),
    Some(&LegacyHandshake)
  );
  // Also behind a context.
  let e = e.context("[Server] Failed to read handshake message 1");
  assert!(e.downcast_ref::<LegacyHandshake>().is_some());

  let mut legacy = MutualNoiseHandshake::new_responder(
    server.private.as_str(),
    PROLOGUE,
  )
  .unwrap();
  let m1 = initiator(&client).next_message().unwrap();
  assert!(legacy.read_message(&m1).is_err());
}

/// The responder's side, done by hand with snow and ML-KEM as
/// documented: the first message carries an ML-KEM-768 key, the
/// second the ciphertext for it, and the secret is the pre shared key
/// of the third. With another pre shared key the handshake fails, so
/// the ML-KEM secret is in the keys of the session.
#[test]
fn the_responder_mixes_the_ml_kem_secret_in() {
  let server = keys();
  for right_secret in [false, true] {
    let raw_keys = raw_builder().generate_keypair().unwrap();
    let mut raw = raw_builder()
      .local_private_key(&raw_keys.private)
      .unwrap()
      .prologue(PROLOGUE)
      .unwrap()
      .build_initiator()
      .unwrap();
    let mut responder = responder(&server);
    let mut buf = vec![0u8; 8192];

    let kem = DecapsulationKey::generate(&ML_KEM_768).unwrap();
    let kem_public =
      kem.encapsulation_key().unwrap().key_bytes().unwrap();
    let written =
      raw.write_message(kem_public.as_ref(), &mut buf).unwrap();
    responder.read_message(&buf[..written]).unwrap();

    let m2 = responder.next_message().unwrap();
    let read = raw.read_message(&m2, &mut buf).unwrap();
    assert_eq!(read, 1088);
    let secret =
      kem.decapsulate(Ciphertext::from(&buf[..read])).unwrap();
    if right_secret {
      raw.set_psk(3, secret.as_ref()).unwrap();
    } else {
      raw.set_psk(3, &[7; 32]).unwrap();
    }
    let written = raw.write_message(&[], &mut buf).unwrap();
    let read = responder.read_message(&buf[..written]);
    if !right_secret {
      assert!(read.is_err());
      continue;
    }
    read.unwrap();
    assert_eq!(
      responder.remote_public_key().unwrap(),
      raw_keys.public
    );

    // The proofs are the first Noise transport message of each
    // direction, authenticated as a proof.
    let handshake_hash = raw.get_handshake_hash().to_vec();
    let mut raw = raw.into_transport_mode().unwrap();
    let m4 = responder.next_message().unwrap();
    let read = raw
      .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
      .unwrap();
    assert_proves(
      &buf[..read],
      &server,
      "mogh_pki hybrid handshake v1, responder: ",
      &handshake_hash,
    );
    let written = raw
      .write_message_with_additional_data(
        PROOF_AD,
        NO_KEY_PROOF,
        &mut buf,
      )
      .unwrap();
    responder.read_message(&buf[..written]).unwrap();
    // The raw side proved no ML-DSA-65 key.
    let remote = responder.remote_hybrid_public_key().unwrap();
    assert_eq!(remote.public_key, public_key(&raw_keys.public));
    assert_eq!(remote.post_quantum, None);

    // A sealed message is one Noise transport message per part,
    // authenticated with whether it is the last part.
    let mut session = responder.into_session().unwrap();
    let written = raw
      .write_message_with_additional_data(&[1], b"hello", &mut buf)
      .unwrap();
    assert_eq!(session.open(&buf[..written]).unwrap(), b"hello");
    let sealed = session.seal(b"hi").unwrap();
    let read = raw
      .read_message_with_additional_data(&[1], &sealed, &mut buf)
      .unwrap();
    assert_eq!(&buf[..read], b"hi");
  }
}

/// [the_responder_mixes_the_ml_kem_secret_in], for the initiator.
#[test]
fn the_initiator_mixes_the_ml_kem_secret_in() {
  let client = keys();
  for right_secret in [false, true] {
    let raw_keys = raw_builder().generate_keypair().unwrap();
    let mut raw = raw_builder()
      .local_private_key(&raw_keys.private)
      .unwrap()
      .prologue(PROLOGUE)
      .unwrap()
      .build_responder()
      .unwrap();
    let mut initiator = initiator(&client);
    let mut buf = vec![0u8; 8192];

    let m1 = initiator.next_message().unwrap();
    let read = raw.read_message(&m1, &mut buf).unwrap();
    assert_eq!(read, 1184);
    let (ciphertext, secret) =
      EncapsulationKey::new(&ML_KEM_768, &buf[..read])
        .unwrap()
        .encapsulate()
        .unwrap();
    let written =
      raw.write_message(ciphertext.as_ref(), &mut buf).unwrap();
    initiator.read_message(&buf[..written]).unwrap();
    assert_eq!(
      initiator.remote_public_key().unwrap(),
      raw_keys.public
    );

    if right_secret {
      raw.set_psk(3, secret.as_ref()).unwrap();
    } else {
      raw.set_psk(3, &[7; 32]).unwrap();
    }
    let m3 = initiator.next_message().unwrap();
    let read = raw.read_message(&m3, &mut buf);
    if !right_secret {
      assert!(read.is_err());
      continue;
    }
    assert_eq!(read.unwrap(), 0);

    let handshake_hash = raw.get_handshake_hash().to_vec();
    let mut raw = raw.into_transport_mode().unwrap();
    let written = raw
      .write_message_with_additional_data(
        PROOF_AD,
        NO_KEY_PROOF,
        &mut buf,
      )
      .unwrap();
    initiator.read_message(&buf[..written]).unwrap();
    assert_eq!(
      initiator.remote_hybrid_public_key().unwrap().post_quantum,
      None
    );
    let m5 = initiator.next_message().unwrap();
    let read = raw
      .read_message_with_additional_data(PROOF_AD, &m5, &mut buf)
      .unwrap();
    assert_proves(
      &buf[..read],
      &client,
      "mogh_pki hybrid handshake v1, initiator: ",
      &handshake_hash,
    );
    let mut session = initiator.into_session().unwrap();
    let sealed = session.seal(b"hello").unwrap();
    let read = raw
      .read_message_with_additional_data(&[1], &sealed, &mut buf)
      .unwrap();
    assert_eq!(&buf[..read], b"hello");
  }
}

/// What the other side sends in place of the ML-KEM key or
/// ciphertext is refused when it isn't one.
#[test]
fn hybrid_handshake_refuses_what_is_no_ml_kem_value() {
  let (client, server) = (keys(), keys());
  let raw_keys = raw_builder().generate_keypair().unwrap();
  let mut buf = vec![0u8; 4096];

  // No key at all, one of another length (ML-KEM-512), and one of
  // the right length which is no key (its numbers are out of range).
  for (payload, expected) in [
    (Vec::new(), "Expected an ML-KEM-768 key"),
    (vec![1u8; 800], "Expected an ML-KEM-768 key"),
    (vec![0xffu8; 1184], "is invalid"),
  ] {
    let mut raw = raw_builder()
      .local_private_key(&raw_keys.private)
      .unwrap()
      .prologue(PROLOGUE)
      .unwrap()
      .build_initiator()
      .unwrap();
    let written = raw.write_message(&payload, &mut buf).unwrap();
    let e = responder(&server)
      .read_message(&buf[..written])
      .unwrap_err();
    assert!(format!("{e:#}").contains(expected), "{e:#}");
  }

  // A ciphertext of another length.
  let mut raw = raw_builder()
    .local_private_key(&raw_keys.private)
    .unwrap()
    .prologue(PROLOGUE)
    .unwrap()
    .build_responder()
    .unwrap();
  let mut initiator = initiator(&client);
  let m1 = initiator.next_message().unwrap();
  raw.read_message(&m1, &mut buf).unwrap();
  let written = raw.write_message(&[1u8; 768], &mut buf).unwrap();
  let e = initiator.read_message(&buf[..written]).unwrap_err();
  assert!(
    format!("{e:#}").contains("Expected an ML-KEM-768 ciphertext"),
    "{e:#}"
  );

  // A third message with a payload.
  let mut raw = raw_builder()
    .local_private_key(&raw_keys.private)
    .unwrap()
    .prologue(PROLOGUE)
    .unwrap()
    .build_initiator()
    .unwrap();
  let mut responder = responder(&server);
  let kem = DecapsulationKey::generate(&ML_KEM_768).unwrap();
  let kem_public =
    kem.encapsulation_key().unwrap().key_bytes().unwrap();
  let written =
    raw.write_message(kem_public.as_ref(), &mut buf).unwrap();
  responder.read_message(&buf[..written]).unwrap();
  let m2 = responder.next_message().unwrap();
  let read = raw.read_message(&m2, &mut buf).unwrap();
  let secret =
    kem.decapsulate(Ciphertext::from(&buf[..read])).unwrap();
  raw.set_psk(3, secret.as_ref()).unwrap();
  let written = raw.write_message(b"extra", &mut buf).unwrap();
  let e = responder.read_message(&buf[..written]).unwrap_err();
  assert!(format!("{e:#}").contains("Expected no payload"), "{e:#}");
}

/// A side claiming a low order static key (for which no private key
/// is needed) gets no session, also when its key is never asked for.
#[test]
fn hybrid_refuses_a_low_order_initiator_key() {
  use crate::kinds::tests::{FORGED, forging_builder_for};
  let server = keys();
  let mut forged = forging_builder_for(HYBRID)
    .local_private_key(&FORGED)
    .unwrap()
    .prologue(PROLOGUE)
    .unwrap()
    .build_initiator()
    .unwrap();
  let mut responder = responder(&server);
  let mut buf = vec![0u8; 4096];

  let kem = DecapsulationKey::generate(&ML_KEM_768).unwrap();
  let kem_public =
    kem.encapsulation_key().unwrap().key_bytes().unwrap();
  let written =
    forged.write_message(kem_public.as_ref(), &mut buf).unwrap();
  responder.read_message(&buf[..written]).unwrap();
  let m2 = responder.next_message().unwrap();
  let read = forged.read_message(&m2, &mut buf).unwrap();
  let secret =
    kem.decapsulate(Ciphertext::from(&buf[..read])).unwrap();
  forged.set_psk(3, secret.as_ref()).unwrap();
  let written = forged.write_message(&[], &mut buf).unwrap();
  // The forged handshake completes as far as Noise goes, but the
  // claimed key is refused, and nothing comes after it: no proof,
  // no session.
  let e = responder.read_message(&buf[..written]).unwrap_err();
  assert!(format!("{e:#}").contains("low order"), "{e:#}");
  assert!(!responder.is_finished());
  assert!(responder.remote_public_key().is_err());
  assert!(responder.next_message().is_err());
  assert!(responder.into_session().is_err());
}

#[test]
fn sessions_carry_messages_of_any_length() {
  let (mut initiator, mut responder) = sessions();
  // Around the length of one part (65519 bytes), of two, and more.
  for len in [
    0, 1, 2, 65518, 65519, 65520, 131037, 131038, 131039, 1_000_003,
  ] {
    let message: Vec<u8> =
      (0..len).map(|i| (i % 251) as u8).collect();
    let sealed = initiator.seal(&message).unwrap();
    assert_eq!(sealed.len(), sealed_len(len), "{len}");
    assert_eq!(responder.open(&sealed).unwrap(), message, "{len}");
    let sealed = responder.seal(&message).unwrap();
    assert_eq!(initiator.open(&sealed).unwrap(), message, "{len}");
  }
  assert_eq!(sealed_len(0), 16);
  assert_eq!(sealed_len(1), 17);
  assert_eq!(sealed_len(65519), 65535);
  assert_eq!(sealed_len(65520), 65520 + 32);
  assert_eq!(sealed_len(16 << 20), (16 << 20) + 257 * 16);
}

/// What an opener takes: the next message the other side sealed,
/// whole and unchanged. Anything somebody in between could make of
/// the sealed messages is refused, and the session is over then.
#[test]
fn sessions_open_only_the_next_message_whole_and_unchanged() {
  // One part, exactly one part, and three parts.
  let short = vec![1u8; 10];
  let one_part = vec![2u8; 65519];
  let long = vec![3u8; 150_000];

  // What is made of the sealed forms of `first` and `second`, and
  // given to the opener in place of `first`.
  type Tamper = fn(Vec<u8>, Vec<u8>) -> Vec<u8>;
  let cases: Vec<(&str, Tamper)> = vec![
    ("first byte changed", |mut first, _| {
      first[0] ^= 1;
      first
    }),
    ("last byte changed", |mut first, _| {
      *first.last_mut().unwrap() ^= 1;
      first
    }),
    ("a byte of the second part changed", |mut first, _| {
      let position = 70_000.min(first.len() - 1);
      first[position] ^= 1;
      first
    }),
    ("left out", |_, second| second),
    ("a byte cut off", |mut first, _| {
      first.pop();
      first
    }),
    ("a byte added", |mut first, _| {
      first.push(0);
      first
    }),
    ("the last part cut off", |mut first, _| {
      let keep = (first.len() - 1) / 65535 * 65535;
      first.truncate(keep);
      first
    }),
    ("the first part alone", |mut first, _| {
      first.truncate(65535);
      first
    }),
    ("joined with the next", |mut first, second| {
      first.extend(second);
      first
    }),
    ("empty", |_, _| Vec::new()),
  ];
  for message in [&short, &one_part, &long] {
    for (name, tamper) in &cases {
      let (mut initiator, mut responder) = sessions();
      let first = initiator.seal(message).unwrap();
      let second = initiator.seal(b"next").unwrap();
      let tampered = tamper(first.clone(), second.clone());
      if tampered == first {
        // Nothing to cut from a message of one part.
        continue;
      }
      let len = message.len();
      assert!(responder.open(&tampered).is_err(), "{name} ({len})");
      // The session is over: also what is genuine is refused.
      let e = responder.open(&first).unwrap_err();
      assert!(format!("{e:#}").contains("before"), "{name}: {e:#}");
      assert!(responder.open(&second).is_err(), "{name} ({len})");
    }
  }

  // Twice.
  let (mut initiator, mut responder) = sessions();
  let sealed = initiator.seal(b"once").unwrap();
  assert_eq!(responder.open(&sealed).unwrap(), b"once");
  assert!(responder.open(&sealed).is_err());

  // Sent back to who sealed it.
  let (mut initiator, _responder) = sessions();
  let sealed = initiator.seal(b"mine").unwrap();
  assert!(initiator.open(&sealed).is_err());

  // Of another session, also between the same two keys.
  let (mut initiator, _) = sessions();
  let (_, mut responder) = sessions();
  let sealed = initiator.seal(b"elsewhere").unwrap();
  assert!(responder.open(&sealed).is_err());

  // The two directions don't depend on each other: one keeps
  // working when the other failed.
  let (mut initiator, mut responder) = sessions();
  assert!(responder.open(&[0; 32]).is_err());
  let sealed = responder.seal(b"still").unwrap();
  assert_eq!(initiator.open(&sealed).unwrap(), b"still");
}

/// The two halves of a session work from two tasks at once, each
/// counting its own messages.
#[test]
fn split_sessions_work_in_both_directions_at_once() {
  let (initiator, responder) = sessions();
  let (mut initiator_sealer, mut initiator_opener) =
    initiator.split();
  let (mut responder_sealer, mut responder_opener) =
    responder.split();
  let (to_responder, from_initiator) = std::sync::mpsc::channel();
  let (to_initiator, from_responder) = std::sync::mpsc::channel();
  const COUNT: u32 = 500;
  std::thread::scope(|scope| {
    scope.spawn(move || {
      for i in 0..COUNT {
        let sealed = initiator_sealer.seal(&i.to_be_bytes()).unwrap();
        to_responder.send(sealed).unwrap();
      }
    });
    scope.spawn(move || {
      for i in 0..COUNT {
        let sealed =
          responder_sealer.seal(&(i * 2).to_be_bytes()).unwrap();
        to_initiator.send(sealed).unwrap();
      }
    });
    scope.spawn(move || {
      for i in 0..COUNT {
        let sealed = from_initiator.recv().unwrap();
        assert_eq!(
          responder_opener.open(&sealed).unwrap(),
          i.to_be_bytes()
        );
      }
    });
    scope.spawn(move || {
      for i in 0..COUNT {
        let sealed = from_responder.recv().unwrap();
        assert_eq!(
          initiator_opener.open(&sealed).unwrap(),
          (i * 2).to_be_bytes()
        );
      }
    });
  });
}

/// The proofs, with and without an ML-DSA-65 key on each side: each
/// side learns the key the other one proved, and what a pin makes of
/// it.
#[test]
fn each_side_learns_the_post_quantum_key_the_other_proved() {
  for (client_hybrid, server_hybrid) in
    [(true, true), (true, false), (false, true), (false, false)]
  {
    let client = if client_hybrid {
      keys()
    } else {
      classical_keys()
    };
    let server = if server_hybrid {
      keys()
    } else {
      classical_keys()
    };
    let mut initiator = initiator(&client);
    let mut responder = responder(&server);
    assert_eq!(initiator.proves_post_quantum_key(), client_hybrid);
    assert_eq!(responder.proves_post_quantum_key(), server_hybrid);
    finish(&mut initiator, &mut responder);

    let proved_client = responder.remote_hybrid_public_key().unwrap();
    let proved_server = initiator.remote_hybrid_public_key().unwrap();
    assert_eq!(
      proved_client,
      client.hybrid_public_key(PkiKind::Mutual).unwrap()
    );
    assert_eq!(
      proved_server,
      server.hybrid_public_key(PkiKind::Mutual).unwrap()
    );
    assert_eq!(proved_client.is_post_quantum(), client_hybrid);
    assert_eq!(proved_server.is_post_quantum(), server_hybrid);

    // A pin of the X25519 key alone takes the side either way, and
    // tells when there is an ML-DSA-65 key to pin.
    let classical_pin = proved_server.to_classical();
    assert_eq!(
      classical_pin.check(&proved_server),
      if server_hybrid {
        PinVerdict::MatchUnpinned
      } else {
        PinVerdict::Match
      }
    );
    // A pin of both keys takes the side only with its ML-DSA-65
    // key.
    let hybrid_pin = keys()
      .hybrid_public_key(PkiKind::Mutual)
      .map(|mut pin| {
        pin.public_key = server.public.clone();
        pin
      })
      .unwrap();
    assert_eq!(
      hybrid_pin.check(&proved_server),
      PinVerdict::PostQuantumRequired
    );

    // The session works whatever was proved.
    let mut initiator = initiator.into_session().unwrap();
    let mut responder = responder.into_session().unwrap();
    let sealed = initiator.seal(b"hello").unwrap();
    assert_eq!(responder.open(&sealed).unwrap(), b"hello");
    let sealed = responder.seal(b"hi").unwrap();
    assert_eq!(initiator.open(&sealed).unwrap(), b"hi");
  }
}

/// A proof without an ML-DSA-65 key is 17 bytes.
#[test]
fn a_proof_without_a_post_quantum_key_is_short() {
  let mut initiator = initiator(&classical_keys());
  let mut responder = responder(&classical_keys());
  for _ in 0..1 {
    responder
      .read_message(&initiator.next_message().unwrap())
      .unwrap();
    initiator
      .read_message(&responder.next_message().unwrap())
      .unwrap();
  }
  responder
    .read_message(&initiator.next_message().unwrap())
    .unwrap();
  let m4 = responder.next_message().unwrap();
  assert_eq!(m4.len(), 1 + 16);
  initiator.read_message(&m4).unwrap();
  let m5 = initiator.next_message().unwrap();
  assert_eq!(m5.len(), 1 + 16);
  responder.read_message(&m5).unwrap();
}

/// The first three messages of a handshake between `client` and
/// `server`, ready for the proofs.
fn before_the_proofs(
  client: &EncodedKeyPair,
  server: &EncodedKeyPair,
) -> (HybridNoiseHandshake, HybridNoiseHandshake) {
  let mut initiator = initiator(client);
  let mut responder = responder(server);
  responder
    .read_message(&initiator.next_message().unwrap())
    .unwrap();
  initiator
    .read_message(&responder.next_message().unwrap())
    .unwrap();
  responder
    .read_message(&initiator.next_message().unwrap())
    .unwrap();
  (initiator, responder)
}

/// A raw snow initiator which did the three Noise messages with
/// `responder`, in transport mode: whoever holds the X25519 private
/// key of `client`, and nothing else of it.
fn raw_initiator_after_noise(
  client: &EncodedKeyPair,
  responder: &mut HybridNoiseHandshake,
) -> snow::TransportState {
  let private = client.private.as_raw_bytes(PkiKind::Mutual).unwrap();
  let mut raw = raw_builder()
    .local_private_key(&private)
    .unwrap()
    .prologue(PROLOGUE)
    .unwrap()
    .build_initiator()
    .unwrap();
  let mut buf = vec![0u8; 8192];
  let kem = DecapsulationKey::generate(&ML_KEM_768).unwrap();
  let kem_public =
    kem.encapsulation_key().unwrap().key_bytes().unwrap();
  let written =
    raw.write_message(kem_public.as_ref(), &mut buf).unwrap();
  responder.read_message(&buf[..written]).unwrap();
  let m2 = responder.next_message().unwrap();
  let read = raw.read_message(&m2, &mut buf).unwrap();
  let secret =
    kem.decapsulate(Ciphertext::from(&buf[..read])).unwrap();
  raw.set_psk(3, secret.as_ref()).unwrap();
  let written = raw.write_message(&[], &mut buf).unwrap();
  responder.read_message(&buf[..written]).unwrap();
  raw.into_transport_mode().unwrap()
}

/// Whoever holds the X25519 private key of a side, and not its
/// ML-DSA-65 key (what a quantum computer gives): the Noise messages
/// pass, the proof doesn't. Every proof they can make is refused or
/// names no key, which a pin of both keys refuses.
#[test]
fn the_x25519_key_alone_makes_no_proof() {
  let (client, server) = (keys(), keys());
  let client_pin = client.hybrid_public_key(PkiKind::Mutual).unwrap();
  let client_public = client
    .private
    .post_quantum_key(PkiKind::Mutual)
    .unwrap()
    .unwrap()
    .public_key()
    .to_der()
    .unwrap();
  let mut buf = vec![0u8; 8192];

  // No ML-DSA-65 key claimed: the handshake finishes, and the pin
  // tells.
  let mut responder = responder(&server);
  let mut raw = raw_initiator_after_noise(&client, &mut responder);
  let m4 = responder.next_message().unwrap();
  raw
    .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
    .unwrap();
  let written = raw
    .write_message_with_additional_data(
      PROOF_AD,
      NO_KEY_PROOF,
      &mut buf,
    )
    .unwrap();
  responder.read_message(&buf[..written]).unwrap();
  let proved = responder.remote_hybrid_public_key().unwrap();
  assert_eq!(proved.public_key, client.public);
  assert_eq!(
    client_pin.check(&proved),
    PinVerdict::PostQuantumRequired
  );
  // The pin of the X25519 key alone still takes them: nothing was
  // pinned to hold against it.
  assert_eq!(
    client_pin.to_classical().check(&proved),
    PinVerdict::Match
  );

  // The ML-DSA-65 key of the client claimed, with what can be had
  // for a signature without its private key.
  let other = keys();
  let other_key = other
    .private
    .post_quantum_key(PkiKind::Mutual)
    .unwrap()
    .unwrap();
  // A genuine proof of the client from another handshake with the
  // same server, in either role.
  let (mut elsewhere_initiator, mut elsewhere_responder) =
    before_the_proofs(&client, &server);
  let elsewhere_m4 = elsewhere_responder.next_message().unwrap();
  elsewhere_initiator.read_message(&elsewhere_m4).unwrap();
  let State::Proofs(elsewhere) = &elsewhere_initiator.state else {
    panic!("not in the proofs");
  };
  let elsewhere_signature = client
    .private
    .post_quantum_key(PkiKind::Mutual)
    .unwrap()
    .unwrap()
    .sign(&signed_by(true, &elsewhere.hash))
    .unwrap();

  type Forge = Box<dyn Fn(&[u8; 32]) -> Vec<u8>>;
  let forgeries: Vec<(&str, Forge)> = vec![
    (
      "no signature",
      Box::new({
        let key = client_public.clone();
        move |_| [&[1u8][..], &key, &[0u8; 3309]].concat()
      }),
    ),
    (
      "the signature of another key",
      Box::new({
        let key = client_public.clone();
        let signer = other
          .private
          .post_quantum_key(PkiKind::Mutual)
          .unwrap()
          .unwrap();
        move |hash| {
          let signature =
            signer.sign(&signed_by(true, hash)).unwrap();
          [&[1u8][..], &key, &signature].concat()
        }
      }),
    ),
    (
      "the signature of another handshake",
      Box::new({
        let key = client_public.clone();
        move |_| [&[1u8][..], &key, &elsewhere_signature].concat()
      }),
    ),
  ];
  for (name, forge) in forgeries {
    let mut responder = self::responder(&server);
    let mut raw = raw_initiator_after_noise(&client, &mut responder);
    let m4 = responder.next_message().unwrap();
    raw
      .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
      .unwrap();
    let State::Proofs(proofs) = &responder.state else {
      panic!("not in the proofs");
    };
    let proof = forge(&proofs.hash);
    let written = raw
      .write_message_with_additional_data(PROOF_AD, &proof, &mut buf)
      .unwrap();
    let e = responder.read_message(&buf[..written]).unwrap_err();
    assert!(
      format!("{e:#}").contains("did not prove its post-quantum key"),
      "{name}: {e:#}"
    );
    assert!(responder.remote_hybrid_public_key().is_err(), "{name}");
    assert!(responder.into_session().is_err(), "{name}");
  }

  // Their own ML-DSA-65 key, properly signed: the handshake
  // finishes with that key, which is not the pinned one.
  let mut responder = self::responder(&server);
  let mut raw = raw_initiator_after_noise(&client, &mut responder);
  let m4 = responder.next_message().unwrap();
  raw
    .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
    .unwrap();
  let State::Proofs(proofs) = &responder.state else {
    panic!("not in the proofs");
  };
  let proof = [
    &[1u8][..],
    &other_key.public_key().to_der().unwrap(),
    &other_key.sign(&signed_by(true, &proofs.hash)).unwrap(),
  ]
  .concat();
  let written = raw
    .write_message_with_additional_data(PROOF_AD, &proof, &mut buf)
    .unwrap();
  responder.read_message(&buf[..written]).unwrap();
  let proved = responder.remote_hybrid_public_key().unwrap();
  assert_eq!(proved.public_key, client.public);
  assert_eq!(
    proved.post_quantum,
    Some(other_key.public_key().fingerprint())
  );
  assert_eq!(
    client_pin.check(&proved),
    PinVerdict::PostQuantumRequired
  );
}

/// A proof is signed for the role of its side: the responder's own
/// proof, sealed back to it as the initiator's, is refused. And a
/// proof this version doesn't know the form of is refused, not taken
/// for "no key".
#[test]
fn a_proof_is_of_its_role_and_of_a_known_form() {
  let (client, server) = (keys(), keys());
  let mut buf = vec![0u8; 8192];

  // The responder's proof, given back to it.
  let mut responder = responder(&server);
  let mut raw = raw_initiator_after_noise(&client, &mut responder);
  let m4 = responder.next_message().unwrap();
  let read = raw
    .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
    .unwrap();
  let reflected = buf[..read].to_vec();
  let written = raw
    .write_message_with_additional_data(
      PROOF_AD, &reflected, &mut buf,
    )
    .unwrap();
  let e = responder.read_message(&buf[..written]).unwrap_err();
  assert!(
    format!("{e:#}").contains("did not prove its post-quantum key"),
    "{e:#}"
  );

  // Forms nobody defined, lengths which fit none, and a "no key"
  // with something behind it.
  for proof in [
    vec![],
    vec![2],
    vec![0, 0],
    vec![1],
    vec![1; 5283],
    vec![1; 5285],
    vec![3; 5284],
  ] {
    let mut responder = self::responder(&server);
    let mut raw = raw_initiator_after_noise(&client, &mut responder);
    let m4 = responder.next_message().unwrap();
    raw
      .read_message_with_additional_data(PROOF_AD, &m4, &mut buf)
      .unwrap();
    let written = raw
      .write_message_with_additional_data(PROOF_AD, &proof, &mut buf)
      .unwrap();
    let e = responder.read_message(&buf[..written]).unwrap_err();
    assert!(
      format!("{e:#}")
        .contains("has a form this version doesn't read"),
      "{} bytes: {e:#}",
      proof.len()
    );
    assert!(responder.into_session().is_err());
  }

  // Sealed as a message of the session, not as a proof: a side
  // which skips the proofs (as a version with three messages does).
  let mut responder = self::responder(&server);
  let mut raw = raw_initiator_after_noise(&client, &mut responder);
  let m4 = responder.next_message().unwrap();
  // And the proof is no message of a session to the other side.
  assert!(
    raw
      .read_message_with_additional_data(&[1], &m4, &mut buf)
      .is_err()
  );
  let written = raw
    .write_message_with_additional_data(&[1], NO_KEY_PROOF, &mut buf)
    .unwrap();
  let e = responder.read_message(&buf[..written]).unwrap_err();
  assert!(
    format!("{e:#}").contains("Failed to open the proof"),
    "{e:#}"
  );
}

/// The session goes on where the proofs left the keys: a proof is
/// never opened as a message of it, in neither direction.
#[test]
fn a_proof_is_no_message_of_the_session() {
  let (client, server) = (keys(), keys());
  let (mut initiator, mut responder) =
    before_the_proofs(&client, &server);
  let m4 = responder.next_message().unwrap();
  initiator.read_message(&m4).unwrap();
  let m5 = initiator.next_message().unwrap();
  responder.read_message(&m5).unwrap();
  let mut initiator = initiator.into_session().unwrap();
  let mut responder = responder.into_session().unwrap();
  assert!(initiator.open(&m4).is_err());
  assert!(responder.open(&m5).is_err());

  // Each side still opens what the other seals, after that failed
  // open on a new pair.
  let (mut initiator, mut responder) = sessions();
  let sealed = initiator.seal(b"first").unwrap();
  assert_eq!(responder.open(&sealed).unwrap(), b"first");
}
