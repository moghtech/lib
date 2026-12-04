//! The hybrid mutual handshake ([HybridNoiseHandshake]), and the
//! session it ends in ([NoiseSession]).

use std::sync::Arc;

use crate::{
  PkiKind,
  key::{Pkcs8PrivateKey, SpkiPublicKey, check_raw_public_key},
  pq::{
    HybridPublicKey, PqPublicKey, PqSigningKey, SIGNATURE_LEN,
    SPKI_LEN,
  },
};
use anyhow::{Context, anyhow};
use aws_lc_rs::kem::{
  Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768,
};

/// The noise parameters of the hybrid handshake.
const HYBRID: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";

/// Where the `psk3` modifier mixes the ML-KEM secret in: at the end
/// of the third message.
const PSK_LOCATION: usize = 3;

/// The length of an ML-KEM-768 encapsulation key.
const KEM_PUBLIC_KEY_LEN: usize = 1184;

/// The length of an ML-KEM-768 ciphertext.
const KEM_CIPHERTEXT_LEN: usize = 1088;

/// The length of the tag of an encrypted part.
const TAG_LEN: usize = 16;

/// The longest Noise message.
const MAX_NOISE_MESSAGE_LEN: usize = 65535;

/// What the initiator signs with its ML-DSA-65 key to prove it:
/// this, followed by the handshake hash.
const PROOF_INITIATOR: &[u8] =
  b"mogh_pki hybrid handshake v1, initiator: ";

/// What the responder signs, see [PROOF_INITIATOR]. Another text, so
/// neither side's signature is taken for the other's.
const PROOF_RESPONDER: &[u8] =
  b"mogh_pki hybrid handshake v1, responder: ";

/// The proof of a side without an ML-DSA-65 key: this byte alone.
const PROOF_NONE: u8 = 0;

/// The first byte of the proof of a side with an ML-DSA-65 key. The
/// spki der of the key follows, then its signature.
const PROOF_ML_DSA_65: u8 = 1;

/// The nonce a proof is sealed with, the first of its direction. The
/// session goes on after it.
const PROOF_NONCE: u64 = 0;

/// The messages of a handshake: three of Noise, and a proof of
/// each side.
const MESSAGES: u8 = 5;

/// The length of the first message of the handshake before 4.2
/// ([super::MutualNoiseHandshake], plain Noise XX): an ephemeral
/// X25519 key and nothing else.
const LEGACY_FIRST_MESSAGE_LEN: usize = 32;

/// The error of a [HybridNoiseHandshake] responder for the first
/// message of the handshake before 4.2
/// ([super::MutualNoiseHandshake]): the other side runs a version
/// which doesn't speak this handshake.
///
/// Find it in a returned error with
/// `error.downcast_ref::<LegacyHandshake>()`.
///
/// A responder which answers it with the old handshake must keep
/// two sides which speak this one from being made to fall back by
/// whoever sits between them:
/// - It says which handshake it does in something both handshakes
///   bind (the prologue: a mark in a nonce it sends first, say), and
///   the initiator does the old handshake only without that. Each
///   side binds what it saw, so an old handshake between two sides
///   which speak this one fails.
/// - Neither side does the old handshake on a connection this one
///   finished on before: the session of the first would stay, with
///   whoever did that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyHandshake;

impl std::fmt::Display for LegacyHandshake {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(
      "The other side sent the first message of the handshake before mogh_pki 4.2, which this handshake doesn't speak",
    )
  }
}

impl std::error::Error for LegacyHandshake {}

/// The ML-KEM part of a handshake, by role.
enum Kem {
  /// The initiator's key pair, from when it wrote the first message
  /// until it read the second.
  Initiator(Option<DecapsulationKey>),
  /// The ciphertext the responder made on reading the first message,
  /// until it wrote the second.
  Responder(Option<Vec<u8>>),
}

/// Where a handshake is.
enum State {
  /// In the three Noise messages.
  Noise(Box<snow::HandshakeState>),
  /// In the two proofs, sealed with the keys the Noise messages
  /// gave.
  Proofs(Proofs),
  /// A step failed part way: nothing more comes of it.
  Failed,
}

/// What the proofs are made of and checked with.
struct Proofs {
  transport: Arc<snow::StatelessTransportState>,
  /// The handshake hash: over the prologue and every byte of the
  /// three Noise messages, so over both ephemeral keys, both static
  /// keys and the ML-KEM exchange.
  hash: [u8; 32],
  /// The other side's static X25519 key, checked.
  remote_public_key: [u8; 32],
}

/// The hybrid mutual handshake.
///
/// A Noise XX handshake over the X25519 keys of [PkiKind::Mutual],
/// with an ML-KEM-768 exchange (FIPS 203) mixed into its keys, which
/// each side then signs with the ML-DSA-65 key (FIPS 204) its
/// private key carries (see [crate::pq]):
///
/// ```text
/// Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s
///
/// -> e               payload: an ML-KEM-768 encapsulation key
/// <- e, ee, s, es    payload: the ML-KEM-768 ciphertext made for it
/// -> s, se, psk      psk: the ML-KEM-768 shared secret
/// <- proof           the responder's ML-DSA-65 public key, and its
///                    signature of the handshake hash
/// -> proof           the initiator's
/// ```
///
/// The initiator makes a new ML-KEM key pair for every handshake, and
/// sends its public half in the first message. The responder
/// encapsulates to it, and answers with the ciphertext. The secret
/// both sides hold then is the pre shared key the `psk3` modifier of
/// Noise mixes in last: the session keys depend on the three X25519
/// exchanges of XX and on the ML-KEM secret.
///
/// The proofs are the first thing sealed with those keys. A side
/// with an ML-DSA-65 key signs the handshake hash with it, which
/// covers everything of the three messages before: the keys both
/// sides sent, and the ML-KEM exchange. A side without one (an
/// X25519 key from before 4.2) says so in its proof.
///
/// What it gives, and what it does not:
/// - Each side learns the other's static public key, and that the
///   other side holds its private key, as in XX. With the proof it
///   also learns the other side's ML-DSA-65 public key, and that it
///   holds that private key too: a signature made for one handshake
///   verifies in no other. Check both
///   ([HybridNoiseHandshake::remote_hybrid_public_key], against a
///   pinned [HybridPublicKey]) before trusting the session.
/// - Whoever can compute an X25519 private key from its public key
///   (a quantum computer, at the time of the handshake) can't make
///   the proof. A pin which names the ML-DSA-65 key of a side keeps
///   them out. A pin of the X25519 key alone, or a side without an
///   ML-DSA-65 key, does not: the authentication is X25519 only
///   then.
/// - Everything sent in the session ([NoiseSession]) is encrypted and
///   authenticated with keys only the two sides of the handshake
///   hold. Whoever passes the handshake messages on between them can
///   neither read nor change, drop, repeat or reorder what follows
///   without the session failing.
/// - A recorded session stays unreadable unless X25519 and ML-KEM-768
///   are both broken, so also to a quantum computer built later. The
///   keys of a session are gone when it ends: a static private key
///   which leaks later opens no recorded session.
/// - The static X25519 public keys travel encrypted under the X25519
///   exchanges alone, the ML-DSA-65 public keys under the session
///   keys.
/// - Both sides must give the same prologue: bind what identifies the
///   connection in it. A responder given another prologue fails on
///   the first message.
///
/// The Noise handshake before 4.2 ([super::MutualNoiseHandshake])
/// speaks another protocol: its first message is refused with
/// [LegacyHandshake].
///
/// Five messages, the initiator's first: each side alternates
/// [Self::next_message] and [Self::read_message]. The other side's
/// X25519 key is known once its message carrying it was read
/// ([Self::remote_public_key]): the second for the initiator, the
/// third for the responder. Its whole key is known once its proof
/// was read ([Self::remote_hybrid_public_key]): the fourth message
/// for the initiator, the fifth for the responder. After the fifth
/// message the handshake becomes the session ([Self::into_session]).
///
/// ```
/// use mogh_pki::{
///   EncodedKeyPair, PkiKind, mutual::HybridNoiseHandshake,
/// };
///
/// # fn main() -> anyhow::Result<()> {
/// let client_keys = EncodedKeyPair::generate(PkiKind::Mutual)?;
/// let server_keys = EncodedKeyPair::generate(PkiKind::Mutual)?;
/// // What each side gives the other to pin.
/// let client_pin = client_keys.hybrid_public_key(PkiKind::Mutual)?;
/// let server_pin = server_keys.hybrid_public_key(PkiKind::Mutual)?;
///
/// // The same on both sides: what identifies the connection.
/// let prologue = b"komodo.example.com|server=web-1";
/// let mut client = HybridNoiseHandshake::new_initiator(
///   client_keys.private.as_str(),
///   prologue,
/// )?;
/// let mut server = HybridNoiseHandshake::new_responder(
///   server_keys.private.as_str(),
///   prologue,
/// )?;
///
/// // Five messages, each sent to the other side.
/// server.read_message(&client.next_message()?)?;
/// client.read_message(&server.next_message()?)?;
/// server.read_message(&client.next_message()?)?;
/// client.read_message(&server.next_message()?)?;
/// // The client knows who the server is now: check it before
/// // going on.
/// assert!(
///   server_pin.check(&client.remote_hybrid_public_key()?).accepted()
/// );
/// server.read_message(&client.next_message()?)?;
/// // And the server the client.
/// assert!(
///   client_pin.check(&server.remote_hybrid_public_key()?).accepted()
/// );
///
/// // Everything after that goes through the session.
/// let (mut client, mut server) =
///   (client.into_session()?, server.into_session()?);
/// let sealed = client.seal(b"hello")?;
/// assert_eq!(server.open(&sealed)?, b"hello");
/// # Ok(())
/// # }
/// ```
pub struct HybridNoiseHandshake {
  state: State,
  kem: Kem,
  /// The handshake messages written and read so far.
  messages: u8,
  /// The ML-DSA-65 key of this side, when its private key carries
  /// one.
  post_quantum: Option<PqSigningKey>,
  /// The ML-DSA-65 key the other side proved, once its proof was
  /// read (`Some(None)`: it has none).
  remote_post_quantum: Option<Option<PqPublicKey>>,
}

impl HybridNoiseHandshake {
  /// Takes the private key in any form
  /// [crate::Pkcs8PrivateKey::maybe_raw_bytes] accepts.
  pub fn new_initiator(
    maybe_pkcs8_private_key: &str,
    prologue: &[u8],
  ) -> anyhow::Result<HybridNoiseHandshake> {
    let (state, post_quantum) =
      builder(maybe_pkcs8_private_key, prologue, |builder| {
        builder.build_initiator()
      })
      .context("Failed to build initiator")?;
    Ok(HybridNoiseHandshake {
      state,
      kem: Kem::Initiator(None),
      messages: 0,
      post_quantum,
      remote_post_quantum: None,
    })
  }

  /// Takes the private key in any form
  /// [crate::Pkcs8PrivateKey::maybe_raw_bytes] accepts (the base64
  /// pkcs8 der, usually).
  pub fn new_responder(
    maybe_pkcs8_private_key: &str,
    prologue: &[u8],
  ) -> anyhow::Result<HybridNoiseHandshake> {
    let (state, post_quantum) =
      builder(maybe_pkcs8_private_key, prologue, |builder| {
        builder.build_responder()
      })
      .context("Failed to build responder")?;
    Ok(HybridNoiseHandshake {
      state,
      kem: Kem::Responder(None),
      messages: 0,
      post_quantum,
      remote_post_quantum: None,
    })
  }

  fn initiator(&self) -> bool {
    matches!(self.kem, Kem::Initiator(_))
  }

  /// Produces the next message, to be read on the other side of the
  /// handshake. The initiator's first one is 1232 bytes, the
  /// responder's 1184, the initiator's second 64. A proof is 5300
  /// bytes with an ML-DSA-65 key, and 17 without.
  pub fn next_message(&mut self) -> anyhow::Result<Vec<u8>> {
    match (self.initiator(), self.messages) {
      (true, 0) | (false, 1) | (true, 2) => self.next_noise_message(),
      (false, 3) | (true, 4) => self.next_proof(),
      _ => Err(anyhow!(
        "It is not this side's turn to write a handshake message"
      )),
    }
  }

  fn next_noise_message(&mut self) -> anyhow::Result<Vec<u8>> {
    let payload: Vec<u8> = match (&mut self.kem, self.messages) {
      (Kem::Initiator(key), 0) => {
        let generated = DecapsulationKey::generate(&ML_KEM_768)
          .map_err(|_| {
            anyhow!("Failed to generate the ML-KEM key")
          })?;
        let public = generated
          .encapsulation_key()
          .and_then(|public| public.key_bytes())
          .map_err(|_| anyhow!("Failed to encode the ML-KEM key"))?;
        *key = Some(generated);
        public.as_ref().to_vec()
      }
      (Kem::Responder(ciphertext), 1) => ciphertext
        .take()
        .context("The ML-KEM ciphertext was sent already")?,
      _ => Vec::new(),
    };
    let State::Noise(state) = &mut self.state else {
      return Err(anyhow!("The handshake failed before"));
    };
    // Room for the keys and tags of any of the three messages.
    let mut buf = vec![0u8; payload.len() + 256];
    let written = state
      .write_message(&payload, &mut buf)
      .map_err(anyhow::Error::msg)?;
    buf.truncate(written);
    self.messages += 1;
    if self.messages == 3 {
      self.start_proofs()?;
    }
    Ok(buf)
  }

  /// Reads the message the other side of the handshake produced.
  ///
  /// The responder refuses the first message of the handshake before
  /// 4.2 with [LegacyHandshake]. Another first message it can't read
  /// was made for another prologue (or isn't one).
  ///
  /// A proof which doesn't verify is an error, and so is one this
  /// version can't read. A proof without an ML-DSA-65 key is none:
  /// whether the other side may be without is for its pin to say
  /// ([Self::remote_hybrid_public_key]).
  pub fn read_message(
    &mut self,
    message: &[u8],
  ) -> anyhow::Result<()> {
    if message.len() > MAX_NOISE_MESSAGE_LEN {
      return Err(anyhow!(
        "The handshake message is too long ({} bytes)",
        message.len()
      ));
    }
    match (self.initiator(), self.messages) {
      (false, 0) | (true, 1) | (false, 2) => {
        self.read_noise_message(message)
      }
      (true, 3) | (false, 4) => {
        let read = self.read_proof(message);
        if read.is_err() {
          self.state = State::Failed;
        }
        read
      }
      _ => Err(anyhow!(
        "It is not this side's turn to read a handshake message"
      )),
    }
  }

  fn read_noise_message(
    &mut self,
    message: &[u8],
  ) -> anyhow::Result<()> {
    if self.messages == 0 && message.len() == LEGACY_FIRST_MESSAGE_LEN
    {
      return Err(LegacyHandshake.into());
    }
    let State::Noise(state) = &mut self.state else {
      return Err(anyhow!("The handshake failed before"));
    };
    let mut payload = vec![0u8; message.len()];
    let read = state
      .read_message(message, &mut payload)
      .map_err(anyhow::Error::msg)?;
    let payload = &payload[..read];
    match (&mut self.kem, self.messages) {
      // The initiator's ML-KEM key: encapsulate to it.
      (Kem::Responder(ciphertext), 0) => {
        if payload.len() != KEM_PUBLIC_KEY_LEN {
          return Err(anyhow!(
            "Expected an ML-KEM-768 key of {KEM_PUBLIC_KEY_LEN} bytes in the first handshake message, got {} bytes",
            payload.len()
          ));
        }
        // Refuses a key which isn't one (FIPS 203, 7.2).
        let (made, secret) =
          EncapsulationKey::new(&ML_KEM_768, payload)
            .map_err(|_| ())
            .and_then(|key| key.encapsulate().map_err(|_| ()))
            .map_err(|_| {
              anyhow!("The ML-KEM key of the other side is invalid")
            })?;
        *ciphertext = Some(made.as_ref().to_vec());
        set_secret(state, secret.as_ref())?;
      }
      // The responder's ML-KEM ciphertext: decapsulate it.
      (Kem::Initiator(key), 1) => {
        if payload.len() != KEM_CIPHERTEXT_LEN {
          return Err(anyhow!(
            "Expected an ML-KEM-768 ciphertext of {KEM_CIPHERTEXT_LEN} bytes in the second handshake message, got {} bytes",
            payload.len()
          ));
        }
        let key = key.take().context("The ML-KEM key is gone")?;
        // A ciphertext made for another key gives another secret,
        // which fails the third message on the other side.
        let secret = key
          .decapsulate(Ciphertext::from(payload))
          .map_err(|_| {
            anyhow!("Failed to decapsulate the ML-KEM ciphertext")
          })?;
        set_secret(state, secret.as_ref())?;
      }
      _ => {
        if !payload.is_empty() {
          return Err(anyhow!(
            "Expected no payload in the third handshake message, got {} bytes",
            payload.len()
          ));
        }
      }
    }
    self.messages += 1;
    if self.messages == 3 {
      self.start_proofs()?;
    }
    Ok(())
  }

  /// After the third Noise message: the keys the proofs are sealed
  /// with, and the hash they sign.
  fn start_proofs(&mut self) -> anyhow::Result<()> {
    let State::Noise(state) =
      std::mem::replace(&mut self.state, State::Failed)
    else {
      return Err(anyhow!("The handshake failed before"));
    };
    let remote_public_key: [u8; 32] = state
      .get_remote_static()
      .context("Failed to get remote public key")?
      .try_into()
      .map_err(|_| {
        anyhow!("The remote public key is not 32 bytes")
      })?;
    // A low order key gives keys anybody could have.
    check_raw_public_key(PkiKind::Mutual, &remote_public_key)?;
    let hash: [u8; 32] = state
      .get_handshake_hash()
      .try_into()
      .map_err(|_| anyhow!("The handshake hash is not 32 bytes"))?;
    let transport = Arc::new(
      state
        .into_stateless_transport_mode()
        .map_err(anyhow::Error::msg)
        .context("Failed to start the session")?,
    );
    self.state = State::Proofs(Proofs {
      transport,
      hash,
      remote_public_key,
    });
    Ok(())
  }

  /// The proof of this side: its ML-DSA-65 public key and its
  /// signature of the handshake hash, or that it has no such key.
  fn next_proof(&mut self) -> anyhow::Result<Vec<u8>> {
    let State::Proofs(proofs) = &self.state else {
      return Err(anyhow!("The handshake failed before"));
    };
    let proof = match &self.post_quantum {
      None => vec![PROOF_NONE],
      Some(key) => {
        let mut proof =
          Vec::with_capacity(1 + SPKI_LEN + SIGNATURE_LEN);
        proof.push(PROOF_ML_DSA_65);
        proof.extend_from_slice(&key.public_key().to_der()?);
        proof.extend_from_slice(
          &key.sign(&signed_by(self.initiator(), &proofs.hash))?,
        );
        proof
      }
    };
    let mut sealed = vec![0u8; proof.len() + TAG_LEN];
    let written = proofs
      .transport
      .write_message_with_additional_data(
        PROOF_NONCE,
        PROOF,
        &proof,
        &mut sealed,
      )
      .map_err(anyhow::Error::msg)
      .context("Failed to seal the proof")?;
    sealed.truncate(written);
    self.messages += 1;
    Ok(sealed)
  }

  fn read_proof(&mut self, message: &[u8]) -> anyhow::Result<()> {
    let State::Proofs(proofs) = &self.state else {
      return Err(anyhow!("The handshake failed before"));
    };
    let mut proof = vec![0u8; message.len()];
    let read = proofs
      .transport
      .read_message_with_additional_data(
        PROOF_NONCE,
        PROOF,
        message,
        &mut proof,
      )
      .map_err(|_| {
        anyhow!(
          "Failed to open the proof of the other side: it is not what the other side of this handshake sealed next"
        )
      })?;
    let remote = match proof[..read].split_first() {
      Some((&PROOF_NONE, [])) => None,
      Some((&PROOF_ML_DSA_65, proof))
        if proof.len() == SPKI_LEN + SIGNATURE_LEN =>
      {
        let (key, signature) = proof.split_at(SPKI_LEN);
        let key = PqPublicKey::from_der(key)?;
        // The other side's text: a signature of this side's own
        // role never passes for it.
        key
          .verify(
            &signed_by(!self.initiator(), &proofs.hash),
            signature,
          )
          .context(
            "The other side did not prove its post-quantum key",
          )?;
        Some(key)
      }
      _ => {
        return Err(anyhow!(
          "The proof of the other side has a form this version doesn't read ({read} bytes)"
        ));
      }
    };
    self.remote_post_quantum = Some(remote);
    self.messages += 1;
    Ok(())
  }

  /// Gets the remote X25519 public key bytes: once the initiator
  /// read the second message, or the responder the third.
  /// Low order and non canonical keys are refused (see
  /// [crate::SpkiPublicKey::from_raw_bytes]).
  ///
  /// This is the key before the other side's proof: enough to turn
  /// away a side nobody knows early. Who the other side is says
  /// [Self::remote_hybrid_public_key].
  pub fn remote_public_key(&self) -> anyhow::Result<&[u8]> {
    match &self.state {
      State::Noise(state) => {
        let remote = state
          .get_remote_static()
          .context("Failed to get remote public key")?;
        check_raw_public_key(PkiKind::Mutual, remote)?;
        Ok(remote)
      }
      State::Proofs(proofs) => Ok(&proofs.remote_public_key),
      State::Failed => Err(anyhow!("The handshake failed before")),
    }
  }

  /// The key the other side proved to hold, once its proof was read
  /// (the fourth message for the initiator, the fifth for the
  /// responder): its X25519 public key, with the fingerprint of its
  /// ML-DSA-65 key when it proved one.
  ///
  /// Compare it with the pinned key of the other side
  /// ([HybridPublicKey::check]): a pin which names an ML-DSA-65 key
  /// refuses a side which proved none.
  pub fn remote_hybrid_public_key(
    &self,
  ) -> anyhow::Result<HybridPublicKey> {
    let post_quantum = self
      .remote_post_quantum
      .as_ref()
      .context("The proof of the other side was not read yet")?;
    Ok(HybridPublicKey {
      public_key: SpkiPublicKey::from_raw_bytes(
        PkiKind::Mutual,
        self.remote_public_key()?,
      )?,
      post_quantum: post_quantum
        .as_ref()
        .map(PqPublicKey::fingerprint),
    })
  }

  /// Whether this side holds an ML-DSA-65 key to prove: false for an
  /// X25519 key which carries none.
  pub fn proves_post_quantum_key(&self) -> bool {
    self.post_quantum.is_some()
  }

  /// Whether all five messages were written and read: the handshake
  /// can become the session ([Self::into_session]).
  pub fn is_finished(&self) -> bool {
    self.messages == MESSAGES
      && matches!(self.state, State::Proofs(_))
  }

  /// The session of a finished handshake: both sides hold its keys,
  /// and nobody else.
  ///
  /// It says nothing about who the other side is beyond the key it
  /// proved: check that first ([Self::remote_hybrid_public_key]), or
  /// only send through the session what anybody may read.
  pub fn into_session(self) -> anyhow::Result<NoiseSession> {
    let transport = match self.state {
      State::Proofs(Proofs { transport, .. })
        if self.messages == MESSAGES =>
      {
        transport
      }
      State::Noise(_) | State::Proofs(_) => {
        return Err(anyhow!(
          "The handshake is not finished: no session before its fifth message"
        ));
      }
      State::Failed => {
        return Err(anyhow!("The handshake failed: no session"));
      }
    };
    // Each direction sealed one proof.
    let nonce = PROOF_NONCE + 1;
    Ok(NoiseSession {
      sealer: SessionSealer {
        transport: transport.clone(),
        nonce,
        failed: false,
      },
      opener: SessionOpener {
        transport,
        nonce,
        failed: false,
      },
    })
  }
}

/// What a side signs with its ML-DSA-65 key: the text of its role,
/// and the handshake hash.
fn signed_by(initiator: bool, hash: &[u8; 32]) -> Vec<u8> {
  let role = if initiator {
    PROOF_INITIATOR
  } else {
    PROOF_RESPONDER
  };
  [role, hash].concat()
}

/// The ML-KEM shared secret is the pre shared key of the handshake.
fn set_secret(
  state: &mut snow::HandshakeState,
  secret: &[u8],
) -> anyhow::Result<()> {
  state
    .set_psk(PSK_LOCATION, secret)
    .map_err(anyhow::Error::msg)
    .context("Failed to mix the ML-KEM secret into the handshake")
}

/// The snow handshake of either role, with the ML-DSA-65 key the
/// private key carries.
fn builder(
  maybe_pkcs8_private_key: &str,
  prologue: &[u8],
  build: impl FnOnce(
    snow::Builder<'_>,
  ) -> Result<snow::HandshakeState, snow::Error>,
) -> anyhow::Result<(State, Option<PqSigningKey>)> {
  let key = Pkcs8PrivateKey::parse_any(
    PkiKind::Mutual,
    maybe_pkcs8_private_key,
  )?;
  let post_quantum = key
    .post_quantum_seed
    .as_ref()
    .map(|seed| PqSigningKey::from_seed(seed))
    .transpose()?;
  let builder = snow::Builder::new(HYBRID.parse()?)
    .local_private_key(&*key.raw)
    .context("Invalid private key")?
    .prologue(prologue)
    .context("Invalid prologue")?;
  let state = build(builder).map_err(anyhow::Error::msg)?;
  Ok((State::Noise(Box::new(state)), post_quantum))
}

/// The most message bytes one part of a sealed message holds: a
/// Noise message without its tag.
const PART_LEN: usize = MAX_NOISE_MESSAGE_LEN - TAG_LEN;

/// Authenticated with a part which more parts follow.
const MORE: &[u8] = &[0];

/// Authenticated with the last part of a message.
const LAST: &[u8] = &[1];

/// Authenticated with a proof of the handshake: never a part of a
/// message.
const PROOF: &[u8] = &[2];

/// The length of the sealed form of a message of `len` bytes
/// ([SessionSealer::seal]): 16 bytes more for every 65519 bytes of
/// it started, and 16 for an empty one. For the size limit of what
/// carries the sealed messages.
pub const fn sealed_len(len: usize) -> usize {
  let parts = if len == 0 { 1 } else { len.div_ceil(PART_LEN) };
  len + parts * TAG_LEN
}

/// The session a [HybridNoiseHandshake] ends in: what one side
/// seals, only the other side opens, in the order it was sealed.
///
/// A message of any length is sealed into one piece: carry each
/// whole and in order (as a websocket message, or behind a length).
/// An opener fails on a sealed message which was changed, cut,
/// joined with another, repeated, left out or moved, and on every
/// message after that: end the connection then.
///
/// [Self::split] gives the two directions apart, eg. for the two
/// halves of a socket.
pub struct NoiseSession {
  sealer: SessionSealer,
  opener: SessionOpener,
}

impl NoiseSession {
  /// See [SessionSealer::seal].
  pub fn seal(&mut self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
    self.sealer.seal(message)
  }

  /// See [SessionOpener::open].
  pub fn open(&mut self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    self.opener.open(sealed)
  }

  /// The sending and the receiving direction, each on its own.
  pub fn split(self) -> (SessionSealer, SessionOpener) {
    (self.sealer, self.opener)
  }
}

impl std::fmt::Debug for NoiseSession {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("NoiseSession").finish_non_exhaustive()
  }
}

/// The sending direction of a [NoiseSession].
pub struct SessionSealer {
  transport: Arc<snow::StatelessTransportState>,
  /// The nonce of the next part.
  nonce: u64,
  failed: bool,
}

impl SessionSealer {
  /// Seals `message` for the other side of the session
  /// ([sealed_len] bytes), which opens it only after every message
  /// sealed before it, and only whole.
  pub fn seal(&mut self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
    if self.failed {
      return Err(anyhow!(
        "The session failed to seal a message before"
      ));
    }
    // Until the whole message is sealed: never a nonce twice, also
    // not after an error.
    self.failed = true;
    let mut sealed = vec![0u8; sealed_len(message.len())];
    let mut written = 0;
    // An empty message is one empty part.
    let count = if message.is_empty() {
      1
    } else {
      message.len().div_ceil(PART_LEN)
    };
    for index in 0..count {
      let part = &message
        [index * PART_LEN..message.len().min((index + 1) * PART_LEN)];
      let position = if index + 1 == count { LAST } else { MORE };
      let nonce = self.nonce;
      self.nonce = nonce
        .checked_add(1)
        .context("The session sealed too many messages")?;
      written += self
        .transport
        .write_message_with_additional_data(
          nonce,
          position,
          part,
          &mut sealed[written..],
        )
        .map_err(anyhow::Error::msg)
        .context("Failed to seal the message")?;
    }
    debug_assert_eq!(written, sealed.len());
    sealed.truncate(written);
    self.failed = false;
    Ok(sealed)
  }
}

impl std::fmt::Debug for SessionSealer {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SessionSealer").finish_non_exhaustive()
  }
}

/// The receiving direction of a [NoiseSession].
pub struct SessionOpener {
  transport: Arc<snow::StatelessTransportState>,
  /// The nonce of the next part.
  nonce: u64,
  failed: bool,
}

impl SessionOpener {
  /// Opens what the other side of the session sealed
  /// ([SessionSealer::seal]): the next message it sealed, whole and
  /// unchanged. Anything else is an error, and so is every call
  /// after one: what the other side sent from then on can't be told
  /// from what somebody in between made of it.
  pub fn open(&mut self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    if self.failed {
      return Err(anyhow!(
        "The session failed to open a message before"
      ));
    }
    self.failed = true;
    if sealed.is_empty() {
      return Err(anyhow!("A sealed message is never empty"));
    }
    let mut message = vec![0u8; sealed.len()];
    let mut parts = sealed.chunks(MAX_NOISE_MESSAGE_LEN).peekable();
    let mut read = 0;
    while let Some(part) = parts.next() {
      let position = if parts.peek().is_none() { LAST } else { MORE };
      let nonce = self.nonce;
      self.nonce = nonce
        .checked_add(1)
        .context("The session opened too many messages")?;
      read += self
        .transport
        .read_message_with_additional_data(
          nonce,
          position,
          part,
          &mut message[read..],
        )
        .map_err(|_| {
          anyhow!(
            "Failed to open the message: it is not the next one the other side of the session sealed"
          )
        })?;
    }
    message.truncate(read);
    self.failed = false;
    Ok(message)
  }
}

impl std::fmt::Debug for SessionOpener {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SessionOpener").finish_non_exhaustive()
  }
}

#[cfg(test)]
#[path = "hybrid_tests.rs"]
mod tests;
