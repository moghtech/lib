use std::fmt;

use data_encoding::BASE64URL_NOPAD;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use mogh_pki::pq::{self, PqPublicKey, PqSigningKey};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tracing::{info, warn};
use typeshare::typeshare;
use zeroize::Zeroizing;

use crate::{
  FORMAT_VERSION, HYBRID_FORMAT_VERSION, MAX_PAYLOAD_BYTES, Payload,
  PayloadError, RootKeyError, api::SupporterKeySource,
  root::find_root_key,
};

/// The length of the nonce the browser draws, in bytes.
pub const NONCE_BYTES: usize = 32;

/// The length of an ML-DSA-65 signature, in bytes: the root's second
/// signature of a key (`SPq`), and the second signature of a nonce
/// (`SNq`).
pub const POST_QUANTUM_SIGNATURE_BYTES: usize = pq::SIGNATURE_LEN;

/// The length of an ML-DSA-65 public key, in bytes: the second
/// instance public key of a key (`I2q`).
pub const POST_QUANTUM_PUBLIC_KEY_BYTES: usize = pq::PUBLIC_KEY_LEN;

/// What `GetSupporterKey` answers: everything the browser needs to
/// verify the key offline, and nothing secret. All fields are
/// base64url without padding.
///
/// A key with a post-quantum signature answers with the three
/// `post_quantum` fields too, a key without one with none of them.
///
/// The typescript package has it as `SignedSupporterKey` too.
#[typeshare]
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SignedSupporterKey {
  /// `P`, the payload bytes exactly as decoded from the configured
  /// key.
  pub payload: String,
  /// `SP`, the root key's Ed25519 signature over the root message
  /// ([root_message]).
  pub payload_sig: String,
  /// `I2`, the instance public key, 32 bytes.
  pub instance_public_key: String,
  /// `SN`, the instance key's signature over the nonce message
  /// ([nonce_message]).
  pub nonce_sig: String,
  /// `SPq`, the root key's ML-DSA-65 signature over the root
  /// message, 3309 bytes.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub payload_sig_post_quantum: Option<String>,
  /// `I2q`, the ML-DSA-65 instance public key, 1952 bytes.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub instance_public_key_post_quantum: Option<String>,
  /// `SNq`, the ML-DSA-65 instance key's signature over the nonce
  /// message, 3309 bytes.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub nonce_sig_post_quantum: Option<String>,
}

/// A failure inside the ML-DSA-65 implementation (aws-lc, through
/// mogh_pki) while a key was made or a signature signed, which a
/// healthy process does not see. Never echoes a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PostQuantumError(String);

impl PostQuantumError {
  pub(crate) fn new(error: impl fmt::Display) -> Self {
    Self(format!("{error:#}"))
  }
}

/// A supporter key, parsed ([Self::parse]). It holds the instance
/// private key (`I1`), the only secret in a key, as the signing keys
/// built from it, which are wiped from memory on drop. The `Debug`
/// is redacted.
///
/// Both sides verify it. With the `server` feature the app loads the
/// key in use at startup, verifies it under the root keys it
/// hardcodes ([Self::verify]), answers `GetSupporterKey` with it
/// ([Self::respond]) only when it verifies, and replaces it when an
/// admin sets or removes one, which is refused for a key which does
/// not verify. The browser verifies what it is served again (the
/// typescript package), with what only it checks: the nonce
/// signatures, the release date of its build and the revocation
/// list.
pub struct SupporterKey {
  app: String,
  payload: Vec<u8>,
  payload_sig: [u8; 64],
  instance_key: SigningKey,
  instance_public_key: [u8; 32],
  post_quantum: Option<PostQuantum>,
}

/// What a key with a post-quantum signature has more.
struct PostQuantum {
  /// `SPq`.
  payload_sig: Vec<u8>,
  /// The ML-DSA-65 instance key, derived from `I1`. Lives in aws-lc,
  /// which wipes it on drop.
  instance_key: PqSigningKey,
  /// `I2q`, its public key: the raw bytes.
  instance_public_key: Vec<u8>,
  /// `F`, the fingerprint of `I2q`.
  instance_fingerprint: [u8; 32],
}

impl PostQuantum {
  /// The ML-DSA-65 instance key of the Ed25519 seed `I1`, derived as
  /// mogh_pki derives the ML-DSA-65 key of a signing key.
  fn derive(
    seed: &[u8; 32],
    payload_sig: Vec<u8>,
  ) -> Result<PostQuantum, PostQuantumError> {
    let instance_key = pq::seed_of_signature_key(seed)
      .and_then(|seed| PqSigningKey::from_seed(&seed))
      .map_err(PostQuantumError::new)?;
    let (instance_public_key, instance_fingerprint) =
      public_key_and_fingerprint(instance_key.public_key())?;
    Ok(PostQuantum {
      payload_sig,
      instance_key,
      instance_public_key,
      instance_fingerprint,
    })
  }
}

/// The raw bytes of an ML-DSA-65 public key, and its fingerprint.
fn public_key_and_fingerprint(
  public_key: &PqPublicKey,
) -> Result<(Vec<u8>, [u8; 32]), PostQuantumError> {
  let der = public_key.to_der().map_err(PostQuantumError::new)?;
  let fingerprint = sha2::Sha256::digest(&der).into();
  let raw = der[der.len() - POST_QUANTUM_PUBLIC_KEY_BYTES..].to_vec();
  Ok((raw, fingerprint))
}

impl fmt::Debug for SupporterKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SupporterKey")
      .field("app", &self.app)
      .field("payload_bytes", &self.payload.len())
      .field(
        "instance_public_key",
        &BASE64URL_NOPAD.encode(&self.instance_public_key),
      )
      .field("post_quantum_signature", &self.post_quantum.is_some())
      .finish_non_exhaustive()
  }
}

/// Why a configured key is not one. Never echoes the key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
  #[error("The key is empty")]
  Empty,
  #[error(
    "The key has {0} parts separated by `.`, expected 3, or 4 with a post-quantum signature"
  )]
  Parts(usize),
  #[error("The {0} of the key is empty")]
  EmptyPart(&'static str),
  #[error(
    "The {part} of the key is not base64url without padding | {error}"
  )]
  Base64 {
    part: &'static str,
    error: data_encoding::DecodeError,
  },
  #[error(
    "The payload of the key is {0} bytes, the most is {MAX_PAYLOAD_BYTES}"
  )]
  PayloadTooLong(usize),
  #[error(
    "The {part} of the key is {got} bytes, expected {expected}"
  )]
  Length {
    part: &'static str,
    expected: usize,
    got: usize,
  },
  #[error(
    "The post-quantum instance key of the key could not be derived | {0}"
  )]
  PostQuantumKey(#[from] PostQuantumError),
}

/// Why a nonce is not one. A `GetSupporterKey` with such a nonce is
/// a 400 error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NonceError {
  #[error("The nonce is not base64url without padding | {0}")]
  Base64(data_encoding::DecodeError),
  #[error("The nonce is {0} bytes, expected {NONCE_BYTES}")]
  Length(usize),
}

/// Why a parsed key does not verify, so it is not served and shows
/// no badge, see [SupporterKey::verify].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
  #[error("{0}")]
  Payload(#[from] PayloadError),
  #[error("No root key with the id {0} is embedded")]
  UnknownRoot(String),
  #[error(
    "The root key at position {position} of this build is not valid | {error}"
  )]
  RootKey {
    /// Where the entry stands in the root keys given, the first at
    /// position 1. The list is read as a whole: no key verifies
    /// while an entry is no root key.
    position: usize,
    error: RootKeyError,
  },
  #[error("The root signature does not verify")]
  Signature,
  #[error(
    "The key has no post-quantum signature, which the root key {0} requires here: get the current key from mogh.tech"
  )]
  PostQuantumRequired(String),
  #[error("The post-quantum root signature does not verify")]
  PostQuantumSignature,
  #[error(
    "The key has the format version {version}, a key {} a post-quantum signature has {expected}",
    if *.expected == HYBRID_FORMAT_VERSION { "with" } else { "without" }
  )]
  Version {
    /// The `v` of the payload.
    version: u64,
    /// What the key has to have: [FORMAT_VERSION] without a
    /// post-quantum signature, [HYBRID_FORMAT_VERSION] with one.
    expected: u64,
  },
  #[error("The key is for `{key_app}`, this app is `{app}`")]
  OtherApp { key_app: String, app: String },
}

/// Decodes the nonce of a `GetSupporterKey`: base64url without
/// padding of exactly [NONCE_BYTES] bytes. Anything else is a 400
/// error. The server only ever signs a fixed domain string, these
/// bytes it did not choose, and a hash ([nonce_message]), which is
/// what keeps the request from being a signing oracle.
pub fn decode_nonce(
  nonce: &str,
) -> Result<[u8; NONCE_BYTES], NonceError> {
  let bytes = BASE64URL_NOPAD
    .decode(nonce.as_bytes())
    .map_err(NonceError::Base64)?;
  bytes
    .as_slice()
    .try_into()
    .map_err(|_| NonceError::Length(bytes.len()))
}

/// The message the instance key signs for a nonce:
/// `UTF-8("{app}-supporter-v1") || nonce || SHA-256(payload)`. The
/// same for the Ed25519 instance key and for the ML-DSA-65 one of a
/// key with a post-quantum signature.
pub fn nonce_message(
  app: &str,
  nonce: &[u8; NONCE_BYTES],
  payload: &[u8],
) -> Vec<u8> {
  let mut message =
    Vec::with_capacity(app.len() + 13 + NONCE_BYTES + 32);
  message.extend_from_slice(app.as_bytes());
  message.extend_from_slice(b"-supporter-v1");
  message.extend_from_slice(nonce);
  message.extend_from_slice(&sha2::Sha256::digest(payload));
  message
}

/// `F`: the fingerprint of an ML-DSA-65 public key given as its 1952
/// raw bytes, the SHA-256 of its SPKI DER (what mogh_pki calls the
/// fingerprint of the key, there in base64). The root message of a
/// key with a post-quantum signature ends in the one of its
/// ML-DSA-65 instance public key ([root_message]).
pub fn post_quantum_fingerprint(
  public_key: &[u8],
) -> Result<[u8; 32], PostQuantumError> {
  let public_key = PqPublicKey::from_raw_bytes(public_key)
    .map_err(PostQuantumError::new)?;
  Ok(public_key_and_fingerprint(&public_key)?.1)
}

/// The message the root key signs for a key: `P || I2`, the payload
/// bytes and the Ed25519 instance public key, for a key signed with
/// Ed25519 alone, and `P || I2 || F` for a key with a post-quantum
/// signature, where `F` is the fingerprint of its ML-DSA-65 instance
/// public key ([post_quantum_fingerprint]). Both root signatures of
/// such a key, the Ed25519 and the ML-DSA-65 one (with an empty
/// context), are over the same bytes.
///
/// A signature over one form never verifies as the other: the last
/// 32 bytes are read as another key, and what is before them is no
/// longer a payload.
pub fn root_message(
  payload: &[u8],
  instance_public_key: &[u8; 32],
  post_quantum_fingerprint: Option<&[u8; 32]>,
) -> Vec<u8> {
  let mut message = Vec::with_capacity(payload.len() + 32 + 32);
  message.extend_from_slice(payload);
  message.extend_from_slice(instance_public_key);
  if let Some(fingerprint) = post_quantum_fingerprint {
    message.extend_from_slice(fingerprint);
  }
  message
}

/// Issues a supporter key with a post-quantum signature, as the
/// platform which holds a root key does. `payload` is `P`, the CBOR
/// bytes of the payload, with the `v` [HYBRID_FORMAT_VERSION] and as
/// `k` the id of the root key. `instance_seed` is `I1`, 32 random
/// bytes drawn for this key. `root_seed` is the Ed25519 seed of the
/// root key, which signs the root message ([root_message]) with its
/// Ed25519 key and with the ML-DSA-65 key derived from the seed, the
/// one [crate::hybrid_root_key_of_seed] publishes.
///
/// Nothing of the payload is checked here: [SupporterKey::verify]
/// does that, under the root key. The key comes in a [Zeroizing]
/// buffer: it holds the instance private key.
pub fn issue_key(
  root_seed: &[u8; 32],
  payload: &[u8],
  instance_seed: &[u8; 32],
) -> Result<Zeroizing<String>, PostQuantumError> {
  let instance_public_key =
    SigningKey::from_bytes(instance_seed).verifying_key();
  let instance_post_quantum =
    pq::seed_of_signature_key(instance_seed)
      .and_then(|seed| PqSigningKey::from_seed(&seed))
      .map_err(PostQuantumError::new)?;
  let (_, fingerprint) =
    public_key_and_fingerprint(instance_post_quantum.public_key())?;
  let message = root_message(
    payload,
    instance_public_key.as_bytes(),
    Some(&fingerprint),
  );
  let signature =
    SigningKey::from_bytes(root_seed).sign(&message).to_bytes();
  let post_quantum_signature = pq::seed_of_signature_key(root_seed)
    .and_then(|seed| PqSigningKey::from_seed(&seed))
    .and_then(|root| root.sign(&message))
    .map_err(PostQuantumError::new)?;
  let parts: [&[u8]; 4] =
    [payload, &signature, instance_seed, &post_quantum_signature];
  // Written into one buffer of the final size: no encoding of the
  // instance seed is left behind in a temporary, or in a buffer the
  // key outgrew.
  let len = parts
    .iter()
    .map(|part| BASE64URL_NOPAD.encode_len(part.len()) + 1)
    .sum::<usize>();
  let mut key = Zeroizing::new(String::with_capacity(len));
  for (i, part) in parts.iter().enumerate() {
    if i > 0 {
      key.push('.');
    }
    BASE64URL_NOPAD.encode_append(part, &mut key);
  }
  Ok(key)
}

/// The key without any whitespace: the form it is parsed and stored
/// in. A pasted key is long, and wrapped in config files and emails.
pub fn compact_key(key: &str) -> Zeroizing<String> {
  // Never longer than `key`: the buffer is not outgrown, which
  // would leave a copy of the key behind.
  let mut compact = Zeroizing::new(String::with_capacity(key.len()));
  compact.extend(key.chars().filter(|c| !c.is_whitespace()));
  compact
}

fn decode_part(
  part: &'static str,
  text: &str,
) -> Result<Vec<u8>, ParseError> {
  if text.is_empty() {
    return Err(ParseError::EmptyPart(part));
  }
  BASE64URL_NOPAD
    .decode(text.as_bytes())
    .map_err(|error| ParseError::Base64 { part, error })
}

fn sized<const N: usize>(
  part: &'static str,
  bytes: &[u8],
) -> Result<[u8; N], ParseError> {
  bytes.try_into().map_err(|_| ParseError::Length {
    part,
    expected: N,
    got: bytes.len(),
  })
}

impl SupporterKey {
  /// Parses a configured key for `app` (`komodo`, `cicada`): all
  /// whitespace removed (the key is long, and wrapped in config
  /// files and emails), three non empty parts separated by `.`, or
  /// four for a key with a post-quantum signature, each base64url
  /// without padding, the root signature 64 bytes, the instance
  /// private key 32 bytes, the post-quantum root signature 3309
  /// bytes, the payload at most [MAX_PAYLOAD_BYTES]. The payload is
  /// kept as decoded, it is what the root key signed.
  ///
  /// For a key with a post-quantum signature the ML-DSA-65 instance
  /// key is derived from the instance private key here, the way
  /// mogh_pki derives the one of a signing key
  /// (`mogh_pki::pq::seed_of_signature_key`).
  ///
  /// This does not verify the key, see [Self::verify].
  pub fn parse(
    app: impl Into<String>,
    key: &str,
  ) -> Result<SupporterKey, ParseError> {
    let key = compact_key(key);
    if key.is_empty() {
      return Err(ParseError::Empty);
    }
    let parts = key.split('.').collect::<Vec<_>>();
    let (payload, payload_sig, instance_key, post_quantum_sig) =
      match parts[..] {
        [payload, payload_sig, instance_key] => {
          (payload, payload_sig, instance_key, None)
        }
        [payload, payload_sig, instance_key, post_quantum_sig] => {
          (payload, payload_sig, instance_key, Some(post_quantum_sig))
        }
        _ => return Err(ParseError::Parts(parts.len())),
      };

    let payload = decode_part("payload", payload)?;
    if payload.len() > MAX_PAYLOAD_BYTES {
      return Err(ParseError::PayloadTooLong(payload.len()));
    }
    let payload_sig = sized(
      "root signature",
      &decode_part("root signature", payload_sig)?,
    )?;
    // Wiped on drop, like the signing keys built from it.
    let seed = Zeroizing::new(decode_part(
      "instance private key",
      instance_key,
    )?);
    let seed = Zeroizing::new(sized("instance private key", &seed)?);
    let post_quantum = post_quantum_sig
      .map(|sig| {
        const PART: &str = "post-quantum root signature";
        let sig = decode_part(PART, sig)?;
        if sig.len() != POST_QUANTUM_SIGNATURE_BYTES {
          return Err(ParseError::Length {
            part: PART,
            expected: POST_QUANTUM_SIGNATURE_BYTES,
            got: sig.len(),
          });
        }
        Ok(PostQuantum::derive(&seed, sig)?)
      })
      .transpose()?;
    let instance_key = SigningKey::from_bytes(&seed);
    let instance_public_key = instance_key.verifying_key().to_bytes();

    Ok(SupporterKey {
      app: app.into(),
      payload,
      payload_sig,
      instance_key,
      instance_public_key,
      post_quantum,
    })
  }

  /// Loads the configured key at startup: `None` for an empty
  /// setting (no badge), and for a key which does not parse, which
  /// is logged at warn level with the reason, never the key. A key
  /// which parses is logged at info level with what the badge will
  /// show, or at warn level with why it will not ([Self::verify]
  /// under `roots`, the root keys the app hardcodes): a key which
  /// does not verify stays in use, and is not served.
  pub fn load(
    app: &str,
    key: &str,
    roots: &[&str],
  ) -> Option<SupporterKey> {
    SupporterKey::load_from(
      app,
      key,
      roots,
      SupporterKeySource::Config,
    )
  }

  /// [Self::load] for a key from `source`, which the lines name: the
  /// "stored" key, which the app keeps and an admin sets or removes
  /// over the api, or the "configured" one, of the app's config. An
  /// operator who reads why a key is not used then looks for it where
  /// it is. Nothing loads from [SupporterKeySource::None].
  pub(crate) fn load_from(
    app: &str,
    key: &str,
    roots: &[&str],
    source: SupporterKeySource,
  ) -> Option<SupporterKey> {
    let source = match source {
      SupporterKeySource::None => return None,
      SupporterKeySource::Config => "configured",
      SupporterKeySource::Stored => "stored",
    };
    if key.trim().is_empty() {
      return None;
    }
    let key = match SupporterKey::parse(app, key) {
      Ok(key) => key,
      Err(e) => {
        warn!(
          "Ignoring the {source} supporter key, which could not be parsed | {e}"
        );
        return None;
      }
    };
    match key.verify(roots) {
      Ok(payload) => info!(
        "Supporter key {source} for {} ({}), covers releases up to {}{}",
        payload.name,
        payload.tier,
        payload.covers,
        if key.verifies_post_quantum(roots, &payload) {
          ", post-quantum signature verified"
        } else {
          ""
        }
      ),
      Err(e) => warn!(
        "Supporter key {source}, but it is not served and the badge will not show | {e}"
      ),
    }
    Some(key)
  }

  /// The app the key was parsed for.
  pub fn app(&self) -> &str {
    &self.app
  }

  /// `P`, the bytes the root key signed.
  pub fn payload(&self) -> &[u8] {
    &self.payload
  }

  /// `SP`, the root key's Ed25519 signature over the root message
  /// ([Self::root_message]).
  pub fn payload_sig(&self) -> &[u8; 64] {
    &self.payload_sig
  }

  /// `I2`, derived from the instance private key.
  pub fn instance_public_key(&self) -> &[u8; 32] {
    &self.instance_public_key
  }

  /// Whether the key has a post-quantum signature: the fourth part,
  /// the root key's ML-DSA-65 signature.
  pub fn has_post_quantum_signature(&self) -> bool {
    self.post_quantum.is_some()
  }

  /// `SPq`, the root key's ML-DSA-65 signature over the root message
  /// ([Self::root_message]), where the key has one.
  pub fn payload_sig_post_quantum(&self) -> Option<&[u8]> {
    self
      .post_quantum
      .as_ref()
      .map(|pq| pq.payload_sig.as_slice())
  }

  /// `I2q`, the ML-DSA-65 instance public key derived from the
  /// instance private key (its 1952 raw bytes), for a key with a
  /// post-quantum signature.
  pub fn instance_public_key_post_quantum(&self) -> Option<&[u8]> {
    self
      .post_quantum
      .as_ref()
      .map(|pq| pq.instance_public_key.as_slice())
  }

  /// The bytes the root key signed for this key, see
  /// [root_message].
  pub fn root_message(&self) -> Vec<u8> {
    root_message(
      &self.payload,
      &self.instance_public_key,
      self
        .post_quantum
        .as_ref()
        .map(|pq| &pq.instance_fingerprint),
    )
  }

  /// The payload, decoded. Nothing is verified, see [Self::verify].
  pub fn decode_payload(&self) -> Result<Payload, PayloadError> {
    Payload::decode(&self.payload)
  }

  /// What the browser will check, except the nonce signatures, the
  /// release date and the revocation list: the payload decodes, it
  /// names a root in `roots` whose signatures over the root message
  /// ([Self::root_message]) verify, its format version is the one of
  /// its form and it is for this app. The server answers
  /// `GetSupporterKey` only for a key which verifies, and the
  /// browser verifies again what it is served.
  ///
  /// Which signatures the root has to have made is decided by how
  /// the root key is given in `roots`, never by the key:
  ///
  /// | Root key given | Key without a post-quantum signature | Key with one |
  /// | --- | --- | --- |
  /// | as its Ed25519 key | the Ed25519 signature verifies | the Ed25519 signature verifies (the ML-DSA-65 one can't be checked) |
  /// | with its ML-DSA-65 key | refused | both signatures verify |
  ///
  /// So a root key given with its ML-DSA-65 key takes nothing a
  /// quantum computer could sign, and a key with a post-quantum
  /// signature works wherever this version of the crate or a later
  /// one trusts its root, however the root key is given there
  /// (earlier versions read the three part key only). A key without
  /// a post-quantum signature has the format version
  /// [FORMAT_VERSION], one with it [HYBRID_FORMAT_VERSION].
  ///
  /// `roots` is read as a whole: while an entry is no root key, no
  /// key verifies ([VerifyError::RootKey]).
  pub fn verify(
    &self,
    roots: &[&str],
  ) -> Result<Payload, VerifyError> {
    let payload = self.decode_payload()?;
    // The root whose id, derived from its key, the payload names.
    let kid = payload.root_key_id_hex();
    let root = match find_root_key(roots, &kid) {
      Ok(Some(root)) => root,
      Ok(None) => return Err(VerifyError::UnknownRoot(kid)),
      Err((position, error)) => {
        return Err(VerifyError::RootKey { position, error });
      }
    };
    let signed = self.root_message();
    VerifyingKey::from_bytes(&root.ed25519)
      .and_then(|key| {
        key.verify_strict(
          &signed,
          &ed25519_dalek::Signature::from_bytes(&self.payload_sig),
        )
      })
      .map_err(|_| VerifyError::Signature)?;
    match (&self.post_quantum, &root.post_quantum) {
      (None, Some(_)) => {
        return Err(VerifyError::PostQuantumRequired(kid));
      }
      (Some(pq), Some(root)) => root
        .verify(&signed, &pq.payload_sig)
        .map_err(|_| VerifyError::PostQuantumSignature)?,
      // The Ed25519 signature is all this build can check: the
      // root key is given without an ML-DSA-65 key.
      (_, None) => {}
    }
    let expected = if self.post_quantum.is_some() {
      HYBRID_FORMAT_VERSION
    } else {
      FORMAT_VERSION
    };
    if payload.version != expected {
      return Err(VerifyError::Version {
        version: payload.version,
        expected,
      });
    }
    if payload.app != self.app {
      return Err(VerifyError::OtherApp {
        key_app: payload.app,
        app: self.app.clone(),
      });
    }
    Ok(payload)
  }

  /// Whether [Self::verify] checked the root's ML-DSA-65 signature
  /// for the verified `payload`: the key has one, and its root key
  /// is given with its ML-DSA-65 key.
  fn verifies_post_quantum(
    &self,
    roots: &[&str],
    payload: &Payload,
  ) -> bool {
    self.post_quantum.is_some()
      && matches!(
        find_root_key(roots, &payload.root_key_id_hex()),
        Ok(Some(root)) if root.post_quantum.is_some()
      )
  }

  /// Answers `GetSupporterKey` for a nonce ([decode_nonce]): the
  /// key as the browser verifies it, with the instance key's
  /// signature over the [nonce_message], and for a key with a
  /// post-quantum signature the three `post_quantum` fields: the
  /// root's ML-DSA-65 signature, the ML-DSA-65 instance public key
  /// and its signature over the same message.
  ///
  /// The Ed25519 signature is deterministic, the same nonce always
  /// gets the same one. The ML-DSA-65 signature is randomized: it is
  /// another every time, and each verifies.
  ///
  /// Fails only when the ML-DSA-65 implementation does, so never for
  /// a key without a post-quantum signature.
  pub fn respond(
    &self,
    nonce: &[u8; NONCE_BYTES],
  ) -> Result<SignedSupporterKey, PostQuantumError> {
    let message = nonce_message(&self.app, nonce, &self.payload);
    let nonce_sig = self.instance_key.sign(&message);
    let post_quantum_nonce_sig = self
      .post_quantum
      .as_ref()
      .map(|pq| pq.instance_key.sign(&message))
      .transpose()
      .map_err(PostQuantumError::new)?;
    let post_quantum = self.post_quantum.as_ref();
    Ok(SignedSupporterKey {
      payload: BASE64URL_NOPAD.encode(&self.payload),
      payload_sig: BASE64URL_NOPAD.encode(&self.payload_sig),
      instance_public_key: BASE64URL_NOPAD
        .encode(&self.instance_public_key),
      nonce_sig: BASE64URL_NOPAD.encode(&nonce_sig.to_bytes()),
      payload_sig_post_quantum: post_quantum
        .map(|pq| BASE64URL_NOPAD.encode(&pq.payload_sig)),
      instance_public_key_post_quantum: post_quantum
        .map(|pq| BASE64URL_NOPAD.encode(&pq.instance_public_key)),
      nonce_sig_post_quantum: post_quantum_nonce_sig
        .map(|sig| BASE64URL_NOPAD.encode(&sig)),
    })
  }
}
