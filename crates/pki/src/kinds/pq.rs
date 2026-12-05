//! Post-quantum keys: the ML-DSA-65 key (FIPS 204) which goes with
//! an Ed25519 or X25519 key, and the public key form which names
//! both ([HybridPublicKey]).
//!
//! A quantum computer finds an Ed25519 or X25519 private key from
//! its public key, and then authenticates as its holder. A hybrid
//! key adds an ML-DSA-65 key to the classical one, and its holder
//! proves both: a signed request carries two signatures
//! ([crate::signature::hybrid]), a handshake is signed with the
//! ML-DSA key (`mutual::HybridNoiseHandshake`). Whoever broke one of
//! the two algorithms still fails the other.
//!
//! Where the ML-DSA key comes from:
//! - [PkiKind::Signature]: it is derived from the Ed25519 seed
//!   (HKDF-SHA256, see [seed_of_signature_key]). Every signature key
//!   has one, with nothing new to store: an Ed25519 public key gives
//!   away the scalar, which is a hash of the seed, never the seed.
//! - [PkiKind::Mutual]: an X25519 public key gives away the private
//!   key itself, so nothing can be derived from it. The ML-DSA seed
//!   is random, and kept beside the X25519 key in its pkcs8 encoding
//!   (see [crate::Pkcs8PrivateKey]). A key from before 4.2 has none
//!   until it is given one
//!   ([crate::RotatableKeyPair::add_post_quantum_key]).
//!
//! What the other side keeps is the [HybridPublicKey]: the classical
//! public key as before, and the fingerprint of the ML-DSA public
//! key (which is 1952 bytes, sent along with every proof). A pin
//! without a fingerprint accepts the classical key alone, a pin with
//! one requires the proof of the ML-DSA key too
//! ([HybridPublicKey::check]).
//!
//! No quantum computer breaks the classical keys today. So a
//! verifier which holds a classical pin can add the fingerprint the
//! first time the holder proves an ML-DSA key
//! ([PinVerdict::MatchUnpinned]), and require it from then on: the
//! proof came with the classical one, which is still sound.

use std::path::Path;

use anyhow::{Context, anyhow};
use aws_lc_rs::{
  digest, hkdf,
  signature::{
    KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair,
    UnparsedPublicKey,
  },
};
use data_encoding::BASE64;
use zeroize::Zeroizing;

use crate::{
  PkiKind,
  key::{SpkiPublicKey, decode_canonical_base64},
};

/// The length of an ML-DSA-65 seed: the private key, as it is kept.
pub const SEED_LEN: usize = 32;

/// The length of an ML-DSA-65 public key.
pub const PUBLIC_KEY_LEN: usize = 1952;

/// The length of an ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = 3309;

/// The spki der of an ML-DSA-65 public key up to the key bytes
/// (RFC 9881: algorithm `2.16.840.1.101.3.4.3.18`, no parameters).
const SPKI_PREFIX: [u8; 22] = [
  0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
  0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The length of the spki der of an ML-DSA-65 public key.
pub const SPKI_LEN: usize = SPKI_PREFIX.len() + PUBLIC_KEY_LEN;

/// What the seed of the ML-DSA-65 key of an Ed25519 key is derived
/// with, see [seed_of_signature_key].
const SIGNATURE_KEY_SEED_INFO: &[u8] = b"mogh_pki ML-DSA-65 seed v1";

/// The seed of the ML-DSA-65 key which goes with an Ed25519 key, from
/// the 32 byte seed of that key:
///
/// ```text
/// HKDF-SHA256(key: the Ed25519 seed, salt: none,
///             info: "mogh_pki ML-DSA-65 seed v1", length: 32)
/// ```
///
/// The same in every implementation (WebCrypto, Go, openssl), so a
/// signing key gives the same ML-DSA key wherever it is used.
pub fn seed_of_signature_key(
  ed25519_seed: &[u8; 32],
) -> anyhow::Result<Zeroizing<[u8; SEED_LEN]>> {
  struct SeedLen;
  impl hkdf::KeyType for SeedLen {
    fn len(&self) -> usize {
      SEED_LEN
    }
  }
  let mut seed = Zeroizing::new([0u8; SEED_LEN]);
  hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
    .extract(ed25519_seed)
    .expand(&[SIGNATURE_KEY_SEED_INFO], SeedLen)
    .and_then(|derived| derived.fill(&mut *seed))
    .map_err(|_| anyhow!("Failed to derive the ML-DSA-65 seed"))?;
  Ok(seed)
}

/// A new random ML-DSA-65 seed, read from the OS random source.
pub(crate) fn random_seed()
-> anyhow::Result<Zeroizing<[u8; SEED_LEN]>> {
  use rand::TryRng as _;
  let mut seed = Zeroizing::new([0u8; SEED_LEN]);
  rand::rngs::SysRng
    .try_fill_bytes(&mut *seed)
    .context("Failed to read from the OS random source")?;
  Ok(seed)
}

/// An ML-DSA-65 private key, with its public key.
///
/// Made from its 32 byte seed, which is all that is ever stored of
/// it. The key itself lives in aws-lc, which wipes it when it is
/// dropped. The [Debug] output is redacted.
pub struct PqSigningKey {
  key: PqdsaKeyPair,
  public: PqPublicKey,
}

impl PqSigningKey {
  /// The key of a seed (FIPS 204, `ML-DSA.KeyGen_internal`): the
  /// same seed always gives the same key.
  pub fn from_seed(seed: &[u8; SEED_LEN]) -> anyhow::Result<Self> {
    let key = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed)
      .map_err(|_| anyhow!("Failed to make the ML-DSA-65 key"))?;
    let public =
      PqPublicKey::from_raw_bytes(key.public_key().as_ref())?;
    Ok(Self { key, public })
  }

  pub fn public_key(&self) -> &PqPublicKey {
    &self.public
  }

  /// Signs `message` (FIPS 204 `ML-DSA.Sign`, with an empty context
  /// string): [SIGNATURE_LEN] bytes. Signing is randomized, so the
  /// same message gives another signature every time.
  pub fn sign(&self, message: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut signature = vec![0u8; SIGNATURE_LEN];
    let written =
      self.key.sign(message, &mut signature).map_err(|_| {
        anyhow!("Failed to sign with the ML-DSA-65 key")
      })?;
    if written != SIGNATURE_LEN {
      return Err(anyhow!(
        "The ML-DSA-65 signature has {written} bytes, expected {SIGNATURE_LEN}"
      ));
    }
    Ok(signature)
  }
}

/// Redacted: the key is secret material.
impl std::fmt::Debug for PqSigningKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("PqSigningKey")
      .field("fingerprint", &self.public.fingerprint().as_str())
      .finish_non_exhaustive()
  }
}

/// An ML-DSA-65 public key, stored as base64 spki der (2632
/// characters).
///
/// It has one string form: the key bytes are taken as they are (any
/// 1952 bytes are an encoding of a key), behind the one spki header
/// of the algorithm. `From<String>` wraps the string as given,
/// unchecked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqPublicKey(String);

impl From<String> for PqPublicKey {
  fn from(value: String) -> Self {
    Self(value)
  }
}

impl std::fmt::Display for PqPublicKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

impl PqPublicKey {
  /// The length of the string form.
  pub const ENCODED_LEN: usize = SPKI_LEN.div_ceil(3) * 4;

  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn into_inner(self) -> String {
    self.0
  }

  /// The key as pem (`-----BEGIN PUBLIC KEY-----`), as openssl reads
  /// it.
  pub fn as_pem(&self) -> String {
    crate::key::encode_pem("PUBLIC KEY", &self.0)
  }

  /// The key from its [PUBLIC_KEY_LEN] raw bytes.
  pub fn from_raw_bytes(public_key: &[u8]) -> anyhow::Result<Self> {
    if public_key.len() != PUBLIC_KEY_LEN {
      return Err(anyhow!(
        "An ML-DSA-65 public key has {PUBLIC_KEY_LEN} bytes, got {}",
        public_key.len()
      ));
    }
    let mut der = Vec::with_capacity(SPKI_LEN);
    der.extend_from_slice(&SPKI_PREFIX);
    der.extend_from_slice(public_key);
    Ok(Self(BASE64.encode(&der)))
  }

  /// The key from its spki der (not base64).
  pub fn from_der(spki_der: &[u8]) -> anyhow::Result<Self> {
    check_spki(spki_der)?;
    Ok(Self(BASE64.encode(spki_der)))
  }

  /// Accepts pem (`-----BEGIN PUBLIC KEY-----`) or base64 spki der.
  /// Surrounding whitespace is ignored.
  pub fn from_maybe_pem(public_key: &str) -> anyhow::Result<Self> {
    let der = SpkiPublicKey::maybe_pem_to_der(public_key)?;
    Self::from_der(&der)
  }

  /// The spki der of the key.
  pub fn to_der(&self) -> anyhow::Result<Vec<u8>> {
    let der = BASE64
      .decode(self.0.as_bytes())
      .context("The ML-DSA-65 public key is not base64")?;
    check_spki(&der)?;
    Ok(der)
  }

  /// The fingerprint of the key: the SHA-256 of its spki der, which
  /// names the algorithm with the key. What a [HybridPublicKey]
  /// holds of it.
  pub fn fingerprint(&self) -> PqFingerprint {
    // A key wrapped unchecked gives the fingerprint of whatever its
    // base64 holds (or of the string), which matches no real key.
    let der = BASE64
      .decode(self.0.as_bytes())
      .unwrap_or_else(|_| self.0.as_bytes().to_vec());
    PqFingerprint::of_der(&der)
  }

  /// Verifies that `signature` was made over `message` by the holder
  /// of the private key ([PqSigningKey::sign]).
  pub fn verify(
    &self,
    message: &[u8],
    signature: &[u8],
  ) -> anyhow::Result<()> {
    if signature.len() != SIGNATURE_LEN {
      return Err(anyhow!(
        "An ML-DSA-65 signature has {SIGNATURE_LEN} bytes, got {}",
        signature.len()
      ));
    }
    let der = self.to_der()?;
    UnparsedPublicKey::new(&ML_DSA_65, &der[SPKI_PREFIX.len()..])
      .verify(message, signature)
      .map_err(|_| anyhow!("The ML-DSA-65 signature does not verify"))
  }
}

/// Whether the bytes are the spki der of an ML-DSA-65 public key.
fn check_spki(spki_der: &[u8]) -> anyhow::Result<()> {
  if spki_der.len() != SPKI_LEN || !spki_der.starts_with(&SPKI_PREFIX)
  {
    return Err(anyhow!(
      "Not an ML-DSA-65 public key (spki der of {SPKI_LEN} bytes), got {} bytes",
      spki_der.len()
    ));
  }
  Ok(())
}

/// The fingerprint of an ML-DSA-65 public key
/// ([PqPublicKey::fingerprint]): the SHA-256 of its spki der, in
/// base64 (44 characters).
///
/// ```sh
/// openssl pkey -pubin -in key.pub -outform DER | openssl dgst -sha256 -binary | base64
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PqFingerprint(String);

impl PqFingerprint {
  /// The length of the string form.
  pub const ENCODED_LEN: usize = 44;

  fn of_der(spki_der: &[u8]) -> Self {
    Self(
      BASE64
        .encode(digest::digest(&digest::SHA256, spki_der).as_ref()),
    )
  }

  /// The SHA-256 of no input at all. No key has it: it is what the
  /// command above prints when the step making the key failed and
  /// handed on nothing (an OpenSSL before 3.5 has no ML-DSA-65).
  const OF_NOTHING: &str =
    "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

  /// Parses a fingerprint: 32 bytes in canonical base64. The SHA-256
  /// of nothing is refused: pinned, it would lock its key out (no
  /// key proves it).
  pub fn parse(fingerprint: &str) -> anyhow::Result<Self> {
    let well_formed = fingerprint.len() == Self::ENCODED_LEN
      && decode_canonical_base64(fingerprint)
        .is_ok_and(|bytes| bytes.len() == 32);
    if !well_formed {
      return Err(anyhow!(
        "Not the fingerprint of a post-quantum key: expected the base64 of 32 bytes ({} characters)",
        Self::ENCODED_LEN
      ));
    }
    if fingerprint == Self::OF_NOTHING {
      return Err(anyhow!(
        "Not the fingerprint of a post-quantum key: this is the SHA-256 of nothing, which a command prints when the step making the key failed before it (OpenSSL has ML-DSA-65 from version 3.5 on)"
      ));
    }
    Ok(Self(fingerprint.to_string()))
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn into_inner(self) -> String {
    self.0
  }
}

impl std::fmt::Display for PqFingerprint {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(&self.0)
  }
}

/// What separates the public key from the fingerprint in the string
/// form of a [HybridPublicKey]. No base64 character.
pub const HYBRID_SEPARATOR: char = '.';

/// A public key with the fingerprint of the ML-DSA-65 key of its
/// holder: who a hybrid key belongs to, as the other side keeps it.
///
/// The string form is the public key as before, alone or followed
/// by a `.` and the fingerprint:
///
/// ```text
/// MCowBQYDK2VuAyEA...=
/// MCowBQYDK2VuAyEA...=.LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=
/// ```
///
/// A key without a fingerprint is the classical key alone. Used as
/// a pin it accepts whoever proves that key, with [Self::check]
/// telling when its holder also proved an ML-DSA key which can be
/// pinned from then on. A key with a fingerprint requires both
/// proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
  /// The Ed25519 ([PkiKind::Signature]) or X25519
  /// ([PkiKind::Mutual]) public key.
  pub public_key: SpkiPublicKey,
  /// The fingerprint of the ML-DSA-65 public key, `None` for the
  /// classical key alone.
  pub post_quantum: Option<PqFingerprint>,
}

/// How the key somebody proved to hold compares with a pinned one,
/// see [HybridPublicKey::check].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinVerdict {
  /// Another key than the pinned one.
  OtherKey,
  /// The classical key of the pin, without the ML-DSA key the pin
  /// names: none was proved, or another one. This is what somebody
  /// who broke the classical key looks like, and what a holder
  /// looks like which runs a version from before it had the ML-DSA
  /// key. Refuse it: to accept the holder without, the pin has to
  /// be replaced by the classical key on purpose.
  PostQuantumRequired,
  /// The pinned key: the classical key, and the ML-DSA key when the
  /// pin names one.
  Match,
  /// The classical key of a pin which names no ML-DSA key, by a
  /// holder which proved one. Accept it, and replace the pin with
  /// the key that was proved to require both from then on.
  MatchUnpinned,
}

impl PinVerdict {
  /// Whether the key is the pinned one ([PinVerdict::Match],
  /// [PinVerdict::MatchUnpinned]).
  pub fn accepted(self) -> bool {
    matches!(self, PinVerdict::Match | PinVerdict::MatchUnpinned)
  }
}

impl HybridPublicKey {
  /// The classical key alone.
  pub fn classical(public_key: SpkiPublicKey) -> Self {
    Self {
      public_key,
      post_quantum: None,
    }
  }

  /// Whether the key names an ML-DSA key.
  pub fn is_post_quantum(&self) -> bool {
    self.post_quantum.is_some()
  }

  /// Parses the string form: a public key of `pki_kind` (base64 spki
  /// der, or pem), alone or followed by `.` and the fingerprint of
  /// an ML-DSA-65 key. Surrounding whitespace is ignored. The public
  /// key is checked as [SpkiPublicKey::from_maybe_pem] checks it.
  pub fn parse(pki_kind: PkiKind, key: &str) -> anyhow::Result<Self> {
    let key = key.trim();
    match key.rsplit_once(HYBRID_SEPARATOR) {
      Some((public_key, fingerprint)) => Ok(Self {
        public_key: SpkiPublicKey::from_maybe_pem(
          pki_kind, public_key,
        )?,
        post_quantum: Some(PqFingerprint::parse(fingerprint)?),
      }),
      None => Ok(Self::classical(SpkiPublicKey::from_maybe_pem(
        pki_kind, key,
      )?)),
    }
  }

  /// Supports file or hardcoded spec, as [SpkiPublicKey::from_spec]:
  ///
  /// - Direct pass: `public_key = "MCow..."`, in any form
  ///   [Self::parse] takes
  /// - File path: `public_key = "file:/path/to/key.pub"`, a file
  ///   holding any of those forms
  pub fn from_spec(
    pki_kind: PkiKind,
    spec: &str,
  ) -> anyhow::Result<Self> {
    match crate::key::key_spec_path(spec)? {
      Some(path) => Self::from_file(pki_kind, path),
      None => Self::parse(pki_kind, spec),
    }
  }

  /// Reads a public key file in any form [Self::parse] takes.
  pub fn from_file(
    pki_kind: PkiKind,
    path: impl AsRef<Path>,
  ) -> anyhow::Result<Self> {
    let path = path.as_ref();
    let contents = std::fs::read(path).with_context(|| {
      format!("Failed to read public key at {path:?}")
    })?;
    let contents = std::str::from_utf8(&contents).map_err(|_| {
      anyhow!(
        "Invalid public key file at {path:?}: it is not UTF-8 text. A public key file holds pem or base64 spki der: convert a binary DER key with `openssl pkey -pubin -inform DER -in <file>`"
      )
    })?;
    Self::parse(pki_kind, contents)
      .with_context(|| format!("Invalid public key file at {path:?}"))
  }

  /// The key without the fingerprint: what a peer which knows
  /// nothing of ML-DSA keys is told, and compares with.
  pub fn to_classical(&self) -> Self {
    Self::classical(self.public_key.clone())
  }

  /// Compares the key somebody proved to hold (`proved`: what a
  /// handshake or a verified signature gave) with this pinned key.
  /// See [PinVerdict].
  pub fn check(&self, proved: &HybridPublicKey) -> PinVerdict {
    if self.public_key != proved.public_key {
      return PinVerdict::OtherKey;
    }
    match (&self.post_quantum, &proved.post_quantum) {
      (Some(pinned), Some(proved)) if pinned == proved => {
        PinVerdict::Match
      }
      (Some(_), _) => PinVerdict::PostQuantumRequired,
      (None, Some(_)) => PinVerdict::MatchUnpinned,
      (None, None) => PinVerdict::Match,
    }
  }
}

impl std::fmt::Display for HybridPublicKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.public_key.as_str())?;
    if let Some(fingerprint) = &self.post_quantum {
      write!(f, "{HYBRID_SEPARATOR}{fingerprint}")?;
    }
    Ok(())
  }
}

impl From<SpkiPublicKey> for HybridPublicKey {
  fn from(public_key: SpkiPublicKey) -> Self {
    Self::classical(public_key)
  }
}

#[cfg(test)]
mod tests;
