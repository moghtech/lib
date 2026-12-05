//! Ed25519 signatures ([PkiKind::Signature]): the holder of a
//! private key signs a message, and whoever has the public key can
//! verify the signature. What it gives, and what it does not:
//! - The verifier needs no key of its own, and nothing the verifier
//!   holds lets it make a signature: a client is recognized by its
//!   public key alone.
//! - The message is authenticated, not encrypted: the verifier must
//!   already know it (the request being signed).
//! - A signature verifies for whoever has the public key, wherever
//!   that is: sign who the message is for (the host of the server).
//! - A signature verifies again whenever it is replayed. Bind a
//!   freshness value into the message (a timestamp, a nonce) and
//!   have the verifier enforce a window, as mogh_auth signed
//!   requests do.
//! - Signing is deterministic: the same key and message always give
//!   the same signature. Two messages only differ in their signature
//!   when they differ themselves (a nonce).

use anyhow::{Context, anyhow};
use data_encoding::BASE64;
use ed25519_dalek::Signer as _;
use zeroize::Zeroizing;

use crate::{
  PkiKind,
  key::{Pkcs8PrivateKey, SpkiPublicKey, decode_canonical_base64},
};

/// The order of the Ed25519 base point, little endian:
/// 2^252 + 27742317777372353535851937790883648493.
const ORDER: [u8; 32] = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
  0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Signs `message` with an Ed25519 private key
/// ([PkiKind::Signature]). Returns the 64 byte signature base64
/// encoded for transport (88 characters).
pub fn sign(
  private_key: &Pkcs8PrivateKey,
  message: &[u8],
) -> anyhow::Result<String> {
  let seed =
    Zeroizing::new(private_key.as_raw_bytes(PkiKind::Signature)?);
  // Wiped on drop.
  let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
  Ok(BASE64.encode(&signing_key.sign(message).to_bytes()))
}

/// Verifies that `signature` (base64, as [sign] returns it) was made
/// over `message` by the holder of the private key of `public_key`,
/// an Ed25519 key ([PkiKind::Signature]).
///
/// The key is checked again here (see
/// [SpkiPublicKey::from_raw_bytes]), also one wrapped unchecked with
/// `From<String>`. A signature has one accepted form: the strict
/// verification of RFC 8032 (a canonical `S`, no low order `R`), and
/// canonical base64. So nobody can turn a valid signature into
/// another valid one for the same message, and a signature seen
/// before identifies a replay.
///
/// It does not prevent replay, see the [module][self] docs.
pub fn verify(
  public_key: &SpkiPublicKey,
  message: &[u8],
  signature: &str,
) -> anyhow::Result<()> {
  let public_key = SpkiPublicKey::maybe_pem_to_raw_bytes(
    PkiKind::Signature,
    public_key.as_str(),
  )
  .context("Invalid public key")?;
  let public_key =
    ed25519_dalek::VerifyingKey::from_bytes(&public_key)
      .map_err(|_| anyhow!("Invalid public key"))?;

  let signature = decode_canonical_base64(signature)
    .context("Failed to base64 decode signature")?;
  let signature: [u8; 64] =
    signature.as_slice().try_into().map_err(|_| {
      anyhow!("Signature should be 64 bytes, got {}", signature.len())
    })?;
  // ed25519-dalek only checks this without its
  // 'legacy_compatibility' feature, which any crate of the build
  // can turn on.
  if !is_canonical_scalar(&signature[32..]) {
    return Err(anyhow!("Signature is not canonical"));
  }

  public_key
    .verify_strict(
      message,
      &ed25519_dalek::Signature::from_bytes(&signature),
    )
    .map_err(|_| anyhow!("Signature does not verify"))
}

/// Whether `signature` has the form [sign] returns one in: 64 bytes
/// in canonical base64 (88 characters). It says nothing of whether
/// it verifies, and needs neither the key nor the message: what
/// could never verify can be refused before more work is done for
/// it.
pub fn well_formed(signature: &str) -> bool {
  signature.len() == 88
    && decode_canonical_base64(signature)
      .is_ok_and(|signature| signature.len() == 64)
}

/// Whether the 32 little endian bytes are below the [ORDER] of the
/// base point, as the `S` of a signature must be: `S + ORDER`
/// verifies just the same otherwise.
fn is_canonical_scalar(scalar: &[u8]) -> bool {
  // Compared from the most significant byte down. Nothing here is
  // secret, a signature is public.
  for (byte, order) in scalar.iter().zip(ORDER.iter()).rev() {
    if byte != order {
      return byte < order;
    }
  }
  false
}

/// Hybrid signatures: an Ed25519 signature and an ML-DSA-65 signature
/// (FIPS 204) over the same message, by the two keys of a
/// [PkiKind::Signature] key (see [crate::pq]). Both must verify, so
/// a hybrid signature holds as long as one of the two algorithms
/// does: against a quantum computer which finds the Ed25519 private
/// key, and against a flaw found in ML-DSA.
///
/// Every Ed25519 key signs this way with nothing added to it: its
/// ML-DSA-65 key is derived from its seed. What the verifier needs
/// is the ML-DSA-65 public key, sent along with the signature, and
/// its fingerprint pinned with the Ed25519 key
/// ([crate::pq::HybridPublicKey]).
///
/// Both signatures are over the message as it is given. Start it
/// with a line which names the hybrid signature and both keys (as
/// mogh_auth signed requests do): the Ed25519 half is then no
/// signature of a message a verifier of [sign] takes, and
/// nobody can put another ML-DSA-65 key beside it.
#[cfg(feature = "hybrid")]
pub mod hybrid {
  use anyhow::{Context, anyhow};
  use data_encoding::BASE64;
  use ed25519_dalek::Signer as _;
  use zeroize::Zeroizing;

  use crate::{
    PkiKind,
    key::{Pkcs8PrivateKey, SpkiPublicKey, decode_canonical_base64},
    pq::{self, HybridPublicKey, PqPublicKey, PqSigningKey},
  };

  /// The length of an Ed25519 signature, the first part of a hybrid
  /// one.
  const ED25519_LEN: usize = 64;

  /// The length of a hybrid signature: the Ed25519 signature
  /// followed by the ML-DSA-65 signature.
  pub const SIGNATURE_LEN: usize = ED25519_LEN + pq::SIGNATURE_LEN;

  /// The length of a hybrid signature in base64, as [sign] returns
  /// it: 4500 characters.
  pub const ENCODED_SIGNATURE_LEN: usize =
    SIGNATURE_LEN.div_ceil(3) * 4;

  /// The two private keys of a [PkiKind::Signature] key, ready to
  /// sign. Making it derives the ML-DSA-65 key (a fraction of a
  /// millisecond): keep it to sign more than once.
  pub struct HybridSigner {
    ed25519: ed25519_dalek::SigningKey,
    post_quantum: PqSigningKey,
    public_key: SpkiPublicKey,
  }

  impl HybridSigner {
    pub fn new(
      private_key: &Pkcs8PrivateKey,
    ) -> anyhow::Result<Self> {
      let seed =
        Zeroizing::new(private_key.as_raw_bytes(PkiKind::Signature)?);
      // Wiped on drop.
      let ed25519 = ed25519_dalek::SigningKey::from_bytes(&seed);
      let public_key = SpkiPublicKey::from_raw_bytes(
        PkiKind::Signature,
        ed25519.verifying_key().as_bytes(),
      )?;
      let post_quantum =
        PqSigningKey::from_seed(&*pq::seed_of_signature_key(&seed)?)?;
      Ok(Self {
        ed25519,
        post_quantum,
        public_key,
      })
    }

    /// The Ed25519 public key.
    pub fn public_key(&self) -> &SpkiPublicKey {
      &self.public_key
    }

    /// The ML-DSA-65 public key, which the verifier needs with every
    /// signature.
    pub fn post_quantum_public_key(&self) -> &PqPublicKey {
      self.post_quantum.public_key()
    }

    /// The key as it is pinned: the Ed25519 public key with the
    /// fingerprint of the ML-DSA-65 one.
    pub fn hybrid_public_key(&self) -> HybridPublicKey {
      HybridPublicKey {
        public_key: self.public_key.clone(),
        post_quantum: Some(
          self.post_quantum.public_key().fingerprint(),
        ),
      }
    }

    /// Signs `message` with both keys. Returns the Ed25519 signature
    /// followed by the ML-DSA-65 signature ([SIGNATURE_LEN] bytes),
    /// base64 encoded for transport (4500 characters). The ML-DSA-65
    /// part is randomized: the same message gives another signature
    /// every time.
    pub fn sign(&self, message: &[u8]) -> anyhow::Result<String> {
      let mut signature = Vec::with_capacity(SIGNATURE_LEN);
      signature
        .extend_from_slice(&self.ed25519.sign(message).to_bytes());
      signature.extend_from_slice(&self.post_quantum.sign(message)?);
      Ok(BASE64.encode(&signature))
    }
  }

  /// Redacted: the keys are secret material.
  impl std::fmt::Debug for HybridSigner {
    fn fmt(
      &self,
      f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
      f.debug_struct("HybridSigner")
        .field("public_key", &self.public_key.as_str())
        .finish_non_exhaustive()
    }
  }

  /// Signs `message` with both keys of an Ed25519 private key, see
  /// [HybridSigner::sign].
  pub fn sign(
    private_key: &Pkcs8PrivateKey,
    message: &[u8],
  ) -> anyhow::Result<String> {
    HybridSigner::new(private_key)?.sign(message)
  }

  /// Verifies that `signature` (base64, as [sign] returns it) was
  /// made over `message` by the holder of both private keys: the
  /// Ed25519 one of `public_key`, as [super::verify] verifies it,
  /// and the ML-DSA-65 one of `post_quantum`.
  ///
  /// It says nothing about whether `post_quantum` is the key which
  /// belongs to `public_key`: compare its fingerprint with the
  /// pinned one ([HybridPublicKey::check]).
  ///
  /// Unlike with [super::verify], a signature seen before does not
  /// identify a replay: whoever broke one of the two algorithms
  /// makes a new signature for that half, and so another signature
  /// of the same message out of one they saw. Tell a replay by what
  /// was signed (a nonce in the message), never by the signature.
  pub fn verify(
    public_key: &SpkiPublicKey,
    post_quantum: &PqPublicKey,
    message: &[u8],
    signature: &str,
  ) -> anyhow::Result<()> {
    if signature.len() != ENCODED_SIGNATURE_LEN {
      return Err(anyhow!(
        "A hybrid signature has {ENCODED_SIGNATURE_LEN} characters, got {}",
        signature.len()
      ));
    }
    let signature = decode_canonical_base64(signature)
      .context("Failed to base64 decode signature")?;
    if signature.len() != SIGNATURE_LEN {
      return Err(anyhow!(
        "A hybrid signature has {SIGNATURE_LEN} bytes, got {}",
        signature.len()
      ));
    }
    let (ed25519, ml_dsa) = signature.split_at(ED25519_LEN);
    // The cheap one first.
    super::verify(public_key, message, &BASE64.encode(ed25519))
      .context("The Ed25519 part of the signature")?;
    post_quantum
      .verify(message, ml_dsa)
      .context("The ML-DSA-65 part of the signature")
  }

  /// Whether `signature` has the form [sign] returns one in:
  /// [SIGNATURE_LEN] bytes in canonical base64. It says nothing of
  /// whether it verifies, see [super::well_formed].
  pub fn well_formed(signature: &str) -> bool {
    signature.len() == ENCODED_SIGNATURE_LEN
      && decode_canonical_base64(signature)
        .is_ok_and(|signature| signature.len() == SIGNATURE_LEN)
  }
}
