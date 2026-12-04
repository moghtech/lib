use std::path::Path;

use anyhow::{Context, anyhow};
use data_encoding::BASE64;
use der::{Decode as _, Encode as _, asn1::OctetStringRef};

use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{KeyAlgorithm, PkiKind};

/// The error for input that is neither raw key bytes nor pkcs8.
const NOT_A_PRIVATE_KEY: &str =
  "Private key must be 32 characters or less, or pkcs8 encoded.";

/// The forms [Pkcs8PrivateKey::from_inline_key] takes, for its
/// errors.
const INLINE_KEY_FORMS: &str = "a private key given inline must be pkcs8 encoded (pem, or base64 der) or exactly 32 raw bytes";

/// The contents of a key file without the one line break that
/// follows a raw key of exactly 32 bytes; other contents as they
/// are.
///
/// 33 or 34 bytes are no key in any form (pkcs8 is longer in pem and
/// in base64 der, a raw key has at most 32), so such a file was an
/// error before, and nothing that loaded reads differently. A value
/// which a `_FILE` variable used to hand over trimmed (32 characters
/// and the line break of `echo`) is the same key as a key file.
fn raw_key_without_line_break(contents: &str) -> &str {
  let key = contents
    .strip_suffix("\r\n")
    .or_else(|| contents.strip_suffix('\n'));
  match key {
    // A `\r` left at the end is half a line break, not a key byte
    // somebody meant.
    Some(key) if key.len() == 32 && !key.ends_with('\r') => key,
    _ => contents,
  }
}

/// The raw keys a parse of private key text takes, see
/// [Pkcs8PrivateKey::maybe_raw_bytes] and
/// [Pkcs8PrivateKey::from_inline_key].
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawKeys {
  /// Input of 32 bytes or fewer, zero padded.
  UpTo32,
  /// Input of exactly 32 bytes, the key itself.
  Exactly32,
}

/// The pkcs8 der of an X25519 key which carries the seed of an
/// ML-DSA-65 key, up to the X25519 key bytes. The layout, 99 bytes:
///
/// ```text
/// PrivateKeyInfo ::= SEQUENCE {
///   version              INTEGER 0,
///   privateKeyAlgorithm  { id-X25519 },
///   privateKey           OCTET STRING { OCTET STRING (32) },
///   attributes       [0] { SEQUENCE {
///     type    id-ml-dsa-65,
///     values  SET { OCTET STRING (32) } } } }
/// ```
///
/// The seed is an attribute of the X25519 key, which pkcs8 has room
/// for: `openssl pkey` reads the file as the X25519 key it is.
const HYBRID_HEAD: [u8; 16] = [
  0x30, 0x61, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x6e, 0x04, 0x22, 0x04, 0x20,
];

/// What follows the X25519 key bytes in the der of [HYBRID_HEAD], up
/// to the seed: the attribute of type `2.16.840.1.101.3.4.3.18`
/// (ML-DSA-65).
const HYBRID_ATTRIBUTE: [u8; 19] = [
  0xa0, 0x31, 0x30, 0x2f, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
  0x03, 0x04, 0x03, 0x12, 0x31, 0x22, 0x04, 0x20,
];

/// The length of the der of [HYBRID_HEAD].
const HYBRID_LEN: usize =
  HYBRID_HEAD.len() + 32 + HYBRID_ATTRIBUTE.len() + 32;

/// The error for an X25519 key whose pkcs8 carries attributes in
/// any other encoding than the one of [HYBRID_HEAD].
///
/// The attributes are where such a key keeps its ML-DSA-65 key.
/// Loaded without them, the key would pass for one which has none,
/// and be given a new one in place of its own
/// (`RotatableKeyPair::add_post_quantum_key`): so it is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnreadKeyAttributes;

impl std::fmt::Display for UnreadKeyAttributes {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str(
      "The X25519 private key carries pkcs8 attributes which this version doesn't read: its post-quantum key may be one of them, so it is not loaded without them. `openssl pkey -in <file> -out <file>.plain` gives the X25519 key alone",
    )
  }
}

impl std::error::Error for UnreadKeyAttributes {}

/// A private key as parsed from any of its forms.
pub(crate) struct ParsedKey {
  /// The X25519 key, or the Ed25519 seed.
  pub(crate) raw: Zeroizing<[u8; 32]>,
  /// The seed of the ML-DSA-65 key an X25519 key carries, see
  /// [Pkcs8PrivateKey].
  pub(crate) post_quantum_seed: Option<Zeroizing<[u8; 32]>>,
}

/// A private key, stored as base64 pkcs8 (v1) der: an Ed25519 key
/// for [PkiKind::Signature], an X25519 key for [PkiKind::Mutual].
/// The encoding names the algorithm, and whatever reads the key
/// bytes takes the [PkiKind] they are used as: a key of the other
/// algorithm is refused ([crate::WrongKeyAlgorithm]).
///
/// An X25519 key can carry the seed of an ML-DSA-65 key, the
/// post-quantum key of a hybrid key (see `pq`, with the `hybrid`
/// feature): an attribute in the same pkcs8, 132 characters instead
/// of 64. Every form of the key keeps it (pem, base64 der), and a
/// pkcs8 reader which knows nothing of it finds the X25519 key
/// (`openssl pkey`). The seed is read in the one encoding it is
/// written in: an X25519 key whose pkcs8 carries any other
/// attributes is refused, never loaded as the X25519 key alone,
/// which would pass for a key without an ML-DSA-65 key. An Ed25519
/// key carries none: its ML-DSA-65 key is derived from it, and the
/// attributes of its pkcs8 are dropped.
///
/// Secret material: the string is wiped from memory on drop, and
/// the [Debug] output is redacted. There is no
/// [Display][std::fmt::Display], so the key can't be formatted into
/// logs or errors by accident: take its text explicitly with
/// [Self::as_str] or [Self::into_inner] (or [Self::as_pem]). The
/// raw `[u8; 32]` copies returned by [Self::as_raw_bytes] and
/// [Self::maybe_raw_bytes] are the caller's to wipe. Wiping is best
/// effort: the Noise handshake keeps its own copy of the key, which
/// it does not wipe.
///
/// ```compile_fail,E0277
/// let key =
///   mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
///     .unwrap()
///     .private;
/// let _ = format!("{key}");
/// ```
#[derive(Clone)]
pub struct Pkcs8PrivateKey(String);

/// Constant-time comparison to avoid leaking
/// secret key material through timing side channels.
impl PartialEq for Pkcs8PrivateKey {
  fn eq(&self, other: &Self) -> bool {
    self.as_bytes().ct_eq(other.as_bytes()).into()
  }
}

impl Eq for Pkcs8PrivateKey {}

impl Drop for Pkcs8PrivateKey {
  fn drop(&mut self) {
    self.0.zeroize();
  }
}

impl From<String> for Pkcs8PrivateKey {
  fn from(value: String) -> Self {
    Self(value)
  }
}

/// Redacted: the key is secret material.
impl std::fmt::Debug for Pkcs8PrivateKey {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.write_str("Pkcs8PrivateKey(<redacted>)")
  }
}

impl Pkcs8PrivateKey {
  /// The full private key (base64 pkcs8 der). Secret: never format
  /// it into logs or errors.
  pub fn as_str(&self) -> &str {
    &self.0
  }

  pub fn as_bytes(&self) -> &[u8] {
    self.0.as_bytes()
  }

  /// The full private key (base64 pkcs8 der), moved out. The
  /// returned string is not wiped on drop.
  pub fn into_inner(mut self) -> String {
    // Taken, as the Drop impl wipes what is left.
    std::mem::take(&mut self.0)
  }

  pub fn as_pem(&self) -> String {
    super::encode_pem("PRIVATE KEY", &self.0)
  }

  /// Writes the key as pem to `path` (see `mogh_secret_file::write`:
  /// an atomic replace, a new file is `0600`). A file which can't be
  /// replaced, like a docker / kubernetes single file mount, is
  /// written in place, which is not atomic: the whole key with one
  /// write over what the file holds, cut to its length after, then
  /// synced. A `path` ending in `.pub` is refused: that names a
  /// public key file.
  pub fn write_pem_sync(
    &self,
    path: impl AsRef<Path>,
  ) -> anyhow::Result<()> {
    let path = path.as_ref();
    super::check_private_key_path(path)?;
    // Ensure the parent directory exists
    tracing::info!("Writing private key to {path:?}");
    let pem = Zeroizing::new(self.as_pem());
    mogh_secret_file::write(path, pem.as_bytes()).with_context(|| {
      format!("Failed to write private key pem to {path:?}")
    })
  }

  /// [Self::write_pem_sync], writing with tokio.
  pub async fn write_pem_async(
    &self,
    path: impl AsRef<Path>,
  ) -> anyhow::Result<()> {
    let path = path.as_ref();
    super::check_private_key_path(path)?;
    // Ensure the parent directory exists
    tracing::info!("Writing private key to {path:?}");
    let pem = Zeroizing::new(self.as_pem());
    mogh_secret_file::write_async(path, pem.as_bytes())
      .await
      .with_context(|| {
        format!("Failed to write private key pem to {path:?}")
      })
  }

  /// Writes the key as pem to a new file at `path`, never over
  /// anything there (see `mogh_secret_file::write_new`: the file
  /// appears with all of its contents or not at all, `0600`).
  /// `Ok(false)`, with nothing written, when something is at `path`
  /// already: for a key file found missing, which another process
  /// may create first. A `path` ending in `.pub` is refused, as by
  /// [Self::write_pem_sync].
  pub(super) fn write_pem_new_sync(
    &self,
    path: &Path,
  ) -> anyhow::Result<bool> {
    super::check_private_key_path(path)?;
    let pem = Zeroizing::new(self.as_pem());
    match mogh_secret_file::write_new(path, pem.as_bytes()) {
      Ok(()) => {
        tracing::info!("Wrote a new private key to {path:?}");
        Ok(true)
      }
      Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
        Ok(false)
      }
      Err(e) => Err(e).with_context(|| {
        format!("Failed to write private key pem to {path:?}")
      }),
    }
  }

  /// Reads a private key file in any of the forms
  /// [Self::from_maybe_raw_bytes] accepts, which are text: pem,
  /// base64 pkcs8 der (the pem body), or a raw key of up to 32
  /// characters. A binary file (a DER file as `openssl genpkey
  /// -outform DER` writes it, 32 random bytes) is an error naming
  /// these forms and how to convert a DER file. An empty (or
  /// whitespace only) file is an error, not a key.
  ///
  /// A raw key of exactly 32 bytes may be followed by one line break
  /// (`echo` and most editors write one): the line break is not part
  /// of the key then. Any other raw key is used as written.
  pub fn from_file(
    pki_kind: PkiKind,
    path: impl AsRef<Path>,
  ) -> anyhow::Result<Self> {
    let path = path.as_ref();
    // Bytes first, so they are zeroized whatever they hold (also a
    // binary key refused below).
    let contents =
      Zeroizing::new(std::fs::read(path).with_context(|| {
        format!("Failed to read private key at {path:?}")
      })?);
    let contents = std::str::from_utf8(&contents).map_err(|_| {
      anyhow!(
        "Invalid private key file at {path:?}: it is not UTF-8 text. A key file holds pem, base64 pkcs8 der, or a raw key of up to 32 characters: convert a binary DER key with `openssl pkey -inform DER -in <file>`"
      )
    })?;
    Self::from_maybe_raw_bytes(
      pki_kind,
      raw_key_without_line_break(contents),
    )
    .with_context(|| format!("Invalid private key file at {path:?}"))
  }

  /// Parses a private key in any of these forms, see
  /// [Self::maybe_raw_bytes]:
  /// - pkcs8 base64 pem (rfc7468, openssl)
  /// - pkcs8 base64 der (the pem body)
  /// - raw key bytes (32 or fewer), zero padded to 32
  ///
  /// The key is stored in the canonical form: base64 pkcs8 v1 der
  /// (a v2 key's embedded public key is dropped).
  ///
  /// For keys handed out as raw values on purpose (eg. an onboarding
  /// or recovery key: random, and exactly 32 characters). A key a
  /// person writes down (the identity of a node in its config, a
  /// key somebody chose) takes [Self::from_inline_key], which refuses
  /// a short raw value.
  pub fn from_maybe_raw_bytes(
    pki_kind: PkiKind,
    maybe_pkcs8_private_key: &str,
  ) -> anyhow::Result<Self> {
    let key = Self::parse(
      pki_kind,
      maybe_pkcs8_private_key,
      RawKeys::UpTo32,
    )?;
    Self::encode(pki_kind, &key)
  }

  /// Parses a private key given inline, as a value a person writes
  /// down: the key of a node's own identity in its config
  /// ([RotatableKeyPair::from_private_key_spec][super::RotatableKeyPair::from_private_key_spec]),
  /// or a key somebody chose. It must be one of:
  /// - pkcs8 encoded: pem (rfc7468, openssl), or base64 der (the pem
  ///   body), v1 or v2
  /// - exactly 32 raw bytes: the X25519 key (or Ed25519 seed)
  ///   itself, used exactly as given
  ///
  /// [Self::from_maybe_raw_bytes] also takes a shorter raw value,
  /// zero padded to 32 bytes. That value is the key itself, with no
  /// key derivation, so `changeme` or the name of the node is a key
  /// anybody can find from its public key (which is no secret: a
  /// server pins it, a UI shows it, every handshake sends it), to
  /// act as the node. It is refused here, as is a value which reads
  /// like a path ([looks_like_a_path][super::looks_like_a_path]):
  /// taken as raw bytes, the path would be the key. Generate a key
  /// instead (`EncodedKeyPair::generate`, `openssl genpkey -algorithm
  /// ed25519` for a signature key), or keep it in a key file.
  ///
  /// The errors name the accepted forms, never the value.
  pub fn from_inline_key(
    pki_kind: PkiKind,
    private_key: &str,
  ) -> anyhow::Result<Self> {
    let key = Self::parse(pki_kind, private_key, RawKeys::Exactly32)?;
    Self::encode(pki_kind, &key)
  }

  /// Encodes raw private key bytes (32 or fewer, zero padded to 32)
  /// as base64 pkcs8 v1 der: the X25519 key for [PkiKind::Mutual],
  /// the Ed25519 seed for [PkiKind::Signature]. Empty input, and
  /// the all zero key, are refused: every deployment would share
  /// that key.
  pub fn from_raw_bytes(
    pki_kind: PkiKind,
    private_key: &[u8],
  ) -> anyhow::Result<Self> {
    if private_key.len() > 32 {
      return Err(anyhow!(
        "Private key bytes too long, expected 32 bytes or less."
      ));
    }
    if private_key.is_empty() {
      return Err(anyhow!("Private key is empty"));
    }

    let mut raw = Zeroizing::new([0u8; 32]);
    raw[..private_key.len()].copy_from_slice(private_key);
    check_raw_private_key(pki_kind, &raw)?;
    Self::encode(
      pki_kind,
      &ParsedKey {
        raw,
        post_quantum_seed: None,
      },
    )
  }

  /// Encodes a checked key in the stored form. The ML-DSA-65 seed
  /// is kept with an X25519 key only (see [Pkcs8PrivateKey]).
  fn encode(
    pki_kind: PkiKind,
    key: &ParsedKey,
  ) -> anyhow::Result<Self> {
    let raw = &key.raw;
    if let (KeyAlgorithm::X25519, Some(seed)) =
      (pki_kind.key_algorithm(), &key.post_quantum_seed)
    {
      let mut der = Zeroizing::new([0u8; HYBRID_LEN]);
      let (head, rest) = der.split_at_mut(HYBRID_HEAD.len());
      head.copy_from_slice(&HYBRID_HEAD);
      let (x25519, rest) = rest.split_at_mut(32);
      x25519.copy_from_slice(&raw[..]);
      let (attribute, ml_dsa) =
        rest.split_at_mut(HYBRID_ATTRIBUTE.len());
      attribute.copy_from_slice(&HYBRID_ATTRIBUTE);
      ml_dsa.copy_from_slice(&seed[..]);
      return Ok(Self(BASE64.encode(&der[..])));
    }

    let octet = OctetStringRef::new(&raw[..])
      .map_err(anyhow::Error::msg)
      .context("Failed to parse private key bytes into octet")?;

    let mut octet_buf = Zeroizing::new([0u8; 128]);
    let octet_der = octet
      .encode_to_slice(&mut *octet_buf)
      .map_err(anyhow::Error::msg)
      .context("Failed to write private key octet into der")?;

    let pki = pkcs8::PrivateKeyInfoRef {
      algorithm: super::algorithm(pki_kind),
      private_key: OctetStringRef::new(octet_der)
        .map_err(anyhow::Error::msg)
        .context("Failed to wrap private key der into octet")?,
      public_key: None,
    };

    let mut der_buf = Zeroizing::new([0u8; 128]);
    let private_key = pki
      .encode_to_slice(&mut *der_buf)
      .map_err(anyhow::Error::msg)
      .context("Failed to write private key info into der")?;

    Ok(Self(BASE64.encode(private_key)))
  }

  /// The raw key bytes, see [Self::maybe_raw_bytes]. Refused when
  /// this is no key of `pki_kind`.
  pub fn as_raw_bytes(
    &self,
    pki_kind: PkiKind,
  ) -> anyhow::Result<[u8; 32]> {
    Self::raw_bytes(pki_kind, self.0.as_bytes())
  }

  /// Converts pkcs8 base64 bytes
  /// to raw private key
  pub fn raw_bytes(
    pki_kind: PkiKind,
    pkcs8_private_key: &[u8],
  ) -> anyhow::Result<[u8; 32]> {
    Ok(*Self::parse_base64(pki_kind, pkcs8_private_key)?.raw)
  }

  /// The key in base64 pkcs8 der.
  fn parse_base64(
    pki_kind: PkiKind,
    pkcs8_private_key: &[u8],
  ) -> anyhow::Result<ParsedKey> {
    let decoded = Zeroizing::new(
      BASE64
        .decode(pkcs8_private_key)
        .context("Private key is not valid base64 encoding")?,
    );
    Self::parse_der(pki_kind, &decoded)
  }

  /// This key, parsed.
  #[cfg(feature = "hybrid")]
  pub(crate) fn parsed(
    &self,
    pki_kind: PkiKind,
  ) -> anyhow::Result<ParsedKey> {
    Self::parse_base64(pki_kind, self.0.as_bytes())
  }

  /// The raw private key (the X25519 key for [PkiKind::Mutual], the
  /// Ed25519 seed for [PkiKind::Signature]), from any of:
  /// - pkcs8 base64 pem (rfc7468, openssl)
  /// - pkcs8 base64 der (the pem body), v1 or v2
  /// - raw key bytes: input of 32 characters or fewer is used as the
  ///   key itself, zero padded to 32.
  ///
  /// A pkcs8 key names its algorithm: one of the other algorithm
  /// than `pki_kind` uses is refused ([crate::WrongKeyAlgorithm]).
  /// Raw key bytes name none, they are the key of whatever kind
  /// they are used as (and so a different key for each).
  ///
  /// Surrounding whitespace (a key file's trailing newline) is
  /// ignored for the pem and base64 forms. Raw input is used exactly
  /// as given, so a key keeps deriving the same public key however
  /// it is passed.
  ///
  /// Empty or whitespace only input, and the all zero key, are
  /// refused: every deployment given them would share the same,
  /// publicly known key.
  ///
  /// A raw key is the X25519 scalar (or Ed25519 seed) itself, with
  /// no key derivation, so a short or guessable value can be brute
  /// forced from the public key. Prefer a generated key
  /// (`EncodedKeyPair::generate`). [Self::from_inline_key] takes a
  /// raw key of exactly 32 bytes only.
  pub fn maybe_raw_bytes(
    pki_kind: PkiKind,
    maybe_pkcs8_private_key: &str,
  ) -> anyhow::Result<[u8; 32]> {
    Ok(
      *Self::parse(
        pki_kind,
        maybe_pkcs8_private_key,
        RawKeys::UpTo32,
      )?
      .raw,
    )
  }

  /// The key in any form [Self::maybe_raw_bytes] takes, with the
  /// ML-DSA-65 seed it may carry.
  #[cfg(feature = "hybrid")]
  pub(crate) fn parse_any(
    pki_kind: PkiKind,
    maybe_pkcs8_private_key: &str,
  ) -> anyhow::Result<ParsedKey> {
    Self::parse(pki_kind, maybe_pkcs8_private_key, RawKeys::UpTo32)
  }

  /// [Self::maybe_raw_bytes], taking the raw keys `raw_keys` says.
  fn parse(
    pki_kind: PkiKind,
    maybe_pkcs8_private_key: &str,
    raw_keys: RawKeys,
  ) -> anyhow::Result<ParsedKey> {
    let trimmed = maybe_pkcs8_private_key.trim();
    if trimmed.is_empty() {
      return Err(anyhow!("Private key is empty"));
    }
    // check pem rfc7468 (openssl)
    if trimmed.starts_with("-----BEGIN") {
      let (_label, private_key_der) =
        pem_rfc7468::decode_vec(trimmed.as_bytes())
          .map_err(anyhow::Error::msg)
          .context("Failed to get der from pem")?;
      let private_key_der = Zeroizing::new(private_key_der);
      return Self::parse_der(pki_kind, &private_key_der);
    }
    if raw_keys == RawKeys::Exactly32
      && super::looks_like_a_path(maybe_pkcs8_private_key)
    {
      return Err(anyhow!(
        "The private key looks like a file path, which would be taken for the key itself: {INLINE_KEY_FORMS}"
      ));
    }
    let len = maybe_pkcs8_private_key.len();
    let raw = match raw_keys {
      RawKeys::UpTo32 => len <= 32,
      RawKeys::Exactly32 if len < 32 => {
        return Err(anyhow!(
          "The private key is shorter than 32 bytes: {INLINE_KEY_FORMS}. A shorter raw value would be used as the key itself, which anybody can find from the public key: generate a key, or keep it in a key file"
        ));
      }
      RawKeys::Exactly32 => len == 32,
    };
    if raw {
      let mut res = Zeroizing::new([0u8; 32]);
      res[..len].copy_from_slice(maybe_pkcs8_private_key.as_bytes());
      check_raw_private_key(pki_kind, &res)?;
      return Ok(ParsedKey {
        raw: res,
        post_quantum_seed: None,
      });
    }
    // base64 der
    Self::parse_base64(pki_kind, trimmed.as_bytes()).map_err(|e| {
      // A key of the other algorithm, or one with attributes which
      // are not read, is a private key: its own error says more
      // than the hint for unparseable input.
      if e.is::<crate::WrongKeyAlgorithm>()
        || e.is::<UnreadKeyAttributes>()
      {
        e
      } else {
        match raw_keys {
          RawKeys::UpTo32 => e.context(NOT_A_PRIVATE_KEY),
          RawKeys::Exactly32 => e.context(format!(
            "Invalid private key: {INLINE_KEY_FORMS}"
          )),
        }
      }
    })
  }

  /// The key in pkcs8 der. An X25519 key which carries an ML-DSA-65
  /// seed is read in the one encoding [Self::encode] writes. Any
  /// other attributes on an X25519 key are [UnreadKeyAttributes]:
  /// the seed may be among them (in another layout, or as another
  /// version writes it), and the key is never taken for one without.
  /// A pkcs8 without attributes is the key alone (v1, or v2 with the
  /// public key, which is dropped). An Ed25519 key carries no seed,
  /// its attributes are dropped.
  fn parse_der(
    pki_kind: PkiKind,
    decoded: &[u8],
  ) -> anyhow::Result<ParsedKey> {
    let x25519 = pki_kind.key_algorithm() == KeyAlgorithm::X25519;
    if x25519
      && decoded.len() == HYBRID_LEN
      && decoded.starts_with(&HYBRID_HEAD)
      && decoded[HYBRID_HEAD.len() + 32..]
        .starts_with(&HYBRID_ATTRIBUTE)
    {
      let mut raw = Zeroizing::new([0u8; 32]);
      raw.copy_from_slice(
        &decoded[HYBRID_HEAD.len()..HYBRID_HEAD.len() + 32],
      );
      check_raw_private_key(pki_kind, &raw)?;
      let mut seed = Zeroizing::new([0u8; 32]);
      seed.copy_from_slice(&decoded[HYBRID_LEN - 32..]);
      if seed.iter().all(|byte| *byte == 0) {
        return Err(anyhow!(
          "The post-quantum seed of the private key is all zero, a publicly known key"
        ));
      }
      return Ok(ParsedKey {
        raw,
        post_quantum_seed: Some(seed),
      });
    }
    let pki = pkcs8::PrivateKeyInfoRef::from_der(decoded)
      .map_err(anyhow::Error::msg)
      .context("Failed to parse pki from der")?;
    super::check_algorithm(pki_kind, &pki.algorithm.oid, "Private")?;
    if x25519
      && carries_attributes(decoded)
        .map_err(anyhow::Error::msg)
        .context("Failed to read the fields of the pki")?
    {
      return Err(anyhow::Error::new(UnreadKeyAttributes));
    }
    let octet =
      <&OctetStringRef>::from_der(pki.private_key.as_bytes())
        .map_err(anyhow::Error::msg)
        .context("Failed to get octet string ref from private key")?
        .as_bytes();

    if octet.len() != 32 {
      return Err(anyhow!(
        "Raw private key length should be 32, got {}",
        octet.len()
      ));
    }

    let mut res = Zeroizing::new([0u8; 32]);
    res.copy_from_slice(octet);
    check_raw_private_key(pki_kind, &res)?;
    Ok(ParsedKey {
      raw: res,
      post_quantum_seed: None,
    })
  }

  /// Whether this X25519 key carries the seed of an ML-DSA-65 key.
  /// Always false for an Ed25519 key, whose ML-DSA-65 key is derived
  /// from it.
  pub fn carries_post_quantum_key(&self) -> bool {
    // The one encoding with the seed, by its length and what is
    // around the two keys.
    self.0.len() == HYBRID_LEN.div_ceil(3) * 4
      && BASE64.decode(self.0.as_bytes()).is_ok_and(|der| {
        let der = Zeroizing::new(der);
        der.len() == HYBRID_LEN
          && der.starts_with(&HYBRID_HEAD)
          && der[HYBRID_HEAD.len() + 32..]
            .starts_with(&HYBRID_ATTRIBUTE)
      })
  }

  /// The ML-DSA-65 key which goes with this key, used as a key of
  /// `pki_kind` (see `pq`): derived from an Ed25519 key, so every
  /// one has it; the one an X25519 key carries, `None` for one
  /// without.
  #[cfg(feature = "hybrid")]
  pub fn post_quantum_key(
    &self,
    pki_kind: PkiKind,
  ) -> anyhow::Result<Option<crate::pq::PqSigningKey>> {
    let key = self.parsed(pki_kind)?;
    let seed = match pki_kind.key_algorithm() {
      KeyAlgorithm::Ed25519 => {
        Some(crate::pq::seed_of_signature_key(&key.raw)?)
      }
      KeyAlgorithm::X25519 => key.post_quantum_seed,
    };
    seed
      .map(|seed| crate::pq::PqSigningKey::from_seed(&seed))
      .transpose()
  }

  /// This key with an ML-DSA-65 key: an X25519 key which carries
  /// none gets a new one, made from the OS random source. Any other
  /// key is returned as it is (an Ed25519 key derives its own).
  ///
  /// The X25519 key stays the same, and so does its public key. The
  /// ML-DSA-65 key is new: whoever pins this key learns of it the
  /// next time its holder proves both.
  #[cfg(feature = "hybrid")]
  pub fn with_post_quantum_key(
    &self,
    pki_kind: PkiKind,
  ) -> anyhow::Result<Self> {
    let mut key = self.parsed(pki_kind)?;
    if pki_kind.key_algorithm() != KeyAlgorithm::X25519
      || key.post_quantum_seed.is_some()
    {
      return Ok(self.clone());
    }
    key.post_quantum_seed = Some(crate::pq::random_seed()?);
    Self::encode(pki_kind, &key)
  }

  /// The public key of this private key, used as a key of
  /// `pki_kind`.
  pub fn compute_public_key(
    &self,
    pki_kind: PkiKind,
  ) -> anyhow::Result<super::public::SpkiPublicKey> {
    super::public::SpkiPublicKey::from_private_key(pki_kind, &self.0)
  }
}

/// Whether a pkcs8 `PrivateKeyInfo` which
/// [pkcs8::PrivateKeyInfoRef] decodes has the attributes field
/// (`[0]`), with or without attributes in it. That decoder skips
/// the field, and every field it doesn't know, wherever it stands
/// after the private key: so each of them is looked at here.
fn carries_attributes(decoded: &[u8]) -> der::Result<bool> {
  use der::Reader as _;

  der::SliceReader::new(decoded)?.sequence(|reader| {
    // version, privateKeyAlgorithm, privateKey
    for _ in 0..3 {
      reader.tlv_bytes()?;
    }
    let mut attributes = false;
    while !reader.is_finished() {
      let tag = der::Tag::peek(reader)?;
      attributes |=
        tag.is_context_specific() && tag.number().value() == 0;
      reader.tlv_bytes()?;
    }
    Ok(attributes)
  })
}

/// Refuses the all zero key, which empty or zero input produces.
///
/// X25519 clamps the scalar (clears the low 3 bits and the top bit,
/// sets bit 254), so every input which clamps to the zero key's
/// scalar is refused too (`"\x01"`, ...). An Ed25519 key is a seed
/// which is hashed, not clamped: only the all zero seed is refused.
/// Branch free over the key bytes.
fn check_raw_private_key(
  pki_kind: PkiKind,
  raw: &[u8; 32],
) -> anyhow::Result<()> {
  let mut bits = match pki_kind.key_algorithm() {
    KeyAlgorithm::X25519 => (raw[0] & 0xf8) | (raw[31] & 0x3f),
    KeyAlgorithm::Ed25519 => raw[0] | raw[31],
  };
  for byte in &raw[1..31] {
    bits |= byte;
  }
  if bool::from(bits.ct_eq(&0)) {
    return Err(anyhow!(
      "Private key is all zero, a publicly known key"
    ));
  }
  Ok(())
}
