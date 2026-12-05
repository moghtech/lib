//! The root public keys of Mogh: the keys which sign the supporter
//! keys of an app. A root key is given as its Ed25519 public key in
//! base64 SPKI DER, the body of the PEM `openssl pkey -pubout`
//! writes: 60 characters starting `MCowBQYDK2VwAyEA`.
//!
//! A root key which signs with a post-quantum key too is given with
//! it: the Ed25519 public key, a `.`, and the ML-DSA-65 public key
//! (FIPS 204) in base64 SPKI DER, 2632 characters starting `MIIHsj`.
//! A quantum computer finds the private key of an Ed25519 public
//! key, and every root public key is public: it sits in the source
//! of the app. Given with its ML-DSA-65 key, a root key takes only
//! supporter keys which carry both of its signatures, see
//! [`SupporterKey::verify`].
//!
//! Each app has its own, and hardcodes the ones it trusts: on its
//! server (`SupporterImpl::supporter_root_keys`), which serves a key
//! only when it verifies under them, and, the same ones, in its UI,
//! which verifies it again. Rotation adds an entry, and an old entry
//! is removed a few releases later: several may be trusted at once.
//! Either every one is given with its ML-DSA-65 key, or none is:
//! under one given without, a quantum computer signs supporter keys
//! the app takes, whatever the others require ([`check_root_keys`]
//! refuses such a list).
//!
//! The list is read as a whole: an entry which is no root key (a key
//! copied short, a placeholder) makes every supporter key fail, with
//! the reason. Passed over, it would leave what the other entries
//! say, which may be less than the app meant: a root key also listed
//! as its Ed25519 key alone would take keys signed with Ed25519
//! alone.
//!
//! The id of a root key, the `k` of the payloads it signed, is never
//! declared: it is derived from the Ed25519 key ([`root_key_id`]),
//! whether the entry has an ML-DSA-65 key or not. An app's unit test
//! checks its list with [`check_root_keys`].
//!
//! [`SupporterKey::verify`]: crate::SupporterKey::verify
//! [`root_key_id`]: crate::root_key_id
//! [`check_root_keys`]: crate::check_root_keys

use data_encoding::BASE64;
use ed25519_dalek::{SigningKey, VerifyingKey};
use mogh_pki::pq::{self, PqPublicKey, PqSigningKey};
use sha2::Digest as _;

use crate::{PostQuantumError, fixture, payload::hex};

/// Between the Ed25519 and the ML-DSA-65 public key of a root key
/// given with both.
pub const ROOT_KEY_SEPARATOR: char = '.';

/// Why a root public key is not one. Never echoes the key.
/// Non-exhaustive: a new reason is no breaking change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RootKeyError {
  #[error("The root key is not base64")]
  Base64,
  #[error("The root key is not the SPKI DER of an Ed25519 key")]
  Spki,
  #[error("The root key is not a canonical Ed25519 public key")]
  Invalid,
  #[error("The post-quantum key of the root key is not base64")]
  PostQuantumBase64,
  #[error(
    "The post-quantum key of the root key is not the SPKI DER of an ML-DSA-65 key"
  )]
  PostQuantumSpki,
  #[error(
    "The post-quantum key of the root key is no generated ML-DSA-65 key: anyone signs under it"
  )]
  PostQuantumWeak,
}

/// Why a list of root keys is not what a release hardcodes. See
/// [check_root_keys]. Non-exhaustive: a new reason is no breaking
/// change.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RootKeysError {
  #[error(
    "The root key at position {position} is not valid | {error}"
  )]
  Key {
    /// Counted from 1.
    position: usize,
    error: RootKeyError,
  },
  #[error("The root key {0} is listed twice")]
  Duplicate(String),
  #[error(
    "The root key {0} is the test root of the fixture, which is public: a release never trusts it"
  )]
  Fixture(String),
  #[error(
    "The post-quantum key of the root key {0} is the one of the test root of the fixture, which is public: a release never trusts it"
  )]
  FixturePostQuantum(String),
  /// The list gives some root keys with their ML-DSA-65 key, and
  /// these without one: their ids, in the order of the list. A key
  /// names its root, and a root given as its Ed25519 key alone takes
  /// keys signed with Ed25519 alone, which a quantum computer signs
  /// for any name. So one such root takes away what the ML-DSA-65
  /// keys of all the others protect.
  #[error(
    "Only some root keys of the list have a post-quantum key: under the others ({}) a quantum computer signs supporter keys for the whole app",
    .0.join(", ")
  )]
  PostQuantumMissing(Vec<String>),
}

/// The SPKI DER of an Ed25519 public key is this, then the 32 raw
/// key bytes (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21,
  0x00,
];

/// A root key, read from the entry of an app ([read_root_key]).
pub(crate) struct RootKey {
  /// The raw Ed25519 public key, checked.
  pub(crate) ed25519: [u8; 32],
  /// The ML-DSA-65 public key the entry gives with it.
  pub(crate) post_quantum: Option<PqPublicKey>,
}

impl RootKey {
  pub(crate) fn id(&self) -> String {
    raw_key_id(&self.ed25519)
  }
}

/// The two halves of the entry of a root key: the Ed25519 public
/// key, and what is behind the [ROOT_KEY_SEPARATOR], if there is
/// one. Whitespace around the entry is ignored.
fn split_entry(entry: &str) -> (&str, Option<&str>) {
  let entry = entry.trim();
  match entry.split_once(ROOT_KEY_SEPARATOR) {
    Some((ed25519, post_quantum)) => (ed25519, Some(post_quantum)),
    None => (entry, None),
  }
}

/// An ML-DSA-65 public key starts with `rho`, the seed of the public
/// matrix (FIPS 204 `pkEncode`). The rest is `t1`.
const ML_DSA_RHO_LEN: usize = 32;

/// The coefficients of `t1` in an ML-DSA-65 public key: 6
/// polynomials of 256, 10 bits each.
const ML_DSA_65_T1_COEFFICIENTS: usize = 6 * 256;

/// A coefficient of `t1` (below 1024) counts as near 0, 512 or 1024
/// when it is within this of one: twice the coefficient times 2^13
/// is then less than a step of the high bits away from 0 modulo q,
/// so subtracting it where it was added can leave the high bits of
/// a sum as they are. See [is_weak_post_quantum_key].
const ML_DSA_T1_NEAR: u16 = 32;

/// Whether an ML-DSA-65 public key (its 1952 bytes) is no generated
/// key, under which anyone signs: a zeroed placeholder, say.
///
/// FIPS 204 checks nothing of a public key but its length, and any
/// 1952 bytes decode: `rho`, then `t1`, 1536 coefficients of 10 bits
/// in 6 polynomials. To verify, `t1 * 2^13` is multiplied by the
/// challenge, a polynomial with 49 coefficients of 1 or -1, and only
/// the high bits of the result count. A coefficient of the result
/// is 49 coefficients of `t1 * 2^13`, each added or subtracted.
/// Where those are all near 0 modulo q (`t1` near 0, or near 1023,
/// `1023 * 2^13` being -1), or all near q/2 (`t1` near 512: q/2 and
/// -q/2 are the same, and 49 of them add up to q/2 again), the
/// result has the same high bits whatever the challenge. A signature
/// then needs no private key: `z` is 0, there are no hints, and the
/// challenge is a hash of public values.
///
/// A generated key has one coefficient in 8 within 32 of 0, 512 or
/// 1024 (192 of the 1536, give or take 13), and a key anyone signs
/// under has all but a few there. More than half is refused.
fn is_weak_post_quantum_key(key: &[u8]) -> bool {
  // 4 coefficients of 10 bits in every 5 bytes, the lowest bits
  // first (FIPS 204 `SimpleBitPack`).
  let (t1, _) = key
    .get(ML_DSA_RHO_LEN..)
    .unwrap_or_default()
    .as_chunks::<5>();
  let near = t1
    .iter()
    .flat_map(|bytes| {
      let bits = bytes
        .iter()
        .rev()
        .fold(0u64, |bits, byte| bits << 8 | u64::from(*byte));
      (0..4).map(move |i| (bits >> (10 * i) & 0x3ff) as u16)
    })
    .filter(|coefficient| {
      (coefficient + ML_DSA_T1_NEAR) % 512 < 2 * ML_DSA_T1_NEAR
    })
    .count();
  near > ML_DSA_65_T1_COEFFICIENTS / 2
}

/// The ML-DSA-65 public key behind the separator of an entry
/// (base64 SPKI DER). Any 1952 bytes behind the header of the
/// algorithm are a key to FIPS 204: refused here are the ones under
/// which anyone signs ([is_weak_post_quantum_key]), as the low order
/// points are for the Ed25519 key.
fn post_quantum_key(spki: &str) -> Result<PqPublicKey, RootKeyError> {
  let der = BASE64
    .decode(spki.as_bytes())
    .map_err(|_| RootKeyError::PostQuantumBase64)?;
  let key = PqPublicKey::from_der(&der)
    .map_err(|_| RootKeyError::PostQuantumSpki)?;
  // Read as a key, the DER ends with its bytes.
  let raw = der
    .len()
    .checked_sub(pq::PUBLIC_KEY_LEN)
    .and_then(|at| der.get(at..))
    .ok_or(RootKeyError::PostQuantumSpki)?;
  if is_weak_post_quantum_key(raw) {
    return Err(RootKeyError::PostQuantumWeak);
  }
  Ok(key)
}

/// Reads the entry of a root key: the Ed25519 public key (base64
/// SPKI DER), alone or followed by [ROOT_KEY_SEPARATOR] and the
/// ML-DSA-65 public key (base64 SPKI DER). Whitespace around the
/// entry is ignored. The Ed25519 key is checked first.
pub(crate) fn read_root_key(
  entry: &str,
) -> Result<RootKey, RootKeyError> {
  let (ed25519, post_quantum) = split_entry(entry);
  let ed25519 = ed25519_key_bytes(ed25519)?;
  let post_quantum =
    post_quantum.map(post_quantum_key).transpose()?;
  Ok(RootKey {
    ed25519,
    post_quantum,
  })
}

/// The raw 32 bytes of an Ed25519 public key (base64 SPKI DER).
/// Refused: bytes which are no point of the curve, non canonical
/// encodings (another string for the same key), and the low order
/// points, which have signatures verifying for any message.
fn ed25519_key_bytes(spki: &str) -> Result<[u8; 32], RootKeyError> {
  let der = BASE64
    .decode(spki.as_bytes())
    .map_err(|_| RootKeyError::Base64)?;
  let raw = der
    .strip_prefix(&ED25519_SPKI_PREFIX)
    .ok_or(RootKeyError::Spki)?;
  let raw: [u8; 32] =
    raw.try_into().map_err(|_| RootKeyError::Spki)?;
  let key = VerifyingKey::from_bytes(&raw)
    .map_err(|_| RootKeyError::Invalid)?;
  if key.to_edwards().compress().to_bytes() != raw || key.is_weak() {
    return Err(RootKeyError::Invalid);
  }
  Ok(raw)
}

/// The raw 32 bytes of the Ed25519 public key of a root key (the
/// entry of an app: base64 SPKI DER, with or without the ML-DSA-65
/// key behind it, which is checked too). Surrounding whitespace is
/// ignored. Refused: bytes which are no point of the curve, non
/// canonical encodings (another string for the same key), and the
/// low order points, which have signatures verifying for any
/// message.
pub fn root_key_bytes(entry: &str) -> Result<[u8; 32], RootKeyError> {
  Ok(read_root_key(entry)?.ed25519)
}

/// The ML-DSA-65 public key a root key is given with (base64 SPKI
/// DER), `None` for a root key given as its Ed25519 key alone. With
/// one, only supporter keys which carry both signatures of the root
/// verify under it ([crate::SupporterKey::verify]).
pub fn root_key_post_quantum(
  entry: &str,
) -> Result<Option<String>, RootKeyError> {
  Ok(
    read_root_key(entry)?
      .post_quantum
      .map(PqPublicKey::into_inner),
  )
}

/// The entry of the root key with this Ed25519 seed (its 32 byte
/// private key), given with its ML-DSA-65 key: the Ed25519 public
/// key, [ROOT_KEY_SEPARATOR], and the public key of the ML-DSA-65
/// key derived from the seed as mogh_pki derives the one of every
/// signing key (`mogh_pki::pq::seed_of_signature_key`). For whoever
/// holds a root key, to publish it: an app hardcodes the entry.
///
/// Nothing needs the ML-DSA-65 key of a root to be derived from its
/// Ed25519 key: an entry is any Ed25519 public key followed by any
/// ML-DSA-65 public key.
pub fn hybrid_root_key_of_seed(
  ed25519_seed: &[u8; 32],
) -> Result<String, PostQuantumError> {
  let ed25519 = SigningKey::from_bytes(ed25519_seed).verifying_key();
  let mut der = Vec::with_capacity(ED25519_SPKI_PREFIX.len() + 32);
  der.extend_from_slice(&ED25519_SPKI_PREFIX);
  der.extend_from_slice(ed25519.as_bytes());
  let post_quantum = pq::seed_of_signature_key(ed25519_seed)
    .and_then(|seed| PqSigningKey::from_seed(&seed))
    .map_err(PostQuantumError::new)?;
  Ok(format!(
    "{}{ROOT_KEY_SEPARATOR}{}",
    BASE64.encode(&der),
    post_quantum.public_key()
  ))
}

/// The id of raw root key bytes.
fn raw_key_id(raw: &[u8; 32]) -> String {
  hex(&sha2::Sha256::digest(raw)[..8])
}

/// The id of a root key (the entry of an app, see [root_key_bytes]):
/// lowercase hex of the first 8 bytes of the SHA-256 of the raw 32
/// bytes of its Ed25519 key. The `k` of the payloads the key signed,
/// and what the platform publishes next to the key. The same with
/// and without the ML-DSA-65 key.
pub fn root_key_id(entry: &str) -> Result<String, RootKeyError> {
  Ok(read_root_key(entry)?.id())
}

/// Reads the root keys an app gives, every entry in order. An entry
/// which is no root key fails the list, with its position, counted
/// from 1.
pub(crate) fn read_root_keys(
  roots: &[&str],
) -> Result<Vec<RootKey>, (usize, RootKeyError)> {
  roots
    .iter()
    .enumerate()
    .map(|(i, root)| {
      read_root_key(root).map_err(|error| (i + 1, error))
    })
    .collect()
}

/// The key among `roots` which has the id `kid`, to verify with,
/// `None` when no entry is that root.
///
/// The list is read as a whole first ([read_root_keys]): an entry
/// which is no root key fails every lookup, with its position. Such
/// an entry may be the one which gives a root with its ML-DSA-65
/// key, mistyped: passed over, an entry of the same root given as
/// its Ed25519 key alone would decide, and take keys signed with
/// Ed25519 alone.
///
/// Listing a root with its ML-DSA-65 key is what requires the
/// post-quantum signature: of a root key listed both ways (which
/// [check_root_keys] refuses) the entry with the ML-DSA-65 key
/// counts, wherever it stands.
pub(crate) fn find_root_key(
  roots: &[&str],
  kid: &str,
) -> Result<Option<RootKey>, (usize, RootKeyError)> {
  let mut found = None;
  for root in read_root_keys(roots)? {
    if root.id() != kid {
      continue;
    }
    if root.post_quantum.is_some() {
      return Ok(Some(root));
    }
    found.get_or_insert(root);
  }
  Ok(found)
}

/// What verification makes of the root keys an app gives, for a log
/// line: each root once, by its id and what verifies under it,
/// "{id} (Ed25519)" or, for a root given with its ML-DSA-65 key by
/// any of its entries, "{id} (Ed25519 and ML-DSA-65)". Fails as
/// every lookup does while an entry is no root key
/// ([find_root_key]). Only the server logs it, so it is built with
/// that feature (and for the tests) alone.
#[cfg(any(feature = "server", test))]
pub(crate) fn root_keys_in_use(
  roots: &[&str],
) -> Result<Vec<String>, (usize, RootKeyError)> {
  let mut in_use: Vec<(String, bool)> = Vec::new();
  for root in read_root_keys(roots)? {
    let id = root.id();
    let post_quantum = root.post_quantum.is_some();
    match in_use.iter_mut().find(|(listed, _)| *listed == id) {
      Some((_, listed)) => *listed |= post_quantum,
      None => in_use.push((id, post_quantum)),
    }
  }
  Ok(
    in_use
      .into_iter()
      .map(|(id, post_quantum)| {
        if post_quantum {
          format!("{id} (Ed25519 and ML-DSA-65)")
        } else {
          format!("{id} (Ed25519)")
        }
      })
      .collect(),
  )
}

/// Checks the root keys an app hardcodes, for a unit test of the
/// app: every entry is an Ed25519 public key, alone or with an
/// ML-DSA-65 public key behind it, listed once (a root key is given
/// one way, with its ML-DSA-65 key or without), and none is the test
/// root of [crate::fixture], or has its ML-DSA-65 key: anyone can
/// sign with both. Then either every entry has an ML-DSA-65 key, or
/// none has: under a root key given without one, a quantum computer
/// signs supporter keys the app takes, whatever the other entries
/// require ([RootKeysError::PostQuantumMissing]). Returns their ids,
/// in order, to compare with what the platform published. An empty
/// list is fine: no key verifies then.
pub fn check_root_keys(
  roots: &[&str],
) -> Result<Vec<String>, RootKeysError> {
  let roots =
    read_root_keys(roots).map_err(|(position, error)| {
      RootKeysError::Key { position, error }
    })?;
  let fixture_post_quantum = fixture::HYBRID_ROOT
    .split_once(ROOT_KEY_SEPARATOR)
    .map(|(_, post_quantum)| post_quantum);
  let mut ids = Vec::with_capacity(roots.len());
  let mut without_post_quantum = Vec::new();
  for root in roots {
    let id = root.id();
    if ids.contains(&id) {
      return Err(RootKeysError::Duplicate(id));
    }
    if id == fixture::ROOT_KEY_ID {
      return Err(RootKeysError::Fixture(id));
    }
    if root
      .post_quantum
      .as_ref()
      .is_some_and(|key| Some(key.as_str()) == fixture_post_quantum)
    {
      return Err(RootKeysError::FixturePostQuantum(id));
    }
    if root.post_quantum.is_none() {
      without_post_quantum.push(id.clone());
    }
    ids.push(id);
  }
  // Checked after the entries one by one: a root key listed both
  // ways is a mixed list too, and "listed twice" says what is wrong.
  if !without_post_quantum.is_empty()
    && without_post_quantum.len() < ids.len()
  {
    return Err(RootKeysError::PostQuantumMissing(
      without_post_quantum,
    ));
  }
  Ok(ids)
}
