//! Authenticating requests with a signing key: instead of sending a
//! secret, the client signs every request with its private key (an
//! Ed25519 key), and the server recognizes it by the public key stored
//! with the signing key (`CreateSigningKey`).
//!
//! A signed request carries six headers (`signed_request_headers`):
//! - [API_PUBLIC_KEY_HEADER]: the public key of the signing key.
//! - [API_PQ_PUBLIC_KEY_HEADER]: the ML-DSA-65 public key which goes
//!   with it.
//! - [API_HOST_HEADER]: the host of the server the request is signed
//!   for.
//! - [API_TIMESTAMP_HEADER]: the time the signature was made at.
//! - [API_NONCE_HEADER]: a random value, new for every request.
//! - [API_SIGNATURE_HEADER]: the signature over
//!   [SignedRequest::hybrid_message].
//!
//! The signature is two ([SignatureScheme::Hybrid]): an Ed25519
//! signature, and one by the ML-DSA-65 key derived from the same
//! private key (`mogh_pki::pq`), which a quantum computer finding
//! the Ed25519 private key from its public key can't make. The
//! server keeps the fingerprint of the ML-DSA-65 key with the signing
//! key (from `CreateSigningKey`, or from the first request signed
//! with it), and from then on takes no request of that key signed
//! with the Ed25519 key alone. A request signed that way
//! ([SignatureScheme::Ed25519]) carries five headers, without
//! [API_PQ_PUBLIC_KEY_HEADER], and its signature is over
//! [SignedRequest::message]: what a server before 12 takes, and a
//! client whose runtime has no ML-DSA sends.
//!
//! The signature covers the host of the server, the request method,
//! path and query, timestamp, nonce and body. It is verified with the
//! public keys alone: the server holds nothing which could sign for a
//! client. Within the timestamp tolerance of the server (1 second by
//! default) the headers only authenticate this exact request again,
//! never one with another method, path, query or body, and never at
//! another server: one only accepts a request signed for a host of its
//! own. The other headers of a request (its content type, cookies)
//! are not covered, nor is the scheme of the address.
//!
//! Sign the host as the url the request is sent to has it
//! ([url_host], the server must know itself by it), the method and
//! the body exactly as they are sent, and the path and query as the
//! server receives them (percent encoded, without the scheme and
//! host, including any prefix a proxy in front of the server doesn't
//! strip).
//!
//! So the headers are generated per request, right before it is sent,
//! over its exact path, query and body: unlike a jwt or an api key,
//! they can't be set once as default headers of a client.
//! `request::signed_post` (and `request::signed_manage` for the auth
//! management api) sends a JSON `POST` so, and sends it once more,
//! signed anew, when the server refused its timestamp
//! ([SIGNED_AT_ANOTHER_TIME]). By hand it goes like this:
//!
//! ```ignore
//! let url = reqwest::Url::parse(&format!("{address}/read/GetVersion"))?;
//! let body = serde_json::to_vec(&GetVersion {})?;
//! let mut request = reqwest
//!   .post(url.clone())
//!   .header("content-type", "application/json")
//!   .body(body.clone());
//! for (header, value) in
//!   signed_request_headers_for_url(&private_key, "POST", &url, &body)?
//! {
//!   request = request.header(header, value);
//! }
//! ```
//!
//! `signed_request_headers_for_url` signs the host, path and query of
//! the url the request is sent to. Where a proxy in front of the
//! server changes the path (it strips a prefix), sign the one the
//! server receives with `signed_request_headers`.
//!
//! These take the private key as text, and parse it for every
//! request. A client signing more than once parses it once with
//! `signing_keys` and signs with the `_with_keys` functions
//! (`signed_request_headers_with_keys`,
//! `signed_request_headers_for_url_with_keys`), which the others
//! call: the one implementation of the headers, for app clients to
//! sign with rather than building the headers themselves.

use anyhow::Context as _;
use sha2::Digest as _;

pub const API_SIGNATURE_HEADER: &str = "x-api-signature";
pub const API_TIMESTAMP_HEADER: &str = "x-api-timestamp";
pub const API_PUBLIC_KEY_HEADER: &str = "x-api-public-key";
/// Names the host the request is signed for ([SignedRequest::host]).
/// The server verifies the signature for it, once it is one of the
/// hosts the server is configured with: the address the client
/// reaches the server at tells nothing a signature could rest on
/// (whoever passes a request on to another server sets that too).
pub const API_HOST_HEADER: &str = "x-api-host";
pub const API_NONCE_HEADER: &str = "x-api-nonce";
/// The ML-DSA-65 public key of a request with a hybrid signature
/// ([SignatureScheme::Hybrid]): base64 spki der, 2632 characters. The
/// server compares its fingerprint with the one it keeps for the
/// signing key. A request without it is signed with the Ed25519 key
/// alone.
pub const API_PQ_PUBLIC_KEY_HEADER: &str = "x-api-pq-public-key";

/// The first line of every [SignedRequest::message]: the format
/// (`MOGH1`) and the signature primitive. A signature made with the same key for
/// anything else never verifies as a request, and a later format or
/// another primitive gets another first line.
pub const SIGNED_REQUEST_VERSION: &str = "MOGH1-ED25519";

/// The first line of every [SignedRequest::hybrid_message]: the
/// format (`MOGH2`) and the two signature primitives.
pub const HYBRID_SIGNED_REQUEST_VERSION: &str =
  "MOGH2-ED25519-MLDSA65";

/// How the error starts (`401`) which a server answers a request
/// with that is signed with the Ed25519 key alone, where it only
/// takes one with the post-quantum signature too: the key signed
/// with it before (or was registered with its fingerprint), or the
/// server takes nothing else. The key itself is fine: the client has
/// to sign with [SignatureScheme::Hybrid] (a version which does, a
/// runtime with ML-DSA).
pub const POST_QUANTUM_SIGNATURE_REQUIRED: &str =
  "A post-quantum signature is required";

/// How the error starts (`401`) which a server answers a request
/// with whose post-quantum key ([API_PQ_PUBLIC_KEY_HEADER]) is not
/// the one it keeps for the signing key. Either the key was
/// registered with the fingerprint of another one, and has to be
/// registered again, or somebody else who holds its Ed25519 private
/// key enrolled it first, and it has to be replaced.
pub const SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY: &str =
  "Signed with another post-quantum key";

/// How the error starts (`401`) which a server answers a request
/// with that is signed with both keys, by a key it keeps without its
/// post-quantum key, where it only takes keys registered with it
/// ([PostQuantumSignatures::Required][crate::config::PostQuantumSignatures::Required]).
/// The client signs as it should: the key has to be registered
/// again, with its fingerprint.
pub const POST_QUANTUM_KEY_NOT_REGISTERED: &str =
  "This key is registered without its post-quantum key";

/// Part of the error (`401`, it starts otherwise) which a server
/// answers a request with that has a signature of both keys but no
/// [API_PQ_PUBLIC_KEY_HEADER]: something between the client and the
/// server dropped the header, eg. a proxy with a limit on its size.
pub const HYBRID_SIGNATURE_WITHOUT_KEY: &str =
  "it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY";

/// How a request is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SignatureScheme {
  /// An Ed25519 and an ML-DSA-65 signature
  /// ([HYBRID_SIGNED_REQUEST_VERSION], six headers), by the two keys
  /// of the private key. The default.
  #[default]
  Hybrid,
  /// The Ed25519 signature alone ([SIGNED_REQUEST_VERSION], five
  /// headers): for a server before 12, which takes no other. A
  /// server refuses it for a key which signed with
  /// [SignatureScheme::Hybrid] before
  /// ([POST_QUANTUM_SIGNATURE_REQUIRED]).
  Ed25519,
}

impl SignatureScheme {
  /// The first line of the message a request is signed over.
  pub fn version(&self) -> &'static str {
    match self {
      SignatureScheme::Hybrid => HYBRID_SIGNED_REQUEST_VERSION,
      SignatureScheme::Ed25519 => SIGNED_REQUEST_VERSION,
    }
  }
}

/// How the error starts (`401`) which a server answers a request
/// with that is signed for a host ([API_HOST_HEADER]) it is not
/// configured with. The host follows. It is the server which has to
/// change (the address the client uses belongs in its hosts), or the
/// address of the client: no other key would get through, so clients
/// can tell this from a key the server doesn't know.
pub const SIGNED_FOR_ANOTHER_HOST: &str =
  "Signed for a host this server is not configured as";

/// How the error starts (`401`) which a server answers a request
/// with whose [API_TIMESTAMP_HEADER] is further from its clock than
/// it tolerates. The clocks have to agree (or the request took too
/// long to arrive): no other key would get through, and a request
/// signed anew may.
pub const SIGNED_AT_ANOTHER_TIME: &str =
  "Signed at a time too far from the clock of this server";

/// The jwt an `Authorization` header value holds, as a server reads
/// it: what follows the `Bearer` scheme (matched in any case, RFC
/// 7235), or the whole value when it has no scheme (no whitespace, an
/// empty value included). `None` for another scheme, eg. the `Basic`
/// credentials of a proxy in front of the server, which are no
/// credential of the server.
///
/// A server takes a jwt over an api key and a signature, and passes
/// another scheme over for them: behind a proxy doing basic auth, a
/// signed request authenticates with its signature. So a client
/// signing a request (`request::SignedPost`) refuses only an
/// `Authorization` holding a jwt, and sends the `user:password@` of
/// its url (reqwest's `Basic` header) along.
///
/// The value is read trimmed, as a server receives it. The server's
/// own reading is this function: the two can't drift apart.
pub fn authorization_jwt(value: &str) -> Option<&str> {
  let value = value.trim();
  match value.split_once(|c: char| c.is_ascii_whitespace()) {
    Some((scheme, jwt)) if scheme.eq_ignore_ascii_case("bearer") => {
      Some(jwt.trim_start())
    }
    // A jwt has no whitespace: this is another scheme.
    Some(_) => None,
    None => Some(value),
  }
}

/// The sha256 of a request body as the signature covers it: lowercase
/// hex. An empty body is the sha256 of empty input.
pub fn body_sha256(body: &[u8]) -> String {
  use std::fmt::Write as _;
  let digest = sha2::Sha256::digest(body);
  let mut hex = String::with_capacity(digest.len() * 2);
  for byte in digest.iter() {
    // Writing to a String can't fail.
    let _ = write!(hex, "{byte:02x}");
  }
  hex
}

/// What a request signature covers. Every field is signed as it is
/// given, and has one form the server accepts ([Self::check]).
#[derive(Debug, Clone, Copy)]
pub struct SignedRequest<'a> {
  /// The host of the server the request is for ([url_host]): its
  /// lowercase `host[:port]`, sent in [API_HOST_HEADER].
  pub host: &'a str,
  /// The request method exactly as it is sent (`POST`): methods are
  /// case sensitive.
  pub method: &'a str,
  /// The path and query the server receives (eg. `/read?x=1`),
  /// never the scheme and host.
  pub path_and_query: &'a str,
  /// Unix milliseconds, sent in [API_TIMESTAMP_HEADER].
  pub timestamp: i64,
  /// A random value which makes every signature unique, sent in
  /// [API_NONCE_HEADER] (`random_nonce`, see [valid_nonce]).
  pub nonce: &'a str,
  /// The request body exactly as sent, empty for none
  /// ([body_sha256]), and for a CONNECT request over HTTP/2 or later
  /// (eg. a websocket), whose body is the tunnel.
  pub body: &'a [u8],
}

impl SignedRequest<'_> {
  /// The message a hybrid signature is over
  /// ([SignatureScheme::Hybrid]): one line each, joined by `\n`
  /// without a trailing one. Both signatures are over these bytes,
  /// the ML-DSA-65 one with an empty context.
  ///
  /// ```text
  /// MOGH2-ED25519-MLDSA65
  /// {public_key}
  /// {post_quantum_fingerprint}
  /// {host}
  /// {method}
  /// {path_and_query}
  /// {timestamp}
  /// {nonce}
  /// {sha256(body) hex}
  /// ```
  ///
  /// - `public_key`: the Ed25519 public key ([API_PUBLIC_KEY_HEADER]:
  ///   base64 spki der).
  /// - `post_quantum_fingerprint`: the fingerprint of the ML-DSA-65
  ///   public key ([API_PQ_PUBLIC_KEY_HEADER]): the base64 SHA-256
  ///   of its spki der.
  ///
  /// The keys are signed with the request, so neither signature is
  /// one of a request with another key beside it, and the Ed25519
  /// half is no signature of [Self::message].
  pub fn hybrid_message(
    &self,
    public_key: &str,
    post_quantum_fingerprint: &str,
  ) -> String {
    format!(
      "{HYBRID_SIGNED_REQUEST_VERSION}\n{public_key}\n{post_quantum_fingerprint}\n{}\n{}\n{}\n{}\n{}\n{}",
      self.host,
      self.method,
      self.path_and_query,
      self.timestamp,
      self.nonce,
      body_sha256(self.body),
    )
  }

  /// The message the Ed25519 signature alone is over
  /// ([SignatureScheme::Ed25519]): one line each, joined by `\n`
  /// without a trailing one.
  ///
  /// ```text
  /// MOGH1-ED25519
  /// {host}
  /// {method}
  /// {path_and_query}
  /// {timestamp}
  /// {nonce}
  /// {sha256(body) hex}
  /// ```
  pub fn message(&self) -> String {
    format!(
      "{SIGNED_REQUEST_VERSION}\n{}\n{}\n{}\n{}\n{}\n{}",
      self.host,
      self.method,
      self.path_and_query,
      self.timestamp,
      self.nonce,
      body_sha256(self.body),
    )
  }

  /// Whether the request is one a server could accept: a host as
  /// [url_host] gives it ([valid_host]), a method as one is sent (a
  /// token: letters, digits and some punctuation), a path and query
  /// as a server receives them (visible ASCII, starting with `/`,
  /// without a fragment, which is never sent), and a [valid_nonce].
  /// So every field stays on its own line of the message, and what a
  /// client signs by mistake (a url or a key for the host) is an
  /// error here rather than a `401`.
  pub fn check(&self) -> anyhow::Result<()> {
    if !valid_host(self.host) {
      anyhow::bail!(
        "Invalid host to sign the request for, expected the lowercase host[:port] of the server address (eg. example.com)"
      );
    }
    // RFC 9110 5.6.2.
    let token = |value: &str| {
      !value.is_empty()
        && value.bytes().all(|byte| {
          byte.is_ascii_alphanumeric()
            || b"!#$%&'*+-.^_`|~".contains(&byte)
        })
    };
    if !token(self.method) {
      anyhow::bail!(
        "Invalid method to sign the request for, expected it as it is sent (eg. POST)"
      );
    }
    if !self.path_and_query.starts_with('/')
      || !self
        .path_and_query
        .bytes()
        .all(|byte| byte.is_ascii_graphic() && byte != b'#')
    {
      anyhow::bail!(
        "Invalid path to sign the request for, expected the path and query the server receives (eg. /read?x=1)"
      );
    }
    if !valid_nonce(self.nonce) {
      anyhow::bail!(
        "Invalid nonce, expected 16 to 64 characters of A-Z a-z 0-9 - _"
      );
    }
    Ok(())
  }
}

/// The host a request to `url` (an `http(s)` or `ws(s)` url) is
/// signed for: its lowercase `host[:port]`, without the port when it
/// is the default of the scheme.
///
/// `https://Example.com/auth` is `example.com`,
/// `http://10.0.0.5:9120` is `10.0.0.5:9120`, and `http://[::1]:80`
/// is `[::1]`.
///
/// The server derives the hosts it accepts signatures for the same
/// way, from the origins it is configured with. The host is read by
/// the url standard, which spells some anew: a name outside of ASCII
/// in its punycode form, an IPv4 or IPv6 address in its usual one.
///
/// Credentials in the url (`https://user:password@example.com`) are
/// no part of the host: reqwest sends them as an `Authorization:
/// Basic` header, which a server passes over next to a signature
/// ([authorization_jwt]), eg. for a proxy in front of it doing basic
/// auth. No error repeats them.
pub fn url_host(url: &str) -> anyhow::Result<String> {
  let url = reqwest::Url::parse(url.trim())
    .context("Invalid url, expected eg. https://example.com")?;
  url_origin_host(&url)
}

/// [url_host] of a parsed url.
pub(crate) fn url_origin_host(
  url: &reqwest::Url,
) -> anyhow::Result<String> {
  // Of any other scheme the host is not read as a host name (its
  // case, an ip address), and no port is the default.
  if !matches!(url.scheme(), "http" | "https" | "ws" | "wss") {
    anyhow::bail!(
      "The url is not an http(s) url, expected eg. https://example.com"
    );
  }
  let host = url
    .host_str()
    .filter(|host| !host.is_empty())
    .context("The url has no host, expected eg. https://example.com")?
    .to_ascii_lowercase();
  let host = match url.port() {
    Some(port) => format!("{host}:{port}"),
    None => host,
  };
  // The url standard takes more for a host than a name or address
  // has (`*.example.com`, a list given as one address): nothing a
  // request is sent to.
  if !valid_host(&host) {
    anyhow::bail!(
      "The host of the url is not a host name or ip address, expected eg. https://example.com"
    );
  }
  Ok(host)
}

/// The longest host: a name of 253 characters, a trailing dot and a
/// port.
const MAX_HOST_LEN: usize = 260;

/// Whether `host` has the form a request is signed for and
/// [API_HOST_HEADER] names: what [url_host] makes of an address, a
/// lowercase `host[:port]`. That is letters, digits, `.`, `-` and
/// `_`, and the `[`, `]` and `:` of an IPv6 address and a port.
pub fn valid_host(host: &str) -> bool {
  (1..=MAX_HOST_LEN).contains(&host.len())
    && host.bytes().all(|byte| {
      byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || matches!(byte, b'.' | b'-' | b'_' | b':' | b'[' | b']')
    })
}

/// Whether the server accepts `nonce`: 16 to 64 characters of
/// `A-Z`, `a-z`, `0-9`, `-` and `_` (hex and base64url both fit).
pub fn valid_nonce(nonce: &str) -> bool {
  (16..=64).contains(&nonce.len())
    && nonce.bytes().all(|byte| {
      byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
    })
}

/// A nonce for [SignedRequest]: 16 random bytes read from the OS
/// random source, as 32 hex characters.
#[cfg(feature = "pki")]
pub fn random_nonce() -> anyhow::Result<String> {
  use rand::TryRng as _;
  use std::fmt::Write as _;

  let mut bytes = [0u8; 16];
  rand::rngs::SysRng
    .try_fill_bytes(&mut bytes)
    .context("Failed to read from the OS random source")?;
  let mut nonce = String::with_capacity(bytes.len() * 2);
  for byte in bytes {
    // Writing to a String can't fail.
    let _ = write!(nonce, "{byte:02x}");
  }
  Ok(nonce)
}

/// The Ed25519 signature of `request` alone
/// ([SignatureScheme::Ed25519]): 64 bytes, base64. It is sent in
/// [API_SIGNATURE_HEADER], next to the public key of `private_key`
/// ([API_PUBLIC_KEY_HEADER]) and the host, timestamp and nonce of
/// the request. [signed_request_headers_as] makes all five.
/// [sign_request_hybrid] is the signature requests are sent with by
/// default.
///
/// - `private_key`: the private key of the signing key, an Ed25519
///   key (pkcs8 base64 or pem).
///
/// A request no server could accept ([SignedRequest::check]) is an
/// error.
#[cfg(feature = "pki")]
pub fn sign_request(
  private_key: &str,
  request: &SignedRequest<'_>,
) -> anyhow::Result<String> {
  request.check()?;
  let keys = signing_keys(private_key)?;
  mogh_pki::signature::sign(
    &keys.private,
    request.message().as_bytes(),
  )
  .context("Failed to sign the request")
}

/// The hybrid signature of a request ([sign_request_hybrid]), with
/// the public key the server verifies its ML-DSA-65 half with.
#[cfg(feature = "pki")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridRequestSignature {
  /// [API_PUBLIC_KEY_HEADER]: the Ed25519 public key of the private
  /// key, as it is signed.
  pub public_key: String,
  /// [API_PQ_PUBLIC_KEY_HEADER]: the ML-DSA-65 public key of the
  /// private key (base64 spki der).
  pub post_quantum_public_key: String,
  /// [API_SIGNATURE_HEADER]: the Ed25519 signature followed by the
  /// ML-DSA-65 signature, 3373 bytes, base64 (4500 characters).
  pub signature: String,
}

/// The hybrid signature of `request` ([SignatureScheme::Hybrid]): an
/// Ed25519 and an ML-DSA-65 signature over
/// [SignedRequest::hybrid_message], by the two keys of `keys`
/// ([signing_keys]). [signed_request_headers_with_keys] makes all
/// six headers.
///
/// The ML-DSA-65 key is derived from the private key on every call
/// (a fraction of a millisecond), and its signature is new every
/// time, also for the same request.
///
/// A request no server could accept ([SignedRequest::check]) is an
/// error.
#[cfg(feature = "pki")]
pub fn sign_request_hybrid(
  keys: &mogh_pki::EncodedKeyPair,
  request: &SignedRequest<'_>,
) -> anyhow::Result<HybridRequestSignature> {
  request.check()?;
  let signer =
    mogh_pki::signature::hybrid::HybridSigner::new(&keys.private)
      .context("Invalid private key")?;
  let post_quantum = signer.post_quantum_public_key();
  let message = request.hybrid_message(
    signer.public_key().as_str(),
    post_quantum.fingerprint().as_str(),
  );
  let signature = signer
    .sign(message.as_bytes())
    .context("Failed to sign the request")?;
  Ok(HybridRequestSignature {
    public_key: signer.public_key().as_str().to_string(),
    post_quantum_public_key: post_quantum.as_str().to_string(),
    signature,
  })
}

/// Verifies the signature of `request` as its headers give it: the
/// one implementation of what a server checks a signature against,
/// for the auth server and for whatever stands in for one in a test.
///
/// - `public_key`: [API_PUBLIC_KEY_HEADER].
/// - `post_quantum_public_key`: [API_PQ_PUBLIC_KEY_HEADER], which
///   says how the request is signed: with it, both signatures over
///   [SignedRequest::hybrid_message]; without it, the Ed25519
///   signature over [SignedRequest::message].
/// - `signature`: [API_SIGNATURE_HEADER].
///
/// Returns the fingerprint of the ML-DSA-65 key which signed
/// (`mogh_pki::pq::PqFingerprint`), `None` for the Ed25519 signature
/// alone. It proves the holder of the private keys signed this
/// request, nothing more: whether the public key is one the server
/// knows, whether the ML-DSA-65 key is the one which goes with it
/// (its fingerprint, compared with the one kept for the key), and
/// whether the request is recent and for this server are the
/// caller's to check.
///
/// Each key and signature has one accepted form (canonical base64
/// of the exact length): another one is refused.
#[cfg(feature = "pki")]
pub fn verify_request_signature(
  request: &SignedRequest<'_>,
  public_key: &str,
  post_quantum_public_key: Option<&str>,
  signature: &str,
) -> anyhow::Result<Option<mogh_pki::pq::PqFingerprint>> {
  use mogh_pki::{PkiKind, SpkiPublicKey};

  let parsed =
    SpkiPublicKey::from_maybe_pem(PkiKind::Signature, public_key)
      .context("The public key is not an Ed25519 public key")?;
  if parsed.as_str() != public_key {
    anyhow::bail!(
      "The public key is not in the form of a stored public key (base64 spki der)"
    );
  }
  let Some(post_quantum_public_key) = post_quantum_public_key else {
    mogh_pki::signature::verify(
      &parsed,
      request.message().as_bytes(),
      signature,
    )?;
    return Ok(None);
  };
  let post_quantum =
    parse_post_quantum_public_key(post_quantum_public_key)?;
  let fingerprint = post_quantum.fingerprint();
  mogh_pki::signature::hybrid::verify(
    &parsed,
    &post_quantum,
    request
      .hybrid_message(public_key, fingerprint.as_str())
      .as_bytes(),
    signature,
  )?;
  Ok(Some(fingerprint))
}

/// The ML-DSA-65 public key of an [API_PQ_PUBLIC_KEY_HEADER], which
/// has one form: the base64 of its spki der, 2632 characters.
#[cfg(feature = "pki")]
pub fn parse_post_quantum_public_key(
  post_quantum_public_key: &str,
) -> anyhow::Result<mogh_pki::pq::PqPublicKey> {
  use mogh_pki::pq::PqPublicKey;

  // Checked before it is decoded: nothing longer is looked at.
  if post_quantum_public_key.len() != PqPublicKey::ENCODED_LEN {
    anyhow::bail!(
      "The post-quantum public key is not an ML-DSA-65 public key (base64 spki der, {} characters)",
      PqPublicKey::ENCODED_LEN
    );
  }
  let parsed = PqPublicKey::from_maybe_pem(post_quantum_public_key)
    .context(
    "The post-quantum public key is not an ML-DSA-65 public key",
  )?;
  if parsed.as_str() != post_quantum_public_key {
    anyhow::bail!(
      "The post-quantum public key is not in its one form (base64 spki der)"
    );
  }
  Ok(parsed)
}

/// The key pair of the private key of a signing key (an Ed25519 key,
/// pkcs8 base64 or pem), to sign requests with
/// ([signed_request_headers_with_keys]). A client parses it once
/// and keeps the pair, rather than giving the private key to
/// [signed_request_headers] for every request, which parses it and
/// derives the public key each time.
///
/// The path of a key file (or a `file:` spec) is refused: it is no
/// key, and up to 32 bytes of it would be taken as the bytes of a raw
/// key, one anybody can derive from the path. The error doesn't
/// repeat the key.
#[cfg(feature = "pki")]
pub fn signing_keys(
  private_key: &str,
) -> anyhow::Result<mogh_pki::EncodedKeyPair> {
  // Short enough, a path would be taken for the bytes of a raw key
  // and sign as a key nobody meant, which anybody can derive.
  if mogh_pki::looks_like_a_path(private_key) {
    anyhow::bail!(
      "Invalid private key: it looks like the path of a key file (or a `file:` spec), not the key in the file. A raw key which reads like a path is not taken: give the key as pkcs8 (base64 der or pem)"
    );
  }
  mogh_pki::EncodedKeyPair::from_private_key(
    mogh_pki::PkiKind::Signature,
    private_key,
  )
  .context("Invalid private key")
}

/// [signed_request_headers] for a `method` request with `body` sent
/// to `url`: signed for the host of the url ([url_host]) and its path
/// and query, as they are sent. So what is signed can't differ from
/// where the request goes.
///
/// It is the path the server has to receive: where a proxy in front
/// of it changes the path (it strips a prefix), sign the one the
/// server receives with [signed_request_headers] instead.
///
/// [signed_request_headers_for_url_with_keys] takes the key pair
/// parsed once ([signing_keys]).
#[cfg(feature = "pki")]
pub fn signed_request_headers_for_url(
  private_key: &str,
  method: &str,
  url: &reqwest::Url,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  signed_request_headers_for_url_with_keys(
    &signing_keys(private_key)?,
    method,
    url,
    body,
  )
}

/// [signed_request_headers_for_url] with the key pair of the private
/// key, parsed once ([signing_keys]).
#[cfg(feature = "pki")]
pub fn signed_request_headers_for_url_with_keys(
  keys: &mogh_pki::EncodedKeyPair,
  method: &str,
  url: &reqwest::Url,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  let host = url_origin_host(url)?;
  signed_request_headers_with_keys(
    keys,
    &host,
    method,
    &url_path_and_query(url),
    body,
  )
}

/// The path and query of `url` as a request to it carries them:
/// percent encoded, without the fragment.
pub fn url_path_and_query(url: &reqwest::Url) -> String {
  match url.query() {
    Some(query) => format!("{}?{query}", url.path()),
    None => url.path().to_string(),
  }
}

/// The headers authenticating a request made right now to the server
/// at `host` ([url_host] of its address, never the address itself),
/// see [SignedRequest] for the other arguments and [sign_request] for
/// the private key. [signed_request_headers_for_url] takes both the
/// host and the path from the url of the request.
///
/// The server only accepts the signature for about a second by default
/// (`AuthImpl::signing_key_timestamp_tolerance_ms`), so create them right
/// before sending, and keep the clock of the client synchronized.
///
/// It parses the private key (and derives its public key) on every
/// call: a client signing more than once parses it once with
/// [signing_keys] and signs with [signed_request_headers_with_keys].
#[cfg(feature = "pki")]
pub fn signed_request_headers(
  private_key: &str,
  host: &str,
  method: &str,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  signed_request_headers_with_keys(
    &signing_keys(private_key)?,
    host,
    method,
    path_and_query,
    body,
  )
}

/// [signed_request_headers] with the key pair of the private key,
/// parsed once ([signing_keys]): the six headers of a request made
/// now, with a hybrid signature ([SignatureScheme::Hybrid]), a new
/// timestamp and nonce every call. An app client signing its own
/// requests calls it (or [signed_request_headers_for_url_with_keys])
/// rather than building the headers itself, so it signs as the
/// server verifies.
///
/// A pair of another algorithm (an X25519 key) is an error.
#[cfg(feature = "pki")]
pub fn signed_request_headers_with_keys(
  keys: &mogh_pki::EncodedKeyPair,
  host: &str,
  method: &str,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  signed_request_headers_as(
    SignatureScheme::Hybrid,
    keys,
    host,
    method,
    path_and_query,
    body,
  )
}

/// [signed_request_headers_with_keys], signed as `scheme` says: the
/// six headers of [SignatureScheme::Hybrid], or the five of
/// [SignatureScheme::Ed25519] for a server which takes no other.
/// This is the one implementation of the signed request headers,
/// which the other functions call.
#[cfg(feature = "pki")]
pub fn signed_request_headers_as(
  scheme: SignatureScheme,
  keys: &mogh_pki::EncodedKeyPair,
  host: &str,
  method: &str,
  path_and_query: &str,
  body: &[u8],
) -> anyhow::Result<Vec<(&'static str, String)>> {
  let timestamp = std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .context("Failed to get system timestamp")?
    .as_millis() as i64;
  let nonce = random_nonce()?;
  let request = SignedRequest {
    host,
    method,
    path_and_query,
    timestamp,
    nonce: &nonce,
    body,
  };
  request.check()?;
  match scheme {
    SignatureScheme::Hybrid => {
      let HybridRequestSignature {
        public_key,
        post_quantum_public_key,
        signature,
      } = sign_request_hybrid(keys, &request)?;
      Ok(vec![
        (API_PUBLIC_KEY_HEADER, public_key),
        (API_PQ_PUBLIC_KEY_HEADER, post_quantum_public_key),
        (API_HOST_HEADER, host.to_string()),
        (API_TIMESTAMP_HEADER, timestamp.to_string()),
        (API_NONCE_HEADER, nonce),
        (API_SIGNATURE_HEADER, signature),
      ])
    }
    SignatureScheme::Ed25519 => {
      let signature = mogh_pki::signature::sign(
        &keys.private,
        request.message().as_bytes(),
      )
      .context("Failed to sign the request")?;
      Ok(vec![
        (API_PUBLIC_KEY_HEADER, keys.public.as_str().to_string()),
        (API_HOST_HEADER, host.to_string()),
        (API_TIMESTAMP_HEADER, timestamp.to_string()),
        (API_NONCE_HEADER, nonce),
        (API_SIGNATURE_HEADER, signature),
      ])
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// sha256 of empty input.
  const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

  const NONCE: &str = "0123456789abcdef0123456789abcdef";

  fn request<'a>(
    method: &'a str,
    path_and_query: &'a str,
    body: &'a [u8],
  ) -> SignedRequest<'a> {
    SignedRequest {
      host: "example.com",
      method,
      path_and_query,
      timestamp: 1234,
      nonce: NONCE,
      body,
    }
  }

  #[test]
  fn test_message_format_is_stable() {
    // The server builds the same string to verify the signature.
    assert_eq!(
      request("POST", "/auth/manage?x=1", b"").message(),
      format!(
        "MOGH1-ED25519\nexample.com\nPOST\n/auth/manage?x=1\n1234\n{NONCE}\n{EMPTY_SHA256}"
      )
    );
    assert_eq!(
      request("POST", "/read", b"{}").message(),
      format!(
        "MOGH1-ED25519\nexample.com\nPOST\n/read\n1234\n{NONCE}\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
      )
    );
    // Every field is signed as it is given: methods are case
    // sensitive, and the host has one form.
    assert_ne!(
      request("post", "/read", b"{}").message(),
      request("POST", "/read", b"{}").message(),
    );
    assert_ne!(
      SignedRequest {
        host: "Example.com",
        ..request("POST", "/read", b"{}")
      }
      .message(),
      request("POST", "/read", b"{}").message(),
    );
    // Every field is its own line.
    assert_eq!(request("GET", "/", b"").message().lines().count(), 7);
  }

  /// Clients recognize a refusal by these. The TypeScript client and
  /// the clients of other languages have copies of their own, and
  /// so do the clients and servers of other versions: a text which
  /// changes is one they no longer recognize.
  #[test]
  fn test_refusal_texts_are_stable() {
    for (text, stable) in [
      (
        SIGNED_FOR_ANOTHER_HOST,
        "Signed for a host this server is not configured as",
      ),
      (
        SIGNED_AT_ANOTHER_TIME,
        "Signed at a time too far from the clock of this server",
      ),
      (
        POST_QUANTUM_SIGNATURE_REQUIRED,
        "A post-quantum signature is required",
      ),
      (
        SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY,
        "Signed with another post-quantum key",
      ),
      (
        POST_QUANTUM_KEY_NOT_REGISTERED,
        "This key is registered without its post-quantum key",
      ),
      (
        HYBRID_SIGNATURE_WITHOUT_KEY,
        "it is a hybrid signature, which comes with X-API-PQ-PUBLIC-KEY",
      ),
    ] {
      assert_eq!(text, stable);
    }
  }

  /// What no server could accept is not signed: every field has one
  /// form, and none can hold a line break.
  #[test]
  fn test_signed_request_check() {
    let ok = request("POST", "/read?x=1", b"{}");
    ok.check().unwrap();
    for host in [
      "example.com:8443",
      "10.0.0.5:9120",
      "[::1]:9120",
      "cicada_core",
      "localhost",
    ] {
      SignedRequest { host, ..ok }.check().unwrap();
    }
    let long_host = "a".repeat(261);
    for host in [
      "",
      "Example.com",
      // The address, or a key, in place of the host.
      "https://example.com",
      "example.com/auth",
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
      "example.com\nPOST",
      "example.com ",
      "*.example.com",
      "a.example.com,b.example.com",
      "exämple.com",
      long_host.as_str(),
    ] {
      assert!(
        SignedRequest { host, ..ok }.check().is_err(),
        "{host:?}"
      );
    }
    // A method is signed as it is sent, whatever its case.
    for method in ["GET", "post", "CONNECT", "M-SEARCH"] {
      SignedRequest { method, ..ok }.check().unwrap();
    }
    for method in [
      "",
      "POST\n/write",
      "PO ST",
      "PÖST",
      // Nothing a request can be sent with.
      "POST/",
      "GET,POST",
      "P(ST",
      "POST:",
    ] {
      assert!(
        SignedRequest { method, ..ok }.check().is_err(),
        "{method:?}"
      );
    }
    for path_and_query in ["/", "/read", "/a%20b?x=%7B1%7D&y=[2]"] {
      SignedRequest {
        path_and_query,
        ..ok
      }
      .check()
      .unwrap();
    }
    for path_and_query in [
      "",
      "read",
      "https://example.com/read",
      "/read\n1",
      "/re ad",
      "/reäd",
      // A fragment is never sent: the server receives another path.
      "/read#x",
      "/read?x=1#y",
    ] {
      assert!(
        SignedRequest {
          path_and_query,
          ..ok
        }
        .check()
        .is_err(),
        "{path_and_query:?}"
      );
    }
    assert!(
      SignedRequest {
        nonce: "short",
        ..ok
      }
      .check()
      .is_err()
    );
  }

  #[test]
  fn test_body_sha256() {
    assert_eq!(body_sha256(b""), EMPTY_SHA256);
    assert_eq!(
      body_sha256(br#"{"type":"GetUserId","params":{}}"#),
      "1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
    );
  }

  #[test]
  fn test_url_host() {
    for (url, host) in [
      ("https://example.com", "example.com"),
      ("https://example.com/", "example.com"),
      ("https://Example.COM/auth?x=1#y", "example.com"),
      // The default port of the scheme is left out, as in the Host
      // header.
      ("https://example.com:443", "example.com"),
      ("http://example.com:80/", "example.com"),
      ("wss://example.com:443/ws", "example.com"),
      ("ws://example.com:80/ws", "example.com"),
      // Any other port is part of the host.
      ("https://example.com:8443", "example.com:8443"),
      ("http://example.com:443", "example.com:443"),
      ("https://example.com:80", "example.com:80"),
      ("http://localhost:9120", "localhost:9120"),
      ("http://10.0.0.5:9120/api", "10.0.0.5:9120"),
      ("http://[::1]:9120", "[::1]:9120"),
      ("http://[::1]:80", "[::1]"),
      ("  https://example.com\n", "example.com"),
      // The url standard spells these anew.
      ("https://exämple.com", "xn--exmple-cua.com"),
      ("http://127.1:9120", "127.0.0.1:9120"),
      ("http://[0:0:0:0:0:0:0:1]:9120", "[::1]:9120"),
      ("http://cicada_core:9120", "cicada_core:9120"),
      ("https://example.com.", "example.com."),
    ] {
      let signed_for = url_host(url).unwrap();
      assert_eq!(signed_for, host, "{url}");
      assert!(valid_host(&signed_for), "{url}");
    }
    // Without a scheme there is no telling the host from it, and only
    // an http(s) url has a host a request is made to.
    for url in [
      "",
      "example.com",
      "example.com:9120",
      "localhost:9120",
      "/auth",
      "https://",
      "file:///etc/hosts",
      "ftp://example.com",
      "foo://example.com:80",
      // More than a name or an address.
      "https://*.example.com",
      "https://a.example.com,https://b.example.com",
    ] {
      assert!(url_host(url).is_err(), "{url}");
    }
    // Credentials are no part of the host a request is signed for:
    // reqwest sends them as `Authorization: Basic`, which a server
    // passes over next to a signature.
    for url in [
      "https://user:hunter2@example.com",
      "https://hunter2@example.com",
      "https://:hunter2@Example.com/auth",
    ] {
      assert_eq!(url_host(url).unwrap(), "example.com", "{url}");
    }
    // Nor does an error repeat them.
    let err = format!(
      "{:#}",
      url_host("ftp://user:hunter2@example.com").unwrap_err()
    );
    assert!(!err.contains("hunter2"), "{err}");
  }

  /// The jwt of an Authorization header, as a server reads it: the
  /// `Bearer` scheme in any case, or a value without a scheme (an
  /// empty one, or a scheme name alone, too). Another scheme holds
  /// none.
  #[test]
  fn test_authorization_jwt() {
    for (value, jwt) in [
      ("Bearer abc.def.ghi", "abc.def.ghi"),
      ("bearer abc", "abc"),
      ("BEARER \t abc", "abc"),
      ("  Bearer abc  ", "abc"),
      ("abc.def.ghi", "abc.def.ghi"),
      (" abc ", "abc"),
      ("", ""),
      ("  ", ""),
      ("Basic", "Basic"),
      ("Bearer", "Bearer"),
    ] {
      assert_eq!(authorization_jwt(value), Some(jwt), "{value:?}");
    }
    for value in [
      "Basic dXNlcjpodW50ZXIy",
      "basic dXNlcjpodW50ZXIy",
      "Digest username=\"user\", realm=\"proxy\"",
      "Negotiate abc",
      "Basic\tdXNlcjpodW50ZXIy",
      "Bearers abc",
    ] {
      assert_eq!(authorization_jwt(value), None, "{value:?}");
    }
  }

  /// The path and query as the request line carries them.
  #[test]
  fn test_url_path_and_query() {
    for (url, path_and_query) in [
      ("https://example.com", "/"),
      ("https://example.com/", "/"),
      ("https://example.com/read", "/read"),
      ("https://example.com/read?x=1", "/read?x=1"),
      (
        "https://example.com:8443/auth/manage?x=1&y=2",
        "/auth/manage?x=1&y=2",
      ),
      // The fragment stays with the client.
      ("https://example.com/read?x=1#y", "/read?x=1"),
      ("https://example.com/read#y", "/read"),
      // An empty query is one.
      ("https://example.com/read?", "/read?"),
      // Percent encoded as it is sent.
      ("https://example.com/a b?x=ä z", "/a%20b?x=%C3%A4%20z"),
      ("https://example.com/a/../b/./c", "/b/c"),
      ("wss://example.com/ws?token=1", "/ws?token=1"),
    ] {
      let parsed = reqwest::Url::parse(url).unwrap();
      let signed = url_path_and_query(&parsed);
      assert_eq!(signed, path_and_query, "{url}");
      // What a server would be given for it.
      SignedRequest {
        path_and_query: &signed,
        ..request("GET", "/", b"")
      }
      .check()
      .unwrap_or_else(|e| panic!("{url}: {e:#}"));
    }
  }

  #[test]
  fn test_valid_nonce() {
    for nonce in [
      NONCE,
      "0123456789abcdef",
      "ABCDEFGHIJKLMNOPQRSTUVWXYZ-_abcdefghijklmnopqrstuvwxyz0123456789",
    ] {
      assert!(valid_nonce(nonce), "{nonce}");
    }
    let too_long = "a".repeat(65);
    for nonce in [
      "",
      "0123456789abcde",
      too_long.as_str(),
      "0123456789abcdef\n",
      "0123456789abcde|",
      "0123456789abcde ",
      "0123456789abcde=",
      "0123456789abcdé",
    ] {
      assert!(!valid_nonce(nonce), "{nonce:?}");
    }
  }

  #[cfg(feature = "pki")]
  #[test]
  fn test_signature_is_verified_by_the_public_key() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let client =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let body = br#"{"type":"ListTrustedIssuers","params":{}}"#;
    let signed = request("POST", "/read", body);
    let signature = sign_request(client.private(), &signed).unwrap();

    let verify = |public_key: &mogh_pki::SpkiPublicKey,
                  request: SignedRequest<'_>| {
      mogh_pki::signature::verify(
        public_key,
        request.message().as_bytes(),
        &signature,
      )
    };

    // The server needs the public key of the client, nothing else.
    verify(&client.public, signed).unwrap();
    // Not valid for another request, or for another server.
    for other in [
      request("POST", "/write", body),
      request("GET", "/read", body),
      SignedRequest {
        timestamp: 1235,
        ..signed
      },
      SignedRequest {
        nonce: "fedcba9876543210fedcba9876543210",
        ..signed
      },
      SignedRequest {
        host: "other.example.com",
        ..signed
      },
      SignedRequest {
        host: "example.com:8443",
        ..signed
      },
      // Another body on the same method and path.
      request(
        "POST",
        "/read",
        br#"{"type":"CreateTrustedIssuer","params":{}}"#,
      ),
      request("POST", "/read", b""),
    ] {
      assert!(verify(&client.public, other).is_err(), "{other:?}");
    }
    // Nor as the request of another key.
    let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    assert!(verify(&other.public, signed).is_err());

    // The same request signs the same, only the nonce (and
    // timestamp) make two signatures differ.
    assert_eq!(
      sign_request(client.private(), &signed).unwrap(),
      signature
    );
  }

  /// A request signed with the example key of RFC 8410: any other
  /// implementation of the signature has to come out the same, as
  /// `openssl pkeyutl -sign -rawin` over the message does.
  #[cfg(feature = "pki")]
  #[test]
  fn test_signature_vector() {
    let private_key = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
    let request = SignedRequest {
      host: "example.com",
      method: "POST",
      path_and_query: "/read?x=1",
      timestamp: 1718000000000,
      nonce: NONCE,
      body: br#"{"type":"GetUserId","params":{}}"#,
    };
    assert_eq!(
      request.message(),
      "MOGH1-ED25519\nexample.com\nPOST\n/read?x=1\n1718000000000\n0123456789abcdef0123456789abcdef\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
    );
    let signature = "6bjRdFlvAuIZdoF5TkwRxSbdaW4hlMGmr2/b8EA7kJk8kvlXlG/dCfaJv7BdFs25rxNJNvRIrlcl7/S7YuRcAg==";
    assert_eq!(
      sign_request(private_key, &request).unwrap(),
      signature
    );
    mogh_pki::signature::verify(
      &mogh_pki::SpkiPublicKey::from(String::from(
        "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=",
      )),
      request.message().as_bytes(),
      signature,
    )
    .unwrap();
  }

  /// The value of `header` among signed request headers, which hold
  /// each header once.
  #[cfg(feature = "pki")]
  #[track_caller]
  fn header<'a>(
    headers: &'a [(&'static str, String)],
    header: &str,
  ) -> Option<&'a str> {
    let mut values = headers
      .iter()
      .filter(|(name, _)| *name == header)
      .map(|(_, value)| value.as_str());
    let value = values.next();
    assert!(values.next().is_none(), "{header} is given twice");
    value
  }

  /// Verifies signed request headers as a server does
  /// ([verify_request_signature]) for a `POST` of `body`, and
  /// returns the fingerprint of the ML-DSA-65 key which signed.
  #[cfg(feature = "pki")]
  fn verify_headers(
    headers: &[(&'static str, String)],
    path_and_query: &str,
    body: &[u8],
  ) -> anyhow::Result<Option<String>> {
    let value = |name| header(headers, name).unwrap();
    verify_request_signature(
      &SignedRequest {
        host: value(API_HOST_HEADER),
        method: "POST",
        path_and_query,
        timestamp: value(API_TIMESTAMP_HEADER).parse().unwrap(),
        nonce: value(API_NONCE_HEADER),
        body,
      },
      value(API_PUBLIC_KEY_HEADER),
      header(headers, API_PQ_PUBLIC_KEY_HEADER),
      value(API_SIGNATURE_HEADER),
    )
    .map(|fingerprint| {
      fingerprint.map(mogh_pki::pq::PqFingerprint::into_inner)
    })
  }

  #[cfg(feature = "pki")]
  #[test]
  fn test_signed_request_headers() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let client =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let headers = || {
      signed_request_headers(
        client.private(),
        "example.com",
        "POST",
        "/read",
        b"{}",
      )
      .unwrap()
    };
    let signed = headers();
    // The six headers of a hybrid signature, each once.
    assert_eq!(
      signed.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
      [
        "x-api-public-key",
        "x-api-pq-public-key",
        "x-api-host",
        "x-api-timestamp",
        "x-api-nonce",
        "x-api-signature",
      ]
    );
    let value = |name| header(&signed, name).unwrap();
    assert_eq!(value(API_PUBLIC_KEY_HEADER), client.public());
    assert_eq!(value(API_HOST_HEADER), "example.com");
    let timestamp =
      value(API_TIMESTAMP_HEADER).parse::<i64>().unwrap();
    assert!(timestamp > 1_700_000_000_000);
    let nonce = value(API_NONCE_HEADER);
    assert!(valid_nonce(nonce));
    assert_eq!(nonce.len(), 32);
    // What a proxy or a server has to let through: the two long
    // headers, well under the 8 KiB a header line usually gets.
    assert_eq!(value(API_PQ_PUBLIC_KEY_HEADER).len(), 2632);
    assert_eq!(value(API_SIGNATURE_HEADER).len(), 4500);

    // They verify as the request they were made for, by both keys
    // of the private key.
    let fingerprint =
      verify_headers(&signed, "/read", b"{}").unwrap().unwrap();
    assert_eq!(
      fingerprint,
      client
        .hybrid_public_key(PkiKind::Signature)
        .unwrap()
        .post_quantum
        .unwrap()
        .into_inner()
    );
    // And as no other.
    assert!(verify_headers(&signed, "/write", b"{}").is_err());
    assert!(verify_headers(&signed, "/read", b"{ }").is_err());

    // Every call has its own nonce, and so its own signature, also
    // within the same millisecond.
    let other = headers();
    assert_ne!(header(&other, API_NONCE_HEADER).unwrap(), nonce);
    assert_ne!(
      header(&other, API_SIGNATURE_HEADER),
      header(&signed, API_SIGNATURE_HEADER)
    );
    // The keys are the same every time.
    assert_eq!(
      header(&other, API_PQ_PUBLIC_KEY_HEADER),
      header(&signed, API_PQ_PUBLIC_KEY_HEADER)
    );
  }

  /// The key pair parsed once signs as the private key does, and is
  /// what every other signing function signs with.
  #[cfg(feature = "pki")]
  #[test]
  fn test_signed_request_headers_with_keys() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let client =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let keys = signing_keys(client.private()).unwrap();
    assert_eq!(keys.public.as_str(), client.public());

    let verify = |headers: Vec<(&'static str, String)>,
                  host: &str,
                  path_and_query: &str| {
      assert_eq!(headers.len(), 6);
      assert_eq!(
        header(&headers, API_PUBLIC_KEY_HEADER),
        Some(client.public())
      );
      assert_eq!(header(&headers, API_HOST_HEADER), Some(host));
      assert!(
        verify_headers(&headers, path_and_query, b"{}")
          .unwrap()
          .is_some()
      );
    };
    verify(
      signed_request_headers_with_keys(
        &keys,
        "example.com",
        "POST",
        "/read",
        b"{}",
      )
      .unwrap(),
      "example.com",
      "/read",
    );
    let url =
      reqwest::Url::parse("https://Example.com/auth/manage?x=1")
        .unwrap();
    verify(
      signed_request_headers_for_url_with_keys(
        &keys, "POST", &url, b"{}",
      )
      .unwrap(),
      "example.com",
      "/auth/manage?x=1",
    );

    // A pair of another algorithm is an error, not a panic.
    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    for scheme in [SignatureScheme::Hybrid, SignatureScheme::Ed25519]
    {
      assert!(
        signed_request_headers_as(
          scheme,
          &x25519,
          "example.com",
          "POST",
          "/read",
          b"",
        )
        .is_err()
      );
      // What no server could accept is not signed.
      assert!(
        signed_request_headers_as(
          scheme,
          &keys,
          "https://example.com",
          "POST",
          "/read",
          b"",
        )
        .is_err()
      );
    }
    // No key file path is taken for a key.
    let Err(err) = signing_keys("file:/keys/signing.key") else {
      panic!("A key file path was taken for a key");
    };
    assert!(format!("{err:#}").contains("path of a key file"));
  }

  /// The Ed25519 signature alone, for a server which takes no
  /// other: the five headers there were before 12.
  #[cfg(feature = "pki")]
  #[test]
  fn test_signed_request_headers_as_ed25519() {
    use mogh_pki::{EncodedKeyPair, PkiKind, SpkiPublicKey};

    assert_eq!(SignatureScheme::default(), SignatureScheme::Hybrid);
    assert_eq!(SignatureScheme::Ed25519.version(), "MOGH1-ED25519");
    assert_eq!(
      SignatureScheme::Hybrid.version(),
      "MOGH2-ED25519-MLDSA65"
    );

    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signed = signed_request_headers_as(
      SignatureScheme::Ed25519,
      &keys,
      "example.com",
      "POST",
      "/read",
      b"{}",
    )
    .unwrap();
    assert_eq!(
      signed.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
      [
        "x-api-public-key",
        "x-api-host",
        "x-api-timestamp",
        "x-api-nonce",
        "x-api-signature",
      ]
    );
    let value = |name| header(&signed, name).unwrap();
    assert_eq!(value(API_SIGNATURE_HEADER).len(), 88);
    // The signature of the message as it was before 12.
    mogh_pki::signature::verify(
      &SpkiPublicKey::from(value(API_PUBLIC_KEY_HEADER).to_string()),
      SignedRequest {
        host: "example.com",
        method: "POST",
        path_and_query: "/read",
        timestamp: value(API_TIMESTAMP_HEADER).parse().unwrap(),
        nonce: value(API_NONCE_HEADER),
        body: b"{}",
      }
      .message()
      .as_bytes(),
      value(API_SIGNATURE_HEADER),
    )
    .unwrap();
    // No ML-DSA-65 key signed.
    assert_eq!(
      verify_headers(&signed, "/read", b"{}").unwrap(),
      None
    );
  }

  #[cfg(feature = "pki")]
  #[test]
  fn test_hybrid_message_format_is_stable() {
    let public_key =
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    let fingerprint = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
    let hybrid = request("POST", "/auth/manage?x=1", b"")
      .hybrid_message(public_key, fingerprint);
    assert_eq!(
      hybrid,
      format!(
        "MOGH2-ED25519-MLDSA65\n{public_key}\n{fingerprint}\nexample.com\nPOST\n/auth/manage?x=1\n1234\n{NONCE}\n{EMPTY_SHA256}"
      )
    );
    assert_eq!(hybrid.lines().count(), 9);
    // The rest is the request as the Ed25519 signature alone covers
    // it, under another first line.
    let classical =
      request("POST", "/auth/manage?x=1", b"").message();
    assert_eq!(
      hybrid.lines().skip(3).collect::<Vec<_>>(),
      classical.lines().skip(1).collect::<Vec<_>>()
    );
    assert_ne!(hybrid.lines().next(), classical.lines().next());
  }

  /// A request signed with the example key of RFC 8410 by other
  /// implementations: the Ed25519 half by openssl (`openssl pkeyutl
  /// -sign -rawin`), the ML-DSA-65 half by Go (`crypto/mldsa`) and
  /// by WebCrypto (node). openssl 3.5 verifies both halves too, with
  /// the ML-DSA-65 key it makes from the derived seed.
  #[cfg(feature = "pki")]
  #[test]
  fn test_hybrid_signature_vector() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let private_key = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
    let public_key =
      "MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=";
    let fingerprint = "LGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=";
    let request = SignedRequest {
      host: "example.com",
      method: "POST",
      path_and_query: "/read?x=1",
      timestamp: 1718000000000,
      nonce: NONCE,
      body: br#"{"type":"GetUserId","params":{}}"#,
    };
    assert_eq!(
      request.hybrid_message(public_key, fingerprint),
      "MOGH2-ED25519-MLDSA65\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\nLGZTg0UHCkNViPgfYef7dxuKnwTCAN2hye+H65uG+LM=\nexample.com\nPOST\n/read?x=1\n1718000000000\n0123456789abcdef0123456789abcdef\n1063e6f54ccbb0c3e238533021c0952c1cd6c646f177a3bd44b396d640d8a0d8"
    );
    // The Ed25519 half is the same from every implementation: 64
    // bytes, 86 characters without the padding.
    let ed25519 = "XuZkbiL/JDk686Ke5E5SLjugNxWD7WPG/uw3wNxqY2StBXUj/eepW6EH/XfFrlC7ehLjjqXapVO2jTlYbtVSBQ";

    let keys = signing_keys(private_key).unwrap();
    let ours = sign_request_hybrid(&keys, &request).unwrap();
    assert_eq!(ours.public_key, public_key);
    assert_eq!(
      mogh_pki::pq::PqPublicKey::from(
        ours.post_quantum_public_key.clone()
      )
      .fingerprint()
      .as_str(),
      fingerprint
    );
    assert_eq!(
      EncodedKeyPair::from_private_key(
        PkiKind::Signature,
        private_key
      )
      .unwrap()
      .hybrid_public_key(PkiKind::Signature)
      .unwrap()
      .to_string(),
      format!("{public_key}.{fingerprint}")
    );

    for (name, signature) in [
      ("ours", ours.signature.as_str()),
      ("go", include_str!("vectors/hybrid_request.go.b64")),
      (
        "webcrypto",
        include_str!("vectors/hybrid_request.webcrypto.b64"),
      ),
    ] {
      let signature = signature.trim();
      assert_eq!(signature.len(), 4500, "{name}");
      // 64 bytes are 85 characters and a third: the next one also
      // holds bits of the ML-DSA-65 half.
      assert!(signature.starts_with(&ed25519[..85]), "{name}");
      let proved = verify_request_signature(
        &request,
        public_key,
        Some(&ours.post_quantum_public_key),
        signature,
      )
      .unwrap_or_else(|e| panic!("{name}: {e:#}"));
      assert_eq!(
        proved
          .map(|fingerprint| fingerprint.into_inner())
          .as_deref(),
        Some(fingerprint),
        "{name}"
      );
    }
  }

  /// What the headers say is what is verified: a hybrid signature
  /// only with its ML-DSA-65 key, the Ed25519 one only without, and
  /// neither as the other.
  #[cfg(feature = "pki")]
  #[test]
  fn test_verify_request_signature() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let keys = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let signed = request("POST", "/read", b"{}");
    let hybrid = sign_request_hybrid(&keys, &signed).unwrap();
    let other_hybrid = sign_request_hybrid(&other, &signed).unwrap();
    let classical = sign_request(keys.private(), &signed).unwrap();
    let fingerprint = keys
      .hybrid_public_key(PkiKind::Signature)
      .unwrap()
      .post_quantum
      .unwrap();

    let verify = |public_key: &str,
                  post_quantum: Option<&str>,
                  signature: &str| {
      verify_request_signature(
        &signed,
        public_key,
        post_quantum,
        signature,
      )
    };

    assert_eq!(
      verify(
        keys.public(),
        Some(&hybrid.post_quantum_public_key),
        &hybrid.signature
      )
      .unwrap(),
      Some(fingerprint)
    );
    assert_eq!(
      verify(keys.public(), None, &classical).unwrap(),
      None
    );

    // Without the ML-DSA-65 key the hybrid signature is none, and
    // with it the Ed25519 signature alone isn't one either: whoever
    // takes the header away, or adds one, gets nowhere.
    assert!(verify(keys.public(), None, &hybrid.signature).is_err());
    assert!(
      verify(
        keys.public(),
        Some(&hybrid.post_quantum_public_key),
        &classical
      )
      .is_err()
    );
    // The Ed25519 half of the hybrid signature is no signature of
    // the request without the ML-DSA-65 key.
    let ed25519_half = {
      use data_encoding::BASE64;
      let bytes = BASE64.decode(hybrid.signature.as_bytes()).unwrap();
      assert_eq!(
        bytes.len(),
        mogh_pki::signature::hybrid::SIGNATURE_LEN
      );
      BASE64.encode(&bytes[..64])
    };
    assert!(verify(keys.public(), None, &ed25519_half).is_err());

    // Another ML-DSA-65 key beside the Ed25519 key (as whoever found
    // the Ed25519 private key would put their own): the Ed25519 half
    // doesn't verify, it signed the fingerprint of the real one. And
    // their whole signature verifies, as their key: with another
    // fingerprint than the server keeps.
    assert!(
      verify(
        keys.public(),
        Some(&other_hybrid.post_quantum_public_key),
        &hybrid.signature
      )
      .is_err()
    );
    assert!(
      verify(
        keys.public(),
        Some(&other_hybrid.post_quantum_public_key),
        &other_hybrid.signature
      )
      .is_err()
    );
    // Another request, another Ed25519 key.
    assert!(
      verify_request_signature(
        &request("POST", "/write", b"{}"),
        keys.public(),
        Some(&hybrid.post_quantum_public_key),
        &hybrid.signature
      )
      .is_err()
    );
    assert!(
      verify(
        other.public(),
        Some(&hybrid.post_quantum_public_key),
        &hybrid.signature
      )
      .is_err()
    );

    // Each header has one form.
    let pem = keys.public.as_pem();
    let spaced_key = format!(" {}", keys.public());
    let post_quantum_pem = mogh_pki::pq::PqPublicKey::from(
      hybrid.post_quantum_public_key.clone(),
    )
    .as_pem();
    let spaced_post_quantum =
      format!("{} ", hybrid.post_quantum_public_key);
    for (public_key, post_quantum, signature) in [
      (pem.as_str(), None, classical.as_str()),
      (spaced_key.as_str(), None, classical.as_str()),
      (
        keys.public(),
        Some(post_quantum_pem.as_str()),
        hybrid.signature.as_str(),
      ),
      (
        keys.public(),
        Some(spaced_post_quantum.as_str()),
        hybrid.signature.as_str(),
      ),
      (keys.public(), Some(""), hybrid.signature.as_str()),
      (
        keys.public(),
        Some(keys.public()),
        hybrid.signature.as_str(),
      ),
      ("", None, classical.as_str()),
      (keys.public(), None, ""),
    ] {
      assert!(
        verify(public_key, post_quantum, signature).is_err(),
        "{public_key:?} {:?}",
        post_quantum.map(str::len)
      );
    }
    assert!(
      parse_post_quantum_public_key(&post_quantum_pem).is_err()
    );
    assert_eq!(
      parse_post_quantum_public_key(&hybrid.post_quantum_public_key)
        .unwrap()
        .as_str(),
      hybrid.post_quantum_public_key
    );
  }

  /// Signed for where the request goes: the host, path and query of
  /// its url.
  #[cfg(feature = "pki")]
  #[test]
  fn test_signed_request_headers_for_url() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let client =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    for (url, host, path_and_query) in [
      ("https://Example.com/read", "example.com", "/read"),
      (
        "http://10.0.0.5:9120/auth/manage?x=1#top",
        "10.0.0.5:9120",
        "/auth/manage?x=1",
      ),
      ("https://example.com:443", "example.com", "/"),
      ("wss://example.com/ws?x=a b", "example.com", "/ws?x=a%20b"),
      // The credentials of a proxy in front of the server go out as
      // `Authorization: Basic`, no part of what is signed.
      (
        "https://user:hunter2@example.com/read",
        "example.com",
        "/read",
      ),
    ] {
      let url = reqwest::Url::parse(url).unwrap();
      let signed = signed_request_headers_for_url(
        client.private(),
        "POST",
        &url,
        b"{}",
      )
      .unwrap();
      assert_eq!(
        header(&signed, API_HOST_HEADER),
        Some(host),
        "{url}"
      );
      verify_headers(&signed, path_and_query, b"{}")
        .unwrap_or_else(|e| panic!("{url}: {e:#}"))
        .unwrap();
    }
    // No url a signed request is sent to.
    for url in [
      "ftp://example.com/read",
      "ftp://user:hunter2@example.com/read",
      "file:///etc/hosts",
    ] {
      let parsed = reqwest::Url::parse(url).unwrap();
      let err = signed_request_headers_for_url(
        client.private(),
        "POST",
        &parsed,
        b"",
      )
      .unwrap_err();
      assert!(!format!("{err:#}").contains("hunter2"), "{err:#}");
    }
  }

  /// Invalid keys are an error, not a panic.
  #[cfg(feature = "pki")]
  #[test]
  fn test_signed_request_headers_invalid_keys() {
    use mogh_pki::{EncodedKeyPair, PkiKind};

    let client =
      EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let headers = |private_key: &str| {
      signed_request_headers(
        private_key,
        "example.com",
        "POST",
        "/read",
        b"",
      )
    };
    headers(client.private()).unwrap();

    // Note that up to 32 bytes are taken as a raw key, so these are
    // longer.
    let invalid_base64 = "!".repeat(64);
    for private_key in [
      "",
      invalid_base64.as_str(),
      "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
      // A public key given as the private key.
      client.public(),
    ] {
      assert!(headers(private_key).is_err(), "{private_key:?}");
      assert!(
        sign_request(private_key, &request("POST", "/read", b""))
          .is_err(),
        "{private_key:?}"
      );
    }

    // An X25519 key, as signing keys were before 7.0: the error says
    // which key is needed.
    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    let err = headers(x25519.private()).unwrap_err();
    assert!(format!("{err:#}").contains("Ed25519"), "{err:#}");

    // A request the server would refuse is not signed: a nonce it
    // doesn't take, or the address (or what the argument was before
    // 7.0, the server public key) in place of the host.
    let short_nonce = SignedRequest {
      nonce: "short",
      ..request("POST", "/read", b"")
    };
    assert!(sign_request(client.private(), &short_nonce).is_err());
    for host in ["https://example.com", client.public()] {
      assert!(
        signed_request_headers(
          client.private(),
          host,
          "POST",
          "/read",
          b""
        )
        .is_err(),
        "{host}"
      );
    }

    // The path of a key file is no key, however short (32 characters
    // or fewer would be read as the bytes of a raw key, one anybody
    // can derive from the path).
    for private_key in [
      "file:/keys/signing.key",
      " file:key",
      "File:/keys/signing.key",
      "/run/secrets/signing.key",
      "./signing.key",
      "~/.config/app/signing.key",
    ] {
      let err = headers(private_key).unwrap_err();
      assert!(
        format!("{err:#}").contains("path of a key file"),
        "{private_key}: {err:#}"
      );
      assert!(
        !format!("{err:#}").contains(private_key.trim()),
        "{err:#}"
      );
      assert!(
        sign_request(private_key, &request("POST", "/read", b""))
          .is_err(),
        "{private_key}"
      );
    }
  }
}
