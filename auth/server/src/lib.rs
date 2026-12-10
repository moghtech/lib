use std::{
  net::IpAddr,
  sync::{
    Arc, LazyLock,
    atomic::{AtomicU8, Ordering},
  },
  time::Duration,
};

use anyhow::{Context as _, anyhow};
use axum::{extract::Request, http::StatusCode};
use mogh_auth_client::{
  api::manage::CreateApiKey,
  config::{
    ExternalLoginProvider, PostQuantumSignatures, TrustedIssuer,
  },
};
use mogh_error::{AddStatusCode, AddStatusCodeError};
use mogh_rate_limit::RateLimiter;
use serde::{Deserialize, Serialize};

pub mod api;
pub mod api_key;
pub mod context;
pub mod login_start;
pub mod middleware;
pub mod passkey;
pub mod provider;
pub mod rand;
pub mod replay;
pub mod user;
pub mod validations;

mod bcrypt_pool;
mod session;
#[cfg(test)]
mod test_support;

// Dev dependencies of the test binaries under `tests/` only.
#[cfg(test)]
use {axum_server as _, rustls as _};

use crate::{
  api_key::BoxAuthApiKey,
  passkey::Passkey,
  provider::{
    external::ExternalLoginInfo,
    jwt::JwtProvider,
    passkey::PasskeyProvider,
    workload::{
      InClusterEnv, ReviewedToken, WorkloadAccess, WorkloadIdentity,
      default_review_workload_token,
    },
  },
  user::BoxAuthUser,
  validations::{
    validate_api_key_name, validate_cidr_whitelist,
    validate_password, validate_username,
  },
};

/// Client ip extraction. The `RequestIp` extractor believes
/// forwarding headers only from the [TrustedProxies][request_ip::TrustedProxies]
/// attached to the request by `mogh_server::serve_app`
/// (`ServerConfig::trusted_proxies`), else private ranges.
/// Apps not using `mogh_server` should add
/// `TrustedProxies::layer()` to their router.
pub mod request_ip {
  pub use mogh_request_ip::*;
}

/// The JWT library of [JwtProvider]: the `Header` and `Validation`
/// of [JwtProvider::with_header] / [JwtProvider::with_validation]
/// are this version's. Apps use the re-export to name them, and to
/// sign tokens in their tests, so they need no dependency of their
/// own which has to stay at the same version.
pub use jsonwebtoken;

pub use bcrypt_pool::hash_password;
pub use context::{
  RequestContext, request_context, scope_request_context,
};

pub(crate) type BoxAuthImpl = Box<dyn AuthImpl>;
pub type DynFuture<O> =
  std::pin::Pin<Box<dyn Future<Output = O> + Send>>;

#[derive(Clone)]
pub enum RequestAuthentication {
  /// Jwt's coming through the AUTHORIZATION header.
  /// DANGER ⚠️ the jwt must still be validated as belonging to a particular client.
  Jwt(String),
  /// The api key and secret from X-API-KEY and X-API-SECRET.
  /// DANGER ⚠️ the secret needs bcrypt compare with matching
  /// api key's hashed secret to be validated as belonging to a particular client.
  ApiKey { key: String, secret: String },
  /// The keys of a request signed with a signing key, whose
  /// X-API-SIGNATURE verified with them.
  /// DANGER ⚠️ the public key must still be validated as belonging to
  /// a particular client, and the post-quantum key as the one which
  /// goes with it ([middleware::check_post_quantum_pin]).
  PublicKey(SignedBy),
}

/// The keys a signed request proved its sender holds: its signature
/// verified with them.
///
/// The clones of one are the same request: what
/// [Self::enroll_when_accepted] marks on one, all of them and the
/// [AcceptedSignature] made of it
/// ([middleware::accepted_signature]) carry. The mark is not part of
/// what two are compared by.
#[derive(Clone)]
pub struct SignedBy {
  /// `X-API-PUBLIC-KEY`: the Ed25519 public key (base64 spki der),
  /// which a signing key is found by.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key which signed too
  /// (`X-API-PQ-PUBLIC-KEY`, see `mogh_pki::pq::PqFingerprint`).
  /// `None` for a request signed with the Ed25519 key alone.
  ///
  /// The signature only says that its sender holds this key as well:
  /// compare it with the fingerprint kept for the signing key
  /// ([middleware::check_post_quantum_pin]). Whoever found the
  /// Ed25519 private key signs with an ML-DSA-65 key of their own.
  pub post_quantum: Option<String>,
  /// Whether the request enrolls its signing key once it is
  /// accepted ([Self::enroll_when_accepted]).
  enroll: EnrollWhenAccepted,
}

impl SignedBy {
  /// The Ed25519 key alone.
  pub fn ed25519(public_key: impl Into<String>) -> SignedBy {
    SignedBy::new(public_key, None)
  }

  /// The Ed25519 public key, and the fingerprint of the ML-DSA-65
  /// key which signed too (`None` for a request signed with the
  /// Ed25519 key alone).
  pub fn new(
    public_key: impl Into<String>,
    post_quantum: Option<String>,
  ) -> SignedBy {
    SignedBy {
      public_key: public_key.into(),
      post_quantum,
      enroll: EnrollWhenAccepted::default(),
    }
  }

  /// Marks the request to enroll its signing key with
  /// [Self::post_quantum]: the key has no fingerprint stored, and
  /// takes the first post-quantum key a request proves
  /// ([middleware::check_post_quantum_pin] returned it).
  ///
  /// Nothing is stored here. [middleware::accept_signed_request]
  /// stores the fingerprint ([AuthImpl::pin_signing_key_post_quantum])
  /// once the request passed every check and is about to be handled,
  /// so a request which is refused later (the user's cidr whitelist,
  /// a disabled user, a replay) enrolls nothing.
  ///
  /// [middleware::get_key_user_id] calls it for the key the default
  /// [AuthImpl::get_signing_key] returned to be enrolled. An app
  /// which authenticates signed requests without it calls this where
  /// it found the credential, for the same to happen.
  pub fn enroll_when_accepted(&self) {
    self.enroll.set();
  }

  /// The request enrolls nothing, also where it is accepted and
  /// marked ([Self::enroll_when_accepted], before or after this): for
  /// a request which a route answers although its owner's state
  /// would refuse it elsewhere, eg. the request of a disabled user
  /// asking who they are. Otherwise whoever holds the Ed25519 key of
  /// a disabled user's signing key enrolls it with a post-quantum key
  /// of their own, ahead of the day the user is enabled again.
  ///
  /// [middleware::get_user_from_request_authentication] calls it for
  /// a user who is not enabled
  /// ([AuthUserImpl::is_enabled][user::AuthUserImpl::is_enabled]). An
  /// app which loads the user itself does the same.
  pub fn enroll_nothing(&self) {
    self.enroll.never();
  }
}

/// By the keys alone.
impl PartialEq for SignedBy {
  fn eq(&self, other: &Self) -> bool {
    self.public_key == other.public_key
      && self.post_quantum == other.post_quantum
  }
}

impl Eq for SignedBy {}

impl std::fmt::Debug for SignedBy {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SignedBy")
      .field("public_key", &self.public_key)
      .field("post_quantum", &self.post_quantum)
      .field("enroll", &self.enroll.is_set())
      .finish()
  }
}

/// Whether a signed request enrolls its signing key with the
/// post-quantum key it proved, once it is accepted: set where the key
/// is found ([SignedBy::enroll_when_accepted]), read where the
/// request is accepted ([middleware::accept_signed_request]). Its
/// clones share it, so the [SignedBy] an app's hooks are handed and
/// the [AcceptedSignature] made before them are one request.
#[derive(Clone, Default)]
pub(crate) struct EnrollWhenAccepted(Arc<AtomicU8>);

impl EnrollWhenAccepted {
  const UNSET: u8 = 0;
  const ENROLL: u8 = 1;
  const NEVER: u8 = 2;

  /// Unless the request is one which never enrolls ([Self::never]).
  fn set(&self) {
    let _ = self.0.compare_exchange(
      Self::UNSET,
      Self::ENROLL,
      Ordering::AcqRel,
      Ordering::Acquire,
    );
  }

  /// The request enrolls nothing, whatever marks it before or after.
  fn never(&self) {
    self.0.store(Self::NEVER, Ordering::Release);
  }

  fn is_set(&self) -> bool {
    self.0.load(Ordering::Acquire) == Self::ENROLL
  }
}

/// The signature of a request signed with a signing key, which
/// verified and whose signer authenticated: what
/// [AuthImpl::accept_signed_request] is called with. Every field is
/// the header of the request as it was sent (each has one accepted
/// form), and the signature covers all of them.
///
/// [middleware::accepted_signature] makes it of a request. Two are
/// compared by their fields.
#[derive(Clone)]
pub struct AcceptedSignature {
  /// `X-API-PUBLIC-KEY`: the public key of the signing key.
  pub public_key: String,
  /// The fingerprint of the ML-DSA-65 key the request is signed with
  /// too (`X-API-PQ-PUBLIC-KEY`), `None` for one signed with the
  /// Ed25519 key alone. See [SignedBy::post_quantum].
  pub post_quantum: Option<String>,
  /// `X-API-HOST`: the host of this server the request is signed
  /// for.
  pub host: String,
  /// `X-API-TIMESTAMP`: when the request was signed, unix
  /// milliseconds.
  pub timestamp: i64,
  /// `X-API-NONCE`: new for every request, which makes every
  /// signed request unique.
  pub nonce: String,
  /// `X-API-SIGNATURE`. ⚠️ Not what tells a replay: of the two
  /// signatures of a hybrid one, whoever broke one algorithm makes
  /// that half anew, and so another signature of the same request.
  /// Remember [Self::replay_key].
  pub signature: String,
  /// Whether the request enrolls its signing key once it is
  /// accepted, shared with the [SignedBy] it was made of.
  enroll: EnrollWhenAccepted,
}

impl AcceptedSignature {
  /// The signature of a request by its headers, as
  /// [middleware::accepted_signature] reads them: for an app's tests
  /// of its [AuthImpl::accept_signed_request]. One made here enrolls
  /// no signing key.
  pub fn new(
    public_key: impl Into<String>,
    post_quantum: Option<String>,
    host: impl Into<String>,
    timestamp: i64,
    nonce: impl Into<String>,
    signature: impl Into<String>,
  ) -> AcceptedSignature {
    AcceptedSignature {
      public_key: public_key.into(),
      post_quantum,
      host: host.into(),
      timestamp,
      nonce: nonce.into(),
      signature: signature.into(),
      enroll: EnrollWhenAccepted::default(),
    }
  }

  /// The signature of the request `signed_by` verified for, with the
  /// headers it covers. Carries what [SignedBy::enroll_when_accepted]
  /// marks, also when that happens after.
  pub(crate) fn of(
    signed_by: &SignedBy,
    host: String,
    timestamp: i64,
    nonce: String,
    signature: String,
  ) -> AcceptedSignature {
    AcceptedSignature {
      public_key: signed_by.public_key.clone(),
      post_quantum: signed_by.post_quantum.clone(),
      host,
      timestamp,
      nonce,
      signature,
      enroll: signed_by.enroll.clone(),
    }
  }

  /// What tells this request from every other one the key signed,
  /// and is the same for every copy of it: the public key, timestamp
  /// and nonce, which the signature covers. Remember it to refuse a
  /// replay ([replay::SeenSignatures] does).
  pub fn replay_key(&self) -> String {
    format!("{}\n{}\n{}", self.public_key, self.timestamp, self.nonce)
  }

  /// The public key of the signing key the request enrolls, and the
  /// fingerprint to enroll it with: for a request marked to
  /// ([SignedBy::enroll_when_accepted]) which proved a post-quantum
  /// key.
  pub(crate) fn enrollment(&self) -> Option<(String, String)> {
    if !self.enroll.is_set() {
      return None;
    }
    let fingerprint = self.post_quantum.clone()?;
    Some((self.public_key.clone(), fingerprint))
  }
}

/// By the headers alone.
impl PartialEq for AcceptedSignature {
  fn eq(&self, other: &Self) -> bool {
    self.public_key == other.public_key
      && self.post_quantum == other.post_quantum
      && self.host == other.host
      && self.timestamp == other.timestamp
      && self.nonce == other.nonce
      && self.signature == other.signature
  }
}

impl Eq for AcceptedSignature {}

impl std::fmt::Debug for AcceptedSignature {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("AcceptedSignature")
      .field("public_key", &self.public_key)
      .field("post_quantum", &self.post_quantum)
      .field("host", &self.host)
      .field("timestamp", &self.timestamp)
      .field("nonce", &self.nonce)
      .field("signature", &self.signature)
      .field("enroll", &self.enroll.is_set())
      .finish()
  }
}

/// A login the auth server completed, see [AuthImpl::record_login].
/// Built by the server ([Login::of]); apps read it. Fields may be
/// added.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Login {
  /// The user who logged in.
  pub user_id: String,
  /// Their username at the time (for a user just signed up through
  /// a provider, the one the server made unique).
  pub username: String,
  /// The client ip the login came from (the request's, forwarding
  /// headers honored from the trusted proxies only).
  pub ip: IpAddr,
  /// How the user was authenticated.
  pub kind: LoginKind,
  /// The second factor the login was completed with, for a user
  /// enrolled in one. Never for a workload, nor for a `POST /token`
  /// exchange (which refuses such users); an `ExchangeExternalForJwt`
  /// can be completed with one.
  pub second_factor: Option<SecondFactor>,
  /// When the token the login issued expires, in unix seconds:
  /// the `exp` of the session jwt or exchanged token, computed
  /// with the encode's own arithmetic
  /// ([JwtProvider::expires_at](provider::jwt::JwtProvider::expires_at)).
  /// An app surfacing logins can show how long each granted
  /// credential lives without knowing the flows' ttl rules (a
  /// workload rule's `token_ttl_secs` capped at the app ttl,
  /// everything else the app ttl).
  ///
  /// ⚠️ An external login completed at the provider's callback
  /// without a second factor is recorded at the callback, while its
  /// session jwt is only encoded when the app redeems it
  /// (`ExchangeForJwt`): up to 2 minutes later
  /// (`Session::MAX_COMPLETED_LOGIN_AGE`), or never when it isn't
  /// redeemed. Its `token_expires` is the callback time plus the ttl,
  /// and the jwt, if any, expires up to 2 minutes after it.
  pub token_expires: u64,
}

impl Login {
  /// The login of `user`, issuing a token that expires at
  /// `token_expires` (unix seconds, see the field).
  pub fn of(
    user: &dyn crate::user::AuthUserImpl,
    ip: IpAddr,
    kind: LoginKind,
    second_factor: Option<SecondFactor>,
    token_expires: u64,
  ) -> Login {
    Login {
      user_id: user.id().to_string(),
      username: user.username().to_string(),
      ip,
      kind,
      second_factor,
      token_expires,
    }
  }
}

/// How a login authenticated the user.
///
/// Matched exhaustively on purpose, like
/// [ExchangedLogin](api::token::ExchangedLogin): a new kind of login
/// is meant to be a compile error for an app recording them, not a
/// silently unrecorded login. Its serde form is kept on the session
/// between the two factors of a login, so it stays backwards
/// compatible (a value the server can't read counts as a local
/// login).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginKind {
  /// Username and password (`LoginLocalUser`).
  Local,
  /// Through a login provider: the user logged in at the provider
  /// and came back to its callback (`/external/{slug}/callback`),
  /// or a token of the provider was exchanged (`POST /token`,
  /// `ExchangeExternalForJwt`).
  Provider {
    provider_id: String,
    provider_name: String,
  },
  /// A workload's token exchanged (`POST /token`): verified by a
  /// trusted issuer and matched to one of its rules, whose user
  /// logged in.
  Workload {
    issuer_id: String,
    issuer_name: String,
    rule_id: String,
    rule_name: String,
  },
}

impl From<api::token::ExchangedLogin> for LoginKind {
  fn from(login: api::token::ExchangedLogin) -> LoginKind {
    match login {
      api::token::ExchangedLogin::Provider {
        provider_id,
        provider_name,
      } => LoginKind::Provider {
        provider_id,
        provider_name,
      },
      api::token::ExchangedLogin::Workload {
        issuer_id,
        issuer_name,
        rule_id,
        rule_name,
      } => LoginKind::Workload {
        issuer_id,
        issuer_name,
        rule_id,
        rule_name,
      },
    }
  }
}

/// A change of how a user logs in, made through the auth management
/// api, see [AuthImpl::credentials_changed].
///
/// Matched exhaustively on purpose, like [LoginKind]: a new kind of
/// change is meant to be a compile error for an app which treats
/// them differently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialChange {
  /// `UpdatePassword`: a password set or changed.
  Password,
  /// `ConfirmTotpEnrollment`: TOTP enrolled, or enrolled again (a new
  /// secret and new recovery codes). An error handling it is logged,
  /// not returned: the response carries the recovery codes.
  TotpEnrolled,
  /// `UnenrollTotp`.
  TotpUnenrolled,
  /// `ConfirmPasskeyEnrollment`: a passkey enrolled, or replaced.
  PasskeyEnrolled,
  /// `UnenrollPasskey`.
  PasskeyUnenrolled,
  /// `UnlinkLocalLogin`: the password removed.
  LocalLoginUnlinked,
  /// `UnlinkExternalLogin`: the link to the login provider removed.
  ExternalLoginUnlinked { provider_id: String },
  /// `UpdateExternalSkip2fa`: whether a login through a login
  /// provider skips the user's second factor, as stored (reported
  /// whichever way it was set). Turned off, a provider login alone no
  /// longer logs the user in: end their other sessions, one of which
  /// may come from a provider login without the second factor (a
  /// leaked provider account or ID token). Turned on, the logins get
  /// weaker and no session has to end for it.
  ExternalSkip2faChanged { external_skip_2fa: bool },
}

/// The second factor a login was completed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondFactor {
  Passkey,
  Totp,
  /// A TOTP recovery code.
  TotpRecovery,
}

/// This trait is implemented at the app level
/// to support custom schemas, storage providers, and business logic.
pub trait AuthImpl: Send + Sync + 'static {
  /// Construct the auth implementation for extraction.
  /// Only use this at the top level of a client request.
  fn new() -> Self
  where
    Self: Sized;

  /// Provide a static app name. Used for passkeys, as the TOTP issuer,
  /// and as the user agent for OIDC / Google provider discovery.
  fn app_name(&self) -> &'static str {
    panic!(
      "Must implement 'AuthImpl::app_name' in order for passkey / totp 2fa and OIDC / Google login to work."
    )
  }

  /// Provide the app 'host' config: the origin the app is reached at,
  /// eg. `https://example.com`, without the path the auth router is
  /// nested at ([Self::path]).
  ///
  /// It is also the host requests signed with a signing key are
  /// made for ([Self::signing_keys_enabled]): `example.com` here, or
  /// `example.com:8443` for `https://example.com:8443`
  /// ([middleware::check_signed_request_hosts] at startup tells
  /// whether one can be read from it).
  ///
  /// ⚠️ The default panics. External logins (their callback url and
  /// the redirect after them), signing keys and token exchange need
  /// it: an app using any of them implements it. The `/token`
  /// endpoint compares the `Origin` of a browser request without
  /// fetch metadata with it
  /// ([middleware::is_cross_site_browser_request]), so without it
  /// such a request panics its handler instead of being refused.
  fn host(&self) -> &str {
    panic!(
      "Must implement 'AuthImpl::host' in order for external logins, signing keys, token exchange and other features to work."
    )
  }

  /// More origins the app is reached at, in the form of [Self::host]
  /// (eg. `http://10.0.0.5:9120`, an address inside the network).
  /// None by default.
  ///
  /// Allows more hosts for requests signed with a signing key
  /// ([Self::signing_keys_enabled]): a signature is made for the
  /// host the client sends the request to, and is only accepted when
  /// that is [Self::host] or one of these. So every address clients
  /// sign requests for has to be here.
  ///
  /// The host is all that tells this server from another to a signed
  /// request: list origins which are this server's alone. Never the
  /// address of another server (a request signed for it would be
  /// accepted here too), and mind names several deployments share
  /// (one service name in two networks).
  ///
  /// The hosts are not secret: a request signed for another host is
  /// told so, which tells whoever asks whether a host is one of
  /// these.
  fn extra_hosts(&self) -> &[String] {
    &[]
  }

  /// This should be the path to where the auth server is nested on 'host'.
  /// Default is "/auth".
  fn path(&self) -> &str {
    "/auth"
  }

  /// Disable new user registration (all providers).
  fn registration_disabled(&self) -> bool {
    false
  }

  /// Disable new user registration for local (username/password) signups only.
  /// Defaults to [Self::registration_disabled].
  fn local_registration_disabled(&self) -> bool {
    self.registration_disabled()
  }

  /// Disable new user registration with the given external login provider.
  /// Defaults to [Self::registration_disabled], or the providers own
  /// `registration_disabled` setting.
  fn external_registration_disabled(
    &self,
    provider: &ExternalLoginProvider,
  ) -> bool {
    self.registration_disabled() || provider.registration_disabled
  }

  /// Validate the CIDR whitelist entries of an api key or signing
  /// key, once [validations::normalize_cidr_whitelist] trimmed them
  /// and dropped the empty and repeated ones. The whitelists an app
  /// normalizes with it itself (a user's) are validated with this
  /// too.
  fn validate_cidr_whitelist(
    &self,
    cidr_whitelist: &[String],
  ) -> mogh_error::Result<()> {
    validate_cidr_whitelist(cidr_whitelist)
      .status_code(StatusCode::BAD_REQUEST)
  }

  /// Provide usernames to lock credential updates for,
  /// such as demo users. A locked user changes nothing of how it logs
  /// in through the management api (password, username, second
  /// factors, linked logins, `external_skip_2fa`) and creates no api
  /// keys or signing keys, which would outlive the lock. It still
  /// deletes its keys.
  fn locked_usernames(&self) -> &'static [String] {
    &[]
  }

  /// If the locked usernames includes '__ALL__',
  /// this will always error.
  fn check_username_locked(
    &self,
    username: &str,
  ) -> mogh_error::Result<()> {
    if self
      .locked_usernames()
      .iter()
      .any(|locked| locked == username || locked == "__ALL__")
    {
      Err(
        anyhow!("Login credentials are locked for this user")
          .status_code(StatusCode::UNAUTHORIZED),
      )
    } else {
      Ok(())
    }
  }

  /// Whether no user exists yet. While none does, a sign up (local,
  /// or through a login provider) is let through even when
  /// registration is disabled, so the first user can always sign up.
  /// If not implemented, this always evaluates to false and does not
  /// change any behavior.
  ///
  /// ⚠️ It is a pre-check, made before the user is stored: sign ups
  /// sent at the same time all see no user, and are all let through
  /// as the first user. The app has to decide "first user" again,
  /// atomically, when it stores the user (in the insert's
  /// transaction, or under a lock), and refuse a sign up which turns
  /// out not to be the first while the matching registration is
  /// disabled, see [Self::sign_up_local_user] and
  /// [Self::sign_up_external_user].
  fn no_users_exist(&self) -> DynFuture<mogh_error::Result<bool>> {
    Box::pin(async { Ok(false) })
  }

  /// Get's the user using the user id, returning UNAUTHORIZED if none exists.
  fn get_user(
    &self,
    user_id: String,
  ) -> DynFuture<mogh_error::Result<BoxAuthUser>>;

  /// Handle incoming request authentication in middleware.
  /// Can attach a client struct as request extension here.
  ///
  /// `ip` is the client request ip, which must be checked against
  /// the api key's [AuthApiKeyImpl::cidr_whitelist][api_key::AuthApiKeyImpl::cidr_whitelist]
  /// and the user's [AuthUserImpl::cidr_whitelist][user::AuthUserImpl::cidr_whitelist].
  /// [Self::get_user_id_from_request_authentication] handles the api key
  /// whitelist, and [middleware::get_user_from_request_authentication]
  /// additionally handles the user whitelist. See also
  /// [middleware::check_api_key_cidr_whitelist] and
  /// [middleware::check_user_cidr_whitelist] for custom implementations.
  ///
  /// A signed request of a user who is not enabled, let through when
  /// `require_user_enabled` is `false`, must not enroll its signing
  /// key: an implementation which loads the user itself calls
  /// [SignedBy::enroll_nothing] for it.
  /// [middleware::get_user_from_request_authentication] does.
  ///
  /// An error refuses the request and counts as a failed attempt
  /// against [Self::general_rate_limiter], unless it is marked with
  /// [uncounted][mogh_error::Error::uncounted] (server errors, 5xx, are
  /// never counted). Mark the refusals which are not guesses: a
  /// session the app ended (eg. after a log out everywhere), the
  /// token of a workload user which is out of sync with its rule. The
  /// credentials are authentic then, and every tab or device of the
  /// user still sending them (often behind one ip) would otherwise
  /// lock that ip out. An authentic token which only expired is
  /// refused uncounted already ([middleware::get_jwt_user_id]), and
  /// so is a disabled or expired api key (before its secret is
  /// verified, [middleware::verify_api_key]) or signing key (its
  /// signature verified, [middleware::verify_signing_key]).
  ///
  /// [middleware::authenticate_request] attaches
  /// [middleware::AuthenticatedAt] to the request this returns (when
  /// the user logged in, for a session token), which the app's
  /// handlers take to require a recent login for some of its
  /// requests ([middleware::require_recent_login]).
  fn handle_request_authentication(
    &self,
    auth: RequestAuthentication,
    ip: IpAddr,
    require_user_enabled: bool,
    req: Request,
  ) -> DynFuture<mogh_error::Result<Request>>;

  /// Authenticates the request credentials and returns the user id.
  ///
  /// - [RequestAuthentication::Jwt]: validated with
  ///   [middleware::get_jwt_user_id].
  /// - [RequestAuthentication::ApiKey]: secret verified and mapped
  ///   with [Self::get_api_key].
  /// - [RequestAuthentication::PublicKey]: mapped with
  ///   [Self::get_signing_key].
  ///
  /// For api keys and signing keys, the request `ip` is checked
  /// against the key's
  /// [AuthApiKeyImpl::cidr_whitelist][api_key::AuthApiKeyImpl::cidr_whitelist].
  ///
  /// DANGER ⚠️ The user's own
  /// [AuthUserImpl::cidr_whitelist][user::AuthUserImpl::cidr_whitelist]
  /// is not checked here, as the user is not loaded.
  /// Use [middleware::get_user_from_request_authentication] or
  /// [middleware::check_user_cidr_whitelist] after loading the user.
  /// The first also keeps the signed request of a user who is not
  /// enabled from enrolling its signing key, for which an app loading
  /// the user itself calls [SignedBy::enroll_nothing].
  ///
  /// The auth management api authenticates its requests with this,
  /// and counts an error as a failed attempt against
  /// [Self::general_rate_limiter]: an app overriding it marks the
  /// refusals which are not guesses (an ended session, an out of
  /// sync workload user) with
  /// [uncounted][mogh_error::Error::uncounted], as for
  /// [Self::handle_request_authentication].
  ///
  /// The default is [middleware::get_jwt_user_id] for a jwt and
  /// [middleware::get_key_user_id] for the keys: an override which
  /// checks more of one kind (eg. the sessions the app ended, for a
  /// jwt) calls the other's helper.
  fn get_user_id_from_request_authentication(
    &self,
    auth: RequestAuthentication,
    ip: IpAddr,
  ) -> DynFuture<mogh_error::Result<String>> {
    match auth {
      RequestAuthentication::Jwt(jwt) => {
        let user_id = middleware::get_jwt_user_id(self, &jwt);
        Box::pin(async move { user_id })
      }
      auth => middleware::get_key_user_id(self, auth, ip),
    }
  }

  // =========
  // = STATE =
  // =========

  /// Get the jwt provider, which issues and verifies the app tokens.
  ///
  /// ⚠️ Build it from a random secret of at least
  /// [MIN_SECRET_BYTES][provider::jwt::MIN_SECRET_BYTES] (32) bytes,
  /// shared by all instances of the app, see [JwtProvider::try_new].
  /// Anyone who knows or guesses the secret can issue tokens for any
  /// user. With an empty secret no token is issued or accepted.
  ///
  /// Build it with [JwtProvider::try_new] at startup, and fail to
  /// start on its error: built lazily on the first request which
  /// needs it, a refused secret only shows up once the app serves,
  /// and [JwtProvider::new] only warns about a short one.
  fn jwt_provider(&self) -> &JwtProvider;

  /// Get the webauthn passkey provider
  fn passkey_provider(&self) -> Option<&PasskeyProvider> {
    None
  }

  /// The rate limiter for failed authentication by client ip.
  ///
  /// ⚠️ **The default is a DISABLED limiter: nothing is rate limited
  /// by ip unless the app implements this**, eg. with
  /// `RateLimiter::new(false, 10, Duration::from_secs(60))` kept in a
  /// static. A warning is logged once when the default is used. Only
  /// failed TOTP and recovery codes are capped per user all the same
  /// ([MAX_SECOND_FACTOR_FAILURES][api::login::totp::MAX_SECOND_FACTOR_FAILURES]).
  ///
  /// It counts the failures of:
  /// - credentials presented to [middleware::authenticate_request] and
  ///   the auth management API: invalid tokens, api keys and secrets
  ///   (each wrong secret of an existing key costs a bcrypt), and the
  ///   signatures of requests signed with a signing key (each costs
  ///   reading the body and verifying a signature);
  /// - the second factor of logins (TOTP codes, recovery codes,
  ///   passkeys), and local logins unless
  ///   [Self::local_login_rate_limiter] is implemented;
  /// - external logins, and token exchanges (`POST /token`,
  ///   `ExchangeExternalForJwt`).
  ///
  /// Requests without any credentials are not counted, nor are
  /// refusals which are not guesses: an authentic token which only
  /// expired, an api key which is disabled or expired (whatever its
  /// secret), a signing key which is (its signature verified), an
  /// `Authorization` header of another scheme than `Bearer` sent
  /// without an api key or a signature (beside them it is passed
  /// over), server errors, and what the app marks
  /// [uncounted][mogh_error::Error::uncounted] (see
  /// [Self::handle_request_authentication]). Clients are
  /// counted by ip, IPv6 clients per /64 by default (see
  /// `RateLimiter::builder`). The login steps checking a secret which
  /// can be guessed (passwords, TOTP and recovery codes, passkeys)
  /// count strictly, a burst of concurrent attempts can't go past the
  /// limit either. Request authentication counts best effort:
  /// concurrent requests from one client are all checked before their
  /// failures count.
  ///
  /// Note that hosted CI runners share their ips between many
  /// customers, so with workload identity a strict limit lets one
  /// failing job (or somebody else on the same runners) get your other
  /// jobs limited. Keep it generous if workloads come from shared ips.
  fn general_rate_limiter(&self) -> &RateLimiter {
    static DISABLED_RATE_LIMITER: LazyLock<Arc<RateLimiter>> =
      LazyLock::new(|| {
        tracing::warn!(
          "AuthImpl::general_rate_limiter is not implemented: failed authentication (passwords, api keys, tokens) is not rate limited by client ip, 2fa codes are only capped per user"
        );
        RateLimiter::new(true, 0, Default::default())
      });
    &DISABLED_RATE_LIMITER
  }

  /// The rate limiter for failed token exchanges at `POST /token`
  /// (RFC 8693, workload identity included) and
  /// [exchange_token][api::token::exchange_token]. Defaults to
  /// [Self::general_rate_limiter], so a client failing exchanges
  /// uses up the same budget as its logins and api requests.
  ///
  /// Give it a limiter of its own (eg. the same settings in another
  /// static) to keep the two apart: hosted CI runners share their
  /// ips, and with the shared budget a job failing exchanges
  /// repeatedly gets the users and jobs behind that ip refused
  /// their logins and api requests as well.
  ///
  /// A request a web browser sent from a page of another site is
  /// refused before anything counts
  /// ([check_not_cross_site][api::token::check_not_cross_site]):
  /// any site could otherwise use up the budget of its visitors' ip.
  fn token_exchange_rate_limiter(&self) -> &RateLimiter {
    self.general_rate_limiter()
  }

  /// Requests of the auth management API which change how a user (or
  /// anyone, for the admin requests) can log in are only accepted with
  /// a token of a login at most this many seconds ago: passwords,
  /// usernames, 2fa, linked logins, new api keys and signing keys,
  /// login providers, trusted issuers. A token which leaked is then not enough to take
  /// over the account for good. `0` disables the check for sessions.
  /// Default: 15 minutes.
  ///
  /// - Older tokens get `403 Forbidden`, with a message starting with
  ///   [REAUTHENTICATION_REQUIRED][mogh_auth_client::api::manage::REAUTHENTICATION_REQUIRED].
  ///   The user has to log in again, which includes their second factor.
  /// - Api keys and signing keys have no login to be recent: they get
  ///   the same `403` for these requests whatever the window, `0`
  ///   included. Except the requests which manage resources rather
  ///   than the caller's account (login providers, trusted issuers,
  ///   whose handlers require an admin), which an admin's key may
  ///   make.
  /// - The time is the `iat` of a token of [Self::jwt_provider], with
  ///   the clock skew its validation tolerates. A token issued by token
  ///   exchange (`/token`, `ExchangeExternalForJwt` without a second
  ///   factor) carries when the provider authenticated the user instead:
  ///   the provider token's `auth_time`, else its `iat`. A provider token
  ///   can be exchanged again until it expires, so an old one must not
  ///   count as a fresh login. Exchange a freshly issued provider token
  ///   (or complete a second factor) for these requests.
  ///   A fresh token is not a fresh login though: identity providers
  ///   with single sign-on sessions issue new tokens silently, which
  ///   keep the original `auth_time`. ⚠️ Only when they carry it: a
  ///   token without `auth_time` (which OIDC only requires when it is
  ///   requested, eg. with `max_age`) counts from its `iat`, so a
  ///   silently issued or refreshed one counts as a fresh login. To get a recent login
  ///   through token exchange, the client must make the provider
  ///   authenticate the user again (eg. OIDC `prompt=login` or
  ///   `max_age=0` on the authorization request).
  /// - Other tokens which [Self::get_user_id_from_request_authentication]
  ///   accepts have no known login and count as api keys: they are
  ///   refused the account requests whatever the window, and may make
  ///   only the resource requests.
  /// - The app's own api can hold its requests which mint or widen
  ///   lasting access (users with admin rights, keys for other users,
  ///   a wider cidr whitelist) to the same window, for sessions:
  ///   [middleware::require_recent_login] with the request's
  ///   [middleware::AuthenticatedAt]. Api keys and signing keys pass
  ///   it, they are the automation credentials.
  /// - ⚠️ A browser login through an external provider (OIDC,
  ///   Google, GitHub: `/external/{slug}/login`) counts as a fresh
  ///   login at its callback, also when the provider answered from
  ///   its single sign-on session without asking the user for
  ///   anything. The server sends no `prompt=login` / `max_age` and
  ///   reads no `auth_time` of the ID token there: the login is when
  ///   the callback completed it. So for a provider user who logs in
  ///   without a second factor in the app (the default
  ///   [external_skip_2fa][user::AuthUserImpl::external_skip_2fa], or
  ///   none enrolled), the window is only as strong as the provider's
  ///   session: whoever can make their browser log in again (script
  ///   on the app's origin, a browser left unlocked) gets a recent
  ///   login without their credentials, and with it the requests the
  ///   window guards. A second factor in the app
  ///   (`external_skip_2fa` off, with one enrolled) is asked at every
  ///   such login, and closes it; so does a provider configured to
  ///   authenticate the user at every login (a short or no SSO
  ///   session for the app's client). Token exchange is different:
  ///   it counts from the provider token's `auth_time`, see above.
  fn reauthentication_window_secs(&self) -> u64 {
    15 * 60
  }

  /// Where the browser is sent when an external login fails, usually
  /// the login page of the app: `https://example.com/login`.
  ///
  /// External logins are browser navigations, not api calls. With the
  /// default (`None`) a failure (registration disabled, not in an allowed
  /// group, denied at the provider, ...) answers with the JSON error,
  /// which leaves the user on a blank page showing it. With this set
  /// they are redirected here instead, with the reason in the
  /// `login_error` query parameter for the login page to show (the
  /// `mogh_ui` login does). Failed links go to [Self::post_link_redirect]
  /// with `link_error`.
  ///
  /// Server errors are logged and only reported as such.
  fn external_login_error_redirect(&self) -> Option<&str> {
    None
  }

  /// Where to default redirect after linking an external login method.
  fn post_link_redirect(&self) -> &str {
    panic!(
      "Must implement 'AuthImpl::post_link_redirect' in order for linking to work. This is usually the application profile or settings page."
    )
  }

  /// Limits how many external logins (and links) each client ip can
  /// start, and how many login sessions each user can begin through
  /// the management api (`BeginExternalLoginLink`,
  /// `BeginPasskeyEnrollment`, `BeginTotpEnrollment`), see
  /// [login_start]. Starting a login needs no credentials and holds a
  /// login session until the provider's callback, so without it a
  /// flood of starts pushes the logins of other users (at the
  /// provider, or waiting for their second factor) out of a bounded
  /// session store.
  ///
  /// On by default: [LoginStartLimiter::default][login_start::LoginStartLimiter::default],
  /// 30 starts per client and 10 sessions per user at once, refilled
  /// over a minute. Keep one in a static to change them, eg.
  /// `LoginStartLimiter::new(limit, 10, window)`, or
  /// `LoginStartLimiter::disabled()`. Keep the client limit well below
  /// what the session store holds.
  fn login_start_limiter(&self) -> &login_start::LoginStartLimiter {
    static DEFAULT: LazyLock<login_start::LoginStartLimiter> =
      LazyLock::new(Default::default);
    &DEFAULT
  }

  /// A user logged in: they are authenticated, the hooks the login
  /// needed have run (`sign_up_local_user` / `sign_up_external_user`,
  /// `sync_external_user`, `get_or_create_workload_user`), and their
  /// session or token is issued right after. For the app's own audit
  /// trail; the server logs every login itself, so the default does
  /// nothing.
  ///
  /// Called once per login, at the step which grants it: a local
  /// sign up or login when the password is verified, or once its
  /// second factor is complete; an external sign up or login at the
  /// provider's callback (redeeming the jwt on the same session
  /// afterwards is not another login), or once its second factor is
  /// complete; a token exchange, a user's (`POST /token` or
  /// `ExchangeExternalForJwt`, the latter possibly after a second
  /// factor) or a workload's, when the token is issued. A callback
  /// login's jwt is issued when the app redeems it, up to 2 minutes
  /// after the record, or never when it isn't redeemed (see
  /// [Login::token_expires]).
  ///
  /// An error fails the login. By then a one-time credential may
  /// have been consumed (the TOTP step, a recovery code), so an app
  /// whose recording can fail should log and continue rather than
  /// refuse; and the rare failure after the hook (the session
  /// store, encoding the token) leaves a recorded login the user
  /// did not get.
  fn record_login(
    &self,
    _login: Login,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async { Ok(()) })
  }

  /// A user changed how they log in through the auth management api
  /// ([CredentialChange] says how), and the change is stored. Called
  /// once `UpdatePassword`, `ConfirmTotpEnrollment`, `UnenrollTotp`,
  /// `ConfirmPasskeyEnrollment`, `UnenrollPasskey`, `UnlinkLocalLogin`,
  /// `UnlinkExternalLogin` or `UpdateExternalSkip2fa` succeeded (the
  /// last one turned either way: end the sessions when it is turned
  /// off, see [CredentialChange::ExternalSkip2faChanged]). Not by the
  /// logins, which store credentials too (a passkey login stores the
  /// passkey's new signature counter,
  /// [Self::update_user_passkey_counter]).
  ///
  /// This is where an app ends the user's other sessions. A user who
  /// changes the password, or enrolls a second factor, because a token
  /// of theirs leaked expects that token to stop working, not to keep
  /// using the app until it expires. `kept_jwt` is the session token
  /// of the request which made the change, which should stay valid:
  /// the user isn't logged out of the page showing their new recovery
  /// codes. These requests need a recent login, so there is one (api
  /// keys are refused them). Eg. store a cutoff time with the user,
  /// and refuse the tokens issued before it (their `iat`) in
  /// [Self::get_user_id_from_request_authentication], except the kept
  /// one (stored as a hash). Refuse them
  /// [uncounted][mogh_error::Error::uncounted]: they are no guesses.
  /// Tokens carry whole seconds, so a cutoff is a choice about the
  /// second of the change: the change's second keeps the tokens issued
  /// in it (a login right after the change works, one right before it
  /// survives too), the next second ends them (a login right after
  /// the change is refused until that second). Each token is unique
  /// (a random `jti`), so the kept one keeps no other login of its
  /// second.
  ///
  /// The default does nothing, sessions end when their tokens
  /// expire. An error fails the request, after the change was stored
  /// (the client sees it, and can make the change again). Except for
  /// `ConfirmTotpEnrollment`: its response carries the new recovery
  /// codes, shown only this once, and failing it would leave the user
  /// enrolled without them. Its error is logged (the user's other
  /// sessions may then still be valid), and the codes are returned.
  fn credentials_changed(
    &self,
    _user_id: String,
    _change: CredentialChange,
    _kept_jwt: Option<String>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async { Ok(()) })
  }

  // ==============
  // = LOCAL AUTH =
  // ==============

  /// Whether local auth is enabled.
  fn local_auth_enabled(&self) -> bool {
    true
  }

  /// Set the password hash bcrypt cost.
  fn local_auth_bcrypt_cost(&self) -> u32 {
    10
  }

  /// Local login method can have it's own rate limiter
  /// for 1 to 1 user feedback on remaining attempts.
  /// By default uses the general rate limiter, which is
  /// ⚠️ disabled unless the app implements
  /// [Self::general_rate_limiter]: then passwords can be guessed
  /// without limit.
  fn local_login_rate_limiter(&self) -> &RateLimiter {
    self.general_rate_limiter()
  }

  /// Validate usernames: of new users and renames, and of every
  /// local login (a name this refuses is answered `400`, whoever has
  /// it). For a rule which only new names follow, see
  /// [Self::validate_new_username].
  fn validate_username(
    &self,
    username: &str,
  ) -> mogh_error::Result<()> {
    validate_username(username).status_code(StatusCode::BAD_REQUEST)
  }

  /// Validate a username a user takes, after [Self::validate_username]:
  /// the name of a local sign up, the names an external sign up tries
  /// (those with a random suffix included), and the new name of
  /// `UpdateUsername`. Not at login: a user whose name this refuses
  /// (eg. one reserved after they took it) keeps logging in with it.
  /// The default accepts every name.
  ///
  /// For names the app keeps for itself (eg. Komodo's `System`,
  /// `Procedure` and `Action`, which its own operations act as), or a
  /// stricter rule for new names only. Refuse with `400` (eg.
  /// `Username is reserved`): a local sign up or rename gets the
  /// error, an external sign up moves on to its next name, and to a
  /// generated one (a refused generated name fails it, `500`). Apps
  /// which name users themselves (an admin creating a user) call it
  /// there too.
  fn validate_new_username(
    &self,
    _username: &str,
  ) -> mogh_error::Result<()> {
    Ok(())
  }

  /// Validate passwords.
  fn validate_password(
    &self,
    password: &str,
  ) -> mogh_error::Result<()> {
    validate_password(password).status_code(StatusCode::BAD_REQUEST)
  }

  /// Returns created user id, or error.
  /// The username and password have already been validated.
  ///
  /// `no_users_exist` is what [Self::no_users_exist] said before:
  /// `true` let the sign up through even if
  /// [Self::local_registration_disabled]. Sign ups sent at the same
  /// time can all get `true`, so decide whether this is the first user
  /// again as the user is stored, atomically (the same transaction, or
  /// a lock). One which isn't the first while local registration is
  /// disabled must be refused (eg. `403 User registration is
  /// disabled`), not created: nobody could register it. Never give a
  /// user the first user's privileges (eg. admin) on `no_users_exist`
  /// alone.
  fn sign_up_local_user(
    &self,
    _username: String,
    _hashed_password: String,
    _no_users_exist: bool,
  ) -> DynFuture<mogh_error::Result<String>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::sign_up_local_user' in order for local login to work."
        )
        .into(),
      )
    })
  }

  /// Finds user using the username, returning UNAUTHORIZED if none exists.
  fn find_user_with_username(
    &self,
    _username: String,
  ) -> DynFuture<mogh_error::Result<Option<BoxAuthUser>>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::find_user_with_username' in order for local login to work."
        )
        .into(),
      )
    })
  }

  fn update_user_username(
    &self,
    _user_id: String,
    _username: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::update_user_username'.")
          .into(),
      )
    })
  }

  fn update_user_password(
    &self,
    _user_id: String,
    _hashed_password: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::update_user_password'.")
          .into(),
      )
    })
  }

  // ==================
  // = EXTERNAL LOGIN =
  // ==================

  /// The external login providers from static app
  /// configuration (file / env). These are read only in the API,
  /// and take precedence over stored providers with the same id.
  ///
  /// A provider using the reserved id of its kind (`oidc`, `github`, `google`,
  /// see [ExternalLoginKind::reserved_id][mogh_auth_client::config::ExternalLoginKind::reserved_id])
  /// keeps the original callback path, eg. `/oidc/callback`, so
  /// redirect URIs already registered at the provider keep working.
  fn static_external_providers(&self) -> Vec<ExternalLoginProvider> {
    Vec::new()
  }

  /// List the external login providers stored by the app (eg. in the database).
  /// These are managed over the API by admins ([AuthUserImpl::is_admin][crate::user::AuthUserImpl::is_admin]).
  ///
  /// The provider configurations include the client secret,
  /// which should be encrypted at rest.
  ///
  /// Note. This is called by the unauthenticated `GetLoginOptions`,
  /// and [Self::get_external_provider] on every external login,
  /// so apps should serve them from a cache rather than hit the
  /// database every time. `mogh_cache::LoadCache` is made for this:
  /// concurrent misses share one load, writes invalidate it, and the
  /// value (client secrets included) is dropped at expiry.
  fn list_external_providers(
    &self,
  ) -> DynFuture<mogh_error::Result<Vec<ExternalLoginProvider>>> {
    Box::pin(async { Ok(Vec::new()) })
  }

  /// Get a stored external login provider by id.
  /// Defaults to searching [Self::list_external_providers].
  fn get_external_provider(
    &self,
    id: String,
  ) -> DynFuture<mogh_error::Result<Option<ExternalLoginProvider>>>
  {
    let providers = self.list_external_providers();
    Box::pin(async move {
      let provider = providers
        .await?
        .into_iter()
        .find(|provider| provider.id == id);
      Ok(provider)
    })
  }

  /// Store a new external login provider.
  /// The id is generated by the auth server, and must be stored as is.
  fn create_external_provider(
    &self,
    _provider: ExternalLoginProvider,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::create_external_provider'."
        )
        .into(),
      )
    })
  }

  /// Replace the stored external login provider with the same id.
  fn update_external_provider(
    &self,
    _provider: ExternalLoginProvider,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::update_external_provider'."
        )
        .into(),
      )
    })
  }

  /// Delete the stored external login provider.
  ///
  /// This should also remove the links to the provider from all users.
  /// Users who only have this login can then no longer log in.
  fn delete_external_provider(
    &self,
    _id: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::delete_external_provider'."
        )
        .into(),
      )
    })
  }

  /// Find the user linked to the external user id **at this provider**.
  ///
  /// ⚠️ External user ids are only unique per provider. The lookup must
  /// match both `provider_id` and `external_id`, otherwise another
  /// provider can issue the same id and log in as the user.
  fn find_user_with_external_login(
    &self,
    _provider_id: String,
    _external_id: String,
  ) -> DynFuture<mogh_error::Result<Option<BoxAuthUser>>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::find_user_with_external_login'."
        )
        .into(),
      )
    })
  }

  /// Returns created user id, or error.
  ///
  /// The user should be stored with `info.provider_id` and
  /// `info.external_id` so it can be found by
  /// [AuthImpl::find_user_with_external_login].
  /// `info.groups` / `info.admin` are available to create the
  /// user with the correct access, or to reject the signup.
  /// [AuthImpl::sync_external_user] is also called directly after signup.
  ///
  /// `no_users_exist` is what [Self::no_users_exist] said before:
  /// `true` let the sign up through even if
  /// [Self::external_registration_disabled] for the provider. As for
  /// [Self::sign_up_local_user], decide whether this is the first user
  /// again as the user is stored, atomically, and refuse one which
  /// isn't the first while registration is disabled for the
  /// provider.
  fn sign_up_external_user(
    &self,
    _username: String,
    _info: ExternalLoginInfo,
    _no_users_exist: bool,
  ) -> DynFuture<mogh_error::Result<String>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::sign_up_external_user'.")
          .into(),
      )
    })
  }

  /// Called on every successful external authentication of a user:
  /// login, directly after signup, directly after linking,
  /// and token exchange (`POST /token`, RFC 8693).
  /// Use this to sync the users groups (`info.groups`) and
  /// admin status (`info.admin`) from the provider.
  /// Both are `None` when no information is available,
  /// in which case the user should be left as is.
  ///
  /// Runs before the session is authenticated,
  /// returning an error fails the login.
  ///
  /// Note. Changes at the provider only apply on the users next external login.
  fn sync_external_user(
    &self,
    _user_id: String,
    _info: ExternalLoginInfo,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async { Ok(()) })
  }

  /// Link `info.provider_id` / `info.external_id` to the existing user.
  fn link_external_login(
    &self,
    _user_id: String,
    _info: ExternalLoginInfo,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::link_external_login'.")
          .into(),
      )
    })
  }

  /// Remove the users link to the provider.
  fn unlink_external_login(
    &self,
    _user_id: String,
    _provider_id: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::unlink_external_login'.")
          .into(),
      )
    })
  }

  // =====================
  // = WORKLOAD IDENTITY =
  // =====================

  /// The token issuers trusted for workload identity from static app
  /// configuration (file / env). These are read only in the API,
  /// and take precedence over stored issuers with the same id.
  ///
  /// A change to them applies to new exchanges once the app returns
  /// it: the rules match tokens as configured, and a rule's groups /
  /// admin reach its user at its next exchange. Tokens already issued
  /// keep what the user had until then, and nothing disables or
  /// removes the users of rules which were disabled or removed. Call
  /// [sync_all_workload_users][provider::workload::sync_all_workload_users]
  /// when the app starts, which applies the configured rules to their
  /// users with [Self::sync_workload_users], and removes the users of
  /// issuers which are no longer configured with
  /// [Self::remove_workload_users_except].
  ///
  /// ⚠️ A TokenReview issuer with a `url` carries its reviewer
  /// credential (`TokenReviewConfig::token`): a secret, best read
  /// from a secret file rather than written in the configuration.
  fn static_trusted_issuers(&self) -> Vec<TrustedIssuer> {
    Vec::new()
  }

  /// List the trusted issuers stored by the app (eg. in the database).
  /// These are managed over the API by admins ([AuthUserImpl::is_admin][crate::user::AuthUserImpl::is_admin]).
  ///
  /// ⚠️ A [TokenReview](mogh_auth_client::config::TrustedIssuerKeys::TokenReview)
  /// issuer reviewing at a `url` includes the reviewer credential
  /// (`TokenReviewConfig::token`): a long lived bearer credential of
  /// a service account bound to the `system:auth-delegator` cluster
  /// role, which should be encrypted at rest like a login provider's
  /// client secret. The management api never shows it (redacted on
  /// every read), and an update carrying it empty or redacted keeps
  /// the stored one (unless the url changed). Everything else of an
  /// issuer is not secret.
  ///
  /// Note. This is called on every token exchange (`POST /token`),
  /// which is unauthenticated, so apps should serve
  /// them from a cache rather than hit the database every time.
  /// `mogh_cache::LoadCache` is made for this: concurrent misses share
  /// one load, writes invalidate it, and the value is dropped at
  /// expiry.
  fn list_trusted_issuers(
    &self,
  ) -> DynFuture<mogh_error::Result<Vec<TrustedIssuer>>> {
    Box::pin(async { Ok(Vec::new()) })
  }

  /// The Kubernetes cluster the app itself runs in, for `in_cluster`
  /// token reviews: the standard pod environment
  /// ([InClusterEnv::detect]) by default. Tests, and apps whose
  /// service account is mounted somewhere else, override it.
  fn in_cluster_env(&self) -> Option<InClusterEnv> {
    InClusterEnv::detect()
  }

  /// Whether the app reviews the tokens of
  /// [TokenReview](mogh_auth_client::config::TrustedIssuerKeys::TokenReview)
  /// issuers through review devices of its own (an agent running in
  /// the cluster, named by the issuer's `device`), in its
  /// [Self::review_workload_token] override.
  ///
  /// `false` (the default): the management api refuses (`400`) an
  /// issuer naming a `device`, which [default_review_workload_token]
  /// could only refuse at every exchange. An app returning `true`
  /// handles the issuers naming a `device` in its override.
  fn reviews_through_devices(&self) -> bool {
    false
  }

  /// Reviews the token of a
  /// [TokenReview](mogh_auth_client::config::TrustedIssuerKeys::TokenReview)
  /// issuer:
  /// asks the cluster which issued it whether it is valid for one of
  /// the issuer's audiences. The exchange treats a client error
  /// (4xx) as the token's rejection, and anything else as the issuer
  /// being unavailable (503).
  ///
  /// The exchange is unauthenticated, so it spares the cluster: a
  /// token failing the claim checks which need no key (expiry, not
  /// before, audiences, `max_token_age_secs`) is refused without a
  /// review, and they are checked again after it. After a review
  /// failed with anything but a client error, the issuer is
  /// unavailable for 30 seconds without calling this again, and at
  /// most 16 reviews of an issuer run at once (one more is
  /// unavailable right away). An override is covered the same way, and
  /// logs its own failures: the requests refused meanwhile log nothing.
  ///
  /// The default ([default_review_workload_token]) posts a
  /// TokenReview to the source's `url` with the stored reviewer
  /// credential, or to the cluster [AuthImpl::in_cluster_env]
  /// resolves, and refuses an issuer naming a `device`: reviewing
  /// through a channel of the app's own is the app's to implement,
  /// and the management api only stores such an issuer for an app
  /// which [Self::reviews_through_devices]. An override handles its
  /// devices and delegates the rest back to
  /// [default_review_workload_token].
  fn review_workload_token(
    &self,
    issuer: TrustedIssuer,
    token: String,
  ) -> DynFuture<mogh_error::Result<ReviewedToken>> {
    default_review_workload_token(self, issuer, token)
  }

  /// Store a new trusted issuer. The ids of the issuer and its
  /// rules are generated by the auth server, and must be stored as is.
  /// They are new, so its rules have no users yet.
  ///
  /// ⚠️ A TokenReview issuer's reviewer credential
  /// (`TokenReviewConfig::token`) is a secret: encrypt it at rest, see
  /// [Self::list_trusted_issuers]. The issuer was checked: no other
  /// enabled issuer shares the url of an enabled TokenReview issuer.
  fn create_trusted_issuer(
    &self,
    _issuer: TrustedIssuer,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::create_trusted_issuer'.")
          .into(),
      )
    })
  }

  /// Replace the stored trusted issuer with the same id.
  ///
  /// ⚠️ It carries the reviewer credential to store for a TokenReview
  /// issuer reviewing at a `url` (the one entered, or the stored one
  /// when the update left it empty or redacted), and none for the
  /// other sources: encrypt it at rest, see
  /// [Self::list_trusted_issuers].
  ///
  /// Once it is stored, the server calls [Self::sync_workload_users]
  /// with its rules, which applies them to their users (and removes
  /// the users of the rules which were removed). Exchanges of the
  /// issuer's rules wait for both, within one instance of the app.
  /// Both run in a task of the server's own, which the request awaits:
  /// a request dropped in between (the admin's client gone) still
  /// completes the sync. The task runs in the request's
  /// [request_context], an app's own task-locals don't reach it.
  ///
  /// ⚠️ Narrowed `claims` of a rule only stop new exchanges, see
  /// [Self::sync_workload_users].
  fn update_trusted_issuer(
    &self,
    _issuer: TrustedIssuer,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::update_trusted_issuer'.")
          .into(),
      )
    })
  }

  /// Bring the users of the rules of the trusted issuer `issuer_id`
  /// ([Self::get_or_create_workload_user]) in line with the rules,
  /// right away rather than at their next exchange. Tokens carry the
  /// user id only, so this is what reaches the tokens already issued.
  ///
  /// `rules` has every rule of the issuer
  /// ([WorkloadAccess::of_issuer][provider::workload::WorkloadAccess::of_issuer]):
  /// - Remove the users of the issuer's rules which aren't in `rules`
  ///   (users of `issuer_id` with another rule id). Their tokens stop
  ///   working.
  /// - Apply each rule's `groups`, `admin` and `enabled` to its user,
  ///   if it has one. `enabled` is `false` while the rule or the
  ///   issuer is disabled: the tokens of the user are then refused on
  ///   their next request by the app's disabled user check
  ///   (`require_user_enabled` of [Self::handle_request_authentication]),
  ///   and it gets no new ones. Enabled again, the same user works
  ///   again.
  /// - Don't create users for rules which have none, their first
  ///   exchange does.
  ///
  /// ⚠️ `enabled` is the state of the rule, not a switch of the user:
  /// `true` re-enables a user which was disabled any other way (eg. by
  /// an admin), on every sync. The rule is the user's only way in, so
  /// disabling it does the same. Apps which keep a per user switch for
  /// workload users must either drop it (refuse it for them), or store
  /// the rule's `enabled` apart from it and report
  /// [AuthUserImpl::is_enabled][crate::user::AuthUserImpl::is_enabled]
  /// as both.
  ///
  /// ⚠️ Narrowing a rule's `claims` changes nothing here: app tokens
  /// carry no claims, so the ones issued to workloads the rule no
  /// longer matches keep acting as its user until they expire. To cut
  /// them off, disable or remove the rule (a new rule has a new user).
  ///
  /// Called after [Self::update_trusted_issuer] stored an update, and
  /// by [sync_all_workload_users][provider::workload::sync_all_workload_users]
  /// (eg. for the static issuers when the app starts). Exchanges of
  /// the issuer's rules wait for it within one instance of the app. An
  /// error fails the update after the issuer was stored (and audited,
  /// with a warning that its users weren't synced): saving it again
  /// syncs again.
  fn sync_workload_users(
    &self,
    _issuer_id: String,
    _rules: Vec<WorkloadAccess>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::sync_workload_users'.")
          .into(),
      )
    })
  }

  /// Remove the users of workload rules
  /// ([Self::get_or_create_workload_user]) which are gone: the users
  /// of trusted issuers whose id isn't in `live`, and the users of the
  /// issuers in `live` whose rule id isn't among its `rule_ids`. Their
  /// tokens then stop working.
  ///
  /// Called at the end of
  /// [sync_all_workload_users][provider::workload::sync_all_workload_users]
  /// with every trusted issuer as it is then, static and stored: this
  /// is how the users of an issuer removed from the app's configuration
  /// (or a static issuer skipped for its configuration) go away. The
  /// default removes nothing: implement it to prune them.
  ///
  /// While it runs, token exchanges wait before they get or create a
  /// workload user, and `live` is listed once they do: every user the
  /// app finds is one of `live`, or of an issuer or rule which is
  /// gone, never the user of an issuer or rule created after the
  /// listing (its first exchange creates it once this returned). That
  /// holds within one instance of the app: an app which creates
  /// workload users itself (outside the exchange), or runs several
  /// instances, should check its stored issuers again in the
  /// statement which removes the users (eg. `NOT EXISTS` against them
  /// in the `DELETE`), so the user of an issuer stored meanwhile
  /// stays. Exchanging a token from it would wait for it.
  fn remove_workload_users_except(
    &self,
    _live: Vec<provider::workload::LiveIssuer>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async { Ok(()) })
  }

  /// Delete the stored trusted issuer.
  /// This should also remove the users of its rules, whose tokens
  /// then stop working. Exchanges of its rules wait for it, within one
  /// instance of the app.
  fn delete_trusted_issuer(
    &self,
    _id: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::delete_trusted_issuer'.")
          .into(),
      )
    })
  }

  /// Returns the id of the user a workload acts as, creating it if it
  /// doesn't exist yet. Called on every workload token exchange, after
  /// the token is verified and matched a rule.
  ///
  /// - There is one user per (`identity.issuer_id`, `identity.rule_id`).
  ///   Store both with the user to find it again.
  /// - `identity.groups` and `identity.admin` must be applied every time,
  ///   they are the full definition of what the user can do.
  ///   [Self::sync_workload_users] applies them as well when the rule
  ///   changes.
  /// - Create the user enabled ([AuthUserImpl::is_enabled][crate::user::AuthUserImpl::is_enabled]),
  ///   and never disable it here. This is only called for enabled rules
  ///   of enabled issuers, whose users [Self::sync_workload_users]
  ///   leaves enabled: it sets `enabled` along with the rule. The
  ///   exchange of a disabled user is refused.
  /// - The user must report [AuthUserImpl::is_workload][crate::user::AuthUserImpl::is_workload],
  ///   otherwise the exchange is refused. It stops the workload from
  ///   creating credentials which outlive its rule.
  /// - Never apply signup logic like making the first user an admin.
  /// - ⚠️ It is called concurrently for the same identity, eg. by a CI
  ///   matrix starting many jobs at once, and must be safe under it:
  ///   every call has to return the same user, and none may fail
  ///   because another created it first. Keep a unique key on
  ///   (`issuer_id`, `rule_id`) and create with an upsert, or an insert
  ///   which ignores the conflict (`ON CONFLICT DO NOTHING`), followed
  ///   by reading the user. A find, then insert creates duplicate users
  ///   without the key, and fails the exchange with it. Usernames made
  ///   for the user must not collide either (derive them from the rule
  ///   id, or retry). The calls of one rule are serialized within one
  ///   instance of the app, not across several.
  /// - Within one instance of the app, the calls wait for updates and
  ///   deletions of the issuer, and get the rule as it is once they
  ///   are done: an exchange which read the rule before never applies
  ///   the old groups / admin after the update was synced, nor creates
  ///   the user of a removed rule. They also wait while
  ///   [Self::remove_workload_users_except] runs, which therefore never
  ///   finds a user created after it was told the live issuers.
  ///   ⚠️ Apps running several instances
  ///   only get this if every instance sees the change right away
  ///   ([Self::list_trusted_issuers] caches), and should otherwise
  ///   apply the rule as it is stored when the user is written (eg.
  ///   read it in the same transaction).
  fn get_or_create_workload_user(
    &self,
    _identity: WorkloadIdentity,
  ) -> DynFuture<mogh_error::Result<String>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::get_or_create_workload_user'."
        )
        .into(),
      )
    })
  }

  /// Remove the users password, disabling local login.
  fn unlink_local_login(
    &self,
    _user_id: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::unlink_local_login'.")
          .into(),
      )
    })
  }

  // ===============
  // = PASSKEY 2FA =
  // ===============

  /// If Some(Passkey) is passed, it should be stored,
  /// overriding any passkey which was on the User
  /// (`ConfirmPasskeyEnrollment`).
  ///
  /// If None is passed, the user passkey should be removed,
  /// unenrolling the user from passkey 2fa (`UnenrollPasskey`).
  ///
  /// Only the management api calls it, followed by
  /// [Self::credentials_changed]. A passkey login stores the counter
  /// of the passkey with [Self::update_user_passkey_counter].
  fn update_user_stored_passkey(
    &self,
    _user_id: String,
    _passkey: Option<Passkey>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::update_user_stored_passkey'."
        )
        .into(),
      )
    })
  }

  /// Stores the passkey of the user after a login with it: the same
  /// passkey, with the signature counter (and backup state) the
  /// authenticator reported, which the next login checks. No change
  /// of how the user logs in, so no reason to end sessions (see
  /// [Self::credentials_changed]).
  ///
  /// Defaults to [Self::update_user_stored_passkey].
  fn update_user_passkey_counter(
    &self,
    user_id: String,
    passkey: Passkey,
  ) -> DynFuture<mogh_error::Result<()>> {
    self.update_user_stored_passkey(user_id, Some(passkey))
  }

  // ============
  // = TOTP 2FA =
  // ============

  fn update_user_stored_totp(
    &self,
    _user_id: String,
    _encoded_secret: String,
    _hashed_recovery_codes: Vec<String>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::update_user_stored_totp'."
        )
        .into(),
      )
    })
  }

  fn remove_user_stored_totp(
    &self,
    _user_id: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::remove_user_stored_totp'."
        )
        .into(),
      )
    })
  }

  /// Returns whether the TOTP `step` is fresh for this user (not
  /// previously accepted), marking it as consumed if so. Ensures each
  /// TOTP code is only accepted once (RFC 6238 §5.2).
  ///
  /// The default implementation tracks accepted steps in process
  /// memory, which is best-effort protection scoped to a single
  /// instance. Implement with app-level storage to enforce this
  /// across multiple instances and restarts.
  fn consume_totp_step(
    &self,
    user_id: String,
    step: u64,
  ) -> DynFuture<mogh_error::Result<bool>> {
    Box::pin(async move {
      Ok(api::login::totp::consume_totp_step_in_process(
        &user_id, step,
      ))
    })
  }

  /// Remove a used TOTP recovery code for the user, identified by its
  /// bcrypt hash exactly as returned from
  /// [AuthUserImpl][user::AuthUserImpl]::hashed_totp_recovery_codes,
  /// so the code cannot be used again.
  ///
  /// ⚠️ Make the removal atomic and conditional in storage: remove
  /// the code only if it is still there, in one operation (eg. an
  /// update filtered on the code being present, or a transaction),
  /// and return an error, eg. `401 Unauthorized`, when it was not
  /// there anymore. The login is then refused. The server serializes
  /// the recovery code logins of a user within one process only, so
  /// with a read-modify-write (load the codes, write back the rest)
  /// two instances of a replicated app can both accept the same code,
  /// and a removal can write back a code another just removed.
  ///
  /// Must be implemented for
  /// [CompleteTotpRecoveryLogin][mogh_auth_client::api::login::CompleteTotpRecoveryLogin]
  /// to be usable.
  fn remove_totp_recovery_code(
    &self,
    _user_id: String,
    _hashed_code: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::remove_totp_recovery_code'."
        )
        .into(),
      )
    })
  }

  fn make_totp(
    &self,
    secret_bytes: Vec<u8>,
    account_name: Option<String>,
  ) -> anyhow::Result<totp_rs::Totp> {
    totp_rs::Builder::new()
      .with_issuer(Some(String::from(self.app_name())))
      .with_account_name(account_name.unwrap_or_default())
      .with_algorithm(totp_rs::Algorithm::SHA1)
      .with_digits(6)
      .with_skew(1)
      .with_step_duration(30)
      .with_secret(secret_bytes)
      .build()
      .context("Failed to construct TOTP")
  }

  // ============
  // = SKIP 2FA =
  // ============
  fn update_user_external_skip_2fa(
    &self,
    _user_id: String,
    _external_skip_2fa: bool,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::update_user_external_skip_2fa'."
        )
        .into(),
      )
    })
  }

  // ============
  // = API KEYS =
  // ============
  /// Validate the name of an api key or signing key.
  fn validate_api_key_name(
    &self,
    api_key_name: &str,
  ) -> mogh_error::Result<()> {
    validate_api_key_name(api_key_name)
      .status_code(StatusCode::BAD_REQUEST)
  }

  /// Set custom API key length. Default is 40.
  fn api_key_secret_length(&self) -> usize {
    40
  }

  /// Set the api secret hash bcrypt cost.
  fn api_secret_bcrypt_cost(&self) -> u32 {
    self.local_auth_bcrypt_cost()
  }

  fn create_api_key(
    &self,
    _user_id: String,
    _body: CreateApiKey,
    _key: String,
    _hashed_secret: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::create_api_key'.").into(),
      )
    })
  }

  /// Find the api key `key` (a request's X-API-KEY) in storage, `None`
  /// when no key has it. Find disabled and expired keys too, with
  /// [StoredApiKey::enabled][api_key::StoredApiKey::enabled] and
  /// [expires][api_key::StoredApiKey::expires] as stored: the server
  /// refuses them to requests ([Self::get_api_key]), and their owner
  /// deletes them ([Self::get_api_key_owner_id]).
  ///
  /// This is the storage of api keys the defaults of
  /// [Self::get_api_key] and [Self::get_api_key_owner_id] use: the
  /// server does what a request's key needs checked with it, the
  /// same for every app.
  fn find_api_key(
    &self,
    _key: String,
  ) -> DynFuture<mogh_error::Result<Option<api_key::StoredApiKey>>>
  {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::find_api_key' (or override 'AuthImpl::get_api_key' and 'AuthImpl::get_api_key_owner_id')."
        )
        .into(),
      )
    })
  }

  /// Get the api key ([AuthApiKeyImpl][api_key::AuthApiKeyImpl]) a
  /// request's X-API-KEY and X-API-SECRET authenticate, returning
  /// `401 Invalid client credentials` otherwise.
  ///
  /// The default finds the key with [Self::find_api_key] and
  /// authenticates it with [middleware::verify_api_key]: a key which
  /// doesn't exist, then a disabled or expired key, is refused right
  /// away, without a bcrypt, and only then is the secret verified
  /// against the stored bcrypt hash. Key ids are random, listed by
  /// UIs and logged at creation, so the timing telling that a key
  /// doesn't exist, or can't be used, hides nothing, and such a key
  /// costs a lookup, not a hash. The refusal of a disabled or expired
  /// key is uncounted by the rate limiter, whatever the secret (the
  /// key opens nothing, so a guess at its secret gains nothing),
  /// those of a wrong secret and of an unknown key count. bcrypt
  /// takes tens of milliseconds, for every request naming a usable
  /// key: it runs on the blocking thread pool, at most one per
  /// available core at a time, on a budget of its own, so a flood of
  /// guesses at a key's secret stalls neither the async runtime nor
  /// password logins.
  ///
  /// Override it for checks of the app's own: find the key,
  /// authenticate it with [middleware::verify_api_key], then refuse
  /// what the app refuses with the same `401`. ⚠️ An override which
  /// doesn't use [middleware::verify_api_key] has to verify the
  /// secret and refuse disabled and expired keys itself: the server
  /// checks them nowhere else.
  ///
  /// The returned [cidr_whitelist][api_key::AuthApiKeyImpl::cidr_whitelist]
  /// is enforced by [Self::get_user_id_from_request_authentication].
  fn get_api_key(
    &self,
    key: String,
    secret: String,
  ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
    let stored = self.find_api_key(key);
    Box::pin(async move {
      middleware::verify_stored_api_key(stored.await?, secret)
        .await
        .map(Into::into)
    })
  }

  /// Get the user id which owns the api key, without secret
  /// verification. Used to check ownership before deletion, so it
  /// finds keys [Self::get_api_key] refuses (disabled and expired
  /// ones): `404 Not Found` when there is none.
  ///
  /// The default finds the key with [Self::find_api_key].
  fn get_api_key_owner_id(
    &self,
    key: String,
  ) -> DynFuture<mogh_error::Result<String>> {
    let stored = self.find_api_key(key);
    Box::pin(async move {
      stored
        .await?
        .map(|stored| stored.user_id)
        .context("No api key found")
        .status_code(StatusCode::NOT_FOUND)
    })
  }

  fn delete_api_key(
    &self,
    _key: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::delete_api_key'.").into(),
      )
    })
  }

  // ================
  // = SIGNING KEYS =
  // ================
  /// Whether requests signed with a signing key are accepted (see
  /// [mogh_auth_client::signature]). Off by default: signed requests
  /// are then refused, before their body is read, and so is
  /// `CreateSigningKey` (`400`, the signing key storage hooks are
  /// never reached). `DeleteSigningKey` still removes the keys stored
  /// while they were on.
  ///
  /// A request is signed for the host of the server, and accepted
  /// when that is [Self::host] (which must be implemented to enable
  /// this: every signed request asks for it) or one of
  /// [Self::extra_hosts]. Check them when the app starts, with
  /// [middleware::check_signed_request_hosts]. The server verifies
  /// the signature with the public key of the signing key alone, it
  /// holds no key of its own for this.
  fn signing_keys_enabled(&self) -> bool {
    false
  }

  /// How far the `X-API-TIMESTAMP` of a signed request may be from
  /// the server time, in milliseconds. Default: 1 second.
  ///
  /// It is checked when the request headers arrive, before the body is
  /// read, so the time the body takes to upload doesn't count (behind
  /// a proxy which buffers request bodies the headers arrive with the
  /// body, and it does).
  ///
  /// The signature covers the host, method, path and query,
  /// timestamp, nonce and body of the request, so this bounds how
  /// long a captured request can be replayed for (the exact same
  /// request to the same server, it can't be changed): its headers
  /// have to arrive before the server time is past its timestamp
  /// plus the tolerance, which for a client whose clock runs ahead is
  /// up to twice the tolerance after it was first accepted, and its
  /// body within [Self::signed_request_body_timeout] of them. It is
  /// at the same time how much clock difference (plus the latency of
  /// the headers) clients can have before their requests are refused.
  /// Raise it for clients without synchronized clocks, always use TLS
  /// either way.
  ///
  /// The server doesn't remember the requests it has seen. An app
  /// which wants to refuse a replay can, in
  /// [Self::accept_signed_request]. One which does with
  /// [replay::SeenSignatures] keeps every signature for this plus
  /// [Self::signed_request_body_timeout], and checks this is at most
  /// a minute when it starts ([replay::check_timestamp_tolerance]).
  fn signing_key_timestamp_tolerance_ms(&self) -> u64 {
    1_000
  }

  /// Which signed requests are taken without the post-quantum
  /// signature (see [PostQuantumSignatures] and
  /// [mogh_auth_client::signature]). Default: an enrolled key (one
  /// whose ML-DSA-65 fingerprint is stored,
  /// [StoredSigningKey::post_quantum][api_key::StoredSigningKey::post_quantum])
  /// has to sign with both keys, one which is not enrolled is taken
  /// with the Ed25519 signature alone.
  ///
  /// The default [Self::get_signing_key] applies it
  /// ([middleware::check_post_quantum_pin]). A key which is not
  /// enrolled is by its first request signed with both keys, once
  /// that request passed every check and is about to be handled
  /// ([middleware::accept_signed_request],
  /// [Self::pin_signing_key_post_quantum]). An app with credentials
  /// of its own which sign requests applies it to those the same
  /// way.
  fn signing_key_post_quantum_signatures(
    &self,
  ) -> PostQuantumSignatures {
    PostQuantumSignatures::Enrolled
  }

  /// Called once for every request signed with a signing key, when
  /// its signature verified and its signer authenticated, right
  /// before the request is handled: by
  /// [middleware::authenticate_request] (after
  /// [Self::handle_request_authentication]) and by the auth
  /// management api alike. An error refuses the request, and counts
  /// against [Self::general_rate_limiter]. The default accepts.
  ///
  /// The server calls it through [middleware::accept_signed_request],
  /// which enrolls the signing key of a request this accepted
  /// ([Self::pin_signing_key_post_quantum]): a request refused here
  /// enrolls nothing. A middleware of the app's own which never
  /// calls that function never gets here, and never enrolls a key.
  ///
  /// This is where an app refuses a replay (here, not in
  /// [Self::handle_request_authentication], which the auth management
  /// api doesn't call: a check in both would refuse every request
  /// the second time it sees its signature). The `X-API-NONCE` makes
  /// every signed request unique, and the signature covers it with
  /// the public key and the timestamp, so a request with the three
  /// seen before is a replay ([AcceptedSignature::replay_key]). Not
  /// the signature itself: whoever broke one of the two algorithms
  /// of a hybrid signature makes another one for the same request.
  ///
  /// The body of a request has to arrive by its timestamp plus
  /// [Self::signing_key_timestamp_tolerance_ms] plus
  /// [Self::signed_request_body_timeout], and the request gets here
  /// a moment after that at the latest. So remember each request
  /// ([AcceptedSignature::replay_key]) until some margin past that
  /// time, and refuse (`401`) one which was seen before, or which
  /// only gets here after the margin: it could be the copy of one
  /// forgotten already. The margin covers the moment it takes to
  /// authenticate the signer, and how far the clocks of the app's
  /// instances and of the store differ. Check and remember in one
  /// step (two copies arriving together), in a store all instances
  /// of the app share.
  ///
  /// [replay::SeenSignatures] is such a store for an app running one
  /// instance (in its memory: a replay reaching another instance
  /// isn't refused). Started when the app starts
  /// ([replay::SeenSignatures::start]), it refuses what was signed
  /// before, so a request accepted before a restart isn't accepted
  /// after it. It reads the window from this impl's own tolerance
  /// and body timeout:
  ///
  /// ```ignore
  /// static SEEN: SeenSignatures = SeenSignatures::new();
  ///
  /// fn accept_signed_request(
  ///   &self,
  ///   accepted: AcceptedSignature,
  /// ) -> DynFuture<mogh_error::Result<()>> {
  ///   let res = SEEN.accept_once(self, &accepted);
  ///   Box::pin(async move { res })
  /// }
  ///
  /// // At startup, before serving:
  /// SEEN.start();
  /// ```
  fn accept_signed_request(
    &self,
    _accepted: AcceptedSignature,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async { Ok(()) })
  }

  /// How long the body of a request signed with a signing key may
  /// take to arrive once its headers have. Default: 30 seconds, which
  /// carries the default 2 MB ([Self::signed_request_body_limit]) over
  /// a link of ~70 KB/s. A body which takes longer is refused with
  /// `408 Request Timeout`.
  ///
  /// The `X-API-TIMESTAMP` is checked when the headers arrive
  /// ([Self::signing_key_timestamp_tolerance_ms]) and the body is read
  /// after, so this is what keeps a request from being accepted long
  /// after it was signed: its headers sent in time, its body held
  /// back. Raise it along with the limit for larger bodies, and mind
  /// that it adds to how long an app has to remember the requests it
  /// has seen ([replay::SeenSignatures] reads it from here).
  fn signed_request_body_timeout(&self) -> Duration {
    Duration::from_secs(30)
  }

  /// The largest body, in bytes, a request signed with a signing key
  /// may carry. Default: 2 MB (axum's default body limit).
  ///
  /// The signature covers the body, so it is read into memory before
  /// the request is authenticated
  /// ([middleware::read_signed_request_body]), also when the signature
  /// then turns out to be invalid: anybody can send a current
  /// X-API-TIMESTAMP. It is read up to this and, like axum's body
  /// extractors, up to the `axum::extract::DefaultBodyLimit` of the
  /// router applied outside of the middleware (axum's 2 MB default
  /// when there is none), whichever is smaller. A larger signed body
  /// is refused with `413 Payload Too Large`.
  ///
  /// So raising (or disabling) the router's limit, eg. for an upload
  /// route, doesn't let unauthenticated signed requests buffer more.
  /// To accept signed bodies over 2 MB, raise both this and the
  /// router's `DefaultBodyLimit` (a layer outside of the middleware):
  /// raising only this still refuses them at axum's 2 MB default.
  /// Other requests aren't affected: their body isn't read before they
  /// are authenticated.
  fn signed_request_body_limit(&self) -> usize {
    2 * 1024 * 1024
  }

  /// Store a new signing key of the user: a key pair whose private
  /// key signs the requests, recognized by its public key (base64
  /// spki der, as requests are matched with). `body` has the name,
  /// expiry and cidr whitelist, as for an api key.
  ///
  /// `post_quantum` is the fingerprint of the ML-DSA-65 key which
  /// goes with the public key, when the key was registered with it,
  /// and for a key pair the server generated (under every
  /// [PostQuantumSignatures]): store it with the key
  /// ([StoredSigningKey::post_quantum][api_key::StoredSigningKey::post_quantum]),
  /// the key is enrolled from the start. `None` for a key registered
  /// by its Ed25519 public key alone: it is enrolled by the first
  /// request signed with both keys which the server accepts, so a
  /// client which can't make the post-quantum signature can use it.
  ///
  /// ⚠️ Public keys are not secret, and one given to `CreateSigningKey`
  /// is chosen by the caller. Store them unique across all users (eg.
  /// a unique index), and fail if the key exists: the server refuses
  /// a public key [Self::get_signing_key_owner_id] finds with
  /// `409 Conflict` first, but that can race another request. A key
  /// stored twice lets requests signed by one owner authenticate as
  /// the other, and [Self::get_signing_key], [Self::get_signing_key_owner_id]
  /// and [Self::delete_signing_key] must each match exactly one key.
  fn create_signing_key(
    &self,
    _user_id: String,
    _body: CreateApiKey,
    _public_key: String,
    _post_quantum: Option<String>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::create_signing_key'.")
          .into(),
      )
    })
  }

  /// Enrolls the signing key with `public_key`: stores `fingerprint`
  /// (of the ML-DSA-65 key its first request signed with both keys
  /// proved) as its
  /// [StoredSigningKey::post_quantum][api_key::StoredSigningKey::post_quantum]
  /// where it has none, and returns the fingerprint the key has
  /// after that: `fingerprint`, or the one stored before. `None`
  /// when no key has the public key (it was deleted since the
  /// request found it).
  ///
  /// ⚠️ One statement, which sets the fingerprint only where none is
  /// set and returns the stored one (`UPDATE ... SET post_quantum =
  /// COALESCE(post_quantum, ?) WHERE public_key = ? RETURNING
  /// post_quantum`), never one which replaces a stored fingerprint,
  /// nor a read followed by a write. Where the statement can't
  /// return it (an update which only tells whether it matched), the
  /// key is read after it. Of two first requests arriving together
  /// with different post-quantum keys, both then get the fingerprint
  /// of the one which won, and the other is refused.
  ///
  /// [middleware::accept_signed_request] calls it, for a request
  /// marked to enroll its key ([SignedBy::enroll_when_accepted]:
  /// [middleware::get_key_user_id] marks the one whose key the
  /// default [Self::get_signing_key] found without a fingerprint),
  /// once the request passed every check, [Self::accept_signed_request]
  /// included. It refuses a request whose fingerprint is not the one
  /// returned (`401`), and one of a key which is gone. An error fails
  /// the request (a server error, which counts against nobody).
  ///
  /// An app which marks the requests of credentials of its own
  /// stores the fingerprint for whichever credential has the public
  /// key.
  fn pin_signing_key_post_quantum(
    &self,
    _public_key: String,
    _fingerprint: String,
  ) -> DynFuture<mogh_error::Result<Option<String>>> {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::pin_signing_key_post_quantum' (or override 'AuthImpl::get_signing_key')."
        )
        .into(),
      )
    })
  }

  /// Find the signing key with `public_key` (a request's
  /// X-API-PUBLIC-KEY, base64 spki der, the form it is stored in) in
  /// storage, `None` when no key has it. Find disabled and expired
  /// keys too, with
  /// [StoredSigningKey::enabled][api_key::StoredSigningKey::enabled]
  /// and [expires][api_key::StoredSigningKey::expires] as stored: the
  /// server refuses them to requests ([Self::get_signing_key]), and
  /// their owner deletes them ([Self::get_signing_key_owner_id]).
  ///
  /// This is the storage of signing keys the default of
  /// [Self::get_signing_key] uses.
  fn find_signing_key(
    &self,
    _public_key: String,
  ) -> DynFuture<mogh_error::Result<Option<api_key::StoredSigningKey>>>
  {
    Box::pin(async {
      Err(
        anyhow!(
          "Must implement 'AuthImpl::find_signing_key' (or override 'AuthImpl::get_signing_key')."
        )
        .into(),
      )
    })
  }

  /// Get the signing key ([AuthApiKeyImpl][api_key::AuthApiKeyImpl],
  /// as for an api key) of a request whose signature verified with
  /// the keys of `signed_by`, returning `401 Invalid client
  /// credentials` if there is none, or it is disabled or expired.
  ///
  /// The default finds the key with [Self::find_signing_key] and
  /// authenticates it with [middleware::verify_signing_key], which
  /// refuses a disabled or expired key uncounted by the rate limiter
  /// (the signature verified: no guess). Then it compares the
  /// ML-DSA-65 key the request is signed with to the fingerprint
  /// stored for the key ([middleware::check_post_quantum_pin], by
  /// [Self::signing_key_post_quantum_signatures]), and logs a
  /// warning for an enrolled key signed with another post-quantum
  /// key or with none: somebody else may hold its Ed25519 private
  /// key. A key which has no fingerprint stored is returned to be
  /// enrolled
  /// ([enroll_post_quantum][api_key::AuthApiKeyImpl::enroll_post_quantum]),
  /// and nothing is stored yet: [middleware::get_key_user_id] marks
  /// the request once the key's cidr whitelist allowed it, and
  /// [middleware::accept_signed_request] stores the fingerprint
  /// ([Self::pin_signing_key_post_quantum]) once the request passed
  /// every check and is about to be handled.
  ///
  /// ⚠️ An override has to do the same: the server compares the
  /// post-quantum key nowhere else, and a key found by its Ed25519
  /// public key alone is as good as that key against a quantum
  /// computer. So after [middleware::verify_signing_key] (and what
  /// else it refuses), it calls [middleware::check_post_quantum_pin]
  /// with the stored fingerprint and [SignedBy::post_quantum], passes
  /// its refusal on (logged with
  /// [middleware::warn_post_quantum_refusal] for an enrolled key),
  /// and for `Ok(Some(_))` returns a key whose
  /// [enroll_post_quantum][api_key::AuthApiKeyImpl::enroll_post_quantum]
  /// is `true` (a struct of the app's own: [api_key::AuthApiKey]
  /// never is). A [api_key::StoredSigningKey] doesn't convert into
  /// the returned key for that reason.
  ///
  /// The returned [cidr_whitelist][api_key::AuthApiKeyImpl::cidr_whitelist]
  /// is enforced by [Self::get_user_id_from_request_authentication].
  fn get_signing_key(
    &self,
    signed_by: SignedBy,
  ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
    let policy = self.signing_key_post_quantum_signatures();
    let stored = self.find_signing_key(signed_by.public_key.clone());
    Box::pin(async move {
      let stored = middleware::verify_signing_key(stored.await?)?;
      let enroll = middleware::check_post_quantum_pin(
        policy,
        stored.post_quantum.as_deref(),
        signed_by.post_quantum.as_deref(),
      )
      .inspect_err(|_| {
        // A key which is not enrolled is refused for itself
        // (`required`), not for what the request is signed with.
        if stored.post_quantum.is_some() {
          middleware::warn_post_quantum_refusal(
            "signing key",
            &signed_by.public_key,
            signed_by.post_quantum.as_deref(),
          );
        }
      })?;
      let key = api_key::AuthApiKey {
        user_id: stored.user_id,
        cidr_whitelist: stored.cidr_whitelist,
      };
      let key: BoxAuthApiKey = match enroll {
        Some(_) => Box::new(api_key::EnrollingSigningKey(key)),
        None => key.into(),
      };
      Ok(key)
    })
  }

  /// Get the user id which owns the signing key, without it having to
  /// be usable: find disabled and expired keys too, they must stay
  /// deletable. `404 Not Found` when no key has the public key, which
  /// is what `CreateSigningKey` checks for before storing one (any
  /// other error fails the create). Used to check ownership before
  /// deletion, and that a public key isn't stored already.
  ///
  /// The default finds the key with [Self::find_signing_key]. ⚠️ An
  /// override must not go through [Self::get_signing_key], which
  /// refuses disabled and expired keys (`401`): those could never be
  /// deleted, and a client takes the 401 for its own session ending.
  fn get_signing_key_owner_id(
    &self,
    public_key: String,
  ) -> DynFuture<mogh_error::Result<String>> {
    let stored = self.find_signing_key(public_key);
    Box::pin(async move {
      stored
        .await?
        .map(|stored| stored.user_id)
        .context("No signing key found")
        .status_code(StatusCode::NOT_FOUND)
    })
  }

  fn delete_signing_key(
    &self,
    _public_key: String,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async {
      Err(
        anyhow!("Must implement 'AuthImpl::delete_signing_key'.")
          .into(),
      )
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  use crate::api_key::AuthApiKey;

  const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 1, 2, 3));

  struct TestAuth {
    jwt_provider: JwtProvider,
    /// Simulates the stored bcrypt hash for any api key.
    /// None simulates an unknown api key.
    hashed_secret: Option<String>,
    /// Simulates the stored cidr whitelist for any api key.
    cidr_whitelist: Vec<String>,
  }

  impl TestAuth {
    fn with_hashed_secret(hashed_secret: Option<String>) -> Self {
      Self {
        jwt_provider: JwtProvider::new(b"secret", 60_000),
        hashed_secret,
        cidr_whitelist: Vec::new(),
      }
    }
  }

  impl AuthImpl for TestAuth {
    fn new() -> Self {
      Self::with_hashed_secret(None)
    }
    fn get_user(
      &self,
      _user_id: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
      Box::pin(async { Err(anyhow!("unimplemented").into()) })
    }
    fn handle_request_authentication(
      &self,
      _auth: RequestAuthentication,
      _ip: IpAddr,
      _require_user_enabled: bool,
      req: Request,
    ) -> DynFuture<mogh_error::Result<Request>> {
      Box::pin(async { Ok(req) })
    }
    fn jwt_provider(&self) -> &JwtProvider {
      &self.jwt_provider
    }
    // Low cost to keep the unknown-key dummy hash fast.
    fn api_secret_bcrypt_cost(&self) -> u32 {
      4
    }
    /// The intended implementation shape: one lookup for the key,
    /// then verify the secret with the helper, off the async runtime.
    fn get_api_key(
      &self,
      key: String,
      secret: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
      let hashed_secret = self.hashed_secret.clone();
      let cidr_whitelist = self.cidr_whitelist.clone();
      Box::pin(async move {
        middleware::verify_api_key_secret_async(
          &TestAuth::new(),
          secret,
          hashed_secret,
        )
        .await?;
        Ok(
          AuthApiKey {
            user_id: format!("user-of-{key}"),
            cidr_whitelist,
          }
          .into(),
        )
      })
    }
    fn get_signing_key(
      &self,
      signed_by: SignedBy,
    ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
      let cidr_whitelist = self.cidr_whitelist.clone();
      Box::pin(async move {
        Ok(
          AuthApiKey {
            user_id: format!("user-of-{}", signed_by.public_key),
            cidr_whitelist,
          }
          .into(),
        )
      })
    }
  }

  #[tokio::test]
  async fn test_get_user_id_from_jwt() {
    let auth = TestAuth::new();
    let jwt = auth.jwt_provider().encode_sub("user-1").unwrap().jwt;
    let user_id = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::Jwt(jwt),
        IP,
      )
      .await
      .unwrap();
    assert_eq!(user_id, "user-1");
  }

  #[tokio::test]
  async fn test_get_user_id_from_jwt_rejects_forged() {
    let auth = TestAuth::new();
    let forged = JwtProvider::new(b"other", 60_000)
      .encode_sub("user-1")
      .unwrap()
      .jwt;
    let err = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::Jwt(forged),
        IP,
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  }

  #[tokio::test]
  async fn test_get_user_id_from_api_key_verifies_secret() {
    let hashed = bcrypt::hash("S_def_S", 4).unwrap();
    let auth = TestAuth::with_hashed_secret(Some(hashed));
    let user_id = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::ApiKey {
          key: "K_abc_K".into(),
          secret: "S_def_S".into(),
        },
        IP,
      )
      .await
      .unwrap();
    assert_eq!(user_id, "user-of-K_abc_K");

    let err = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::ApiKey {
          key: "K_abc_K".into(),
          secret: "S_wrong_S".into(),
        },
        IP,
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  }

  #[tokio::test]
  async fn test_get_user_id_from_api_key_enforces_cidr_whitelist() {
    let hashed = bcrypt::hash("S_def_S", 4).unwrap();
    let mut auth = TestAuth::with_hashed_secret(Some(hashed));
    auth.cidr_whitelist = vec!["10.0.0.0/8".into()];
    let api_key = || RequestAuthentication::ApiKey {
      key: "K_abc_K".into(),
      secret: "S_def_S".into(),
    };

    // In whitelist
    let user_id = auth
      .get_user_id_from_request_authentication(api_key(), IP)
      .await
      .unwrap();
    assert_eq!(user_id, "user-of-K_abc_K");

    // Not in whitelist
    let err = auth
      .get_user_id_from_request_authentication(
        api_key(),
        "8.8.8.8".parse().unwrap(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);

    // Wrong secret is still UNAUTHORIZED, checked before whitelist
    let err = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::ApiKey {
          key: "K_abc_K".into(),
          secret: "S_wrong_S".into(),
        },
        "8.8.8.8".parse().unwrap(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
  }

  #[tokio::test]
  async fn test_get_user_id_from_signing_key_enforces_cidr_whitelist()
  {
    let mut auth = TestAuth::new();
    auth.cidr_whitelist = vec!["10.1.2.3".into()];
    let public_key = || {
      RequestAuthentication::PublicKey(SignedBy::ed25519("PUBKEY"))
    };

    let user_id = auth
      .get_user_id_from_request_authentication(public_key(), IP)
      .await
      .unwrap();
    assert_eq!(user_id, "user-of-PUBKEY");

    let err = auth
      .get_user_id_from_request_authentication(
        public_key(),
        "10.1.2.4".parse().unwrap(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }

  /// An app which checks more of a jwt (it ended every session)
  /// and leaves the keys to [middleware::get_key_user_id].
  struct EndedSessionsAuth(TestAuth);

  impl AuthImpl for EndedSessionsAuth {
    fn new() -> Self {
      EndedSessionsAuth(TestAuth::new())
    }
    fn get_user(
      &self,
      user_id: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
      self.0.get_user(user_id)
    }
    fn handle_request_authentication(
      &self,
      auth: RequestAuthentication,
      ip: IpAddr,
      require_user_enabled: bool,
      req: Request,
    ) -> DynFuture<mogh_error::Result<Request>> {
      self.0.handle_request_authentication(
        auth,
        ip,
        require_user_enabled,
        req,
      )
    }
    fn jwt_provider(&self) -> &JwtProvider {
      self.0.jwt_provider()
    }
    fn get_api_key(
      &self,
      key: String,
      secret: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
      self.0.get_api_key(key, secret)
    }
    fn get_signing_key(
      &self,
      signed_by: SignedBy,
    ) -> DynFuture<mogh_error::Result<BoxAuthApiKey>> {
      self.0.get_signing_key(signed_by)
    }
    fn get_user_id_from_request_authentication(
      &self,
      auth: RequestAuthentication,
      ip: IpAddr,
    ) -> DynFuture<mogh_error::Result<String>> {
      match auth {
        RequestAuthentication::Jwt(_) => Box::pin(async {
          Err(
            anyhow!("The session has ended")
              .status_code(StatusCode::UNAUTHORIZED)
              .uncounted(),
          )
        }),
        auth => middleware::get_key_user_id(self, auth, ip),
      }
    }
  }

  /// The keys of an override are authenticated as the default does
  /// it: the secret verified, the key's whitelist enforced.
  #[tokio::test]
  async fn test_an_override_leaves_the_keys_to_get_key_user_id() {
    let hashed = bcrypt::hash("S_def_S", 4).unwrap();
    let mut inner = TestAuth::with_hashed_secret(Some(hashed));
    inner.cidr_whitelist = vec!["10.0.0.0/8".into()];
    let auth = EndedSessionsAuth(inner);
    let outside: IpAddr = "8.8.8.8".parse().unwrap();
    let api_key = |secret: &str| RequestAuthentication::ApiKey {
      key: "K_abc_K".into(),
      secret: secret.into(),
    };
    let public_key = || {
      RequestAuthentication::PublicKey(SignedBy::ed25519("PUBKEY"))
    };

    // The override's own jwt branch.
    let jwt = auth.jwt_provider().encode_sub("user-1").unwrap().jwt;
    let err = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::Jwt(jwt.clone()),
        IP,
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(err.is_uncounted());

    // The keys, as the default authenticates them.
    for (req_auth, user_id) in [
      (api_key("S_def_S"), "user-of-K_abc_K"),
      (public_key(), "user-of-PUBKEY"),
    ] {
      assert_eq!(
        auth
          .get_user_id_from_request_authentication(
            req_auth.clone(),
            IP
          )
          .await
          .unwrap(),
        user_id
      );
      let err = auth
        .get_user_id_from_request_authentication(req_auth, outside)
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::FORBIDDEN);
    }
    let err = auth
      .get_user_id_from_request_authentication(
        api_key("S_wrong_S"),
        IP,
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(!err.is_uncounted());

    // A jwt is the caller's branch: taking it here would skip the
    // session check.
    let err = middleware::get_key_user_id(
      &auth,
      RequestAuthentication::Jwt(jwt),
      IP,
    )
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
  }

  /// Stores keys, and authenticates them with the defaults of
  /// [AuthImpl::get_api_key] / [AuthImpl::get_signing_key] /
  /// [AuthImpl::get_api_key_owner_id].
  struct StoredKeysAuth {
    jwt_provider: JwtProvider,
    api_keys: Vec<(String, api_key::StoredApiKey)>,
    signing_keys:
      Arc<std::sync::Mutex<Vec<(String, api_key::StoredSigningKey)>>>,
    post_quantum_signatures: PostQuantumSignatures,
    /// How often a future of
    /// [AuthImpl::pin_signing_key_post_quantum] ran.
    pins: Arc<std::sync::atomic::AtomicUsize>,
  }

  impl StoredKeysAuth {
    /// The fingerprint stored for the signing key.
    fn pinned(&self, public_key: &str) -> Option<String> {
      self
        .signing_keys
        .lock()
        .unwrap()
        .iter()
        .find(|(stored, _)| stored == public_key)
        .and_then(|(_, stored)| stored.post_quantum.clone())
    }
    fn pins(&self) -> usize {
      self.pins.load(Ordering::SeqCst)
    }
  }

  impl AuthImpl for StoredKeysAuth {
    fn new() -> Self {
      unimplemented!()
    }
    fn get_user(
      &self,
      _user_id: String,
    ) -> DynFuture<mogh_error::Result<BoxAuthUser>> {
      Box::pin(async { Err(anyhow!("unimplemented").into()) })
    }
    fn handle_request_authentication(
      &self,
      _auth: RequestAuthentication,
      _ip: IpAddr,
      _require_user_enabled: bool,
      req: Request,
    ) -> DynFuture<mogh_error::Result<Request>> {
      Box::pin(async { Ok(req) })
    }
    fn jwt_provider(&self) -> &JwtProvider {
      &self.jwt_provider
    }
    fn api_secret_bcrypt_cost(&self) -> u32 {
      4
    }
    fn find_api_key(
      &self,
      key: String,
    ) -> DynFuture<mogh_error::Result<Option<api_key::StoredApiKey>>>
    {
      let found = if key == "K_broken_K" {
        Err(anyhow!("database is down").into())
      } else {
        Ok(
          self
            .api_keys
            .iter()
            .find(|(stored, _)| *stored == key)
            .map(|(_, stored)| stored.clone()),
        )
      };
      Box::pin(async move { found })
    }
    fn find_signing_key(
      &self,
      public_key: String,
    ) -> DynFuture<
      mogh_error::Result<Option<api_key::StoredSigningKey>>,
    > {
      let found = self
        .signing_keys
        .lock()
        .unwrap()
        .iter()
        .find(|(stored, _)| *stored == public_key)
        .map(|(_, stored)| stored.clone());
      Box::pin(async move { Ok(found) })
    }
    fn signing_key_post_quantum_signatures(
      &self,
    ) -> PostQuantumSignatures {
      self.post_quantum_signatures
    }
    fn pin_signing_key_post_quantum(
      &self,
      public_key: String,
      fingerprint: String,
    ) -> DynFuture<mogh_error::Result<Option<String>>> {
      let signing_keys = self.signing_keys.clone();
      let pins = self.pins.clone();
      // As the hook is to be: sets the fingerprint only where there
      // is none, in one step, and returns the one the key has after.
      Box::pin(async move {
        pins.fetch_add(1, Ordering::SeqCst);
        Ok(
          signing_keys
            .lock()
            .unwrap()
            .iter_mut()
            .find(|(stored, _)| *stored == public_key)
            .map(|(_, stored)| {
              stored.post_quantum.get_or_insert(fingerprint).clone()
            }),
        )
      })
    }
  }

  fn now_ms() -> u64 {
    std::time::SystemTime::now()
      .duration_since(std::time::UNIX_EPOCH)
      .unwrap()
      .as_millis() as u64
  }

  fn stored_keys_auth() -> StoredKeysAuth {
    let hashed_secret = bcrypt::hash("S_def_S", 4).unwrap();
    let api_key = |user_id: &str, enabled: bool, expires: u64| {
      api_key::StoredApiKey {
        user_id: user_id.to_string(),
        hashed_secret: hashed_secret.clone(),
        enabled,
        expires,
        cidr_whitelist: vec![String::from("10.0.0.0/8")],
      }
    };
    let signing_key = |user_id: &str, enabled: bool, expires: u64| {
      api_key::StoredSigningKey {
        user_id: user_id.to_string(),
        enabled,
        expires,
        cidr_whitelist: vec![String::from("10.0.0.0/8")],
        post_quantum: None,
      }
    };
    let enrolled = api_key::StoredSigningKey {
      post_quantum: Some(String::from("FINGERPRINT")),
      ..signing_key("enrolled", true, 0)
    };
    let later = now_ms() + 60_000;
    let earlier = now_ms() - 1;
    StoredKeysAuth {
      jwt_provider: JwtProvider::new(b"secret", 60_000),
      api_keys: vec![
        (String::from("K_never_K"), api_key("never", true, 0)),
        (String::from("K_later_K"), api_key("later", true, later)),
        (
          String::from("K_expired_K"),
          api_key("expired", true, earlier),
        ),
        (String::from("K_disabled_K"), api_key("disabled", false, 0)),
      ],
      signing_keys: Arc::new(std::sync::Mutex::new(vec![
        (String::from("never"), signing_key("never", true, 0)),
        (String::from("later"), signing_key("later", true, later)),
        (
          String::from("expired"),
          signing_key("expired", true, earlier),
        ),
        (String::from("disabled"), signing_key("disabled", false, 0)),
        (String::from("enrolled"), enrolled),
      ])),
      post_quantum_signatures: PostQuantumSignatures::default(),
      pins: Default::default(),
    }
  }

  /// The default [AuthImpl::get_api_key]: the secret is verified with
  /// the stored hash, a disabled or expired key is refused even with
  /// the right secret, every refusal is the same 401, and a storage
  /// error is passed on. The refusals of a disabled or expired key
  /// are uncounted by the rate limiter whatever the secret (refused
  /// before it is verified: the key opens nothing), those which may
  /// be guesses (a wrong secret of a usable key, an unknown key)
  /// count.
  #[tokio::test]
  async fn test_default_get_api_key() {
    let auth = stored_keys_auth();
    let get = |key: &str, secret: &str| {
      auth.get_user_id_from_request_authentication(
        RequestAuthentication::ApiKey {
          key: key.into(),
          secret: secret.into(),
        },
        IP,
      )
    };
    for key in ["K_never_K", "K_later_K"] {
      let user_id = get(key, "S_def_S").await.unwrap();
      assert_eq!(format!("K_{user_id}_K"), key);
    }
    for (key, secret, counted) in [
      ("K_never_K", "S_wrong_S", true),
      ("K_later_K", "S_wrong_S", true),
      ("K_unknown_K", "S_def_S", true),
      ("K_expired_K", "S_wrong_S", false),
      ("K_disabled_K", "S_wrong_S", false),
      ("K_expired_K", "S_def_S", false),
      ("K_disabled_K", "S_def_S", false),
    ] {
      let err = get(key, secret).await.unwrap_err();
      assert_eq!(err.status, StatusCode::UNAUTHORIZED, "{key}");
      assert_eq!(
        format!("{:#}", err.error),
        "Invalid client credentials",
        "{key}"
      );
      assert_eq!(err.is_uncounted(), !counted, "{key} {secret}");
    }
    let err = get("K_broken_K", "S_def_S").await.unwrap_err();
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
    // The key's whitelist is the one stored.
    let err = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::ApiKey {
          key: "K_never_K".into(),
          secret: "S_def_S".into(),
        },
        "8.8.8.8".parse().unwrap(),
      )
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }

  /// The owner of a key is found for a disabled or expired key too
  /// (it can be deleted), 404 for an unknown one.
  #[tokio::test]
  async fn test_default_get_api_key_owner_id() {
    let auth = stored_keys_auth();
    for key in ["K_never_K", "K_expired_K", "K_disabled_K"] {
      let owner =
        auth.get_api_key_owner_id(key.into()).await.unwrap();
      assert_eq!(format!("K_{owner}_K"), key);
    }
    let err = auth
      .get_api_key_owner_id("K_unknown_K".into())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND);
  }

  /// The default [AuthImpl::get_signing_key_owner_id] finds the owner
  /// of a disabled or expired key too (it can be deleted), 404 for an
  /// unknown one: never the 401 of [AuthImpl::get_signing_key].
  #[tokio::test]
  async fn test_default_get_signing_key_owner_id() {
    let auth = stored_keys_auth();
    for public_key in ["never", "expired", "disabled"] {
      let owner = auth
        .get_signing_key_owner_id(public_key.into())
        .await
        .unwrap();
      assert_eq!(owner, public_key);
    }
    let err = auth
      .get_signing_key_owner_id("unknown".into())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND);
  }

  /// The default [AuthImpl::get_signing_key]: an unknown, disabled or
  /// expired key is refused with 401. The request's signature
  /// verified before, so a disabled or expired key is uncounted by
  /// the rate limiter, while an unknown one counts (anybody can sign
  /// with a key pair of their own).
  #[tokio::test]
  async fn test_default_get_signing_key() {
    let auth = stored_keys_auth();
    let get = |public_key: &str| {
      auth.get_user_id_from_request_authentication(
        RequestAuthentication::PublicKey(SignedBy::ed25519(
          public_key,
        )),
        IP,
      )
    };
    for public_key in ["never", "later"] {
      assert_eq!(get(public_key).await.unwrap(), public_key);
    }
    for (public_key, counted) in
      [("unknown", true), ("expired", false), ("disabled", false)]
    {
      let err = get(public_key).await.unwrap_err();
      assert_eq!(
        err.status,
        StatusCode::UNAUTHORIZED,
        "{public_key}"
      );
      assert_eq!(
        format!("{:#}", err.error),
        "Invalid client credentials"
      );
      assert_eq!(err.is_uncounted(), !counted, "{public_key}");
    }
    // Nothing was signed with a post-quantum key: nothing enrolled.
    assert_eq!(auth.pins(), 0);
  }

  /// A request signed for `public_key` (and the post-quantum key of
  /// the fingerprint `post_quantum`) from `ip`, as the middlewares of
  /// the auth server take it: the signature is read
  /// ([middleware::accepted_signature]), the signer authenticated
  /// ([AuthImpl::get_user_id_from_request_authentication]), and the
  /// request accepted ([middleware::accept_signed_request]). Returns
  /// the user id.
  async fn signed_request(
    auth: &StoredKeysAuth,
    public_key: &str,
    post_quantum: Option<&str>,
    ip: IpAddr,
  ) -> mogh_error::Result<String> {
    let (req_auth, accepted) = signed(public_key, post_quantum);
    let user_id = auth
      .get_user_id_from_request_authentication(req_auth, ip)
      .await?;
    accept(auth, accepted).await?;
    Ok(user_id)
  }

  /// The credentials of a signed request, and its signature.
  fn signed(
    public_key: &str,
    post_quantum: Option<&str>,
  ) -> (RequestAuthentication, AcceptedSignature) {
    let signed_by =
      SignedBy::new(public_key, post_quantum.map(String::from));
    let accepted = AcceptedSignature::of(
      &signed_by,
      String::from("example.com"),
      0,
      String::from("nonce"),
      String::from("signature"),
    );
    (RequestAuthentication::PublicKey(signed_by), accepted)
  }

  /// [middleware::accept_signed_request] for a request of its own.
  async fn accept(
    auth: &StoredKeysAuth,
    accepted: AcceptedSignature,
  ) -> mogh_error::Result<()> {
    let mut req = Request::new(axum::body::Body::empty());
    middleware::accept_signed_request(
      auth,
      IP,
      Some(accepted),
      &mut req,
    )
    .await
  }

  /// The policy of an app which names none: an enrolled key has to
  /// sign with both of its keys.
  #[test]
  fn test_default_post_quantum_signatures() {
    assert_eq!(
      TestAuth::new().signing_key_post_quantum_signatures(),
      PostQuantumSignatures::Enrolled
    );
  }

  /// The default [AuthImpl::get_signing_key] and the post-quantum key
  /// of a request: a key which has none stored is enrolled with the
  /// one its request proved, an enrolled key signs with that one, and
  /// with both keys unless the app takes the Ed25519 signature alone
  /// ([PostQuantumSignatures]). Where only enrolled keys are taken,
  /// none is enrolled by a request.
  #[tokio::test]
  async fn test_default_get_signing_key_post_quantum() {
    use mogh_auth_client::signature::{
      POST_QUANTUM_KEY_NOT_REGISTERED,
      POST_QUANTUM_SIGNATURE_REQUIRED,
      SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY as ANOTHER_KEY,
    };
    async fn get(
      auth: &StoredKeysAuth,
      public_key: &str,
      post_quantum: Option<&str>,
    ) -> mogh_error::Result<String> {
      signed_request(auth, public_key, post_quantum, IP).await
    }
    let refused = |err: mogh_error::Error, starts_with: &str| {
      assert_eq!(err.status, StatusCode::UNAUTHORIZED);
      // The signature verified: no guess.
      assert!(err.is_uncounted());
      let text = format!("{:#}", err.error);
      assert!(text.starts_with(starts_with), "{text}");
    };

    for policy in [
      PostQuantumSignatures::Optional,
      PostQuantumSignatures::Enrolled,
    ] {
      let auth = StoredKeysAuth {
        post_quantum_signatures: policy,
        ..stored_keys_auth()
      };
      // Not enrolled: the Ed25519 signature alone is taken, as often
      // as it comes.
      for _ in 0..2 {
        assert_eq!(get(&auth, "never", None).await.unwrap(), "never");
      }
      assert_eq!(auth.pinned("never"), None);
      assert_eq!(auth.pins(), 0);
      // Its first request signed with both keys enrolls it.
      assert_eq!(
        get(&auth, "never", Some("FIRST")).await.unwrap(),
        "never"
      );
      assert_eq!(auth.pinned("never").as_deref(), Some("FIRST"));
      assert_eq!(auth.pins(), 1);
      // From then on that is its key: no other one, and nothing is
      // stored again.
      assert_eq!(
        get(&auth, "never", Some("FIRST")).await.unwrap(),
        "never"
      );
      refused(
        get(&auth, "never", Some("SECOND")).await.unwrap_err(),
        ANOTHER_KEY,
      );
      assert_eq!(auth.pinned("never").as_deref(), Some("FIRST"));
      assert_eq!(auth.pins(), 1);
      // A key enrolled when it was registered.
      assert_eq!(
        get(&auth, "enrolled", Some("FINGERPRINT")).await.unwrap(),
        "enrolled"
      );
      refused(
        get(&auth, "enrolled", Some("OTHER")).await.unwrap_err(),
        ANOTHER_KEY,
      );
      // The Ed25519 signature alone of an enrolled key.
      for public_key in ["never", "enrolled"] {
        let res = get(&auth, public_key, None).await;
        match policy {
          PostQuantumSignatures::Optional => {
            assert_eq!(res.unwrap(), public_key)
          }
          _ => {
            refused(res.unwrap_err(), POST_QUANTUM_SIGNATURE_REQUIRED)
          }
        }
      }
      assert_eq!(auth.pins(), 1);
      // A key which is disabled, expired or unknown is refused as
      // such, and never enrolled.
      for public_key in ["expired", "disabled", "unknown"] {
        let err =
          get(&auth, public_key, Some("FIRST")).await.unwrap_err();
        assert_eq!(
          format!("{:#}", err.error),
          "Invalid client credentials"
        );
        assert_eq!(auth.pinned(public_key), None);
      }
      assert_eq!(auth.pins(), 1);
      // Nor is a key by a request from an address it isn't taken
      // from: whoever is refused there leaves nothing behind, and
      // the key's owner still enrolls it from where it is used.
      let outside = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));
      let (req_auth, accepted) = signed("later", Some("ELSEWHERE"));
      let err = auth
        .get_user_id_from_request_authentication(req_auth, outside)
        .await
        .unwrap_err();
      assert_eq!(err.status, StatusCode::FORBIDDEN);
      // Not marked either: accepted all the same, it enrolls nothing.
      assert_eq!(accepted.enrollment(), None);
      accept(&auth, accepted).await.unwrap();
      assert_eq!(auth.pinned("later"), None);
      assert_eq!(auth.pins(), 1);
      assert_eq!(
        get(&auth, "later", Some("OWNER")).await.unwrap(),
        "later"
      );
      assert_eq!(auth.pinned("later").as_deref(), Some("OWNER"));
      assert_eq!(auth.pins(), 2);
    }

    // Only enrolled keys, signing with both.
    let auth = StoredKeysAuth {
      post_quantum_signatures: PostQuantumSignatures::Required,
      ..stored_keys_auth()
    };
    assert_eq!(
      get(&auth, "enrolled", Some("FINGERPRINT")).await.unwrap(),
      "enrolled"
    );
    refused(
      get(&auth, "enrolled", Some("OTHER")).await.unwrap_err(),
      ANOTHER_KEY,
    );
    refused(
      get(&auth, "enrolled", None).await.unwrap_err(),
      POST_QUANTUM_SIGNATURE_REQUIRED,
    );
    refused(
      get(&auth, "never", None).await.unwrap_err(),
      POST_QUANTUM_SIGNATURE_REQUIRED,
    );
    // Whichever key comes with the first request signed with both:
    // nothing says it is the key of the owner.
    refused(
      get(&auth, "never", Some("FIRST")).await.unwrap_err(),
      POST_QUANTUM_KEY_NOT_REGISTERED,
    );
    assert_eq!(auth.pinned("never"), None);
    assert_eq!(auth.pins(), 0);
  }

  /// Authenticating the signer of a request stores nothing: a key
  /// which gets enrolled is marked on the request
  /// ([SignedBy::enroll_when_accepted]), and the fingerprint is
  /// stored when the request is accepted
  /// ([middleware::accept_signed_request]). What is checked in
  /// between (the user's cidr whitelist, the app's own checks, a
  /// replay) may refuse the request, which then enrolls nothing.
  #[tokio::test]
  async fn test_signing_keys_are_enrolled_by_accepted_requests() {
    let auth = stored_keys_auth();
    let authenticate = |public_key: &str, post_quantum| {
      let (req_auth, accepted) = signed(public_key, post_quantum);
      let user_id =
        auth.get_user_id_from_request_authentication(req_auth, IP);
      async move { (user_id.await.unwrap(), accepted) }
    };

    // The signer authenticated: marked, nothing stored.
    let (user_id, accepted) =
      authenticate("never", Some("FIRST")).await;
    assert_eq!(user_id, "never");
    assert_eq!(
      accepted.enrollment(),
      Some((String::from("never"), String::from("FIRST")))
    );
    assert_eq!(auth.pinned("never"), None);
    assert_eq!(auth.pins(), 0);
    // The request is refused after that (never accepted): the key
    // is as it was, and takes its Ed25519 signature alone.
    drop(accepted);
    let (_, accepted) = authenticate("never", None).await;
    // Nothing to enroll it with.
    assert_eq!(accepted.enrollment(), None);
    accept(&auth, accepted).await.unwrap();
    assert_eq!(auth.pinned("never"), None);
    assert_eq!(auth.pins(), 0);

    // Accepted: stored then.
    let (_, accepted) = authenticate("never", Some("FIRST")).await;
    accept(&auth, accepted).await.unwrap();
    assert_eq!(auth.pinned("never").as_deref(), Some("FIRST"));
    assert_eq!(auth.pins(), 1);
    // An enrolled key is not marked again.
    let (_, accepted) = authenticate("never", Some("FIRST")).await;
    assert_eq!(accepted.enrollment(), None);
    let (_, accepted) =
      authenticate("enrolled", Some("FINGERPRINT")).await;
    assert_eq!(accepted.enrollment(), None);
    accept(&auth, accepted).await.unwrap();
    assert_eq!(auth.pins(), 1);
  }

  /// Two first requests of a key arriving together, signed with
  /// different post-quantum keys: both authenticate while the key
  /// has no fingerprint, the first one accepted enrolls it, and the
  /// other is refused as a request signed with another post-quantum
  /// key is from then on, not accepted once. Signed with the same
  /// key, both are taken.
  #[tokio::test]
  async fn test_one_of_two_first_requests_enrolls_the_signing_key() {
    let auth = stored_keys_auth();
    let authenticate = |public_key: &str, post_quantum| {
      let (req_auth, accepted) =
        signed(public_key, Some(post_quantum));
      let user_id =
        auth.get_user_id_from_request_authentication(req_auth, IP);
      async move {
        user_id.await.unwrap();
        accepted
      }
    };

    let first = authenticate("never", "FIRST").await;
    let second = authenticate("never", "SECOND").await;
    assert!(first.enrollment().is_some());
    assert!(second.enrollment().is_some());
    accept(&auth, first).await.unwrap();
    let err = accept(&auth, second).await.unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    // As the refusal of the same request once the key is enrolled:
    // the signature verified, no guess.
    assert!(err.is_uncounted());
    let checked = middleware::check_post_quantum_pin(
      PostQuantumSignatures::Enrolled,
      Some("FIRST"),
      Some("SECOND"),
    )
    .unwrap_err();
    assert_eq!(
      format!("{:#}", err.error),
      format!("{:#}", checked.error)
    );
    assert!(
      err.error.to_string().starts_with(
        mogh_auth_client::signature::SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY
      ),
      "{:#}",
      err.error
    );
    assert_eq!(auth.pinned("never").as_deref(), Some("FIRST"));

    // The same key twice (two requests of one client).
    let first = authenticate("later", "SAME").await;
    let second = authenticate("later", "SAME").await;
    accept(&auth, first).await.unwrap();
    accept(&auth, second).await.unwrap();
    assert_eq!(auth.pinned("later").as_deref(), Some("SAME"));
    assert_eq!(auth.pins(), 4);
  }

  /// A signing key deleted between its request being authenticated
  /// and accepted: the request is refused as one of a key the server
  /// doesn't know, which counts.
  #[tokio::test]
  async fn test_a_request_of_a_deleted_signing_key_is_refused() {
    let auth = stored_keys_auth();
    let (req_auth, accepted) = signed("never", Some("FIRST"));
    auth
      .get_user_id_from_request_authentication(req_auth, IP)
      .await
      .unwrap();
    auth
      .signing_keys
      .lock()
      .unwrap()
      .retain(|(public_key, _)| public_key != "never");
    let err = accept(&auth, accepted).await.unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(!err.is_uncounted());
    let unknown = auth
      .get_user_id_from_request_authentication(
        signed("unknown", Some("FIRST")).0,
        IP,
      )
      .await
      .unwrap_err();
    assert_eq!(err.error.to_string(), unknown.error.to_string());
    assert_eq!(err.error.to_string(), "Invalid client credentials");
    assert_eq!(auth.pins(), 1);
  }

  /// A request of an enrolled key whose Ed25519 signature verified
  /// and which is refused for the post-quantum key (signed with
  /// another one, or with none) is logged, with the public key and
  /// not the user: somebody else may hold the Ed25519 private key,
  /// and nothing else shows it. What is taken, and what is refused
  /// for the key not being enrolled, is not.
  #[tokio::test]
  async fn test_post_quantum_refusals_of_enrolled_keys_are_logged() {
    use crate::test_support::logged_with;
    // Records from here on.
    logged_with("public_key", "");
    let logged = |public_key: &str| {
      logged_with("public_key", public_key)
        .into_iter()
        .map(|event| {
          assert_eq!(event.level, tracing::Level::WARN);
          assert_eq!(event.field("user_id"), None);
          assert!(!event.message.contains("logged-user"));
          event.message
        })
        .collect::<Vec<_>>()
    };
    let auth = |policy| {
      let auth = StoredKeysAuth {
        post_quantum_signatures: policy,
        ..stored_keys_auth()
      };
      let key =
        |post_quantum: Option<&str>| api_key::StoredSigningKey {
          user_id: String::from("logged-user"),
          enabled: true,
          expires: 0,
          cidr_whitelist: Vec::new(),
          post_quantum: post_quantum.map(String::from),
        };
      auth.signing_keys.lock().unwrap().extend([
        (format!("logged-enrolled-{policy:?}"), key(Some("OWN"))),
        (format!("logged-new-{policy:?}"), key(None)),
      ]);
      auth
    };
    const ANOTHER: &str = "Request of an enrolled signing key refused: signed with another post-quantum key";
    const ALONE: &str = "Request of an enrolled signing key refused: signed with the Ed25519 key alone";

    for policy in [
      PostQuantumSignatures::Optional,
      PostQuantumSignatures::Enrolled,
      PostQuantumSignatures::Required,
    ] {
      let auth = auth(policy);
      let enrolled = format!("logged-enrolled-{policy:?}");
      let new = format!("logged-new-{policy:?}");
      let optional = policy == PostQuantumSignatures::Optional;
      let required = policy == PostQuantumSignatures::Required;

      // Its own post-quantum key: taken.
      signed_request(&auth, &enrolled, Some("OWN"), IP)
        .await
        .unwrap();
      assert_eq!(logged(&enrolled), [""; 0], "{policy:?}");
      // Another one.
      signed_request(&auth, &enrolled, Some("THEIRS"), IP)
        .await
        .unwrap_err();
      assert_eq!(logged(&enrolled), [ANOTHER], "{policy:?}");
      // The Ed25519 key alone: refused unless the app takes that.
      let alone = signed_request(&auth, &enrolled, None, IP).await;
      assert_eq!(alone.is_ok(), optional, "{policy:?}");
      let expected: &[&str] = if optional {
        &[ANOTHER]
      } else {
        &[ANOTHER, ALONE]
      };
      assert_eq!(logged(&enrolled), expected, "{policy:?}");

      // A key which is not enrolled: taken, or refused for that.
      for post_quantum in [None, Some("FIRST")] {
        let res = signed_request(&auth, &new, post_quantum, IP).await;
        assert_eq!(res.is_ok(), !required, "{policy:?}");
      }
      assert_eq!(logged(&new), [""; 0], "{policy:?}");
    }

    // The one of two first requests which doesn't enroll the key.
    let auth = auth(PostQuantumSignatures::Enrolled);
    let raced = "logged-raced";
    auth.signing_keys.lock().unwrap().push((
      String::from(raced),
      api_key::StoredSigningKey {
        user_id: String::from("logged-user"),
        enabled: true,
        expires: 0,
        cidr_whitelist: Vec::new(),
        post_quantum: None,
      },
    ));
    let mut requests = Vec::new();
    for post_quantum in ["FIRST", "SECOND"] {
      let (req_auth, accepted) = signed(raced, Some(post_quantum));
      auth
        .get_user_id_from_request_authentication(req_auth, IP)
        .await
        .unwrap();
      requests.push(accepted);
    }
    let second = requests.pop().unwrap();
    accept(&auth, requests.pop().unwrap()).await.unwrap();
    assert_eq!(logged(raced), [""; 0]);
    accept(&auth, second).await.unwrap_err();
    assert_eq!(logged(raced), [ANOTHER]);

    // An app logs those of a credential of its own by its name.
    let device = "logged-device";
    for proved in [Some("THEIRS"), None] {
      middleware::warn_post_quantum_refusal(
        "device key",
        device,
        proved,
      );
    }
    assert_eq!(
      logged(device),
      [ANOTHER, ALONE]
        .map(|m| m.replace("signing key", "device key"))
    );
  }

  /// The mark of a request which enrolls its key is shared by the
  /// clones of its [SignedBy] and [RequestAuthentication], and by
  /// the [AcceptedSignature] made of it before or after: an app's
  /// hook is handed one of them, the middleware keeps another. It is
  /// not what two are compared by.
  #[test]
  fn test_the_enrollment_mark_is_shared_by_clones() {
    let signed_by = SignedBy::new("KEY", Some(String::from("PQ")));
    let before = AcceptedSignature::of(
      &signed_by,
      String::from("example.com"),
      0,
      String::from("nonce"),
      String::from("signature"),
    );
    let req_auth =
      RequestAuthentication::PublicKey(signed_by.clone());
    let cloned = req_auth.clone();
    assert_eq!(before.enrollment(), None);
    assert!(format!("{signed_by:?}").contains("enroll: false"));
    assert!(format!("{before:?}").contains("enroll: false"));

    // Marked on the clone of a clone, as a hook's would be.
    let RequestAuthentication::PublicKey(handed) = cloned else {
      unreachable!()
    };
    handed.clone().enroll_when_accepted();

    let enrollment = Some((String::from("KEY"), String::from("PQ")));
    assert_eq!(before.enrollment(), enrollment);
    assert_eq!(before.clone().enrollment(), enrollment);
    for marked in [&signed_by, &handed] {
      assert!(marked.enroll.is_set());
      assert!(format!("{marked:?}").contains("enroll: true"));
    }
    let RequestAuthentication::PublicKey(kept) = &req_auth else {
      unreachable!()
    };
    assert!(kept.enroll.is_set());
    let after = AcceptedSignature::of(
      &signed_by,
      String::from("example.com"),
      0,
      String::from("nonce"),
      String::from("signature"),
    );
    assert_eq!(after.enrollment(), enrollment);
    assert!(format!("{after:?}").contains("enroll: true"));

    // Another request of the same keys is not marked, and equal.
    let other = SignedBy::new("KEY", Some(String::from("PQ")));
    assert!(!other.enroll.is_set());
    assert_eq!(other, signed_by);
    let unmarked = AcceptedSignature::new(
      "KEY",
      Some(String::from("PQ")),
      "example.com",
      0,
      "nonce",
      "signature",
    );
    assert_eq!(unmarked.enrollment(), None);
    assert_eq!(unmarked, after);
    // A request signed with the Ed25519 key alone has nothing to
    // enroll a key with, marked or not.
    let ed25519 = SignedBy::ed25519("KEY");
    ed25519.enroll_when_accepted();
    let accepted = AcceptedSignature::of(
      &ed25519,
      String::from("example.com"),
      0,
      String::from("nonce"),
      String::from("signature"),
    );
    assert_eq!(accepted.enrollment(), None);
  }

  #[tokio::test]
  async fn test_get_user_id_from_api_key_empty_whitelist_allows_all()
  {
    let auth = TestAuth::new();
    let user_id = auth
      .get_user_id_from_request_authentication(
        RequestAuthentication::PublicKey(SignedBy::ed25519("PUBKEY")),
        "8.8.8.8".parse().unwrap(),
      )
      .await
      .unwrap();
    assert_eq!(user_id, "user-of-PUBKEY");
  }
}
