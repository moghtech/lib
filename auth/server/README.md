# Mogh Auth Library

Provides trait-driven server and client implementations for robust application authentication. Compatible with axum.

- Local login with usernames and passwords
- OIDC / social login
- Two factor authentication with webauthn passkey or TOTP code
- JWT token generation and validation utilities
- Request rate limiting by IP for brute force mitigation (implement
  `general_rate_limiter`, it is off by default)
- Typescript types / client to layer with app-specific typescript client.

## Usage (Server)

Implement the necessary traits and mount the router.

### Implement AuthUserImpl

```rust
use mogh_auth_server::passkey::Passkey;

pub struct AuthUser(UserRecord);

impl mogh_auth_server::user::AuthUserImpl for AuthUser {
  fn id(&self) -> &str {
    &self.0.id
  }

  fn username(&self) -> &str {
    &self.0.username
  }

  fn hashed_password(&self) -> Option<&str> {
    if self.0.password.is_empty() {
      None
    } else {
      Some(&self.0.password)
    }
  }

  fn passkey(&self) -> Option<Passkey> {
    self.0.passkey.clone()
  }

  fn totp_secret(&self) -> Option<&str> {
    if self.0.totp_secret.is_empty() {
      None
    } else {
      Some(&self.0.totp_secret)
    }
  }

  /// Stored by `update_user_stored_totp`, required for recovery code logins.
  fn hashed_totp_recovery_codes(&self) -> &[String] {
    &self.0.hashed_totp_recovery_codes
  }

  /// ⚠️ The default is `true`: users enrolled in 2FA skip it when logging in
  /// through a login provider (and `POST /token`). Store it per user,
  /// defaulting to `false`, so their second factor protects every login.
  fn external_skip_2fa(&self) -> bool {
    self.0.external_skip_2fa
  }

  /// Disabled users are refused the auth management API (all but `GetUserId`).
  fn is_enabled(&self) -> bool {
    self.0.enabled
  }

  /// Admins can manage the login providers and trusted issuers over the API,
  /// which amounts to full control of the app (eg. repointing a provider
  /// logs its new issuer in as the linked users). With separate super
  /// admins, return `enabled && super_admin` here, as Komodo and Cicada do.
  fn is_admin(&self) -> bool {
    self.0.admin
  }

  fn is_workload(&self) -> bool {
    self.0.workload.is_some()
  }

  fn cidr_whitelist(&self) -> &[String] {
    &self.0.cidr_whitelist
  }

  /// The ids of the linked login providers. With them the server refuses to
  /// remove the user's only way to log in (`UnlinkLocalLogin` without a
  /// linked provider, `UnlinkExternalLogin` of the only one without a
  /// password). The default `None` checks nothing.
  fn external_login_provider_ids(&self) -> Option<&[String]> {
    Some(&self.0.linked_provider_ids)
  }
}
```

### Implement AuthImpl

`example/server/src/auth.rs` implements all of it against a database. The
essentials:

```rust
pub struct AppAuthImpl;

impl mogh_auth_server::AuthImpl for AppAuthImpl {
  /// Called for every request, keep it cheap.
  fn new() -> Self {
    Self
  }

  fn app_name(&self) -> &'static str {
    "AppName"
  }

  /// The origin the app is reached at, eg. `https://example.com`. The path
  /// the auth router is nested at is `path()`, "/auth" by default.
  fn host(&self) -> &str {
    &core_config().host
  }

  fn post_link_redirect(&self) -> &str {
    static POST_LINK_REDIRECT: LazyLock<String> =
      LazyLock::new(|| format!("{}/profile", core_config().host));
    &POST_LINK_REDIRECT
  }

  fn get_user(
    &self,
    user_id: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<BoxAuthUser>> {
    Box::pin(async move {
      Ok(Box::new(AuthUser(get_user(&user_id).await?)) as BoxAuthUser)
    })
  }

  /// Authenticates the requests of the app's own API
  /// (`middleware::authenticate_request::<AppAuthImpl, REQUIRE_USER_ENABLED>`).
  fn handle_request_authentication(
    &self,
    auth: RequestAuthentication,
    ip: IpAddr,
    require_user_enabled: bool,
    mut req: Request,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<Request>> {
    Box::pin(async move {
      // Verifies the credentials, and enforces the api key
      // and the user cidr whitelists.
      let user = get_user_from_request_authentication(
        &AppAuthImpl,
        auth,
        ip,
      )
      .await?;
      let user = get_user(user.id()).await?;
      if require_user_enabled && !user.enabled {
        return Err(
          anyhow!("User is not enabled")
            .status_code(StatusCode::FORBIDDEN),
        );
      }
      req.extensions_mut().insert(user);
      Ok(req)
    })
  }

  fn no_users_exist(
    &self,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<bool>> {
    Box::pin(async { no_users_exist().await.map_err(Into::into) })
  }

  /// A locked user (eg. a shared demo account, `__ALL__` for every user)
  /// changes none of its credentials through the management api and
  /// creates no api keys or signing keys (they would outlive the lock).
  /// It can still delete its keys.
  fn locked_usernames(&self) -> &'static [String] {
    &core_config().lock_login_credentials_for
  }

  /// Names the app keeps for itself, refused to sign ups (local and
  /// external) and renames after `validate_username`. Not at login: a
  /// user who had one before keeps logging in with it.
  fn validate_new_username(&self, username: &str) -> mogh_error::Result<()> {
    if RESERVED_USERNAMES.contains(&username) {
      return Err(anyhow!("Username is reserved").status_code(StatusCode::BAD_REQUEST));
    }
    Ok(())
  }

  fn registration_disabled(&self) -> bool {
    core_config().disable_user_registration
  }

  // =========
  // = STATE =
  // =========

  fn jwt_provider(&self) -> &JwtProvider {
    static JWT_PROVIDER: LazyLock<JwtProvider> = LazyLock::new(|| {
      // At least 32 random bytes, shared by all instances of the app.
      // Forced in `main` before serving, so a refused secret stops the
      // app at startup rather than the first request needing it.
      JwtProvider::try_new(core_config().jwt_secret.as_bytes(), JWT_TTL_MS)
        .expect("[FATAL] Invalid 'jwt_secret'")
        .with_iss(core_config().host.clone())
        .with_aud("AppName")
    });
    &JWT_PROVIDER
  }

  fn passkey_provider(&self) -> Option<&PasskeyProvider> {
    static PASSKEY_PROVIDER: LazyLock<Option<PasskeyProvider>> =
      LazyLock::new(|| {
        PasskeyProvider::new(&core_config().host)
          .inspect_err(|e| {
            warn!("Invalid 'host' for passkey provider | {e:#}")
          })
          .ok()
      });
    PASSKEY_PROVIDER.as_ref()
  }

  /// ⚠️ Without this nothing is rate limited, see "Rate limiting" below.
  fn general_rate_limiter(&self) -> &RateLimiter {
    static GENERAL_RATE_LIMITER: LazyLock<Arc<RateLimiter>> =
      LazyLock::new(|| RateLimiter::new(false, 10, Duration::from_secs(60)));
    &GENERAL_RATE_LIMITER
  }

  // ==============
  // = LOCAL AUTH =
  // ==============

  fn local_auth_enabled(&self) -> bool {
    core_config().local_auth
  }

  fn sign_up_local_user(
    &self,
    username: String,
    hashed_password: String,
    no_users_exist: bool,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
    Box::pin(async move {
      sign_up_local_user(
        username,
        hashed_password,
        no_users_exist || core_config().enable_new_users,
      )
      .await
      .map_err(Into::into)
    })
  }

  fn find_user_with_username(
    &self,
    username: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user = find_user_with_username(username)
        .await?
        .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  fn update_user_username(
    &self,
    user_id: String,
    username: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      update_user_username(&user_id, username).await.map_err(Into::into)
    })
  }

  fn update_user_password(
    &self,
    user_id: String,
    hashed_password: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      update_user_password(&user_id, hashed_password)
        .await
        .map_err(Into::into)
    })
  }

  // ==================
  // = EXTERNAL LOGIN =
  // ==================

  /// Providers from the app config file / env. Read only in the API.
  /// The reserved ids (`oidc`, `github`, `google`) keep the original
  /// callback paths, eg. `/auth/oidc/callback`.
  fn static_external_providers(&self) -> Vec<ExternalLoginProvider> {
    let config = core_config();
    vec![ExternalLoginProvider {
      id: ExternalLoginKind::Oidc.reserved_id().to_string(),
      name: String::from("OIDC"),
      registration_disabled: false,
      slug: String::new(),
      token_exchange: Default::default(),
      config: ExternalLoginProviderConfig::Oidc(config.oidc.clone()),
    }]
  }

  /// Providers stored in the database, managed by admins over the API
  /// (`ListExternalLoginProviders`, `CreateExternalLoginProvider`, ...).
  /// The config includes the client secret, encrypt it at rest.
  /// Called by unauthenticated requests, serve it from a cache.
  fn list_external_providers(
    &self,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Vec<ExternalLoginProvider>>,
  > {
    Box::pin(async move {
      list_stored_login_providers().await.map_err(Into::into)
    })
  }

  // create_external_provider, update_external_provider,
  // delete_external_provider (which also removes the links to it)

  /// ⚠️ External user ids are only unique per provider,
  /// always match on both the provider id and the external id.
  fn find_user_with_external_login(
    &self,
    provider_id: String,
    external_id: String,
  ) -> mogh_auth_server::DynFuture<
    mogh_error::Result<Option<BoxAuthUser>>,
  > {
    Box::pin(async move {
      let user =
        find_user_with_external_login(&provider_id, &external_id)
          .await?
          .map(|user| Box::new(AuthUser(user)) as BoxAuthUser);
      Ok(user)
    })
  }

  // sign_up_external_user, sync_external_user, link_external_login,
  // unlink_external_login, unlink_local_login

  // =======
  // = 2FA =
  // =======

  // update_user_stored_passkey, remove_user_stored_totp,
  // update_user_external_skip_2fa

  fn update_user_stored_totp(
    &self,
    user_id: String,
    encoded_secret: String,
    hashed_recovery_codes: Vec<String>,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      // Store the recovery codes too, `hashed_totp_recovery_codes`
      // returns them for recovery code logins.
      update_user_totp(&user_id, encoded_secret, hashed_recovery_codes)
        .await
        .map_err(Into::into)
    })
  }

  /// A recovery code was used, it can't be used again. ⚠️ Remove it only if
  /// it is still there, in one conditional statement, and fail if it wasn't:
  /// another login used it, maybe on another instance. The server serializes
  /// the recovery code logins of a user within one instance only.
  fn remove_totp_recovery_code(
    &self,
    user_id: String,
    hashed_code: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      // eg. UPDATE ... WHERE id = ? AND <codes contain the hash>
      if remove_user_recovery_code_if_present(&user_id, &hashed_code).await? {
        Ok(())
      } else {
        Err(
          anyhow!("Invalid recovery code")
            .status_code(StatusCode::UNAUTHORIZED),
        )
      }
    })
  }

  // ============
  // = API KEYS =
  // ============

  // create_api_key, delete_api_key

  /// The server refuses unknown, disabled and expired keys without a bcrypt,
  /// then verifies the secret against the hash (`get_api_key`), and finds
  /// the owner of a key to delete it
  /// (`get_api_key_owner_id`) with this. Find disabled and expired keys too.
  fn find_api_key(
    &self,
    key: String,
  ) -> mogh_auth_server::DynFuture<mogh_error::Result<Option<StoredApiKey>>> {
    Box::pin(async move {
      let api_key = find_api_key(&key).await?.map(|key| StoredApiKey {
        user_id: key.user_id,
        hashed_secret: key.hashed_secret,
        // `true` for an app whose keys can't be disabled
        enabled: key.enabled,
        // unix milliseconds, 0 for never
        expires: key.expires,
        cidr_whitelist: key.cidr_whitelist,
      });
      Ok(api_key)
    })
  }

  // signing keys: signing_keys_enabled (and extra_hosts, for more hosts
  // than `host`), create_signing_key (public keys unique across all
  // users, stored with the post-quantum fingerprint it is given),
  // find_signing_key (disabled and expired keys too, as find_api_key,
  // with the stored fingerprint), pin_signing_key_post_quantum (sets
  // the fingerprint of a key which has none, and returns the one the
  // key has after), delete_signing_key
}
```

`CreateApiKey` / `CreateSigningKey` take an `expires` (unix milliseconds, `0`
for never) and a `cidr_whitelist` (trimmed, empty and repeated entries dropped,
at most `validations::MAX_CIDR_WHITELIST_ENTRIES` = 64, else `400`, then
`AuthImpl::validate_cidr_whitelist`), which the server passes to
`create_api_key` / `create_signing_key`. That is
`validations::normalize_cidr_whitelist(&auth, whitelist)`: normalize the
whitelists the app sets itself (a user's, a device's) with it too, so they
follow the same rules.
The defaults of `get_api_key` and `get_signing_key` refuse a disabled
(`StoredApiKey::enabled` / `StoredSigningKey::enabled` false) or expired key
with `401 Invalid client credentials`, uncounted by the rate limiter, and a
script still polling with the key doesn't lock out its ip. A signing key is
refused after the request's signature verified (no guess). An api key is
refused before its secret is verified, whatever the secret: the key opens
nothing, so a guess at its secret gains nothing, and the refusal costs no
bcrypt (a leaked key its owner disabled, or which expired, can't be replayed to
spend the bcrypt budget of the live keys). `get_api_key_owner_id` /
`get_signing_key_owner_id` still find such a key for `DeleteApiKey` /
`DeleteSigningKey`. A key which doesn't exist gets the same `401` right away,
without a bcrypt: key ids are random, listed by the UIs and logged at creation,
so whether one exists (or can be used) is no secret, and only a request naming a
usable key costs the server a bcrypt (made up keys can't spend the budget of the
real ones). It counts, like a wrong secret.
An app with checks of its own overrides `get_api_key` / `get_signing_key`: it
finds the key, authenticates it with `middleware::verify_api_key` /
`middleware::verify_signing_key` (which refuse disabled and expired keys, and
verify the secret), then refuses what it refuses with the same `401`. ⚠️ An
override which doesn't use them checks the secret, `enabled` and the expiry
itself, the server checks them nowhere else. An override of `get_signing_key`
also compares the post-quantum key the request is signed with
([Post-quantum signatures](#post-quantum-signatures)): a `StoredSigningKey`
doesn't convert into the key it returns.

An app which mints api keys outside the management api (eg. a CLI writing one
to the app's database directly) makes them with
`api_key::generate_api_key_parts(auth.api_key_secret_length(),
auth.api_secret_bcrypt_cost())`: the key and the bcrypt hash of the secret to
store as `create_api_key` stores them, and the secret to show once. It runs
bcrypt on the calling thread.

### Nest the router

Requires Session middleware layer on or outide the auth api router.

```rust
struct MemorySessionConfig;

impl mogh_server::session::SessionConfig for MemorySessionConfig {
  fn host(&self) -> &str {
    &core_config().host
  }
  fn host_env_field(&self) -> &str {
    "APP_HOST"
  }
}

axum::Router::new()
  .nest("/auth", mogh_auth_server::api::router::<AppAuthImpl>())
  .layer(mogh_server::session::memory_session_layer(MemorySessionConfig))
```

### Rate limiting

⚠️ **Nothing is limited by client ip unless the app implements
`AuthImpl::general_rate_limiter`.** The default is a disabled limiter (a warning
is logged once when it is used), so password and api key guesses are
unlimited:

```rust
fn general_rate_limiter(&self) -> &RateLimiter {
  static LIMITER: LazyLock<Arc<RateLimiter>> =
    LazyLock::new(|| RateLimiter::new(false, 10, Duration::from_secs(60)));
  &LIMITER
}
```

- It counts failed authentication by client ip (IPv6 clients per /64): invalid
  tokens, api keys and signatures presented to `authenticate_request` and the
  management api, second factors, external logins and token exchanges. Local
  logins too, unless `local_login_rate_limiter` gives them their own, and
  `/token` exchanges unless `token_exchange_rate_limiter` does.
- The login steps checking a secret which can be guessed (`LoginLocalUser`,
  `CompleteTotpLogin`, `CompleteTotpRecoveryLogin`, `CompletePasskeyLogin`)
  count strictly, so a burst of concurrent attempts can't go past the limit
  either.
- Failed TOTP and recovery codes are also capped per user, whatever the ip
  limiter (the disabled default included), the session or the client ip:
  `MAX_SECOND_FACTOR_FAILURES` (10) per `SECOND_FACTOR_FAILURE_WINDOW`
  (15 minutes), then `429 Too Many Requests` (`api::login::totp`). Only a client
  which passed the first factor can send codes, but whoever holds it can keep
  the user's second factor locked this way: the user or an admin then changes
  the password, or unlinks the external login. A first factor's codes are only
  accepted for 10 minutes after it passed, so the ones passed before the change
  stop at most 10 minutes after it, and the user's codes are accepted again
  once their failures leave the window (at most 25 minutes after the change).
  The count is kept in process memory, so each instance of a replicated app
  allows this many, and a restart starts over.
- Requests without any credentials are never counted, nor are refusals which
  are not guesses: an authentic token which only expired, an api key which is
  disabled or expired (whatever the secret sent with it), a signing key which is
  (its signature verified), an `Authorization` header of another scheme than
  `Bearer` alone (eg. a proxy's basic auth, refused `401 Unsupported
  authorization scheme`), and server errors. An app marks its
  own such refusals in `handle_request_authentication` /
  `get_user_id_from_request_authentication` with `mogh_error::Error::uncounted`
  (a session it ended, a workload user out of sync with its rule): every tab or
  device still sending such a token, often behind one ip, would otherwise lock
  that ip out of logging in.
- The client ip is taken from forwarding headers only when the request comes
  from a trusted proxy (`mogh_server`'s `trusted_proxies`, private ranges by
  default).

### Login starts

Starting an external login needs no credentials, and holds a login session
until the provider's callback. A session store is bounded (`mogh_server`'s in
memory store drops the sessions closest to expiry once it holds
`max_sessions`), so a flood of login starts would push the logins of real users
out of it: logins at the provider, second factors waiting to be typed in. So
`AuthImpl::login_start_limiter` limits, on by default:

- the external login and link starts (`/{slug}/login`, `/{slug}/link`) of each
  client ip: 30 at once, then one more every 2 seconds (refilled evenly over a
  minute). IPv6 clients count per `/64`, and the `/64`s of a `/48` share 16
  times that on top. The link routes create no session, but continue the one
  `BeginExternalLoginLink` created;
- the management requests which begin a login session (`BeginExternalLoginLink`,
  `BeginPasskeyEnrollment`, `BeginTotpEnrollment`) of each user: 10 at once,
  refilled over the same minute.

A refused start is `429 Too Many Requests` with `Retry-After`, which the login
routes send to the login page like their other failures (see [Failed external
logins](#failed-external-logins)). Keep the client limit well below what the
session store holds. A browser request for a login route which isn't a
navigation to it (`Sec-Fetch-Mode` / `Sec-Fetch-Dest`, eg. an image of another
site) can't start a login anyways, and is refused with `403` before it counts,
so other sites can't use up the allowance of their visitors' ip.

```rust
fn login_start_limiter(&self) -> &LoginStartLimiter {
  static LIMITER: LazyLock<LoginStartLimiter> = LazyLock::new(|| {
    // Per client, per user, refilled over the window.
    // `LoginStartLimiter::disabled()` turns both off.
    LoginStartLimiter::new(30, 10, Duration::from_secs(60))
  });
  &LIMITER
}
```

### Login sessions

- Passwords are hashed with bcrypt, which only uses their first 72 bytes: sign
  up and `UpdatePassword` refuse longer ones (`validations::MAX_PASSWORD_BYTES`),
  rather than letting two passwords differing after 72 bytes both work.
- bcrypt runs off the async runtime, at most one per available core at a time
  for the logins, sign ups and password changes together (api key secrets have
  a budget of their own). An app which sets passwords itself (an admin creating
  a user with one) hashes them with
  `mogh_auth_server::hash_password(password, auth.local_auth_bcrypt_cost())`,
  which takes its turn on the same budget.
- The session id is cycled when the first factor passes (the password, or an
  external login), and when a link of an external login is begun
  (`BeginExternalLoginLink`), so a session id planted in the browser beforehand
  (eg. a cookie set by a sibling subdomain) can't be used to complete the login,
  or to start the link. The client must keep the cookie of the response (a
  browser `fetch` with `credentials: "include"` does).
- The second factor (passkey, TOTP or recovery code) of a login has to be
  completed within 10 minutes of its first factor, after that the login starts
  over. Requests anybody holding the cookie can send, which find nothing in
  flight on the session (a callback or `/link` without a flow started,
  `ExchangeForJwt` without a login), leave the session unchanged, so they don't
  extend its expiry.
- Each step stored on the session keeps it for the step's whole time, however
  short the session layer's idle expiry (`SessionConfig::expiry_seconds`,
  3 minutes by default): an external login in flight at the provider and a link
  (10 minutes, `Session::MAX_EXTERNAL_LOGIN_AGE` / `MAX_EXTERNAL_LINK_AGE`), the
  second factor (10 minutes), a TOTP or passkey enrollment (10 minutes). The
  session then expires at that time (`Expiry::AtDateTime`) rather than when it
  idled, unless it lives longer already. A login completed at the provider's
  callback is redeemed (`ExchangeForJwt`) within 2 minutes, in that window.
- A TOTP or passkey enrollment (`BeginTotpEnrollment` / `BeginPasskeyEnrollment`)
  can only be confirmed by the user who began it: the management api
  authenticates by the `Authorization` header, not the session cookie.

### Disabled users

Implement `AuthUserImpl::is_enabled` to disable users. Disabled users can still
log in (to see that they are disabled), and are refused the whole auth management
api except `GetUserId`: no api keys, no changes to how they log in, and a disabled
admin no longer manages login providers or trusted issuers. A link of an external
login they began before being disabled is refused as well, when it is started
(`/link`) and when the provider's callback would complete it. Refusing them the
app's own api is `handle_request_authentication`'s `require_user_enabled`.
The user of a workload rule is disabled along with the rule or its issuer
(`sync_workload_users`), and can't exchange tokens while it is.

### App tokens

The tokens issued by `JwtProvider` are standard JWTs: `iat` / `exp` are unix
timestamps in **seconds** (RFC 7519), validated with 10 seconds of clock skew
tolerance. Tokens issued before 4.0 carried milliseconds and are rejected, so
users have to log in once after upgrading. Since 8.0 each token also carries a
random `jti`, so no two are the same (two logins of one user in one second
were); it isn't checked, and tokens without one stay valid.

⚠️ They are signed with the secret the `JwtProvider` is built with: anyone who
knows it, or guesses it offline from any token they got, can issue tokens for
any user. Use a random secret of at least 32 bytes (`openssl rand -base64 48`),
shared by all instances of the app, and build the provider with
`JwtProvider::try_new`, which refuses shorter ones (`JwtProvider::new` logs a
warning). Build it at startup and refuse to start on its error, which names the
minimum and never the secret: a provider built lazily would only fail at the
first request needing it. With an empty secret no token is issued or accepted.
Generating a random secret when none is configured also works, users are then
logged out on restart.

The `Header` and `Validation` of `JwtProvider::with_header` / `with_validation`
are those of the `jsonwebtoken` crate, which is re-exported as
`mogh_auth_server::jsonwebtoken`. Use the re-export to name them, and to sign
tokens in the tests of an app (eg. a session of any age): the app then needs no
`jsonwebtoken` dependency of its own, which would have to stay at the same
version.

### Reauthentication

Requests of the management API which change how a user can log in (username,
password, 2FA, linked logins, new api keys and signing keys), or how anybody
can (login providers, trusted issuers), are only accepted with a token from a
login in the last 15 minutes, so a token which leaked is not enough to take the
account over for good. Reading, `GetUserId` and deleting api keys or signing
keys are not affected.

```rust
/// Seconds. `0` disables the check for sessions (api keys and signing keys
/// stay refused).
fn reauthentication_window_secs(&self) -> u64 {
  15 * 60
}
```

- Older tokens get `403 Forbidden` with a message starting with
  `mogh_auth_client::api::manage::REAUTHENTICATION_REQUIRED`
  (`isReauthenticationRequired(e)` in the typescript client). The user logs in
  again, including their second factor (a provider login may ask for neither,
  see below), and retries. `mogh_ui` does this on
  its own: it tells the user why and sends them to `/login?backto=<page>`
  (`setOnReauthenticationRequired` to change that).
- Api keys and signing keys are not a login, and are always refused the
  account requests, whatever the window (`0` included): a leaked key must not
  be able to set a
  password, unenroll 2FA or mint a replacement key. The requests which manage
  resources rather than the caller's account — the login providers and
  trusted issuers, whose handlers require an admin — take them, so an admin's
  key can run Terraform against them; whether keys reach the management api
  at all is the app's `get_user_id_from_request_authentication`.
- The time of a login is the `iat` of the `JwtProvider` token it issued, with
  the 10 seconds of clock skew its validation tolerates (instances behind a
  load balancer). Other tokens which `get_user_id_from_request_authentication`
  accepts have no known login and count as api keys: they are refused the
  account requests whatever the window, and may make only the resource
  requests.
- A token from a [token exchange](#token-exchange-rfc-8693) (`/token`, or
  `ExchangeExternalForJwt` without a second factor) counts as a login when the
  provider authenticated the user, not when it was exchanged: the provider
  token's `auth_time`, else its `iat` (the app token's `auth_time` claim,
  `JwtClaims::authenticated_at`). A provider token can be exchanged again until
  it expires, so a leaked old one gets the app but not the account. Exchange a
  freshly issued provider token for these requests. ⚠️ A fresh token is not
  a fresh login: identity providers with single sign-on sessions issue new
  tokens silently, which keep the original `auth_time`. A token without
  `auth_time` (which OIDC only requires when it is requested, eg. with
  `max_age`, and some providers like Google leave out otherwise) counts from
  its `iat` though, so a silently issued or refreshed one does count as a
  fresh login. To get a recent login through token exchange, the client must make
  the provider authenticate the user again, eg. with OIDC `prompt=login` or
  `max_age=0` on the authorization request.
- ⚠️ A browser login through an external provider (OIDC, Google, GitHub:
  `/external/{slug}/login`, also the one a provider user makes to log in
  again) counts as a fresh login at its callback, also when the provider
  answered from its single sign-on session without asking the user for
  anything: the server sends no `prompt=login` / `max_age` and reads no
  `auth_time` there. So for a provider user who logs in without a second
  factor in the app (`external_skip_2fa`, on by default, or none enrolled) the
  window is only as strong as the provider's session: whoever can make their
  browser log in again (script on the app's origin, a browser left unlocked)
  gets a recent login without their credentials. A second factor in the app
  (`external_skip_2fa` off, with one enrolled) is asked at every such login
  and closes it, and so does a provider configured to authenticate the user at
  every login of the app (a short or no SSO session for its client). Local
  logins need the password, token exchange counts from the provider token's
  `auth_time` (above).

#### Gating app writes

The window protects the management API. Requests of the app's own api can mint
or widen lasting access as well: creating a user with admin rights, an api key
for another user, an onboarding key, widening a cidr whitelist, re-enabling a
key. Hold those to the same window for sessions with
`middleware::require_recent_login`, which answers the same `403` (so
`isReauthenticationRequired(e)` recognizes it):

```rust
use mogh_auth_server::middleware::{AuthenticatedAt, require_recent_login};

async fn write_handler(
  Extension(user): Extension<User>,
  AuthenticatedAt(authenticated_at): AuthenticatedAt,
  Json(request): Json<WriteRequest>,
) -> mogh_error::Result<Response> {
  if mints_or_widens_access(&request) {
    require_recent_login(&AppAuthImpl, authenticated_at)?;
  }
  // ...
}
```

- `middleware::authenticate_request` attaches `AuthenticatedAt` to every
  request it authenticates (after `handle_request_authentication`, which may
  attach its own for a token of the app's whose login it knows):
  `Some(login)` for a session token, the same time the management API checks,
  `None` for api keys and signing keys. A middleware of the app's own built on
  `authenticate_user` gets it from `Authenticated::finish`; any other has to
  attach it, or the extractor refuses the request (`401`).
- Api keys and signing keys pass: they are the automation credentials, and what
  they may do in the app's api is the app's call (the management API refuses
  them the account requests). Narrowing access (deleting a key, disabling a
  user, removing whitelist entries) needs no recent login from anybody.
- `0` (`reauthentication_window_secs`) turns the check off for the app's
  requests too.
- `mogh_ui` sends the user to log in again on this `403` for the management
  requests it makes (`useManageAuth`). The app's own write hooks check
  `isReauthenticationRequired(e)` the same way.

### Failed external logins

External logins are browser navigations. By default a failure (registration
disabled, not in an allowed group, denied at the provider, ...) answers with the
JSON error, which the user sees as a blank page of JSON. Configure where to
send them instead:

```rust
fn external_login_error_redirect(&self) -> Option<&str> {
  // https://example.com/login
  Some(&LOGIN_PAGE)
}
```

Failed logins then redirect to `{login page}?login_error=<reason>`, failed links
to `{post_link_redirect}?link_error=<reason>`. A request to a `/link` route
without a link begun on the session (`BeginExternalLoginLink`) is no link, and
fails to the login page. A link is begun for one provider
(`BeginExternalLoginLink { slug }`, the slug of `/external/{slug}/link`), and
the `/link` of another provider refuses it: `/link` is a plain GET any page
can make the browser send, and must not start the link at a provider of that
page's choosing. The link begun on the session is used up by the first `/link`
request, whatever its outcome, and refused once it is older than 10
minutes. Server errors are logged, and the redirect reports them
only as "Login failed, see the server logs for details". Without the redirect,
the JSON error of a server error carries the full trace like every other
`mogh_error` response, unless the app hides it with
`mogh_error::set_server_error_detail`.

An error the provider answers the login with (`?error=` on the callback, RFC
6749 section 4.1.2.1) is only taken once the callback's `state` matched the
login the session started: anybody can send a browser to the callback with an
error of their choosing, which is a "State mismatch". It is reported as "Login
was denied at the provider" (`access_denied`) or "Login was not completed at the
provider", never with its text, and its code is logged (some are configuration
errors, eg. `invalid_scope`).

The `mogh_ui` `useAuthState` hook shows both as a notification. Anybody can
send a user a link to the app with a made up reason, so the reason itself is
only shown after a flow the same tab started through `mogh_ui` (`externalLogin`,
`LoginPage`, `LinkedLogins`) within the last 30 minutes, and a generic message
otherwise. After a failed login `LoginPage` doesn't redirect to the provider on
its own again, which would only fail again, in a loop.

The requests of a callback to the provider (the code exchange, user info) are
given 30 seconds each, 10 of them to connect, and redirects are not followed. A
provider which accepts the connection but never answers fails the login after
that, instead of leaving the callback hanging. Loading its discovery data is
given 15 seconds (see [Workload identity](#workload-identity)). At most 1 MiB of
any of its responses (discovery, keys, token, user info) is read: a larger one
fails the request unread.

The external login routes are plain `GET`s, which any web page a user visits
can send from their browser. Only the failures of a callback which redeems a
code (and the login rules after it) count against the client ip in
`general_rate_limiter`. An unknown provider, or a login or link which was never
started on the session, is refused without counting it, so it can't lock the
ip out. Starting a login or link takes one of the client's [login
starts](#login-starts). A code the provider refuses (expired, used already, made
up: `invalid_grant`), or an ID token which fails verification, is a failure of
the user (`401`, with what the provider reported), for every provider kind;
the provider refusing the app's configuration (`invalid_client`,
`unauthorized_client`, `unsupported_grant_type`, `invalid_scope`, Github's
`incorrect_client_credentials` / `redirect_uri_mismatch`) or not answering is a
server error, which is not counted.

The `redirect` of `/{slug}/login?redirect=` (where the browser lands after the
login) must be on the app's host and at most 2048 characters, otherwise the
login ends at `host`. The login's query (`redeem_ready=true`, `totp=true`,
`passkey=...`) goes before its fragment.

A new external user is signed up with the provider's name for them if it passes
`validate_username` and `validate_new_username`, else with that name reduced to
`[a-zA-Z0-9._@-]` (`John Smith` becomes `John-Smith`), else with a name made
from the provider's slug (`github-x8k2...`). A taken name gets a random suffix,
and has to pass both with it.

### Login records

The server logs every login. For the app's own audit trail, implement
`record_login`: it is called once per login, at the step which grants it (a
local sign up or login once the password, and any second factor, is verified;
an external sign up or login at the provider's callback, or once its second
factor is complete; a token exchange when the token is issued — an
`ExchangeExternalForJwt` can end in a second factor too), after the hooks the
login needed (`sign_up_local_user` / `sign_up_external_user`,
`sync_external_user`, `get_or_create_workload_user`) and immediately before the
session or token is issued. An error fails the login; by then a one-time
credential (a TOTP step, a recovery code) may be consumed, so an app whose
recording can fail should log and continue instead.

The exception to "immediately before": an external login completed at the
provider's callback without a second factor is recorded at the callback, and
its session jwt is only issued when the app redeems it (`ExchangeForJwt`), up
to 2 minutes later, or never when it isn't redeemed. Its `token_expires` is
the callback time plus the ttl, the jwt expires up to 2 minutes after it.

```rust
fn record_login(&self, login: Login) -> DynFuture<mogh_error::Result<()>> {
  // login.user_id, login.username, login.ip,
  // login.second_factor: Option<Passkey | Totp | TotpRecovery>,
  // login.kind: Local | Provider { provider_id, provider_name }
  //   | Workload { issuer_id, issuer_name, rule_id, rule_name }, and
  // login.token_expires: when the issued session jwt or exchanged
  //   token expires (unix seconds) — a workload rule's
  //   `token_ttl_secs` capped at the app ttl, everything else the
  //   app ttl. Stamp it on the record to show how long each
  //   granted credential lives.
  Box::pin(async move { audit(login).await })
}
```

Refused logins (a wrong password, a token no provider accepts) are not
reported: the server rate limits and logs them.

### Credential changes

A user who changes the password (or enrolls a second factor) because a token
of theirs leaked expects that token to stop working. Once `UpdatePassword`,
`ConfirmTotpEnrollment`, `UnenrollTotp`, `ConfirmPasskeyEnrollment`,
`UnenrollPasskey`, `UnlinkLocalLogin`, `UnlinkExternalLogin` or
`UpdateExternalSkip2fa` stored its change, the server calls
`credentials_changed(user_id, change, kept_jwt)`: end the user's other sessions
there, keeping `kept_jwt` (the session which made the change). Eg. store a
cutoff with the user and refuse older tokens in
`get_user_id_from_request_authentication`, uncounted:

```rust
fn credentials_changed(
  &self,
  user_id: String,
  _change: CredentialChange,
  kept_jwt: Option<String>,
) -> DynFuture<mogh_error::Result<()>> {
  Box::pin(async move {
    // Tokens carry whole seconds: those of this second stay valid,
    // so a login right after the change works.
    let valid_after = unix_timestamp_secs();
    end_sessions(&user_id, valid_after, kept_jwt.map(sha256_hex)).await
  })
}
// In get_user_id_from_request_authentication, for a jwt:
// claims.iat < user.sessions_valid_after && hash(jwt) != user.kept
//   => Err(anyhow!("The session has ended").status_code(401).uncounted())
// and the keys as the default does it:
//   auth => middleware::get_key_user_id(self, auth, ip)
```

`UpdateExternalSkip2fa` is reported whichever way it was set
(`CredentialChange::ExternalSkip2faChanged { external_skip_2fa }`). End the
user's other sessions when it is turned off (`external_skip_2fa: false`): the
user turns it off so that a provider login alone (a leaked provider account or
ID token) no longer gets in, and a session such a login opened before would
otherwise keep working until its token expires. Turned on, the logins get
weaker and no session has to end for it.

The default does nothing (sessions end when their tokens expire). An error of
the hook fails the request after the change was stored, except for
`ConfirmTotpEnrollment`, whose response carries the recovery codes (shown only
once): its error is logged and the codes returned. A passkey login stores the
passkey's new counter with `update_user_passkey_counter` (defaults to
`update_user_stored_passkey`), which is no credential change.
Each token carries a random `jti`, so two logins of one user in the same
second are two tokens, and a kept token keeps no other. Tokens carry whole
seconds: a cutoff at the change's second keeps the tokens issued in it (a
login right after the change works), one at the next second ends them (and
refuses a login right after the change until then).

### Request context

The hooks which write (`create_external_provider`, `update_trusted_issuer`,
`create_api_key`, `update_user_password`, ...) take what they store, not who
asked for it. For the app's audit rows, `mogh_auth_server::request_context()`
returns the request the server is handling when the hook runs:

```rust
fn update_trusted_issuer(
  &self,
  issuer: TrustedIssuer,
) -> DynFuture<mogh_error::Result<()>> {
  // ip: the client ip; method: the request by its wire name
  // ("UpdateTrustedIssuer", "LoginLocalUser", "ExternalCallback",
  // "TokenExchange"); user_id: who it authenticated as (management
  // requests).
  let context = mogh_auth_server::request_context();
  Box::pin(async move { store_and_audit(issuer, context).await })
}
```

- The router scopes it (a tokio task-local) around every request of the auth
  api, and the server carries it into the task it runs a trusted issuer update
  in (the store and the sync, completed even when the request is dropped). A
  task the app spawns doesn't inherit it: read it first. Outside of the
  auth api (the app's own routes, a background
  task, a helper of the server called directly) it is `None`;
  `scope_request_context` gives such code one, eg. in tests.
- `method` is a login or management request's type once its body is read.
  Before (while a management request authenticates, in
  `get_user_id_from_request_authentication`) it is `context::LOGIN` /
  `context::MANAGE`. The external login routes are `ExternalLogin`,
  `ExternalLink` and `ExternalCallback`, `POST /token` is `TokenExchange`.
- `user_id` is set once a management request authenticated (and by
  `middleware::authenticate_user` + `Authenticated::finish`, eg. the supporter
  api). Logins leave it `None`: their hooks take the user as an argument, and
  `record_login` gets the `Login`.
- The server reads no request body for it: the signed request checks (body
  read after the timestamp) stay as they are.

### Signing keys

A signing key is a key pair registered with the user (`CreateSigningKey`,
`DeleteSigningKey`): the server stores its public key, and clients sign each
request with its private key instead of sending a secret. An api key
(`CreateApiKey`) is the key + secret sent as they are (`X-API-KEY` /
`X-API-SECRET`). The keys are Ed25519 keys, and the server verifies a
signature with a public key alone, the one the request names, which the app
then looks up among the stored ones (`get_signing_key`): the server holds no
key of its own for this, and nothing it holds could sign a request for a
client.

A request authenticates with one credential, looked at in this order: a jwt
(`Authorization: Bearer <jwt>`, or the jwt without a scheme), the api key, the
signature. An `Authorization` of another scheme is no credential of the server
and is passed over: behind a reverse proxy doing basic auth which passes its
`Authorization: Basic ...` on (nginx `auth_basic`, Traefik `basicauth`), api
key and signed requests still authenticate. Sent alone, it is refused with
`401 Unsupported authorization scheme` (uncounted). `extract_request_jwt`, for
a caller which takes a jwt only, refuses it the same way.

Signing keys are off by default, enable them with
`AuthImpl::signing_keys_enabled` (which needs `AuthImpl::host`):

```rust
fn signing_keys_enabled(&self) -> bool {
  true
}

/// More origins than `host` clients reach the app at and sign requests
/// for, eg. an address inside the network.
fn extra_hosts(&self) -> &[String] {
  &core_config().extra_hosts
}
```

Check the origins when the app starts: one a host can't be read from (it has
no scheme) otherwise only shows in the log, and as a `401` to every client
signing for it (a `500`, when no origin is usable).

```rust
let hosts = mogh_auth_server::middleware::check_signed_request_hosts(&auth)?;
info!("Signed request hosts: {hosts:?}");
```

The rust client has the helpers behind its `pki` feature:
`mogh_auth_client::signature::signed_request_headers_for_url` signs a request
for the host, path and query of the url it is sent to.

```rust
let url = reqwest::Url::parse(&format!("{address}/read/GetVersion"))?;
let body = serde_json::to_vec(&GetVersion {})?;
let mut request = reqwest
  .post(url.clone())
  .header("content-type", "application/json")
  .body(body.clone());
for (header, value) in
  signed_request_headers_for_url(&private_key, "POST", &url, &body)?
{
  request = request.header(header, value);
}
```

Where a proxy in front of the server changes the path (it strips a prefix),
sign the path the server receives: `signed_request_headers` takes the host
(`url_host` of the address) and the path and query on their own.

- A signed request carries six headers: `X-API-PUBLIC-KEY` (the public key of
  the signing key, base64 spki der), `X-API-PQ-PUBLIC-KEY` (the ML-DSA-65
  public key which goes with it, base64 spki der: 2632 characters),
  `X-API-HOST` (the host the request is signed for), `X-API-TIMESTAMP` (unix
  milliseconds), `X-API-NONCE` (a random value of 16 to 64 characters of
  `A-Z a-z 0-9 - _`, new for every request) and `X-API-SIGNATURE` (the base64
  of the 64 byte Ed25519 signature followed by the 3309 byte ML-DSA-65
  signature: 4500 characters). Each has one form the server accepts and is
  given once (the timestamp in plain digits, the public keys as they are
  stored), so a request has one spelling. A request signed with the Ed25519
  key alone carries five: no `X-API-PQ-PUBLIC-KEY`, and the base64 of the 64
  byte signature. Which keys may still sign that way:
  [Post-quantum signatures](#post-quantum-signatures).
- The two signatures are each over these lines, joined by `\n` without a
  trailing one:

  ```text
  MOGH2-ED25519-MLDSA65
  {public key}
  {post-quantum fingerprint}
  {host}
  {method}
  {path_and_query}
  {timestamp}
  {nonce}
  {sha256(body) hex}
  ```

  The public key is the value of `X-API-PUBLIC-KEY`, and the fingerprint the
  base64 of the sha256 of the ML-DSA-65 public key (the spki der
  `X-API-PQ-PUBLIC-KEY` encodes): each signature covers both keys, so neither
  is good next to another key. The signature of the Ed25519 key alone is
  over the lines from the host on, below another first line:

  ```text
  MOGH1-ED25519
  {host}
  {method}
  {path_and_query}
  {timestamp}
  {nonce}
  {sha256(body) hex}
  ```

  Which of the two a request is signed with is said by `X-API-PQ-PUBLIC-KEY`
  alone, and no signature of the one verifies as the other, in whole or in
  part. The rest is the same for both,
  eg. `example.com`, `GET`, `/api/notes?page=2`, `1718000000000`,
  `0123456789abcdef0123456789abcdef`, `e3b0c442...b855` (no body): the host
  the request is made for (the value of `X-API-HOST`), the method as it is
  sent (methods are case sensitive), the path and query, the timestamp in unix
  milliseconds (the value of `X-API-TIMESTAMP`), the nonce (the value of
  `X-API-NONCE`) and the lowercase hex sha256 of the body (of empty input for
  no body, and for a CONNECT request over HTTP/2 or later, eg. a websocket,
  whose body is the tunnel). Sign the body exactly as sent, and the path and
  query as the server receives them: percent encoded, without scheme, host
  and fragment (it is the same over HTTP/2). So the headers are made for each
  request, they can't be default headers of a client.
- The host is the lowercase `host[:port]` of the address the client uses,
  without the port when it is the default of the scheme
  (`signature::url_host`): `example.com` for `https://example.com`,
  `10.0.0.5:9120` for `http://10.0.0.5:9120`. Credentials in a client's
  address (`https://user:password@example.com`, for a proxy doing basic auth)
  are no part of the host: the Rust client sends them as `Authorization:
  Basic`, which the server passes over next to a signature (the TS client
  refuses such an address, `fetch` does not send one: it takes the header
  instead). An origin the server is configured with carries none. The server
  accepts a request signed for `AuthImpl::host` or one of
  `AuthImpl::extra_hosts` (both origins, like `https://example.com`), and no
  other: the same public key can be registered at another server, and a
  request made for that one is not a request for this one. What the server
  goes by is the host the client signed (`X-API-HOST`, which the signature
  covers), never where the request arrived (its `Host` header): whoever passes
  a request on to another server sets that too. So it doesn't matter what a
  proxy does to that header, but every address clients sign requests for has
  to be `host` or one of `extra_hosts`.
- The host is all that tells one server from another: list origins which are
  this server's alone. Never the address of another server (a request signed
  for it would be accepted here too), and mind names several deployments
  share (a service name used in two networks, `localhost`). The hosts are not
  secret: the answer to a request signed for another host tells whoever asks
  whether a host is one of them.
- A request signed for another host is refused with `401` before its body is
  read. The error starts with `signature::SIGNED_FOR_ANOTHER_HOST` and names
  the host: the client uses an address the server isn't configured with, and
  no other key would get it through. So is one whose timestamp is outside the
  tolerance, with `signature::SIGNED_AT_ANOTHER_TIME`: the clocks differ, or
  the request took too long to arrive. Clients can tell both from a key the
  server doesn't know (`401 Invalid client credentials`), and neither counts
  against the rate limiter.
- The server reads the body of a signed request before authenticating it, up
  to `AuthImpl::signed_request_body_limit` (2 MB by default) and to the router's
  `DefaultBodyLimit` like axum's body extractors (axum's 2 MB default when the
  router sets none), whichever is smaller, else `413 Payload Too Large`. A
  router which raises or disables its limit (eg. for uploads) doesn't raise how
  much of a signed request is buffered before it is authenticated. To accept
  signed bodies over 2 MB, raise both `signed_request_body_limit` and the
  router's `DefaultBodyLimit` (a layer outside of the auth middleware). A signed
  request which can't verify, found out before (signing keys are not enabled,
  the timestamp is outside the tolerance, the host is none of the server's, or
  one of the headers is missing, given twice or malformed), is refused
  with `401` without its body being read, and so is a client the general rate
  limiter has locked out, with `429`. Anybody can send well formed headers, so
  the body of any other signed request is read (up to the limit), even when its
  signature turns out to be invalid.
- The body has `AuthImpl::signed_request_body_timeout` (30 seconds by default)
  to arrive once the headers have, else `408 Request Timeout`. The timestamp
  is checked when the headers arrive, so this is what keeps a request from
  being accepted long after it was signed (its headers sent in time, its body
  held back). Raise it along with the limit for larger bodies.
- Apps without `AuthImpl::signing_keys_enabled` (the default) answer signed
  requests with `401 Signing keys are not enabled`, and `CreateSigningKey` with
  `400 Signing keys are not enabled` (the storage hooks need no override for
  it). `DeleteSigningKey` still works, for keys stored while they were on.
- The signature is accepted for one second around the server time by default,
  `AuthImpl::signing_key_timestamp_tolerance_ms` raises that for clients without
  synchronized clocks. It is measured when the headers arrive, the time the
  body takes to upload doesn't count against it (the body timeout does;
  behind a proxy which buffers request bodies the headers arrive with the
  body, so the upload counts). A captured request can be replayed while its
  headers arrive before the server time is past its `X-API-TIMESTAMP` plus the
  tolerance: up to twice the tolerance after it was first accepted, for a
  client whose clock runs ahead (the exact same request to the same server, it
  can't carry another body). Always use TLS.
- The server doesn't remember the requests it has seen. An app which wants to
  refuse a replay implements `AuthImpl::accept_signed_request`, which is
  called once for every signed request when it authenticated, right before it
  is handled, on the app's routes behind `authenticate_request` and on the
  auth management api alike (so there, not in `handle_request_authentication`,
  which the management api doesn't call). What it refuses counts against the
  general rate limiter. The server calls it through
  `middleware::accept_signed_request`, which then enrolls the signing key of
  the request where it is the first one the key signed with both keys
  ([Post-quantum signatures](#post-quantum-signatures)): a request the hook
  refuses enrolls nothing. The nonce makes every signed request unique: a key
  signs one request with a given timestamp and nonce, so a second one is a
  replay. Tell a request by that (`AcceptedSignature::replay_key`: its public
  key, timestamp and nonce, which the signature covers), not by its
  signature: a hybrid signature is two signatures, and whoever broke one of
  the two algorithms makes that half anew, which is a signature nobody has
  seen for the same request. A request's body has to arrive by its
  `X-API-TIMESTAMP` plus the tolerance plus the body timeout, and the request
  gets to the hook a moment after that at the latest: remember each request
  until a margin past that time, and refuse one seen before, or one which only
  gets there after the margin (it could be the copy of one forgotten
  already). The margin covers the moment it takes to authenticate the signer,
  and how far the clocks of the app's instances and of the store differ.
  Check and remember in one step, in a store all instances of the app share.
  A middleware of the app's own which needs the user (as the supporter api
  does) uses the management api's sequence: `middleware::authenticate_user`
  (the signed body, the credentials, the user and the cidr whitelists, in
  that order), its own policy on the user, then `Authenticated::finish`, which
  accepts the signed request (`middleware::accept_signed_request`: the hook,
  then the enrollment) and attaches `UserExtractor` / `AuthenticatedAt` for
  the handlers. A middleware built on
  `middleware::extract_request_authentication_rate_limited` calls
  `middleware::accept_signed_request` itself, with the
  `middleware::accepted_signature` of the credentials it extracted, once the
  signer authenticated and its own checks passed. ⚠️ One which never does
  never asks the hook, and its requests never enroll a signing key.

  An app running one instance uses the store of the `replay` module,
  `SeenSignatures`: it keeps a digest of each request (its `replay_key`) in
  memory for the tolerance plus the body timeout (plus a second), both read
  from the app's own `AuthImpl` on every check so they can't drift apart,
  refuses a request it has seen (`401 Invalid client credentials`) and one
  which only
  gets there past that window (`401` `SIGNED_AT_ANOTHER_TIME`: the client
  signs anew). The store of a new process is empty: `SeenSignatures::start`,
  called when the app starts, refuses every request signed before (`401`
  `SIGNED_AT_ANOTHER_TIME`, the client signs anew), so a request accepted
  before a restart isn't accepted after it. Without it one is, while its
  headers still arrive within the tolerance. A client whose clock runs
  behind the app's is refused so for that long after the start. The time
  refusals of the store are uncounted by the rate limiter (the signature
  verified: no guess), a replay counts. A replay reaching another
  instance (also while an update runs the new one next to the old one)
  isn't refused: TLS stays the primary protection. Its size follows the
  signed requests accepted per window, so `check_timestamp_tolerance`
  refuses a tolerance over a minute (`MAX_TIMESTAMP_TOLERANCE_MS`) when the
  app starts. The default hook stays "accept": the app opts in.

  ```rust
  use mogh_auth_server::replay::SeenSignatures;

  static SEEN: SeenSignatures = SeenSignatures::new();

  fn accept_signed_request(
    &self,
    accepted: AcceptedSignature,
  ) -> DynFuture<mogh_error::Result<()>> {
    let res = SEEN.accept_once(self, &accepted);
    Box::pin(async move { res })
  }

  // At startup, before serving:
  mogh_auth_server::replay::check_timestamp_tolerance(&MyAuthImpl)
    .context("Invalid 'signed_request_timestamp_tolerance_ms' config")?;
  SEEN.start();
  ```

  Several instances keep the requests in a store they share instead:

  ```rust
  fn accept_signed_request(
    &self,
    accepted: AcceptedSignature,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      // accepted.replay_key() (the public_key, timestamp and nonce),
      // accepted.timestamp (unix ms), and the host, post-quantum
      // fingerprint and signature of the request.
      let keep_until = accepted.timestamp
        + TOLERANCE_MS
        + BODY_TIMEOUT_MS
        + MARGIN_MS;
      if now_ms() > keep_until
        || !seen_requests().insert_new(accepted.replay_key(), keep_until).await?
      {
        return Err(
          anyhow!("Invalid client credentials")
            .status_code(StatusCode::UNAUTHORIZED),
        );
      }
      Ok(())
    })
  }
  ```
- The signature covers the request's method, path and query and body, and the
  host it is for: not its other headers (`Content-Type`, cookies), nor the
  scheme of the address (`http://example.com` and `https://example.com` are
  both signed as `example.com`, as are `ws` and `wss`). Where a proxy strips
  a path prefix, two apps under one host are told apart by nothing a
  signature covers: give them hosts of their own.
- A public key given to `CreateSigningKey` can be base64 or pem
  (`openssl pkey -pubout`), anything else is refused, and so is one already
  stored (`409 Conflict`). It must be an Ed25519 key
  (`openssl genpkey -algorithm ed25519`). It can be followed by the
  fingerprint of its ML-DSA-65 key (`<public key>.<fingerprint>`), see
  [Post-quantum signatures](#post-quantum-signatures). ⚠️ Public keys are not secret: store
  them unique across all users (eg. a unique index), which also covers two
  requests racing.
- The default `get_signing_key` refuses a disabled or expired signing key
  (`401 Invalid client credentials`, uncounted: the signature verified), the
  one `find_signing_key` finds, and the default `get_signing_key_owner_id`
  still finds it (`404` for none), so it can be deleted. An override of the
  owner lookup must not go through `get_signing_key` (disabled and expired keys
  could never be deleted), and only its `404` counts as "not stored" for
  `CreateSigningKey`.
- Invalid signatures count against the general rate limiter.

#### Post-quantum signatures

An Ed25519 public key is all a large enough quantum computer needs to find
the private key, and with it to sign as the client. So every signing key has
a second key, an ML-DSA-65 key (FIPS 204) derived from the same private key
(`mogh_pki::pq`: nothing new to store or hand out on the client), and a client
signs each request with both (`SignatureScheme::Hybrid`: the default of the
rust client, and of the TypeScript client where the runtime has ML-DSA). A
request is then only as forgeable as the stronger of the two.

The server verifies both signatures, which says the sender holds both private
keys, and compares the ML-DSA-65 key with the one it keeps for the signing
key: its fingerprint, `StoredSigningKey::post_quantum`. A key is **enrolled**
once one is stored:

- from `CreateSigningKey`, when the public key is given with the fingerprint
  (`<public key>.<fingerprint>`, as the `mogh_pki` key CLI prints a public
  key), and when the server generates the key pair (no public key given):
  `AuthImpl::create_signing_key` gets it as `post_quantum`;
- otherwise (a public key given alone) by the first request the key signs
  with both keys which the server accepts: one which passed every check and
  is about to be handled.
  Nothing breaks the Ed25519 half of that request today, which is what the
  first use rests on.

A request which is refused enrolls nothing, whatever refuses it: the cidr
whitelist of the key or of its user, the app (a disabled user), a replay. So
whoever holds the Ed25519 private key of a key which is not enrolled can't
enroll a post-quantum key of their own from where the key isn't taken, and
lock its owner out. The order:

1. The default `get_signing_key` finds the key without a fingerprint, and
   returns it to be enrolled (`AuthApiKeyImpl::enroll_post_quantum`).
2. `middleware::get_key_user_id` (the default
   `get_user_id_from_request_authentication`) checks the key's cidr whitelist
   and marks the request (`SignedBy::enroll_when_accepted`). Nothing is
   stored.
3. The user's cidr whitelist, the app's `handle_request_authentication` (or
   the policy of the middleware), and `AuthImpl::accept_signed_request` each
   get to refuse the request.
4. `middleware::accept_signed_request` stores the fingerprint
   (`AuthImpl::pin_signing_key_post_quantum`) and compares the one the key
   has after that with the request's.

Nor does the request of a disabled user enroll a key where a route answers it
all the same (eg. who they are): `middleware::get_user_from_request_authentication`
marks it to enroll nothing (`SignedBy::enroll_nothing`), which an app loading
the user itself does too.

`AuthImpl::signing_key_post_quantum_signatures` says which requests are taken
(`mogh_auth_client::config::PostQuantumSignatures`, made to be a field of the
app's config):

| | a key which is not enrolled | an enrolled key |
| --- | --- | --- |
| `optional` | either signature, both enroll it | either signature |
| `enrolled` (the default) | either signature, both enroll it | both |
| `required` | refused | both |

- Whatever it says, a request signed with another ML-DSA-65 key than the
  enrolled one is refused: it is what whoever found the Ed25519 private key
  sends.
- `enrolled` asks nothing of a client which can't make the second signature,
  and protects every key whose client can from its first request on.
  `optional` is for a transition in which a key is used by both kinds of
  client. `required` is the end state, for once the keys in use are enrolled:
  nothing is left the Ed25519 key alone is good for, so a key which is not
  enrolled is refused whatever it signs with (its first request with both
  signatures would enroll whichever ML-DSA-65 key came with it), and
  `CreateSigningKey` refuses a public key without its fingerprint (`400`).
- A key the server generates (`CreateSigningKey` without a public key) is
  stored with its fingerprint whatever the policy: the server holds its
  private key, and knows the ML-DSA-65 key derived from it. Its private key
  is for a client which signs with both keys (refused with the Ed25519 key
  alone, except under `optional`), and no first request is left for
  whoever found the Ed25519 private key to enroll a post-quantum key of
  their own with. ⚠️ That private key (the Ed25519 seed its ML-DSA-65 key is
  derived from) travels in the create response, so it is as secret as the
  connection which delivered it: a key which should hold against a quantum
  computer is made on the client and registered as
  `<public key>.<fingerprint>`.
- A key for a client which can't make the second signature is made on the
  client and registered by its public key alone (where the policy isn't
  `required`): it is enrolled by its first request signed with both keys,
  and taken with the Ed25519 signature alone until then.
- The refusals are `401`, uncounted by the rate limiter (the signature
  verified: no guess). One for a missing post-quantum signature starts with
  `signature::POST_QUANTUM_SIGNATURE_REQUIRED`, so a client can tell it from a
  key the server doesn't know: the key is fine, the client has to sign with
  both. One for another ML-DSA-65 key than the enrolled one starts with
  `signature::SIGNED_WITH_ANOTHER_POST_QUANTUM_KEY`, and one for a key which is
  not enrolled, under `required`, with
  `signature::POST_QUANTUM_KEY_NOT_REGISTERED`: that key is registered again,
  with its fingerprint.
- Store the fingerprint next to the public key (a nullable column). ⚠️
  `pin_signing_key_post_quantum` sets it only where none is stored and
  returns the one the key has after that, in one statement (`UPDATE ... SET
  post_quantum = COALESCE(post_quantum, ?) WHERE public_key = ? RETURNING
  post_quantum`), never replacing one, `None` when no key has the public key.
  Where the statement can't return it (an update which only tells whether it
  matched), the key is read after it.
  Of two first requests arriving together with different ML-DSA-65 keys one
  wins, and the other is refused then and there (`401`, as from then on),
  not accepted once: the server compares the returned fingerprint with the
  request's. A key deleted in between (`None`) is refused as one the server
  doesn't know. Its default is an error: an app with signing keys implements
  it. To take an enrollment back (the key moved to a client which can't sign
  with both), its owner deletes the key and creates it again.
- The default `get_signing_key` logs a warning (with the public key) for a
  request of an enrolled key which is signed with another ML-DSA-65 key, or
  with none where that is refused: its Ed25519 signature verified, so
  somebody else may hold the Ed25519 private key (or a client of the key's
  owner signs without the post-quantum key). Nothing else shows it, so an app
  which compares the keys itself logs it too, with
  `middleware::warn_post_quantum_refusal(kind, public_key, proved)` (`kind` is
  what it calls the credential, eg. `device key`). The holder of the Ed25519
  private key can repeat such a request at will (the refusal isn't counted),
  so the same warning is logged once in ten minutes, and the next one tells
  how many were left out in between (`| 1200 more since the last line, not
  logged`).
- An override of `get_signing_key` compares the keys itself, with
  `middleware::check_post_quantum_pin(policy, stored, proved)`: the server
  does it nowhere else. For `Ok(Some(_))` it returns a key whose
  `AuthApiKeyImpl::enroll_post_quantum` is `true` (a struct of the app's own),
  and the server enrolls it as above. An app with credentials of its own
  which sign requests (devices, enrollment keys) finds them by the
  `SignedBy::public_key` of `RequestAuthentication::PublicKey` and calls the
  same function with their stored fingerprint and `SignedBy::post_quantum`:
  `Ok(Some(fingerprint))` is the fingerprint to enroll the credential with,
  once the request passed every other check. `SignedBy::enroll_when_accepted`
  on the request's `SignedBy` has the server do that when the request is
  accepted: `pin_signing_key_post_quantum` then stores the fingerprint for
  whichever credential has the public key.
- It costs about 7 KB of headers per request (the two long ones), and a
  fraction of a millisecond to sign and to verify. A proxy in front of the
  server which caps a header below 8 KB has to allow more.
- What it doesn't cover: a request is as confidential as its TLS connection,
  and a jwt, an api key or a passkey is what it was before. So is the token of
  a login provider or trusted issuer, which is exchanged for a jwt
  (`POST /token`, `ExchangeExternalForJwt`): it is signed with RSA, ECDSA or
  Ed25519 alone.

Since 12.1 a key pair the server generates (`CreateSigningKey` without a
public key) is stored with its fingerprint, enrolled from the start, whatever
the policy (before, only under `required`). Its private key no longer signs
with the Ed25519 key alone where the policy is `enrolled`: a client which
can't make the second signature gets a key made on the client, registered by
its public key alone. `AuthImpl::create_signing_key` gets `Some` fingerprint
for such a key. `middleware::warn_post_quantum_refusal` is new: the warning
of the default `get_signing_key`, for an app's own credentials, logged once
in ten minutes for the same refusal, with the number left out in between.

Since 12.0 requests are signed with both keys
([Post-quantum signatures](#post-quantum-signatures)). The signatures of 11.x
clients still verify (until their key is enrolled by a 12 client), but a 12
client needs a 12 server: its six headers are refused by an 11.x server with
`401`. Upgrade the server first, or have the client sign with
`SignatureScheme::Ed25519` until then.
- `RequestAuthentication::PublicKey` holds a `SignedBy` (the public key, and
  the fingerprint of the ML-DSA-65 key which signed too), which
  `AuthImpl::get_signing_key` takes (both were the public key). It is made
  with `SignedBy::new` / `SignedBy::ed25519`.
- `AuthImpl::create_signing_key` takes `post_quantum`, `StoredSigningKey` has
  the field, and `AuthImpl::pin_signing_key_post_quantum` is new: an app with
  signing keys stores the fingerprint and implements it.
  `AuthImpl::signing_key_post_quantum_signatures` is the policy.
- A `StoredSigningKey` no longer converts into a `BoxAuthApiKey` (`.into()`):
  an override of `get_signing_key` which returned
  `verify_signing_key(stored)?.into()` compared no post-quantum key. It
  builds the key (`AuthApiKey`, or a struct of its own) once
  `check_post_quantum_pin` took the request.
- `AcceptedSignature` has `post_quantum` and `replay_key()`, which
  `SeenSignatures` remembers. An app with a store of its own remembers
  `accepted.replay_key()` where it remembered `accepted.signature`. It is
  made by `middleware::accepted_signature`, and with `AcceptedSignature::new`
  in an app's tests (a struct literal no longer builds one).
- `CreateSigningKey` and `DeleteSigningKey` take the public key with or
  without its fingerprint.
- The client's `signed_request_headers*` return the headers as a `Vec` (six
  by default, were an array of five), `signed_request_headers_as` signs as a
  given `SignatureScheme` (so does `SignedPost::scheme`), and
  `sign_request_hybrid` / `verify_request_signature` are the two ends of a
  hybrid signature. `sign_request` is the Ed25519 signature alone, as before.

Since 9.0 the first line of the signed message is `MOGH1-ED25519` (the format
and the signature primitive; it was `mogh-signed-request-v1`): a hard switch,
the signatures of 8.x clients (`mogh_auth_client` rust and TypeScript) no
longer verify, they are refused with `401` (counted, like any invalid
signature) until the client upgrades. The keys stay as they are.

Since 7.0 the signature is an Ed25519 signature: a hard switch. Before, it was
one message of a Noise handshake with a key of the server, which whoever held
that key could also make for any client.
- Signing keys are Ed25519 keys now. The X25519 keys stored before are refused
  (`400` by `CreateSigningKey`, `401` in `X-API-PUBLIC-KEY`), and requests
  signed the old way (`X-API-SIGNATURE` / `X-API-TIMESTAMP` only) are refused
  with `401` until the client upgrades and has a new key. Stored X25519 keys
  can still be deleted (`DeleteSigningKey`): remove them, nothing can be signed
  with them anymore.
- `AuthImpl::server_private_key` is gone, the server has no key for this.
  Signing keys are enabled with `AuthImpl::signing_keys_enabled`, and what the
  server key bound a request to before (this server) is now the host in the
  signed message: `AuthImpl::host` and the new `AuthImpl::extra_hosts`.
- The client functions changed with it: `signed_request_headers` takes the
  host (`url_host` of the server address) instead of the server public key and
  returns five headers (`signed_request_headers_for_url` takes the url of the
  request for both the host and the path), `sign_request` takes a
  `SignedRequest`, whose `message` replaces `pki_auth_prologue` (the server
  verifies the same message). The method is signed as it is sent (it was
  uppercased).
- A stale timestamp is answered with `SIGNED_AT_ANOTHER_TIME` (it was the same
  `Invalid client credentials` as an unknown key).
- The body of a signed request has to arrive within
  `AuthImpl::signed_request_body_timeout` (it could take any time), and a body
  sent with a CONNECT request before HTTP/2 is read and verified like any
  other (it was passed on unread, signed as empty).
- `AuthImpl::accept_signed_request` is new: the place to refuse a replay.

Since 5.0 the body is signed: a hard switch, clients signing the 4.x string
(`{METHOD}|{uri}|{timestamp}`, without the body hash) are refused until they
upgrade. 5.0 also renamed "api keys v2" to signing keys: the requests are
`CreateSigningKey` / `DeleteSigningKey` (were `CreateApiKeyV2` /
`DeleteApiKeyV2`, also on the wire), and the `AuthImpl` methods
`create_signing_key`, `get_signing_key`, `get_signing_key_owner_id`,
`delete_signing_key` and `signing_key_timestamp_tolerance_ms` (were
`*_api_key_v2*`).

### Client assertions (OIDC without a client secret)

An OIDC provider's `client_assertion_file` makes the server authenticate to the
provider with a client assertion ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523))
instead of a client secret: when a login's code is redeemed, the token in the file is
sent as `client_assertion` (`client_assertion_type`
`urn:ietf:params:oauth:client-assertion-type:jwt-bearer`), next to the `client_id`.
A configured client secret is not sent then.

This is what federated credentials need, eg. Microsoft Entra ID with
[AKS Workload Identity](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview):
the app registration trusts the service account of the app's pod, and the file is the
service account token Kubernetes projects into it (the path in `AZURE_FEDERATED_TOKEN_FILE`).
No secret has to be created, stored or rotated.

- The file is read on every login, as these tokens are short lived and rotated in
  place. A file which is missing, empty or larger than 16 KiB fails the login as a
  server error naming the path, before anything is sent to the provider.
- It can only be set on [static providers](#implement-authimpl)
  (`static_external_providers`). The management api refuses it: the file is read from
  the server's filesystem and sent to the provider url, so an admin choosing both
  could read any file the server can.

### Plain http urls

The urls the server sends requests to may be plain `http://` (loopback setups and
tests rely on it), but then everything crosses the network unencrypted. The server
logs a warning naming the provider or issuer and the url (without userinfo, the
query masked) when an admin stores an enabled one, and once per process when it
lists one (from the app configuration, or stored before):

- An OIDC provider's `provider` url: anyone on the path can read the client secret,
  the login codes and the tokens they are redeemed for, and replace the keys ID
  tokens are verified with.
- A trusted issuer's `JwksUri`, or its `issuer` url with `Discovery`: anyone on the
  path can replace the key set, and sign workload tokens any rule accepts.
- A [token review](#token-review) `url`: anyone on the path can read the reviewer
  credential and every presented token, and answer the reviews.

### Token exchange (RFC 8693)

A client which already holds a token for a user from one of the external
login providers (eg. a CLI, a script, or another app) can exchange it for
an app token at `POST {path}/token`, without sending the user through the browser.

It is off by default, and enabled per provider (OIDC and Google):

```rust
ExternalLoginProvider {
  id: String::from("oidc"),
  name: String::from("OIDC"),
  registration_disabled: false,
  slug: String::new(),
  token_exchange: TokenExchangeConfig {
    enabled: true,
    // Accept tokens the provider issued to these apps,
    // in addition to the client id of the provider.
    audiences: vec![String::from("my-cli-client-id")],
    // Only accept tokens issued in the last 5 minutes (0 = until they expire).
    max_token_age_secs: 300,
  },
  config: ExternalLoginProviderConfig::Oidc(config.oidc.clone()),
}
```

```sh
curl https://app.example.com/auth/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token_type=urn:ietf:params:oauth:token-type:id_token \
  -d subject_token=$ID_TOKEN
# {"access_token":"<app jwt>","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":86400}

curl https://app.example.com/api/... -H "Authorization: Bearer <app jwt>"
```

Or with the rust client: `mogh_auth_client::request::token_exchange`.

A provider's login and callback urls name it by its **slug**
(`/external/{slug}/login`, `/external/{slug}/callback`): lowercase letters,
digits and single hyphens, unique among all providers, made from the name
unless the create request gives one. Users' links to the provider carry its
id, never the slug, so changing the slug only changes the redirect URI to
register at the provider. Providers stored before slugs existed have an empty
`slug` and keep their id in the urls (`ExternalLoginProvider::slug()`). So do
providers from the app configuration, which under the reserved id of their kind
also keep the original paths (`/oidc/callback`); while such a provider exists,
its id is a slug no stored provider can take.

The same exchange is part of the login api as `ExchangeExternalForJwt { token }`,
for clients already using it (`authClient().login("ExchangeExternalForJwt", { token })`).
It responds like `LoginLocalUser`: either the JWT, or the second factor to
complete with `CompleteTotpLogin` / `CompletePasskeyLogin` on the same session,
so the client has to keep cookies between the requests. `/token` has no way to
continue, and rejects users who need a second factor for external logins.

- Only tokens **signed by the provider** are accepted (ID tokens / JWTs),
  verified against the keys it publishes. The provider is selected by the
  `iss` claim of the token. Opaque access tokens are rejected, they can't
  be tied to an audience.
- The token must be issued to the client id of the provider, or one of
  `audiences`. ⚠️ Tokens the provider issues to every app listed there
  can be used to log in to this app.
- The user must already exist and be linked to the provider.
  The endpoint never signs up users. If several providers share the
  issuer, the first which accepts the token and knows the user decides.
- A captured token can be exchanged by anyone until it expires, and some
  providers issue tokens valid for hours. `max_token_age_secs` limits this
  to the time since the token was issued. Clients should exchange a token
  right after receiving it, and keep the app token.
- The app token counts as a login when the provider authenticated the user
  (the token's `auth_time`, else its `iat`), not at the exchange. An exchanged
  old token is not a recent login for the [reauthentication](#reauthentication)
  window, so it can't change passwords, 2FA or api keys. A token carrying
  `auth_time` which the provider refreshed, or issued from a single sign-on
  session, keeps the original `auth_time`, so it isn't one either. ⚠️ Without
  `auth_time` its `iat` is used, and a token the provider refreshed or
  re-issued without a login counts as a fresh one. OIDC only requires
  `auth_time` when it is requested (eg. with `max_age`), and some providers
  (eg. Google) leave it out otherwise. To get a recent login through the
  exchange, the client must make the provider authenticate the user again (eg.
  OIDC `prompt=login` or `max_age=0`, which also asks for `auth_time`).
- 'allowed_groups' and the user cidr whitelist apply like for a login,
  and `AuthImpl::sync_external_user` is called. Groups can only come
  from the token itself here, there is no user info request.
- Users who need a second factor for external logins are rejected
  by `/token`, and continue with it using `ExchangeExternalForJwt`.
  ⚠️ That is only users for whom `AuthUserImpl::external_skip_2fa` is `false`.
  It defaults to `true`, so without an implementation a provider token alone
  gets an app token for a user enrolled in 2FA.
- Errors use the OAuth format: `{"error":"invalid_grant","error_description":"..."}`.
  A malformed request is `invalid_request`, a token rejected for any reason is
  `invalid_grant` (as for the RFC 7521 / 7523 assertion grants and common token
  services). This deliberately deviates from RFC 8693 section 2.2.2, which
  would report both as `invalid_request`. Except when another login provider
  (or trusted issuer) of the same issuer couldn't be loaded: a token the others
  rejected (signature, audience, expiry, `allowed_groups`) is then `503`
  `temporarily_unavailable`, since that one might have accepted it. It still
  counts against the rate limit as a failed attempt (the caller picks the
  issuer). A token one of them verified whose user is unknown, or which matches
  no rule, stays `invalid_grant`, as does a user one of them accepted who fails
  the login rules. Login providers and trusted issuers of one issuer are ranked
  together: the furthest any of them got is reported.
- Google ID tokens are only accepted with the `iss` `https://accounts.google.com`.
  The scheme-less variant `accounts.google.com` can't be verified.
- The endpoint takes a form, which any web page can make its visitors' browsers
  post (a CORS "simple" request). A request a browser sent from a page of
  another site is refused with `invalid_request` before anything counts against
  the visitor's ip: a `Sec-Fetch-Site` other than `same-origin` / `none`, or
  without it an `Origin` which isn't `host` or one of `extra_hosts`. Otherwise
  any site could fail exchanges on purpose and get everybody behind its
  visitors' ip refused by the rate limiter. RFC 8693 clients send neither
  header. Apps serving the exchange on another surface which takes such bodies
  call `api::token::check_not_cross_site` first (see
  [The exchange on another surface](#the-exchange-on-another-surface)). So
  token exchange needs `AuthImpl::host` implemented (its default panics), as
  external logins and signing keys do.
- Failed exchanges count against `AuthImpl::token_exchange_rate_limiter`, which
  is `general_rate_limiter` unless the app gives it a limiter of its own (see
  the shared runners note of [Workload identity](#workload-identity)).

### Workload identity

Machines can use the same `/token` endpoint: a CI job or Kubernetes service
account exchanges the short lived token its platform issues it for a short
lived app token, so it doesn't need an api key stored as a secret.

Instead of a login provider this uses a `TrustedIssuer`, which only needs
the keys the platform signs with (or a cluster reviewing its own tokens, see
[Token review](#token-review)), and rules deciding which tokens are accepted:

```rust
fn static_trusted_issuers(&self) -> Vec<TrustedIssuer> {
  vec![TrustedIssuer {
    id: String::from("github-actions"),
    name: String::from("Github Actions"),
    enabled: true,
    issuer: String::from("https://token.actions.githubusercontent.com"),
    // Or `JwksUri(url)`, or `Static(jwks_json)` for issuers the server can't
    // reach, like most clusters: `kubectl get --raw /openid/v1/jwks`, or
    // `TokenReview(..)` for a cluster to verify its own tokens.
    keys: TrustedIssuerKeys::Discovery {},
    // ⚠️ An audience specific to this app, which the workload requests its
    // token for. The platform default is shared with every other service.
    audiences: vec![String::from("https://app.example.com")],
    max_token_age_secs: 300,
    rules: vec![WorkloadRule {
      id: String::from("deploy"),
      name: String::from("Deploy"),
      enabled: true,
      // All have to match, `*` is a wildcard. Prefer ids over names.
      claims: vec![
        WorkloadClaim { claim: "repository_id".into(), pattern: "12345".into() },
        WorkloadClaim { claim: "ref".into(), pattern: "refs/heads/release/*".into() },
      ],
      groups: vec![String::from("deployers")],
      admin: false,
      token_ttl_secs: 900,
    }],
  }]
}
```

Keys which are fetched are cached for 5 minutes. The same goes for the
discovery data of login providers (OIDC 1 minute, Google 1 hour), and both
are loaded the same way, as they are loaded on demand by unauthenticated requests:

- Concurrent requests share one load, eg. a CI matrix starting many jobs at once.
- A load is given 15 seconds, so a hanging server can't block the others waiting on it.
- A failed load is only tried again after 30 seconds. Requests in between
  get `503` right away (`temporarily_unavailable` from `/token`), and the
  reason is logged once per attempt, not by every request.
- While the source can't be reached, what was loaded before stays in use for
  up to an hour after it went out of date, so a short outage doesn't stop every
  login or workload.

Issuers can also be stored by the app and managed by admins over the API
(`ListTrustedIssuers`, `CreateTrustedIssuer`, ...), with storage methods like
those of login providers (`list_trusted_issuers`, `create_trusted_issuer`, ...).
Nothing of an issuer is secret, except the reviewer credential of a
[token review](#token-review) issuer: encrypt it at rest.
Several issuers may share an issuer url (every Kubernetes cluster has the same
default one), and each verifies a token of that url with its own keys, except a
[token review](#token-review) issuer: it has to be the only enabled issuer of
its url (see there).
The names of login providers, issuers and rules are trimmed, at most 100
characters, and refused (`400`) with a control character (Unicode Cc: a tab,
a line break, an escape sequence) inside: they are listed, shown on the login
page and logged. The error doesn't repeat the name.

Each rule has its own user, which the app provides:

```rust
fn get_or_create_workload_user(
  &self,
  identity: WorkloadIdentity,
) -> mogh_auth_server::DynFuture<mogh_error::Result<String>> {
  Box::pin(async move {
    // One user per (issuer_id, rule_id), under a unique key on both.
    // Called concurrently for the same rule (a CI matrix starting):
    // `INSERT ... ON CONFLICT DO NOTHING`, then read the user back.
    create_service_user_if_missing(
      &identity.issuer_id,
      &identity.rule_id,
      &identity.rule_name,
    )
    .await?;
    let user =
      find_service_user(&identity.issuer_id, &identity.rule_id).await?;
    // Apply the groups and admin status every time,
    // they are the full definition of the user.
    set_user_groups(&user.id, identity.groups).await?;
    set_user_admin(&user.id, identity.admin).await?;
    // Created enabled. Leave `enabled` to `sync_workload_users`.
    // `identity.claims` tell which repository / run / service account it was.
    Ok(user.id)
  })
}

/// Called after `update_trusted_issuer` stored an update (and by
/// `sync_all_workload_users`), with every rule of the issuer.
fn sync_workload_users(
  &self,
  issuer_id: String,
  rules: Vec<WorkloadAccess>,
) -> mogh_auth_server::DynFuture<mogh_error::Result<()>> {
  Box::pin(async move {
    // Eg. in one transaction: remove the users of `issuer_id` whose rule
    // isn't in `rules`, and give the others their rule's groups, admin
    // and enabled (`false` while the rule or the issuer is disabled, it
    // overrides the user's own). Rules without a user get none.
    sync_service_users(&issuer_id, &rules).await.map_err(Into::into)
  })
}
```

- That user must report `AuthUserImpl::is_workload`, otherwise the exchange
  is refused. Workload users are refused by the whole auth management API
  (all but `GetUserId`),
  so a workload can't create an api key (or password, 2fa, linked login,
  login provider, ...) which outlives its rule. ⚠️ Apps with their own ways to
  create credentials must refuse workload users there as well.
- ⚠️ `get_or_create_workload_user` is called concurrently for the same rule, and
  has to return the same user to all of them without failing any: keep a unique
  key on (`issuer_id`, `rule_id`), create with an upsert or an insert ignoring
  the conflict and read the user back, and make usernames which can't collide
  (or retry). The library serializes the calls of a rule within one instance
  of the app, not across several. The example app shows it (`example/server`).
- Rules of static issuers need an `id` which is unique within the issuer,
  it identifies the user of the rule. Tokens matching a rule without one
  are refused. Ids of rules managed over the API are generated.
- A rule needs a condition on a claim which identifies the workload (eg. `sub`,
  `repository_id`). Conditions on claims every accepted token has (`iss`,
  `aud`, `exp`, `iat`, `nbf`, `jti`) can only narrow it further: an audience is
  no restriction on a public platform, where anyone can request a token for any
  audience. A claim whose pattern is only `*` restricts nothing either. This is
  best effort, `repo:*` still matches every repository there. The management
  api refuses such rules (and issuers without an audience, or with credentials
  in a url) with `400`; a static issuer of the app configuration which has one
  is skipped, with an error in the log, so it accepts no token and
  `sync_all_workload_users` removes the users of its rules. Apps can check their
  configured issuers with
  `mogh_auth_server::provider::workload::validate_trusted_issuer` when they load
  it.
- An admin user is only accepted if the rule has `admin` set, and a disabled
  user not at all.
- The user cidr whitelist applies. Users requiring a second factor are refused.
- The app token is valid for `token_ttl_secs`, capped at the app default.
- Every exchange is logged with the issuer, rule, subject and matched claims.

**Changing a rule.** The app token of a workload carries the id of the rule's
user only, and the user keeps its id as long as the rule does. Saving an issuer
(`UpdateTrustedIssuer`) syncs the users of its rules (`sync_workload_users`), so
a change reaches the tokens already issued on their next request:

- Disabling a rule or its issuer disables the user: its tokens are refused by
  the app's disabled user check (`require_user_enabled`), and it gets no new
  ones. Enabling it again brings back the same user, and its tokens.
- Changing a rule's `groups` or `admin` applies to the user right away: a
  demoted rule's tokens are no admin anymore.
- Removing a rule, or deleting the issuer, removes the user: its tokens are
  refused.
- ⚠️ Narrowing a rule's `claims` only stops new exchanges of the tokens it no
  longer matches. The app tokens issued before carry no claims, they act as the
  rule's user like those of the workloads still matching. To cut them off,
  disable or delete the rule (a new rule has a new user).
- ⚠️ The synced `enabled` is the state of the rule, and wins over any other way
  the user was disabled: saving the issuer (or `sync_all_workload_users` at
  startup) re-enables a workload user an admin disabled directly while its rule
  and issuer are enabled. Disabling the rule is the way to switch its user off.
  An app with its own per user switch must refuse it for workload users (the
  example app does), or store the rule's `enabled` apart from the switch and
  have `is_enabled` report both. When upgrading an app which had such a switch,
  disable the rules of the workload users it disabled first.

A failed `sync_workload_users` fails `UpdateTrustedIssuer` after the issuer was
stored, which is logged (the update, and a warning that its users weren't
synced). Saving the issuer again syncs again.

Within one instance of the app, exchanges of an issuer wait while it is updated
or deleted and then read the rule again, so an exchange which read it before
never gives the user access the update took away, nor creates the user of a
removed rule. Apps running several instances only get that as far as each one
sees the change right away (the cache of `list_trusted_issuers`), see
`get_or_create_workload_user`.

Static issuers can't be updated over the API. Their changes (a restart with
another configuration) apply to new exchanges, and a rule's `groups` / `admin`
reach its user at its next exchange. Call
`mogh_auth_server::provider::workload::sync_all_workload_users` when the app
starts to apply them to the users right away (disabling and removing the users
of disabled and removed rules). At its end it calls
`AuthImpl::remove_workload_users_except` with every issuer as it is then (and
the ids of its rules): remove the users of the issuers (and rules) which aren't
among them, eg. of an issuer removed from the configuration. The default
removes nothing. Token exchanges wait while it runs, and the issuers are listed
for it once they do, so the user of an issuer (or rule) created meanwhile is
created after it, never removed as one which is gone. That holds within one
instance of the app: an app which creates workload users outside the exchange,
or runs several instances, checks its stored issuers again in the statement
which removes the users (eg. `NOT EXISTS` against them in the `DELETE`). It can
run while the app serves: each issuer is read again under its lock, so an
update made meanwhile isn't undone, and one issuer failing to sync doesn't stop
the others. The example app does both (`example/server`).

⚠️ **Rate limiting and shared runners.** Failed exchanges count against
`AuthImpl::token_exchange_rate_limiter` by client ip, which is
`general_rate_limiter` (the one of failed logins) unless the app gives it a
limiter of its own. Hosted CI runners (eg. Github's) share their ips between many
customers and jobs, so with a strict limit one misconfigured job failing
repeatedly, or anyone else running jobs on the same runners and sending tokens no
rule accepts, can get the ip limited and make your other jobs fail with `429` /
`temporarily_unavailable` for a while (and, with the shared limiter, the logins
from that ip). If workloads come from shared ips, keep the failure limit
generous or separate, make jobs retry an exchange with a delay rather than in a
tight loop, or use self hosted runners with their own ips. Successful exchanges
are never rate limited.

#### Token review

A `TrustedIssuerKeys::TokenReview` issuer has no keys: the Kubernetes cluster
which issued a token verifies it, through its TokenReview API (the signature with
the cluster's current keys, the expiry, the token's binding to its pod, and one of
the issuer's audiences). No keys are exported, a key rotation needs no update, and
a token bound to a deleted pod is refused at once. The cluster is asked through one
of three sources:

- `url` (with `token`, and optionally `ca`): the cluster's api server, asked with
  the reviewer credential `token`, the bearer token of a service account bound to
  the `system:auth-delegator` cluster role
  (`kubectl create clusterrolebinding <name> --clusterrole=system:auth-delegator --serviceaccount=<namespace>:<name>`).
  `ca` is the PEM bundle the api server's certificate is verified against, and only
  it: the system roots are not trusted then. Empty, the system roots.
- `in_cluster`: the cluster the app itself runs in. The api server
  (`KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT`), the credential and the CA
  come from the pod and its mounted service account, which needs the
  `system:auth-delegator` cluster role. Nothing is stored, and the kubelet keeps the
  credential fresh. Refused (`400`) when the app doesn't run in a cluster or the
  service account isn't mounted. `AuthImpl::in_cluster_env` resolves the pod's
  environment: override it when the service account is mounted elsewhere.
- `device`: an agent of the app running in the cluster reviews with its own
  service account, so the server needs no reach to the cluster and stores no
  credential. Only for apps which implement it: `AuthImpl::reviews_through_devices`
  returns `true`, and their `AuthImpl::review_workload_token` override reviews
  these issuers' tokens, delegating the others to
  `provider::workload::default_review_workload_token`. Other apps refuse an issuer
  naming a device (`400`).

⚠️ The reviewer credential is a secret, like a login provider's client secret: the
app encrypts it at rest (`create_trusted_issuer` / `update_trusted_issuer`), and
a static issuer reads it from a secret file. The management api never shows it
(redacted on every read), an update carrying it empty or redacted keeps the stored
one, and a changed `url` needs it entered again.

A token the cluster doesn't authenticate is the token's (`400` `invalid_grant`). A
cluster which can't be asked (unreachable, an error status, the reviewer credential
refused, an answer which isn't a review) makes the issuer unavailable (`503`
`temporarily_unavailable`), logged with the detail while the answer only names the
issuer. An override of `review_workload_token` answers the same way: a client error
is the token's rejection, anything else the issuer being unavailable.

The exchange is unauthenticated, so it spares the cluster: a token failing the
checks which need no key (expiry, not before, audiences, `max_token_age_secs`) is
refused without a review; after a review failed for the cluster (not the token),
the issuer is unavailable for 30 seconds without asking it again; and at most 16
reviews of an issuer run at once, one more is unavailable right away. The same
holds for an app's override.

**One issuer per issuer url.** The exchange tries every enabled issuer of a
token's `iss`, and a token review posts the whole token to the issuer's
cluster. A TokenReview issuer sharing its url with another issuer (two clusters
on the default `https://kubernetes.default.svc.cluster.local`) would hand that
cluster the other's live tokens. So an enabled TokenReview issuer may share its
issuer url (compared regardless of a trailing slash) with no other enabled
issuer, of any kind: `CreateTrustedIssuer` / `UpdateTrustedIssuer` refuse such
an issuer with `409` (created, moved to the url, switched to TokenReview, or
enabled), naming the other. Give each cluster its own issuer url
(`kube-apiserver --service-account-issuer`), or verify them with keys. Issuers
verifying with keys may share a url among themselves. Static issuers, and rows
stored before the check, are refused at the exchange instead: such a
TokenReview issuer is never asked, it is unavailable (`503`), with an error in
the log.

#### Verifying a workload token without an exchange

An app taking a platform token as the proof of an identity elsewhere than at
`/token` (eg. a device registering itself with the token its pod holds) calls
`api::token::verify_workload_token(&auth, ip, token, accept)`. Performs the verification
the exchange does (the issuer's keys, audiences and token age, then the first
enabled rule the claims match), restricted to the rules `accept` admits, with no
user looked up or created and no token issued. It answers the `VerifiedWorkload`
(issuer, rule, claims), or the exchange's errors: `400` for a token no issuer
accepts or none of whose admitted rules match, `503` for an issuer whose keys
could not be loaded; failures count against the token exchange rate limit of the
ip, like the exchange's.

```rust
let verified = verify_workload_token(&auth, ip, token, |issuer, rule| {
  bound_rules.contains(&(issuer.id.as_str(), rule.id.as_str()))
})
.await?;
```

### The exchange on another surface

Apps serving the exchange elsewhere, eg. a Vault compatible `auth/jwt/login`
whose `client_token` is the app token, call what the endpoint calls:

```rust
use mogh_auth_server::api::token::{
  ExchangedLogin, RoleNotFound, TokenExchangeOptions, exchange_token,
  token_exchange_error,
};

let exchanged = exchange_token(
  &auth,
  ip,
  TokenExchangeRequest::id_token(jwt),
  TokenExchangeOptions {
    // Vault's `role`: only log in through the login provider or workload
    // rule with this id or name. A workload token is then matched against
    // that rule alone (not the first matching rule of its issuer), and a
    // role nothing of that name accepts is refused before the exchange
    // has any effect, as `RoleNotFound` (an `invalid_grant`).
    role: Some(String::from("deploy")),
  },
)
.await;

match exchanged {
  Ok(exchanged) => {
    // exchanged.response is what `/token` answers; exchanged.user_id and
    // exchanged.login (the provider, or the issuer + rule) say who it is.
    if let ExchangedLogin::Workload { rule_name, .. } = &exchanged.login {}
  }
  Err(e) => {
    if e.error.downcast_ref::<RoleNotFound>().is_some() {}
    // The OAuth error and status the endpoint would answer with
    let (status, error) = token_exchange_error(&e);
  }
}
```

It is exactly the endpoint's exchange: the failure rate limit by ip included,
the app told about the login through the same hooks.

What it does not do is the endpoint's first check: a request a web browser sent
from a page of another site is refused before anything counts against the
visitor's ip. A surface which reads a body of any content type (Vault clients
send JSON without saying so) takes one any page can post from its visitors'
browsers, so it checks first too, and so does any other unauthenticated
endpoint of the app counting failures by ip (eg. a Vault AppRole login).
`middleware::is_cross_site_browser_request` is the endpoint's check as a
`bool`, to answer in the surface's own format (`api::token::check_not_cross_site`
answers with the endpoint's `invalid_request`):

```rust
use mogh_auth_server::middleware::is_cross_site_browser_request;

async fn vault_jwt_login(
  RequestIp(ip): RequestIp,
  headers: HeaderMap,
  body: Bytes,
) -> Result<Response, VaultError> {
  let auth = AppAuthImpl::new();
  // Before anything is counted: any site could otherwise fail logins on
  // purpose from its visitors' browsers, and get their ip refused.
  if is_cross_site_browser_request(&auth, &headers) {
    return Err(VaultError::new(
      StatusCode::FORBIDDEN,
      "web pages of other sites can't log in",
    ));
  }
  // ...exchange_token(&auth, ip, ..)
}
```

Github Actions:

```yaml
permissions:
  id-token: write
steps:
  - run: |
      ID_TOKEN=$(curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://app.example.com" | jq -r .value)
      APP_TOKEN=$(curl -s https://app.example.com/auth/token \
        -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
        -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
        -d subject_token=$ID_TOKEN | jq -r .access_token)
```

Kubernetes, with a projected service account token for the audience
(`serviceAccountToken: { audience: https://app.example.com, path: token }`),
matching eg. `sub` = `system:serviceaccount:<namespace>:<name>`.
