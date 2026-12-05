//! Api keys (key + secret) and signing keys (requests signed with a
//! private key).

use example_client::{
  ClientAuth, ExampleClient, SignedRequest,
  api::{
    execute::GenerateKeyPair,
    read::{GetRequestInfo, ListApiKeys},
    write::{UpdateCidrWhitelist, UpdateUserAccess},
  },
  auth::{
    api::manage::{
      CreateApiKey, CreateSigningKey, CreateTrustedIssuer,
      DeleteApiKey, DeleteSigningKey, ListTrustedIssuers,
    },
    config::{TrustedIssuerKeys, WorkloadClaim, WorkloadRule},
    signature::{
      POST_QUANTUM_SIGNATURE_REQUIRED, SIGNED_AT_ANOTHER_TIME,
      SIGNED_FOR_ANOTHER_HOST, random_nonce, sign_request_hybrid,
    },
  },
  entities::{ApiKeyKind, AuthMethod},
  sign_request,
};
use reqwest::StatusCode;
use serde_json::json;

use crate::common::*;

async fn create_api_key(
  client: &ExampleClient,
  name: &str,
  expires: u64,
  cidr_whitelist: &[&str],
) -> (String, String) {
  let res = client
    .manage(CreateApiKey {
      name: name.into(),
      expires,
      cidr_whitelist: cidr_whitelist
        .iter()
        .map(|entry| entry.to_string())
        .collect(),
    })
    .await
    .unwrap();
  (res.key, res.secret)
}

fn api_key_client(
  client: &ExampleClient,
  key: &str,
  secret: &str,
) -> ExampleClient {
  client.with_auth(ClientAuth::ApiKey {
    key: key.into(),
    secret: secret.into(),
  })
}

/// Signs its requests with `private_key`, for the host of the
/// address it sends them to.
fn signing_key_client(
  client: &ExampleClient,
  private_key: &str,
) -> ExampleClient {
  client.with_auth(ClientAuth::PrivateKey {
    private_key: private_key.into(),
  })
}

#[tokio::test]
async fn api_key_authenticates_until_deleted() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let (key, secret) = create_api_key(&admin, "ci", 0, &[]).await;
  assert!(key.starts_with("K_") && secret.starts_with("S_"));

  let api = api_key_client(&admin, &key, &secret);
  let info = api.read(GetRequestInfo {}).await.unwrap();
  assert_eq!(info.auth_method, AuthMethod::ApiKey);
  assert_eq!(info.user_id, get_user(&admin).await.id);

  // The secret is only stored as a hash, and never listed.
  let keys = admin.read(ListApiKeys {}).await.unwrap();
  assert_eq!(keys.len(), 1);
  assert_eq!(keys[0].kind, ApiKeyKind::ApiKey);
  let db = std::fs::read(app.path("data/example.db")).unwrap();
  let wal = std::fs::read(app.path("data/example.db-wal"))
    .unwrap_or_default();
  for file in [&db, &wal] {
    assert!(
      !file
        .windows(secret.len())
        .any(|window| window == secret.as_bytes()),
      "The api secret is stored in plain text"
    );
  }

  // Wrong secret, unknown key, missing secret
  for (key, secret) in [
    (key.as_str(), "S_wrong_S"),
    ("K_unknown_K", secret.as_str()),
    (key.as_str(), ""),
  ] {
    let res = api_key_client(&admin, key, secret)
      .read(GetRequestInfo {})
      .await;
    assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);
  }

  admin
    .manage(DeleteApiKey { key: key.clone() })
    .await
    .unwrap();
  let res = api.read(GetRequestInfo {}).await;
  assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn api_key_names_and_whitelists_are_validated() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  for (name, cidr_whitelist) in [
    ("a".repeat(201), vec![]),
    ("has\u{0}control".to_string(), vec![]),
    ("ok".to_string(), vec!["not-an-ip".to_string()]),
    ("ok".to_string(), vec!["10.0.0.0/33".to_string()]),
  ] {
    let res = admin
      .manage(CreateApiKey {
        name: name.clone(),
        expires: 0,
        cidr_whitelist: cidr_whitelist.clone(),
      })
      .await;
    assert_eq!(
      status_of(res),
      StatusCode::BAD_REQUEST,
      "{name:?} {cidr_whitelist:?}"
    );
  }
  assert!(admin.read(ListApiKeys {}).await.unwrap().is_empty());

  // Entries are trimmed, empty ones dropped.
  create_api_key(&admin, "ok", 0, &[" 127.0.0.1 ", "", "10.0.0.0/8"])
    .await;
  let keys = admin.read(ListApiKeys {}).await.unwrap();
  assert_eq!(keys[0].cidr_whitelist, ["127.0.0.1", "10.0.0.0/8"]);
}

#[tokio::test]
async fn api_key_cidr_whitelist_is_enforced() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;

  let (key, secret) =
    create_api_key(&admin, "local", 0, &["127.0.0.0/8"]).await;
  api_key_client(&admin, &key, &secret)
    .read(GetRequestInfo {})
    .await
    .unwrap();

  let (key, secret) =
    create_api_key(&admin, "elsewhere", 0, &["203.0.113.0/24"]).await;
  let api = api_key_client(&admin, &key, &secret);
  let res = api.read(GetRequestInfo {}).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  // Also for the auth management api.
  let res = api
    .manage(example_client::auth::api::manage::GetUserId {})
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn expired_keys_stop_working_and_can_be_deleted() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;

  let soon = unix_timestamp_ms() + 1_500;
  let (key, secret) =
    create_api_key(&admin, "short-lived", soon, &[]).await;
  let private_key = admin
    .manage(CreateSigningKey {
      name: "short-lived-signing".into(),
      expires: soon,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    })
    .await
    .unwrap()
    .private_key
    .unwrap();
  let api_key = api_key_client(&admin, &key, &secret);
  let signing_key = signing_key_client(&admin, &private_key);
  api_key.read(GetRequestInfo {}).await.unwrap();
  signing_key.read(GetRequestInfo {}).await.unwrap();

  tokio::time::sleep(std::time::Duration::from_millis(1_600)).await;
  assert_eq!(
    status_of(api_key.read(GetRequestInfo {}).await),
    StatusCode::UNAUTHORIZED
  );
  assert_eq!(
    status_of(signing_key.read(GetRequestInfo {}).await),
    StatusCode::UNAUTHORIZED
  );

  // The owner can still clean them up.
  let keys = admin.read(ListApiKeys {}).await.unwrap();
  assert_eq!(keys.len(), 2);
  admin.manage(DeleteApiKey { key }).await.unwrap();
  let public_key = keys
    .iter()
    .find(|key| key.kind == ApiKeyKind::SigningKey)
    .unwrap()
    .key
    .clone();
  admin.manage(DeleteSigningKey { public_key }).await.unwrap();
  assert!(admin.read(ListApiKeys {}).await.unwrap().is_empty());
}

#[tokio::test]
async fn users_cannot_delete_keys_of_others() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let other = app.sign_up("other").await;

  let (key, _) = create_api_key(&other, "mine", 0, &[]).await;
  other
    .manage(CreateSigningKey {
      name: "mine-signing".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    })
    .await
    .unwrap();
  let public_key = other
    .read(ListApiKeys {})
    .await
    .unwrap()
    .into_iter()
    .find(|key| key.kind == ApiKeyKind::SigningKey)
    .unwrap()
    .key;

  // Not even the admin.
  let res = admin.manage(DeleteApiKey { key }).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let res = admin.manage(DeleteSigningKey { public_key }).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  assert_eq!(other.read(ListApiKeys {}).await.unwrap().len(), 2);

  // Unknown keys
  let res = admin
    .manage(DeleteApiKey {
      key: "K_unknown_K".into(),
    })
    .await;
  assert!(status_of(res).is_client_error());
}

#[tokio::test]
async fn signing_key_signs_requests() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;

  // The server generates the key pair, and only keeps the public key.
  let private_key = admin
    .manage(CreateSigningKey {
      name: "generated".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    })
    .await
    .unwrap()
    .private_key
    .expect("No private key for a generated pair");
  let api = signing_key_client(&admin, &private_key);
  let info = api.read(GetRequestInfo {}).await.unwrap();
  assert_eq!(info.auth_method, AuthMethod::PublicKey);
  // Works for the auth management api too.
  api
    .manage(example_client::auth::api::manage::GetUserId {})
    .await
    .unwrap();

  // A key pair the server doesn't know
  let unknown = admin.execute(GenerateKeyPair {}).await.unwrap();
  let res = signing_key_client(&admin, &unknown.private_key)
    .read(GetRequestInfo {})
    .await;
  assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);

  // Behind a proxy doing basic auth which passes its Authorization on,
  // the signature authenticates: the client sends the proxy's
  // credentials along (a `user:password@` in the address, which
  // reqwest sends as `Authorization: Basic`, or the header itself)
  // and the server passes them over. The server sees here what such a
  // proxy forwards. Through the client's own requests, and one built
  // by hand (`authenticate`).
  let mut in_address = signing_key_client(&admin, &private_key);
  in_address.address =
    app.address.replacen("://", "://user:hunter2@", 1);
  let mut in_header = signing_key_client(&admin, &private_key);
  in_header.headers.insert(
    "authorization",
    "Basic dXNlcjpodW50ZXIy".parse().unwrap(),
  );
  for client in [&in_address, &in_header] {
    let info = client.read(GetRequestInfo {}).await.unwrap();
    assert_eq!(info.auth_method, AuthMethod::PublicKey);
    assert_eq!(info.user_id, get_user(&admin).await.id);
    client
      .manage(example_client::auth::api::manage::GetUserId {})
      .await
      .unwrap();
    let res = client
      .authenticate(
        client
          .reqwest
          .post(format!("{}/read/GetRequestInfo", client.address))
          .json(&json!({})),
      )
      .unwrap()
      .send()
      .await
      .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
  }

  // A request which carries other credentials is not signed: the
  // server would take those over the signature, and count what it
  // makes of them against the client. That is an api key in its
  // headers, and an Authorization holding a jwt as the server reads
  // it: the Bearer scheme, or no scheme at all.
  let with_header = |name: &'static str, value: &str| {
    let mut client = signing_key_client(&admin, &private_key);
    client.headers.insert(name, value.parse().unwrap());
    client
  };
  for client in [
    with_header("x-api-key", "K_some_key_K"),
    with_header("authorization", "Bearer hunter2"),
    with_header("authorization", "hunter2"),
  ] {
    let err = client.read(GetRequestInfo {}).await.unwrap_err();
    let err = format!("{err:#}");
    assert!(err.contains("carries other credentials"), "{err}");
    assert!(!err.contains("hunter2"), "{err}");
    let err = client
      .authenticate(
        client
          .reqwest
          .post(format!("{}/read/GetRequestInfo", client.address))
          .json(&json!({})),
      )
      .err()
      .unwrap();
    let err = format!("{err:#}");
    assert!(err.contains("carries other credentials"), "{err}");
    assert!(!err.contains("hunter2"), "{err}");
  }
  // The key still works: nothing was sent for the server to count.
  api.read(GetRequestInfo {}).await.unwrap();
}

#[tokio::test]
async fn signing_key_accepts_own_public_key_in_any_encoding() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;

  for (name, pem) in [("base64", false), ("pem", true)] {
    let pair = admin.execute(GenerateKeyPair {}).await.unwrap();
    let public_key = if pem {
      format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        pair.public_key
      )
    } else {
      pair.public_key.clone()
    };
    let res = admin
      .manage(CreateSigningKey {
        name: name.into(),
        expires: 0,
        cidr_whitelist: Vec::new(),
        public_key,
      })
      .await
      .unwrap();
    // The client keeps its own private key.
    assert!(res.private_key.is_none());
    signing_key_client(&admin, &pair.private_key)
      .read(GetRequestInfo {})
      .await
      .unwrap_or_else(|e| panic!("{name} public key: {e:#}"));
  }

  // What isn't an Ed25519 public key is refused rather than stored.
  // So is a low order point (the identity): a request "signed" as
  // it needs no private key at all. And so is an X25519 key, as
  // signing keys were before signatures were Ed25519: nothing
  // verifies with it.
  let x25519 =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
      .unwrap()
      .public
      .into_inner();
  for public_key in [
    "not a key",
    "AAAA",
    "-----BEGIN PUBLIC KEY-----",
    "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    x25519.as_str(),
  ] {
    let res = admin
      .manage(CreateSigningKey {
        name: "invalid".into(),
        expires: 0,
        cidr_whitelist: Vec::new(),
        public_key: public_key.into(),
      })
      .await;
    assert_eq!(
      status_of(res),
      StatusCode::BAD_REQUEST,
      "{public_key:?}"
    );
  }
}

#[tokio::test]
async fn signing_keys_cannot_be_registered_twice() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let other = app.sign_up("other").await;

  // Public keys are not secret, eg. published with a deployment.
  let pair = admin.execute(GenerateKeyPair {}).await.unwrap();
  let create = |public_key: &str| CreateSigningKey {
    name: "deploy".into(),
    expires: 0,
    cidr_whitelist: Vec::new(),
    public_key: public_key.into(),
  };
  admin.manage(create(&pair.public_key)).await.unwrap();

  // Nobody can register it again, in any encoding.
  let pem = format!(
    "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
    pair.public_key
  );
  for (client, public_key) in [
    (&other, pair.public_key.as_str()),
    (&other, pem.as_str()),
    (&admin, pair.public_key.as_str()),
  ] {
    let res = client.manage(create(public_key)).await;
    assert_eq!(status_of(res), StatusCode::CONFLICT);
  }
  assert!(
    other
      .read(ListApiKeys {})
      .await
      .unwrap()
      .iter()
      .all(|key| key.kind != ApiKeyKind::SigningKey)
  );

  // Requests signed with it are still the owner's, who alone can
  // delete it.
  let info = signing_key_client(&admin, &pair.private_key)
    .read(GetRequestInfo {})
    .await
    .unwrap();
  assert_eq!(info.user_id, get_user(&admin).await.id);
  let res = other
    .manage(DeleteSigningKey {
      public_key: pair.public_key.clone(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  admin
    .manage(DeleteSigningKey {
      public_key: pair.public_key,
    })
    .await
    .unwrap();
}

/// The headers of a signed request, as sent.
type SignedHeaders = Vec<(&'static str, String)>;

/// The headers of `method path` with `body`, signed with
/// `private_key` for the server at `host`, at `timestamp`.
fn signed_headers(
  private_key: &str,
  host: &str,
  method: &str,
  path: &str,
  timestamp: i64,
  body: &[u8],
) -> SignedHeaders {
  let nonce = random_nonce().unwrap();
  let signature = sign_request(
    private_key,
    &SignedRequest {
      host,
      method,
      path_and_query: path,
      timestamp,
      nonce: &nonce,
      body,
    },
  )
  .unwrap();
  let public_key = mogh_pki::EncodedKeyPair::from_private_key(
    mogh_pki::PkiKind::Signature,
    private_key,
  )
  .unwrap()
  .public
  .into_inner();
  vec![
    ("x-api-public-key", public_key),
    ("x-api-host", host.to_string()),
    ("x-api-timestamp", timestamp.to_string()),
    ("x-api-nonce", nonce),
    ("x-api-signature", signature),
  ]
}

/// [signed_headers], signed with both keys of `private_key` (the
/// Ed25519 key and the ML-DSA-65 key which goes with it), as a
/// client signs by default: six headers.
fn hybrid_signed_headers(
  private_key: &str,
  host: &str,
  method: &str,
  path: &str,
  timestamp: i64,
  body: &[u8],
) -> SignedHeaders {
  let nonce = random_nonce().unwrap();
  let signed = sign_request_hybrid(
    &signing_keys_of(private_key),
    &SignedRequest {
      host,
      method,
      path_and_query: path,
      timestamp,
      nonce: &nonce,
      body,
    },
  )
  .unwrap();
  vec![
    ("x-api-public-key", signed.public_key),
    ("x-api-pq-public-key", signed.post_quantum_public_key),
    ("x-api-host", host.to_string()),
    ("x-api-timestamp", timestamp.to_string()),
    ("x-api-nonce", nonce),
    ("x-api-signature", signed.signature),
  ]
}

fn signing_keys_of(private_key: &str) -> mogh_pki::EncodedKeyPair {
  mogh_pki::EncodedKeyPair::from_private_key(
    mogh_pki::PkiKind::Signature,
    private_key,
  )
  .unwrap()
}

/// The public key of `private_key` with the fingerprint of its
/// ML-DSA-65 key, as the holder of the private key prints it
/// (`<public key>.<fingerprint>`).
fn hybrid_public_key(
  private_key: &str,
) -> mogh_pki::pq::HybridPublicKey {
  signing_keys_of(private_key)
    .hybrid_public_key(mogh_pki::PkiKind::Signature)
    .unwrap()
}

/// The fingerprint of the ML-DSA-65 key of `private_key`.
fn post_quantum_fingerprint(private_key: &str) -> String {
  hybrid_public_key(private_key)
    .post_quantum
    .unwrap()
    .into_inner()
}

/// The fingerprint the signing key of `private_key` is enrolled
/// with, as the app lists the key.
async fn enrolled_with(
  client: &ExampleClient,
  private_key: &str,
) -> Option<String> {
  let public_key = signing_keys_of(private_key).public.into_inner();
  client
    .read(ListApiKeys {})
    .await
    .unwrap()
    .into_iter()
    .find(|key| key.key == public_key)
    .expect("The signing key is not listed")
    .post_quantum
}

/// The headers of a request signed by whoever holds the Ed25519
/// `private_key` (found from the public key, by a quantum computer)
/// and an ML-DSA-65 key of their own: a hybrid signature which
/// verifies, of another post-quantum key than the owner's.
fn headers_signed_with_another_post_quantum_key(
  private_key: &str,
  host: &str,
  path: &str,
  body: &[u8],
) -> SignedHeaders {
  headers_signed_with_another_post_quantum_key_at(
    private_key,
    host,
    path,
    body,
    unix_timestamp_ms() as i64,
    random_nonce().unwrap(),
  )
}

/// [headers_signed_with_another_post_quantum_key], for the
/// `timestamp` and `nonce` of another request.
fn headers_signed_with_another_post_quantum_key_at(
  private_key: &str,
  host: &str,
  path: &str,
  body: &[u8],
  timestamp: i64,
  nonce: String,
) -> SignedHeaders {
  use data_encoding::BASE64;
  let keys = signing_keys_of(private_key);
  let own = mogh_pki::pq::PqSigningKey::from_seed(&[42; 32]).unwrap();
  let message = SignedRequest {
    host,
    method: "POST",
    path_and_query: path,
    timestamp,
    nonce: &nonce,
    body,
  }
  .hybrid_message(
    keys.public(),
    own.public_key().fingerprint().as_str(),
  );
  let mut signature = BASE64
    .decode(
      mogh_pki::signature::sign(&keys.private, message.as_bytes())
        .unwrap()
        .as_bytes(),
    )
    .unwrap();
  signature.extend(own.sign(message.as_bytes()).unwrap());
  vec![
    ("x-api-public-key", keys.public.into_inner()),
    ("x-api-pq-public-key", own.public_key().as_str().to_string()),
    ("x-api-host", host.to_string()),
    ("x-api-timestamp", timestamp.to_string()),
    ("x-api-nonce", nonce),
    ("x-api-signature", BASE64.encode(&signature)),
  ]
}

/// `headers` with the value of `header` replaced.
fn with_header(
  mut headers: SignedHeaders,
  header: &str,
  value: impl Into<String>,
) -> SignedHeaders {
  let (_, replaced) = headers
    .iter_mut()
    .find(|(name, _)| *name == header)
    .unwrap();
  *replaced = value.into();
  headers
}

/// Sends `POST path` with `body` and `headers` to the app, returning
/// the status.
async fn send_signed(
  app: &TestApp,
  path: &str,
  body: Vec<u8>,
  headers: impl IntoIterator<Item = (&'static str, String)>,
) -> StatusCode {
  send_signed_answer(app, path, body, headers).await.0
}

/// [send_signed], returning the body of the answer as well.
async fn send_signed_answer(
  app: &TestApp,
  path: &str,
  body: Vec<u8>,
  headers: impl IntoIterator<Item = (&'static str, String)>,
) -> (StatusCode, String) {
  let mut request = app
    .client()
    .reqwest
    .post(format!("{}{path}", app.address))
    .header("content-type", "application/json")
    .body(body);
  for (header, value) in headers {
    request = request.header(header, value);
  }
  let res = request.send().await.unwrap();
  (res.status(), res.text().await.unwrap())
}

/// A signing key whose pair the server generates: enrolled from the
/// start, with the post-quantum key of the private key it returns.
async fn generated_signing_key(
  client: &ExampleClient,
  name: &str,
) -> String {
  client
    .manage(CreateSigningKey {
      name: name.into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    })
    .await
    .unwrap()
    .private_key
    .unwrap()
}

/// A signing key registered by its public key alone, as for a client
/// which can't make the post-quantum signature: not enrolled, so its
/// requests signed with the Ed25519 key alone are taken until its
/// first one signed with both keys. Returns the private key.
async fn unenrolled_signing_key(
  client: &ExampleClient,
  name: &str,
) -> String {
  let pair = client.execute(GenerateKeyPair {}).await.unwrap();
  let res = client
    .manage(CreateSigningKey {
      name: name.into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: pair.public_key,
    })
    .await
    .unwrap();
  assert!(res.private_key.is_none());
  pair.private_key
}

#[tokio::test]
async fn signature_is_bound_to_the_request_and_time() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  // Signs with the Ed25519 key alone.
  let private_key = unenrolled_signing_key(&admin, "classical").await;
  let host = app.host();

  let now = || unix_timestamp_ms() as i64;
  let sign = |method: &str,
              path: &str,
              timestamp: i64,
              body: &[u8]| {
    signed_headers(&private_key, &host, method, path, timestamp, body)
  };

  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  assert_eq!(
    send_signed(
      &app,
      path,
      body.clone(),
      sign("POST", path, now(), &body)
    )
    .await,
    StatusCode::OK
  );
  // The key of somebody else, who the request then isn't signed by.
  let other = admin.execute(GenerateKeyPair {}).await.unwrap();
  // Signed for another path, method, body, time or nonce, or by
  // another key: the signature is no signature of the request. Each
  // is signed right before it is sent, so none is refused for its
  // age instead.
  type Case<'a> = Box<dyn Fn(i64) -> SignedHeaders + 'a>;
  let cases: Vec<Case> = vec![
    Box::new(|now| sign("POST", "/read/GetUser", now, &body)),
    Box::new(|now| sign("GET", path, now, &body)),
    Box::new(|now| sign("post", path, now, &body)),
    Box::new(|now| sign("POST", path, now, b"")),
    Box::new(|now| sign("POST", path, now, b"{ }")),
    Box::new(|now| {
      with_header(
        sign("POST", path, now, &body),
        "x-api-timestamp",
        (now + 1).to_string(),
      )
    }),
    Box::new(|now| {
      with_header(
        sign("POST", path, now, &body),
        "x-api-nonce",
        "0123456789abcdef0123456789abcdef",
      )
    }),
    Box::new(|now| {
      with_header(
        sign("POST", path, now, &body),
        "x-api-public-key",
        other.public_key.clone(),
      )
    }),
  ];
  for (i, headers) in cases.iter().enumerate() {
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), headers(now()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "case {i}");
    assert!(
      answer.contains("Invalid client credentials"),
      "case {i}: {answer}"
    );
  }
  // A captured request can't be replayed later on, and the answer
  // says it is the time (not the key) which is refused.
  for timestamp in [now() - 60_000, now() + 60_000] {
    let (status, answer) = send_signed_answer(
      &app,
      path,
      body.clone(),
      sign("POST", path, timestamp, &body),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(answer.contains(SIGNED_AT_ANOTHER_TIME), "{answer}");
  }
  // Headers which are no signature, nonce, key or timestamp, or not
  // in the one form each has.
  for (header, value, says) in [
    ("x-api-signature", "not-a-signature", "X-API-SIGNATURE"),
    ("x-api-nonce", "short", "X-API-NONCE"),
    ("x-api-public-key", "not-a-key", "X-API-PUBLIC-KEY"),
    ("x-api-timestamp", "soon", "X-API-TIMESTAMP"),
  ] {
    let headers =
      with_header(sign("POST", path, now(), &body), header, value);
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{header}");
    assert!(answer.contains(says), "{header}: {answer}");
  }
  let timestamp = now();
  let (status, answer) = send_signed_answer(
    &app,
    path,
    body.clone(),
    with_header(
      sign("POST", path, timestamp, &body),
      "x-api-timestamp",
      format!("+{timestamp}"),
    ),
  )
  .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(answer.contains("X-API-TIMESTAMP"), "{answer}");
  // A client from before signatures were Ed25519 sends the signature
  // and timestamp only: refused, not a server error.
  let old_client = sign("POST", path, now(), &body)
    .into_iter()
    .filter(|(header, _)| {
      ["x-api-signature", "x-api-timestamp"].contains(header)
    });
  assert_eq!(
    send_signed(&app, path, body.clone(), old_client).await,
    StatusCode::UNAUTHORIZED
  );
}

/// A signature is made for one server. The same public key can be
/// registered at another one, where a request captured at the first
/// (eg. by that server itself) must not be accepted.
#[tokio::test]
async fn signature_is_bound_to_the_server() {
  let app = TestApp::spawn().await;
  let other_app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let other_admin = other_app.sign_up("admin").await;

  // One key pair, registered at both.
  let pair = admin.execute(GenerateKeyPair {}).await.unwrap();
  for client in [&admin, &other_admin] {
    client
      .manage(CreateSigningKey {
        name: "shared".into(),
        expires: 0,
        cidr_whitelist: Vec::new(),
        public_key: pair.public_key.clone(),
      })
      .await
      .unwrap();
  }
  // The client signs for the server it sends the request to.
  for client in [&admin, &other_admin] {
    signing_key_client(client, &pair.private_key)
      .read(GetRequestInfo {})
      .await
      .unwrap();
  }

  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  // Signed as the client did: with both keys, which enrolled the
  // key at both servers.
  let sign_for = |app: &TestApp| {
    hybrid_signed_headers(
      &pair.private_key,
      &app.host(),
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };
  // What one server received is passed on to the other within the
  // timestamp tolerance, with everything the request said: also its
  // Host header. The other server says who the request is for.
  for (signed_for, sent_to) in
    [(&app, &other_app), (&other_app, &app)]
  {
    let headers = sign_for(signed_for);
    assert_eq!(
      send_signed(signed_for, path, body.clone(), headers.clone())
        .await,
      StatusCode::OK
    );
    let (status, answer) = send_signed_answer(
      sent_to,
      path,
      body.clone(),
      headers.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
      answer.contains(SIGNED_FOR_ANOTHER_HOST)
        && answer.contains(&signed_for.host()),
      "{answer}"
    );
    let with_host = headers
      .clone()
      .into_iter()
      .chain([("host", signed_for.host())]);
    assert_eq!(
      send_signed(sent_to, path, body.clone(), with_host).await,
      StatusCode::UNAUTHORIZED
    );
    // Saying it is for the other server doesn't make it so: the
    // signature is for the first.
    let relabeled =
      with_header(headers, "x-api-host", sent_to.host());
    let (status, answer) =
      send_signed_answer(sent_to, path, body.clone(), relabeled)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
      answer.contains("Invalid client credentials"),
      "{answer}"
    );
  }
  // A host which is nobody's.
  let headers = hybrid_signed_headers(
    &pair.private_key,
    "example.com",
    "POST",
    path,
    unix_timestamp_ms() as i64,
    &body,
  );
  let (status, answer) =
    send_signed_answer(&app, path, body.clone(), headers).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(answer.contains(SIGNED_FOR_ANOTHER_HOST), "{answer}");
}

/// The app is also reached at other addresses than its `host`, eg.
/// inside the network: requests signed for those are accepted once
/// they are in `extra_hosts`. What the request says its host is (a
/// proxy may rewrite it) doesn't matter.
#[tokio::test]
async fn signature_is_accepted_for_extra_hosts() {
  let app = TestApp::spawn_with(TestAppOptions {
    config: json!({
      "extra_hosts": [
        "https://Example.com",
        "http://example.internal:9220/",
      ],
    }),
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  // Signs with the Ed25519 key alone.
  let private_key = unenrolled_signing_key(&admin, "classical").await;

  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  let sign_for = |host: &str| {
    signed_headers(
      &private_key,
      host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };
  for host in
    [app.host().as_str(), "example.com", "example.internal:9220"]
  {
    assert_eq!(
      send_signed(&app, path, body.clone(), sign_for(host)).await,
      StatusCode::OK,
      "{host}"
    );
    // Whatever the Host header says.
    let with_host = sign_for(host)
      .into_iter()
      .chain([("host", String::from("proxied.internal"))]);
    assert_eq!(
      send_signed(&app, path, body.clone(), with_host).await,
      StatusCode::OK,
      "{host}"
    );
  }
  // The hosts as configured, not anything like them.
  for host in [
    "example.com:8443",
    "example.internal",
    "example.internal:9221",
    "sub.example.com",
    "proxied.internal",
  ] {
    assert_eq!(
      send_signed(&app, path, body.clone(), sign_for(host)).await,
      StatusCode::UNAUTHORIZED,
      "{host}"
    );
  }
}

/// A signing key registered by its public key alone is taken with
/// the signature of its Ed25519 key alone until the first request it
/// signs with both of its keys (which the client does), and is
/// enrolled by that one: from then on its requests need the
/// signature of that post-quantum key too. The Ed25519 key alone is
/// refused and told why, so is whoever holds the Ed25519 private key
/// and signs with a post-quantum key of their own. Neither refusal
/// is a guess: they lock nobody out. The enrollment is stored: it
/// holds after a restart.
#[tokio::test]
async fn signing_key_is_enrolled_by_its_first_hybrid_request() {
  let mut app = TestApp::spawn_with(TestAppOptions {
    // Two refusals which count lock a client out.
    rate_limit: Some((2, 60)),
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  let private_key = unenrolled_signing_key(&admin, "classical").await;
  let fingerprint = post_quantum_fingerprint(&private_key);
  let host = app.host();
  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  let ed25519 = || {
    signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };
  let hybrid = || {
    hybrid_signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };

  // Not enrolled: the Ed25519 key alone is enough, as often as it
  // signs.
  assert_eq!(enrolled_with(&admin, &private_key).await, None);
  for _ in 0..3 {
    assert_eq!(
      send_signed(&app, path, body.clone(), ed25519()).await,
      StatusCode::OK
    );
  }
  assert_eq!(enrolled_with(&admin, &private_key).await, None);

  // The client signs with both keys: its first request enrolls the
  // key.
  let api = signing_key_client(&admin, &private_key);
  let info = api.read(GetRequestInfo {}).await.unwrap();
  assert_eq!(info.auth_method, AuthMethod::PublicKey);
  assert_eq!(
    enrolled_with(&admin, &private_key).await.as_deref(),
    Some(fingerprint.as_str())
  );

  // From then on the Ed25519 key alone is refused, and told why.
  for _ in 0..3 {
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), ed25519()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
      answer.contains(POST_QUANTUM_SIGNATURE_REQUIRED),
      "{answer}"
    );
  }
  // So is a post-quantum key of somebody else.
  for _ in 0..3 {
    let (status, answer) = send_signed_answer(
      &app,
      path,
      body.clone(),
      headers_signed_with_another_post_quantum_key(
        &private_key,
        &host,
        path,
        &body,
      ),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(
      answer.contains("Signed with another post-quantum key"),
      "{answer}"
    );
  }
  assert_eq!(
    enrolled_with(&admin, &private_key).await.as_deref(),
    Some(fingerprint.as_str())
  );
  // Six refusals, none of which counted against the client: its
  // requests signed with both keys are still taken, by hand and by
  // the client, on the app's api and the auth management api.
  assert_eq!(
    send_signed(&app, path, body.clone(), hybrid()).await,
    StatusCode::OK
  );
  api.read(GetRequestInfo {}).await.unwrap();
  api
    .manage(example_client::auth::api::manage::GetUserId {})
    .await
    .unwrap();

  // The enrollment is the stored key's.
  app.restart().await;
  let (status, answer) =
    send_signed_answer(&app, path, body.clone(), ed25519()).await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(
    answer.contains(POST_QUANTUM_SIGNATURE_REQUIRED),
    "{answer}"
  );
  assert_eq!(
    send_signed(&app, path, body.clone(), hybrid()).await,
    StatusCode::OK
  );
}

/// A request which is refused enrolls nothing. Whoever holds the
/// Ed25519 private key of a signing key which is not enrolled, and
/// signs with a post-quantum key of their own, leaves the key as it
/// was: from outside the cidr whitelist of its user, for a disabled
/// user, and with the replay of a request the key signed. On the
/// app's api and the auth management api. The owner's next request
/// enrolls the key with its own post-quantum key.
#[tokio::test]
async fn refused_signed_requests_enroll_no_signing_key() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let host = app.host();
  let body = b"{}".to_vec();
  let forged = |private_key: &str, path: &str| {
    headers_signed_with_another_post_quantum_key(
      private_key,
      &host,
      path,
      &body,
    )
  };
  const READ: &str = "/read/GetRequestInfo";
  const MANAGE: &str = "/auth/manage/GetUserId";
  const MANAGE_MORE: &str = "/auth/manage/ListTrustedIssuers";

  // The cidr whitelist of the user: taken from 203.0.113.0/24 (as
  // the proxy reports the client), not from here.
  let outside = app.sign_up("whitelisted").await;
  let inside = outside
    .with_header("x-forwarded-for", "203.0.113.5")
    .unwrap();
  let keys = [
    (READ, unenrolled_signing_key(&outside, "read").await),
    (MANAGE, unenrolled_signing_key(&outside, "manage").await),
  ];
  outside
    .write(UpdateCidrWhitelist {
      cidr_whitelist: vec!["203.0.113.0/24".into()],
    })
    .await
    .unwrap();
  for (path, private_key) in &keys {
    let (status, answer) = send_signed_answer(
      &app,
      path,
      body.clone(),
      forged(private_key, path),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
    assert_eq!(enrolled_with(&inside, private_key).await, None);
    // The owner's client, from inside.
    let owner = signing_key_client(&inside, private_key);
    if *path == READ {
      owner.read(GetRequestInfo {}).await.unwrap();
    } else {
      owner
        .manage(example_client::auth::api::manage::GetUserId {})
        .await
        .unwrap();
    }
    assert_eq!(
      enrolled_with(&inside, private_key).await,
      Some(post_quantum_fingerprint(private_key)),
      "{path}"
    );
  }

  // A disabled user: refused by the app's api, and by the auth
  // management api everything but who they are.
  let disabled = app.sign_up("disabled").await;
  let disabled_id = get_user(&disabled).await.id;
  let private_key = unenrolled_signing_key(&disabled, "key").await;
  let set_enabled = |enabled| {
    admin.write(UpdateUserAccess {
      user_id: disabled_id.clone(),
      enabled: Some(enabled),
      admin: None,
      groups: None,
    })
  };
  set_enabled(false).await.unwrap();
  for path in [READ, MANAGE_MORE] {
    let (status, answer) = send_signed_answer(
      &app,
      path,
      body.clone(),
      forged(&private_key, path),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
    assert!(answer.contains("User is not enabled"), "{answer}");
  }
  set_enabled(true).await.unwrap();
  let disabled = app.log_in("disabled").await;
  assert_eq!(enrolled_with(&disabled, &private_key).await, None);

  // A replay: the request the key signed with its Ed25519 key
  // alone, signed again for the same timestamp and nonce with a
  // post-quantum key.
  for path in [READ, MANAGE] {
    let private_key = unenrolled_signing_key(&admin, path).await;
    let first = signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    );
    let header = |name: &str| {
      first
        .iter()
        .find(|(header, _)| *header == name)
        .map(|(_, value)| value.clone())
        .unwrap()
    };
    let again = headers_signed_with_another_post_quantum_key_at(
      &private_key,
      &host,
      path,
      &body,
      header("x-api-timestamp").parse().unwrap(),
      header("x-api-nonce"),
    );
    assert_eq!(
      send_signed(&app, path, body.clone(), first.clone()).await,
      StatusCode::OK,
      "{path}"
    );
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), again).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    assert!(
      answer.contains("Invalid client credentials"),
      "{path}: {answer}"
    );
    assert_eq!(enrolled_with(&admin, &private_key).await, None);
    signing_key_client(&admin, &private_key)
      .read(GetRequestInfo {})
      .await
      .unwrap();
    assert_eq!(
      enrolled_with(&admin, &private_key).await,
      Some(post_quantum_fingerprint(&private_key)),
      "{path}"
    );
  }
}

/// A public key registered with the fingerprint of its post-quantum
/// key (`<public key>.<fingerprint>`, as the holder of the private
/// key prints it) is enrolled from the start. It is one key either
/// way: found by its Ed25519 public key, to refuse a second one and
/// to delete it.
#[tokio::test]
async fn signing_key_registered_with_its_fingerprint_is_enrolled() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let pair = admin.execute(GenerateKeyPair {}).await.unwrap();
  let hybrid_key = hybrid_public_key(&pair.private_key);
  assert_eq!(
    hybrid_key.to_string(),
    format!(
      "{}.{}",
      pair.public_key,
      post_quantum_fingerprint(&pair.private_key)
    )
  );
  let create = |public_key: String| {
    admin.manage(CreateSigningKey {
      name: "own".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key,
    })
  };
  let res = create(hybrid_key.to_string()).await.unwrap();
  assert!(res.private_key.is_none());
  // Stored by the Ed25519 public key, with the fingerprint.
  assert_eq!(
    enrolled_with(&admin, &pair.private_key).await,
    Some(post_quantum_fingerprint(&pair.private_key))
  );

  let host = app.host();
  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  // Its first request already needs both signatures.
  let (status, answer) = send_signed_answer(
    &app,
    path,
    body.clone(),
    signed_headers(
      &pair.private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    ),
  )
  .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(
    answer.contains(POST_QUANTUM_SIGNATURE_REQUIRED),
    "{answer}"
  );
  signing_key_client(&admin, &pair.private_key)
    .read(GetRequestInfo {})
    .await
    .unwrap();

  // The same key again, in either form.
  for public_key in [hybrid_key.to_string(), pair.public_key.clone()]
  {
    assert_eq!(
      status_of(create(public_key).await),
      StatusCode::CONFLICT
    );
  }
  // What follows the public key is the fingerprint of a key.
  let other = admin.execute(GenerateKeyPair {}).await.unwrap();
  for public_key in [
    format!("{}.", other.public_key),
    format!("{}.AAAA", other.public_key),
    format!("{}.{}", other.public_key, other.public_key),
  ] {
    assert_eq!(
      status_of(create(public_key).await),
      StatusCode::BAD_REQUEST
    );
  }
  // Deleted by the public key as its holder prints it.
  admin
    .manage(DeleteSigningKey {
      public_key: hybrid_key.to_string(),
    })
    .await
    .unwrap();
  let res = signing_key_client(&admin, &pair.private_key)
    .read(GetRequestInfo {})
    .await;
  assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);
}

/// A key pair the server generates is enrolled from the start too:
/// stored with the fingerprint of the post-quantum key of the
/// private key it returns, so its first request already needs both
/// signatures, which the client makes. A client which signs with the
/// Ed25519 key alone registers a public key of its own instead.
#[tokio::test]
async fn generated_signing_key_is_enrolled() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let private_key = generated_signing_key(&admin, "generated").await;
  assert_eq!(
    enrolled_with(&admin, &private_key).await,
    Some(post_quantum_fingerprint(&private_key))
  );

  let host = app.host();
  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  let (status, answer) = send_signed_answer(
    &app,
    path,
    body.clone(),
    signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    ),
  )
  .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(
    answer.contains(POST_QUANTUM_SIGNATURE_REQUIRED),
    "{answer}"
  );
  let info = signing_key_client(&admin, &private_key)
    .read(GetRequestInfo {})
    .await
    .unwrap();
  assert_eq!(info.auth_method, AuthMethod::PublicKey);
  // Nobody else can enroll a post-quantum key of their own.
  let (status, answer) = send_signed_answer(
    &app,
    path,
    body.clone(),
    headers_signed_with_another_post_quantum_key(
      &private_key,
      &host,
      path,
      &body,
    ),
  )
  .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(
    answer.contains("Signed with another post-quantum key"),
    "{answer}"
  );
  assert_eq!(
    enrolled_with(&admin, &private_key).await,
    Some(post_quantum_fingerprint(&private_key))
  );
}

/// `signing_key_post_quantum_signatures` says which requests are
/// taken without the post-quantum signature. `optional`: every one,
/// also of an enrolled key. `required`: none, and only of keys which
/// were registered with their post-quantum key: a generated key is
/// stored with its fingerprint (as under every policy), a public key
/// without one is refused, and a key stored without one before is
/// refused whatever it signs with (nothing says the post-quantum key
/// of its first such request is its owner's).
#[tokio::test]
async fn post_quantum_signatures_follow_the_config() {
  let mut app = TestApp::spawn_with(TestAppOptions {
    env: vec![(
      String::from("EXAMPLE_SIGNING_KEY_POST_QUANTUM_SIGNATURES"),
      String::from("optional"),
    )],
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  let host = app.host();
  let path = "/read/GetRequestInfo";
  let body = b"{}".to_vec();
  let ed25519 = |private_key: &str| {
    signed_headers(
      private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };
  let hybrid = |private_key: &str| {
    hybrid_signed_headers(
      private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      &body,
    )
  };

  // Optional: a key is enrolled by its first request signed with
  // both keys, and still taken with the Ed25519 key alone.
  let enrolled = unenrolled_signing_key(&admin, "enrolled").await;
  assert_eq!(enrolled_with(&admin, &enrolled).await, None);
  assert_eq!(
    send_signed(&app, path, body.clone(), hybrid(&enrolled)).await,
    StatusCode::OK
  );
  assert_eq!(
    enrolled_with(&admin, &enrolled).await,
    Some(post_quantum_fingerprint(&enrolled))
  );
  assert_eq!(
    send_signed(&app, path, body.clone(), ed25519(&enrolled)).await,
    StatusCode::OK
  );
  // Another post-quantum key than the enrolled one is refused all
  // the same.
  assert_eq!(
    send_signed(
      &app,
      path,
      body.clone(),
      headers_signed_with_another_post_quantum_key(
        &enrolled, &host, path, &body
      )
    )
    .await,
    StatusCode::UNAUTHORIZED
  );
  // A key which never signed with both.
  let classical = unenrolled_signing_key(&admin, "classical").await;
  assert_eq!(
    send_signed(&app, path, body.clone(), ed25519(&classical)).await,
    StatusCode::OK
  );
  assert_eq!(enrolled_with(&admin, &classical).await, None);
  // A generated key is enrolled from the start here too, and its
  // Ed25519 signature alone is taken.
  let generated_optional =
    generated_signing_key(&admin, "generated-optional").await;
  assert_eq!(
    enrolled_with(&admin, &generated_optional).await,
    Some(post_quantum_fingerprint(&generated_optional))
  );
  assert_eq!(
    send_signed(
      &app,
      path,
      body.clone(),
      ed25519(&generated_optional)
    )
    .await,
    StatusCode::OK
  );

  // Required.
  app
    .restart_with_env(&[(
      "EXAMPLE_SIGNING_KEY_POST_QUANTUM_SIGNATURES",
      "required",
    )])
    .await;
  // The session of the admin is of the app before the restart.
  let admin = app.log_in("admin").await;
  assert_eq!(
    send_signed(&app, path, body.clone(), hybrid(&enrolled)).await,
    StatusCode::OK
  );
  let (status, answer) =
    send_signed_answer(&app, path, body.clone(), ed25519(&enrolled))
      .await;
  assert_eq!(status, StatusCode::UNAUTHORIZED);
  assert!(
    answer.contains(POST_QUANTUM_SIGNATURE_REQUIRED),
    "{answer}"
  );
  // The key which is not enrolled: refused with either signature,
  // and left as it is.
  for headers in [ed25519(&classical), hybrid(&classical)] {
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(answer.contains("register it again"), "{answer}");
  }
  assert_eq!(enrolled_with(&admin, &classical).await, None);
  // Its owner deletes it, and registers it with its fingerprint.
  let public_key = signing_keys_of(&classical).public.into_inner();
  let create = |public_key: String| {
    admin.manage(CreateSigningKey {
      name: "registered".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key,
    })
  };
  admin
    .manage(DeleteSigningKey {
      public_key: public_key.clone(),
    })
    .await
    .unwrap();
  let err = create(public_key).await.unwrap_err();
  assert_eq!(
    example_client::error_status(&err),
    Some(StatusCode::BAD_REQUEST)
  );
  assert!(
    format!("{err:#}").contains("<public key>.<fingerprint>"),
    "{err:#}"
  );
  create(hybrid_public_key(&classical).to_string())
    .await
    .unwrap();
  assert_eq!(
    send_signed(&app, path, body.clone(), hybrid(&classical)).await,
    StatusCode::OK
  );
  // A generated key is stored with the fingerprint of its own
  // post-quantum key. So was the one generated under `optional`,
  // which signs on with both keys.
  let generated = generated_signing_key(&admin, "generated").await;
  assert_eq!(
    enrolled_with(&admin, &generated).await,
    Some(post_quantum_fingerprint(&generated))
  );
  for private_key in [&generated, &generated_optional] {
    signing_key_client(&admin, private_key)
      .read(GetRequestInfo {})
      .await
      .unwrap();
  }
}

/// The body of a signed request is read before it is authenticated,
/// up to `AuthImpl::signed_request_body_limit` (2 MB by default): a
/// larger one is refused before its signature is looked at, whether
/// it is valid or not.
#[tokio::test]
async fn signed_request_body_is_limited() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  // Signs with the Ed25519 key alone.
  let private_key = unenrolled_signing_key(&admin, "classical").await;
  let host = app.host();

  let path = "/read/GetRequestInfo";
  // Valid JSON of the given length: `{}` and whitespace.
  let body = |len: usize| {
    let mut body = b"{}".to_vec();
    body.resize(len, b' ');
    body
  };
  let send = |body: Vec<u8>, valid: bool| {
    let timestamp = unix_timestamp_ms() as i64;
    let mut headers = signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      timestamp,
      &body,
    );
    if !valid {
      // In form, of no request.
      headers = with_header(
        headers,
        "x-api-signature",
        format!("{}==", "A".repeat(86)),
      );
    }
    send_signed(&app, path, body, headers)
  };

  const MB: usize = 1024 * 1024;
  assert_eq!(send(body(MB), true).await, StatusCode::OK);
  assert_eq!(send(body(2 * MB), true).await, StatusCode::OK);
  for valid in [true, false] {
    assert_eq!(
      send(body(2 * MB + 1), valid).await,
      StatusCode::PAYLOAD_TOO_LARGE,
      "valid signature: {valid}"
    );
  }
}

#[tokio::test]
async fn signature_headers_cannot_carry_another_body() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  // Signs with the Ed25519 key alone.
  let private_key = unenrolled_signing_key(&admin, "terraform").await;
  let host = app.host();

  // The admin key runs a harmless request on the route which takes
  // every request type in the body.
  let path = "/auth/manage";
  let listed = serde_json::to_vec(&json!({
    "type": "ListTrustedIssuers",
    "params": {},
  }))
  .unwrap();
  let headers = signed_headers(
    &private_key,
    &host,
    "POST",
    path,
    unix_timestamp_ms() as i64,
    &listed,
  );
  assert_eq!(
    send_signed(&app, path, listed, headers.clone()).await,
    StatusCode::OK
  );

  // Whoever sees its headers can't send another request with them
  // while the timestamp is valid, eg. one creating a trusted issuer
  // whose tokens are exchanged for an admin.
  let created = serde_json::to_vec(&json!({
    "type": "CreateTrustedIssuer",
    "params": CreateTrustedIssuer {
        name: "Admin CI".into(),
        enabled: true,
        issuer: app.idp.issuer.clone(),
        keys: TrustedIssuerKeys::Discovery {},
        audiences: vec!["https://example-app.test".into()],
        max_token_age_secs: 300,
        rules: vec![WorkloadRule {
          id: String::new(),
          name: "Admin".into(),
          enabled: true,
          claims: vec![WorkloadClaim {
            claim: "repository_id".into(),
            pattern: "12345".into(),
          }],
          groups: Vec::new(),
          admin: true,
          token_ttl_secs: 900,
        }],},
  }))
  .unwrap();
  assert_eq!(
    send_signed(&app, path, created.clone(), headers).await,
    StatusCode::UNAUTHORIZED
  );
  assert!(
    admin
      .manage(ListTrustedIssuers {})
      .await
      .unwrap()
      .is_empty()
  );

  // Signed by the key itself it is accepted.
  let headers = signed_headers(
    &private_key,
    &host,
    "POST",
    path,
    unix_timestamp_ms() as i64,
    &created,
  );
  assert_eq!(
    send_signed(&app, path, created, headers).await,
    StatusCode::OK
  );
  assert_eq!(
    admin.manage(ListTrustedIssuers {}).await.unwrap().len(),
    1
  );
}

#[tokio::test]
async fn signature_works_over_http2() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let private_key = generated_signing_key(&admin, "h2").await;
  let api = signing_key_client(&admin, &private_key);

  // The server sees the scheme and authority in the uri of an HTTP/2
  // request, the client signs the path and query, and the host on
  // its own.
  let mut h2 = api.clone();
  h2.reqwest = reqwest::Client::builder()
    .http2_prior_knowledge()
    .build()
    .unwrap();
  let info = h2.read(GetRequestInfo {}).await.unwrap();
  assert_eq!(info.auth_method, AuthMethod::PublicKey);
  h2.manage(example_client::auth::api::manage::GetUserId {})
    .await
    .unwrap();
}

/// A signed request is accepted once: the example's
/// `accept_signed_request` keeps the signatures it accepted
/// (mogh_auth_server's replay store), and the auth server hands it
/// every signed request, through each of the middlewares which take
/// one: the app's api (`authenticate_request`), the auth management
/// api, and the supporter api (`authenticate_user` + `finish`). The
/// exact request sent again within its tolerance is refused, as the
/// credentials it is (not its time); signed anew it is another one.
#[tokio::test]
async fn signed_request_is_accepted_once_on_every_api() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  // Signs with the Ed25519 key alone.
  let private_key = unenrolled_signing_key(&admin, "replayed").await;
  let host = app.host();
  let sign = |path: &str, body: &[u8]| {
    signed_headers(
      &private_key,
      &host,
      "POST",
      path,
      unix_timestamp_ms() as i64,
      body,
    )
  };
  let body = b"{}".to_vec();
  for path in [
    "/read/GetRequestInfo",
    "/auth/manage/ListTrustedIssuers",
    "/supporter/write/DeleteSupporterKey",
  ] {
    let headers = sign(path, &body);
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), headers.clone())
        .await;
    assert_eq!(status, StatusCode::OK, "{path}: {answer}");
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), headers).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    assert!(
      answer.contains("Invalid client credentials")
        && !answer.contains(SIGNED_AT_ANOTHER_TIME),
      "{path}: {answer}"
    );
    let (status, answer) =
      send_signed_answer(&app, path, body.clone(), sign(path, &body))
        .await;
    assert_eq!(status, StatusCode::OK, "{path}: {answer}");
  }
}

/// A tcp proxy on `listener` to `to` (`host:port`), whose first
/// connection is slow to get going: what the client sends over it
/// first is passed on `delay` late, as over a link which takes long
/// to set up a connection (DNS, TCP, TLS). Later connections are
/// fast.
fn slow_first_connection_proxy(
  listener: tokio::net::TcpListener,
  to: String,
  delay: std::time::Duration,
) {
  tokio::spawn(async move {
    let mut delay = Some(delay);
    while let Ok((mut inbound, _)) = listener.accept().await {
      let delay = delay.take();
      let to = to.clone();
      tokio::spawn(async move {
        if let Some(delay) = delay {
          tokio::time::sleep(delay).await;
        }
        let Ok(mut outbound) =
          tokio::net::TcpStream::connect(&to).await
        else {
          return;
        };
        let _ =
          tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
            .await;
      });
    }
  });
}

/// A request is signed before it goes out, so the time to set up a
/// connection counts against the timestamp tolerance of the server
/// (1 second). The first request over a slow new connection is
/// refused for its timestamp, and the client sends it once more,
/// signed anew, over a connection it opened before
/// (mogh_auth_client's `signed_post`).
#[tokio::test]
async fn signed_request_is_sent_anew_when_its_timestamp_aged() {
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy = format!("http://{}", listener.local_addr().unwrap());
  // The app is reached through the proxy too.
  let app = TestApp::spawn_with(TestAppOptions {
    config: json!({ "extra_hosts": [proxy] }),
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  let private_key = generated_signing_key(&admin, "slow link").await;
  let delay = std::time::Duration::from_millis(1500);
  slow_first_connection_proxy(
    listener,
    app.address.trim_start_matches("http://").to_string(),
    delay,
  );

  let mut api = signing_key_client(&admin, &private_key);
  api.address = proxy;
  let started = std::time::Instant::now();
  let info = api.read(GetRequestInfo {}).await.unwrap();
  assert_eq!(info.auth_method, AuthMethod::PublicKey);
  // The first attempt was held past the tolerance.
  assert!(started.elapsed() >= delay);
  // Later requests go out over the open connection.
  api
    .manage(example_client::auth::api::manage::GetUserId {})
    .await
    .unwrap();
}
