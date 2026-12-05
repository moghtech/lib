//! Supporter keys (`mogh_supporter`): the embedded api at
//! `/supporter`. The key in use is served signed for the browser's
//! nonce, never itself, and admins set or remove it over the write
//! api, which is used over the key of the config.
//!
//! The example trusts the test root with its ML-DSA-65 key
//! (`fixture::HYBRID_ROOT`), as an app trusts a root key which signs
//! with both: the key of these tests is the one with a post-quantum
//! signature (`fixture::HYBRID_KEY`), and a key without one is
//! refused.

use example_client::{
  ClientAuth, ExampleClient,
  api::{read::ListUsers, write::UpdateUserAccess},
  auth::{
    api::{
      manage::{CreateApiKey, CreateSigningKey, CreateTrustedIssuer},
      token::TOKEN_TYPE_JWT,
    },
    config::{TrustedIssuerKeys, WorkloadClaim, WorkloadRule},
  },
  supporter::{
    MAX_ICON_BYTES, SignedSupporterKey, SupporterBranding, Tier,
    api::{
      DeleteSupporterKey, GetSupporterBranding, GetSupporterKey,
      GetSupporterKeyInfo, SetSupporterBranding, SetSupporterKey,
      SupporterKeyInfo, SupporterKeySource,
    },
    fixture,
  },
};
use example_mock_idp::MintToken;
use reqwest::StatusCode;
use serde_json::json;

use crate::common::*;

/// The fixture key as an operator would paste it: wrapped every 64
/// characters, with a trailing newline.
fn wrapped_key() -> String {
  let mut wrapped = String::new();
  for (i, c) in fixture::HYBRID_KEY.chars().enumerate() {
    if i > 0 && i % 64 == 0 {
      wrapped.push('\n');
    }
    wrapped.push(c);
  }
  wrapped.push('\n');
  wrapped
}

/// The four parts of the fixture key: the payload, the root's
/// Ed25519 signature, the instance private key, and the root's
/// ML-DSA-65 signature.
fn key_parts() -> [&'static str; 4] {
  let parts = fixture::HYBRID_KEY.split('.').collect::<Vec<_>>();
  parts.try_into().expect("The fixture key has 4 parts")
}

/// The instance private key: the third part of the key, the only
/// secret in it.
fn instance_private_key() -> &'static str {
  key_parts()[2]
}

/// The fixture key with another instance key (32 bytes of `0x07`):
/// it parses, but its root signature does not verify.
fn other_instance_key() -> String {
  let [payload, payload_sig, _, post_quantum_sig] = key_parts();
  format!(
    "{payload}.{payload_sig}.BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc.{post_quantum_sig}"
  )
}

/// Asks the server to set `key`, which it refuses for `reason`. What
/// a refused key leaves behind, in the answer and in the log, is that
/// reason and never the key: its third part is the instance private
/// key, the only secret in it.
async fn assert_refused(
  app: &TestApp,
  admin: &ExampleClient,
  key: String,
  reason: &str,
) {
  let secret = key.split('.').nth(2).unwrap().to_string();
  let Err(e) = admin.supporter_write(SetSupporterKey { key }).await
  else {
    panic!("A key was accepted: {reason}");
  };
  assert_eq!(
    example_client::error_status(&e),
    Some(StatusCode::BAD_REQUEST),
    "{reason}"
  );
  let text = format!("{e:#}");
  assert!(text.contains("Invalid supporter key"), "{text}");
  assert!(text.contains(reason), "{text}");
  assert!(!text.contains(&secret), "{text}");
  let logs = app.logs();
  assert!(!logs.contains(&secret), "{logs}");
}

async fn spawn_with_key() -> TestApp {
  TestApp::spawn_with(TestAppOptions {
    config: json!({ "supporter_key": wrapped_key() }),
    ..Default::default()
  })
  .await
}

async fn signed_key(
  client: &ExampleClient,
) -> Option<SignedSupporterKey> {
  client
    .supporter_read(GetSupporterKey {
      nonce: fixture::NONCE.into(),
    })
    .await
    .unwrap()
}

/// Asserts that `answer` is the answer of the fixture key for the
/// fixture nonce: every field as the fixture pins it, but for the
/// ML-DSA-65 signature of the nonce, which is another in every
/// answer and is verified.
#[track_caller]
fn assert_fixture_answer(answer: Option<SignedSupporterKey>) {
  let Some(answer) = answer else {
    panic!("No supporter key was served");
  };
  assert_eq!(answer.payload, fixture::HYBRID_PAYLOAD);
  assert_eq!(answer.nonce_sig, fixture::HYBRID_NONCE_SIG);
  assert!(
    fixture::is_hybrid_response(&answer),
    "Not the answer of the fixture: {answer:?}"
  );
}

/// An answer without what differs between two answers for the same
/// nonce: the ML-DSA-65 signature of the nonce.
fn comparable(
  answer: Option<SignedSupporterKey>,
) -> Option<SignedSupporterKey> {
  answer.map(|answer| SignedSupporterKey {
    nonce_sig_post_quantum: None,
    ..answer
  })
}

async fn info(client: &ExampleClient) -> SupporterKeyInfo {
  client.supporter_read(GetSupporterKeyInfo {}).await.unwrap()
}

fn assert_acme(info: &SupporterKeyInfo) {
  let supporter = info.supporter.as_ref().expect("no supporter");
  assert_eq!(supporter.name, fixture::NAME);
  assert_eq!(supporter.tier, Tier::Organization);
  assert_eq!(supporter.since, fixture::SINCE);
  assert_eq!(supporter.covers, fixture::COVERS);
  assert_eq!(supporter.id, fixture::ID);
  assert_eq!(supporter.root_key_id, fixture::ROOT_KEY_ID);
  assert_eq!(supporter.app, "komodo");
  // The format version of a key with a post-quantum signature.
  assert_eq!(supporter.version, 2);
}

#[tokio::test]
async fn without_a_key_the_response_is_null() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;
  assert_eq!(signed_key(&admin).await, None);
  assert_eq!(signed_key(&user).await, None);
  // The nonce is checked first: a bad one is a 400 either way.
  let res = admin
    .supporter_read(GetSupporterKey {
      nonce: "not-a-nonce".into(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::BAD_REQUEST);
  assert_eq!(
    info(&admin).await,
    SupporterKeyInfo {
      source: SupporterKeySource::None,
      config_key: false,
      supporter: None,
      problem: None,
    }
  );
  // The management requests are for admins.
  let res = user.supporter_read(GetSupporterKeyInfo {}).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let res = user
    .supporter_write(SetSupporterKey {
      key: fixture::HYBRID_KEY.into(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let res = user.supporter_write(DeleteSupporterKey {}).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  assert_eq!(signed_key(&user).await, None);
  assert!(
    app.logs().contains("No supporter key in use"),
    "{}",
    app.logs()
  );
}

#[tokio::test]
async fn the_key_is_served_signed_for_the_nonce() {
  let app = spawn_with_key().await;
  let admin = app.sign_up("admin").await;

  // Exactly the answer the fixture pins: both signatures of the
  // root, both instance public keys, and both signatures of the
  // nonce.
  let answer = signed_key(&admin).await;
  assert_fixture_answer(answer.clone());
  let answer = answer.unwrap();
  assert_eq!(answer.payload_sig, fixture::HYBRID_PAYLOAD_SIG);
  assert_eq!(
    answer.instance_public_key,
    fixture::INSTANCE_PUBLIC_KEY
  );
  assert_eq!(
    answer.payload_sig_post_quantum.as_deref(),
    Some(fixture::HYBRID_PAYLOAD_SIG_POST_QUANTUM)
  );
  assert_eq!(
    answer.instance_public_key_post_quantum.as_deref(),
    Some(fixture::INSTANCE_PUBLIC_KEY_POST_QUANTUM)
  );
  // The ML-DSA-65 signature of the nonce is another every time, the
  // Ed25519 one the same.
  let again = signed_key(&admin).await.unwrap();
  assert_ne!(
    again.nonce_sig_post_quantum,
    answer.nonce_sig_post_quantum
  );
  assert_eq!(
    comparable(Some(again)),
    comparable(Some(answer.clone()))
  );

  // Another nonce, other signatures over the same key.
  let other = admin
    .supporter_read(GetSupporterKey {
      nonce: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI".into(),
    })
    .await
    .unwrap()
    .unwrap();
  assert_eq!(other.payload, fixture::HYBRID_PAYLOAD);
  assert_eq!(other.payload_sig, fixture::HYBRID_PAYLOAD_SIG);
  assert_eq!(other.instance_public_key, fixture::INSTANCE_PUBLIC_KEY);
  assert_ne!(other.nonce_sig, fixture::HYBRID_NONCE_SIG);
  assert_eq!(
    other.payload_sig_post_quantum,
    answer.payload_sig_post_quantum
  );
  assert_eq!(
    other.instance_public_key_post_quantum,
    answer.instance_public_key_post_quantum
  );
  // Its ML-DSA-65 signature is for that nonce: in the answer for
  // the fixture's it does not verify.
  assert!(!fixture::is_hybrid_response(&SignedSupporterKey {
    nonce_sig_post_quantum: other.nonce_sig_post_quantum.clone(),
    ..answer.clone()
  }));

  // What the management UI shows: never the key.
  let info = info(&admin).await;
  assert_eq!(info.source, SupporterKeySource::Config);
  assert!(info.config_key);
  assert_eq!(info.problem, None);
  assert_acme(&info);
  let json = serde_json::to_string(&info).unwrap();
  assert!(!json.contains(instance_private_key()), "{json}");

  // Authenticated like every request of the UI: no credentials, and
  // the variant path form.
  let res = app
    .client()
    .supporter_read(GetSupporterKey {
      nonce: fixture::NONCE.into(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);
  let res = admin
    .reqwest
    .post(format!("{}/supporter/read/GetSupporterKey", app.address))
    .header(
      "authorization",
      match &admin.auth {
        example_client::ClientAuth::Jwt(jwt) => jwt.clone(),
        _ => unreachable!(),
      },
    )
    .json(&json!({ "nonce": fixture::NONCE }))
    .send()
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  // As JSON: the three post-quantum fields next to the four of
  // every answer.
  let json = res.json::<serde_json::Value>().await.unwrap();
  let mut fields = json
    .as_object()
    .unwrap()
    .keys()
    .cloned()
    .collect::<Vec<_>>();
  fields.sort();
  assert_eq!(
    fields,
    [
      "instance_public_key",
      "instance_public_key_post_quantum",
      "nonce_sig",
      "nonce_sig_post_quantum",
      "payload",
      "payload_sig",
      "payload_sig_post_quantum",
    ]
  );
  assert_fixture_answer(Some(serde_json::from_value(json).unwrap()));

  // Logged at startup with what the badge shows, never the key.
  let logs = app.logs();
  assert!(
    logs.contains(
      "Supporter key configured for Acme Corp (organization), covers releases up to 2027-09-30, post-quantum signature verified"
    ),
    "{logs}"
  );
  // And the root keys of the build, with what each verifies.
  assert!(
    logs.contains(&format!(
      "Supporter keys are verified under the root keys {} (Ed25519 and ML-DSA-65)",
      fixture::ROOT_KEY_ID
    )),
    "{logs}"
  );
  let secret = instance_private_key();
  // The config wraps the key every 64 characters, which falls inside
  // this part once: its tail is contiguous.
  assert!(!logs.contains(&secret[12..]), "{logs}");
  assert!(!logs.contains(&secret[..12]), "{logs}");
}

#[tokio::test]
async fn the_nonce_must_be_32_bytes() {
  let app = spawn_with_key().await;
  let admin = app.sign_up("admin").await;
  for nonce in [
    // 31 and 33 bytes.
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ",
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB",
    // Padding, standard base64, whitespace, empty.
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    "+QEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
    " AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
    "",
  ] {
    let res = admin
      .supporter_read(GetSupporterKey {
        nonce: nonce.into(),
      })
      .await;
    let Err(e) = res else {
      panic!("{nonce:?} was accepted");
    };
    assert_eq!(
      example_client::error_status(&e),
      Some(StatusCode::BAD_REQUEST),
      "{nonce:?}: {e:#}"
    );
    assert!(format!("{e:#}").contains("nonce"), "{nonce:?}: {e:#}");
  }
}

#[tokio::test]
async fn the_key_comes_from_the_environment_or_a_file() {
  // The environment, with spaces in the key.
  let spaced = fixture::HYBRID_KEY.replace('.', " . ");
  let app = TestApp::spawn_with(TestAppOptions {
    env: vec![(
      "EXAMPLE_SUPPORTER_KEY".into(),
      format!(" {spaced} "),
    )],
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  assert_fixture_answer(signed_key(&admin).await);

  // A file, like a docker secret.
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("supporter_key");
  std::fs::write(&path, wrapped_key()).unwrap();
  let app = TestApp::spawn_with(TestAppOptions {
    env: vec![(
      "EXAMPLE_SUPPORTER_KEY_FILE".into(),
      path.to_string_lossy().into_owned(),
    )],
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  assert_fixture_answer(signed_key(&admin).await);
}

#[tokio::test]
async fn an_invalid_config_key_is_ignored_and_logged() {
  let [payload, payload_sig, instance_key, post_quantum_sig] =
    key_parts();
  let (_, rest) = fixture::HYBRID_KEY.split_once('.').unwrap();
  for (key, reason) in [
    ("not.a.key", "base64url"),
    (&format!("{payload}.{payload_sig}"), "2 parts"),
    // A 31 byte seed.
    (
      &format!(
        "{payload}.{payload_sig}.AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"
      ),
      "31 bytes, expected 32",
    ),
    (&format!("{}=.{rest}", payload), "base64url"),
    // The post-quantum signature cut short, as a key pasted without
    // its last line is: 3072 of its 3309 bytes.
    (
      &format!(
        "{payload}.{payload_sig}.{instance_key}.{}",
        &post_quantum_sig[..4096]
      ),
      "post-quantum root signature of the key is 3072 bytes, expected 3309",
    ),
    (&format!("{}.AQEB", fixture::HYBRID_KEY), "5 parts"),
  ] {
    let app = TestApp::spawn_with(TestAppOptions {
      config: json!({ "supporter_key": key }),
      ..Default::default()
    })
    .await;
    let admin = app.sign_up("admin").await;
    // The app runs as if no key were set.
    assert_eq!(signed_key(&admin).await, None, "{key}");
    let info = info(&admin).await;
    assert_eq!(info.source, SupporterKeySource::None, "{key}");
    // The config does set one, which an admin can replace.
    assert!(info.config_key, "{key}");
    let logs = app.logs();
    assert!(
      logs.contains("Ignoring the configured supporter key"),
      "{key}: {logs}"
    );
    assert!(logs.contains(reason), "{key}: {logs}");
    // With the reason, never the key.
    assert!(!logs.contains(key), "{key}: {logs}");
  }
}

#[tokio::test]
async fn admins_set_and_remove_the_key() {
  let mut app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;

  // A key which does not parse is refused with the reason, and
  // nothing changes.
  let res = admin
    .supporter_write(SetSupporterKey {
      key: "not.a.key".into(),
    })
    .await;
  let Err(e) = res else {
    panic!("The key was accepted");
  };
  assert_eq!(
    example_client::error_status(&e),
    Some(StatusCode::BAD_REQUEST)
  );
  let text = format!("{e:#}");
  assert!(text.contains("Invalid supporter key"), "{text}");
  assert!(text.contains("base64url"), "{text}");
  assert_eq!(info(&admin).await.source, SupporterKeySource::None);

  // The key as pasted, wrapped: used right away, by everyone.
  let info_after = admin
    .supporter_write(SetSupporterKey { key: wrapped_key() })
    .await
    .unwrap();
  assert_eq!(info_after.source, SupporterKeySource::Stored);
  assert!(!info_after.config_key);
  assert_eq!(info_after.problem, None);
  assert_acme(&info_after);
  assert_eq!(info(&admin).await, info_after);
  assert_fixture_answer(signed_key(&admin).await);
  assert_fixture_answer(signed_key(&user).await);

  // Kept across restarts, encrypted at rest.
  app.restart().await;
  let admin = app.log_in("admin").await;
  assert_fixture_answer(signed_key(&admin).await);
  assert_eq!(info(&admin).await.source, SupporterKeySource::Stored);
  let secret = instance_private_key();
  for file in ["data/example.db", "data/example.db-wal"] {
    let contents = std::fs::read(app.path(file)).unwrap_or_default();
    assert!(
      !contents
        .windows(secret.len())
        .any(|window| window == secret.as_bytes()),
      "The supporter key is stored in plain text in {file}"
    );
  }
  let logs = app.logs();
  assert!(logs.contains("Supporter key set by admin"), "{logs}");
  // The restart names the key it loaded as the stored one: this app
  // has no config key, where an operator would look in vain.
  assert!(
    logs.contains(
      "Supporter key stored for Acme Corp (organization), covers releases up to 2027-09-30, post-quantum signature verified"
    ),
    "{logs}"
  );
  assert!(!logs.contains("Supporter key configured"), "{logs}");
  assert!(!logs.contains(secret), "{logs}");

  // Removed: no key again, for everyone, also after a restart.
  let removed =
    admin.supporter_write(DeleteSupporterKey {}).await.unwrap();
  assert_eq!(removed.source, SupporterKeySource::None);
  assert_eq!(removed.supporter, None);
  assert_eq!(signed_key(&admin).await, None);
  assert_eq!(signed_key(&user).await, None);
  // Removing nothing is fine.
  let removed =
    admin.supporter_write(DeleteSupporterKey {}).await.unwrap();
  assert_eq!(removed.source, SupporterKeySource::None);
  app.restart().await;
  let admin = app.log_in("admin").await;
  assert_eq!(signed_key(&admin).await, None);
  assert!(
    app.logs().contains("Supporter key removed by admin"),
    "{}",
    app.logs()
  );
}

/// The example gives its root key with the ML-DSA-65 key, so a key
/// signed with Ed25519 alone is no key here, however valid that
/// signature: a quantum computer makes one from the root public key,
/// which sits in the source of the app.
#[tokio::test]
async fn a_key_without_a_post_quantum_signature_is_refused() {
  // As the config's key it stays where it is, is not served, and an
  // admin reads why.
  let app = TestApp::spawn_with(TestAppOptions {
    config: json!({ "supporter_key": fixture::KEY }),
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;
  assert_eq!(signed_key(&user).await, None);
  let before = info(&admin).await;
  assert_eq!(before.source, SupporterKeySource::Config);
  let problem = before.problem.as_deref().expect("no problem");
  assert!(
    problem.contains(&format!(
      "The key has no post-quantum signature, which the root key {} requires here",
      fixture::ROOT_KEY_ID
    )),
    "{problem}"
  );
  // The payload still decodes: it names the supporter.
  let supporter = before.supporter.as_ref().expect("no supporter");
  assert_eq!(supporter.name, fixture::NAME);
  assert_eq!(supporter.version, 1);
  // Such a key brands nothing.
  let res = admin
    .supporter_write(SetSupporterBranding {
      branding: acme_branding(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::BAD_REQUEST);
  let logs = app.logs();
  assert!(
    logs.contains("it is not served and the badge will not show"),
    "{logs}"
  );
  assert!(logs.contains("no post-quantum signature"), "{logs}");

  // Over the api it is refused with the reason, like every key
  // which does not verify, and nothing is stored.
  let refused = |key: String, reason: &'static str| {
    assert_refused(&app, &admin, key, reason)
  };
  refused(fixture::KEY.into(), "no post-quantum signature").await;
  refused(
    fixture::mint(fixture::APP, "Other Corp", Tier::Sponsor),
    "no post-quantum signature",
  )
  .await;

  // The key with both signatures cut to three parts is no key
  // without one: the root signed other bytes for it.
  let [payload, payload_sig, instance_key, post_quantum_sig] =
    key_parts();
  refused(
    format!("{payload}.{payload_sig}.{instance_key}"),
    "The root signature does not verify",
  )
  .await;
  // Nor does the post-quantum signature of another key go with it,
  // or the root's own with one byte changed.
  let other =
    fixture::mint_hybrid(fixture::APP, "Other Corp", Tier::Sponsor);
  let other_sig = other.rsplit('.').next().unwrap();
  refused(
    format!("{payload}.{payload_sig}.{instance_key}.{other_sig}"),
    "The post-quantum root signature does not verify",
  )
  .await;
  let mut changed = post_quantum_sig.to_string();
  let last = if changed.ends_with('A') { "Q" } else { "A" };
  changed.replace_range(changed.len() - 1.., last);
  // The last character holds 2 bits of the last byte: another
  // one is another signature (or no canonical base64url).
  let res = admin
    .supporter_write(SetSupporterKey {
      key: format!(
        "{payload}.{payload_sig}.{instance_key}.{changed}"
      ),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::BAD_REQUEST);
  let mut changed = post_quantum_sig.to_string();
  let first = if changed.starts_with('A') { "B" } else { "A" };
  changed.replace_range(..1, first);
  refused(
    format!("{payload}.{payload_sig}.{instance_key}.{changed}"),
    "The post-quantum root signature does not verify",
  )
  .await;
  assert_eq!(info(&admin).await.source, SupporterKeySource::Config);
  assert_eq!(signed_key(&user).await, None);

  // The key with both signatures is taken, and served.
  let stored = admin
    .supporter_write(SetSupporterKey { key: wrapped_key() })
    .await
    .unwrap();
  assert_eq!(stored.source, SupporterKeySource::Stored);
  assert_eq!(stored.problem, None);
  assert_acme(&stored);
  assert_fixture_answer(signed_key(&user).await);
}

#[tokio::test]
async fn a_stored_key_is_used_over_the_config_key() {
  // The config's key parses but does not verify: another instance
  // key than the root signed.
  let app = TestApp::spawn_with(TestAppOptions {
    config: json!({ "supporter_key": other_instance_key() }),
    ..Default::default()
  })
  .await;
  let admin = app.sign_up("admin").await;
  let before = info(&admin).await;
  assert_eq!(before.source, SupporterKeySource::Config);
  assert!(before.config_key);
  // The payload still decodes, the problem says why there is no
  // badge: the server does not serve a key which does not verify.
  assert_acme(&before);
  let problem = before.problem.as_deref().expect("no problem");
  assert!(problem.contains("root signature"), "{problem}");
  assert_eq!(signed_key(&admin).await, None);
  assert!(
    app
      .logs()
      .contains("it is not served and the badge will not show"),
    "{}",
    app.logs()
  );

  // The stored key wins.
  let stored = admin
    .supporter_write(SetSupporterKey {
      key: fixture::HYBRID_KEY.into(),
    })
    .await
    .unwrap();
  assert_eq!(stored.source, SupporterKeySource::Stored);
  assert!(stored.config_key);
  assert_eq!(stored.problem, None);
  assert_fixture_answer(signed_key(&admin).await);

  // Removing it falls back to the config's.
  let removed =
    admin.supporter_write(DeleteSupporterKey {}).await.unwrap();
  assert_eq!(removed.source, SupporterKeySource::Config);
  assert!(removed.config_key);
  assert!(removed.problem.is_some());
  assert_eq!(signed_key(&admin).await, None);
}

#[tokio::test]
async fn only_a_key_which_verifies_is_set_served_and_branded() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;
  let try_set = |key: String| {
    let admin = &admin;
    async move { admin.supporter_write(SetSupporterKey { key }).await }
  };
  let set = |key: String| async move { try_set(key).await.unwrap() };
  let brand = || async {
    admin
      .supporter_write(SetSupporterBranding {
        branding: acme_branding(),
      })
      .await
  };
  // What a refused key leaves behind: the reason, never the key.
  let refused = |key: String, reason: &'static str| {
    assert_refused(&app, &admin, key, reason)
  };

  // A key which does not verify is refused with the reason, like one
  // which does not parse, whatever its payload says: its root
  // signature, or the app it is for. Nothing is kept, served or
  // branded.
  refused(other_instance_key(), "root signature does not verify")
    .await;
  refused(
    fixture::mint_hybrid("cicada", "Acme Corp", Tier::Organization),
    "is for `cicada`",
  )
  .await;
  assert_eq!(info(&admin).await.source, SupporterKeySource::None);
  assert_eq!(signed_key(&user).await, None);
  assert_eq!(status_of(brand().await), StatusCode::BAD_REQUEST);

  // An individual's key verifies and is served, without branding.
  let individual = set(fixture::mint_hybrid(
    "komodo",
    "Ada Lovelace",
    Tier::Individual,
  ))
  .await;
  assert_eq!(individual.problem, None);
  assert_eq!(individual.supporter.unwrap().tier, Tier::Individual);
  assert!(signed_key(&user).await.is_some());
  assert_eq!(status_of(brand().await), StatusCode::BAD_REQUEST);

  // A sponsor's is served and branded.
  let sponsor =
    set(fixture::mint_hybrid("komodo", "Acme Corp", Tier::Sponsor))
      .await;
  assert_eq!(sponsor.problem, None);
  assert!(signed_key(&user).await.is_some());
  assert_eq!(brand().await.unwrap(), acme_branding());

  // A refused key changes nothing: the key in use stays in use.
  let served = comparable(signed_key(&user).await);
  assert!(served.is_some());
  refused(other_instance_key(), "root signature does not verify")
    .await;
  assert_eq!(
    status_of(try_set("not.a.key".into()).await),
    StatusCode::BAD_REQUEST
  );
  let still = info(&admin).await;
  assert_eq!(still.source, SupporterKeySource::Stored);
  assert_eq!(still.supporter.unwrap().tier, Tier::Sponsor);
  assert_eq!(still.problem, None);
  assert_eq!(comparable(signed_key(&user).await), served);

  // It is verified again at startup.
  let mut app = app;
  app.restart().await;
  let user = app.log_in("user").await;
  assert!(signed_key(&user).await.is_some());
}

/// The branding of the tests: a path on the app, sized, with the
/// organization's link, as the home button.
fn acme_branding() -> SupporterBranding {
  SupporterBranding {
    icon: Some("/icons/acme.png".into()),
    icon_width: Some(120),
    icon_height: Some(32),
    link: Some("https://acme.example/about".into()),
    replace_home: true,
    hide_name: false,
    uppercase_name: true,
  }
}

async fn branding(client: &ExampleClient) -> SupporterBranding {
  client
    .supporter_read(GetSupporterBranding {})
    .await
    .unwrap()
}

#[tokio::test]
async fn branding_is_for_organization_keys_and_admins() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;

  // The default, for every user: the topbar reads it.
  assert_eq!(branding(&user).await, SupporterBranding::default());
  let res =
    app.client().supporter_read(GetSupporterBranding {}).await;
  assert_eq!(status_of(res), StatusCode::UNAUTHORIZED);

  // Admins alone set it.
  let res = user
    .supporter_write(SetSupporterBranding {
      branding: acme_branding(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);

  // Without the key of an organization there is nothing to brand.
  let res = admin
    .supporter_write(SetSupporterBranding {
      branding: acme_branding(),
    })
    .await;
  let Err(e) = res else {
    panic!("The branding was accepted without a key");
  };
  assert_eq!(
    example_client::error_status(&e),
    Some(StatusCode::BAD_REQUEST)
  );
  assert!(
    format!("{e:#}").contains("organizations and sponsors"),
    "{e:#}"
  );
  assert_eq!(branding(&admin).await, SupporterBranding::default());

  // The default is accepted whatever the key: it clears.
  let cleared = admin
    .supporter_write(SetSupporterBranding {
      branding: SupporterBranding::default(),
    })
    .await
    .unwrap();
  assert_eq!(cleared, SupporterBranding::default());
}

#[tokio::test]
async fn admins_set_the_branding_of_an_organization_key() {
  let mut app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;
  admin
    .supporter_write(SetSupporterKey {
      key: fixture::HYBRID_KEY.into(),
    })
    .await
    .unwrap();

  // Set whole, the icon and the link trimmed, and read by every
  // user.
  let set = admin
    .supporter_write(SetSupporterBranding {
      branding: SupporterBranding {
        icon: Some("  /icons/acme.png\n".into()),
        link: Some(" https://acme.example/about\n".into()),
        ..acme_branding()
      },
    })
    .await
    .unwrap();
  assert_eq!(set, acme_branding());
  assert_eq!(branding(&user).await, acme_branding());
  assert!(
    app.logs().contains("link https://acme.example/about"),
    "{}",
    app.logs()
  );
  // The name in capitals, as the branding of the tests has it.
  assert!(set.uppercase_name);
  assert!(app.logs().contains("name in capitals: true"));

  // What is not valid is refused with the reason, never the icon,
  // and changes nothing.
  for (bad, reason) in [
    (
      SupporterBranding {
        icon: Some("javascript:alert(1)".into()),
        ..acme_branding()
      },
      "not an image url",
    ),
    (
      SupporterBranding {
        icon: Some("//evil.example/logo.png".into()),
        ..acme_branding()
      },
      "not an image url",
    ),
    (
      SupporterBranding {
        icon: Some("data:text/html;base64,AQID".into()),
        ..acme_branding()
      },
      "not a png",
    ),
    (
      SupporterBranding {
        icon_width: Some(4000),
        ..acme_branding()
      },
      "icon width is 4000 pixels",
    ),
    (
      SupporterBranding {
        icon_height: Some(1),
        ..acme_branding()
      },
      "icon height is 1 pixels",
    ),
    // Nothing but a web address is opened by a click on the badge.
    (
      SupporterBranding {
        link: Some("javascript:alert(1)".into()),
        ..acme_branding()
      },
      "not a web address",
    ),
    (
      SupporterBranding {
        link: Some("/settings".into()),
        ..acme_branding()
      },
      "not a web address",
    ),
  ] {
    let res = admin
      .supporter_write(SetSupporterBranding { branding: bad })
      .await;
    let Err(e) = res else {
      panic!("{reason} was accepted");
    };
    assert_eq!(
      example_client::error_status(&e),
      Some(StatusCode::BAD_REQUEST),
      "{reason}"
    );
    let text = format!("{e:#}");
    assert!(text.contains("Invalid supporter branding"), "{text}");
    assert!(text.contains(reason), "{text}");
    assert!(!text.contains("alert"), "{text}");
  }
  assert_eq!(branding(&admin).await, acme_branding());

  // An uploaded icon is the image as a data url, never logged.
  let image = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
  let uploaded = SupporterBranding {
    icon: Some(image.into()),
    icon_width: None,
    icon_height: Some(40),
    link: None,
    replace_home: false,
    hide_name: false,
    uppercase_name: false,
  };
  let set = admin
    .supporter_write(SetSupporterBranding {
      branding: uploaded.clone(),
    })
    .await
    .unwrap();
  assert_eq!(set, uploaded);
  let logs = app.logs();
  assert!(
    logs.contains("Supporter branding set by admin: icon uploaded"),
    "{logs}"
  );
  assert!(!logs.contains("iVBORw0KGgo"), "{logs}");

  // Kept across restarts.
  app.restart().await;
  let admin = app.log_in("admin").await;
  let user = app.log_in("user").await;
  assert_eq!(branding(&user).await, uploaded);

  // What is unset is left out of the answer.
  let res = admin
    .reqwest
    .post(format!(
      "{}/supporter/read/GetSupporterBranding",
      app.address
    ))
    .header(
      "authorization",
      match &admin.auth {
        example_client::ClientAuth::Jwt(jwt) => jwt.clone(),
        _ => unreachable!(),
      },
    )
    .json(&json!({}))
    .send()
    .await
    .unwrap();
  assert_eq!(res.status(), StatusCode::OK);
  assert_eq!(
    res.json::<serde_json::Value>().await.unwrap(),
    json!({
      "icon": image,
      "icon_height": 40,
      "replace_home": false,
      "hide_name": false,
      "uppercase_name": false,
    })
  );

  // The name is hidden behind an icon which includes it, on the
  // badge or as the home button, and never without an icon.
  let alone = SupporterBranding {
    hide_name: true,
    ..uploaded.clone()
  };
  let set = admin
    .supporter_write(SetSupporterBranding {
      branding: alone.clone(),
    })
    .await
    .unwrap();
  assert_eq!(set, alone);
  assert_eq!(branding(&user).await, alone);
  assert!(app.logs().contains("hides the name: true"));
  let set = admin
    .supporter_write(SetSupporterBranding {
      branding: SupporterBranding {
        icon: None,
        ..alone.clone()
      },
    })
    .await
    .unwrap();
  assert!(!set.hide_name, "nothing would name the supporter");
  assert_eq!(branding(&user).await.icon, None);
  // Back to the uploaded icon, with its name.
  admin
    .supporter_write(SetSupporterBranding {
      branding: uploaded.clone(),
    })
    .await
    .unwrap();

  // With the key removed the branding stays kept (the browser shows
  // it only for a key it verified), and only the default is accepted.
  admin.supporter_write(DeleteSupporterKey {}).await.unwrap();
  assert_eq!(branding(&admin).await, uploaded);
  let res = admin
    .supporter_write(SetSupporterBranding {
      branding: acme_branding(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::BAD_REQUEST);
  admin
    .supporter_write(SetSupporterBranding {
      branding: SupporterBranding::default(),
    })
    .await
    .unwrap();
  assert_eq!(branding(&admin).await, SupporterBranding::default());
}

/// An uploaded icon of `bytes` zero bytes, as its `data:` url.
fn icon_of(bytes: usize) -> String {
  // Zero bytes are `A`s in base64, padded to a multiple of four.
  let data = match bytes % 3 {
    0 => "A".repeat(bytes / 3 * 4),
    1 => format!("{}==", "A".repeat(bytes / 3 * 4 + 2)),
    _ => format!("{}=", "A".repeat(bytes / 3 * 4 + 3)),
  };
  format!("data:image/png;base64,{data}")
}

#[tokio::test]
async fn the_largest_uploaded_icon_fits_the_api() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let user = app.sign_up("user").await;
  admin
    .supporter_write(SetSupporterKey {
      key: fixture::HYBRID_KEY.into(),
    })
    .await
    .unwrap();

  // The largest icon goes through the request body limits, both
  // ways, and is kept whole.
  let largest = SupporterBranding {
    icon: Some(icon_of(MAX_ICON_BYTES)),
    ..Default::default()
  };
  let set = admin
    .supporter_write(SetSupporterBranding {
      branding: largest.clone(),
    })
    .await
    .unwrap();
  assert_eq!(set, largest);
  assert_eq!(branding(&user).await, largest);

  // One byte more is refused with the sizes, and changes nothing.
  let res = admin
    .supporter_write(SetSupporterBranding {
      branding: SupporterBranding {
        icon: Some(icon_of(MAX_ICON_BYTES + 1)),
        ..Default::default()
      },
    })
    .await;
  let Err(e) = res else {
    panic!("An icon over the limit was accepted");
  };
  assert_eq!(
    example_client::error_status(&e),
    Some(StatusCode::BAD_REQUEST)
  );
  let text = format!("{e:#}");
  assert!(
    text.contains(&format!(
      "The uploaded icon is {} bytes, the most is {MAX_ICON_BYTES}",
      MAX_ICON_BYTES + 1
    )),
    "{}",
    &text[..text.len().min(400)]
  );
  assert!(!text.contains("AAAAAAAA"));
  assert_eq!(branding(&user).await, largest);
  // Nothing of the image is logged.
  assert!(!app.logs().contains("AAAAAAAA"));
}

/// The audience of the tokens [admin_issuer] takes.
const AUDIENCE: &str = "https://example-app.test";

/// A trusted issuer whose rule makes the workloads of the repository
/// `12345` admins of the app.
fn admin_issuer(app: &TestApp) -> CreateTrustedIssuer {
  CreateTrustedIssuer {
    name: "Infra CI".into(),
    enabled: true,
    issuer: app.idp.issuer.clone(),
    keys: TrustedIssuerKeys::Discovery {},
    audiences: vec![AUDIENCE.into()],
    max_token_age_secs: 300,
    rules: vec![WorkloadRule {
      id: String::new(),
      name: "Infra".into(),
      enabled: true,
      claims: vec![WorkloadClaim {
        claim: "repository_id".into(),
        pattern: "12345".into(),
      }],
      groups: Vec::new(),
      admin: true,
      token_ttl_secs: 900,
    }],
  }
}

/// A workload of the rule of [admin_issuer], authenticated with the
/// token it exchanged its platform's token for.
async fn admin_workload(app: &TestApp) -> ExampleClient {
  let token = app.idp.mint(MintToken {
    sub: "repo:my-org/infra:ref:refs/heads/main".into(),
    aud: vec![AUDIENCE.into()],
    claims: json!({ "repository_id": "12345" })
      .as_object()
      .unwrap()
      .clone(),
    ..Default::default()
  });
  let res = app.token_exchange(&token, TOKEN_TYPE_JWT).await.unwrap();
  app.client().with_auth(ClientAuth::Jwt(res.access_token))
}

async fn set_access(
  admin: &ExampleClient,
  user_id: &str,
  enabled: bool,
  is_admin: bool,
) {
  admin
    .write(UpdateUserAccess {
      user_id: user_id.into(),
      enabled: Some(enabled),
      admin: Some(is_admin),
      groups: None,
    })
    .await
    .unwrap();
}

/// `POST /supporter/{api}/{variant}`, the type in the path and the
/// params alone as the body, authenticated as `client`.
async fn supporter_variant(
  client: &ExampleClient,
  api: &str,
  variant: &str,
  params: serde_json::Value,
) -> reqwest::Response {
  client
    .authenticate(
      client
        .reqwest
        .post(format!("{}/supporter/{api}/{variant}", client.address))
        .json(&params),
    )
    .unwrap()
    .send()
    .await
    .unwrap()
}

/// A workload whose rule makes it an admin of the app reads what
/// every user reads, and manages nothing of the supporter key: a CI
/// identity can't replace the key or the branding of the instance.
#[tokio::test]
async fn admin_workloads_can_not_manage_the_key() {
  let app = spawn_with_key().await;
  let admin = app.sign_up("admin").await;
  admin.manage(admin_issuer(&app)).await.unwrap();
  let workload = admin_workload(&app).await;
  // An admin of the app, as its rule says.
  workload.read(ListUsers {}).await.unwrap();

  // What every user reads: the badge and its branding.
  assert_fixture_answer(signed_key(&workload).await);
  assert_eq!(branding(&workload).await, SupporterBranding::default());

  // The management requests, refused. The key it tries to set
  // verifies, so only the refusal keeps it out.
  let res = workload.supporter_read(GetSupporterKeyInfo {}).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let other_key =
    fixture::mint_hybrid(fixture::APP, "Other Corp", Tier::Sponsor);
  let res = workload
    .supporter_write(SetSupporterKey { key: other_key })
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let res = workload.supporter_write(DeleteSupporterKey {}).await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  let res = workload
    .supporter_write(SetSupporterBranding {
      branding: acme_branding(),
    })
    .await;
  assert_eq!(status_of(res), StatusCode::FORBIDDEN);
  assert_eq!(
    supporter_variant(
      &workload,
      "read",
      "GetSupporterKeyInfo",
      json!({})
    )
    .await
    .status(),
    StatusCode::FORBIDDEN
  );

  // Nothing changed.
  let info = info(&admin).await;
  assert_eq!(info.source, SupporterKeySource::Config);
  assert_acme(&info);
  assert_eq!(branding(&admin).await, SupporterBranding::default());
}

/// A disabled user is refused the whole supporter api, also what
/// every user reads (the auth management api still tells them who
/// they are): a disabled admin keeps no control of the key, whatever
/// credential they use.
#[tokio::test]
async fn disabled_users_are_refused_the_supporter_api() {
  let app = spawn_with_key().await;
  let admin = app.sign_up("admin").await;
  let other = app.sign_up("other").await;
  let other_id = get_user(&other).await.id;
  set_access(&admin, &other_id, true, true).await;
  // An api key made while enabled.
  let key = other
    .manage(CreateApiKey {
      name: "ci".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
    })
    .await
    .unwrap();
  let api = other.with_auth(ClientAuth::ApiKey {
    key: key.key,
    secret: key.secret,
  });
  // An admin while enabled.
  assert_acme(&info(&api).await);

  set_access(&admin, &other_id, false, true).await;
  // Logging in again, or the api key made before.
  let relogged = app.log_in("other").await;
  for (name, client) in [("jwt", &relogged), ("api key", &api)] {
    let res = client
      .supporter_read(GetSupporterKey {
        nonce: fixture::NONCE.into(),
      })
      .await;
    assert_eq!(status_of(res), StatusCode::FORBIDDEN, "{name}");
    let res = client.supporter_read(GetSupporterBranding {}).await;
    assert_eq!(status_of(res), StatusCode::FORBIDDEN, "{name}");
    let res = client.supporter_read(GetSupporterKeyInfo {}).await;
    assert_eq!(status_of(res), StatusCode::FORBIDDEN, "{name}");
    let res = client.supporter_write(DeleteSupporterKey {}).await;
    assert_eq!(status_of(res), StatusCode::FORBIDDEN, "{name}");
    let res = client
      .supporter_write(SetSupporterBranding {
        branding: acme_branding(),
      })
      .await;
    assert_eq!(status_of(res), StatusCode::FORBIDDEN, "{name}");
    assert_eq!(
      supporter_variant(
        client,
        "read",
        "GetSupporterKey",
        json!({ "nonce": fixture::NONCE }),
      )
      .await
      .status(),
      StatusCode::FORBIDDEN,
      "{name}"
    );
  }
  // The others still get the key, and nothing changed.
  assert_fixture_answer(signed_key(&admin).await);
  assert_eq!(branding(&admin).await, SupporterBranding::default());

  // Enabled again, they can.
  set_access(&admin, &other_id, true, true).await;
  let relogged = app.log_in("other").await;
  assert_fixture_answer(signed_key(&relogged).await);
  assert_acme(&info(&api).await);
}

/// The `/{variant}` routes build the request from the path and the
/// params, like every api of the app: an unknown request, or params
/// of the wrong shape, is the client's error (422). The error names
/// the field and what was expected, never the value sent.
#[tokio::test]
async fn malformed_variant_requests_are_unprocessable() {
  let app = spawn_with_key().await;
  let admin = app.sign_up("admin").await;
  let res = supporter_variant(
    &admin,
    "read",
    "GetSupporterKey",
    json!({ "nonce": fixture::NONCE }),
  )
  .await;
  assert_eq!(res.status(), StatusCode::OK);
  assert_fixture_answer(Some(
    res.json::<SignedSupporterKey>().await.unwrap(),
  ));

  for (api, variant, params, says) in [
    (
      "read",
      "GetSupporterKeys",
      json!({}),
      "Unknown request type",
    ),
    // A read request is no write request.
    (
      "write",
      "GetSupporterKey",
      json!({ "nonce": fixture::NONCE }),
      "Unknown request type",
    ),
    (
      "read",
      "GetSupporterKey",
      json!({}),
      "missing field `nonce`",
    ),
    (
      "write",
      "SetSupporterBranding",
      json!({ "branding": { "icon_width": "hunter2" } }),
      "branding.icon_width: invalid type, expected u32",
    ),
  ] {
    let res = supporter_variant(&admin, api, variant, params).await;
    assert_eq!(
      res.status(),
      StatusCode::UNPROCESSABLE_ENTITY,
      "{api}/{variant}"
    );
    let body = res.text().await.unwrap();
    assert!(body.contains(says), "{api}/{variant}: {body}");
    assert!(!body.contains("hunter2"), "{api}/{variant}: {body}");
  }
  // Nothing changed.
  assert_eq!(branding(&admin).await, SupporterBranding::default());
}

/// A request signed with a signing key authenticates as on the auth
/// api: the body, which the signature covers, is read to verify it,
/// and handed on to the request.
#[tokio::test]
async fn signed_requests_manage_the_key() {
  let app = TestApp::spawn().await;
  let admin = app.sign_up("admin").await;
  let private_key = admin
    .manage(CreateSigningKey {
      name: "ci".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    })
    .await
    .unwrap()
    .private_key
    .expect("No private key for a generated pair");
  let signed =
    admin.with_auth(ClientAuth::PrivateKey { private_key });

  let set = signed
    .supporter_write(SetSupporterKey { key: wrapped_key() })
    .await
    .unwrap();
  assert_eq!(set.source, SupporterKeySource::Stored);
  assert_acme(&set);
  assert_fixture_answer(signed_key(&signed).await);
  let res = supporter_variant(
    &signed,
    "read",
    "GetSupporterKey",
    json!({ "nonce": fixture::NONCE }),
  )
  .await;
  assert_eq!(res.status(), StatusCode::OK);
  assert_fixture_answer(Some(
    res.json::<SignedSupporterKey>().await.unwrap(),
  ));
  let removed =
    signed.supporter_write(DeleteSupporterKey {}).await.unwrap();
  assert_eq!(removed.source, SupporterKeySource::None);
  assert_eq!(signed_key(&admin).await, None);
}
