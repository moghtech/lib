use anyhow::{Context as _, anyhow};
use mogh_auth_client::{
  api::manage::{
    CreateApiKey, CreateApiKeyResponse, CreateSigningKey,
    CreateSigningKeyResponse, DeleteApiKey, DeleteApiKeyResponse,
    DeleteSigningKey, DeleteSigningKeyResponse,
  },
  config::PostQuantumSignatures,
};
use mogh_error::{AddStatusCode as _, AddStatusCodeError as _};
use mogh_resolver::Resolve;
use reqwest::StatusCode;
use tracing::{info, instrument};

use crate::{
  AuthImpl,
  api::manage::ManageArgs,
  api_key::{ApiKeyParts, generate_api_key_parts},
  bcrypt_pool::spawn_api_key_bcrypt,
  validations::{normalize_cidr_whitelist, validate_key_expires},
};

//

/// Creates an api key of the user `user_id`: the name, expiry and
/// whitelist validated, the secret generated and hashed (on the
/// bounded budget of api keys), then stored with
/// [AuthImpl::create_api_key].
///
/// It doesn't check [AuthImpl::check_username_locked]: the management
/// api's `CreateApiKey` does, for the keys a user makes of its own. An
/// app making keys for another user (an admin for a service user)
/// calls this directly, the lock being on what the user itself may
/// change.
pub async fn create_api_key<I: AuthImpl + ?Sized>(
  auth: &I,
  user_id: String,
  mut body: CreateApiKey,
) -> mogh_error::Result<CreateApiKeyResponse> {
  auth.validate_api_key_name(&body.name)?;
  validate_key_expires(body.expires)?;
  body.cidr_whitelist =
    normalize_cidr_whitelist(auth, body.cidr_whitelist)?;

  // bcrypt takes a while: off the async runtime, on the bounded
  // budget of api key secrets.
  let secret_length = auth.api_key_secret_length();
  let bcrypt_cost = auth.api_secret_bcrypt_cost();
  let ApiKeyParts {
    key,
    secret,
    hashed_secret,
  } = spawn_api_key_bcrypt(move || {
    generate_api_key_parts(secret_length, bcrypt_cost)
  })
  .await
  .context("Failed to generate api key")??;

  auth
    .create_api_key(user_id.clone(), body, key.clone(), hashed_secret)
    .await?;

  info!(user_id, key, "Api key created");

  Ok(CreateApiKeyResponse { key, secret })
}

impl Resolve<ManageArgs> for CreateApiKey {
  #[instrument(
  "CreateApiKey",
    skip_all,
    fields(
      user_id = user.id(),
      username = user.username(),
      name = &self.name,
      expires = &self.expires,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    self,
    ManageArgs { auth, user, .. }: &ManageArgs,
  ) -> Result<Self::Response, Self::Error> {
    // A key is a credential which outlives the lock: on an account
    // many people log in to (a demo), a visitor's key would keep
    // working after the operator changed the password. Deleting keys
    // stays open.
    auth.check_username_locked(user.username())?;
    create_api_key(auth.as_ref(), user.id().to_string(), self).await
  }
}

//

pub async fn delete_api_key<I: AuthImpl + ?Sized>(
  auth: &I,
  user_id: &str,
  key: String,
) -> mogh_error::Result<()> {
  let expected_user_id =
    auth.get_api_key_owner_id(key.clone()).await?;

  if user_id != expected_user_id {
    return Err(
      anyhow!("Api key does not belong to user")
        .status_code(StatusCode::FORBIDDEN),
    );
  }

  auth.delete_api_key(key).await?;

  Ok(())
}

impl Resolve<ManageArgs> for DeleteApiKey {
  #[instrument(
    "DeleteApiKey",
    skip_all,
    fields(
      user_id = user.id(),
      username = user.username(),
      self.key
    )
  )]
  async fn resolve(
    self,
    ManageArgs { auth, user, .. }: &ManageArgs,
  ) -> Result<Self::Response, Self::Error> {
    delete_api_key(auth.as_ref(), user.id(), self.key).await?;
    Ok(DeleteApiKeyResponse {})
  }
}

//

/// The public key as signed requests are matched with (base64 spki
/// der), so a key given in another encoding (pem) is stored in the
/// form the middleware returns, and the fingerprint of its
/// ML-DSA-65 key when it is given with it
/// (`<public key>.<fingerprint>`, [mogh_pki::pq::HybridPublicKey]).
/// BAD_REQUEST if it isn't an Ed25519 public key: signatures only
/// verify with one. An X25519 key (as signing keys were before 7.0)
/// is told so.
fn normalize_public_key(
  public_key: &str,
) -> mogh_error::Result<(String, Option<String>)> {
  mogh_pki::pq::HybridPublicKey::parse(
    mogh_pki::PkiKind::Signature,
    public_key,
  )
  .map(|key| {
    (
      key.public_key.into_inner(),
      key
        .post_quantum
        .map(mogh_pki::pq::PqFingerprint::into_inner),
    )
  })
  .map_err(|e| {
    if e.is::<mogh_pki::WrongKeyAlgorithm>() {
      e.context("Invalid public key: signing keys are Ed25519 keys")
    } else {
      e.context("Invalid public key")
    }
  })
  .status_code(StatusCode::BAD_REQUEST)
}

/// Public keys are not secret, and requests are recognized by the
/// public key alone: one which is stored already (for any user) must
/// not be stored again. Otherwise requests its owner signs could
/// authenticate as whoever stored it second, and whoever did could
/// delete it. CONFLICT, without saying whose it is.
///
/// Best effort, a concurrent create can race it, the storage has to
/// keep public keys unique ([AuthImpl::create_signing_key]).
///
/// Only a key which is not found (`404`) is unused: another failure of
/// the lookup (the storage down, a lookup which refuses some keys) says
/// nothing about whether it is stored, and fails the create.
async fn check_public_key_unused<I: AuthImpl + ?Sized>(
  auth: &I,
  public_key: &str,
) -> mogh_error::Result<()> {
  match auth.get_signing_key_owner_id(public_key.to_string()).await {
    Ok(_) => Err(
      anyhow!("This public key is already in use")
        .status_code(StatusCode::CONFLICT),
    ),
    Err(e) if e.status == StatusCode::NOT_FOUND => Ok(()),
    Err(e) => Err(e),
  }
}

/// Creates a signing key of the user, refused up front (BAD_REQUEST)
/// when the app doesn't take requests signed with one
/// ([AuthImpl::signing_keys_enabled]): the key could never be used,
/// and the storage hook of an app without them isn't implemented.
/// Deleting one ([delete_signing_key]) works either way, so keys
/// stored while they were enabled can be removed.
///
/// A public key given with the fingerprint of its ML-DSA-65 key
/// (`<public key>.<fingerprint>`) is enrolled from the start, and so
/// is a key pair generated here, whatever
/// [AuthImpl::signing_key_post_quantum_signatures] says: its private
/// key is for a client which signs with both keys. A public key given
/// without its fingerprint is enrolled by the first request it signs
/// with both keys which the server accepts: a client which can't make
/// the post-quantum signature gets a key this way (it makes the pair
/// and registers the public key alone). Where only enrolled keys are
/// taken ([PostQuantumSignatures::Required]) such a public key is
/// refused (BAD_REQUEST).
///
/// A generated key's private key (the Ed25519 seed its ML-DSA-65 key
/// is derived from) travels in the response, so it is as secret as
/// the connection which delivered it: a key which should hold against
/// a quantum computer is made on the client and registered as
/// `<public key>.<fingerprint>`.
///
/// It doesn't check [AuthImpl::check_username_locked], as
/// [create_api_key]: the management api's `CreateSigningKey` does.
pub async fn create_signing_key<I: AuthImpl + ?Sized>(
  auth: &I,
  user_id: String,
  body: CreateSigningKey,
) -> mogh_error::Result<CreateSigningKeyResponse> {
  if !auth.signing_keys_enabled() {
    return Err(
      anyhow!("Signing keys are not enabled")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  auth.validate_api_key_name(&body.name)?;
  validate_key_expires(body.expires)?;
  let cidr_whitelist =
    normalize_cidr_whitelist(auth, body.cidr_whitelist)?;

  let public_key = body.public_key.trim();

  let (private_key, public_key, post_quantum) = if public_key
    .is_empty()
  {
    let key_pair = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )?;
    // The server made the private key, so it knows the post-quantum
    // key derived from it: stored with its fingerprint, under every
    // policy. Without it the first request signed with both keys
    // would enroll the key, and whoever found the Ed25519 private key
    // from the public key could send that one first, with a
    // post-quantum key of their own.
    let post_quantum = key_pair
      .hybrid_public_key(mogh_pki::PkiKind::Signature)?
      .post_quantum
      .context("Failed to derive the post-quantum key")?
      .into_inner();
    (
      Some(key_pair.private.into_inner()),
      key_pair.public.into_inner(),
      Some(post_quantum),
    )
  } else {
    let (public_key, post_quantum) =
      normalize_public_key(public_key)?;
    // Where only enrolled keys authenticate, one stored without its
    // fingerprint could never be used.
    if post_quantum.is_none()
      && auth.signing_key_post_quantum_signatures()
        == PostQuantumSignatures::Required
    {
      return Err(
        anyhow!(
          "This server only takes signing keys registered with their post-quantum key: give the public key with its fingerprint (<public key>.<fingerprint>), as the client holding the private key prints it"
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    check_public_key_unused(auth, &public_key).await?;
    (None, public_key, post_quantum)
  };

  auth
    .create_signing_key(
      user_id,
      CreateApiKey {
        name: body.name,
        expires: body.expires,
        cidr_whitelist,
      },
      public_key,
      post_quantum,
    )
    .await?;

  Ok(CreateSigningKeyResponse { private_key })
}

impl Resolve<ManageArgs> for CreateSigningKey {
  #[instrument(
    "CreateSigningKey",
    skip_all,
    fields(
      user_id = user.id(),
      username = user.username(),
      name = &self.name,
      expires = &self.expires,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    self,
    ManageArgs { auth, user, .. }: &ManageArgs,
  ) -> Result<Self::Response, Self::Error> {
    // As CreateApiKey.
    auth.check_username_locked(user.username())?;
    create_signing_key(auth.as_ref(), user.id().to_string(), self)
      .await
  }
}

//

#[instrument(
  "DeleteSigningKey",
  skip_all,
  fields(user_id, public_key)
)]
pub async fn delete_signing_key<I: AuthImpl + ?Sized>(
  auth: &I,
  user_id: &str,
  public_key: String,
) -> mogh_error::Result<()> {
  // Keys stored before public keys were normalized may be in
  // another encoding, and keys stored before 7.0 are X25519 keys
  // (which no request can be signed with anymore): fall back to the
  // key as given, so they can still be deleted. A key is found by
  // its Ed25519 public key, whether or not the fingerprint is given
  // with it.
  let public_key = normalize_public_key(&public_key)
    .map(|(public_key, _)| public_key)
    .unwrap_or(public_key);

  let expected_user_id =
    auth.get_signing_key_owner_id(public_key.clone()).await?;

  if user_id != expected_user_id {
    return Err(
      anyhow!("Signing key does not belong to user")
        .status_code(StatusCode::FORBIDDEN),
    );
  }

  auth.delete_signing_key(public_key).await?;

  Ok(())
}

impl Resolve<ManageArgs> for DeleteSigningKey {
  async fn resolve(
    self,
    ManageArgs { auth, user, .. }: &ManageArgs,
  ) -> Result<Self::Response, Self::Error> {
    delete_signing_key(auth.as_ref(), user.id(), self.public_key)
      .await?;
    Ok(DeleteSigningKeyResponse {})
  }
}

//

#[cfg(test)]
mod tests {
  use super::*;

  // Low cost to keep tests fast.
  const TEST_BCRYPT_COST: u32 = 4;

  #[test]
  fn test_normalize_public_key_encodings() {
    let keys = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    // The form the middleware returns for a signed request.
    let canonical = keys.public().to_string();
    let classical = (canonical.clone(), None);
    assert_eq!(normalize_public_key(&canonical).unwrap(), classical);
    assert_eq!(
      normalize_public_key(&format!("  {canonical}\n")).unwrap(),
      classical
    );
    // Pem (eg. the public key file) matches the same key.
    assert_eq!(
      normalize_public_key(&keys.public.as_pem()).unwrap(),
      classical
    );
    // With the fingerprint of its ML-DSA-65 key, as the holder of
    // the private key prints it.
    let hybrid = keys
      .hybrid_public_key(mogh_pki::PkiKind::Signature)
      .unwrap();
    let fingerprint = hybrid.post_quantum.clone().unwrap();
    assert_eq!(
      hybrid.to_string(),
      format!("{canonical}.{fingerprint}")
    );
    assert_eq!(
      normalize_public_key(&format!(" {hybrid}\n")).unwrap(),
      (canonical.clone(), Some(fingerprint.into_inner()))
    );
  }

  /// What comes after the public key is the fingerprint of a
  /// post-quantum key, or the key is refused: nothing is stored as a
  /// fingerprint which no key has.
  #[test]
  fn test_normalize_public_key_rejects_invalid_fingerprints() {
    let keys = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    let hybrid = keys
      .hybrid_public_key(mogh_pki::PkiKind::Signature)
      .unwrap()
      .to_string();
    let public_key = keys.public().to_string();
    for invalid in [
      format!("{public_key}."),
      format!("{public_key}.AAAA"),
      format!("{public_key}.not a fingerprint"),
      // A fingerprint is 32 bytes.
      format!("{public_key}.{public_key}"),
      format!("{hybrid}A"),
      format!("{hybrid}.{}", hybrid.rsplit_once('.').unwrap().1),
      // The fingerprint alone.
      hybrid.rsplit_once('.').unwrap().1.to_string(),
      format!(".{}", hybrid.rsplit_once('.').unwrap().1),
    ] {
      let err = normalize_public_key(&invalid).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{invalid:?}");
      assert_eq!(
        err.error.to_string(),
        "Invalid public key",
        "{invalid:?}"
      );
    }
  }

  #[test]
  fn test_normalize_public_key_rejects_invalid() {
    let private = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap()
    .private()
    .to_string();
    for invalid in [
      "not a key",
      "AAAA",
      "-----BEGIN PUBLIC KEY-----",
      // A private key is not a public key.
      private.as_str(),
      // The identity: a key of low order, which signatures can be
      // made for without a private key.
      "MCowBQYDK2VwAyEAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    ] {
      let err = normalize_public_key(invalid).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{invalid:?}");
      assert_eq!(err.error.to_string(), "Invalid public key");
    }
  }

  /// A signing key from before 7.0 is an X25519 key, which no
  /// signature verifies with: refused, saying which key is needed.
  #[test]
  fn test_normalize_public_key_rejects_x25519() {
    let x25519 =
      mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
        .unwrap();
    for public_key in
      [x25519.public().to_string(), x25519.public.as_pem()]
    {
      let err = normalize_public_key(&public_key).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert_eq!(
        err.error.to_string(),
        "Invalid public key: signing keys are Ed25519 keys"
      );
    }
  }

  /// Knows one public key, owned by `owner`.
  struct KnownKeyAuth {
    known: String,
    signing_keys: bool,
    /// The owner lookup fails (the storage is down).
    lookup_fails: bool,
    post_quantum_signatures: PostQuantumSignatures,
    /// The signing keys which were stored.
    created: std::sync::Arc<std::sync::Mutex<Vec<CreatedKey>>>,
  }

  /// A signing key as it was stored: the public key, and the
  /// fingerprint it was stored with.
  type CreatedKey = (String, Option<String>);

  impl KnownKeyAuth {
    fn knowing(known: String) -> KnownKeyAuth {
      KnownKeyAuth {
        known,
        signing_keys: true,
        lookup_fails: false,
        post_quantum_signatures: PostQuantumSignatures::default(),
        created: Default::default(),
      }
    }
    fn created(&self) -> Vec<CreatedKey> {
      self.created.lock().unwrap().clone()
    }
  }

  impl AuthImpl for KnownKeyAuth {
    fn new() -> Self {
      unimplemented!()
    }
    fn get_user(
      &self,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<crate::user::BoxAuthUser>>
    {
      unimplemented!()
    }
    fn handle_request_authentication(
      &self,
      _: crate::RequestAuthentication,
      _: std::net::IpAddr,
      _: bool,
      _: axum::extract::Request,
    ) -> crate::DynFuture<mogh_error::Result<axum::extract::Request>>
    {
      unimplemented!()
    }
    fn jwt_provider(&self) -> &crate::provider::jwt::JwtProvider {
      unimplemented!()
    }
    fn api_secret_bcrypt_cost(&self) -> u32 {
      TEST_BCRYPT_COST
    }
    fn signing_keys_enabled(&self) -> bool {
      self.signing_keys
    }
    fn create_api_key(
      &self,
      _: String,
      _: CreateApiKey,
      _: String,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      Box::pin(async { Ok(()) })
    }
    fn signing_key_post_quantum_signatures(
      &self,
    ) -> PostQuantumSignatures {
      self.post_quantum_signatures
    }
    fn create_signing_key(
      &self,
      _: String,
      _: CreateApiKey,
      public_key: String,
      post_quantum: Option<String>,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      self
        .created
        .lock()
        .unwrap()
        .push((public_key, post_quantum));
      Box::pin(async { Ok(()) })
    }
    fn get_signing_key_owner_id(
      &self,
      public_key: String,
    ) -> crate::DynFuture<mogh_error::Result<String>> {
      let known = public_key == self.known;
      let fails = self.lookup_fails;
      Box::pin(async move {
        if fails {
          Err(anyhow!("database is down").into())
        } else if known {
          Ok(String::from("owner"))
        } else {
          Err(
            anyhow!("No signing key found")
              .status_code(StatusCode::NOT_FOUND),
          )
        }
      })
    }
    fn delete_signing_key(
      &self,
      public_key: String,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      let known = public_key == self.known;
      Box::pin(async move {
        if known {
          Ok(())
        } else {
          Err(
            anyhow!("Deleted another key than the known one").into(),
          )
        }
      })
    }
  }

  #[tokio::test]
  async fn test_create_signing_key_refuses_known_public_key() {
    let known = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    let auth = KnownKeyAuth::knowing(known.public().to_string());
    let create = |public_key: String| CreateSigningKey {
      name: "key".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key,
    };
    // Also in another encoding.
    for public_key in
      [known.public().to_string(), known.public.as_pem()]
    {
      let err = create_signing_key(
        &auth,
        "someone-else".into(),
        create(public_key),
      )
      .await
      .err()
      .unwrap();
      assert_eq!(err.status, StatusCode::CONFLICT);
      // Doesn't say whose it is.
      assert!(!format!("{:#}", err.error).contains("owner"));
    }
    // Other keys are created.
    let other = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    create_signing_key(
      &auth,
      "user".into(),
      create(other.public().to_string()),
    )
    .await
    .unwrap();
    // Generated key pairs aren't looked up.
    let res =
      create_signing_key(&auth, "user".into(), create(String::new()))
        .await
        .unwrap();
    // The private key of an Ed25519 pair, which requests are signed
    // with.
    let private_key = res.private_key.unwrap();
    let generated = mogh_pki::EncodedKeyPair::from_private_key(
      mogh_pki::PkiKind::Signature,
      &private_key,
    )
    .unwrap();
    let signature =
      mogh_pki::signature::sign(&generated.private, b"request")
        .unwrap();
    mogh_pki::signature::verify(
      &generated.public,
      b"request",
      &signature,
    )
    .unwrap();

    // An X25519 key (as signing keys were before 7.0) isn't stored.
    let x25519 =
      mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
        .unwrap();
    let err = create_signing_key(
      &auth,
      "user".into(),
      create(x25519.public().to_string()),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
  }

  /// An app built on the defaults: signing keys are off.
  struct DefaultsAuth;

  impl AuthImpl for DefaultsAuth {
    fn new() -> Self {
      DefaultsAuth
    }
    fn get_user(
      &self,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<crate::user::BoxAuthUser>>
    {
      unimplemented!()
    }
    fn handle_request_authentication(
      &self,
      _: crate::RequestAuthentication,
      _: std::net::IpAddr,
      _: bool,
      _: axum::extract::Request,
    ) -> crate::DynFuture<mogh_error::Result<axum::extract::Request>>
    {
      unimplemented!()
    }
    fn jwt_provider(&self) -> &crate::provider::jwt::JwtProvider {
      unimplemented!()
    }
  }

  /// With signing keys off (the default), creating one is refused as
  /// the client's mistake, up front, and with a key pair to generate
  /// too: no "Must implement" server error, no key stored. Keys stored
  /// while they were on can still be deleted.
  #[tokio::test]
  async fn test_signing_keys_off_refuses_creating_them() {
    let public_key = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap()
    .public()
    .to_string();
    for public_key in [public_key.clone(), String::new()] {
      let err = create_signing_key(
        &DefaultsAuth,
        "user".into(),
        CreateSigningKey {
          name: "key".into(),
          expires: 0,
          cidr_whitelist: Vec::new(),
          public_key,
        },
      )
      .await
      .err()
      .unwrap();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert_eq!(
        format!("{:#}", err.error),
        "Signing keys are not enabled"
      );
    }
    let auth = KnownKeyAuth {
      signing_keys: false,
      ..KnownKeyAuth::knowing(public_key.clone())
    };
    delete_signing_key(&auth, "owner", public_key)
      .await
      .unwrap();
  }

  /// A public key given with the fingerprint of its ML-DSA-65 key is
  /// stored with it (enrolled from the start), in the form requests
  /// are matched with, and so is a key pair the server generates:
  /// with the fingerprint of the ML-DSA-65 key of the private key it
  /// returns. One given without is stored without: its first request
  /// signed with both keys enrolls it. The key is one key either way:
  /// found by its Ed25519 public key, to refuse a second one and to
  /// delete it.
  #[tokio::test]
  async fn test_create_signing_key_with_a_post_quantum_key() {
    let create = |public_key: String| CreateSigningKey {
      name: "key".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key,
    };
    let hybrid = |keys: &mogh_pki::EncodedKeyPair| {
      keys
        .hybrid_public_key(mogh_pki::PkiKind::Signature)
        .unwrap()
    };
    let fingerprint = |keys: &mogh_pki::EncodedKeyPair| {
      hybrid(keys).post_quantum.unwrap().into_inner()
    };
    let generate = || {
      mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
        .unwrap()
    };
    let known = generate();
    for policy in [
      PostQuantumSignatures::Optional,
      PostQuantumSignatures::Enrolled,
    ] {
      let auth = KnownKeyAuth {
        post_quantum_signatures: policy,
        ..KnownKeyAuth::knowing(known.public().to_string())
      };
      let keys = generate();
      // With the fingerprint, also around a pem.
      for public_key in [
        hybrid(&keys).to_string(),
        format!("{}.{}", keys.public.as_pem(), fingerprint(&keys)),
      ] {
        create_signing_key(&auth, "user".into(), create(public_key))
          .await
          .unwrap();
      }
      // Without: the way to a key for a client which signs with the
      // Ed25519 key alone.
      create_signing_key(
        &auth,
        "user".into(),
        create(keys.public().to_string()),
      )
      .await
      .unwrap();
      // Generated: enrolled with the post-quantum key of the private
      // key it returns, also where keys which are not enrolled are
      // taken.
      let res = create_signing_key(
        &auth,
        "user".into(),
        create(String::new()),
      )
      .await
      .unwrap();
      let generated = mogh_pki::EncodedKeyPair::from_private_key(
        mogh_pki::PkiKind::Signature,
        &res.private_key.unwrap(),
      )
      .unwrap();
      let public_key = keys.public().to_string();
      assert_eq!(
        auth.created(),
        [
          (public_key.clone(), Some(fingerprint(&keys))),
          (public_key.clone(), Some(fingerprint(&keys))),
          (public_key, None),
          (
            generated.public().to_string(),
            Some(fingerprint(&generated))
          ),
        ]
      );
      // A key which is stored is not stored again with a
      // fingerprint: it is found by the Ed25519 key.
      let err = create_signing_key(
        &auth,
        "someone-else".into(),
        create(hybrid(&known).to_string()),
      )
      .await
      .err()
      .unwrap();
      assert_eq!(err.status, StatusCode::CONFLICT);
      // A fingerprint which is none.
      let err = create_signing_key(
        &auth,
        "user".into(),
        create(format!("{}.AAAA", keys.public())),
      )
      .await
      .err()
      .unwrap();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      assert_eq!(auth.created().len(), 4);
      // Deleted by the public key as its holder prints it.
      delete_signing_key(&auth, "owner", hybrid(&known).to_string())
        .await
        .unwrap();
    }
  }

  /// Where only enrolled keys are taken
  /// ([PostQuantumSignatures::Required]), none is stored without its
  /// fingerprint, as it could never be used: a generated key is
  /// stored with the one of its own ML-DSA-65 key (as under every
  /// policy), a public key without one is refused.
  #[tokio::test]
  async fn test_create_signing_key_where_only_enrolled_keys_are_taken()
   {
    let create = |public_key: String| CreateSigningKey {
      name: "key".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key,
    };
    let auth = KnownKeyAuth {
      post_quantum_signatures: PostQuantumSignatures::Required,
      ..KnownKeyAuth::knowing(String::new())
    };
    let keys = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    for public_key in
      [keys.public().to_string(), keys.public.as_pem()]
    {
      let err =
        create_signing_key(&auth, "user".into(), create(public_key))
          .await
          .err()
          .unwrap();
      assert_eq!(err.status, StatusCode::BAD_REQUEST);
      let text = format!("{:#}", err.error);
      assert!(text.contains("<public key>.<fingerprint>"), "{text}");
    }
    assert!(auth.created().is_empty());
    let hybrid = keys
      .hybrid_public_key(mogh_pki::PkiKind::Signature)
      .unwrap();
    create_signing_key(
      &auth,
      "user".into(),
      create(hybrid.to_string()),
    )
    .await
    .unwrap();
    let res =
      create_signing_key(&auth, "user".into(), create(String::new()))
        .await
        .unwrap();
    let generated = mogh_pki::EncodedKeyPair::from_private_key(
      mogh_pki::PkiKind::Signature,
      &res.private_key.unwrap(),
    )
    .unwrap();
    let generated = generated
      .hybrid_public_key(mogh_pki::PkiKind::Signature)
      .unwrap();
    assert_eq!(
      auth.created(),
      [
        (
          hybrid.public_key.to_string(),
          hybrid.post_quantum.map(|f| f.into_inner())
        ),
        (
          generated.public_key.to_string(),
          generated.post_quantum.map(|f| f.into_inner())
        ),
      ]
    );
  }

  /// Only a public key which isn't found (404) is unused: a lookup
  /// which fails says nothing about it, and fails the create rather
  /// than store the key a second time.
  #[tokio::test]
  async fn test_failed_owner_lookup_fails_the_create() {
    let auth = KnownKeyAuth {
      lookup_fails: true,
      ..KnownKeyAuth::knowing(String::new())
    };
    let public_key = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap()
    .public()
    .to_string();
    let err = create_signing_key(
      &auth,
      "user".into(),
      CreateSigningKey {
        name: "key".into(),
        expires: 0,
        cidr_whitelist: Vec::new(),
        public_key,
      },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.status, StatusCode::INTERNAL_SERVER_ERROR);
  }

  /// A key stored before 7.0 is an X25519 key: nothing can be signed
  /// with it anymore, but its owner can still delete it.
  #[tokio::test]
  async fn test_delete_signing_key_of_another_algorithm() {
    let x25519 =
      mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Mutual)
        .unwrap();
    let auth = KnownKeyAuth::knowing(x25519.public().to_string());
    let err = delete_signing_key(
      &auth,
      "someone-else",
      x25519.public().to_string(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
    delete_signing_key(&auth, "owner", x25519.public().to_string())
      .await
      .unwrap();

    // An Ed25519 key is found in any encoding.
    let ed25519 = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    let auth = KnownKeyAuth::knowing(ed25519.public().to_string());
    delete_signing_key(&auth, "owner", ed25519.public.as_pem())
      .await
      .unwrap();
  }

  /// The secret of a new api key is hashed on the bounded budget
  /// of api keys: with every permit taken, it waits.
  #[tokio::test]
  async fn test_create_api_key_is_bounded() {
    let held = crate::bcrypt_pool::hold_api_key_permits().await;
    let create = tokio::spawn(async {
      let auth = KnownKeyAuth::knowing(String::new());
      let body = CreateApiKey {
        name: "key".into(),
        expires: 0,
        cidr_whitelist: Vec::new(),
      };
      create_api_key(&auth, "user".into(), body).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!create.is_finished(), "hashed without a permit");
    drop(held);
    let res = create.await.unwrap().unwrap();
    assert!(
      res.key.starts_with("K_") && res.secret.starts_with("S_")
    );
  }

  /// An expiry which an app would store wrapped (above `i64::MAX`
  /// ms) is refused for both kinds of key, before anything is made
  /// or stored.
  #[tokio::test]
  async fn test_out_of_range_expiry_is_refused() {
    let auth = KnownKeyAuth::knowing(String::new());
    let err = create_api_key(
      &auth,
      "user".into(),
      CreateApiKey {
        name: "key".into(),
        expires: u64::MAX,
        cidr_whitelist: Vec::new(),
      },
    )
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    let err = create_signing_key(
      &auth,
      "user".into(),
      CreateSigningKey {
        name: "key".into(),
        expires: i64::MAX as u64 + 1,
        cidr_whitelist: Vec::new(),
        public_key: String::new(),
      },
    )
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
    assert!(format!("{:#}", err.error).contains("'expires'"));
  }

  /// Locks `demo`, stores every key it is given, and finds them all
  /// owned by the user of the request.
  #[derive(Default)]
  struct LockedAuth {
    stored: std::sync::Mutex<Vec<String>>,
  }

  impl AuthImpl for LockedAuth {
    fn new() -> Self {
      LockedAuth::default()
    }
    crate::test_support::stub_auth_impl!(
      get_user,
      handle_request_authentication,
      jwt_provider
    );
    fn locked_usernames(&self) -> &'static [String] {
      static LOCKED: std::sync::LazyLock<Vec<String>> =
        std::sync::LazyLock::new(|| vec![String::from("demo")]);
      &LOCKED
    }
    fn api_secret_bcrypt_cost(&self) -> u32 {
      TEST_BCRYPT_COST
    }
    fn signing_keys_enabled(&self) -> bool {
      true
    }
    fn create_api_key(
      &self,
      user_id: String,
      _: CreateApiKey,
      _: String,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      self.stored.lock().unwrap().push(user_id);
      Box::pin(async { Ok(()) })
    }
    fn create_signing_key(
      &self,
      user_id: String,
      _: CreateApiKey,
      _: String,
      _: Option<String>,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      self.stored.lock().unwrap().push(user_id);
      Box::pin(async { Ok(()) })
    }
    fn get_api_key_owner_id(
      &self,
      key: String,
    ) -> crate::DynFuture<mogh_error::Result<String>> {
      Box::pin(async move { Ok(key) })
    }
    fn delete_api_key(
      &self,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      Box::pin(async { Ok(()) })
    }
    fn get_signing_key_owner_id(
      &self,
      public_key: String,
    ) -> crate::DynFuture<mogh_error::Result<String>> {
      Box::pin(async move { Ok(public_key) })
    }
    fn delete_signing_key(
      &self,
      _: String,
    ) -> crate::DynFuture<mogh_error::Result<()>> {
      Box::pin(async { Ok(()) })
    }
  }

  /// A user whose id is its username.
  struct NamedUser(&'static str);

  impl crate::user::AuthUserImpl for NamedUser {
    fn id(&self) -> &str {
      self.0
    }
    fn username(&self) -> &str {
      self.0
    }
  }

  /// A locked user (eg. a shared demo account) mints neither api
  /// keys nor signing keys through the management api, as it changes
  /// no other credential: a key would outlive the lock. It still
  /// deletes keys. Other users create keys.
  #[tokio::test]
  async fn test_locked_users_create_no_keys() {
    let auth = std::sync::Arc::new(LockedAuth::default());
    let args = |username: &'static str| ManageArgs {
      auth: auth.clone(),
      user: std::sync::Arc::new(Box::new(NamedUser(username))),
      session: crate::test_support::session(),
      jwt: None,
    };
    let api_key = || CreateApiKey {
      name: "key".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
    };
    let signing_key = || CreateSigningKey {
      name: "key".into(),
      expires: 0,
      cidr_whitelist: Vec::new(),
      public_key: String::new(),
    };

    let demo = args("demo");
    let err = api_key().resolve(&demo).await.unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
      format!("{:#}", err.error),
      "Login credentials are locked for this user"
    );
    let err = signing_key().resolve(&demo).await.unwrap_err();
    assert_eq!(err.status, StatusCode::UNAUTHORIZED);
    assert!(auth.stored.lock().unwrap().is_empty());
    DeleteApiKey { key: "demo".into() }
      .resolve(&demo)
      .await
      .unwrap();
    DeleteSigningKey {
      public_key: "demo".into(),
    }
    .resolve(&demo)
    .await
    .unwrap();

    let other = args("other");
    api_key().resolve(&other).await.unwrap();
    signing_key().resolve(&other).await.unwrap();
    assert_eq!(*auth.stored.lock().unwrap(), ["other", "other"]);
  }
}
