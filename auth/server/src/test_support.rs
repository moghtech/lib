//! Helpers shared by the unit tests: a session, a jwt provider,
//! stubs of the methods every `AuthImpl` must implement, and the
//! events the tests logged.

use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use crate::{provider::jwt::JwtProvider, session::Session};

/// A session of its own, in an in memory store.
pub(crate) fn session() -> Session {
  Session(tower_sessions::Session::new(
    None,
    Arc::new(tower_sessions::MemoryStore::default()),
    None,
  ))
}

/// A jwt provider with a test secret and a 60 second ttl.
pub(crate) fn test_jwt_provider() -> &'static JwtProvider {
  static PROVIDER: LazyLock<JwtProvider> =
    LazyLock::new(|| JwtProvider::new(b"secret", 60_000));
  &PROVIDER
}

/// An event logged while the tests ran.
#[derive(Clone, Debug)]
pub(crate) struct LoggedEvent {
  pub(crate) level: tracing::Level,
  pub(crate) message: String,
  /// Its other fields, by name.
  fields: Vec<(&'static str, String)>,
}

impl LoggedEvent {
  /// The field `name` of the event, if it has one.
  pub(crate) fn field(&self, name: &str) -> Option<&str> {
    self
      .fields
      .iter()
      .find(|(field, _)| *field == name)
      .map(|(_, value)| value.as_str())
  }
}

/// The events logged so far whose field `name` is `value`, by every
/// test. Recorded from the first call on: call it once before what
/// is to be logged.
///
/// The subscriber is the global default: callsites which other tests
/// register while a scoped one is set only ask theirs, and would stay
/// off.
pub(crate) fn logged_with(
  name: &str,
  value: &str,
) -> Vec<LoggedEvent> {
  static EVENTS: OnceLock<Events> = OnceLock::new();
  let events = EVENTS.get_or_init(|| {
    let events = Events::default();
    tracing::subscriber::set_global_default(events.clone())
      .expect("no other global subscriber in the tests");
    // Those registered by others while it was set.
    tracing::callsite::rebuild_interest_cache();
    events
  });
  events
    .0
    .lock()
    .unwrap()
    .iter()
    .filter(|event| event.field(name) == Some(value))
    .cloned()
    .collect()
}

/// Records the events logged with fields of their own.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<LoggedEvent>>>);

impl tracing::Subscriber for Events {
  fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
    true
  }
  fn new_span(
    &self,
    _: &tracing::span::Attributes<'_>,
  ) -> tracing::span::Id {
    tracing::span::Id::from_u64(1)
  }
  fn record(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Record<'_>,
  ) {
  }
  fn record_follows_from(
    &self,
    _: &tracing::span::Id,
    _: &tracing::span::Id,
  ) {
  }
  fn event(&self, event: &tracing::Event<'_>) {
    #[derive(Default)]
    struct Fields {
      message: String,
      fields: Vec<(&'static str, String)>,
    }
    impl tracing::field::Visit for Fields {
      fn record_str(
        &mut self,
        field: &tracing::field::Field,
        value: &str,
      ) {
        self.fields.push((field.name(), value.to_string()));
      }
      fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
      ) {
        let value = format!("{value:?}");
        if field.name() == "message" {
          self.message = value;
        } else {
          self.fields.push((field.name(), value));
        }
      }
    }
    let mut fields = Fields::default();
    event.record(&mut fields);
    // Most events carry a message alone: nobody looks for those.
    if fields.fields.is_empty() {
      return;
    }
    self.0.lock().unwrap().push(LoggedEvent {
      level: *event.metadata().level(),
      message: fields.message,
      fields: fields.fields,
    });
  }
  fn enter(&self, _: &tracing::span::Id) {}
  fn exit(&self, _: &tracing::span::Id) {}
}

/// Implements the named methods every `AuthImpl` must implement, for
/// a test implementation which doesn't use them: `get_user` and
/// `handle_request_authentication` fail, `jwt_provider` is
/// [test_jwt_provider]. Inside the `impl AuthImpl` block:
///
/// ```ignore
/// stub_auth_impl!(get_user, handle_request_authentication);
/// ```
macro_rules! stub_auth_impl {
  ($($method:ident),+ $(,)?) => {
    $($crate::test_support::stub_auth_impl!(@ $method);)+
  };
  (@ get_user) => {
    fn get_user(
      &self,
      _user_id: String,
    ) -> $crate::DynFuture<mogh_error::Result<$crate::user::BoxAuthUser>>
    {
      Box::pin(async { Err(anyhow::anyhow!("not implemented").into()) })
    }
  };
  (@ handle_request_authentication) => {
    fn handle_request_authentication(
      &self,
      _auth: $crate::RequestAuthentication,
      _ip: std::net::IpAddr,
      _require_user_enabled: bool,
      _req: axum::extract::Request,
    ) -> $crate::DynFuture<mogh_error::Result<axum::extract::Request>>
    {
      Box::pin(async { Err(anyhow::anyhow!("not implemented").into()) })
    }
  };
  (@ jwt_provider) => {
    fn jwt_provider(&self) -> &$crate::provider::jwt::JwtProvider {
      $crate::test_support::test_jwt_provider()
    }
  };
}

pub(crate) use stub_auth_impl;
