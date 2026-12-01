//! What the application provides: credential records, in-flight state and failure counters.

use std::{future::Future, time::Duration};

use hmmly_auth_core::Error;

use crate::Identifier;

/// A stored OPAQUE record and the account it belongs to.
#[derive(Debug, Clone)]
pub struct Credential {
    /// The application's account id.
    pub account: String,
    /// The identifier the record was registered under.
    pub identifier: Identifier,
    /// The serialized OPAQUE record, as returned by `register_finish`.
    pub record: Vec<u8>,
}

/// Finds credential records.
pub trait CredentialStore: Send + Sync {
    /// The credential registered under `identifier`, if any.
    fn by_identifier(&self, identifier: &Identifier) -> impl Future<Output = Result<Option<Credential>, Error>> + Send;
    /// The credential of `account`, if any.
    fn by_account(&self, account: &str) -> impl Future<Output = Result<Option<Credential>, Error>> + Send;
}

/// Holds serialized, one-time OPAQUE state between `*_start` and `*_finish`.
/// A shared backend (for several replicas) is just a key-value table with expiry.
pub trait SessionStore: Send + Sync {
    /// Store `value` under `key` until `ttl` has passed.
    fn put(&self, key: &str, value: Vec<u8>, ttl: Duration) -> impl Future<Output = Result<(), Error>> + Send;
    /// Remove and return the value, if present and not expired. Must be atomic: a value is returned once.
    fn take(&self, key: &str) -> impl Future<Output = Result<Option<Vec<u8>>, Error>> + Send;
}

/// Counts failed proofs per key within a window.
pub trait AttemptStore: Send + Sync {
    /// Failures in the active window (0 if none or expired).
    fn count(&self, key: &str) -> impl Future<Output = Result<u32, Error>> + Send;
    /// Record a failure; starts a new window of length `window` if none is active.
    fn fail(&self, key: &str, window: Duration) -> impl Future<Output = Result<(), Error>> + Send;
    /// Forget the key (after a success).
    fn clear(&self, key: &str) -> impl Future<Output = Result<(), Error>> + Send;
}

/// Lock a key out after `max_failures` failed proofs within `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockout {
    /// Failures allowed within the window.
    pub max_failures: u32,
    /// Length of the failure window.
    pub window: Duration,
}

/// Lockout policy per flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lockouts {
    /// Login lockout, keyed by identifier. Off by default: it lets anyone who knows an identifier
    /// lock that account out, so enable it only together with other rate limiting.
    pub login: Option<Lockout>,
    /// Password-change lockout, keyed by account. The caller is already authenticated.
    pub password_change: Option<Lockout>,
}

impl Default for Lockouts {
    fn default() -> Self {
        Self { login: None, password_change: Some(Lockout { max_failures: 5, window: Duration::from_secs(15 * 60) }) }
    }
}
