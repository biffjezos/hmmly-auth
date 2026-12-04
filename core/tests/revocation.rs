//! Per-token revocation: the `jti` claim and `TokenVersionStore::token_status`.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use base64::Engine;
use hmmly_auth_core::{
    Any, App, Assertion, Claims, Denied, Error, Policy, Reauthenticated, TokenStatus, TokenVersionStore, UserKeys,
    authenticate, authenticate_session, new_jti,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const SECRET: &[u8] = b"test-secret-test-secret-test-secret";
const TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Ext {
    tier: String,
}

fn ext() -> Ext {
    Ext { tier: "regular".into() }
}

/// A store that implements per-token revocation and counts the lookups.
#[derive(Default)]
struct Store {
    versions: HashMap<String, u32>,
    revoked: HashSet<String>,
    fail: bool,
    lookups: AtomicUsize,
}

impl TokenVersionStore for Store {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.versions.get(account).copied())
    }

    async fn token_status(&self, jti: &str) -> Result<TokenStatus, Error> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(Error::internal("revocation store down"));
        }
        Ok(if self.revoked.contains(jti) { TokenStatus::Revoked } else { TokenStatus::Active })
    }
}

/// A store written before per-token revocation existed: it only knows token versions.
struct VersionsOnly(HashMap<String, u32>);

impl TokenVersionStore for VersionsOnly {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.0.get(account).copied())
    }
}

struct Revocations;
impl App for Revocations {
    type Ext = Ext;
    type Versions = Store;
}

struct Legacy;
impl App for Legacy {
    type Ext = Ext;
    type Versions = VersionsOnly;
}

struct Denies;
impl Policy<Revocations> for Denies {
    fn check(_: &Claims<Ext>) -> Result<(), Denied> {
        Err(Denied("NOPE"))
    }
}

fn keys() -> UserKeys {
    UserKeys::hs256(SECRET)
}

fn token(tv: Option<u32>, jti: Option<&str>) -> (String, Claims<Ext>) {
    let mut claims = Claims::new("u1", "user", tv, TTL, ext());
    claims.jti = jti.map(str::to_owned);
    (keys().issue(&claims).unwrap(), claims)
}

fn store(jtis: &[&str]) -> Store {
    Store {
        versions: HashMap::from([("u1".to_string(), 1)]),
        revoked: jtis.iter().map(|j| (*j).to_owned()).collect(),
        ..Store::default()
    }
}

#[test]
fn the_jti_round_trips_and_is_absent_when_not_set() {
    let jti = new_jti().unwrap();
    let (with, claims) = token(Some(1), Some(&jti));
    assert_eq!(keys().verify_user::<Ext>(&with).unwrap(), claims);
    let (without, _) = token(Some(1), None);
    let body = without.split('.').nth(1).unwrap();
    let payload: serde_json::Value =
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
    assert!(payload.get("jti").is_none(), "a token without a jti has no jti claim (old tokens stay as they were)");
}

#[tokio::test]
async fn a_revoked_jti_is_refused_and_another_is_not() {
    let (token_a, _) = token(Some(1), Some("a".repeat(32).as_str()));
    let (token_b, _) = token(Some(1), Some("b".repeat(32).as_str()));
    let store = store(&["a".repeat(32).as_str()]);
    assert_eq!(authenticate::<Revocations, Any>(&keys(), &store, &token_a).await.unwrap_err(), Error::TokenRevoked);
    assert!(authenticate::<Revocations, Any>(&keys(), &store, &token_b).await.is_ok());
}

#[tokio::test]
async fn the_version_is_still_checked_and_a_good_jti_does_not_override_it() {
    let (stale, _) = token(Some(0), Some("c".repeat(32).as_str()));
    let store = store(&[]);
    assert_eq!(authenticate::<Revocations, Any>(&keys(), &store, &stale).await.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn a_token_without_a_jti_never_asks_the_store() {
    let (plain, _) = token(Some(1), None);
    let store = store(&[]);
    assert!(authenticate::<Revocations, Any>(&keys(), &store, &plain).await.is_ok());
    assert_eq!(store.lookups.load(Ordering::SeqCst), 0, "no extra request for tokens that do not use it");
}

#[tokio::test]
async fn a_token_without_a_version_is_still_revoked_by_its_jti() {
    // Guests have no token version (Any does not check it), but their jti can still be revoked.
    let (guest, _) = token(None, Some("d".repeat(32).as_str()));
    let store = store(&["d".repeat(32).as_str()]);
    assert_eq!(authenticate::<Revocations, Any>(&keys(), &store, &guest).await.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn a_failing_revocation_store_refuses_the_token() {
    let (t, _) = token(Some(1), Some("e".repeat(32).as_str()));
    let mut store = store(&[]);
    store.fail = true;
    assert_eq!(
        authenticate::<Revocations, Any>(&keys(), &store, &t).await.unwrap_err(),
        Error::internal("revocation store down")
    );
}

#[tokio::test]
async fn a_policy_denial_skips_the_store() {
    let (t, _) = token(Some(1), Some("f".repeat(32).as_str()));
    let store = store(&[]);
    assert_eq!(authenticate::<Revocations, Denies>(&keys(), &store, &t).await.unwrap_err(), Error::Denied("NOPE"));
    assert_eq!(store.lookups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_store_without_per_token_revocation_refuses_tokens_that_carry_a_jti() {
    let versions = VersionsOnly(HashMap::from([("u1".to_string(), 1)]));
    // Old behaviour is untouched for tokens without a jti ...
    let (plain, _) = token(Some(1), None);
    assert!(authenticate::<Legacy, Any>(&keys(), &versions, &plain).await.is_ok());
    // ... but a jti the store cannot check is never waved through.
    let (with_jti, _) = token(Some(1), Some("a".repeat(32).as_str()));
    let refused = authenticate::<Legacy, Any>(&keys(), &versions, &with_jti).await.unwrap_err();
    assert!(matches!(refused, Error::Internal(_)), "{refused:?}");
}

#[test]
fn an_extension_named_jti_is_refused_so_it_cannot_shadow_the_claim() {
    let claims = Claims::new("u1", "user", Some(1), TTL, json!({ "jti": "x" }));
    assert!(keys().issue(&claims).is_err());
}

#[test]
fn assertions_carry_no_jti() {
    let mut claims = Claims::new("u1", "user", Some(1), TTL, ext());
    claims.jti = Some("a".repeat(32));
    let assertion = Assertion::from_claims(claims, "authority", TTL);
    assert!(serde_json::to_value(&assertion).unwrap().get("jti").is_none());
    assert_eq!(assertion.into_claims().jti, None, "an assertion never brings a jti back into the revocation check");
}

/// A store that reports one session as locked and counts its lookups.
struct Locking;
impl TokenVersionStore for Locking {
    async fn token_version(&self, _: &str) -> Result<Option<u32>, Error> {
        Ok(Some(1))
    }

    async fn token_status(&self, jti: &str) -> Result<TokenStatus, Error> {
        Ok(if jti == "c".repeat(32) { TokenStatus::Locked } else { TokenStatus::Active })
    }
}

struct Lockable;
impl App for Lockable {
    type Ext = Ext;
    type Versions = Locking;
}

#[tokio::test]
async fn a_locked_session_is_refused_unless_the_caller_asks_for_the_session() {
    let (locked, _) = token(Some(1), Some("c".repeat(32).as_str()));
    let (open, _) = token(Some(1), Some("d".repeat(32).as_str()));
    let (no_jti, _) = token(Some(1), None);
    assert_eq!(authenticate::<Lockable, Any>(&keys(), &Locking, &locked).await.unwrap_err(), Error::SessionLocked);
    let session = authenticate_session::<Lockable, Any>(&keys(), &Locking, &locked).await.unwrap();
    assert!(session.is_locked());
    assert!(!authenticate_session::<Lockable, Any>(&keys(), &Locking, &open).await.unwrap().is_locked());
    // A token without a jti has no session to lock: it is never locked, and costs no lookup.
    assert!(!authenticate_session::<Lockable, Any>(&keys(), &Locking, &no_jti).await.unwrap().is_locked());
}

#[tokio::test]
async fn a_locked_session_is_still_subject_to_the_version() {
    let (stale, _) = token(Some(0), Some("c".repeat(32).as_str()));
    assert_eq!(
        authenticate_session::<Lockable, Any>(&keys(), &Locking, &stale).await.unwrap_err(),
        Error::TokenRevoked
    );
}

#[test]
fn auth_time_is_set_only_by_authenticated_and_reauthenticated() {
    let plain = Claims::new("u1", "user", Some(1), TTL, ext());
    assert_eq!(plain.auth_time, None);
    assert!(!plain.authenticated_within(Duration::from_secs(3600)), "no auth_time never counts as recent");

    let fresh = plain.clone().authenticated();
    assert_eq!(fresh.auth_time, Some(fresh.iat));
    assert!(fresh.authenticated_within(Duration::from_secs(60)));

    let mut old = fresh.clone();
    old.auth_time = Some(old.iat - 600);
    assert!(!old.authenticated_within(Duration::from_secs(300)));
    assert!(old.authenticated_within(Duration::from_secs(900)));

    // A re-authentication keeps the session (jti, identity, extension) and refreshes auth_time and the lifetime.
    old.jti = Some("a".repeat(32));
    let renewed = old.reauthenticated(Reauthenticated::new("u1"), Duration::from_secs(120)).unwrap();
    assert_eq!(
        (&renewed.sub, &renewed.role, renewed.tv, &renewed.jti, &renewed.ext),
        (&old.sub, &old.role, old.tv, &old.jti, &old.ext)
    );
    assert_eq!(renewed.auth_time, Some(renewed.iat));
    assert_eq!(renewed.exp - renewed.iat, 120);
}

#[test]
fn a_future_auth_time_is_fresh_only_within_the_skew() {
    let mut claims = Claims::new("u1", "user", Some(1), TTL, ext());
    let now = claims.iat;
    claims.auth_time = Some(now + 30);
    assert!(claims.authenticated_within(Duration::from_secs(60)), "a little clock skew counts as just now");
    claims.auth_time = Some(now + 600);
    assert!(
        !claims.authenticated_within(Duration::from_secs(86_400)),
        "far in the future is never recent, whatever the max age"
    );
}

#[test]
fn a_proof_of_another_account_does_not_refresh_the_session() {
    let claims = Claims::new("u1", "user", Some(1), TTL, ext());
    let refused = claims.reauthenticated(Reauthenticated::new("u2"), TTL).unwrap_err();
    assert!(matches!(refused, Error::Internal(_)), "{refused:?}");
    assert_eq!(claims.auth_time, None, "the original is untouched");
}

#[test]
fn auth_time_round_trips_is_absent_when_unset_and_cannot_be_shadowed() {
    let (_, claims) = token(Some(1), None);
    let claims = claims.authenticated();
    let signed = keys().issue(&claims).unwrap();
    assert_eq!(keys().verify_user::<Ext>(&signed).unwrap().auth_time, claims.auth_time);
    let (unset, _) = token(Some(1), None);
    let body = unset.split('.').nth(1).unwrap();
    let payload: serde_json::Value =
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).unwrap()).unwrap();
    assert!(payload.get("auth_time").is_none());
    let shadowing = Claims::new("u1", "user", Some(1), TTL, json!({ "auth_time": 1 }));
    assert!(keys().issue(&shadowing).is_err());
}
