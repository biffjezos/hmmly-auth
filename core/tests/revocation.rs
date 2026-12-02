//! Per-token revocation: the `jti` claim and `TokenVersionStore::token_revoked`.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use base64::Engine;
use hmmly_auth_core::{
    Any, App, Assertion, Claims, Denied, Error, Policy, TokenVersionStore, UserKeys, authenticate, new_jti,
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

    async fn token_revoked(&self, jti: &str) -> Result<bool, Error> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(Error::internal("revocation store down"));
        }
        Ok(self.revoked.contains(jti))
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
