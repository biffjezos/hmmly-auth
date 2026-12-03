//! Behaviour of claims, keys, policies and revocation.

use std::{collections::HashMap, time::Duration};

use hmmly_auth_core::{
    Any, App, Claims, Denied, Error, Policy, ServiceClaims, ServiceKeys, TokenVersionStore, UserKeys, authenticate,
    bearer,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};

const SECRET: &[u8] = b"test-secret-test-secret-test-secret";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Ext {
    tier: String,
    account_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
}

#[derive(Default)]
struct Versions(HashMap<String, u32>);

impl TokenVersionStore for Versions {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.0.get(account).copied())
    }
}

struct Test;
impl App for Test {
    type Ext = Ext;
    type Versions = Versions;
}

struct Admin;
impl Policy<Test> for Admin {
    fn check(c: &Claims<Ext>) -> Result<(), Denied> {
        if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) }
    }
}

/// Allows everyone but keeps the default `revocable` (always true).
struct Strict;
impl Policy<Test> for Strict {
    fn check(_: &Claims<Ext>) -> Result<(), Denied> {
        Ok(())
    }
}

fn ext() -> Ext {
    Ext { tier: "regular".into(), account_type: "user".into(), nickname: None }
}

fn keys() -> UserKeys {
    UserKeys::hs256(SECRET)
}

fn versions(account: &str, tv: u32) -> Versions {
    Versions(HashMap::from([(account.to_string(), tv)]))
}

#[test]
fn claims_round_trip_with_flattened_extension() {
    let claims = Claims::new("u1", "user", Some(3), Duration::from_secs(60), ext());
    let token = keys().issue(&claims).unwrap();
    let back: Claims<Ext> = keys().verify_user(&token).unwrap();
    assert_eq!(back, claims);
}

#[test]
fn extension_fields_share_the_json_object_with_registered_claims() {
    let claims = Claims::new("u1", "user", Some(3), Duration::from_secs(60), ext());
    let json = serde_json::to_value(&claims).unwrap();
    for name in ["sub", "role", "tv", "iat", "exp", "tier", "account_type"] {
        assert!(json.get(name).is_some(), "missing {name}");
    }
}

#[test]
fn extension_reusing_a_registered_name_is_refused() {
    #[derive(Serialize)]
    struct Bad {
        role: String,
    }
    let claims = Claims::new("u1", "user", None, Duration::from_secs(60), Bad { role: "admin".into() });
    assert!(matches!(keys().issue(&claims), Err(Error::Internal(_))));
}

#[test]
fn unit_extension_works() {
    let claims = Claims::new("u1", "user", None, Duration::from_secs(60), ());
    let token = keys().issue(&claims).unwrap();
    assert_eq!(keys().verify_user::<()>(&token).unwrap().sub, "u1");
}

#[test]
fn tokens_in_the_previous_system_shape_still_verify() {
    // Field names and optionality as issued before the library existed (user and guest tokens).
    let now = Claims::new("x", "user", None, Duration::from_secs(600), ()).iat;
    let user = serde_json::json!({
        "sub": "u1", "nickname": "n", "sex": "f", "age": 30, "role": "user", "tier": "regular",
        "tv": 2, "exp": now + 600, "iat": now, "account_type": "user"
    });
    let guest = serde_json::json!({
        "sub": "g1", "role": "guest", "tier": "guest", "account_type": "guest", "exp": now + 600, "iat": now
    });
    let sign =
        |v: &serde_json::Value| encode(&Header::new(Algorithm::HS256), v, &EncodingKey::from_secret(SECRET)).unwrap();
    let u: Claims<Ext> = keys().verify_user(&sign(&user)).unwrap();
    assert_eq!((u.tv, u.ext.nickname.as_deref()), (Some(2), Some("n")));
    let g: Claims<Ext> = keys().verify_user(&sign(&guest)).unwrap();
    assert_eq!((g.tv, g.role.as_str()), (None, "guest"));
}

#[test]
fn wrong_secret_expired_and_other_algorithms_are_rejected() {
    let claims = Claims::new("u1", "user", Some(0), Duration::from_secs(60), ext());
    let token = keys().issue(&claims).unwrap();
    assert_eq!(
        UserKeys::hs256(b"other-secret-other-secret-other!").verify_user::<Ext>(&token),
        Err(Error::TokenInvalid)
    );

    let mut expired = claims.clone();
    expired.iat -= 10_000;
    expired.exp -= 10_000;
    assert_eq!(keys().verify_user::<Ext>(&keys().issue(&expired).unwrap()), Err(Error::TokenInvalid));

    // Same secret, different HMAC algorithm: the pinned algorithm must refuse it.
    let hs512 = encode(&Header::new(Algorithm::HS512), &claims, &EncodingKey::from_secret(SECRET)).unwrap();
    assert_eq!(keys().verify_user::<Ext>(&hs512), Err(Error::TokenInvalid));

    // An unsigned token with `alg: none`.
    let none = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSJ9.";
    assert_eq!(keys().verify_user::<Ext>(none), Err(Error::TokenInvalid));
}

#[test]
fn user_and_service_tokens_are_not_interchangeable() {
    let service = ServiceKeys::hs256(b"service-secret-service-secret-12");
    let token = service.issue(&ServiceClaims::new("gateway", Duration::from_secs(60))).unwrap();
    assert_eq!(service.verify_service(&token).unwrap().sub, "gateway");
    assert_eq!(keys().verify_user::<Ext>(&token), Err(Error::TokenInvalid));

    let user = keys().issue(&Claims::new("u1", "user", None, Duration::from_secs(60), ext())).unwrap();
    assert_eq!(service.verify_service(&user), Err(Error::ServiceTokenInvalid));

    // Even with the same secret, a token whose role is not `service` is refused.
    let same = ServiceKeys::hs256(SECRET);
    assert_eq!(same.verify_service(&user), Err(Error::NotServiceToken));
}

#[tokio::test]
async fn revocation_matches_token_version_and_fails_closed() {
    let token = keys().issue(&Claims::new("u1", "user", Some(2), Duration::from_secs(60), ext())).unwrap();
    let ok = authenticate::<Test, Any>(&keys(), &versions("u1", 2), &token).await;
    assert_eq!(ok.unwrap().claims.sub, "u1");
    let stale = authenticate::<Test, Any>(&keys(), &versions("u1", 3), &token).await;
    assert_eq!(stale.unwrap_err(), Error::TokenRevoked);
    let gone = authenticate::<Test, Any>(&keys(), &Versions::default(), &token).await;
    assert_eq!(gone.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn tokens_without_a_version_are_not_revocable_under_any_but_are_under_strict_policies() {
    let guest = keys().issue(&Claims::new("g1", "guest", None, Duration::from_secs(60), ext())).unwrap();
    assert!(authenticate::<Test, Any>(&keys(), &Versions::default(), &guest).await.is_ok());

    let err = authenticate::<Test, Strict>(&keys(), &Versions::default(), &guest).await;
    assert_eq!(err.unwrap_err(), Error::TokenRevoked);
}

#[tokio::test]
async fn policy_denial_carries_its_code_and_skips_the_store() {
    struct Exploding;
    impl TokenVersionStore for Exploding {
        async fn token_version(&self, _: &str) -> Result<Option<u32>, Error> {
            panic!("store must not be consulted when the policy refuses");
        }
    }
    struct Boom;
    impl App for Boom {
        type Ext = Ext;
        type Versions = Exploding;
    }
    impl Policy<Boom> for Admin {
        fn check(c: &Claims<Ext>) -> Result<(), Denied> {
            if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) }
        }
    }
    let token = keys().issue(&Claims::new("u1", "user", Some(0), Duration::from_secs(60), ext())).unwrap();
    let err = authenticate::<Boom, Admin>(&keys(), &Exploding, &token).await.unwrap_err();
    assert_eq!((err.code(), err.status()), ("ADMIN_REQUIRED", 403));
}

#[test]
fn bearer_prefix_handling() {
    assert_eq!(bearer("Bearer abc"), "abc");
    assert_eq!(bearer("bearer  abc "), "abc");
    assert_eq!(bearer("BEARER abc"), "abc");
    assert_eq!(bearer("abc"), "abc");
    assert_eq!(bearer(""), "");
}

#[test]
fn error_display_never_leaks_detail() {
    let e = Error::internal("mongodb://user:password@host");
    assert_eq!(e.to_string(), "INTERNAL");
    assert_eq!((e.code(), e.status()), ("INTERNAL", 500));
}
