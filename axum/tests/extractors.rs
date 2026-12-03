//! The extractors, driven through a real axum router.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::FromRef,
    http::{Request, StatusCode},
    routing::get,
};
use hmmly_auth_axum::{Asserted, Auth, ServiceAuth};
use hmmly_auth_core::{
    Any, App, Assertion, AssertionSigner, AssertionVerifier, Claims, Denied, Error, Policy, Service, ServiceClaims,
    ServiceKeys, Signer, TokenStatus, TokenVersionStore, User, UserKeys, Verifier, generate_ed25519,
};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

#[derive(Serialize, Deserialize)]
struct Ext {
    tier: String,
}

/// The one token id this demo store has revoked (logout of a single token).
const REVOKED_JTI: &str = "00000000000000000000000000000001";
/// The one token id this demo store has locked.
const LOCKED_JTI: &str = "00000000000000000000000000000003";

struct Versions(HashMap<String, u32>);
impl TokenVersionStore for Versions {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.0.get(account).copied())
    }

    async fn token_status(&self, jti: &str) -> Result<TokenStatus, Error> {
        Ok(match jti {
            REVOKED_JTI => TokenStatus::Revoked,
            LOCKED_JTI => TokenStatus::Locked,
            _ => TokenStatus::Active,
        })
    }
}

struct Demo;
impl App for Demo {
    type Ext = Ext;
    type Versions = Versions;
}

struct Admin;
impl Policy<Demo> for Admin {
    fn check(c: &Claims<Ext>) -> Result<(), Denied> {
        if c.role == "admin" { Ok(()) } else { Err(Denied("ADMIN_REQUIRED")) }
    }
}

/// A route a locked session still needs (re-authenticate, log out).
struct AllowLocked;
impl Policy<Demo> for AllowLocked {
    fn check(_: &Claims<Ext>) -> Result<(), Denied> {
        Ok(())
    }

    fn allow_locked(_: &Claims<Ext>) -> bool {
        true
    }
}

#[derive(Clone)]
struct State {
    user: Arc<UserKeys>,
    service: Arc<ServiceKeys>,
    versions: Arc<Versions>,
    // What services hold: verify-only. The signers above and `gateway` stay with the issuers.
    user_verifier: Arc<Verifier<User>>,
    service_verifier: Arc<Verifier<Service>>,
    assertion_verifier: Arc<AssertionVerifier>,
    gateway: Arc<AssertionSigner>,
}

impl FromRef<State> for Arc<Verifier<User>> {
    fn from_ref(s: &State) -> Self {
        s.user_verifier.clone()
    }
}
impl FromRef<State> for Arc<Verifier<Service>> {
    fn from_ref(s: &State) -> Self {
        s.service_verifier.clone()
    }
}
impl FromRef<State> for Arc<AssertionVerifier> {
    fn from_ref(s: &State) -> Self {
        s.assertion_verifier.clone()
    }
}
impl FromRef<State> for Arc<Versions> {
    fn from_ref(s: &State) -> Self {
        s.versions.clone()
    }
}

fn state() -> State {
    let user = UserKeys::hs256(b"user-secret-user-secret-user-sec");
    let service = ServiceKeys::hs256(b"service-secret-service-secret-1");
    let (private, public) = generate_ed25519().unwrap();
    let gateway = AssertionSigner::ed25519(&private, "gw1").unwrap().issuer("gateway");
    let assertion_verifier = AssertionVerifier::new()
        .with_ed25519("gw1", &public)
        .unwrap()
        .expect_issuer("gateway")
        .expect_audience("users");
    State {
        user_verifier: Arc::new(user.verifier().clone()),
        service_verifier: Arc::new(service.verifier().clone()),
        user: Arc::new(user),
        service: Arc::new(service),
        versions: Arc::new(Versions(HashMap::from([("u1".into(), 1), ("a1".into(), 0)]))),
        assertion_verifier: Arc::new(assertion_verifier),
        gateway: Arc::new(gateway),
    }
}

fn app(state: &State) -> Router {
    Router::new()
        .route("/me", get(|Auth { claims, .. }: Auth<Demo, Any>| async move { claims.sub }))
        .route("/admin", get(|_: Auth<Demo, Admin>| async { "ok" }))
        .route(
            "/while-locked",
            get(|auth: Auth<Demo, AllowLocked>| async move { format!("{} locked={}", auth.claims.sub, auth.is_locked()) }),
        )
        .route("/internal", get(|ServiceAuth(claims): ServiceAuth| async move { claims.sub }))
        .route("/asserted", get(|Asserted { claims, .. }: Asserted<Demo, Any>| async move { claims.sub }))
        .route("/asserted-admin", get(|_: Asserted<Demo, Admin>| async { "ok" }))
        .with_state(state.clone())
}

fn assertion(state: &State, sub: &str, role: &str, tv: u32, audience: &str) -> String {
    let claims = Claims::new(sub, role, Some(tv), Duration::from_secs(60), Ext { tier: "regular".into() });
    state.gateway.issue(&Assertion::from_claims(claims, audience, Duration::from_secs(30))).unwrap()
}

fn user_token(state: &State, sub: &str, role: &str, tv: u32) -> String {
    let claims = Claims::new(sub, role, Some(tv), Duration::from_secs(60), Ext { tier: "regular".into() });
    state.user.issue(&claims).unwrap()
}

fn token_with_jti(state: &State, sub: &str, role: &str, tv: Option<u32>, jti: &str) -> String {
    let mut claims = Claims::new(sub, role, tv, Duration::from_secs(60), Ext { tier: "regular".into() });
    claims.jti = Some(jti.into());
    state.user.issue(&claims).unwrap()
}

async fn call(app: &Router, path: &str, header: Option<(&str, String)>) -> (StatusCode, String) {
    let mut request = Request::builder().uri(path);
    if let Some((name, value)) = header {
        request = request.header(name, value);
    }
    let response = app.clone().oneshot(request.body(Body::empty()).unwrap()).await.unwrap();
    let status = response.status();
    (status, String::from_utf8(to_bytes(response.into_body(), 4096).await.unwrap().to_vec()).unwrap())
}

#[tokio::test]
async fn user_tokens_are_verified_and_revocation_is_checked() {
    let state = state();
    let app = app(&state);
    let bearer = |t: String| Some(("authorization", format!("Bearer {t}")));

    assert_eq!(call(&app, "/me", None).await, (StatusCode::UNAUTHORIZED, r#"{"code":"NO_TOKEN"}"#.into()));
    assert_eq!(
        call(&app, "/me", bearer("junk".into())).await,
        (StatusCode::UNAUTHORIZED, r#"{"code":"TOKEN_INVALID"}"#.into())
    );
    assert_eq!(call(&app, "/me", bearer(user_token(&state, "u1", "user", 1))).await, (StatusCode::OK, "u1".into()));
    assert_eq!(
        call(&app, "/me", bearer(user_token(&state, "u1", "user", 0))).await,
        (StatusCode::UNAUTHORIZED, r#"{"code":"TOKEN_REVOKED"}"#.into())
    );
}

#[tokio::test]
async fn a_revoked_token_id_is_refused_on_every_bearer_route() {
    let state = state();
    let app = app(&state);
    let bearer = |t: String| Some(("authorization", format!("Bearer {t}")));
    let revoked = |sub, role, tv| bearer(token_with_jti(&state, sub, role, tv, REVOKED_JTI));
    let live = |sub, role, tv| bearer(token_with_jti(&state, sub, role, tv, "00000000000000000000000000000002"));
    let gone = (StatusCode::UNAUTHORIZED, r#"{"code":"TOKEN_REVOKED"}"#.to_string());

    // The same account, valid version: one token is out, another is not.
    assert_eq!(call(&app, "/me", live("u1", "user", Some(1))).await, (StatusCode::OK, "u1".into()));
    assert_eq!(call(&app, "/me", revoked("u1", "user", Some(1))).await, gone);
    assert_eq!(call(&app, "/admin", revoked("a1", "admin", Some(0))).await, gone);
    // A token with no version (a guest) is revoked by its id too.
    assert_eq!(call(&app, "/me", revoked("guest-1", "guest", None)).await, gone);
    assert_eq!(call(&app, "/me", live("guest-1", "guest", None)).await, (StatusCode::OK, "guest-1".into()));
}

#[tokio::test]
async fn a_locked_session_is_refused_unless_the_policy_allows_it() {
    let state = state();
    let app = app(&state);
    let bearer =
        |jti: &str| Some(("authorization", format!("Bearer {}", token_with_jti(&state, "u1", "user", Some(1), jti))));
    let locked = (StatusCode::FORBIDDEN, r#"{"code":"SESSION_LOCKED"}"#.to_string());

    // Fail closed: the ordinary extractors refuse a locked session, whatever the route.
    assert_eq!(call(&app, "/me", bearer(LOCKED_JTI)).await, locked);
    assert_eq!(call(&app, "/admin", bearer(LOCKED_JTI)).await.0, StatusCode::FORBIDDEN);
    // A route that opts in sees it, and can tell.
    assert_eq!(call(&app, "/while-locked", bearer(LOCKED_JTI)).await, (StatusCode::OK, "u1 locked=true".into()));
    assert_eq!(
        call(&app, "/while-locked", bearer("00000000000000000000000000000002")).await,
        (StatusCode::OK, "u1 locked=false".into())
    );
    // Locked sessions are still revoked by logout, and unlocked by no one but the store.
    assert_eq!(call(&app, "/while-locked", bearer(REVOKED_JTI)).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn policies_refuse_with_their_own_code() {
    let state = state();
    let app = app(&state);
    let header = |t: String| Some(("authorization", t)); // a bare token without the Bearer prefix is accepted too
    assert_eq!(
        call(&app, "/admin", header(user_token(&state, "u1", "user", 1))).await,
        (StatusCode::FORBIDDEN, r#"{"code":"ADMIN_REQUIRED"}"#.into())
    );
    assert_eq!(call(&app, "/admin", header(user_token(&state, "a1", "admin", 0))).await, (StatusCode::OK, "ok".into()));
}

#[tokio::test]
async fn service_tokens_are_separate_from_user_tokens() {
    let state = state();
    let app = app(&state);
    let service = state.service.issue(&ServiceClaims::new("gateway", Duration::from_secs(60))).unwrap();
    assert_eq!(
        call(&app, "/internal", Some(("x-service-token", service.clone()))).await,
        (StatusCode::OK, "gateway".into())
    );
    assert_eq!(
        call(&app, "/internal", None).await,
        (StatusCode::UNAUTHORIZED, r#"{"code":"NO_SERVICE_TOKEN"}"#.into())
    );
    let user = user_token(&state, "u1", "user", 1);
    assert_eq!(
        call(&app, "/internal", Some(("x-service-token", user.clone()))).await,
        (StatusCode::UNAUTHORIZED, r#"{"code":"SERVICE_TOKEN_INVALID"}"#.into())
    );
    // A service token is not a user token either.
    assert_eq!(
        call(&app, "/me", Some(("authorization", format!("Bearer {service}")))).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn assertions_are_verified_without_a_revocation_lookup_and_refuse_everything_else() {
    let state = state();
    let app = app(&state);
    let header = |t: String| Some(("x-hmmly-assertion", t));

    assert_eq!(call(&app, "/asserted", None).await, (StatusCode::UNAUTHORIZED, r#"{"code":"NO_ASSERTION"}"#.into()));
    assert_eq!(
        call(&app, "/asserted", header(assertion(&state, "u1", "user", 1, "users"))).await,
        (StatusCode::OK, "u1".into())
    );

    // The store says u1 is at version 1; an assertion carrying version 0 is still honoured, because the
    // gateway already did the revocation check and the short lifetime bounds the lag.
    assert_eq!(call(&app, "/asserted", header(assertion(&state, "u1", "user", 0, "users"))).await.0, StatusCode::OK);

    // Wrong audience, a user token, a service token, and junk are all refused as invalid assertions.
    let invalid = (StatusCode::UNAUTHORIZED, r#"{"code":"ASSERTION_INVALID"}"#.to_string());
    assert_eq!(call(&app, "/asserted", header(assertion(&state, "u1", "user", 1, "location"))).await, invalid);
    assert_eq!(call(&app, "/asserted", header(user_token(&state, "u1", "user", 1))).await, invalid);
    let service = state.service.issue(&ServiceClaims::new("gateway", Duration::from_secs(60))).unwrap();
    assert_eq!(call(&app, "/asserted", header(service)).await, invalid);
    assert_eq!(call(&app, "/asserted", header("junk".into())).await, invalid);

    // An assertion is not a user token either.
    let bearer = Some(("authorization", format!("Bearer {}", assertion(&state, "u1", "user", 1, "users"))));
    assert_eq!(call(&app, "/me", bearer).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn assertions_go_through_the_same_policies() {
    let state = state();
    let app = app(&state);
    let header = |t: String| Some(("x-hmmly-assertion", t));
    assert_eq!(
        call(&app, "/asserted-admin", header(assertion(&state, "u1", "user", 1, "users"))).await,
        (StatusCode::FORBIDDEN, r#"{"code":"ADMIN_REQUIRED"}"#.into())
    );
    assert_eq!(
        call(&app, "/asserted-admin", header(assertion(&state, "a1", "admin", 0, "users"))).await,
        (StatusCode::OK, "ok".into())
    );
}

#[tokio::test]
async fn services_work_with_ed25519_keys_and_verify_only_state() {
    let (private, public) = generate_ed25519().unwrap();
    let signer = Signer::<User>::ed25519(&private, "k1").unwrap().issuer("authority");
    let mut state = state();
    state.user_verifier = Arc::new(Verifier::new().with_ed25519("k1", &public).unwrap().expect_issuer("authority"));
    let app = app(&state);
    let token = signer
        .issue(&Claims::new("u1", "user", Some(1), Duration::from_secs(60), Ext { tier: "regular".into() }))
        .unwrap();
    assert_eq!(
        call(&app, "/me", Some(("authorization", format!("Bearer {token}")))).await,
        (StatusCode::OK, "u1".into())
    );
}
