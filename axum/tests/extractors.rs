//! The extractors, driven through a real axum router.

use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Router,
    body::{Body, to_bytes},
    extract::FromRef,
    http::{Request, StatusCode},
    routing::get,
};
use hmmly_auth_axum::{Auth, ServiceAuth};
use hmmly_auth_core::{
    Any, App, Claims, Denied, Error, Policy, ServiceClaims, ServiceKeys, TokenVersionStore, UserKeys,
};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

#[derive(Serialize, Deserialize)]
struct Ext {
    tier: String,
}

struct Versions(HashMap<String, u32>);
impl TokenVersionStore for Versions {
    async fn token_version(&self, account: &str) -> Result<Option<u32>, Error> {
        Ok(self.0.get(account).copied())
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

#[derive(Clone)]
struct State {
    user: Arc<UserKeys>,
    service: Arc<ServiceKeys>,
    versions: Arc<Versions>,
}

impl FromRef<State> for Arc<UserKeys> {
    fn from_ref(s: &State) -> Self {
        s.user.clone()
    }
}
impl FromRef<State> for Arc<ServiceKeys> {
    fn from_ref(s: &State) -> Self {
        s.service.clone()
    }
}
impl FromRef<State> for Arc<Versions> {
    fn from_ref(s: &State) -> Self {
        s.versions.clone()
    }
}

fn state() -> State {
    State {
        user: Arc::new(UserKeys::hs256(b"user-secret-user-secret-user-sec")),
        service: Arc::new(ServiceKeys::hs256(b"service-secret-service-secret-1")),
        versions: Arc::new(Versions(HashMap::from([("u1".into(), 1), ("a1".into(), 0)]))),
    }
}

fn app(state: &State) -> Router {
    Router::new()
        .route("/me", get(|Auth { claims, .. }: Auth<Demo, Any>| async move { claims.sub }))
        .route("/admin", get(|_: Auth<Demo, Admin>| async { "ok" }))
        .route("/internal", get(|ServiceAuth(claims): ServiceAuth| async move { claims.sub }))
        .with_state(state.clone())
}

fn user_token(state: &State, sub: &str, role: &str, tv: u32) -> String {
    let claims = Claims::new(sub, role, Some(tv), Duration::from_secs(60), Ext { tier: "regular".into() });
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
