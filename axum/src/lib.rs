//! axum extractors for hmmly-auth: [`Auth`] for user tokens and [`ServiceAuth`] for service tokens.
//!
//! Put `Arc<UserKeys>`, `Arc<ServiceKeys>` and `Arc<A::Versions>` in your state and implement
//! [`FromRef`] for each; the extractors read them from there.

use std::{marker::PhantomData, sync::Arc};

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{HeaderName, StatusCode, header::AUTHORIZATION, request::Parts},
    response::{IntoResponse, Json, Response},
};
use hmmly_auth_core::{App, Claims, Error, Policy, ServiceClaims, ServiceKeys, UserKeys, authenticate, bearer};
use serde::Serialize;

/// Header that carries a service token.
pub const SERVICE_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-service-token");

/// Rejection of an extractor: the library [`Error`], answered as its status and `{ "code": ... }`.
/// Wrap or map it to give clients your own messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection(pub Error);

#[derive(Serialize)]
struct Body {
    code: &'static str,
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.0.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(Body { code: self.0.code() })).into_response()
    }
}

/// The value of a header as a bearer-stripped token; empty if absent.
fn token<'a>(parts: &'a Parts, header: &HeaderName) -> &'a str {
    parts.headers.get(header).and_then(|value| value.to_str().ok()).map_or("", bearer)
}

/// A verified user token that satisfies policy `P` of application `A`.
/// Destructure with `Auth { claims, .. }`.
pub struct Auth<A: App, P: Policy<A>> {
    /// The verified claims.
    pub claims: Claims<A::Ext>,
    policy: PhantomData<fn() -> P>,
}

impl<S, A, P> FromRequestParts<S> for Auth<A, P>
where
    S: Send + Sync,
    A: App,
    P: Policy<A>,
    Arc<UserKeys>: FromRef<S>,
    Arc<A::Versions>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let token = token(parts, &AUTHORIZATION);
        if token.is_empty() {
            return Err(Rejection(Error::NoToken));
        }
        let keys = Arc::<UserKeys>::from_ref(state);
        let versions = Arc::<A::Versions>::from_ref(state);
        authenticate::<A, P>(&keys, &versions, token)
            .await
            .map(|claims| Self { claims, policy: PhantomData })
            .map_err(Rejection)
    }
}

/// A verified service-to-service token.
pub struct ServiceAuth(pub ServiceClaims);

impl<S> FromRequestParts<S> for ServiceAuth
where
    S: Send + Sync,
    Arc<ServiceKeys>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let token = token(parts, &SERVICE_TOKEN_HEADER);
        if token.is_empty() {
            return Err(Rejection(Error::NoServiceToken));
        }
        Arc::<ServiceKeys>::from_ref(state).verify_service(token).map(Self).map_err(Rejection)
    }
}
