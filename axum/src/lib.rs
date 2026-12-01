//! axum extractors for hmmly-auth: [`Auth`] for user tokens, [`ServiceAuth`] for service tokens and
//! [`Asserted`] for identity assertions forwarded by a gateway.
//!
//! The extractors read verify-only keys from your state through [`FromRef`]: `Arc<Verifier<User>>`
//! (and `Arc<A::Versions>` for revocation) for [`Auth`], `Arc<Verifier<Service>>` for [`ServiceAuth`],
//! `Arc<AssertionVerifier>` for [`Asserted`]. None of them can sign.

use std::{marker::PhantomData, sync::Arc};

use axum::{
    extract::{FromRef, FromRequestParts},
    http::{HeaderName, StatusCode, header::AUTHORIZATION, request::Parts},
    response::{IntoResponse, Json, Response},
};
use hmmly_auth_core::{
    App, AssertionVerifier, Claims, Error, Policy, Service, ServiceClaims, User, Verifier, authenticate, authorize,
    bearer,
};
use serde::Serialize;

/// Header that carries a service token.
pub const SERVICE_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-service-token");

/// Header that carries an identity assertion from the gateway.
pub const ASSERTION_HEADER: HeaderName = HeaderName::from_static("x-hmmly-assertion");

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
    Arc<Verifier<User>>: FromRef<S>,
    Arc<A::Versions>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let token = token(parts, &AUTHORIZATION);
        if token.is_empty() {
            return Err(Rejection(Error::NoToken));
        }
        let keys = Arc::<Verifier<User>>::from_ref(state);
        let versions = Arc::<A::Versions>::from_ref(state);
        authenticate::<A, P>(keys.as_ref(), &versions, token)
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
    Arc<Verifier<Service>>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let token = token(parts, &SERVICE_TOKEN_HEADER);
        if token.is_empty() {
            return Err(Rejection(Error::NoServiceToken));
        }
        Arc::<Verifier<Service>>::from_ref(state).verify_service(token).map(Self).map_err(Rejection)
    }
}

/// An identity assertion from the gateway that satisfies policy `P` of application `A`.
///
/// It does not consult the revocation store: the gateway checked the token version, and the
/// assertion's short lifetime bounds how long a revocation can lag. Destructure with
/// `Asserted { claims, .. }`.
pub struct Asserted<A: App, P: Policy<A>> {
    /// The asserted identity, as ordinary claims.
    pub claims: Claims<A::Ext>,
    policy: PhantomData<fn() -> P>,
}

impl<S, A, P> FromRequestParts<S> for Asserted<A, P>
where
    S: Send + Sync,
    A: App,
    P: Policy<A>,
    Arc<AssertionVerifier>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let token = token(parts, &ASSERTION_HEADER);
        if token.is_empty() {
            return Err(Rejection(Error::NoAssertion));
        }
        let claims = Arc::<AssertionVerifier>::from_ref(state)
            .verify_assertion::<A::Ext>(token)
            .map_err(Rejection)?
            .into_claims();
        authorize::<A, P>(&claims).map_err(Rejection)?;
        Ok(Self { claims, policy: PhantomData })
    }
}
