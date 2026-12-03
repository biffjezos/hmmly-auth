//! axum extractors for hmmly-auth: [`Auth`] for user tokens, [`ServiceAuth`] for service tokens and
//! [`Asserted`] for identity assertions forwarded by a gateway.
//!
//! The extractors read verify-only keys from your state through [`FromRef`]: `Arc<Verifier<User>>`
//! (and `Arc<A::Versions>` for revocation) for [`Auth`], `Arc<Verifier<Service>>` for [`ServiceAuth`],
//! `Arc<AssertionVerifier>` for [`Asserted`]. None of them can sign. [`Admitted`] reads an `Arc<Throttle<A>>`
//! and needs the server to be started with `into_make_service_with_connect_info::<SocketAddr>()`.

use std::{
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, FromRef, FromRequestParts},
    http::{
        HeaderName, HeaderValue, StatusCode,
        header::{AUTHORIZATION, RETRY_AFTER},
        request::Parts,
    },
    response::{IntoResponse, Json, Response},
};
use hmmly_auth_core::{
    App, AssertionVerifier, AttemptStore, Claims, Decision, Error, Policy, Service, ServiceClaims, Throttle, User,
    Verifier, authenticate, authorize, bearer,
};
use serde::Serialize;

/// Header that carries a service token.
pub const SERVICE_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-service-token");

/// Header that carries an identity assertion from the gateway.
pub const ASSERTION_HEADER: HeaderName = HeaderName::from_static("x-hmmly-assertion");

/// The header a trusted proxy appends the client address to.
const FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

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
        let mut response = (status, Json(Body { code: self.0.code() })).into_response();
        if let Error::RateLimited { retry_after_secs } = self.0 {
            response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(retry_after_secs));
        }
        response
    }
}

/// The value of a header as a bearer-stripped token; empty if absent.
fn token<'a>(parts: &'a Parts, header: &HeaderName) -> &'a str {
    parts.headers.get(header).and_then(|value| value.to_str().ok()).map_or("", bearer)
}

/// A verified user token that satisfies policy `P` of application `A`.
/// Destructure with `Auth { claims, .. }`. A locked session is refused unless `P::allow_locked` says otherwise;
/// [`Auth::is_locked`] tells which case a handler is in.
pub struct Auth<A: App, P: Policy<A>> {
    /// The verified claims.
    pub claims: Claims<A::Ext>,
    locked: bool,
    policy: PhantomData<fn() -> P>,
}

impl<A: App, P: Policy<A>> Auth<A, P> {
    /// Whether the session is locked. Only true under a policy that allows locked sessions.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }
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
            .map(|session| Self { locked: session.is_locked(), claims: session.claims, policy: PhantomData })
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

/// Counts the request against the per-IP and global limits of the `Throttle<A>` in state, and answers 429 with
/// `Retry-After` when one is exhausted. The client address comes from the connecting socket, or from
/// `X-Forwarded-For` as far as the throttle's [`TrustedProxies`](hmmly_auth_core::TrustedProxies) allow. Without
/// connection info (the server was not started with `into_make_service_with_connect_info`) all requests share one
/// bucket: it limits too much rather than too little.
///
/// Per-account limits need the account, which only the handler knows: call `throttle.check_account(..)`,
/// `record_failure(..)` and `record_success(..)` yourself around the proof.
pub struct Admitted<A>(PhantomData<fn() -> A>);

impl<S, A> FromRequestParts<S> for Admitted<A>
where
    S: Send + Sync,
    A: AttemptStore + 'static,
    Arc<Throttle<A>>: FromRef<S>,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Rejection> {
        let throttle = Arc::<Throttle<A>>::from_ref(state);
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |ConnectInfo(address)| address.ip());
        let forwarded = parts.headers.get(FORWARDED_FOR).and_then(|value| value.to_str().ok());
        let ip = throttle.proxies().client_ip(peer, forwarded);
        throttle.admit(ip).await.and_then(Decision::into_result).map_err(Rejection)?;
        Ok(Self(PhantomData))
    }
}
