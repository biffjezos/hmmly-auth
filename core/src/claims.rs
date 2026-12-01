//! Token claims: a fixed registered part plus an application-defined extension.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::Error;

/// Names of the registered claims. An extension type must not reuse them.
const RESERVED: [&str; 7] = ["sub", "role", "tv", "iat", "exp", "iss", "aud"];

/// The longest an [`Assertion`] may live. Longer requests are shortened to this.
pub const MAX_ASSERTION_TTL: Duration = Duration::from_secs(30);

/// The role a service token must carry.
pub const SERVICE_ROLE: &str = "service";

/// Claims of a user token. `E` carries whatever else the application needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims<E> {
    /// Account identifier.
    pub sub: String,
    /// Role name; its meaning belongs to the application.
    pub role: String,
    /// Token version used for revocation. Tokens without it are not revocable by default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv: Option<u32>,
    /// Issued-at, seconds since the epoch.
    pub iat: u64,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Application-defined claims, flattened into the same JSON object.
    #[serde(flatten)]
    pub ext: E,
}

impl<E> Claims<E> {
    /// New claims valid for `ttl` from now.
    pub fn new(sub: impl Into<String>, role: impl Into<String>, tv: Option<u32>, ttl: Duration, ext: E) -> Self {
        let iat = now();
        Self { sub: sub.into(), role: role.into(), tv, iat, exp: iat + ttl.as_secs(), ext }
    }
}

impl<E: Serialize> Claims<E> {
    pub(crate) fn check_extension(&self) -> Result<(), Error> {
        check_extension(&self.ext)
    }
}

/// Claims of a service-to-service token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceClaims {
    /// Service name. With per-service keys it must equal the key id the token was signed with.
    pub sub: String,
    /// Must be `service`.
    pub role: String,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Issued-at, when the issuer sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
}

impl ServiceClaims {
    /// New service claims valid for `ttl` from now.
    pub fn new(sub: impl Into<String>, ttl: Duration) -> Self {
        let iat = now();
        Self { sub: sub.into(), role: SERVICE_ROLE.into(), exp: iat + ttl.as_secs(), iat: Some(iat) }
    }
}

/// An identity vouched for by a gateway for one target service: short-lived (at most
/// [`MAX_ASSERTION_TTL`]), bound to an audience, and verifiable without any signing secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assertion<E> {
    /// Account identifier.
    pub sub: String,
    /// Role name.
    pub role: String,
    /// Token version the gateway checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tv: Option<u32>,
    /// The one service this assertion is meant for.
    pub aud: String,
    /// Issued-at, seconds since the epoch.
    pub iat: u64,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Application-defined claims, flattened into the same JSON object.
    #[serde(flatten)]
    pub ext: E,
}

impl<E> Assertion<E> {
    /// An assertion for `audience`, built from claims the gateway has already verified.
    /// `ttl` is shortened to [`MAX_ASSERTION_TTL`] if longer.
    pub fn from_claims(claims: Claims<E>, audience: impl Into<String>, ttl: Duration) -> Self {
        let iat = now();
        Self {
            sub: claims.sub,
            role: claims.role,
            tv: claims.tv,
            aud: audience.into(),
            iat,
            exp: iat + ttl.min(MAX_ASSERTION_TTL).as_secs(),
            ext: claims.ext,
        }
    }

    /// The same identity as ordinary claims, so one [`Policy`](crate::Policy) serves both.
    #[must_use]
    pub fn into_claims(self) -> Claims<E> {
        Claims { sub: self.sub, role: self.role, tv: self.tv, iat: self.iat, exp: self.exp, ext: self.ext }
    }
}

impl<E: Serialize> Assertion<E> {
    pub(crate) fn check_extension(&self) -> Result<(), Error> {
        check_extension(&self.ext)
    }
}

/// Fails if an extension would shadow a registered claim (it could otherwise override `role`).
fn check_extension(ext: &impl Serialize) -> Result<(), Error> {
    let ext = serde_json::to_value(ext).map_err(Error::internal)?;
    match ext.as_object() {
        Some(map) if map.keys().any(|k| RESERVED.contains(&k.as_str())) => {
            Err(Error::internal("claims extension reuses a registered claim name"))
        }
        _ => Ok(()),
    }
}

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}
