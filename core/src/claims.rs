//! Token claims: a fixed registered part plus an application-defined extension.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Names of the registered claims. An extension type must not reuse them.
const RESERVED: [&str; 9] = ["sub", "role", "tv", "iat", "exp", "iss", "aud", "jti", "auth_time"];

/// The longest an [`Assertion`] may live. Longer requests are shortened to this.
pub const MAX_ASSERTION_TTL: Duration = Duration::from_secs(30);

/// The longest an [`Attestation`] may live: the library's hard ceiling. A verifier can only lower it.
pub const MAX_ATTESTATION_TTL: Duration = Duration::from_secs(30 * 60);

/// How far in the future an `auth_time` may be and still count as just now: clock skew between replicas.
const AUTH_TIME_SKEW_SECS: u64 = 60;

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
    /// Token id for per-token revocation (see [`new_jti`]). Tokens without one are not checked per token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// When the password was last proven, seconds since the epoch. Set by [`Claims::authenticated`] at login and
    /// refreshed by [`Claims::reauthenticated`]; tokens without it count as never recently authenticated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    /// Application-defined claims, flattened into the same JSON object.
    #[serde(flatten)]
    pub ext: E,
}

impl<E> Claims<E> {
    /// New claims valid for `ttl` from now, without a token id.
    pub fn new(sub: impl Into<String>, role: impl Into<String>, tv: Option<u32>, ttl: Duration, ext: E) -> Self {
        let iat = now();
        Self { sub: sub.into(), role: role.into(), tv, iat, exp: iat + ttl.as_secs(), jti: None, auth_time: None, ext }
    }

    /// These claims with `auth_time` set to the moment they were issued: use it for a token issued right after a
    /// password proof (login).
    #[must_use]
    pub fn authenticated(mut self) -> Self {
        self.auth_time = Some(self.iat);
        self
    }

    /// Whether the password was proven at most `max_age` ago. A token without `auth_time` never is. A value up to
    /// 60 s in the future (clock skew between replicas) counts as just now; one further ahead is never recent, so a
    /// faulty issuer cannot grant permanent freshness.
    #[must_use]
    pub fn authenticated_within(&self, max_age: Duration) -> bool {
        let now = now();
        self.auth_time
            .is_some_and(|at| if at > now { at - now <= AUTH_TIME_SKEW_SECS } else { now - at <= max_age.as_secs() })
    }
}

/// The fact that the password of one account was just proven again. `OpaqueServer::reauth_finish` (in
/// `hmmly-auth-opaque`) returns it only when the proof verified, and [`Claims::reauthenticated`] consumes it, so a
/// session's `auth_time` is refreshed once per proof and only for the account that proved it. Building one yourself
/// defeats that guard.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a proof of re-authentication is only useful passed to Claims::reauthenticated"]
pub struct Reauthenticated {
    account: String,
}

impl Reauthenticated {
    /// A proof for `account`. Call it only after the account's password was verified.
    pub fn new(account: impl Into<String>) -> Self {
        Self { account: account.into() }
    }
}

impl<E: Clone> Claims<E> {
    /// The same session (identity, `jti`, extension) with a fresh lifetime of `ttl` and `auth_time` set to now.
    /// It needs the [`Reauthenticated`] proof of this session's own account, and uses it up. A proof for another
    /// account is an error.
    pub fn reauthenticated(&self, proof: Reauthenticated, ttl: Duration) -> Result<Self, Error> {
        let Reauthenticated { account } = proof;
        if account != self.sub {
            return Err(Error::internal("the proof of re-authentication is for another account"));
        }
        Ok(Self {
            jti: self.jti.clone(),
            ..Self::new(self.sub.clone(), self.role.clone(), self.tv, ttl, self.ext.clone())
        }
        .authenticated())
    }
}

/// A new random token id: 128 random bits as 32 lowercase hex characters.
pub fn new_jti() -> Result<String, Error> {
    let mut bytes = [0u8; 16];
    SystemRandom::new().fill(&mut bytes).map_err(Error::internal)?;
    let digit = |nibble: u8| char::from(b"0123456789abcdef"[usize::from(nibble)]);
    Ok(bytes.iter().flat_map(|b| [digit(b >> 4), digit(b & 15)]).collect())
}

/// Whether `jti` is a well-formed token id: 32 to 64 lowercase hex characters (at least 128 bits).
pub(crate) fn valid_jti(jti: &str) -> bool {
    (32..=64).contains(&jti.len()) && jti.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
        Claims {
            sub: self.sub,
            role: self.role,
            tv: self.tv,
            iat: self.iat,
            exp: self.exp,
            jti: None,
            auth_time: None,
            ext: self.ext,
        }
    }
}

impl<E: Serialize> Assertion<E> {
    pub(crate) fn check_extension(&self) -> Result<(), Error> {
        check_extension(&self.ext)
    }
}

/// A proof, issued by one service for one consumer, that something was checked about a session that has no account
/// yet. It is not an identity: `sub` is an opaque session id chosen by the issuer. Short-lived (at most
/// [`MAX_ATTESTATION_TTL`]), single audience, a random `jti` so the consumer can accept it once
/// ([`consume_attestation`](crate::consume_attestation)), and `iss` equal to the key id it is signed with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attestation<E> {
    /// Opaque session id chosen by the issuer.
    pub sub: String,
    /// The issuing service. Must equal the key id the token is signed with.
    pub iss: String,
    /// The one consumer this attestation is meant for.
    pub aud: String,
    /// Random token id (see [`new_jti`]); the consumer deny-lists it after first use.
    pub jti: String,
    /// Issued-at, seconds since the epoch.
    pub iat: u64,
    /// Expiry, seconds since the epoch.
    pub exp: u64,
    /// Application-defined claims, flattened into the same JSON object.
    #[serde(flatten)]
    pub ext: E,
}

impl<E> Attestation<E> {
    /// An attestation by `issuer` for `audience`, valid for `ttl` from now, with a fresh random `jti`.
    /// Fails if `ttl` is zero or longer than [`MAX_ATTESTATION_TTL`] (the verifier would refuse it).
    pub fn new(
        issuer: impl Into<String>,
        sub: impl Into<String>,
        audience: impl Into<String>,
        ttl: Duration,
        ext: E,
    ) -> Result<Self, Error> {
        if ttl.is_zero() || ttl > MAX_ATTESTATION_TTL {
            return Err(Error::internal("an attestation lives from 1 second up to the library maximum"));
        }
        let iat = now();
        Ok(Self {
            sub: sub.into(),
            iss: issuer.into(),
            aud: audience.into(),
            jti: new_jti()?,
            iat,
            exp: iat + ttl.as_secs(),
            ext,
        })
    }
}

impl<E: Serialize> Attestation<E> {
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
