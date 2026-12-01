//! Signing and verification keys. The only place a JWT is built or parsed.

use std::marker::PhantomData;

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use serde::{Serialize, de::DeserializeOwned};

use crate::{Claims, Error, ServiceClaims, claims::SERVICE_ROLE};

/// Marker: keys for user tokens.
#[derive(Debug, Clone, Copy)]
pub enum User {}
/// Marker: keys for service-to-service tokens.
#[derive(Debug, Clone, Copy)]
pub enum Service {}

/// Keys for user tokens.
pub type UserKeys = Keys<User>;
/// Keys for service tokens. A different type, so the two can never be mixed up.
pub type ServiceKeys = Keys<Service>;

const ALGORITHM: Algorithm = Algorithm::HS256;

/// A signing and verification key pair with the algorithm pinned (HS256).
/// The algorithm is never taken from the token header.
pub struct Keys<K> {
    enc: EncodingKey,
    dec: DecodingKey,
    validation: Validation,
    kind: PhantomData<fn() -> K>,
}

impl<K> Clone for Keys<K> {
    fn clone(&self) -> Self {
        Self { enc: self.enc.clone(), dec: self.dec.clone(), validation: self.validation.clone(), kind: PhantomData }
    }
}

impl<K> std::fmt::Debug for Keys<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl<K> Keys<K> {
    /// HMAC-SHA256 keys from a shared secret handed in by the application.
    #[must_use]
    pub fn hs256(secret: &[u8]) -> Self {
        Self {
            enc: EncodingKey::from_secret(secret),
            dec: DecodingKey::from_secret(secret),
            validation: Validation::new(ALGORITHM),
            kind: PhantomData,
        }
    }

    fn sign<C: Serialize>(&self, claims: &C) -> Result<String, Error> {
        encode(&Header::new(ALGORITHM), claims, &self.enc).map_err(Error::internal)
    }

    fn verify<C: DeserializeOwned>(&self, token: &str) -> Option<C> {
        decode::<C>(token, &self.dec, &self.validation).ok().map(|data| data.claims)
    }
}

impl UserKeys {
    /// Sign user claims. Fails if the extension reuses a registered claim name.
    pub fn issue<E: Serialize>(&self, claims: &Claims<E>) -> Result<String, Error> {
        claims.check_extension()?;
        self.sign(claims)
    }

    /// Verify signature and expiry of a user token.
    pub fn verify_user<E: DeserializeOwned>(&self, token: &str) -> Result<Claims<E>, Error> {
        self.verify(token).ok_or(Error::TokenInvalid)
    }
}

impl ServiceKeys {
    /// Sign service claims.
    pub fn issue(&self, claims: &ServiceClaims) -> Result<String, Error> {
        self.sign(claims)
    }

    /// Verify a service token: signature, expiry and `role == "service"`.
    pub fn verify_service(&self, token: &str) -> Result<ServiceClaims, Error> {
        let claims: ServiceClaims = self.verify(token).ok_or(Error::ServiceTokenInvalid)?;
        if claims.role == SERVICE_ROLE { Ok(claims) } else { Err(Error::NotServiceToken) }
    }
}

/// Strip an optional case-insensitive `Bearer ` prefix and surrounding whitespace from a header value.
#[must_use]
pub fn bearer(header_value: &str) -> &str {
    let value = header_value.trim();
    match value.split_once(' ') {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
        _ => value,
    }
}
