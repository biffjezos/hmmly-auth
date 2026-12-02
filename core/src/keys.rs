//! Shared-secret keys (HS256) that can both sign and verify, plus header helpers.
//! `Keys` is the original, simplest setup; use [`Signer`] and [`Verifier`] for Ed25519 keys,
//! key ids, rotation and verify-only services.

use std::ops::Deref;

use serde::Serialize;

use crate::{Claims, Error, Service, ServiceClaims, SharedSecret, Signer, User, Verifier, Verify};

/// Keys for user tokens.
pub type UserKeys = Keys<User>;
/// Keys for service tokens. A different type, so the two can never be mixed up.
pub type ServiceKeys = Keys<Service>;

/// One shared HS256 secret that signs and verifies tokens of kind `K`. It verifies through
/// [`Deref`] to its [`Verifier`].
#[derive(Clone)]
pub struct Keys<K> {
    verifier: Verifier<K>,
    signer_secret: Vec<u8>,
}

impl<K> std::fmt::Debug for Keys<K> {
    /// Never prints the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl<K: SharedSecret> Keys<K> {
    /// HMAC-SHA256 keys from a shared secret handed in by the application.
    #[must_use]
    pub fn hs256(secret: &[u8]) -> Self {
        Self { verifier: Verifier::hs256(secret), signer_secret: secret.to_vec() }
    }

    /// The signing half.
    #[must_use]
    pub fn signer(&self) -> Signer<K> {
        Signer::hs256(&self.signer_secret)
    }

    /// The verification half.
    #[must_use]
    pub fn verifier(&self) -> &Verifier<K> {
        &self.verifier
    }
}

impl<K: SharedSecret> Deref for Keys<K> {
    type Target = Verifier<K>;

    fn deref(&self) -> &Verifier<K> {
        &self.verifier
    }
}

impl<K: SharedSecret> Verify<K> for Keys<K> {
    fn verify<C: serde::de::DeserializeOwned>(&self, token: &str) -> Option<C> {
        self.verifier.verify(token)
    }
}

impl UserKeys {
    /// Sign user claims. Fails if the extension reuses a registered claim name.
    pub fn issue<E: Serialize>(&self, claims: &Claims<E>) -> Result<String, Error> {
        self.signer().issue(claims)
    }
}

impl ServiceKeys {
    /// Sign service claims.
    pub fn issue(&self, claims: &ServiceClaims) -> Result<String, Error> {
        self.signer().issue(claims)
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
