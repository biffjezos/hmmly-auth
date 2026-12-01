//! The OPAQUE credential identifier, and how it is derived.

use hmac::{Hmac, Mac};
use hmmly_auth_core::Error;
use sha2::Sha256;

/// The OPAQUE credential identifier. Every server call takes one, so an application cannot
/// register under one identifier and log in under another.
///
/// Obtain one from an [`IdentifierDeriver`] (registration, login lookup) or, in a store
/// implementation, from [`Identifier::from_stored`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identifier(Vec<u8>);

impl Identifier {
    /// Rebuild an identifier that was previously derived and stored. For store implementations
    /// only: pass exactly the bytes [`Identifier::as_bytes`] returned when it was derived.
    #[must_use]
    pub fn from_stored(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// The raw bytes, for storing and lookup.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Turns what a client sends (for example a pre-hashed email) into an [`Identifier`].
pub trait IdentifierDeriver {
    /// Derive the identifier for a client-supplied value.
    fn derive(&self, client_input: &str) -> Identifier;
}

/// `identifier = hex(HMAC-SHA256(pepper, client_input))`. The secret pepper means a leaked
/// database cannot be matched against guessed inputs offline.
#[derive(Clone)]
pub struct HmacPepper(Hmac<Sha256>);

impl HmacPepper {
    /// Use a secret pepper handed in by the application. It must not be empty; 32 random bytes
    /// or more is recommended.
    pub fn new(pepper: &[u8]) -> Result<Self, Error> {
        if pepper.is_empty() {
            return Err(Error::internal("pepper must not be empty"));
        }
        Hmac::new_from_slice(pepper).map(Self).map_err(Error::internal)
    }
}

impl IdentifierDeriver for HmacPepper {
    fn derive(&self, client_input: &str) -> Identifier {
        let mut mac = self.0.clone();
        mac.update(client_input.as_bytes());
        Identifier(hex::encode(mac.finalize().into_bytes()).into_bytes())
    }
}

impl std::fmt::Debug for HmacPepper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HmacPepper(..)")
    }
}
