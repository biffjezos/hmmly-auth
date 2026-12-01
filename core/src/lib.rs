//! Claims, keys, service tokens, assertions, revocation and policy. No HTTP, no OPAQUE, no database.

mod claims;
mod error;
mod keys;
mod kind;
mod policy;
mod signer;
mod verifier;

pub use claims::{Assertion, Claims, MAX_ASSERTION_TTL, SERVICE_ROLE, ServiceClaims};
pub use error::Error;
pub use keys::{Keys, ServiceKeys, UserKeys, bearer};
pub use kind::{Forwarded, Kind, Service, User};
pub use policy::{Any, App, Denied, Policy, TokenVersionStore, authenticate, authorize};
pub use signer::{Signer, generate_ed25519};
pub use verifier::{Verifier, Verify};

/// Signs identity assertions (held by the gateway only).
pub type AssertionSigner = Signer<Forwarded>;
/// Verifies identity assertions (held by services; no secret that could sign).
pub type AssertionVerifier = Verifier<Forwarded>;
