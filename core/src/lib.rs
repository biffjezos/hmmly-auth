//! Claims, keys, service tokens, assertions, attestations, revocation and policy. No HTTP, no OPAQUE, no database.

mod attempts;
mod claims;
mod error;
mod keys;
mod kind;
mod policy;
mod signer;
mod throttle;
mod verifier;

pub use attempts::{AttemptStore, MemoryAttempts, lock};
pub use claims::{
    Assertion, Attestation, Claims, MAX_ASSERTION_TTL, MAX_ATTESTATION_TTL, Reauthenticated, SERVICE_ROLE,
    ServiceClaims, new_jti,
};
pub use error::Error;
pub use keys::{Keys, ServiceKeys, UserKeys, bearer};
pub use kind::{Attested, Forwarded, Kind, Service, SharedSecret, User};
pub use policy::{
    Any, App, Denied, Policy, Session, TokenStatus, TokenVersionStore, UsedTokens, authenticate, authenticate_session,
    authorize, consume_attestation,
};
pub use signer::{Signer, generate_ed25519};
pub use throttle::{Decision, Limit, Limits, Throttle, TrustedProxies};
pub use verifier::{Verifier, Verify};

/// Signs identity assertions (held by the gateway only).
pub type AssertionSigner = Signer<Forwarded>;
/// Verifies identity assertions (held by services; no secret that could sign).
pub type AssertionVerifier = Verifier<Forwarded>;
/// Signs attestations (held by the issuing service only).
pub type AttestationSigner = Signer<Attested>;
/// Verifies attestations for one consumer (no secret that could sign).
pub type AttestationVerifier = Verifier<Attested>;
