//! OPAQUE for hmmly-auth: the pinned cipher suite and wire format, the browser-side [`client`],
//! and (with the default `server` feature) identifiers, stores and the server flows.

pub mod client;
pub mod policy;
mod suite;

pub use policy::{PasswordPolicy, PolicyViolation};
pub use suite::{DefaultCs, wire};

#[cfg(feature = "conformance")]
pub mod conformance;
#[cfg(feature = "server")]
mod identifier;
#[cfg(feature = "server")]
mod memory;
#[cfg(feature = "server")]
mod server;
#[cfg(feature = "server")]
mod store;

#[cfg(feature = "server")]
pub use hmmly_auth_core::{AttemptStore, MemoryAttempts};
#[cfg(feature = "server")]
pub use {
    identifier::{HmacPepper, Identifier, IdentifierDeriver},
    memory::MemorySessions,
    server::{LoginChallenge, OpaqueServer, PasswordChallenge, new_setup},
    store::{Credential, CredentialStore, Lockout, Lockouts, SessionStore},
};
