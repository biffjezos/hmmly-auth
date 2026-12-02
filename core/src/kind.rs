//! The kinds of token the library knows, and the rules that differ between them.

use serde_json::{Map, Value};

use crate::claims::{MAX_ATTESTATION_TTL, SERVICE_ROLE, valid_jti};

mod sealed {
    pub trait Sealed {}
}

/// A kind of token: its header `typ`, clock leeway and the rules that differ. Sealed.
pub trait Kind: sealed::Sealed + 'static {
    /// JWT header `typ` a token of this kind must carry (absent counts as `JWT`).
    const TYP: &'static str;
    /// Seconds of clock leeway when checking expiry.
    const LEEWAY_SECS: u64;
    /// Whether the unscoped migration window may apply (never for assertions).
    const ALLOW_UNSCOPED: bool;
    /// Whether a verifier is useless without an expected audience (assertions, attestations).
    const NEEDS_AUDIENCE: bool;
    /// The longest `exp - iat` a verifier may accept, in seconds. `None`: no limit (and `iat` is not required).
    const MAX_TTL_SECS: Option<u64> = None;
    /// Extra check of the claims, with the key id the token was signed with (service tokens: `sub` is the key id).
    #[must_use]
    fn bound(_claims: &Map<String, Value>, _kid: Option<&str>) -> bool {
        true
    }
}

/// A kind that may also use a legacy shared HS256 secret. Attestations may not: they are Ed25519 only. Sealed.
pub trait SharedSecret: Kind {}

/// Marker: user tokens.
#[derive(Debug, Clone, Copy)]
pub enum User {}

/// Marker: service-to-service tokens.
#[derive(Debug, Clone, Copy)]
pub enum Service {}

/// Marker: identity assertions forwarded by a gateway.
#[derive(Debug, Clone, Copy)]
pub enum Forwarded {}

/// Marker: proofs that something was checked about a session that has no account yet (a live-human check, say),
/// issued by one service for one consumer. Ed25519 only: there is no shared-secret constructor.
///
/// ```compile_fail
/// use hmmly_auth_core::{Attested, Signer};
/// let _ = Signer::<Attested>::hs256(b"shared secret");
/// ```
///
/// ```compile_fail
/// use hmmly_auth_core::{Attested, Verifier};
/// let _ = Verifier::<Attested>::new().with_hs256(b"shared secret");
/// ```
///
/// The same calls compile for the kinds that allow a legacy secret:
///
/// ```
/// use hmmly_auth_core::{Signer, User, Verifier};
/// let _ = Signer::<User>::hs256(b"shared secret");
/// let _ = Verifier::<User>::new().with_hs256(b"shared secret");
/// ```
#[derive(Debug, Clone, Copy)]
pub enum Attested {}

impl sealed::Sealed for User {}
impl sealed::Sealed for Service {}
impl sealed::Sealed for Forwarded {}
impl sealed::Sealed for Attested {}

impl SharedSecret for User {}
impl SharedSecret for Service {}
impl SharedSecret for Forwarded {}

impl Kind for User {
    const TYP: &'static str = "JWT";
    const LEEWAY_SECS: u64 = 60;
    const ALLOW_UNSCOPED: bool = true;
    const NEEDS_AUDIENCE: bool = false;

    /// Service tokens share the type `JWT`; the role `service` belongs to them alone, so a service token never
    /// passes as a user token even if a key were registered for both.
    fn bound(claims: &Map<String, Value>, _kid: Option<&str>) -> bool {
        claims.get("role").and_then(Value::as_str) != Some(SERVICE_ROLE)
    }
}

impl Kind for Service {
    const TYP: &'static str = "JWT";
    const LEEWAY_SECS: u64 = 60;
    const ALLOW_UNSCOPED: bool = true;
    const NEEDS_AUDIENCE: bool = false;

    /// A token signed with a per-service key (it has a `kid`) may only name that service as `sub`,
    /// so one service cannot mint a token claiming to be another.
    fn bound(claims: &Map<String, Value>, kid: Option<&str>) -> bool {
        kid.is_none_or(|kid| claims.get("sub").and_then(Value::as_str) == Some(kid))
    }
}

impl Kind for Forwarded {
    const TYP: &'static str = "hmmly-assertion+jwt";
    const LEEWAY_SECS: u64 = 5;
    const ALLOW_UNSCOPED: bool = false;
    const NEEDS_AUDIENCE: bool = true;
}

impl Kind for Attested {
    const TYP: &'static str = "hmmly-attestation+jwt";
    const LEEWAY_SECS: u64 = 5;
    const ALLOW_UNSCOPED: bool = false;
    const NEEDS_AUDIENCE: bool = true;
    const MAX_TTL_SECS: Option<u64> = Some(MAX_ATTESTATION_TTL.as_secs());

    /// The issuer is the key id (one issuer cannot mint for another) and the token id is well formed.
    fn bound(claims: &Map<String, Value>, kid: Option<&str>) -> bool {
        let issuer = claims.get("iss").and_then(Value::as_str);
        let jti = claims.get("jti").and_then(Value::as_str);
        kid.is_some() && issuer == kid && jti.is_some_and(valid_jti)
    }
}
