//! The kinds of token the library knows, and the rules that differ between them.

use serde_json::{Map, Value};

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
    /// Whether a verifier is useless without an expected audience (assertions).
    const NEEDS_AUDIENCE: bool;
    /// Extra check tying claims to the key id the token was signed with.
    #[must_use]
    fn bound(_claims: &Map<String, Value>, _kid: Option<&str>) -> bool {
        true
    }
}

/// Marker: user tokens.
#[derive(Debug, Clone, Copy)]
pub enum User {}

/// Marker: service-to-service tokens.
#[derive(Debug, Clone, Copy)]
pub enum Service {}

/// Marker: identity assertions forwarded by a gateway.
#[derive(Debug, Clone, Copy)]
pub enum Forwarded {}

impl sealed::Sealed for User {}
impl sealed::Sealed for Service {}
impl sealed::Sealed for Forwarded {}

impl Kind for User {
    const TYP: &'static str = "JWT";
    const LEEWAY_SECS: u64 = 60;
    const ALLOW_UNSCOPED: bool = true;
    const NEEDS_AUDIENCE: bool = false;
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
