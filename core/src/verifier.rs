//! Verification keys. A [`Verifier`] holds no secret that could sign (except a legacy HS256 entry,
//! which exists only so old tokens keep working during a migration).

use std::{
    marker::PhantomData,
    time::{Duration, SystemTime},
};

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::{
    Assertion, Attestation, Attested, Claims, Error, Forwarded, Kind, SERVICE_ROLE, Service, ServiceClaims,
    SharedSecret, User, claims::now,
};

/// Verifies a token of kind `K`.
pub trait Verify<K: Kind> {
    /// The claims of a valid token, or `None`. Callers map `None` to the error of their kind.
    fn verify<C: DeserializeOwned>(&self, token: &str) -> Option<C>;
}

#[derive(Clone)]
struct Entry {
    /// `None` is the legacy entry: it matches tokens that carry no key id.
    kid: Option<String>,
    alg: Algorithm,
    key: DecodingKey,
}

/// A small set of verification keys for tokens of kind `K`.
///
/// A verifier cannot issue tokens; there is no such method:
///
/// ```compile_fail
/// use std::time::Duration;
/// use hmmly_auth_core::{Claims, User, Verifier};
/// let verifier = Verifier::<User>::new();
/// let _ = verifier.issue(&Claims::new("u1", "user", None, Duration::from_secs(60), ()));
/// ```
///
/// The key is picked by the token's key id and the algorithm comes from the entry, never from the
/// token: a token whose header names another algorithm is refused. Tokens without a key id are
/// matched against the one legacy HS256 entry, if any.
#[derive(Clone)]
pub struct Verifier<K> {
    entries: Vec<Entry>,
    issuer: Option<String>,
    audience: Option<String>,
    unscoped_until: Option<SystemTime>,
    leeway: u64,
    max_ttl: Option<u64>,
    kind: PhantomData<fn() -> K>,
}

impl<K> std::fmt::Debug for Verifier<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(..)")
    }
}

impl<K: Kind> Default for Verifier<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Kind> Verifier<K> {
    /// An empty set: it refuses every token until keys are added.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            issuer: None,
            audience: None,
            unscoped_until: None,
            leeway: K::LEEWAY_SECS,
            max_ttl: K::MAX_TTL_SECS,
            kind: PhantomData,
        }
    }

    /// A set holding only the legacy shared-secret entry.
    pub(crate) fn hs256(secret: &[u8]) -> Self {
        let mut verifier = Self::new();
        verifier.entries.push(Entry { kid: None, alg: Algorithm::HS256, key: DecodingKey::from_secret(secret) });
        verifier
    }

    /// Add an Ed25519 public key (32 bytes) under a key id.
    pub fn with_ed25519(self, kid: &str, public_key: &[u8]) -> Result<Self, Error> {
        if public_key.len() != 32 {
            return Err(Error::internal("an Ed25519 public key is 32 bytes"));
        }
        self.with(Some(kid.to_owned()), Algorithm::EdDSA, DecodingKey::from_ed_der(public_key))
    }

    fn with(mut self, kid: Option<String>, alg: Algorithm, key: DecodingKey) -> Result<Self, Error> {
        if self.entries.iter().any(|entry| entry.kid == kid) {
            return Err(Error::internal("duplicate key id (or a second legacy entry)"));
        }
        self.entries.push(Entry { kid, alg, key });
        Ok(self)
    }

    /// Require this `iss`.
    #[must_use]
    pub fn expect_issuer(mut self, issuer: &str) -> Self {
        self.issuer = Some(issuer.to_owned());
        self
    }

    /// Require this `aud`. Mandatory for assertions: without it, every assertion is refused.
    #[must_use]
    pub fn expect_audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_owned());
        self
    }

    /// Until `deadline`, also accept tokens that carry no `iss`/`aud` at all (issued before they were
    /// required). A token with the wrong `iss`/`aud` is never accepted. Not available for assertions.
    #[must_use]
    pub fn accept_unscoped_until(mut self, deadline: SystemTime) -> Self {
        self.unscoped_until = Some(deadline);
        self
    }

    /// Clock leeway when checking expiry. Defaults: 60 s for user and service tokens, 5 s for assertions.
    #[must_use]
    pub fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway.as_secs();
        self
    }

    fn claims(&self, token: &str) -> Option<Map<String, Value>> {
        let header = decode_header(token).ok()?;
        if header.typ.as_deref().unwrap_or("JWT") != K::TYP {
            return None;
        }
        let entry = self.entries.iter().find(|entry| entry.kid.as_deref() == header.kid.as_deref())?;
        if header.alg != entry.alg {
            return None;
        }
        let mut validation = Validation::new(entry.alg);
        validation.leeway = self.leeway;
        validation.validate_aud = false; // checked below, with the migration window
        let Value::Object(claims) = decode::<Value>(token, &entry.key, &validation).ok()?.claims else {
            return None;
        };
        (K::bound(&claims, header.kid.as_deref()) && self.scoped(&claims) && self.lifetime_ok(&claims))
            .then_some(claims)
    }

    /// Kinds with a lifetime limit also need `iat`: not issued in the future (beyond the leeway) and
    /// `0 < exp - iat <= limit`.
    fn lifetime_ok(&self, claims: &Map<String, Value>) -> bool {
        let Some(max) = self.max_ttl else { return true };
        let (Some(iat), Some(exp)) =
            (claims.get("iat").and_then(Value::as_u64), claims.get("exp").and_then(Value::as_u64))
        else {
            return false;
        };
        iat <= now().saturating_add(self.leeway) && exp > iat && exp - iat <= max
    }

    fn scoped(&self, claims: &Map<String, Value>) -> bool {
        if K::NEEDS_AUDIENCE && self.audience.is_none() {
            return false;
        }
        let window_open = K::ALLOW_UNSCOPED && self.unscoped_until.is_some_and(|deadline| SystemTime::now() < deadline);
        let matches = |expected: &Option<String>, name: &str| match (expected, claims.get(name)) {
            (None, _) => true,
            (Some(expected), Some(Value::String(found))) => expected == found,
            (Some(_), None) => window_open,
            (Some(_), Some(_)) => false,
        };
        matches(&self.issuer, "iss") && matches(&self.audience, "aud")
    }
}

impl<K: SharedSecret> Verifier<K> {
    /// Add the legacy shared-secret entry (HS256, matches tokens with no key id). Only one is allowed.
    /// Remove it once the longest token lifetime has passed after switching signers. Not available for
    /// attestations.
    pub fn with_hs256(self, secret: &[u8]) -> Result<Self, Error> {
        self.with(None, Algorithm::HS256, DecodingKey::from_secret(secret))
    }
}

impl<K: Kind> Verify<K> for Verifier<K> {
    fn verify<C: DeserializeOwned>(&self, token: &str) -> Option<C> {
        serde_json::from_value(Value::Object(self.claims(token)?)).ok()
    }
}

impl Verifier<User> {
    /// Verify a user token.
    pub fn verify_user<E: DeserializeOwned>(&self, token: &str) -> Result<Claims<E>, Error> {
        self.verify(token).ok_or(Error::TokenInvalid)
    }
}

impl Verifier<Service> {
    /// Verify a service token: signature, expiry, key-bound `sub` and `role == "service"`.
    pub fn verify_service(&self, token: &str) -> Result<ServiceClaims, Error> {
        let claims: ServiceClaims = self.verify(token).ok_or(Error::ServiceTokenInvalid)?;
        if claims.role == SERVICE_ROLE { Ok(claims) } else { Err(Error::NotServiceToken) }
    }
}

impl Verifier<Forwarded> {
    /// Verify an assertion: type, signature, expiry and audience.
    pub fn verify_assertion<E: DeserializeOwned>(&self, token: &str) -> Result<Assertion<E>, Error> {
        self.verify(token).ok_or(Error::AssertionInvalid)
    }
}

impl Verifier<Attested> {
    /// Verify an attestation: type, signature, expiry, audience, `iss` equal to the key id, a well-formed `jti`
    /// and a lifetime within the limit. Use [`consume_attestation`](crate::consume_attestation) to also accept it once.
    pub fn verify_attestation<E: DeserializeOwned>(&self, token: &str) -> Result<Attestation<E>, Error> {
        self.verify(token).ok_or(Error::AttestationInvalid)
    }

    /// Accept attestations that live at most `ttl`. Can only lower the library ceiling
    /// ([`MAX_ATTESTATION_TTL`](crate::MAX_ATTESTATION_TTL)); a longer value is shortened to it.
    #[must_use]
    pub fn max_ttl(mut self, ttl: Duration) -> Self {
        self.max_ttl = Some(ttl.as_secs().min(Attested::MAX_TTL_SECS.unwrap_or(0)));
        self
    }
}
