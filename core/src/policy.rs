//! Who may do what: application binding, policies and the authentication pipeline.

use std::future::Future;

use serde::{Serialize, de::DeserializeOwned};

use crate::{Attestation, Attested, Claims, Error, User, Verifier, Verify};

/// The stored state of one session, the token's `jti`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenStatus {
    /// Usable.
    Active,
    /// Valid, but the password must be proven again before the session may be used for anything that needs it.
    Locked,
    /// Revoked (logout of this one session).
    Revoked,
}

/// Looks up what revokes or locks a token: the account's token version and, for tokens that carry a `jti`, the
/// state of that one session.
pub trait TokenVersionStore: Send + Sync {
    /// The stored version, or `None` if the account no longer exists.
    fn token_version(&self, account: &str) -> impl Future<Output = Result<Option<u32>, Error>> + Send;

    /// The state of the session with this `jti`: one lookup per request answers both "revoked?" and "locked?".
    /// Called for every token that carries a `jti`, after the version check; tokens without one never cause a call.
    /// Writing the state (logout, lock, unlock) is the application's own store operation. The default refuses: a
    /// store that does not implement it must not be handed tokens with a `jti`, so a missing implementation fails
    /// closed.
    fn token_status(&self, _jti: &str) -> impl Future<Output = Result<TokenStatus, Error>> + Send {
        async { Err(Error::internal("tokens carry a jti but the store does not implement token_status")) }
    }
}

/// Remembers which attestations were already used, so each is accepted once.
pub trait UsedTokens: Send + Sync {
    /// Record `jti` and say whether this is its first use: `true` for the first call, `false` for any later one.
    /// It must be ONE atomic insert-if-absent (a unique index, `SET NX`): a read followed by a write lets two
    /// parallel requests both pass. Keep the id until `expires_at` (seconds since the epoch) plus a minute.
    fn first_use(&self, jti: &str, expires_at: u64) -> impl Future<Output = Result<bool, Error>> + Send;
}

/// Binds an application's claim extension and revocation store to the library.
pub trait App: 'static {
    /// Application-defined claims, flattened into the token.
    type Ext: Serialize + DeserializeOwned + Send;
    /// Where token versions are looked up.
    type Versions: TokenVersionStore;
}

/// A policy refusal; carries a stable code the application can map to a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Denied(pub &'static str);

/// A rule over verified claims. Implement it on a zero-sized type per rule (admin, registered, ...).
pub trait Policy<A: App> {
    /// Allow the caller or refuse with a code.
    fn check(claims: &Claims<A::Ext>) -> Result<(), Denied>;

    /// Whether the token version must match the store. Defaults to true (fail closed).
    #[must_use]
    fn revocable(_claims: &Claims<A::Ext>) -> bool {
        true
    }
}

/// A verified user token and the state of its session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session<E> {
    /// The verified claims.
    pub claims: Claims<E>,
    locked: bool,
}

impl<E> Session<E> {
    /// Whether the session is locked.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    /// The claims if the session is not locked, else [`Error::SessionLocked`]: how every ordinary route treats a
    /// locked session.
    pub fn unlocked(self) -> Result<Claims<E>, Error> {
        if self.locked { Err(Error::SessionLocked) } else { Ok(self.claims) }
    }
}

/// Allows every valid token; revocable only if the token carries a version.
#[derive(Debug, Clone, Copy)]
pub struct Any;

impl<A: App> Policy<A> for Any {
    fn check(_: &Claims<A::Ext>) -> Result<(), Denied> {
        Ok(())
    }

    fn revocable(claims: &Claims<A::Ext>) -> bool {
        claims.tv.is_some()
    }
}

/// Apply policy `P` to claims that are already verified. Errors carry the policy's code.
pub fn authorize<A: App, P: Policy<A>>(claims: &Claims<A::Ext>) -> Result<(), Error> {
    P::check(claims).map_err(|Denied(code)| Error::Denied(code))
}

/// Verify a user token, apply the policy, then check the store: the token version (a missing account counts as
/// revoked) and, if the token has a `jti`, the state of that session: revoked and locked sessions are refused
/// (`TOKEN_REVOKED`, `SESSION_LOCKED`). Use [`authenticate_session`] for a route a locked session needs.
pub async fn authenticate<A: App, P: Policy<A>>(
    keys: &impl Verify<User>,
    versions: &A::Versions,
    token: &str,
) -> Result<Claims<A::Ext>, Error> {
    authenticate_session::<A, P>(keys, versions, token).await?.unlocked()
}

/// Like [`authenticate`], but a locked session is returned as a [`Session`] with `is_locked()` true instead of being
/// refused. Revoked sessions are still refused. For the routes a locked session needs: re-authenticating, logging
/// out, reporting its state.
pub async fn authenticate_session<A: App, P: Policy<A>>(
    keys: &impl Verify<User>,
    versions: &A::Versions,
    token: &str,
) -> Result<Session<A::Ext>, Error> {
    let claims: Claims<A::Ext> = keys.verify(token).ok_or(Error::TokenInvalid)?;
    authorize::<A, P>(&claims)?;
    if P::revocable(&claims) {
        let current = versions.token_version(&claims.sub).await?;
        if current != Some(claims.tv.unwrap_or(0)) {
            return Err(Error::TokenRevoked);
        }
    }
    let status = match &claims.jti {
        Some(jti) => versions.token_status(jti).await?,
        None => TokenStatus::Active,
    };
    match status {
        TokenStatus::Active => Ok(Session { claims, locked: false }),
        TokenStatus::Locked => Ok(Session { claims, locked: true }),
        TokenStatus::Revoked => Err(Error::TokenRevoked),
    }
}

/// Verify an attestation and accept it once: the `jti` is recorded in `used`. A second use is
/// [`Error::AttestationUsed`]; a store failure is an error (never accepted). The proof is burned even if the
/// caller's own later steps fail.
pub async fn consume_attestation<E: serde::de::DeserializeOwned>(
    verifier: &Verifier<Attested>,
    used: &impl UsedTokens,
    token: &str,
) -> Result<Attestation<E>, Error> {
    let attestation: Attestation<E> = verifier.verify_attestation(token)?;
    if used.first_use(&attestation.jti, attestation.exp).await? { Ok(attestation) } else { Err(Error::AttestationUsed) }
}
