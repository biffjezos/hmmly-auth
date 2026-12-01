//! Who may do what: application binding, policies and the authentication pipeline.

use std::future::Future;

use serde::{Serialize, de::DeserializeOwned};

use crate::{Claims, Error, User, Verify};

/// Looks up the current token version of an account, for revocation.
pub trait TokenVersionStore: Send + Sync {
    /// The stored version, or `None` if the account no longer exists.
    fn token_version(&self, account: &str) -> impl Future<Output = Result<Option<u32>, Error>> + Send;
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

/// Verify a user token, apply the policy, then check revocation against the store.
/// A missing account counts as revoked.
pub async fn authenticate<A: App, P: Policy<A>>(
    keys: &impl Verify<User>,
    versions: &A::Versions,
    token: &str,
) -> Result<Claims<A::Ext>, Error> {
    let claims: Claims<A::Ext> = keys.verify(token).ok_or(Error::TokenInvalid)?;
    authorize::<A, P>(&claims)?;
    if P::revocable(&claims) {
        let current = versions.token_version(&claims.sub).await?;
        if current != Some(claims.tv.unwrap_or(0)) {
            return Err(Error::TokenRevoked);
        }
    }
    Ok(claims)
}
