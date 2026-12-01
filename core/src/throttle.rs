//! Soft rate limits per IP, per account and globally.
//!
//! Over a limit, a caller is told to wait (`Retry-After`) and is admitted again when the window ends. Nothing
//! locks an account permanently, so an attacker who knows an identifier cannot lock its owner out for good.
//! Only failed proofs count against an account, and unknown identifiers are counted exactly like known ones,
//! so the limits reveal nothing about which accounts exist.

use std::{net::IpAddr, time::Duration};

use crate::{AttemptStore, Error};

/// At most `max` events per `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Events allowed within the window.
    pub max: u32,
    /// Length of the window.
    pub window: Duration,
}

/// The limits to apply; `None` switches a limit off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// Requests per client IP (IPv6 addresses are grouped by their /64).
    pub per_ip: Option<Limit>,
    /// Requests over all clients.
    pub global: Option<Limit>,
    /// Failed proofs per account (identifier).
    pub per_account: Option<Limit>,
}

/// The outcome of a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Go ahead.
    Allowed,
    /// Over a limit: wait this long.
    Limited {
        /// Time until the limit that was hit resets (the longest if several were).
        retry_after: Duration,
    },
}

impl Decision {
    /// `Ok(())` if allowed, otherwise [`Error::RateLimited`] with the wait rounded up to whole seconds.
    pub fn into_result(self) -> Result<(), Error> {
        match self {
            Self::Allowed => Ok(()),
            Self::Limited { retry_after } => Err(Error::RateLimited {
                retry_after_secs: (retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0)).max(1),
            }),
        }
    }
}

/// How many trusted proxies sit between the internet and the service. With none, the connecting socket's address
/// is the client. With `n`, the client is the `n`-th entry from the right of `X-Forwarded-For` (each trusted proxy
/// appends the address it received the request from, so entries further left are client-supplied and not trusted).
///
/// Set this to the true number of hops and make sure the service is reachable only through them: otherwise a client
/// can forge the header. The default trusts no header at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    hops: usize,
}

impl TrustedProxies {
    /// No proxy: use the socket address.
    #[must_use]
    pub const fn none() -> Self {
        Self { hops: 0 }
    }

    /// `hops` trusted proxies in front of the service.
    #[must_use]
    pub const fn hops(hops: usize) -> Self {
        Self { hops }
    }

    /// The client's address, given the connecting peer and the `X-Forwarded-For` header, if any. Falls back to the
    /// peer when the header is missing, has too few entries or does not parse.
    #[must_use]
    pub fn client_ip(&self, peer: IpAddr, forwarded_for: Option<&str>) -> IpAddr {
        let Some(nth) = self.hops.checked_sub(1) else { return peer };
        forwarded_for
            .and_then(|header| header.rsplit(',').nth(nth))
            .and_then(|entry| entry.trim().parse().ok())
            .unwrap_or(peer)
    }
}

/// Applies [`Limits`] over an [`AttemptStore`]. Keys are `ip:<addr>`, `global` and `acct:<account>`; if the store
/// is shared with other counters, those names must not collide with theirs. Checks and increments are not atomic
/// across processes: with several replicas the limits are approximate unless the store makes `fail` atomic.
#[derive(Debug)]
pub struct Throttle<A> {
    attempts: A,
    limits: Limits,
    proxies: TrustedProxies,
}

impl<A: AttemptStore> Throttle<A> {
    /// A throttle over `attempts`.
    pub fn new(attempts: A, limits: Limits, proxies: TrustedProxies) -> Self {
        Self { attempts, limits, proxies }
    }

    /// The proxy configuration used to find the client address.
    #[must_use]
    pub fn proxies(&self) -> TrustedProxies {
        self.proxies
    }

    /// Count one request from `ip` against the per-IP and global limits. A request that is refused is not counted,
    /// so being refused does not extend the wait.
    pub async fn admit(&self, ip: IpAddr) -> Result<Decision, Error> {
        let buckets = [(self.limits.per_ip, ip_key(ip)), (self.limits.global, "global".to_owned())];
        let mut wait = None;
        for (limit, key) in buckets.iter().filter_map(|(limit, key)| limit.map(|limit| (limit, key))) {
            if self.attempts.count(key).await? >= limit.max {
                wait = wait.max(Some(self.attempts.retry_after(key).await?.unwrap_or(limit.window)));
            }
        }
        if let Some(retry_after) = wait {
            return Ok(Decision::Limited { retry_after });
        }
        for (limit, key) in buckets.iter().filter_map(|(limit, key)| limit.map(|limit| (limit, key))) {
            self.attempts.fail(key, limit.window).await?;
        }
        Ok(Decision::Allowed)
    }

    /// Whether `account` is currently over its failure limit. Counts nothing.
    pub async fn check_account(&self, account: &str) -> Result<Decision, Error> {
        let Some(limit) = self.limits.per_account else { return Ok(Decision::Allowed) };
        let key = account_key(account);
        if self.attempts.count(&key).await? < limit.max {
            return Ok(Decision::Allowed);
        }
        Ok(Decision::Limited { retry_after: self.attempts.retry_after(&key).await?.unwrap_or(limit.window) })
    }

    /// Record a failed proof for `account`.
    pub async fn record_failure(&self, account: &str) -> Result<(), Error> {
        match self.limits.per_account {
            Some(limit) => self.attempts.fail(&account_key(account), limit.window).await,
            None => Ok(()),
        }
    }

    /// Forget the failures of `account` after a successful proof.
    pub async fn record_success(&self, account: &str) -> Result<(), Error> {
        self.attempts.clear(&account_key(account)).await
    }
}

fn account_key(account: &str) -> String {
    format!("acct:{account}")
}

/// IPv4 addresses as they are; IPv6 addresses by their /64, since one subscriber controls a whole /64.
fn ip_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("ip:{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
    }
}
