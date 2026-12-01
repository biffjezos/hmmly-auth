//! Soft rate limits, client address handling and the in-memory counters.

use std::{net::IpAddr, sync::Arc, thread::sleep, time::Duration};

use hmmly_auth_core::{AttemptStore, Decision, Error, Limit, Limits, MemoryAttempts, Throttle, TrustedProxies};

const LONG: Duration = Duration::from_secs(60);
const SHORT: Duration = Duration::from_millis(60);
const PAST_SHORT: Duration = Duration::from_millis(120);

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn throttle(limits: Limits) -> Throttle<MemoryAttempts> {
    Throttle::new(MemoryAttempts::default(), limits, TrustedProxies::none())
}

fn limit(max: u32, window: Duration) -> Limit {
    Limit { max, window }
}

fn limited(decision: Decision) -> Duration {
    match decision {
        Decision::Limited { retry_after } => retry_after,
        Decision::Allowed => panic!("expected the request to be limited"),
    }
}

#[tokio::test]
async fn per_ip_limits_are_independent_per_address_and_recover() {
    let t = throttle(Limits { per_ip: Some(limit(2, SHORT)), ..Limits::default() });
    assert_eq!(t.admit(ip("203.0.113.1")).await.unwrap(), Decision::Allowed);
    assert_eq!(t.admit(ip("203.0.113.1")).await.unwrap(), Decision::Allowed);
    let wait = limited(t.admit(ip("203.0.113.1")).await.unwrap());
    assert!(wait > Duration::ZERO && wait <= SHORT, "retry-after is the rest of the window, got {wait:?}");
    assert_eq!(t.admit(ip("203.0.113.2")).await.unwrap(), Decision::Allowed, "another address is unaffected");

    sleep(PAST_SHORT);
    assert_eq!(t.admit(ip("203.0.113.1")).await.unwrap(), Decision::Allowed, "the window ended: no permanent block");
}

/// A store the test can still look into after handing it to the throttle.
struct Shared(Arc<MemoryAttempts>);

impl AttemptStore for Shared {
    async fn count(&self, key: &str) -> Result<u32, Error> {
        self.0.count(key).await
    }
    async fn fail(&self, key: &str, window: Duration) -> Result<(), Error> {
        self.0.fail(key, window).await
    }
    async fn clear(&self, key: &str) -> Result<(), Error> {
        self.0.clear(key).await
    }
}

#[tokio::test]
async fn a_refused_request_is_not_counted_so_it_does_not_extend_the_wait() {
    let store = Arc::new(MemoryAttempts::default());
    let limits = Limits { per_ip: Some(limit(1, LONG)), global: Some(limit(100, LONG)), ..Limits::default() };
    let t = Throttle::new(Shared(store.clone()), limits, TrustedProxies::none());
    assert_eq!(t.admit(ip("198.51.100.7")).await.unwrap(), Decision::Allowed);
    for _ in 0..5 {
        limited(t.admit(ip("198.51.100.7")).await.unwrap());
    }
    assert_eq!(store.count("ip:198.51.100.7").await.unwrap(), 1, "only the admitted request counted");
    assert_eq!(store.count("global").await.unwrap(), 1, "refused requests do not use up the global limit either");
}

#[tokio::test]
async fn ipv6_addresses_share_their_slash_64() {
    let t = throttle(Limits { per_ip: Some(limit(2, LONG)), ..Limits::default() });
    assert_eq!(t.admit(ip("2001:db8:1:2::1")).await.unwrap(), Decision::Allowed);
    assert_eq!(t.admit(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd")).await.unwrap(), Decision::Allowed);
    limited(t.admit(ip("2001:db8:1:2:1::9")).await.unwrap());
    assert_eq!(t.admit(ip("2001:db8:1:3::1")).await.unwrap(), Decision::Allowed, "a different /64");
}

#[tokio::test]
async fn the_global_limit_counts_every_client() {
    let t = throttle(Limits { global: Some(limit(3, LONG)), ..Limits::default() });
    for n in 1..=3 {
        assert_eq!(t.admit(ip(&format!("203.0.113.{n}"))).await.unwrap(), Decision::Allowed);
    }
    limited(t.admit(ip("203.0.113.99")).await.unwrap());
}

#[tokio::test]
async fn the_longest_wait_is_reported_when_several_limits_are_hit() {
    let t = throttle(Limits { per_ip: Some(limit(1, SHORT)), global: Some(limit(1, LONG)), ..Limits::default() });
    t.admit(ip("203.0.113.1")).await.unwrap();
    let wait = limited(t.admit(ip("203.0.113.1")).await.unwrap());
    assert!(wait > SHORT, "the global limit resets later than the per-IP one, got {wait:?}");
}

#[tokio::test]
async fn account_failures_limit_softly_and_success_clears_them() {
    let t = throttle(Limits { per_account: Some(limit(3, SHORT)), ..Limits::default() });
    for _ in 0..3 {
        assert_eq!(t.check_account("some-identifier").await.unwrap(), Decision::Allowed);
        t.record_failure("some-identifier").await.unwrap();
    }
    limited(t.check_account("some-identifier").await.unwrap());
    assert_eq!(t.check_account("someone-else").await.unwrap(), Decision::Allowed, "other accounts are unaffected");

    sleep(PAST_SHORT);
    assert_eq!(t.check_account("some-identifier").await.unwrap(), Decision::Allowed, "no permanent lockout");

    for _ in 0..3 {
        t.record_failure("some-identifier").await.unwrap();
    }
    limited(t.check_account("some-identifier").await.unwrap());
    t.record_success("some-identifier").await.unwrap();
    assert_eq!(t.check_account("some-identifier").await.unwrap(), Decision::Allowed, "a success clears the count");
}

#[tokio::test]
async fn an_unconfigured_limit_never_limits_and_counts_nothing() {
    let t = throttle(Limits::default());
    for _ in 0..50 {
        assert_eq!(t.admit(ip("203.0.113.1")).await.unwrap(), Decision::Allowed);
        t.record_failure("x").await.unwrap();
    }
    assert_eq!(t.check_account("x").await.unwrap(), Decision::Allowed);
}

#[test]
fn trusted_proxy_handling_never_believes_client_supplied_entries() {
    let peer = ip("10.0.0.5");
    let header = Some("6.6.6.6, 203.0.113.9, 10.0.0.7");

    // No trusted proxy: the header is ignored entirely, whatever it says.
    assert_eq!(TrustedProxies::none().client_ip(peer, header), peer);
    // One trusted proxy appends the address it saw: the client is the LAST entry; "6.6.6.6" is forged.
    assert_eq!(TrustedProxies::hops(1).client_ip(peer, header), ip("10.0.0.7"));
    assert_eq!(TrustedProxies::hops(2).client_ip(peer, header), ip("203.0.113.9"));
    assert_eq!(TrustedProxies::hops(3).client_ip(peer, header), ip("6.6.6.6"));
    // Fewer entries than hops, no header, or garbage: fall back to the peer.
    assert_eq!(TrustedProxies::hops(4).client_ip(peer, header), peer);
    assert_eq!(TrustedProxies::hops(1).client_ip(peer, None), peer);
    assert_eq!(TrustedProxies::hops(1).client_ip(peer, Some("not-an-ip")), peer);
    assert_eq!(TrustedProxies::hops(1).client_ip(peer, Some("")), peer);
    // IPv6 entries and surrounding spaces.
    assert_eq!(TrustedProxies::hops(1).client_ip(peer, Some("1.1.1.1,  2001:db8::7 ")), ip("2001:db8::7"));
}

#[test]
fn a_decision_becomes_a_rate_limited_error_with_whole_seconds() {
    assert_eq!(Decision::Allowed.into_result(), Ok(()));
    let error = Decision::Limited { retry_after: Duration::from_millis(1200) }.into_result().unwrap_err();
    assert_eq!(error, Error::RateLimited { retry_after_secs: 2 });
    assert_eq!((error.code(), error.status()), ("RATE_LIMITED", 429));
    let tiny = Decision::Limited { retry_after: Duration::ZERO }.into_result().unwrap_err();
    assert_eq!(tiny, Error::RateLimited { retry_after_secs: 1 }, "never zero");
}

#[tokio::test]
async fn memory_attempts_cap_their_size_but_keep_counting_known_keys() {
    let store = MemoryAttempts::new(2);
    store.fail("a", LONG).await.unwrap();
    store.fail("b", LONG).await.unwrap();
    assert!(store.fail("c", LONG).await.is_err(), "a new key at the cap is refused");
    store.fail("a", LONG).await.unwrap();
    assert_eq!(store.count("a").await.unwrap(), 2, "an existing key still counts");
    assert!(store.retry_after("a").await.unwrap().is_some_and(|d| d <= LONG));
    assert_eq!(store.retry_after("missing").await.unwrap(), None);
}
