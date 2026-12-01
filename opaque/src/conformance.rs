//! Checks every store implementation must pass. Call them from your own tests:
//! `hmmly_auth_opaque::conformance::sessions(&my_store).await`.
//!
//! The expiry checks sleep for a few tens of milliseconds on the calling thread.

use std::{thread::sleep, time::Duration};

use crate::{AttemptStore, SessionStore};

const SHORT: Duration = Duration::from_millis(40);
const PAST_SHORT: Duration = Duration::from_millis(90);
const LONG: Duration = Duration::from_secs(60);

/// A [`SessionStore`] returns a value exactly once, keeps keys apart and honours the ttl.
///
/// # Panics
/// If the store misbehaves.
pub async fn sessions(store: &impl SessionStore) {
    store.put("a", b"one".to_vec(), LONG).await.unwrap();
    store.put("b", b"two".to_vec(), LONG).await.unwrap();
    assert_eq!(store.take("a").await.unwrap().as_deref(), Some(&b"one"[..]), "put then take");
    assert_eq!(store.take("a").await.unwrap(), None, "a value is returned once");
    assert_eq!(store.take("missing").await.unwrap(), None, "unknown key");
    assert_eq!(store.take("b").await.unwrap().as_deref(), Some(&b"two"[..]), "keys are independent");

    store.put("short", b"x".to_vec(), SHORT).await.unwrap();
    sleep(PAST_SHORT);
    assert_eq!(store.take("short").await.unwrap(), None, "expired values are gone");
}

/// An [`AttemptStore`] counts failures per key within a window and forgets them on `clear`.
///
/// # Panics
/// If the store misbehaves.
pub async fn attempts(store: &impl AttemptStore) {
    assert_eq!(store.count("k").await.unwrap(), 0, "unknown key counts zero");
    store.fail("k", LONG).await.unwrap();
    store.fail("k", LONG).await.unwrap();
    assert_eq!(store.count("k").await.unwrap(), 2, "failures accumulate");
    assert_eq!(store.count("other").await.unwrap(), 0, "keys are independent");
    store.clear("k").await.unwrap();
    assert_eq!(store.count("k").await.unwrap(), 0, "clear forgets");

    store.fail("w", SHORT).await.unwrap();
    sleep(PAST_SHORT);
    assert_eq!(store.count("w").await.unwrap(), 0, "the window expires");
    store.fail("w", LONG).await.unwrap();
    assert_eq!(store.count("w").await.unwrap(), 1, "a new window starts after expiry");
}
