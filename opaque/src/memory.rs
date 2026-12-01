//! In-memory stores. Correct for a single process; use a shared backend for several replicas.

use std::{
    collections::HashMap,
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use hmmly_auth_core::Error;

use crate::{AttemptStore, SessionStore};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One-time session state with expiry and a size cap, so unauthenticated starts cannot grow memory without bound.
#[derive(Debug)]
pub struct MemorySessions {
    entries: Mutex<HashMap<String, (Vec<u8>, Instant)>>,
    capacity: usize,
}

impl MemorySessions {
    /// A store holding at most `capacity` live sessions.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self { entries: Mutex::default(), capacity }
    }
}

impl Default for MemorySessions {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl SessionStore for MemorySessions {
    async fn put(&self, key: &str, value: Vec<u8>, ttl: Duration) -> Result<(), Error> {
        let now = Instant::now();
        let mut entries = lock(&self.entries);
        entries.retain(|_, (_, expires)| *expires > now);
        if entries.len() >= self.capacity {
            return Err(Error::internal("session store is full"));
        }
        entries.insert(key.to_owned(), (value, now + ttl));
        Ok(())
    }

    async fn take(&self, key: &str) -> Result<Option<Vec<u8>>, Error> {
        let taken = lock(&self.entries).remove(key);
        Ok(taken.filter(|(_, expires)| *expires > Instant::now()).map(|(value, _)| value))
    }
}

/// Failure counters with a window per key.
#[derive(Debug, Default)]
pub struct MemoryAttempts(Mutex<HashMap<String, (u32, Instant)>>);

impl AttemptStore for MemoryAttempts {
    async fn count(&self, key: &str) -> Result<u32, Error> {
        let now = Instant::now();
        Ok(lock(&self.0).get(key).filter(|(_, ends)| *ends > now).map_or(0, |(n, _)| *n))
    }

    async fn fail(&self, key: &str, window: Duration) -> Result<(), Error> {
        let now = Instant::now();
        let mut counters = lock(&self.0);
        counters.retain(|_, (_, ends)| *ends > now);
        counters.entry(key.to_owned()).or_insert((0, now + window)).0 += 1;
        Ok(())
    }

    async fn clear(&self, key: &str) -> Result<(), Error> {
        lock(&self.0).remove(key);
        Ok(())
    }
}
