//! In-memory session store. Correct for a single process; use a shared backend for several replicas.
//! (The in-memory attempt counters, `MemoryAttempts`, live in `hmmly-auth-core`.)

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use hmmly_auth_core::{Error, lock};

use crate::SessionStore;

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
