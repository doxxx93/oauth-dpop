use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use super::BoxError;

/// A proof to record in a [`ReplayStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplayEntry {
    /// SHA-256 of the proof's normalized `htu` and its `jti`. RFC 9449
    /// section 11.1: a server stores "the jti value of each DPoP proof" in
    /// "the context of the target URI", and may "store only a hash
    /// thereof".
    pub key: [u8; 32],
    /// When the proof stops being accepted, so the entry can be dropped:
    /// its `iat` plus the verifier's maximum age.
    pub expires_at: SystemTime,
    /// The verifier's current time.
    pub now: SystemTime,
}

impl ReplayEntry {
    pub(super) fn new(htu: &str, jti: &str, expires_at: SystemTime, now: SystemTime) -> Self {
        let mut hash = Sha256::new();
        // The length first, so (htu, jti) pairs cannot run into each other.
        hash.update((htu.len() as u64).to_be_bytes());
        hash.update(htu.as_bytes());
        hash.update(jti.as_bytes());
        Self {
            key: hash.finalize().into(),
            expires_at,
            now,
        }
    }
}

/// Remembers the proofs a [`Verifier`](super::Verifier) has accepted, so
/// that each is accepted only once (RFC 9449 section 11.1).
///
/// The verifier calls [`ReplayStore::insert`] after every other check has
/// passed, so the store only fills with valid proofs. A store shared by
/// several servers (Redis `SET key 1 NX PXAT expires_at`, say) gives the
/// same protection behind a load balancer; [`MemoryReplayStore`] serves a
/// single process.
///
/// Implement it with an `async fn`. For a store chosen at run time, use
/// `Arc<dyn DynReplayStore>`, which implements this trait.
///
/// ```
/// use oauth_dpop::verifier::{BoxError, ReplayEntry, ReplayStore};
///
/// struct Redis;
///
/// impl ReplayStore for Redis {
///     async fn insert(&self, entry: ReplayEntry) -> Result<bool, BoxError> {
///         // SET <entry.key> 1 NX PXAT <entry.expires_at>
///         Ok(true)
///     }
/// }
/// ```
pub trait ReplayStore: Send + Sync {
    /// Records `entry` until `entry.expires_at`, unless an entry with the
    /// same key is already recorded and has not expired. Returns `true`
    /// when the entry was recorded now, `false` when it was already there
    /// (a replay).
    ///
    /// A store that cannot take more entries should return an error rather
    /// than drop live ones: anyone can sign valid proofs with throwaway
    /// keys, so a store that evicts can be flushed.
    fn insert(&self, entry: ReplayEntry) -> impl Future<Output = Result<bool, BoxError>> + Send;
}

mod sealed {
    pub trait Sealed {}
}

impl<T: ReplayStore> sealed::Sealed for T {}

/// The dyn-compatible form of [`ReplayStore`], implemented for every
/// `ReplayStore`. `Arc<dyn DynReplayStore>` and `Box<dyn DynReplayStore>`
/// are replay stores.
///
/// It is sealed: implement [`ReplayStore`] instead.
pub trait DynReplayStore: sealed::Sealed + Send + Sync {
    /// [`ReplayStore::insert`], with the future boxed.
    fn insert_boxed(
        &self,
        entry: ReplayEntry,
    ) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send + '_>>;
}

impl<T: ReplayStore> DynReplayStore for T {
    fn insert_boxed(
        &self,
        entry: ReplayEntry,
    ) -> Pin<Box<dyn Future<Output = Result<bool, BoxError>> + Send + '_>> {
        Box::pin(self.insert(entry))
    }
}

impl ReplayStore for dyn DynReplayStore + '_ {
    fn insert(&self, entry: ReplayEntry) -> impl Future<Output = Result<bool, BoxError>> + Send {
        self.insert_boxed(entry)
    }
}

impl<T: ReplayStore + ?Sized> ReplayStore for Arc<T> {
    fn insert(&self, entry: ReplayEntry) -> impl Future<Output = Result<bool, BoxError>> + Send {
        (**self).insert(entry)
    }
}

impl<T: ReplayStore + ?Sized> ReplayStore for Box<T> {
    fn insert(&self, entry: ReplayEntry) -> impl Future<Output = Result<bool, BoxError>> + Send {
        (**self).insert(entry)
    }
}

/// A [`ReplayStore`] in memory, for one process.
///
/// It holds at most a fixed number of entries (100,000 by default, a few
/// megabytes) and refuses new proofs when full instead of forgetting live
/// ones. Expired entries are dropped as new ones come in. An entry lives
/// until the proof's `iat` plus the verifier's maximum age and a second,
/// and `iat` may be ahead by the leeway: at most 71 seconds with the
/// defaults, so the default capacity takes a sustained 1,400 proofs a
/// second.
///
/// The same rate from anyone keeps it full. Record only proofs that came
/// with valid credentials: a protected resource checks the access token
/// first (check 12 then ties the proof to the token's key), and a token
/// endpoint should use [`Verifier::check`](super::Verifier::check), validate
/// the client and the grant, then [`Verifier::record`](super::Verifier::record).
///
/// Servers behind a load balancer need a shared store instead: a proof
/// replayed to another instance would not be found here.
pub struct MemoryReplayStore {
    capacity: usize,
    entries: Mutex<Entries>,
}

#[derive(Default)]
struct Entries {
    expiry_of: HashMap<[u8; 32], SystemTime>,
    /// The same entries, soonest expiry first. An entry recorded again
    /// after expiring leaves its old line here, which is skipped.
    by_expiry: BinaryHeap<Reverse<(SystemTime, [u8; 32])>>,
}

impl MemoryReplayStore {
    /// The default capacity.
    pub const DEFAULT_CAPACITY: usize = 100_000;

    /// A store with the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }

    /// A store that holds at most `capacity` entries.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::default(),
        }
    }

    /// The number of entries, expired ones that were not dropped yet
    /// included.
    pub fn len(&self) -> usize {
        self.lock().expiry_of.len()
    }

    /// Whether the store holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryReplayStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryReplayStore")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

impl ReplayStore for MemoryReplayStore {
    async fn insert(&self, entry: ReplayEntry) -> Result<bool, BoxError> {
        let mut entries = self.lock();
        let Entries {
            expiry_of,
            by_expiry,
        } = &mut *entries;
        while let Some(Reverse((expires_at, key))) = by_expiry.peek().copied() {
            if expires_at > entry.now {
                break;
            }
            by_expiry.pop();
            if expiry_of.get(&key) == Some(&expires_at) {
                expiry_of.remove(&key);
            }
        }
        if expiry_of.contains_key(&entry.key) {
            return Ok(false);
        }
        if expiry_of.len() >= self.capacity {
            return Err(Box::new(StoreFull));
        }
        expiry_of.insert(entry.key, entry.expires_at);
        by_expiry.push(Reverse((entry.expires_at, entry.key)));
        Ok(true)
    }
}

/// [`MemoryReplayStore`] is full.
#[derive(Debug)]
struct StoreFull;

impl fmt::Display for StoreFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the DPoP replay store is full")
    }
}

impl std::error::Error for StoreFull {}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn entry(jti: &str, expires_at: u64, now: u64) -> ReplayEntry {
        ReplayEntry::new("https://rs.example/a", jti, at(expires_at), at(now))
    }

    fn insert(store: &impl ReplayStore, entry: ReplayEntry) -> Result<bool, BoxError> {
        futures_lite_block_on(store.insert(entry))
    }

    /// Polls a future that never waits, as the memory store's.
    fn futures_lite_block_on<F: Future>(future: F) -> F::Output {
        use std::task::{Context, Poll, Waker};
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the memory store does not wait"),
        }
    }

    #[test]
    fn key_covers_htu_and_jti() {
        let a = ReplayEntry::new("https://rs.example/a", "j", at(1), at(0));
        assert_eq!(
            a.key,
            ReplayEntry::new("https://rs.example/a", "j", at(9), at(5)).key
        );
        assert_ne!(
            a.key,
            ReplayEntry::new("https://rs.example/b", "j", at(1), at(0)).key
        );
        assert_ne!(
            a.key,
            ReplayEntry::new("https://rs.example/a", "k", at(1), at(0)).key
        );
        // Without the length prefix these two would hash the same bytes.
        assert_ne!(
            ReplayEntry::new("https://rs.example/ab", "c", at(1), at(0)).key,
            ReplayEntry::new("https://rs.example/a", "bc", at(1), at(0)).key
        );
    }

    #[test]
    fn second_insert_is_a_replay_until_expiry() {
        // RFC 9449 section 11.1.
        let store = MemoryReplayStore::new();
        assert!(insert(&store, entry("j", 100, 10)).unwrap());
        assert!(!insert(&store, entry("j", 100, 99)).unwrap());
        // Expired at 100: dropped, so the jti is new again.
        assert!(insert(&store, entry("j", 200, 100)).unwrap());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn full_store_refuses_instead_of_evicting() {
        let store = MemoryReplayStore::with_capacity(2);
        assert!(insert(&store, entry("a", 100, 0)).unwrap());
        assert!(insert(&store, entry("b", 100, 0)).unwrap());
        assert!(insert(&store, entry("c", 100, 0)).is_err());
        // The live entries are still there.
        assert!(!insert(&store, entry("a", 100, 0)).unwrap());
        // Once they expire there is room again.
        assert!(insert(&store, entry("c", 300, 100)).unwrap());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn stale_heap_lines_do_not_remove_live_entries() {
        let store = MemoryReplayStore::new();
        assert!(insert(&store, entry("j", 10, 0)).unwrap());
        // Re-recorded after expiring, with a later expiry; the old line
        // (10) is still in the heap.
        assert!(insert(&store, entry("j", 50, 10)).unwrap());
        assert!(insert(&store, entry("k", 60, 20)).unwrap());
        assert!(!insert(&store, entry("j", 50, 30)).unwrap());
    }

    #[test]
    fn dyn_and_shared_stores_work() {
        let shared = Arc::new(MemoryReplayStore::new());
        let dynamic: Arc<dyn DynReplayStore> = shared.clone();
        assert!(insert(&dynamic, entry("j", 100, 0)).unwrap());
        assert!(!insert(&shared, entry("j", 100, 0)).unwrap());
        let boxed: Box<dyn DynReplayStore> = Box::new(MemoryReplayStore::new());
        assert!(insert(&boxed, entry("j", 100, 0)).unwrap());
    }
}
