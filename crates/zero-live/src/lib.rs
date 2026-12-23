//! Warm per-`(tenant, entity)` live editing sessions, with a per-key patch
//! broadcast channel — the shared plumbing behind interactive, collaborative
//! editing in the 0 suite.
//!
//! Stateless editing rebuilds a fresh engine session from the stored bytes on
//! every request: correct, but O(document) per call, and caret / selection reset
//! each time. [`LiveStore`] keeps one warm engine context alive per
//! `(tenant, entity)` so reads are O(viewport) off an already-parsed session and
//! multi-step edits compound across requests. [`LiveChannels`] is the companion
//! fan-out: a write publishes a patch on the entity's channel and every watcher
//! (an SSE/WebSocket subscriber) receives it, so edits made on this node reach
//! the other clients editing the same entity.
//!
//! word0 and grid0 each grew a near-identical `live.rs` (word0's
//! `crates/server/src/live.rs`; grid0 ADR 0005); this crate is the one place that
//! model lives, so a fix lands once (`forkable-co/0-libs#20`).
//!
//! # What stays app-side (the ports)
//! This crate is generic over the engine context `C` and the patch type `P`, and
//! deliberately owns **only** the cache lifecycle and the fan-out. The app keeps:
//! - **which engine** `C` is (grid0: a GridCraft `WorkbookCtx`; word0: a WordCraft
//!   `DocCtx`) — this crate never parses or mutates it;
//! - **the durable store** and **save-on-write**: the app serialises `C` and
//!   persists it under its own optimistic guard, then calls
//!   [`Handle::version`]`.store(..)`. Because every write already persisted, an
//!   evicted (or rebalanced) session is reconstructed from the store with no loss;
//! - **authz / RLS**: the `(tenant, entity)` key scopes locality, not permission —
//!   the app still gates each read/write;
//! - **the transport and conflict policy**: the SSE/WebSocket endpoint and any
//!   OT / total-order resolution sit on top of [`LiveChannels`], not in it.
//!
//! The `tenant_id` in [`Key`] is what keeps a session or a broadcast from ever
//! crossing a tenant boundary.
//!
//! # Example
//! ```
//! use zero_live::{LiveStore, LiveChannels, Key};
//! use uuid::Uuid;
//!
//! // The app's engine context (opaque to this crate).
//! struct MyCtx { /* a parsed document + its engine */ }
//!
//! let sessions: LiveStore<MyCtx> = LiveStore::new();
//! let channels: LiveChannels<i64> = LiveChannels::new(); // patch = the new version
//!
//! let key: Key = (Uuid::new_v4(), Uuid::new_v4()); // (tenant, entity)
//! let handle = sessions.get_or_insert(key, MyCtx {}, 1);
//! assert_eq!(handle.version.load(std::sync::atomic::Ordering::SeqCst), 1);
//! ```

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;
use uuid::Uuid;

/// Key for a live session or broadcast channel: one per entity (document /
/// workbook) within a tenant. The `tenant_id` component keeps a session or a
/// broadcast from ever crossing a tenant boundary.
pub type Key = (Uuid, Uuid);

/// A live session handle: the shared, warm engine context `C` and the store
/// `version` it is synced to.
///
/// Cloning is cheap and shares the same underlying context and version counter
/// (both are `Arc`), so every caller of a given [`Key`] edits one session.
pub struct Handle<C> {
    /// The warm engine context, shared by every caller of this session.
    pub ctx: Arc<C>,
    /// The store `version` this in-memory context was last saved at. The app
    /// bumps it after a successful write-behind save.
    pub version: Arc<AtomicI64>,
}

// Manual `Clone`: a derive would wrongly require `C: Clone`; we only clone `Arc`s.
impl<C> Clone for Handle<C> {
    fn clone(&self) -> Self {
        Self {
            ctx: Arc::clone(&self.ctx),
            version: Arc::clone(&self.version),
        }
    }
}

struct Slot<C> {
    handle: Handle<C>,
    last: Instant,
}

/// A concurrent map of warm live sessions, one per [`Key`]. Cloneable; every
/// clone shares one inner map.
pub struct LiveStore<C> {
    inner: Arc<Mutex<HashMap<Key, Slot<C>>>>,
}

impl<C> Clone for LiveStore<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C> Default for LiveStore<C> {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl<C> LiveStore<C> {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The live handle for `key`, if one exists, marking it freshly used.
    pub fn get(&self, key: Key) -> Option<Handle<C>> {
        let mut map = self.lock();
        map.get_mut(&key).map(|s| {
            s.last = Instant::now();
            s.handle.clone()
        })
    }

    /// Get the existing handle, or insert one built from `ctx` / `version`. A
    /// concurrent insert that won the race is preferred (the just-built `ctx` is
    /// dropped), so an entity never has two live sessions.
    pub fn get_or_insert(&self, key: Key, ctx: C, version: i64) -> Handle<C> {
        let mut map = self.lock();
        let slot = map.entry(key).or_insert_with(|| Slot {
            handle: Handle {
                ctx: Arc::new(ctx),
                version: Arc::new(AtomicI64::new(version)),
            },
            last: Instant::now(),
        });
        slot.last = Instant::now();
        slot.handle.clone()
    }

    /// Drop a live session (on close, or after a write conflict / an undo-redo
    /// moves the stored version out from under it). Absent keys are ignored.
    pub fn remove(&self, key: Key) {
        self.lock().remove(&key);
    }

    /// Evict sessions idle for at least `ttl`, dropping them outright. Returns how
    /// many were removed.
    ///
    /// Use this when a write is already durable the moment it returns (synchronous
    /// save-on-write), so dropping a session loses nothing. If instead the app
    /// flushes **behind** the write (a session can hold unsaved edits), use
    /// [`idle`](Self::idle) and flush before removing.
    pub fn sweep(&self, ttl: Duration) -> usize {
        let mut map = self.lock();
        let before = map.len();
        map.retain(|_, s| s.last.elapsed() < ttl);
        before - map.len()
    }

    /// Handles for sessions idle for at least `ttl`, **without** removing them —
    /// the flush-aware counterpart to [`sweep`](Self::sweep).
    ///
    /// An app with write-behind persistence (a session may hold edits not yet
    /// saved) calls this, flushes each returned handle, then [`remove`](Self::remove)s
    /// its key — so eviction stays lossless. Marking "used" is deliberately *not*
    /// done here: reading the idle set must not keep a session alive, or an
    /// idle-but-never-touched session would never be evicted.
    pub fn idle(&self, ttl: Duration) -> Vec<(Key, Handle<C>)> {
        let map = self.lock();
        map.iter()
            .filter(|(_, s)| s.last.elapsed() >= ttl)
            .map(|(k, s)| (*k, s.handle.clone()))
            .collect()
    }

    /// Number of live sessions (e.g. for a metrics gauge).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no sessions are live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, Slot<C>>> {
        // A poisoned lock means a prior holder panicked mid-update; the map is
        // still structurally valid, so recover rather than propagate the panic.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Default unread-patch buffer per channel before a slow watcher is told it
/// lagged. Patches are small and watchers typically coalesce (re-read current
/// state rather than replay each patch), so a shallow buffer suffices.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 64;

/// A per-[`Key`] broadcast hub: the live channel each watcher subscribes to and
/// each write publishes a patch `P` on. Cloneable; every clone shares one inner
/// map, and — like [`LiveStore`] — a channel never crosses a tenant boundary.
///
/// Senders are created lazily on first [`subscribe`](Self::subscribe) and pruned
/// when a broadcast finds no receivers, so an entity with no watchers holds no
/// channel (memory is bounded by the set of *actively watched* entities).
pub struct LiveChannels<P> {
    inner: Arc<Mutex<HashMap<Key, broadcast::Sender<P>>>>,
    capacity: usize,
}

impl<P> Clone for LiveChannels<P> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            capacity: self.capacity,
        }
    }
}

impl<P> Default for LiveChannels<P> {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity: DEFAULT_CHANNEL_CAPACITY,
        }
    }
}

impl<P: Clone> LiveChannels<P> {
    /// A hub with the [`DEFAULT_CHANNEL_CAPACITY`] per-channel buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// A hub whose channels buffer `capacity` unread patches before a lagging
    /// watcher is signalled. `capacity` is clamped to at least 1.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            ..Self::default()
        }
    }

    /// Subscribe to `key`'s patch stream, creating the channel if this is the
    /// first watcher. The receiver yields every patch published after this call;
    /// drop it to unsubscribe.
    pub fn subscribe(&self, key: Key) -> broadcast::Receiver<P> {
        let cap = self.capacity;
        let mut map = self.lock();
        map.entry(key)
            .or_insert_with(|| broadcast::channel(cap).0)
            .subscribe()
    }

    /// Publish `patch` to every watcher of `key`. A send fails only when no
    /// receivers remain; that is the signal the last watcher left, so the channel
    /// is pruned (the next watcher recreates it). An entity with no watchers costs
    /// nothing.
    pub fn broadcast(&self, key: Key, patch: P) {
        let mut map = self.lock();
        // A send errors exactly when no receivers remain; prune the dead channel.
        // (Written without a `let`-chain to keep the crate's MSRV at 1.85.)
        let had_no_receivers = match map.get(&key) {
            Some(tx) => tx.send(patch).is_err(),
            None => false,
        };
        if had_no_receivers {
            map.remove(&key);
        }
    }

    /// Number of live channels (e.g. for a metrics gauge).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no channels are live.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Key, broadcast::Sender<P>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    fn key() -> Key {
        (Uuid::new_v4(), Uuid::new_v4())
    }

    // A stand-in engine context: opaque to the crate, so a String is enough.
    fn ctx(s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn get_or_insert_is_idempotent_per_key() {
        let store: LiveStore<String> = LiveStore::new();
        let k = key();
        let a = store.get_or_insert(k, ctx("first"), 1);
        // A second get_or_insert for the same key returns the SAME warm session,
        // not a new one built from the passed ctx, and keeps the first version.
        let b = store.get_or_insert(k, ctx("second"), 99);
        assert!(
            Arc::ptr_eq(&a.ctx, &b.ctx),
            "same entity → same live session"
        );
        assert_eq!(&*b.ctx, "first", "kept the first context");
        assert_eq!(
            b.version.load(Ordering::SeqCst),
            1,
            "kept the first version"
        );
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn get_returns_none_until_inserted_then_the_same_handle() {
        let store: LiveStore<String> = LiveStore::new();
        let k = key();
        assert!(store.get(k).is_none());
        let a = store.get_or_insert(k, ctx("x"), 3);
        let b = store.get(k).expect("now present");
        assert!(Arc::ptr_eq(&a.ctx, &b.ctx));
    }

    #[test]
    fn remove_drops_the_session() {
        let store: LiveStore<String> = LiveStore::new();
        let k = key();
        store.get_or_insert(k, ctx("x"), 1);
        store.remove(k);
        assert!(store.is_empty());
        assert!(store.get(k).is_none());
    }

    #[test]
    fn sweep_evicts_only_idle_sessions() {
        let store: LiveStore<String> = LiveStore::new();
        store.get_or_insert(key(), ctx("x"), 1);
        // Nothing is idle past an hour yet.
        assert_eq!(store.sweep(Duration::from_secs(3600)), 0);
        assert_eq!(store.len(), 1);
        // Everything is idle past zero.
        assert_eq!(store.sweep(Duration::from_secs(0)), 1);
        assert!(store.is_empty());
    }

    #[test]
    fn idle_reports_without_removing_and_respects_ttl() {
        let store: LiveStore<String> = LiveStore::new();
        let k = key();
        store.get_or_insert(k, ctx("x"), 1);
        // Nothing is idle past an hour yet.
        assert!(store.idle(Duration::from_secs(3600)).is_empty());
        // Everything is idle past zero — reported, but NOT removed (unlike sweep),
        // so the caller can flush before removing.
        let idle = store.idle(Duration::from_secs(0));
        assert_eq!(idle.len(), 1);
        assert_eq!(idle[0].0, k);
        assert_eq!(store.len(), 1, "idle() must not evict");
        // And reporting idle must not mark the session used (or it would never age
        // out): it is still idle on the next call.
        assert_eq!(store.idle(Duration::from_secs(0)).len(), 1);
    }

    #[test]
    fn a_handle_version_is_shared_across_clones() {
        let store: LiveStore<String> = LiveStore::new();
        let k = key();
        let a = store.get_or_insert(k, ctx("x"), 1);
        // The app bumps the version after a write-behind save; every holder sees it.
        a.version.store(5, Ordering::SeqCst);
        let b = store.get(k).expect("present");
        assert_eq!(b.version.load(Ordering::SeqCst), 5);
    }

    #[tokio::test]
    async fn broadcast_reaches_every_watcher_of_the_key() {
        let chans: LiveChannels<i64> = LiveChannels::new();
        let k = key();
        let mut a = chans.subscribe(k);
        let mut b = chans.subscribe(k);
        chans.broadcast(k, 7);
        assert_eq!(a.recv().await.expect("a recv"), 7);
        assert_eq!(b.recv().await.expect("b recv"), 7);
    }

    #[tokio::test]
    async fn broadcast_is_scoped_to_its_key() {
        let chans: LiveChannels<i64> = LiveChannels::new();
        let (k1, k2) = (key(), key());
        let mut only_k1 = chans.subscribe(k1);
        chans.subscribe(k2); // a watcher on the other key
        chans.broadcast(k1, 1);
        assert_eq!(only_k1.recv().await.expect("k1 recv"), 1);
        // k1's watcher sees only k1's patch; nothing from k2 bled in.
        assert!(only_k1.try_recv().is_err());
    }

    #[test]
    fn channel_is_pruned_once_its_last_watcher_leaves() {
        let chans: LiveChannels<i64> = LiveChannels::new();
        let k = key();
        let rx = chans.subscribe(k);
        assert_eq!(chans.len(), 1);
        drop(rx); // last watcher gone
        // The next broadcast finds no receivers and prunes the dead channel.
        chans.broadcast(k, 1);
        assert!(chans.is_empty());
        // Broadcasting to an unknown / already-pruned key is a no-op.
        chans.broadcast(k, 2);
        assert!(chans.is_empty());
    }
}
