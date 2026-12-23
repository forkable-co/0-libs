# zero-live

Warm per-`(tenant, entity)` live editing sessions, with a per-key patch
broadcast channel — the shared plumbing behind interactive, collaborative
editing in the 0 suite.

Stateless editing rebuilds a fresh engine session from the stored bytes on every
request (O(document) per call, and caret/selection reset each time). `LiveStore`
keeps one warm engine context alive per `(tenant, entity)` so reads are
O(viewport) off an already-parsed session and multi-step edits compound.
`LiveChannels` is the companion fan-out: a write publishes a patch on the
entity's channel and every watcher (an SSE/WebSocket subscriber) receives it.

word0 and grid0 each grew a near-identical `live.rs`; this crate is the one place
that model lives (`forkable-co/0-libs#20`).

## What this crate owns — and what stays app-side

Generic over the engine context `C` and the patch type `P`, it owns **only** the
cache lifecycle and the fan-out. The app keeps:

- **which engine** `C` is (grid0: a GridCraft `WorkbookCtx`; word0: a WordCraft
  `DocCtx`) — this crate never parses or mutates it;
- **the durable store + save-on-write**: the app serialises `C`, persists it under
  its own optimistic guard, then bumps `Handle::version`. Every write already
  persisted, so an evicted or rebalanced session is rebuilt from the store with no
  loss;
- **authz / RLS**: the `(tenant, entity)` key scopes *locality*, not permission;
- **transport + conflict policy**: the SSE/WebSocket endpoint and any OT /
  total-order resolution sit on top of `LiveChannels`, not in it.

The `tenant_id` in `Key` keeps a session or a broadcast from ever crossing a
tenant boundary.

## Example

```rust
use zero_live::{LiveStore, LiveChannels, Key};
use uuid::Uuid;

struct MyCtx { /* a parsed document + its engine */ }

let sessions: LiveStore<MyCtx> = LiveStore::new();
let channels: LiveChannels<i64> = LiveChannels::new(); // patch = the new version

let key: Key = (Uuid::new_v4(), Uuid::new_v4()); // (tenant, entity)
let handle = sessions.get_or_insert(key, MyCtx {}, 1);
```

Licensed under MPL-2.0.
