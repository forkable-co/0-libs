# `zero-authz` — design proposal

Status: **draft for review** · Owner: platform · Depends on: nothing (new crate)

This proposes extracting plan0's ReBAC engine into a shared `zero-authz` crate
**without** dragging plan0's policy into the substrate. It is a design to react
to, not a built crate — no code lands until the open decisions below are settled.

## Why this is the hard one

The other extractions (`zero-tenant`, `zero-auth`, `zero-command`, `zero-http`)
moved mechanism that was already generic. Authz is different: plan0's engine is
~90% generic mechanism, but the remaining ~10% is plan0's *product policy* baked
directly into the engine and its type system. Extract it naively and every app
in the suite inherits plan0's object model (Org/Space/Page) and plan0's privacy
rule. The whole point of the crate is to share the *walk*, not the *schema*.

## What's generic vs. what's policy

Audited against `plan0/crates/server/src/authz/`:

| Piece | File | Generic? |
|---|---|---|
| `Subject` (User / Object / Userset) | `engine.rs:11` | ✅ generic |
| `Tuple`, `TupleStore` trait | `engine.rs:23,57` | ✅ generic |
| `MemStore` reference store | `engine.rs:73` | ✅ generic (minus `is_private`) |
| `Engine` walk: `check` / `has_relation` / `user_in_group`, cycle guards | `engine.rs:146` | ✅ generic |
| `ObjectRef { typ, id }` | `mod.rs:57` | ⚠️ generic shape, plan0-typed |
| **`ObjType` enum** (Org/Space/Page/Group) | `mod.rs:26` | ❌ **plan0 policy** |
| **`rule()` table** (which relations/inheritance per type+perm) | `model.rs:19` | ❌ **plan0 policy** |
| **Private override** (`Page\|Space` + `view\|edit` → rewrite `via` to `parent#manage`) | `engine.rs:184-193` | ❌ **plan0 policy, embedded in the engine** |
| `is_private` on the store | `engine.rs:67`, `pg.rs:57` | ❌ plan0 concept leaking into the trait |
| `"parent"` / `"member"` relation-name literals | `engine.rs:38,230` | ⚠️ Zanzibar convention, worth making explicit |

**Three real coupling points:** (1) the `ObjType` enum, (2) the `rule()` table,
(3) the private override — which is the subtle one, because it lives *inside* the
engine's walk rather than in the rule table, and it reads a bespoke `is_private`
store method.

## The core idea: policy is a parameter, not a module

Today the engine calls a free function `rule(typ, perm)` and hard-codes the
private override. The proposal: the engine takes a **`Policy`** and asks it for
the rule; the engine itself knows nothing about object types, permissions, or
privacy.

```rust
// zero-authz
pub trait Policy {
    /// Direct relations + inheritance for (object type, permission), given a
    /// lookup of the object's boolean attributes. Returning an empty Rule denies
    /// (fail-closed), exactly as today's `_ => Rule{..}` arm does.
    fn rule(&self, typ: &str, perm: &str, attrs: &dyn AttrLookup) -> Rule;
}

pub struct Rule {
    pub direct: Vec<Cow<'static, str>>,          // relations granting perm directly
    pub via: Vec<(Cow<'static, str>, Cow<'static, str>)>, // (tupleset rel, perm on target)
}

/// Named boolean attributes of the object under evaluation (replaces `is_private`).
pub trait AttrLookup {
    fn flag(&self, name: &str) -> bool;
}
```

The engine becomes policy-free:

```rust
pub struct Engine<S, P> { store: S, policy: P }

impl<S: TupleStore, P: Policy> Engine<S, P> {
    fn check_perm(&self, tenant, user, perm, object, visited) -> bool {
        if !visited.insert((object.clone(), perm.into())) { return false; }
        let r = self.policy.rule(object.typ(), perm, &self.store.attrs(tenant, object));
        for rel in &r.direct { if self.has_relation(..) { return true; } }
        for (tupleset, target) in &r.via {
            for parent in self.store.objects(tenant, object, tupleset) {
                if self.check_perm(tenant, user, target, parent, visited) { return true; }
            }
        }
        false
    }
}
```

The private override stops being a special case in the engine. plan0 expresses
it *in its own `Policy::rule`* by consulting `attrs.flag("private")`:

```rust
// plan0 (stays in plan0)
impl Policy for Plan0Policy {
    fn rule(&self, typ: &str, perm: &str, attrs: &dyn AttrLookup) -> Rule {
        match (typ, perm) {
            ("space"|"page", "view"|"edit") if attrs.flag("private") =>
                Rule { direct: /* owner/editor/viewer as today */, via: vec![("parent", "manage")] },
            // ...the rest of today's rule() table verbatim...
        }
    }
}
```

That single move pulls all three coupling points out of the substrate: object
types become strings the policy matches on, the rule table becomes the policy's
body, and the private override becomes one guarded arm of it.

## Object types: strings, not a generic enum

The pivotal representation decision. Two options:

- **A — object types as strings** (`ObjectRef { typ: Cow<'static,str>, id: Uuid }`).
  Zanzibar-faithful (a schema *is* data). The engine never matches on a type; it
  passes the string to the policy. plan0 keeps its `ObjType` enum internally and
  converts at the boundary (`typ.as_str()` / `from_tag`), so plan0 loses no
  compile-time exhaustiveness in its own code. The `pg.rs` adapter already stores
  types as strings (`object_type TEXT`), so the DB side is unchanged.
- **B — generic over the app's enum** (`Engine<S, P, T: ObjType>`). Keeps plan0's
  enum end-to-end, but the type parameter infects `Tuple`, `Subject`, `TupleStore`,
  `MemStore`, and every signature, and a trait-object `Policy` can't be generic
  over `T` without more machinery. Heavier for no safety the boundary conversion
  in (A) doesn't already give.

**Recommendation: A.** It matches how the data is already stored, keeps the
substrate free of any app's names, and costs plan0 only a thin
enum↔string conversion it half-has already (`ObjType::as_str`/`from_tag`).

## Relation-name conventions

`"parent"` (tupleset) and `"member"` (group userset) are currently string
literals in the engine. Under this design `"parent"` disappears from the engine
(it's just whatever tupleset the policy's `via` names). `"member"` is still used
by the group-resolution walk (`user_in_group`). Proposal: make it a field on the
engine config (default `"member"`) so an app with different group semantics isn't
forced to the name, but don't over-generalize beyond that.

## What the store trait becomes

`TupleStore` keeps `has_direct` / `usersets` / `objects` unchanged. The bespoke
`is_private(tenant, object) -> bool` is **replaced** by the general:

```rust
fn attrs(&self, tenant: Uuid, object: &ObjectRef) -> Attrs; // snapshot of named flags
```

plan0's `PgAuthz` fills `private` from today's
`pages.is_private` / `spaces.is_private` union query (`pg.rs:57`). An app with no
attributes returns an empty set and the policy's guarded arms simply never fire.

## Migration path for plan0 (after the crate is reviewed & built)

1. Add `zero-authz` to `0-libs`, pinned to the suite's single git rev.
2. In plan0: delete `authz/engine.rs` + `authz/model.rs`; keep `authz/mod.rs`
   (its `ObjType` enum and `ObjectRef` boundary helpers) and `authz/pg.rs`.
3. Write `Plan0Policy: Policy` = today's `rule()` table + the private arm (≈60
   lines, mechanical).
4. Re-point `PgAuthz::check` at `zero_authz::Engine::new(store, Plan0Policy)`.
5. **Port the engine tests as-is.** The 13 tests in `engine.rs` (inheritance,
   guest scoping, private page/space, nested groups, tenant isolation) are the
   real spec — they must pass unchanged against `Plan0Policy`, which is how we
   prove the extraction preserved behaviour. This is the acceptance gate.

Net: plan0's *policy* stays in plan0 (one file, explicit), plan0's *mechanism*
moves out, and type0/care0 can adopt `zero-authz` with their own `Policy` and
object types without touching plan0's.

## Non-goals (explicitly out of scope for v1)

- SpiceDB / external-authz adapter (the `check` shape is kept compatible so it
  stays possible later).
- SQL-pushdown of the walk (recursive CTE) and caching — `pg.rs` still loads a
  tenant's tuples per check, as today. Performance work is separate.
- A schema DSL / config-file policy. Policy is Rust (a `Policy` impl), not data.
  Revisit only if a non-Rust app needs it.
- Write-side tuple management API (grants). Out of scope; apps keep their own.

## Open decisions — need your call before any code

1. **Object-type representation: strings (A) or generic enum (B)?** I recommend A.
2. **Policy as a Rust trait impl**, not a data/DSL schema — agree? (Keeps it
   simple and testable; costs non-Rust reuse, which no suite app needs.)
3. **Attribute model**: generalize `is_private` to named boolean `attrs`
   (proposed), or keep a narrower typed hook? I recommend the general `attrs`.
4. **Scope of v1**: engine + policy trait + `MemStore` + port plan0 only. type0
   and care0 adopt later on their own branches. Agree?

Once you've reacted to these four, I'll build the crate and do the plan0 port as
a single reviewable PR whose acceptance gate is the ported tests passing.
