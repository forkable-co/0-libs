# `zero-authz` — design & decisions

Status: **accepted, implemented in this PR** · Owner: platform

This records how the app's ReBAC engine was extracted into a shared `zero-authz`
crate **without** dragging the app's policy into the substrate, and the four
decisions that shaped it. The crate and its acceptance tests land in the same PR.

## Why this was the hard one

The other extractions (`zero-tenant`, `zero-auth`, `zero-command`, `zero-http`)
moved mechanism that was already generic. Authz was different: the app's engine was
~90% generic mechanism, but the remaining ~10% was the app's *product policy* baked
into the engine and its type system. Extracted naively, every app would inherit
the app's object model (Org/Space/Page) and the app's privacy rule. The point of the
crate is to share the *walk*, not the *schema*.

## What was generic vs. what was policy

Audited against the source app's `authz/` module:

| Piece | Generic? | Where it lives now |
|---|---|---|
| `Subject`, `Tuple`, `TupleStore`, `MemStore`, the walk, cycle guards | ✅ generic | `zero-authz` |
| `ObjectRef { typ, id }` | ⚠️ generic shape, app-typed | `zero-authz`, `typ` is now a string |
| `ObjType` enum (Org/Space/Page/Group) | ❌ the app policy | stays in the app |
| `rule()` table | ❌ the app policy | the app's `Policy` impl |
| Private override (was embedded in the engine walk) | ❌ the app policy | one guarded arm of the app's `Policy` |
| `is_private` store method | ❌ the app concept | generalized to named `Attrs` |

## The core idea: policy is a parameter, not a module

The engine no longer calls a free `rule()` or hard-codes the private override. It
takes a **`Policy`** and asks it for each rule; it knows nothing about object
types, permissions, or privacy.

```rust
pub trait Policy {
    fn rule(&self, typ: &str, perm: &str, attrs: &dyn AttrLookup) -> Rule;
}
pub struct Rule { pub direct: Vec<Cow<'static,str>>, pub via: Vec<(Cow<'static,str>, Cow<'static,str>)> }
pub trait AttrLookup { fn flag(&self, name: &str) -> bool; }
```

The private override becomes one guarded arm of the app's own policy — see the
complete worked `ExamplePolicy` in `crates/zero-authz/tests/example_policy.rs`.

## The four decisions (all accepted)

1. **Object types are strings**, not a generic enum. `ObjectRef.typ: Cow<'static,str>`.
   Zanzibar-faithful (a schema *is* data); the DB already stores types as `TEXT`;
   the app keeps its `ObjType` enum internally and converts at the boundary. No type
   parameter infects `Tuple`/`Subject`/`TupleStore`.
2. **Policy is a Rust trait impl**, not a data/DSL schema. Simple, testable,
   compile-checked. A schema DSL is revisited only if a non-Rust app ever needs
   it — none in the suite does.
3. **Attributes generalize `is_private`** to named boolean `Attrs` the store
   supplies and the policy reads (`attrs.flag("private")`). The engine never
   learns what a flag means. An app with no attributes returns `Attrs::none()`
   and attribute-guarded rule arms simply never fire.
4. **v1 scope = engine + `Policy` + `MemStore` + port one app.** Other apps
   adopt later on their own branches with their own policies.

## Acceptance gate (met)

the app's original 13 engine tests are ported verbatim in behaviour against
`ExamplePolicy` in `tests/example_policy.rs` — inheritance, guest scoping, the
private page/space override, nested groups, tenant isolation — plus two added
guards (unknown type/permission denies; membership cycles terminate). **14 tests,
all green**, clippy clean under the workspace's panic-free lints. If these pass,
the extraction preserved the app's authorization exactly.

## Migration path for an adopting app

1. Pin `0-libs` to the rev that merges this PR.
2. Delete `authz/engine.rs` + `authz/model.rs`; keep `authz/mod.rs` (the `ObjType`
   enum + `ObjectRef` boundary helpers) and `authz/pg.rs`.
3. Add `ExamplePolicy: zero_authz::Policy` = the ported table (it already exists,
   proven, in this crate's test).
4. Re-point `PgAuthz::check` at `zero_authz::Engine::new(store, ExamplePolicy)`;
   `PgAuthz` loads tuples into `zero_authz::MemStore` and sets the `"private"`
   flag from the existing `pages/spaces.is_private` union query.
5. the app's own authz tests stay green — the second acceptance gate.

## Non-goals (out of scope for v1)

- SpiceDB / external-authz adapter (the `check` shape stays compatible).
- SQL-pushdown of the walk (recursive CTE) and caching — the Postgres adapter
  still loads a tenant's tuples per check, as the app does today.
- A schema DSL / config-file policy (see decision 2).
- Write-side tuple/grant management API — apps keep their own.
