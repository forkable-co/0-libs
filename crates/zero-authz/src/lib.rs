//! `zero-authz` — a small Zanzibar-style ReBAC engine whose **policy is the
//! app's**.
//!
//! Permissions are unions of direct relations plus inheritance through a
//! tupleset relation (such as `parent`) to a parent object's permission.
//! Relations are granted to a user directly or to a userset (`group#member`),
//! covering teams and scoped guest access.
//!
//! The crate deliberately owns only the *mechanism*:
//!
//! - [`Engine`] — the relationship walk, group resolution, cycle guards and
//!   tenant isolation. It knows nothing about object types, permission names or
//!   privacy.
//! - [`TupleStore`] — the three queries the walk needs, plus per-object
//!   [`Attrs`]. [`MemStore`] is the in-memory reference store; a Postgres
//!   adapter implements the same trait in SQL (under row-level security).
//!
//! The *schema* is the app's, supplied as a [`Policy`]: which relations grant
//! which permission on which object type, and how permissions inherit. An app's
//! object model never enters this crate — object types are plain strings the
//! policy matches on, and context-dependent rules read named boolean [`Attrs`]
//! (for example "a *private* object inherits differently") without the engine
//! learning what any flag means.
//!
//! See `docs/zero-authz-design.md` for the rationale, and
//! `tests/example_policy.rs` for a complete worked `Policy` (the app's Org/Space/Page
//! model, including a privacy override) and the behavioural spec it must satisfy.

use std::borrow::Cow;

use uuid::Uuid;

mod engine;
mod policy;

pub use engine::{Attrs, Engine, MemStore, Subject, Tuple, TupleStore};
pub use policy::{AttrLookup, Policy, Rule};

/// A reference to a specific object instance: its type (an app-defined string
/// such as `"space"` or `"page"`) and its id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ObjectRef {
    pub typ: Cow<'static, str>,
    pub id: Uuid,
}

impl ObjectRef {
    pub fn new(typ: impl Into<Cow<'static, str>>, id: Uuid) -> Self {
        Self {
            typ: typ.into(),
            id,
        }
    }
}
