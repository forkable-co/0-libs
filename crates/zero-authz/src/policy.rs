//! The policy surface: what an app supplies to decide *how* each permission is
//! computed. The [`Engine`](crate::Engine) owns the relationship walk; a
//! [`Policy`] owns the schema — object types, permission names, and inheritance.
//!
//! This is the seam that keeps the engine free of any one app's model. plan0's
//! Org/Space/Page rules, type0's and care0's different models, all live in their
//! own `Policy` impl; the substrate never learns their names.

use std::borrow::Cow;

/// How a single `(object type, permission)` is granted.
///
/// A subject holds the permission if it holds any of the `direct` relations on
/// the object, **or** if — following a `via` tupleset relation to a parent
/// object — it holds the named permission there. This is the Zanzibar "userset
/// rewrite", kept deliberately small (union of direct relations and
/// parent-inheritance; no intersection or exclusion).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    /// Relations on *this* object that grant the permission directly.
    pub direct: Vec<Cow<'static, str>>,
    /// Inheritance edges: `(tupleset relation to follow, permission to check on
    /// the target object)`.
    pub via: Vec<(Cow<'static, str>, Cow<'static, str>)>,
}

impl Rule {
    /// A rule that grants nothing. Returned for unknown `(type, perm)` pairs so
    /// the model is **fail-closed** — an unrecognised permission is denied.
    pub fn deny() -> Self {
        Self::default()
    }

    /// Build a rule from static relation/permission names — the ergonomic form
    /// for a policy's match table: `Rule::new(&["owner", "editor"], &[("parent", "view")])`.
    pub fn new(direct: &[&'static str], via: &[(&'static str, &'static str)]) -> Self {
        Self {
            direct: direct.iter().map(|s| Cow::Borrowed(*s)).collect(),
            via: via
                .iter()
                .map(|(rel, perm)| (Cow::Borrowed(*rel), Cow::Borrowed(*perm)))
                .collect(),
        }
    }
}

/// A read-only view of an object's boolean attributes, consulted by a policy
/// while computing a rule. This is how context-dependent rules (e.g. "a *private*
/// object inherits differently") are expressed without the engine knowing what
/// any flag means. The store supplies the flags (see
/// [`TupleStore::attrs`](crate::TupleStore::attrs)).
pub trait AttrLookup {
    /// Is the named boolean flag set on the object under evaluation? Unknown
    /// flags are `false`.
    fn flag(&self, name: &str) -> bool;
}

/// The app's authorization schema: given an object type, a permission, and the
/// object's attributes, return the [`Rule`] that computes it.
///
/// Implementations are pure and cheap — the engine may call `rule` several times
/// per check as it walks inheritance. Returning [`Rule::deny`] denies.
pub trait Policy {
    fn rule(&self, typ: &str, perm: &str, attrs: &dyn AttrLookup) -> Rule;
}
