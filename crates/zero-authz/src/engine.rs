//! The relationship walk and an in-memory tuple store. This is the shared
//! mechanism: it knows nothing about object types, permissions, or privacy —
//! those come from the app's [`Policy`].

use std::collections::{HashMap, HashSet};

use uuid::Uuid;

use crate::ObjectRef;
use crate::policy::{AttrLookup, Policy};

/// Who (or what) a relation points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A concrete user.
    User(Uuid),
    /// Another object — used for tupleset relations such as `parent`.
    Object(ObjectRef),
    /// A userset: every subject that holds `relation` on `object`
    /// (e.g. `group#member`).
    Userset { object: ObjectRef, relation: String },
}

/// A relation tuple — `object#relation@subject`, scoped to a tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuple {
    pub tenant: Uuid,
    pub object: ObjectRef,
    pub relation: String,
    pub subject: Subject,
}

impl Tuple {
    /// `object#relation@user`.
    pub fn user(tenant: Uuid, object: ObjectRef, relation: &str, user: Uuid) -> Self {
        Self {
            tenant,
            object,
            relation: relation.into(),
            subject: Subject::User(user),
        }
    }
    /// `object#relation@target` — a tupleset edge to another object, e.g. a
    /// child's `parent` pointing at its parent.
    pub fn object(tenant: Uuid, object: ObjectRef, relation: &str, target: ObjectRef) -> Self {
        Self {
            tenant,
            object,
            relation: relation.into(),
            subject: Subject::Object(target),
        }
    }
    /// `object#relation@group#group_relation` — grant a relation to a userset.
    pub fn userset(
        tenant: Uuid,
        object: ObjectRef,
        relation: &str,
        group: ObjectRef,
        group_relation: &str,
    ) -> Self {
        Self {
            tenant,
            object,
            relation: relation.into(),
            subject: Subject::Userset {
                object: group,
                relation: group_relation.into(),
            },
        }
    }
}

/// A concrete, read-only set of boolean attributes for one object. Stores build
/// one of these in [`TupleStore::attrs`]; the engine hands it to the policy.
#[derive(Debug, Clone, Default)]
pub struct Attrs {
    flags: HashSet<String>,
}

impl Attrs {
    /// An object with no flags set (the common case).
    pub fn none() -> Self {
        Self::default()
    }
    /// Build from the flag names that are set.
    pub fn from_flags<I, S>(flags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            flags: flags.into_iter().map(Into::into).collect(),
        }
    }
    /// Set one flag (builder-style).
    pub fn set(&mut self, name: impl Into<String>) -> &mut Self {
        self.flags.insert(name.into());
        self
    }
}

impl AttrLookup for Attrs {
    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

/// The queries the engine needs over a tenant's tuples. A Postgres-backed store
/// implements the same methods in SQL (under row-level security); correctness
/// lives here in the engine and its tests.
pub trait TupleStore {
    /// Is there a tuple `object#relation@user`?
    fn has_direct(&self, tenant: Uuid, object: &ObjectRef, relation: &str, user: Uuid) -> bool;
    /// Usersets granted `relation` on `object`, as `(group, group_relation)`
    /// pairs (the subject side of `object#relation@group#group_relation`).
    fn usersets(
        &self,
        tenant: Uuid,
        object: &ObjectRef,
        relation: &str,
    ) -> Vec<(ObjectRef, String)>;
    /// Object subjects reached from `object` via `relation` (e.g. the parents a
    /// child points at through `parent`).
    fn objects(&self, tenant: Uuid, object: &ObjectRef, relation: &str) -> Vec<ObjectRef>;
    /// The object's boolean attributes, for context-dependent policy rules.
    /// Defaults to none, so a store that tracks no attributes need not override.
    fn attrs(&self, _tenant: Uuid, _object: &ObjectRef) -> Attrs {
        Attrs::none()
    }
}

/// Simple in-memory store: the reference implementation, used in tests and for
/// small tuple sets.
#[derive(Default)]
pub struct MemStore {
    tuples: Vec<Tuple>,
    flags: HashMap<ObjectRef, HashSet<String>>,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Build from a fixed set of tuples (no attributes).
    pub fn with(tuples: Vec<Tuple>) -> Self {
        Self {
            tuples,
            flags: HashMap::new(),
        }
    }
    /// Add one tuple (incremental seeding).
    pub fn add(&mut self, t: Tuple) {
        self.tuples.push(t);
    }
    /// Mark a boolean flag on an object, so policy rules keyed on it apply.
    pub fn set_flag(&mut self, object: ObjectRef, name: impl Into<String>) {
        self.flags.entry(object).or_default().insert(name.into());
    }
}

impl TupleStore for MemStore {
    fn has_direct(&self, tenant: Uuid, object: &ObjectRef, relation: &str, user: Uuid) -> bool {
        self.tuples.iter().any(|t| {
            t.tenant == tenant
                && &t.object == object
                && t.relation == relation
                && matches!(t.subject, Subject::User(u) if u == user)
        })
    }
    fn usersets(
        &self,
        tenant: Uuid,
        object: &ObjectRef,
        relation: &str,
    ) -> Vec<(ObjectRef, String)> {
        self.tuples
            .iter()
            .filter_map(|t| {
                if t.tenant == tenant && &t.object == object && t.relation == relation {
                    if let Subject::Userset {
                        object: g,
                        relation: r,
                    } = &t.subject
                    {
                        return Some((g.clone(), r.clone()));
                    }
                }
                None
            })
            .collect()
    }
    fn objects(&self, tenant: Uuid, object: &ObjectRef, relation: &str) -> Vec<ObjectRef> {
        self.tuples
            .iter()
            .filter_map(|t| {
                if t.tenant == tenant && &t.object == object && t.relation == relation {
                    if let Subject::Object(o) = &t.subject {
                        return Some(o.clone());
                    }
                }
                None
            })
            .collect()
    }
    fn attrs(&self, _tenant: Uuid, object: &ObjectRef) -> Attrs {
        match self.flags.get(object) {
            Some(f) => Attrs::from_flags(f.iter().cloned()),
            None => Attrs::none(),
        }
    }
}

/// The authorization engine over any [`TupleStore`] and app [`Policy`].
pub struct Engine<S, P> {
    store: S,
    policy: P,
}

impl<S: TupleStore, P: Policy> Engine<S, P> {
    pub fn new(store: S, policy: P) -> Self {
        Self { store, policy }
    }

    /// Within `tenant`, may `user` perform `perm` on `object`?
    pub fn check(&self, tenant: Uuid, user: Uuid, perm: &str, object: &ObjectRef) -> bool {
        let mut visited = HashSet::new();
        self.check_perm(tenant, user, perm, object, &mut visited)
    }

    fn check_perm(
        &self,
        tenant: Uuid,
        user: Uuid,
        perm: &str,
        object: &ObjectRef,
        visited: &mut HashSet<(ObjectRef, String)>,
    ) -> bool {
        // Boolean reachability: revisiting the same (object, perm) can't change
        // the answer, so cut cycles / diamonds here.
        if !visited.insert((object.clone(), perm.to_string())) {
            return false;
        }

        let attrs = self.store.attrs(tenant, object);
        let rule = self.policy.rule(object.typ.as_ref(), perm, &attrs);

        for rel in &rule.direct {
            if self.has_relation(tenant, user, object, rel) {
                return true;
            }
        }
        for (tupleset, target_perm) in &rule.via {
            for parent in self.store.objects(tenant, object, tupleset) {
                if self.check_perm(tenant, user, target_perm, &parent, visited) {
                    return true;
                }
            }
        }
        false
    }

    /// Does `user` hold `relation` on `object`, directly or via a userset?
    fn has_relation(&self, tenant: Uuid, user: Uuid, object: &ObjectRef, relation: &str) -> bool {
        if self.store.has_direct(tenant, object, relation, user) {
            return true;
        }
        let mut seen = HashSet::new();
        for (group, group_relation) in self.store.usersets(tenant, object, relation) {
            if self.user_in_group(tenant, user, &group, &group_relation, &mut seen) {
                return true;
            }
        }
        false
    }

    /// Transitive userset membership, with a cycle guard for nested groups.
    fn user_in_group(
        &self,
        tenant: Uuid,
        user: Uuid,
        group: &ObjectRef,
        relation: &str,
        seen: &mut HashSet<ObjectRef>,
    ) -> bool {
        if !seen.insert(group.clone()) {
            return false;
        }
        if self.store.has_direct(tenant, group, relation, user) {
            return true;
        }
        for (sub, sub_relation) in self.store.usersets(tenant, group, relation) {
            if self.user_in_group(tenant, user, &sub, &sub_relation, seen) {
                return true;
            }
        }
        false
    }
}
