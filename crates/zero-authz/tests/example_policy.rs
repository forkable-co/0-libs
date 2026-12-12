//! Acceptance gate for the extraction: the app's Org/Space/Page model expressed as
//! a [`Policy`], exercised by the app's original engine tests ported verbatim in
//! behaviour. If these pass, `zero-authz` reproduces the app's authorization
//! exactly — object model, guest scoping, group resolution, tenant isolation,
//! and the privacy override (now a guarded arm of the policy, not a special case
//! in the engine).
//!
//! It doubles as the reference worked example of implementing [`Policy`].

use uuid::Uuid;
use zero_authz::{AttrLookup, Engine, MemStore, ObjectRef, Policy, Rule, Tuple};

/// the app's authorization schema. This is the ~60 lines that stay in the app: the
/// substrate never sees these names.
struct ExamplePolicy;

impl Policy for ExamplePolicy {
    fn rule(&self, typ: &str, perm: &str, attrs: &dyn AttrLookup) -> Rule {
        // A private space/page no longer inherits view/edit from its parent's
        // view/edit — only from its parent's `manage`, so the parent's managers
        // (space owner / org admin) keep governance access while general members
        // do not. `manage` itself and direct grants are unaffected.
        let private = attrs.flag("private");
        match (typ, perm) {
            // Org (tenant root).
            ("org", "manage") => Rule::new(&["admin"], &[]),
            ("org", "view") => Rule::new(&["admin", "member"], &[]),

            // Space — inherits from its parent org.
            ("space", "view") if private => {
                Rule::new(&["owner", "editor", "viewer"], &[("parent", "manage")])
            }
            ("space", "edit") if private => {
                Rule::new(&["owner", "editor"], &[("parent", "manage")])
            }
            ("space", "view") => Rule::new(&["owner", "editor", "viewer"], &[("parent", "view")]),
            ("space", "edit") => Rule::new(&["owner", "editor"], &[("parent", "manage")]),
            ("space", "manage") => Rule::new(&["owner"], &[("parent", "manage")]),

            // Page — inherits from its parent space.
            ("page", "view") if private => {
                Rule::new(&["editor", "viewer"], &[("parent", "manage")])
            }
            ("page", "edit") if private => Rule::new(&["editor"], &[("parent", "manage")]),
            ("page", "view") => Rule::new(&["editor", "viewer"], &[("parent", "view")]),
            ("page", "edit") => Rule::new(&["editor"], &[("parent", "edit")]),
            // Only those who can manage the parent space can manage a page.
            ("page", "manage") => Rule::new(&[], &[("parent", "manage")]),

            // Fail-closed.
            _ => Rule::deny(),
        }
    }
}

fn id(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}

fn oref(typ: &'static str, n: u8) -> ObjectRef {
    ObjectRef::new(typ, id(n))
}

type E = Engine<MemStore, ExamplePolicy>;

// Fixture: org O ⊃ space S ⊃ page P, in tenant T.
//   alice  = org admin
//   bob    = org member
//   carol  = space S viewer (direct)
//   dave   = page P editor (direct)
//   erin   = member of group G; group G is viewer on space S
//   frank  = unrelated
fn fixture() -> (Uuid, E, [Uuid; 6], ObjectRef, ObjectRef, ObjectRef) {
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let page = oref("page", 3);
    let group = oref("group", 4);
    let (alice, bob, carol, dave, erin, frank) = (id(10), id(11), id(12), id(13), id(14), id(15));

    let store = MemStore::with(vec![
        Tuple::object(t, space.clone(), "parent", org.clone()),
        Tuple::object(t, page.clone(), "parent", space.clone()),
        Tuple::user(t, org.clone(), "admin", alice),
        Tuple::user(t, org.clone(), "member", bob),
        Tuple::user(t, space.clone(), "viewer", carol),
        Tuple::user(t, page.clone(), "editor", dave),
        Tuple::userset(t, space.clone(), "viewer", group.clone(), "member"),
        Tuple::user(t, group, "member", erin),
    ]);
    (
        t,
        Engine::new(store, ExamplePolicy),
        [alice, bob, carol, dave, erin, frank],
        org,
        space,
        page,
    )
}

#[test]
fn org_admin_can_view_and_edit_space_by_inheritance() {
    let (t, e, u, _o, space, _p) = fixture();
    let alice = u[0];
    assert!(e.check(t, alice, "view", &space));
    assert!(e.check(t, alice, "edit", &space)); // admin → org.manage → space.edit
    assert!(e.check(t, alice, "manage", &space));
}

#[test]
fn org_member_can_view_but_not_edit_space() {
    let (t, e, u, _o, space, _p) = fixture();
    let bob = u[1];
    assert!(e.check(t, bob, "view", &space));
    assert!(!e.check(t, bob, "edit", &space));
}

#[test]
fn direct_space_viewer_cannot_edit() {
    let (t, e, u, _o, space, _p) = fixture();
    let carol = u[2];
    assert!(e.check(t, carol, "view", &space));
    assert!(!e.check(t, carol, "edit", &space));
}

#[test]
fn space_grant_inherits_down_to_pages() {
    let (t, e, u, _o, _s, page) = fixture();
    let carol = u[2];
    assert!(e.check(t, carol, "view", &page)); // via space.view
}

#[test]
fn page_grant_does_not_bubble_up_to_space() {
    // Guest scoping: a page editor must NOT gain rights on the parent space.
    let (t, e, u, _o, space, page) = fixture();
    let dave = u[3];
    assert!(e.check(t, dave, "edit", &page));
    assert!(!e.check(t, dave, "view", &space));
    assert!(!e.check(t, dave, "edit", &space));
}

#[test]
fn group_membership_grants_access() {
    let (t, e, u, _o, space, page) = fixture();
    let erin = u[4];
    assert!(e.check(t, erin, "view", &space)); // group G viewer, erin ∈ G
    assert!(e.check(t, erin, "view", &page)); // and inherited down
    assert!(!e.check(t, erin, "edit", &space));
}

#[test]
fn unrelated_user_is_denied() {
    let (t, e, u, _o, space, page) = fixture();
    let frank = u[5];
    assert!(!e.check(t, frank, "view", &space));
    assert!(!e.check(t, frank, "view", &page));
}

#[test]
fn grants_do_not_cross_tenants() {
    let (t, e, u, _o, space, _p) = fixture();
    let alice = u[0];
    let other_tenant = id(200);
    assert!(e.check(t, alice, "view", &space));
    assert!(!e.check(other_tenant, alice, "view", &space));
}

#[test]
fn private_page_hides_from_space_members_but_not_managers() {
    // org O ⊃ space S ⊃ private page P.
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let page = oref("page", 3);
    let (alice, olga, carol, bob, dave) = (id(10), id(11), id(12), id(13), id(14));

    let mut store = MemStore::with(vec![
        Tuple::object(t, space.clone(), "parent", org.clone()),
        Tuple::object(t, page.clone(), "parent", space.clone()),
        Tuple::user(t, org.clone(), "admin", alice),
        Tuple::user(t, org, "member", bob),
        Tuple::user(t, space.clone(), "owner", olga),
        Tuple::user(t, space.clone(), "viewer", carol),
        Tuple::user(t, page.clone(), "editor", dave),
    ]);
    store.set_flag(page.clone(), "private");
    let e = Engine::new(store, ExamplePolicy);

    // Managers (org admin, space owner) still reach the private page.
    assert!(
        e.check(t, alice, "view", &page),
        "org admin keeps governance view"
    );
    assert!(
        e.check(t, alice, "edit", &page),
        "org admin keeps governance edit"
    );
    assert!(e.check(t, olga, "view", &page), "space owner keeps view");
    assert!(e.check(t, olga, "edit", &page), "space owner keeps edit");

    // General space members lose inherited access to a private page.
    assert!(
        e.check(t, carol, "view", &space),
        "carol can still view the space"
    );
    assert!(
        !e.check(t, carol, "view", &page),
        "but not the private page"
    );
    assert!(
        !e.check(t, bob, "view", &page),
        "org member can't view private page"
    );

    // Direct grants on the page still work.
    assert!(e.check(t, dave, "view", &page), "direct editor views");
    assert!(e.check(t, dave, "edit", &page), "direct editor edits");
}

#[test]
fn private_space_hides_from_org_members_but_not_admins() {
    // org O ⊃ private space S ⊃ page P.
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let page = oref("page", 3);
    let (alice, bob, carol) = (id(10), id(11), id(12));

    let mut store = MemStore::with(vec![
        Tuple::object(t, space.clone(), "parent", org.clone()),
        Tuple::object(t, page.clone(), "parent", space.clone()),
        Tuple::user(t, org.clone(), "admin", alice),
        Tuple::user(t, org, "member", bob),
        Tuple::user(t, space.clone(), "viewer", carol),
    ]);
    store.set_flag(space.clone(), "private");
    let e = Engine::new(store, ExamplePolicy);

    // Org admin still reaches the private space and its pages.
    assert!(
        e.check(t, alice, "view", &space),
        "admin keeps view of private space"
    );
    assert!(e.check(t, alice, "view", &page), "and of pages inside it");

    // A plain org member no longer inherits view of a private space.
    let org = oref("org", 1);
    assert!(e.check(t, bob, "view", &org), "bob can still view the org");
    assert!(
        !e.check(t, bob, "view", &space),
        "but not the private space"
    );
    assert!(!e.check(t, bob, "view", &page), "nor pages within it");

    // A direct space grant still works (scoped guest).
    assert!(
        e.check(t, carol, "view", &space),
        "direct viewer reaches private space"
    );
    assert!(
        e.check(t, carol, "view", &page),
        "and inherits to its pages"
    );
}

#[test]
fn public_page_still_inherits_view() {
    // Same shape, but the page is NOT private: carol/bob regain inherited view.
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let page = oref("page", 3);
    let (carol, bob) = (id(12), id(13));
    let e = Engine::new(
        MemStore::with(vec![
            Tuple::object(t, space.clone(), "parent", org.clone()),
            Tuple::object(t, page.clone(), "parent", space.clone()),
            Tuple::user(t, org, "member", bob),
            Tuple::user(t, space, "viewer", carol),
        ]),
        ExamplePolicy,
    );
    assert!(e.check(t, carol, "view", &page));
    assert!(e.check(t, bob, "view", &page));
}

#[test]
fn nested_groups_resolve() {
    // inner ⊂ outer; outer is viewer on space; user is member of inner.
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let inner = oref("group", 5);
    let outer = oref("group", 6);
    let user = id(20);
    let store = MemStore::with(vec![
        Tuple::object(t, space.clone(), "parent", org),
        Tuple::userset(t, space.clone(), "viewer", outer.clone(), "member"),
        // inner#member are members of outer.
        Tuple::userset(t, outer, "member", inner.clone(), "member"),
        Tuple::user(t, inner, "member", user),
    ]);
    let e = Engine::new(store, ExamplePolicy);
    assert!(e.check(t, user, "view", &space));
}

// Guard against a non-obvious wiring mistake: an unknown object type or
// permission must deny (fail-closed), not panic or leak access.
#[test]
fn unknown_type_or_permission_denies() {
    let (t, e, u, _o, space, _p) = fixture();
    let alice = u[0];
    assert!(
        !e.check(t, alice, "delete", &space),
        "unknown permission denies"
    );
    let widget = oref("widget", 9);
    assert!(
        !e.check(t, alice, "view", &widget),
        "unknown object type denies"
    );
}

// Membership resolution must terminate on a cycle (A∈B, B∈A).
#[test]
fn group_cycle_terminates() {
    let t = id(100);
    let org = oref("org", 1);
    let space = oref("space", 2);
    let a = oref("group", 7);
    let b = oref("group", 8);
    let loner = id(21);
    let store = MemStore::with(vec![
        Tuple::object(t, space.clone(), "parent", org),
        Tuple::userset(t, space.clone(), "viewer", a.clone(), "member"),
        Tuple::userset(t, a.clone(), "member", b.clone(), "member"),
        Tuple::userset(t, b, "member", a, "member"),
    ]);
    let e = Engine::new(store, ExamplePolicy);
    assert!(
        !e.check(t, loner, "view", &space),
        "cycle must terminate and deny"
    );
}
