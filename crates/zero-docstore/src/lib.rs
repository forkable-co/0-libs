//! The 0 suite's shared **content plane**.
//!
//! One deployment holds documents once and lets every app act on them, rather
//! than each app owning its own silo of bytes. The design is recorded in
//! `platform-content-and-capabilities.md` (0-contrib); this crate is its Phase 0:
//! **document identity + renditions + lineage behind one store**, promoted out of
//! pdf0's per-app `DocumentStore` seam (pdf0 ADR 0001) so the whole suite shares
//! it.
//!
//! # Model
//!
//! - A [`Document`] is one logical object with a stable id, owned by a **tenant**
//!   (the suite-wide org). It is not owned by an app.
//! - A document holds one or more **renditions** — a format-tagged body
//!   ([`Rendition`]), e.g. a `docx` source, a `pdf` derived from it, a
//!   `pdf/signed` derived from that. Each rendition carries [`Provenance`]: the
//!   capability that produced it and the rendition it was derived from, so the
//!   chain is auditable and "the signed PDF of this contract" is addressable.
//!
//! # What this crate does and does not enforce
//!
//! - **Tenant isolation is structural (RLS).** Every table carries `tenant_id`,
//!   declares `force row level security`, and is keyed on `app.tenant_id`
//!   (`security.md`). Callers open a tenant-scoped transaction through
//!   [`zero_tenant`]; [`DocStore`] does this for them.
//! - **Authorization sits *above* the store.** Whether *this user* may view or
//!   edit *this document* is the caller's `zero-authz` check, exactly as in pdf0
//!   today — the store enforces only tenancy. Keeping authz above the store is
//!   what lets the same document be reached from any app's surface.
//!
//! # Bytes: inline today, a blob seam next
//!
//! v0 stores rendition bytes **inline** (a `bytea` column), preserving pdf0's
//! turnkey Postgres behaviour. The external blob seam — a `BlobStore` over
//! Apache OpenDAL (S3 / WebDAV / filesystem), per the design doc — is the next
//! slice; it moves bytes out while the metadata plane above stays the security
//! boundary. This module says so plainly rather than shipping an unused trait.

mod store;

pub use store::DocStore;

use uuid::Uuid;

/// A document's stable, suite-wide identity.
pub type DocumentId = Uuid;
/// A single rendition's id.
pub type RenditionId = Uuid;

/// Where a rendition came from — its lineage.
///
/// A source rendition (an upload, or a document authored in place) has no
/// producer and no parent. A derived rendition names the capability that made it
/// and the rendition it was derived from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Provenance {
    /// The capability/command that produced this rendition (e.g. `doc.render`,
    /// `pdf.sign`), or `None` for a source rendition.
    pub produced_by: Option<String>,
    /// The rendition this one was derived from, or `None` for a source rendition.
    pub derived_from: Option<RenditionId>,
}

impl Provenance {
    /// A source rendition: no producer, no parent.
    pub fn source() -> Self {
        Self::default()
    }

    /// A rendition produced by `capability` from `parent`.
    pub fn derived(capability: impl Into<String>, parent: RenditionId) -> Self {
        Self {
            produced_by: Some(capability.into()),
            derived_from: Some(parent),
        }
    }
}

/// A document's metadata, without any rendition bytes.
#[derive(Debug, Clone)]
pub struct Document {
    pub id: DocumentId,
    pub title: String,
    /// `created_at` rendered as `YYYY-MM-DD HH:MM:SS` (UTC), as apps surface it.
    pub created_at: String,
}

/// One rendition's metadata, without its bytes.
#[derive(Debug, Clone)]
pub struct Rendition {
    pub id: RenditionId,
    pub document: DocumentId,
    /// The gateway format id this body is in (`pdf`, `docx`, `pdf/signed`, …).
    /// Opaque to the store; the app's format gateway interprets it.
    pub format: String,
    /// Length of the stored body in bytes.
    pub byte_len: i64,
    /// Optimistic-concurrency version, per `(document, format)`. A freshly
    /// created rendition is at version 1.
    pub version: i64,
    /// Lineage: how this rendition came to be.
    pub provenance: Provenance,
    /// `created_at` rendered as `YYYY-MM-DD HH:MM:SS` (UTC).
    pub created_at: String,
}

/// A rendition's metadata together with its bytes.
#[derive(Debug, Clone)]
pub struct RenditionBody {
    pub rendition: Rendition,
    pub bytes: Vec<u8>,
}

/// Outcome of a guarded [`DocStore::put_rendition`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Written {
    /// Persisted; the new stored version of the rendition.
    Ok(i64),
    /// The stored version no longer matched `expected` — another writer moved it
    /// first. Not an error: the caller resyncs (a stateless write returns 409).
    Conflict,
}

/// This crate's error. A library crate exposes its own error (`rust.md` §7); the
/// app maps it onto its HTTP/CLI result.
#[derive(Debug, thiserror::Error)]
pub enum DocError {
    /// A database error from the underlying store.
    #[error("docstore database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, DocError>;

/// DDL for the content plane. Idempotent (`create … if not exists`); run it from
/// your migrations. Every table is tenant-scoped under RLS keyed on
/// `app.tenant_id` (`security.md`), so a tenant can never see another's rows.
///
/// A permissive `using` policy with no explicit `with check` applies the same
/// predicate to inserted/updated rows, so a row whose `tenant_id` does not match
/// `app.tenant_id` can be neither read nor written.
pub const MIGRATION_SQL: &str = "\
create table if not exists documents (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null,
    title       text not null,
    created_at  timestamptz not null default now()
);
alter table documents enable row level security;
alter table documents force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'documents' and policyname = 'documents_tenant') then
        create policy documents_tenant on documents
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;

create table if not exists renditions (
    id            uuid primary key default gen_random_uuid(),
    tenant_id     uuid not null,
    document_id   uuid not null references documents(id) on delete cascade,
    format        text not null,
    bytes         bytea not null,
    byte_len      bigint not null,
    version       bigint not null default 1,
    produced_by   text,
    derived_from  uuid references renditions(id) on delete set null,
    created_at    timestamptz not null default now(),
    unique (document_id, format)
);
alter table renditions enable row level security;
alter table renditions force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'renditions' and policyname = 'renditions_tenant') then
        create policy renditions_tenant on renditions
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;
create index if not exists renditions_document on renditions (document_id);
";

#[cfg(test)]
mod tests {
    use super::*;

    // Provenance distinguishes a source rendition from a derived one — the data
    // the lineage chain is built from.
    #[test]
    fn provenance_source_vs_derived() {
        let src = Provenance::source();
        assert!(src.produced_by.is_none() && src.derived_from.is_none());

        let parent = Uuid::new_v4();
        let der = Provenance::derived("pdf.sign", parent);
        assert_eq!(der.produced_by.as_deref(), Some("pdf.sign"));
        assert_eq!(der.derived_from, Some(parent));
    }

    // The migration keeps tenant isolation structural: both content tables force
    // RLS and key their policy on `app.tenant_id`.
    #[test]
    fn migration_forces_rls_on_every_table() {
        for table in ["documents", "renditions"] {
            assert!(
                MIGRATION_SQL.contains(&format!("alter table {table} force row level security")),
                "{table} must force RLS"
            );
        }
        assert_eq!(
            MIGRATION_SQL
                .matches("current_setting('app.tenant_id', true)")
                .count(),
            2,
            "each table's policy keys on app.tenant_id"
        );
    }
}
