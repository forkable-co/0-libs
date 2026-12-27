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
//! # Two planes: metadata and bytes
//!
//! Rendition **metadata** (identity, format, version, lineage) lives in Postgres
//! under RLS — the security boundary. Rendition **bytes** go through a
//! [`BlobStore`] seam, addressed by an opaque, tenant-namespaced, **versioned**
//! key `tenant/rendition/version`. Because a key is only learnable by first
//! reading an RLS-scoped metadata row, the metadata plane gates the blob plane.
//!
//! Keys are **immutable**: a new version writes a new blob rather than
//! overwriting, so the metadata row (its `version`, committed under optimistic
//! concurrency) is the single source of truth — a write that loses the version
//! race leaves no live metadata pointing at its blob, and the previous blob is
//! untouched. This keeps writes consistent even when the blob store is *not*
//! transactional with Postgres (e.g. S3), at the cost of superseded blobs that a
//! best-effort delete clears (orphan sweeping is future work).
//!
//! Two [`BlobStore`] implementations ship: [`PgBlobStore`] (turnkey — bytes in an
//! RLS `blobs` table, so a Postgres-only deployment needs no object store and
//! tenant data stays under RLS per `security.md`) and [`OpenDalBlobStore`] (an
//! Apache OpenDAL `Operator` — S3 / WebDAV / filesystem / Azure Blob / GCS …).
//! An app picks a backend without the content plane changing.

mod blob;
mod store;

pub use blob::{BlobStore, OpenDalBlobStore, PgBlobStore};
pub use store::DocStore;

use uuid::Uuid;

/// A document's stable, suite-wide identity.
pub type DocumentId = Uuid;
/// A single rendition's id.
pub type RenditionId = Uuid;
/// A folder's id.
pub type FolderId = Uuid;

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

/// A folder in the document tree. Folders nest via [`Folder::parent`] (`None` at
/// the root) and hold documents; a document's placement is its `folder_id`
/// (`None` at the root). Folders are an organising layer for an app like a file
/// browser — authorization still attaches to the `folder`/`document` objects in
/// the app's `zero-authz` schema, with documents inheriting from their folder.
#[derive(Debug, Clone)]
pub struct Folder {
    pub id: FolderId,
    /// The parent folder, or `None` at the root.
    pub parent: Option<FolderId>,
    pub name: String,
    /// App-specific metadata as JSON (`{}` when none).
    pub meta: serde_json::Value,
    /// `created_at` rendered as `YYYY-MM-DD HH:MM:SS` (UTC).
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
    /// Format-specific metadata the producing app attaches, as JSON — e.g. a PDF's
    /// `page_count`, a document's word count, a workbook's sheet count. Opaque to
    /// the store; `{}` when none. One generic facility so apps need no bespoke
    /// side-tables for their per-format metadata.
    pub meta: serde_json::Value,
    /// `created_at` rendered as `YYYY-MM-DD HH:MM:SS` (UTC).
    pub created_at: String,
}

/// A rendition's metadata together with its bytes.
#[derive(Debug, Clone)]
pub struct RenditionBody {
    pub rendition: Rendition,
    pub bytes: Vec<u8>,
}

/// The body to persist for a `(document, format)` rendition: its bytes plus the
/// lineage and format metadata to record. Bundled so [`DocStore::put_rendition`]
/// stays a small call rather than a long positional argument list.
pub struct RenditionWrite<'a> {
    /// The gateway format id (`pdf`, `docx`, `pdf/signed`, …).
    pub format: &'a str,
    /// The rendition body.
    pub bytes: &'a [u8],
    /// Lineage for this rendition.
    pub provenance: &'a Provenance,
    /// Format-specific metadata as JSON (e.g. `{"page_count": 3}`); `&Value::Null`
    /// or an empty object for none.
    pub meta: &'a serde_json::Value,
    /// An opaque, app-defined id for *who* made this version (e.g. a user id),
    /// recorded in the version history. `None` when the app doesn't track it.
    pub actor: Option<Uuid>,
    /// Whether this write is a **kept revision** (`true`) or a working-copy
    /// **overwrite** (`false`). A kept revision is retained in the version history
    /// forever and is never GC'd; an overwrite replaces the current bytes and the
    /// previous *working-copy* blob is discarded, leaving history untouched. An
    /// editor autosaves with `false` and keeps a revision (a "Save version"
    /// action) with `true`, so frequent saves don't flood history; a file upload
    /// store sets `true` per upload. (The initial version from
    /// [`DocStore::insert_rendition_in`] is always kept as the baseline.)
    pub retain: bool,
}

/// One entry in a rendition's version history: a past (or current) version with
/// its size, lineage, who wrote it and when. Bytes for version `v` are fetched
/// with [`DocStore::read_version`]. Versions are retained — a new version never
/// overwrites an old one's bytes — so an app can show history and restore.
#[derive(Debug, Clone)]
pub struct Version {
    pub version: i64,
    pub byte_len: i64,
    /// The capability that produced this version, if any.
    pub produced_by: Option<String>,
    /// The app-defined actor (e.g. user id) that wrote this version, if tracked.
    pub actor: Option<Uuid>,
    /// When this version was written, `YYYY-MM-DD HH:MM:SS` (UTC).
    pub created_at: String,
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
    /// An error from the [`BlobStore`] backing rendition bytes (e.g. an object
    /// store). Carries the backend's message; the variant lets a non-Postgres
    /// blob store report failures through this crate's one error type.
    #[error("docstore blob store error: {0}")]
    Blob(String),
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
create table if not exists folders (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null,
    parent_id   uuid references folders(id) on delete set null,
    name        text not null,
    meta        jsonb not null default '{}',
    created_at  timestamptz not null default now()
);
alter table folders enable row level security;
alter table folders force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'folders' and policyname = 'folders_tenant') then
        create policy folders_tenant on folders
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;
create index if not exists folders_parent on folders (parent_id);

create table if not exists documents (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null,
    title       text not null,
    folder_id   uuid references folders(id) on delete set null,
    created_at  timestamptz not null default now()
);
-- Additive upgrade for a documents table created before folders existed.
alter table documents add column if not exists folder_id uuid references folders(id) on delete set null;
alter table documents enable row level security;
alter table documents force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'documents' and policyname = 'documents_tenant') then
        create policy documents_tenant on documents
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;
create index if not exists documents_folder on documents (folder_id);

create table if not exists renditions (
    id            uuid primary key default gen_random_uuid(),
    tenant_id     uuid not null,
    document_id   uuid not null references documents(id) on delete cascade,
    format        text not null,
    byte_len      bigint not null,
    version       bigint not null default 1,
    produced_by   text,
    derived_from  uuid references renditions(id) on delete set null,
    meta          jsonb not null default '{}',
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

create table if not exists rendition_versions (
    rendition_id uuid not null references renditions(id) on delete cascade,
    tenant_id    uuid not null,
    version      bigint not null,
    byte_len     bigint not null,
    produced_by  text,
    actor        uuid,
    meta         jsonb not null default '{}',
    created_at   timestamptz not null default now(),
    primary key (rendition_id, version)
);
alter table rendition_versions enable row level security;
alter table rendition_versions force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'rendition_versions' and policyname = 'rendition_versions_tenant') then
        create policy rendition_versions_tenant on rendition_versions
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;

create table if not exists blobs (
    key        text primary key,
    tenant_id  uuid not null,
    bytes      bytea not null
);
alter table blobs enable row level security;
alter table blobs force row level security;
do $$ begin
    if not exists (select 1 from pg_policies where tablename = 'blobs' and policyname = 'blobs_tenant') then
        create policy blobs_tenant on blobs
            using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
    end if;
end $$;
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

    // The migration keeps tenant isolation structural: every content table forces
    // RLS and keys its policy on `app.tenant_id`.
    #[test]
    fn migration_forces_rls_on_every_table() {
        for table in [
            "folders",
            "documents",
            "renditions",
            "rendition_versions",
            "blobs",
        ] {
            assert!(
                MIGRATION_SQL.contains(&format!("alter table {table} force row level security")),
                "{table} must force RLS"
            );
        }
        assert_eq!(
            MIGRATION_SQL
                .matches("current_setting('app.tenant_id', true)")
                .count(),
            5,
            "each table's policy keys on app.tenant_id"
        );
    }
}
