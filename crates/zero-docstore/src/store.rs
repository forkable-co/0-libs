//! The [`DocStore`] facade: document + rendition operations. Metadata runs inside
//! a tenant-scoped transaction so Row-Level Security applies to every statement;
//! rendition bytes go through a [`BlobStore`](crate::BlobStore).
//!
//! Methods take `tenant: Uuid` and open their own [`zero_tenant::begin_tenant`]
//! transactions, mirroring pdf0's current `DocumentStore` so an app's migration is
//! a near-mechanical swap. Authorization (may this user touch this document?) is
//! the caller's `zero-authz` check, above this store.
//!
//! No metadata transaction is held open across a blob call, so the store needs
//! only one pooled connection at a time. A write is **blob-first**: bytes land at
//! a fresh versioned key, then the metadata insert/update is guarded on the
//! version; if that guard loses the race it returns [`Written::Conflict`] with no
//! live metadata pointing at the just-written blob (a harmless orphan), and the
//! previous blob untouched.

use std::sync::Arc;

use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;
use zero_tenant::begin_tenant;

use crate::blob::{BlobStore, PgBlobStore, blob_key};
use crate::{
    DocError, Document, DocumentId, Folder, FolderId, Provenance, Rendition, RenditionBody,
    RenditionId, RenditionWrite, Result, Version, Written,
};

/// A store for documents and their renditions: metadata in Postgres (RLS), bytes
/// behind a [`BlobStore`]. Cheap to clone.
#[derive(Clone)]
pub struct DocStore {
    pool: PgPool,
    blobs: Arc<dyn BlobStore>,
}

fn row_to_rendition(r: &sqlx::postgres::PgRow) -> Rendition {
    Rendition {
        id: r.get("id"),
        document: r.get("document_id"),
        format: r.get("format"),
        byte_len: r.get("byte_len"),
        version: r.get("version"),
        provenance: Provenance {
            produced_by: r.get("produced_by"),
            derived_from: r.get("derived_from"),
        },
        meta: r.get("meta"),
        created_at: r.get("created_at"),
    }
}

/// The fields of one version-history row (the `(rendition, tenant)` identity is
/// passed separately to [`record_version`]).
struct VersionRow<'a> {
    version: i64,
    byte_len: i64,
    produced_by: &'a Option<String>,
    actor: Option<Uuid>,
    meta: &'a serde_json::Value,
}

/// Append a row to a rendition's retained version history. Called on every write
/// (create and each update) within the writing transaction.
async fn record_version(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    rendition: Uuid,
    row: VersionRow<'_>,
) -> Result<()> {
    sqlx::query(
        "insert into rendition_versions \
         (rendition_id, tenant_id, version, byte_len, produced_by, actor, meta) \
         values ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(rendition)
    .bind(tenant)
    .bind(row.version)
    .bind(row.byte_len)
    .bind(row.produced_by)
    .bind(row.actor)
    .bind(row.meta)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl DocStore {
    /// Wrap a metadata pool and a blob store. The pool must connect as a
    /// `NOSUPERUSER` role so RLS is never bypassed (`security.md`).
    pub fn new(pool: PgPool, blobs: Arc<dyn BlobStore>) -> Self {
        Self { pool, blobs }
    }

    /// The turnkey configuration: metadata and bytes in the same Postgres, bytes
    /// via [`PgBlobStore`].
    pub fn with_pg_blobs(pool: PgPool) -> Self {
        let blobs = Arc::new(PgBlobStore::new(pool.clone()));
        Self::new(pool, blobs)
    }

    /// Create an empty document owned by `tenant`; returns its id. Renditions are
    /// added with [`DocStore::put_rendition`].
    pub async fn create_document(&self, tenant: Uuid, title: &str) -> Result<DocumentId> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let id: Uuid = sqlx::query_scalar(
            "insert into documents (tenant_id, title) values ($1, $2) returning id",
        )
        .bind(tenant)
        .bind(title)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Insert a document **within the caller's transaction** (no commit) and return
    /// its id, so an app can compose document creation with its own writes — e.g. an
    /// authz owner-grant — in one atomic unit. The caller opened the transaction
    /// (tenant-scoped via [`zero_tenant::begin_tenant`], same `tenant`) and commits
    /// it. Pair with [`DocStore::insert_rendition_in`].
    pub async fn create_document_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: Uuid,
        title: &str,
    ) -> Result<DocumentId> {
        let id: Uuid = sqlx::query_scalar(
            "insert into documents (tenant_id, title) values ($1, $2) returning id",
        )
        .bind(tenant)
        .bind(title)
        .fetch_one(&mut **tx)
        .await?;
        Ok(id)
    }

    /// Insert a new (version 1) rendition **within the caller's transaction**,
    /// writing its bytes to the blob store first (blob-first: a rollback orphans
    /// only bytes, never leaves dangling metadata). Returns the rendition id. For
    /// composing a document's initial rendition into an atomic create alongside
    /// [`DocStore::create_document_in`] and the caller's own writes; later edits use
    /// [`DocStore::put_rendition`]. The `(document, format)` pair must not already
    /// exist (it is a fresh document's first rendition).
    pub async fn insert_rendition_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: Uuid,
        document: DocumentId,
        write: RenditionWrite<'_>,
    ) -> Result<RenditionId> {
        // The first version is always kept as the baseline, so `retain` is not
        // consulted here.
        let RenditionWrite {
            format,
            bytes,
            provenance,
            meta,
            actor,
            retain: _,
        } = write;
        let rid = Uuid::new_v4();
        let byte_len = bytes.len() as i64;
        self.blobs
            .put(tenant, &blob_key(tenant, rid, 1), bytes)
            .await?;
        sqlx::query(
            "insert into renditions \
             (id, tenant_id, document_id, format, byte_len, version, produced_by, derived_from, meta) \
             values ($1, $2, $3, $4, $5, 1, $6, $7, $8)",
        )
        .bind(rid)
        .bind(tenant)
        .bind(document)
        .bind(format)
        .bind(byte_len)
        .bind(&provenance.produced_by)
        .bind(provenance.derived_from)
        .bind(meta)
        .execute(&mut **tx)
        .await?;
        record_version(
            tx,
            tenant,
            rid,
            VersionRow {
                version: 1,
                byte_len,
                produced_by: &provenance.produced_by,
                actor,
                meta,
            },
        )
        .await?;
        Ok(rid)
    }

    /// Persist a [`RenditionWrite`] for the `(document, format)` rendition under
    /// optimistic concurrency. `expected` is the version the caller last saw; pass
    /// `0` to create a rendition that must not already exist. On a version mismatch
    /// the call makes no change to live metadata and returns [`Written::Conflict`].
    pub async fn put_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        write: RenditionWrite<'_>,
        expected: i64,
    ) -> Result<Written> {
        let RenditionWrite {
            format,
            bytes,
            provenance,
            meta,
            actor,
            retain,
        } = write;
        // Current (id, version), read in a short transaction we then drop — no
        // connection is held across the blob write.
        let current: Option<(Uuid, i64)> = {
            let mut tx = begin_tenant(&self.pool, tenant).await?;
            sqlx::query_as(
                "select id, version from renditions where document_id = $1 and format = $2",
            )
            .bind(document)
            .bind(format)
            .fetch_optional(&mut *tx)
            .await?
        };

        let byte_len = bytes.len() as i64;
        match current {
            None if expected == 0 => {
                let rid = Uuid::new_v4();
                self.blobs
                    .put(tenant, &blob_key(tenant, rid, 1), bytes)
                    .await?;
                let mut tx = begin_tenant(&self.pool, tenant).await?;
                let affected = sqlx::query(
                    "insert into renditions \
                     (id, tenant_id, document_id, format, byte_len, version, produced_by, derived_from, meta) \
                     values ($1, $2, $3, $4, $5, 1, $6, $7, $8) \
                     on conflict (document_id, format) do nothing",
                )
                .bind(rid)
                .bind(tenant)
                .bind(document)
                .bind(format)
                .bind(byte_len)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
                .bind(meta)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if affected == 0 {
                    // Another writer created this rendition between our read and
                    // now; our blob is an orphan at an id no metadata references.
                    return Ok(Written::Conflict);
                }
                record_version(
                    &mut tx,
                    tenant,
                    rid,
                    VersionRow {
                        version: 1,
                        byte_len,
                        produced_by: &provenance.produced_by,
                        actor,
                        meta,
                    },
                )
                .await?;
                tx.commit().await?;
                Ok(Written::Ok(1))
            }
            Some((rid, v)) if v == expected => {
                let next = v + 1;
                self.blobs
                    .put(tenant, &blob_key(tenant, rid, next), bytes)
                    .await?;
                let mut tx = begin_tenant(&self.pool, tenant).await?;
                let affected = sqlx::query(
                    "update renditions set byte_len = $1, version = $2, produced_by = $3, \
                     derived_from = $4, meta = $5 where document_id = $6 and format = $7 and version = $8",
                )
                .bind(byte_len)
                .bind(next)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
                .bind(meta)
                .bind(document)
                .bind(format)
                .bind(v)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if affected == 0 {
                    // Lost the version race since our read; nothing committed, the
                    // new-version blob is an orphan, the previous one is untouched.
                    return Ok(Written::Conflict);
                }
                // Keep this version in history only when asked (a deliberate
                // revision); an autosave/overwrite leaves history untouched.
                if retain {
                    record_version(
                        &mut tx,
                        tenant,
                        rid,
                        VersionRow {
                            version: next,
                            byte_len,
                            produced_by: &provenance.produced_by,
                            actor,
                            meta,
                        },
                    )
                    .await?;
                }
                // Was the version we just superseded a kept revision? If not, it is
                // working-copy churn to discard; if so, its bytes stay in history.
                let prev_kept: Option<i32> = sqlx::query_scalar(
                    "select 1 from rendition_versions where rendition_id = $1 and version = $2",
                )
                .bind(rid)
                .bind(v)
                .fetch_optional(&mut *tx)
                .await?;
                tx.commit().await?;
                if prev_kept.is_none() {
                    // Best-effort GC of the superseded working-copy blob.
                    let _ = self.blobs.delete(tenant, &blob_key(tenant, rid, v)).await;
                }
                Ok(Written::Ok(next))
            }
            _ => Ok(Written::Conflict),
        }
    }

    /// A rendition's metadata and bytes, or `None` if the `(document, format)`
    /// pair does not exist in the caller's tenant.
    pub async fn read_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
    ) -> Result<Option<RenditionBody>> {
        let rendition = match self.head_rendition(tenant, document, format).await? {
            Some(r) => r,
            None => return Ok(None),
        };
        let key = blob_key(tenant, rendition.id, rendition.version);
        match self.blobs.get(tenant, &key).await? {
            Some(bytes) => Ok(Some(RenditionBody { rendition, bytes })),
            None => Err(DocError::Blob(format!(
                "rendition {} metadata exists but its blob {key} is missing",
                rendition.id
            ))),
        }
    }

    /// The version history of the `(document, format)` rendition, newest first:
    /// every version ever written, with its size, lineage, actor and timestamp.
    /// Empty if the rendition does not exist in the tenant.
    pub async fn list_versions(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
    ) -> Result<Vec<Version>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select rv.version, rv.byte_len, rv.produced_by, rv.actor, \
             to_char(rv.created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from rendition_versions rv join renditions r on r.id = rv.rendition_id \
             where r.document_id = $1 and r.format = $2 order by rv.version desc",
        )
        .bind(document)
        .bind(format)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows
            .iter()
            .map(|r| Version {
                version: r.get("version"),
                byte_len: r.get("byte_len"),
                produced_by: r.get("produced_by"),
                actor: r.get("actor"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    /// The bytes of a specific past (or current) `version` of the
    /// `(document, format)` rendition, or `None` if that version does not exist in
    /// the tenant. An app composes "restore" by reading an old version and writing
    /// it back with [`DocStore::put_rendition`].
    pub async fn read_version(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
        version: i64,
    ) -> Result<Option<Vec<u8>>> {
        // Resolve the rendition id and confirm the version exists (RLS-scoped),
        // then fetch that version's immutable blob.
        let rid: Option<Uuid> = {
            let mut tx = begin_tenant(&self.pool, tenant).await?;
            sqlx::query_scalar(
                "select r.id from rendition_versions rv join renditions r on r.id = rv.rendition_id \
                 where r.document_id = $1 and r.format = $2 and rv.version = $3",
            )
            .bind(document)
            .bind(format)
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?
        };
        let rid = match rid {
            Some(r) => r,
            None => return Ok(None),
        };
        let key = blob_key(tenant, rid, version);
        match self.blobs.get(tenant, &key).await? {
            Some(bytes) => Ok(Some(bytes)),
            None => Err(DocError::Blob(format!(
                "version {version} of rendition {rid} is recorded but its blob {key} is missing"
            ))),
        }
    }

    /// A rendition's metadata without its bytes, or `None`.
    pub async fn head_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
    ) -> Result<Option<Rendition>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let row = sqlx::query(
            "select id, document_id, format, byte_len, version, produced_by, derived_from, meta, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from renditions where document_id = $1 and format = $2",
        )
        .bind(document)
        .bind(format)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row.map(|r| row_to_rendition(&r)))
    }

    /// Every document in the tenant, newest first. Per-document authorization
    /// filtering is the caller's job (RLS has already scoped to the tenant).
    pub async fn list_documents(&self, tenant: Uuid) -> Result<Vec<Document>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select id, title, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from documents order by created_at desc",
        )
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows
            .iter()
            .map(|r| Document {
                id: r.get("id"),
                title: r.get("title"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    /// One document's metadata by id, or `None` if it does not exist in the
    /// caller's tenant.
    pub async fn document(&self, tenant: Uuid, id: DocumentId) -> Result<Option<Document>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let row = sqlx::query(
            "select id, title, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from documents where id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row.map(|r| Document {
            id: r.get("id"),
            title: r.get("title"),
            created_at: r.get("created_at"),
        }))
    }

    /// Every document in the tenant paired with its rendition in `format` (if any),
    /// newest document first — one query, so a listing that needs both the document
    /// and (say) its `pdf` rendition's `meta`/size does not fan out to N round-trips.
    pub async fn list_documents_with(
        &self,
        tenant: Uuid,
        format: &str,
    ) -> Result<Vec<(Document, Option<Rendition>)>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select d.id as d_id, d.title as d_title, \
             to_char(d.created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as d_created_at, \
             r.id as r_id, r.format as r_format, r.byte_len as r_byte_len, r.version as r_version, \
             r.produced_by as r_produced_by, r.derived_from as r_derived_from, r.meta as r_meta, \
             to_char(r.created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as r_created_at \
             from documents d left join renditions r on r.document_id = d.id and r.format = $1 \
             order by d.created_at desc",
        )
        .bind(format)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let document = Document {
                    id: r.get("d_id"),
                    title: r.get("d_title"),
                    created_at: r.get("d_created_at"),
                };
                // The rendition columns are null only when the left join found no
                // rendition in `format`; when `r_id` is present they are all set.
                let rendition = r.get::<Option<Uuid>, _>("r_id").map(|id| Rendition {
                    id,
                    document: document.id,
                    format: r.get("r_format"),
                    byte_len: r.get("r_byte_len"),
                    version: r.get("r_version"),
                    provenance: Provenance {
                        produced_by: r.get("r_produced_by"),
                        derived_from: r.get("r_derived_from"),
                    },
                    meta: r.get("r_meta"),
                    created_at: r.get("r_created_at"),
                });
                (document, rendition)
            })
            .collect())
    }

    /// Every rendition of a document, oldest first (source before its derivations).
    pub async fn list_renditions(
        &self,
        tenant: Uuid,
        document: DocumentId,
    ) -> Result<Vec<Rendition>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select id, document_id, format, byte_len, version, produced_by, derived_from, meta, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from renditions where document_id = $1 order by created_at",
        )
        .bind(document)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows.iter().map(row_to_rendition).collect())
    }

    /// Delete a document, its renditions (cascade) and their blobs. Returns whether
    /// a document was deleted (`false` if it did not exist in the tenant). Blob
    /// deletion is best-effort; a failure leaves dead bytes, never a dangling row.
    pub async fn delete_document(&self, tenant: Uuid, document: DocumentId) -> Result<bool> {
        // Collect every blob key before the rows go away: the kept revisions plus
        // the current working-copy version (which may not be a kept revision).
        let keys: Vec<(Uuid, i64)> = {
            let mut tx = begin_tenant(&self.pool, tenant).await?;
            sqlx::query_as(
                "select rv.rendition_id, rv.version from rendition_versions rv \
                 join renditions r on r.id = rv.rendition_id where r.document_id = $1 \
                 union \
                 select id, version from renditions where document_id = $1",
            )
            .bind(document)
            .fetch_all(&mut *tx)
            .await?
        };

        let affected = {
            let mut tx = begin_tenant(&self.pool, tenant).await?;
            let n = sqlx::query("delete from documents where id = $1")
                .bind(document)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            tx.commit().await?;
            n
        };
        if affected == 0 {
            return Ok(false);
        }

        for (rid, version) in keys {
            let _ = self
                .blobs
                .delete(tenant, &blob_key(tenant, rid, version))
                .await;
        }
        Ok(true)
    }

    // ---- Folders -----------------------------------------------------------
    //
    // An organising tree over documents. A document's placement is its
    // `folder_id` (`None` = root). Deleting a folder reparents its children and
    // documents to the root (`on delete set null`) rather than destroying them,
    // so no bytes are orphaned; an app that wants a recursive delete removes the
    // documents (via `delete_document`, which clears blobs) first. Authorization
    // still lives above the store, on the `folder`/`document` objects.

    /// Create a folder under `parent` (`None` = root); returns its id.
    pub async fn create_folder(
        &self,
        tenant: Uuid,
        parent: Option<FolderId>,
        name: &str,
    ) -> Result<FolderId> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let id = self.create_folder_in(&mut tx, tenant, parent, name).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Create a folder **within the caller's transaction** (no commit), so an app
    /// can compose it with its own writes (e.g. an authz owner-grant) atomically.
    pub async fn create_folder_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        tenant: Uuid,
        parent: Option<FolderId>,
        name: &str,
    ) -> Result<FolderId> {
        let id: Uuid = sqlx::query_scalar(
            "insert into folders (tenant_id, parent_id, name) values ($1, $2, $3) returning id",
        )
        .bind(tenant)
        .bind(parent)
        .bind(name)
        .fetch_one(&mut **tx)
        .await?;
        Ok(id)
    }

    /// One folder by id, or `None` if it does not exist in the caller's tenant.
    pub async fn folder(&self, tenant: Uuid, id: FolderId) -> Result<Option<Folder>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let row = sqlx::query(
            "select id, parent_id, name, meta, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from folders where id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row.map(|r| row_to_folder(&r)))
    }

    /// The folders directly under `parent` (`None` = the root), by name.
    pub async fn list_folders(
        &self,
        tenant: Uuid,
        parent: Option<FolderId>,
    ) -> Result<Vec<Folder>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        // `is not distinct from` matches NULL to NULL, so one query serves both the
        // root (parent = None → NULL) and a named parent.
        let rows = sqlx::query(
            "select id, parent_id, name, meta, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from folders where parent_id is not distinct from $1 order by name",
        )
        .bind(parent)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows.iter().map(row_to_folder).collect())
    }

    /// Rename a folder. Returns whether a folder was renamed.
    pub async fn rename_folder(&self, tenant: Uuid, id: FolderId, name: &str) -> Result<bool> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let affected = sqlx::query("update folders set name = $1 where id = $2")
            .bind(name)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(affected > 0)
    }

    /// Delete a folder. Its subfolders and documents reparent to the root (`on
    /// delete set null`) — nothing is destroyed. Returns whether a folder was
    /// deleted.
    pub async fn delete_folder(&self, tenant: Uuid, id: FolderId) -> Result<bool> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let affected = sqlx::query("delete from folders where id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(affected > 0)
    }

    /// Move a document into `folder` (`None` = the root). Returns whether the
    /// document was moved. A non-null target must be a folder in the caller's
    /// tenant (checked under RLS), so a document can never point at another
    /// tenant's folder.
    pub async fn set_document_folder(
        &self,
        tenant: Uuid,
        document: DocumentId,
        folder: Option<FolderId>,
    ) -> Result<bool> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let affected = sqlx::query(
            "update documents set folder_id = $1 where id = $2 \
             and ($1 is null or exists (select 1 from folders where id = $1))",
        )
        .bind(folder)
        .bind(document)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(affected > 0)
    }

    /// The documents directly in `folder` (`None` = the root), newest first.
    /// Per-document authorization filtering is the caller's job.
    pub async fn list_documents_in_folder(
        &self,
        tenant: Uuid,
        folder: Option<FolderId>,
    ) -> Result<Vec<Document>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select id, title, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at \
             from documents where folder_id is not distinct from $1 order by created_at desc",
        )
        .bind(folder)
        .fetch_all(&mut *tx)
        .await?;
        Ok(rows
            .iter()
            .map(|r| Document {
                id: r.get("id"),
                title: r.get("title"),
                created_at: r.get("created_at"),
            })
            .collect())
    }
}

fn row_to_folder(r: &sqlx::postgres::PgRow) -> Folder {
    Folder {
        id: r.get("id"),
        parent: r.get("parent_id"),
        name: r.get("name"),
        meta: r.get("meta"),
        created_at: r.get("created_at"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIGRATION_SQL;
    use sqlx::postgres::PgPoolOptions;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    // The content plane's whole contract, against a real Postgres: a round-trip, a
    // lineage chain, optimistic-concurrency conflict, blob-table RLS, and tenant
    // isolation through the real query paths. Ignored by default; it needs a
    // Postgres at DATABASE_URL, connected as a NOSUPERUSER role (so `force row
    // level security` actually bites). Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role; run with --test-threads=1 (shared DB)"]
    async fn roundtrip_lineage_conflict_blobrls_and_tenant_isolation() -> TestResult {
        let pool = match test_pool().await? {
            Some(p) => p,
            None => return Ok(()),
        };

        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();

        // Round-trip: a document with a source PDF rendition carrying format
        // metadata (a PDF's page_count) in `meta`.
        let doc = store.create_document(tenant_a, "Contract").await?;
        let w = store
            .put_rendition(
                tenant_a,
                doc,
                RenditionWrite {
                    format: "pdf",
                    bytes: b"%PDF-1.7 source",
                    provenance: &Provenance::source(),
                    meta: &serde_json::json!({ "page_count": 3 }),
                    actor: None,
                    retain: false,
                },
                0,
            )
            .await?;
        assert_eq!(w, Written::Ok(1), "source rendition created at v1");

        // document() fetches the document metadata by id.
        let got = store
            .document(tenant_a, doc)
            .await?
            .expect("document exists");
        assert_eq!(got.title, "Contract");

        let body = store
            .read_rendition(tenant_a, doc, "pdf")
            .await?
            .expect("rendition exists");
        assert_eq!(
            body.bytes, b"%PDF-1.7 source",
            "bytes round-trip through the blob store"
        );
        assert_eq!(body.rendition.version, 1);
        assert_eq!(body.rendition.meta["page_count"], 3, "meta round-trips");
        assert!(
            body.rendition.provenance.produced_by.is_none(),
            "source has no producer"
        );

        // Lineage: a signed rendition derived from the source by a capability.
        let source_id = body.rendition.id;
        let w = store
            .put_rendition(
                tenant_a,
                doc,
                RenditionWrite {
                    format: "pdf/signed",
                    bytes: b"%PDF-1.7 signed",
                    provenance: &Provenance::derived("pdf.sign", source_id),
                    meta: &serde_json::json!({}),
                    actor: None,
                    retain: false,
                },
                0,
            )
            .await?;
        assert_eq!(w, Written::Ok(1));
        let signed = store
            .head_rendition(tenant_a, doc, "pdf/signed")
            .await?
            .expect("signed exists");
        assert_eq!(signed.provenance.produced_by.as_deref(), Some("pdf.sign"));
        assert_eq!(
            signed.provenance.derived_from,
            Some(source_id),
            "lineage points at the source"
        );
        assert_eq!(store.list_renditions(tenant_a, doc).await?.len(), 2);

        // Optimistic concurrency: a stale expected version is a no-op Conflict.
        let conflict = store
            .put_rendition(
                tenant_a,
                doc,
                RenditionWrite {
                    format: "pdf",
                    bytes: b"stale",
                    provenance: &Provenance::source(),
                    meta: &serde_json::json!({}),
                    actor: None,
                    retain: false,
                },
                99,
            )
            .await?;
        assert_eq!(
            conflict,
            Written::Conflict,
            "wrong expected version conflicts"
        );
        let still = store
            .read_rendition(tenant_a, doc, "pdf")
            .await?
            .expect("unchanged");
        assert_eq!(
            still.bytes, b"%PDF-1.7 source",
            "conflicted write changed nothing"
        );

        // A correct expected version advances it and the new bytes are served.
        let w = store
            .put_rendition(
                tenant_a,
                doc,
                RenditionWrite {
                    format: "pdf",
                    bytes: b"%PDF-1.7 v2",
                    provenance: &Provenance::source(),
                    meta: &serde_json::json!({ "page_count": 5 }),
                    actor: None,
                    retain: false,
                },
                1,
            )
            .await?;
        assert_eq!(w, Written::Ok(2));
        let v2 = store
            .read_rendition(tenant_a, doc, "pdf")
            .await?
            .expect("v2");
        assert_eq!(
            v2.bytes, b"%PDF-1.7 v2",
            "versioned key serves the new body"
        );
        assert_eq!(
            v2.rendition.meta["page_count"], 5,
            "an update replaces meta too"
        );

        // list_documents_with joins each document to its pdf rendition in one go.
        let listed = store.list_documents_with(tenant_a, "pdf").await?;
        assert_eq!(listed.len(), 1, "one document for tenant A");
        let (ldoc, lpdf) = &listed[0];
        assert_eq!(ldoc.title, "Contract");
        let lpdf = lpdf.as_ref().expect("has a pdf rendition");
        assert_eq!(lpdf.version, 2);
        assert_eq!(lpdf.meta["page_count"], 5, "joined rendition carries meta");

        // Blob-table RLS: tenant B cannot read tenant A's blob even by its exact key.
        let a_key = blob_key(tenant_a, source_id, 2);
        let blobs = PgBlobStore::new(pool.clone());
        assert!(
            blobs.get(tenant_a, &a_key).await?.is_some(),
            "A can read its own blob"
        );
        assert!(
            blobs.get(tenant_b, &a_key).await?.is_none(),
            "B cannot read A's blob by key"
        );

        // Tenant isolation at the metadata plane.
        assert!(
            store.list_documents(tenant_b).await?.is_empty(),
            "B sees no documents of A"
        );
        assert!(
            store.read_rendition(tenant_b, doc, "pdf").await?.is_none(),
            "B cannot read A's rendition"
        );
        assert!(
            !store.delete_document(tenant_b, doc).await?,
            "B cannot delete A's document"
        );
        assert!(
            store.read_rendition(tenant_a, doc, "pdf").await?.is_some(),
            "A's document survives B's delete"
        );

        // Cleanup: A deletes its own; renditions cascade and blobs go with them.
        assert!(store.delete_document(tenant_a, doc).await?);
        assert!(
            store.list_renditions(tenant_a, doc).await?.is_empty(),
            "renditions cascaded away"
        );
        assert!(
            blobs.get(tenant_a, &a_key).await?.is_none(),
            "blob deleted with its document"
        );
        Ok(())
    }

    // Connect, skip if superuser (RLS would not bite), run the migration. `None`
    // means the test should no-op (no DATABASE_URL, or a superuser role).
    async fn test_pool() -> std::result::Result<Option<PgPool>, Box<dyn std::error::Error>> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(u) => u,
            Err(_) => return Ok(None),
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await?;
        let is_superuser: String = sqlx::query_scalar("select current_setting('is_superuser')")
            .fetch_one(&pool)
            .await?;
        if is_superuser == "on" {
            eprintln!("skipping: RLS test needs a NOSUPERUSER role");
            return Ok(None);
        }
        sqlx::raw_sql(MIGRATION_SQL).execute(&pool).await?;
        Ok(Some(pool))
    }

    // create_document_in + insert_rendition_in compose inside one caller
    // transaction: a rollback persists nothing (so an app can keep a document and
    // its own writes — e.g. an authz owner-grant — atomic), and a commit persists
    // both the document and its initial rendition.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role; run with --test-threads=1 (shared DB)"]
    async fn compose_create_in_one_transaction() -> TestResult {
        let pool = match test_pool().await? {
            Some(p) => p,
            None => return Ok(()),
        };
        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant = Uuid::new_v4();

        // Rollback: compose a document + rendition, then drop the tx uncommitted.
        {
            let mut tx = begin_tenant(&pool, tenant).await?;
            let id = store.create_document_in(&mut tx, tenant, "Draft").await?;
            store
                .insert_rendition_in(
                    &mut tx,
                    tenant,
                    id,
                    RenditionWrite {
                        format: "pdf",
                        bytes: b"%PDF draft",
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({}),
                        actor: None,
                        retain: false,
                    },
                )
                .await?;
            // tx dropped here without commit -> rollback.
        }
        assert!(
            store.list_documents(tenant).await?.is_empty(),
            "a rolled-back compose persists no document"
        );

        // Commit: both the document and its initial rendition land atomically.
        let id = {
            let mut tx = begin_tenant(&pool, tenant).await?;
            let id = store.create_document_in(&mut tx, tenant, "Final").await?;
            store
                .insert_rendition_in(
                    &mut tx,
                    tenant,
                    id,
                    RenditionWrite {
                        format: "pdf",
                        bytes: b"%PDF final",
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({ "page_count": 1 }),
                        actor: None,
                        retain: false,
                    },
                )
                .await?;
            tx.commit().await?;
            id
        };
        let body = store
            .read_rendition(tenant, id, "pdf")
            .await?
            .expect("committed rendition is present");
        assert_eq!(body.bytes, b"%PDF final");
        assert_eq!(body.rendition.meta["page_count"], 1);
        Ok(())
    }

    // Folder tree + document placement: nesting, listing by parent/root, moving a
    // document between folder and root, and that deleting a folder reparents its
    // contents to the root rather than destroying them.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role; run with --test-threads=1 (shared DB)"]
    async fn folders_crud_and_document_placement() -> TestResult {
        let pool = match test_pool().await? {
            Some(p) => p,
            None => return Ok(()),
        };
        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant = Uuid::new_v4();

        // A nested tree: Clients / Acme.
        let clients = store.create_folder(tenant, None, "Clients").await?;
        let acme = store.create_folder(tenant, Some(clients), "Acme").await?;
        assert_eq!(
            store.folder(tenant, acme).await?.expect("acme").parent,
            Some(clients),
            "child remembers its parent"
        );

        // Listing is by parent: root shows Clients; under Clients shows Acme.
        let root = store.list_folders(tenant, None).await?;
        assert!(root.iter().any(|f| f.id == clients && f.name == "Clients"));
        assert!(
            !root.iter().any(|f| f.id == acme),
            "Acme is not at the root"
        );
        let under_clients = store.list_folders(tenant, Some(clients)).await?;
        assert_eq!(under_clients.len(), 1);
        assert_eq!(under_clients[0].id, acme);

        // A document placed into Acme lists under Acme, not at the root.
        let doc = store.create_document(tenant, "Contract").await?;
        assert!(store.set_document_folder(tenant, doc, Some(acme)).await?);
        let in_acme = store.list_documents_in_folder(tenant, Some(acme)).await?;
        assert_eq!(in_acme.len(), 1);
        assert_eq!(in_acme[0].id, doc);
        assert!(
            store
                .list_documents_in_folder(tenant, None)
                .await?
                .is_empty(),
            "the document is in Acme, not the root"
        );

        // A foreign folder id cannot be set as a document's folder (RLS-checked).
        assert!(
            !store
                .set_document_folder(tenant, doc, Some(Uuid::new_v4()))
                .await?,
            "an unknown/foreign folder is rejected"
        );
        // ...and the document stayed in Acme.
        assert_eq!(
            store
                .list_documents_in_folder(tenant, Some(acme))
                .await?
                .len(),
            1
        );

        // Rename works.
        assert!(store.rename_folder(tenant, acme, "Acme Ltd").await?);
        assert_eq!(
            store.folder(tenant, acme).await?.expect("acme").name,
            "Acme Ltd"
        );

        // Deleting Acme reparents its document to the root and its subfolder link
        // clears — nothing is destroyed.
        assert!(store.delete_folder(tenant, acme).await?);
        assert!(store.folder(tenant, acme).await?.is_none(), "folder gone");
        let root_docs = store.list_documents_in_folder(tenant, None).await?;
        assert_eq!(root_docs.len(), 1, "the document survived, now at the root");
        assert_eq!(root_docs[0].id, doc);
        Ok(())
    }

    // Updating a rendition retains prior versions: every version is listed (with
    // its actor), each version's bytes stay readable, and the current read returns
    // the latest — nothing is overwritten.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role; run with --test-threads=1 (shared DB)"]
    async fn versions_are_retained_and_readable() -> TestResult {
        let pool = match test_pool().await? {
            Some(p) => p,
            None => return Ok(()),
        };
        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant = Uuid::new_v4();
        let alice = Uuid::new_v4();

        let doc = store.create_document(tenant, "Policy").await?;
        // v1 (by alice).
        assert_eq!(
            store
                .put_rendition(
                    tenant,
                    doc,
                    RenditionWrite {
                        format: "pdf",
                        bytes: b"v1",
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({}),
                        actor: Some(alice),
                        retain: true,
                    },
                    0,
                )
                .await?,
            Written::Ok(1)
        );
        // v2, v3.
        assert_eq!(
            store
                .put_rendition(
                    tenant,
                    doc,
                    RenditionWrite {
                        format: "pdf",
                        bytes: b"v2",
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({}),
                        actor: Some(alice),
                        retain: true,
                    },
                    1,
                )
                .await?,
            Written::Ok(2)
        );
        assert_eq!(
            store
                .put_rendition(
                    tenant,
                    doc,
                    RenditionWrite {
                        format: "pdf",
                        bytes: b"v3",
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({}),
                        actor: Some(alice),
                        retain: true,
                    },
                    2,
                )
                .await?,
            Written::Ok(3)
        );

        // History lists all three, newest first, with the actor recorded.
        let versions = store.list_versions(tenant, doc, "pdf").await?;
        assert_eq!(
            versions.iter().map(|v| v.version).collect::<Vec<_>>(),
            vec![3, 2, 1],
            "all versions retained, newest first"
        );
        assert_eq!(versions[0].actor, Some(alice), "actor recorded");

        // Each prior version's bytes are still readable; the current read is latest.
        assert_eq!(
            store.read_version(tenant, doc, "pdf", 1).await?.as_deref(),
            Some(b"v1".as_ref())
        );
        assert_eq!(
            store.read_version(tenant, doc, "pdf", 2).await?.as_deref(),
            Some(b"v2".as_ref())
        );
        assert_eq!(
            store.read_version(tenant, doc, "pdf", 3).await?.as_deref(),
            Some(b"v3".as_ref())
        );
        assert!(
            store.read_version(tenant, doc, "pdf", 99).await?.is_none(),
            "no such version"
        );
        let current = store
            .read_rendition(tenant, doc, "pdf")
            .await?
            .expect("current");
        assert_eq!(current.bytes, b"v3", "current read is the latest version");
        Ok(())
    }

    // Working-copy writes (retain = false) do NOT accumulate history: many autosaves
    // leave history at just the baseline, while the current read tracks the latest —
    // so an editor's autosave can't flood the store with near-identical versions.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role; run with --test-threads=1 (shared DB)"]
    async fn autosave_does_not_accumulate_history() -> TestResult {
        let pool = match test_pool().await? {
            Some(p) => p,
            None => return Ok(()),
        };
        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant = Uuid::new_v4();
        let doc = store.create_document(tenant, "Draft").await?;

        // Baseline create, then five autosaves (retain = false). `expected` is the
        // version each write is based on: 0 to create, then 1, 2, 3, ….
        let bodies: [&[u8]; 6] = [b"a", b"ab", b"abc", b"abcd", b"abcde", b"abcdef"];
        for (i, body) in bodies.into_iter().enumerate() {
            let expected = i as i64;
            let written = store
                .put_rendition(
                    tenant,
                    doc,
                    RenditionWrite {
                        format: "txt",
                        bytes: body,
                        provenance: &Provenance::source(),
                        meta: &serde_json::json!({}),
                        actor: None,
                        retain: false,
                    },
                    expected,
                )
                .await?;
            assert_eq!(written, Written::Ok(expected + 1));
        }

        // History holds only the baseline — not six versions.
        let versions = store.list_versions(tenant, doc, "txt").await?;
        assert_eq!(versions.len(), 1, "autosaves did not accumulate history");
        assert_eq!(versions[0].version, 1, "only the baseline is kept");
        // The current read is the latest autosave.
        let current = store
            .read_rendition(tenant, doc, "txt")
            .await?
            .expect("current");
        assert_eq!(
            current.bytes, b"abcdef",
            "current tracks the latest autosave"
        );
        Ok(())
    }
}
