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

use sqlx::{PgPool, Row};
use uuid::Uuid;
use zero_tenant::begin_tenant;

use crate::blob::{BlobStore, PgBlobStore, blob_key};
use crate::{
    DocError, Document, DocumentId, Provenance, Rendition, RenditionBody, Result, Written,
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
        created_at: r.get("created_at"),
    }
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

    /// Persist bytes for the `(document, format)` rendition under optimistic
    /// concurrency. `expected` is the version the caller last saw; pass `0` to
    /// create a rendition that must not already exist. On a version mismatch the
    /// call makes no change to live metadata and returns [`Written::Conflict`].
    pub async fn put_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
        bytes: &[u8],
        provenance: &Provenance,
        expected: i64,
    ) -> Result<Written> {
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
                     (id, tenant_id, document_id, format, byte_len, version, produced_by, derived_from) \
                     values ($1, $2, $3, $4, $5, 1, $6, $7) \
                     on conflict (document_id, format) do nothing",
                )
                .bind(rid)
                .bind(tenant)
                .bind(document)
                .bind(format)
                .bind(byte_len)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
                .execute(&mut *tx)
                .await?
                .rows_affected();
                if affected == 0 {
                    // Another writer created this rendition between our read and
                    // now; our blob is an orphan at an id no metadata references.
                    return Ok(Written::Conflict);
                }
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
                     derived_from = $4 where document_id = $5 and format = $6 and version = $7",
                )
                .bind(byte_len)
                .bind(next)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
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
                tx.commit().await?;
                // Best-effort GC of the now-superseded blob (orphan sweeping is
                // future work; a failure here only leaves dead bytes).
                let _ = self.blobs.delete(tenant, &blob_key(tenant, rid, v)).await;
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

    /// A rendition's metadata without its bytes, or `None`.
    pub async fn head_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
    ) -> Result<Option<Rendition>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let row = sqlx::query(
            "select id, document_id, format, byte_len, version, produced_by, derived_from, \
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

    /// Every rendition of a document, oldest first (source before its derivations).
    pub async fn list_renditions(
        &self,
        tenant: Uuid,
        document: DocumentId,
    ) -> Result<Vec<Rendition>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let rows = sqlx::query(
            "select id, document_id, format, byte_len, version, produced_by, derived_from, \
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
        // Collect the blob keys before the rows go away.
        let keys: Vec<(Uuid, i64)> = {
            let mut tx = begin_tenant(&self.pool, tenant).await?;
            sqlx::query_as("select id, version from renditions where document_id = $1")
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
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role (proves RLS)"]
    async fn roundtrip_lineage_conflict_blobrls_and_tenant_isolation() -> TestResult {
        let url = match std::env::var("DATABASE_URL") {
            Ok(u) => u,
            Err(_) => return Ok(()),
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await?;

        // A superuser bypasses RLS, which would make the isolation assertions a
        // false pass/fail — skip rather than mislead.
        let is_superuser: String = sqlx::query_scalar("select current_setting('is_superuser')")
            .fetch_one(&pool)
            .await?;
        if is_superuser == "on" {
            eprintln!("skipping: RLS test needs a NOSUPERUSER role");
            return Ok(());
        }

        sqlx::raw_sql(MIGRATION_SQL).execute(&pool).await?;

        let store = DocStore::with_pg_blobs(pool.clone());
        let tenant_a = Uuid::new_v4();
        let tenant_b = Uuid::new_v4();

        // Round-trip: a document with a source PDF rendition.
        let doc = store.create_document(tenant_a, "Contract").await?;
        let w = store
            .put_rendition(
                tenant_a,
                doc,
                "pdf",
                b"%PDF-1.7 source",
                &Provenance::source(),
                0,
            )
            .await?;
        assert_eq!(w, Written::Ok(1), "source rendition created at v1");

        let body = store
            .read_rendition(tenant_a, doc, "pdf")
            .await?
            .expect("rendition exists");
        assert_eq!(
            body.bytes, b"%PDF-1.7 source",
            "bytes round-trip through the blob store"
        );
        assert_eq!(body.rendition.version, 1);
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
                "pdf/signed",
                b"%PDF-1.7 signed",
                &Provenance::derived("pdf.sign", source_id),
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
            .put_rendition(tenant_a, doc, "pdf", b"stale", &Provenance::source(), 99)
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
                "pdf",
                b"%PDF-1.7 v2",
                &Provenance::source(),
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
}
