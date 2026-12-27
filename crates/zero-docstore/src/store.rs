//! The [`DocStore`] facade: document + rendition operations, each run inside a
//! tenant-scoped transaction so Row-Level Security applies to every statement.
//!
//! Methods take `tenant: Uuid` and open their own [`zero_tenant::begin_tenant`]
//! transaction, mirroring pdf0's current `DocumentStore` so an app's migration is
//! a near-mechanical swap. Authorization (may this user touch this document?) is
//! the caller's `zero-authz` check, above this store.

use sqlx::{PgPool, Row};
use uuid::Uuid;
use zero_tenant::begin_tenant;

use crate::{Document, DocumentId, Provenance, Rendition, RenditionBody, Result, Written};

/// A store for documents and their renditions, backed by Postgres. Bytes are
/// stored inline today (see the crate docs); the external blob seam is the next
/// slice. Cheap to clone (wraps a [`PgPool`]).
#[derive(Clone)]
pub struct DocStore {
    pool: PgPool,
}

// A rendition's metadata columns, bytes aside. `created_at` is rendered to a
// fixed `YYYY-MM-DD HH:MM:SS` string in UTC so dates read back explicitly rather
// than through a timezone-shifted timestamp (`time.md`). Inlined as literal SQL
// in each query (sqlx wants `&'static str`); no value is ever formatted in.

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
    /// Wrap a pool. The pool must connect as a `NOSUPERUSER` role so RLS is never
    /// bypassed (`security.md`).
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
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
    /// call makes no change and returns [`Written::Conflict`].
    pub async fn put_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
        bytes: &[u8],
        provenance: &Provenance,
        expected: i64,
    ) -> Result<Written> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let current: Option<i64> = sqlx::query_scalar(
            "select version from renditions where document_id = $1 and format = $2",
        )
        .bind(document)
        .bind(format)
        .fetch_optional(&mut *tx)
        .await?;

        let byte_len = bytes.len() as i64;
        let written = match current {
            None if expected == 0 => {
                sqlx::query(
                    "insert into renditions \
                     (tenant_id, document_id, format, bytes, byte_len, version, produced_by, derived_from) \
                     values ($1, $2, $3, $4, $5, 1, $6, $7)",
                )
                .bind(tenant)
                .bind(document)
                .bind(format)
                .bind(bytes)
                .bind(byte_len)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
                .execute(&mut *tx)
                .await?;
                Written::Ok(1)
            }
            Some(v) if v == expected => {
                let next = v + 1;
                sqlx::query(
                    "update renditions set bytes = $1, byte_len = $2, version = $3, \
                     produced_by = $4, derived_from = $5 where document_id = $6 and format = $7",
                )
                .bind(bytes)
                .bind(byte_len)
                .bind(next)
                .bind(&provenance.produced_by)
                .bind(provenance.derived_from)
                .bind(document)
                .bind(format)
                .execute(&mut *tx)
                .await?;
                Written::Ok(next)
            }
            _ => Written::Conflict,
        };

        if matches!(written, Written::Ok(_)) {
            tx.commit().await?;
        }
        Ok(written)
    }

    /// A rendition's metadata and bytes, or `None` if the `(document, format)`
    /// pair does not exist in the caller's tenant.
    pub async fn read_rendition(
        &self,
        tenant: Uuid,
        document: DocumentId,
        format: &str,
    ) -> Result<Option<RenditionBody>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let row = sqlx::query(
            "select id, document_id, format, byte_len, version, produced_by, derived_from, \
             to_char(created_at at time zone 'UTC', 'YYYY-MM-DD HH24:MI:SS') as created_at, bytes \
             from renditions where document_id = $1 and format = $2",
        )
        .bind(document)
        .bind(format)
        .fetch_optional(&mut *tx)
        .await?;
        Ok(row.map(|r| RenditionBody {
            bytes: r.get("bytes"),
            rendition: row_to_rendition(&r),
        }))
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

    /// Delete a document and, by cascade, all its renditions. Returns whether a
    /// document was deleted (`false` if it did not exist in the tenant).
    pub async fn delete_document(&self, tenant: Uuid, document: DocumentId) -> Result<bool> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let affected = sqlx::query("delete from documents where id = $1")
            .bind(document)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(affected > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIGRATION_SQL;
    use sqlx::postgres::PgPoolOptions;

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

    // The content plane's whole contract, against a real Postgres: a round-trip, a
    // lineage chain, optimistic-concurrency conflict, and — the one that matters —
    // tenant isolation through the real query paths. Ignored by default; it needs a
    // Postgres reachable at DATABASE_URL, connected as a NOSUPERUSER role (so
    // `force row level security` actually bites). Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs Postgres at DATABASE_URL, NOSUPERUSER role (proves RLS)"]
    async fn roundtrip_lineage_conflict_and_tenant_isolation() -> TestResult {
        let url = match std::env::var("DATABASE_URL") {
            Ok(u) => u,
            Err(_) => return Ok(()),
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&url)
            .await?;

        // A superuser bypasses RLS, which would make the isolation assertion a false
        // pass/fail — skip rather than mislead.
        let is_superuser: String = sqlx::query_scalar("select current_setting('is_superuser')")
            .fetch_one(&pool)
            .await?;
        if is_superuser == "on" {
            eprintln!("skipping: RLS test needs a NOSUPERUSER role");
            return Ok(());
        }

        sqlx::raw_sql(MIGRATION_SQL).execute(&pool).await?;

        let store = DocStore::new(pool.clone());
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
        assert_eq!(body.bytes, b"%PDF-1.7 source");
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

        // A correct expected version advances it.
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

        // Tenant isolation: none of tenant A's content is visible to tenant B.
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

        // Cleanup: A can delete its own, cascading renditions.
        assert!(store.delete_document(tenant_a, doc).await?);
        assert!(
            store.list_renditions(tenant_a, doc).await?.is_empty(),
            "renditions cascaded away"
        );
        Ok(())
    }
}
