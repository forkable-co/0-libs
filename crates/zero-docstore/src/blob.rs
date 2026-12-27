//! The byte plane: a [`BlobStore`] seam plus the turnkey Postgres implementation.
//!
//! [`DocStore`](crate::DocStore) keeps rendition *metadata* in Postgres under RLS
//! and pushes rendition *bytes* through a `BlobStore`, addressed by an opaque,
//! tenant-namespaced, versioned key (`tenant/rendition/version`). Keys are
//! immutable: a new version is a new key, never an overwrite (see the crate
//! docs for why this keeps writes consistent without a shared transaction).
//!
//! An object-store backend (Apache OpenDAL over S3 / WebDAV / fs) is the next
//! slice: another `impl BlobStore`, nothing here changes.

use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;
use zero_tenant::begin_tenant;

use crate::Result;

/// A content-addressed store for rendition bytes, keyed by an opaque string the
/// caller builds (see [`blob_key`]). The `tenant` argument scopes the bytes:
/// a Postgres store uses it for RLS; an object store uses it to namespace keys.
///
/// Implementations must treat keys as **immutable** — [`put`](BlobStore::put) for
/// an existing key is only ever an idempotent rewrite of identical bytes (a retry),
/// never a new body, because [`DocStore`](crate::DocStore) versions every key.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Fetch the bytes at `key`, or `None` if absent in this tenant.
    async fn get(&self, tenant: Uuid, key: &str) -> Result<Option<Vec<u8>>>;

    /// Store `bytes` at `key` (upsert, for retry-idempotency).
    async fn put(&self, tenant: Uuid, key: &str, bytes: &[u8]) -> Result<()>;

    /// Delete the bytes at `key` if present; absent is not an error.
    async fn delete(&self, tenant: Uuid, key: &str) -> Result<()>;
}

/// The versioned, tenant-namespaced key for a rendition body: `tenant/rendition/version`.
/// Only learnable by first reading the RLS-scoped metadata row, so the metadata
/// plane gates access; the version makes each body immutable.
pub fn blob_key(tenant: Uuid, rendition: Uuid, version: i64) -> String {
    format!("{tenant}/{rendition}/{version}")
}

/// The turnkey [`BlobStore`]: bytes in a Postgres `blobs` table under RLS, in the
/// same database as the metadata. The pool must connect as a `NOSUPERUSER` role
/// so RLS is never bypassed. Cheap to clone.
#[derive(Clone)]
pub struct PgBlobStore {
    pool: PgPool,
}

impl PgBlobStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BlobStore for PgBlobStore {
    async fn get(&self, tenant: Uuid, key: &str) -> Result<Option<Vec<u8>>> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        let bytes: Option<Vec<u8>> = sqlx::query_scalar("select bytes from blobs where key = $1")
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
        Ok(bytes)
    }

    async fn put(&self, tenant: Uuid, key: &str, bytes: &[u8]) -> Result<()> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        sqlx::query(
            "insert into blobs (key, tenant_id, bytes) values ($1, $2, $3) \
             on conflict (key) do update set bytes = excluded.bytes",
        )
        .bind(key)
        .bind(tenant)
        .bind(bytes)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn delete(&self, tenant: Uuid, key: &str) -> Result<()> {
        let mut tx = begin_tenant(&self.pool, tenant).await?;
        sqlx::query("delete from blobs where key = $1")
            .bind(key)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_versioned_and_tenant_namespaced() {
        let tenant = Uuid::nil();
        let rendition = Uuid::nil();
        assert_eq!(
            blob_key(tenant, rendition, 3),
            "00000000-0000-0000-0000-000000000000/00000000-0000-0000-0000-000000000000/3"
        );
        // A new version is a distinct key — bodies never overwrite each other.
        assert_ne!(
            blob_key(tenant, rendition, 1),
            blob_key(tenant, rendition, 2)
        );
    }
}
