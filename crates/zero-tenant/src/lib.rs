//! Tenant scoping for Postgres Row-Level Security.
//!
//! Every 0-suite app connects as a `NOSUPERUSER` role and keys its RLS policies on a transaction-local
//! session setting:
//!
//! ```sql
//! using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
//! ```
//!
//! This crate is the one place that sets those variables. Open every request-scoped unit of work with
//! [`begin_tenant`]; never run tenant data through a bare pool transaction.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// The session setting RLS policies read to scope a transaction to one tenant.
pub const TENANT_KEY: &str = "app.tenant_id";
/// The narrow bootstrap setting: policies MAY also expose a user's own rows by this, so a user can be
/// resolved to a tenant before any tenant context exists (e.g. at login). Never a blanket bypass.
pub const USER_KEY: &str = "app.user_id";
/// The OPTIONAL refinement setting: a policy MAY narrow a tenant's scope to one site within the
/// tenant. Unset (or empty) means "the whole tenant". `tenant_id` stays the hard security boundary;
/// a site is a refinement, never a second boundary or a bypass.
pub const SITE_KEY: &str = "app.site_id";

/// Begin a transaction with `app.tenant_id` set (transaction-local), so every statement inside it runs
/// under the tenant's row-level-security scope.
pub async fn begin_tenant(pool: &PgPool, tenant: Uuid) -> sqlx::Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    set_tenant(&mut tx, tenant).await?;
    Ok(tx)
}

/// Set `app.tenant_id` on an existing transaction (transaction-local).
pub async fn set_tenant(tx: &mut Transaction<'_, Postgres>, tenant: Uuid) -> sqlx::Result<()> {
    set_config(tx, TENANT_KEY, &tenant.to_string()).await
}

/// Begin a transaction scoped to a *user* rather than a tenant, for the narrow pre-tenant lookups that a
/// policy allows via [`USER_KEY`] (such as "which tenant does this user belong to?"). Prefer
/// [`begin_tenant`] for everything else.
pub async fn begin_as_user(pool: &PgPool, user: Uuid) -> sqlx::Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    set_user(&mut tx, user).await?;
    Ok(tx)
}

/// Set `app.user_id` on an existing transaction (transaction-local).
pub async fn set_user(tx: &mut Transaction<'_, Postgres>, user: Uuid) -> sqlx::Result<()> {
    set_config(tx, USER_KEY, &user.to_string()).await
}

/// Begin a transaction scoped to a tenant and, optionally, a site within that tenant. `site = None`
/// leaves `app.site_id` empty (policies read that as "the whole tenant"); `Some` narrows the scope to
/// that site plus any tenant-wide (NULL-site) rows, exactly as `begin_tenant` would for the tenant.
pub async fn begin_tenant_site(
    pool: &PgPool,
    tenant: Uuid,
    site: Option<Uuid>,
) -> sqlx::Result<Transaction<'_, Postgres>> {
    let mut tx = pool.begin().await?;
    set_tenant_site(&mut tx, tenant, site).await?;
    Ok(tx)
}

/// Set `app.tenant_id` and `app.site_id` together on an existing transaction (transaction-local).
/// `site = None` sets an empty `app.site_id`, which a `nullif(current_setting(...),'')` policy reads
/// as "no site chosen".
pub async fn set_tenant_site(
    tx: &mut Transaction<'_, Postgres>,
    tenant: Uuid,
    site: Option<Uuid>,
) -> sqlx::Result<()> {
    set_config(tx, TENANT_KEY, &tenant.to_string()).await?;
    set_site(tx, site).await
}

/// Set `app.site_id` on an existing transaction (transaction-local). `None` clears it to empty.
pub async fn set_site(tx: &mut Transaction<'_, Postgres>, site: Option<Uuid>) -> sqlx::Result<()> {
    let value = site.map(|s| s.to_string()).unwrap_or_default();
    set_config(tx, SITE_KEY, &value).await
}

async fn set_config(
    tx: &mut Transaction<'_, Postgres>,
    key: &str,
    value: &str,
) -> sqlx::Result<()> {
    // `set_config(key, value, is_local = true)` — scoped to this transaction, so a pooled connection
    // carries no tenant state between checkouts.
    sqlx::query("select set_config($1, $2, true)")
        .bind(key)
        .bind(value)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
