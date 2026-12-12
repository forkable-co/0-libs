//! Per-account login lockout — the brute-force / credential-stuffing half of the login standard.
//!
//! [`verify_credential`](crate::verify_credential) closes the *timing* enumeration oracle; this module
//! closes the other half: an attacker who rotates source IPs (so a per-IP rate limiter never trips) must
//! still not get unlimited password guesses against one account. Enabled by the `pg` feature.
//!
//! The store is a single table keyed by the login identifier *as presented* (e.g. the lower-cased email).
//! It is consulted *before* the user is resolved to a tenant, so it is deliberately **cross-tenant**: do
//! not place it under tenant row-level security, and do not key it on a resolved `user_id`. Keying on the
//! presented identifier also means an unknown address is throttled the same as a real one, so the throttle
//! itself reveals nothing.
//!
//! Wiring in a login handler:
//! ```ignore
//! lockout::check(&pool, &email).await?;                 // 1. reject if already locked
//! let ok = zero_auth::verify_credential(&pw, stored);   // 2. constant-time verify
//! if ok { lockout::clear(&pool, &email).await?; }       // 3a. success → reset
//! else  { lockout::record_failure(&pool, &email, lockout::Policy::default()).await?; } // 3b. count it
//! ```

use std::time::Duration;

use sqlx::PgExecutor;

/// DDL for the lockout table. Safe to run repeatedly (`create table if not exists`); run it from your
/// migrations or at startup. Not tenant-scoped by design (see module docs).
pub const MIGRATION_SQL: &str = "\
create table if not exists login_attempts (
    account      text primary key,
    failures     integer not null default 0,
    locked_until timestamptz,
    updated_at   timestamptz not null default now()
);";

/// How many consecutive failures lock an account, and for how long.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Consecutive failures that trip a lock.
    pub max_failures: i32,
    /// How long the account stays locked once tripped.
    pub lockout: Duration,
}

impl Default for Policy {
    /// Five failures, locked for fifteen minutes.
    fn default() -> Self {
        Self {
            max_failures: 5,
            lockout: Duration::from_secs(15 * 60),
        }
    }
}

/// The account is currently locked; the caller should retry no sooner than [`LockedOut::retry_after`].
#[derive(Debug, Clone, Copy)]
pub struct LockedOut {
    /// Time remaining on the lock (suitable for a `Retry-After` header).
    pub retry_after: Duration,
}

impl core::fmt::Display for LockedOut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "account locked; retry after {}s",
            self.retry_after.as_secs()
        )
    }
}
impl std::error::Error for LockedOut {}

/// Failure from [`check`]: the account is locked, or the store query failed.
#[derive(Debug)]
pub enum CheckError {
    /// The account is currently locked out.
    Locked(LockedOut),
    /// The lockout store could not be queried.
    Db(sqlx::Error),
}

impl From<sqlx::Error> for CheckError {
    fn from(e: sqlx::Error) -> Self {
        CheckError::Db(e)
    }
}

impl core::fmt::Display for CheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CheckError::Locked(l) => write!(f, "{l}"),
            CheckError::Db(_) => f.write_str("lockout store query failed"),
        }
    }
}
impl std::error::Error for CheckError {}

/// Reject the attempt if `account` is currently locked. Call *before* verifying the password.
///
/// Returns `Err(CheckError::Locked)` while a lock is in force, `Ok(())` otherwise (including when the
/// account has recorded failures that have not yet reached the policy threshold).
pub async fn check<'e, E>(db: E, account: &str) -> Result<(), CheckError>
where
    E: PgExecutor<'e>,
{
    // Remaining lock time is computed server-side, so the crate pulls in no datetime dependency.
    let remaining: Option<i64> = sqlx::query_scalar(
        "select ceil(extract(epoch from (locked_until - now())))::bigint \
         from login_attempts where account = $1 and locked_until > now()",
    )
    .bind(account)
    .fetch_optional(db)
    .await?;

    match remaining {
        Some(secs) if secs > 0 => Err(CheckError::Locked(LockedOut {
            retry_after: Duration::from_secs(secs as u64),
        })),
        _ => Ok(()),
    }
}

/// Record a failed login for `account`, locking it for `policy.lockout` once the count of consecutive
/// failures reaches `policy.max_failures`.
pub async fn record_failure<'e, E>(db: E, account: &str, policy: Policy) -> sqlx::Result<()>
where
    E: PgExecutor<'e>,
{
    sqlx::query(
        "insert into login_attempts (account, failures) values ($1, 1) \
         on conflict (account) do update set \
            failures = login_attempts.failures + 1, \
            locked_until = case when login_attempts.failures + 1 >= $2 \
                                then now() + make_interval(secs => $3) \
                                else login_attempts.locked_until end, \
            updated_at = now()",
    )
    .bind(account)
    .bind(policy.max_failures)
    .bind(policy.lockout.as_secs_f64())
    .execute(db)
    .await?;
    Ok(())
}

/// Clear all recorded failures for `account`. Call on a successful login.
pub async fn clear<'e, E>(db: E, account: &str) -> sqlx::Result<()>
where
    E: PgExecutor<'e>,
{
    sqlx::query("delete from login_attempts where account = $1")
        .bind(account)
        .execute(db)
        .await?;
    Ok(())
}
