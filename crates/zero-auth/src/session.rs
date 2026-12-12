//! Session- and bearer-backed current-user resolution.
//!
//! Enabled by the `session` feature. An app stores a [`CurrentUser`] in a `tower-sessions` session at
//! login, and resolves it back on each request with [`require_user`]. For token (non-session) requests,
//! the app's bearer middleware resolves the token to a [`CurrentUser`] and runs the inner service inside
//! [`run_with_bearer`]; [`require_user`] then falls back to it.
//!
//! Token *resolution* (hash → user/tenant) stays in the app: it reads the app's `api_tokens` table. This
//! module owns only the request-scoped plumbing around it.

use tower_sessions::Session;

use crate::CurrentUser;

/// Session key: user id.
pub const K_UID: &str = "uid";
/// Session key: active tenant id.
pub const K_TID: &str = "tid";

/// No authenticated caller.
#[derive(Debug, Clone, Copy)]
pub struct Unauthorized;

impl core::fmt::Display for Unauthorized {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("unauthorized")
    }
}
impl std::error::Error for Unauthorized {}

tokio::task_local! {
    /// Identity resolved from an `Authorization: Bearer` token by the app's middleware, scoped to the
    /// current request. Unset for session requests.
    pub static BEARER_USER: Option<CurrentUser>;
}

/// Run `fut` with `ident` as the request's bearer identity (use this in the bearer middleware).
pub async fn run_with_bearer<F, T>(ident: Option<CurrentUser>, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    BEARER_USER.scope(ident, fut).await
}

/// The bearer identity for the current request, if the middleware set one.
#[must_use]
pub fn current_bearer() -> Option<CurrentUser> {
    BEARER_USER.try_with(|cu| *cu).ok().flatten()
}

/// Write the logged-in identity into the session.
pub async fn set_session(session: &Session, user: CurrentUser) -> Result<(), SessionWriteError> {
    session
        .insert(K_UID, user.user_id)
        .await
        .map_err(|_| SessionWriteError)?;
    session
        .insert(K_TID, user.tenant_id)
        .await
        .map_err(|_| SessionWriteError)?;
    Ok(())
}

/// The current user from the session alone, if present.
pub async fn user_from_session(session: &Session) -> Option<CurrentUser> {
    let user_id = session.get(K_UID).await.ok().flatten()?;
    let tenant_id = session.get(K_TID).await.ok().flatten()?;
    Some(CurrentUser { user_id, tenant_id })
}

/// Require an authenticated caller: a logged-in session, else a bearer identity set for this request.
pub async fn require_user(session: &Session) -> Result<CurrentUser, Unauthorized> {
    if let Some(cu) = user_from_session(session).await {
        return Ok(cu);
    }
    current_bearer().ok_or(Unauthorized)
}

/// A session store write failed.
#[derive(Debug, Clone, Copy)]
pub struct SessionWriteError;

impl core::fmt::Display for SessionWriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("session write failed")
    }
}
impl std::error::Error for SessionWriteError {}
