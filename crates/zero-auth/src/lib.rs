//! Authentication primitives for the 0 suite.
//!
//! This crate is deliberately *primitives only*. It hashes and verifies passwords, mints and hashes API
//! tokens, and (behind the `session` feature) resolves a current user from a session or a bearer token.
//! The `signup`/`login` handlers stay in each app — they touch app tables (`tenants`, `memberships`, the
//! authz tuples), and that is policy, not plumbing.
//!
//! Two pieces of login *hardening* live here on purpose, so every app gets them identically instead of
//! re-deriving (and forgetting) them in its own handler:
//!
//! * [`verify_credential`] — the login-shaped verify. Pass the looked-up hash as an `Option`; on a
//!   missing user it still spends argon2 time, so login cannot become a user-enumeration *timing* oracle.
//!   Login handlers MUST call this, never bare [`verify_password`] guarded by an `if let Some(user)`.
//! * [`lockout`] (feature `pg`) — per-account failure throttle, so an attacker rotating source IPs (past
//!   per-IP rate limits) still can't guess one account without limit.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[cfg(feature = "pg")]
pub mod lockout;
#[cfg(feature = "session")]
pub mod session;

/// The authenticated subject: a user acting within one tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentUser {
    pub user_id: Uuid,
    pub tenant_id: Uuid,
}

// ---------------------------------------------------------------------------
// Passwords (argon2)
// ---------------------------------------------------------------------------

/// Password hashing/verification failed. Carries no detail by design.
#[derive(Debug)]
pub struct PasswordError;

impl core::fmt::Display for PasswordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("password hashing failed")
    }
}
impl std::error::Error for PasswordError {}

/// Hash a password with argon2 (PHC string, random salt). Store the returned string.
pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    use argon2::{Argon2, PasswordHasher};
    use password_hash::SaltString;
    let salt = SaltString::generate(&mut rand_core::OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|_| PasswordError)
}

/// Verify a password against a stored PHC hash. `false` on any mismatch or malformed hash — never panics.
///
/// This is the raw primitive. In a *login* handler call [`verify_credential`] instead: calling this only
/// after the user is found leaks account existence through response timing.
#[must_use]
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    use argon2::{Argon2, PasswordVerifier};
    use password_hash::PasswordHash;
    PasswordHash::new(phc_hash)
        .map(|ph| {
            Argon2::default()
                .verify_password(password.as_bytes(), &ph)
                .is_ok()
        })
        .unwrap_or(false)
}

/// Verify a login credential in constant-ish time whether or not the account exists.
///
/// Pass the hash you looked up for the presented identifier as `stored_hash`:
/// * `Some(phc)` — verify the password against it, exactly like [`verify_password`].
/// * `None` — the account does not exist (or has no password). Still run one argon2 verification against
///   a fixed internal dummy hash, then return `false`. This spends the same work as the `Some` path, so
///   an attacker cannot tell a real account from an absent one by timing the response.
///
/// Always returns `false` for an unknown account. A login handler should return the *same* error
/// (e.g. `401`, identical body) for "no such user" and "wrong password".
#[must_use]
pub fn verify_credential(password: &str, stored_hash: Option<&str>) -> bool {
    match stored_hash {
        Some(phc) => verify_password(password, phc),
        None => {
            // Burn the argon2 time we would have spent on a real user, then fail. Best-effort: on the
            // (astronomically unlikely) chance that hashing the dummy itself failed, there is simply
            // nothing to time against — we never panic and never leak.
            if let Some(dummy) = dummy_hash() {
                let _ = verify_password(password, dummy);
            }
            false
        }
    }
}

/// A PHC hash of a throwaway secret, computed once. Used only to give the "no such user" path the same
/// argon2 cost as a real verification (see [`verify_credential`]); it matches no real password.
fn dummy_hash() -> Option<&'static str> {
    use std::sync::OnceLock;
    static DUMMY: OnceLock<Option<String>> = OnceLock::new();
    DUMMY
        .get_or_init(|| hash_password("zero-auth::dummy — matches no real credential").ok())
        .as_deref()
}

// ---------------------------------------------------------------------------
// API tokens
// ---------------------------------------------------------------------------

/// A freshly minted API token. The `raw` secret is shown to the user **once**; only `hash` is stored.
#[derive(Clone, Debug)]
pub struct NewToken {
    /// The secret to reveal once (`<prefix><random>`).
    pub raw: String,
    /// SHA-256 hex of `raw` — what to persist and look up by.
    pub hash: String,
    /// A short, non-secret prefix for display in a token list.
    pub prefix: String,
}

/// Mint a token: `prefix` (e.g. `"app_"`) + 24 random bytes, hex-encoded.
pub fn generate_token(prefix: &str) -> NewToken {
    use rand_core::RngCore;
    let mut bytes = [0u8; 24];
    rand_core::OsRng.fill_bytes(&mut bytes);
    let raw = format!("{prefix}{}", to_hex(&bytes));
    let hash = token_hash(&raw);
    let prefix = raw.chars().take(12).collect();
    NewToken { raw, hash, prefix }
}

/// SHA-256 of a token, hex-encoded — the stored, lookup-by value.
#[must_use]
pub fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    to_hex(&Sha256::digest(token.as_bytes()))
}

/// Extract a bearer token from an `Authorization` header value, if present and non-empty.
#[must_use]
pub fn parse_bearer(authorization: &str) -> Option<&str> {
    authorization
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        out.push(char::from_digit((b & 0x0f) as u32, 16).unwrap_or('0'));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_round_trips_and_rejects() {
        let h = hash_password("correct horse battery staple").expect("hash");
        assert!(verify_password("correct horse battery staple", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not-a-phc-string")); // malformed → false, not panic
    }

    #[test]
    fn verify_credential_handles_known_and_unknown() {
        let h = hash_password("hunter2").expect("hash");
        assert!(
            verify_credential("hunter2", Some(&h)),
            "right password on a known user"
        );
        assert!(
            !verify_credential("wrong", Some(&h)),
            "wrong password on a known user"
        );
        assert!(
            !verify_credential("hunter2", None),
            "unknown user always fails"
        );
        // The dummy hash must be a usable PHC string, so the None path really does argon2 work.
        assert!(
            dummy_hash().is_some(),
            "dummy hash available for the timing-equalising path"
        );
    }

    #[test]
    fn tokens_are_unique_prefixed_and_hash_stably() {
        let a = generate_token("app_");
        let b = generate_token("app_");
        assert!(a.raw.starts_with("app_"));
        assert_ne!(a.raw, b.raw, "two tokens must differ");
        assert_eq!(a.prefix, &a.raw[..12]);
        assert_eq!(token_hash(&a.raw), a.hash);
        assert_eq!(a.hash.len(), 64); // sha256 hex
        assert_ne!(a.hash, b.hash);
    }

    #[test]
    fn bearer_parsing() {
        assert_eq!(parse_bearer("Bearer abc"), Some("abc"));
        assert_eq!(parse_bearer("Bearer   abc  "), Some("abc"));
        assert_eq!(parse_bearer("Bearer "), None);
        assert_eq!(parse_bearer("Basic abc"), None);
    }
}
