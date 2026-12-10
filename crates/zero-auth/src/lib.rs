//! Authentication primitives for the 0 suite.
//!
//! This crate is deliberately *primitives only*. It hashes and verifies passwords, mints and hashes API
//! tokens, and (behind the `session` feature) resolves a current user from a session or a bearer token.
//! The `signup`/`login` handlers stay in each app — they touch app tables (`tenants`, `memberships`, the
//! authz tuples), and that is policy, not plumbing.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
#[must_use]
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    use argon2::{Argon2, PasswordVerifier};
    use password_hash::PasswordHash;
    PasswordHash::new(phc_hash)
        .map(|ph| Argon2::default().verify_password(password.as_bytes(), &ph).is_ok())
        .unwrap_or(false)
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

/// Mint a token: `prefix` (e.g. `"plan0_"`) + 24 random bytes, hex-encoded.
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
    authorization.strip_prefix("Bearer ").map(str::trim).filter(|t| !t.is_empty())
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
    fn tokens_are_unique_prefixed_and_hash_stably() {
        let a = generate_token("plan0_");
        let b = generate_token("plan0_");
        assert!(a.raw.starts_with("plan0_"));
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
