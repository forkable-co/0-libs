//! Envelope encryption for secrets at rest.
//!
//! A secret (for example a tenant's signing key and its password) is sealed under
//! a random, per-secret **data key** (DK) with AES-256-GCM; the DK is then
//! **wrapped** by a deployment **master key** via a pluggable [`KeyWrapper`]. The
//! stored ciphertext therefore reveals nothing without the master key, and because
//! only the small DK is wrapped, a cloud KMS can take over wrapping later with no
//! change to the sealed payload.
//!
//! Tenant isolation is enforced separately by Row-Level Security on the storing
//! table (`zero-tenant`); this encryption is defence in depth (a DB dump without
//! the master key is useless, and a mis-scoped read yields only ciphertext).
//!
//! AES-256-GCM comes from `aws-lc-rs`, a vetted constant-time backend. Errors never
//! carry key material or plaintext.

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::{Zeroize, Zeroizing};

/// A sealing or opening failure. Deliberately opaque: it names a configuration
/// problem, or reports that a cryptographic operation failed, and never leaks key
/// material, plaintext, or which step failed in a way that could aid an attacker.
#[derive(Debug)]
pub enum SecretError {
    /// Misconfiguration (e.g. a malformed master key). Safe to log.
    Config(String),
    /// Any sealing/opening failure (bad key, tampered ciphertext, truncation).
    Crypto,
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretError::Config(m) => write!(f, "secret store misconfigured: {m}"),
            SecretError::Crypto => write!(f, "secret could not be sealed or opened"),
        }
    }
}
impl std::error::Error for SecretError {}

/// Wraps and unwraps a per-secret data key. The master key never leaves the wrapper.
/// The default is [`EnvKeyWrapper`]; a cloud-KMS implementation is a drop-in.
pub trait KeyWrapper: Send + Sync {
    /// Encrypt a data key for storage alongside its ciphertext.
    fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, SecretError>;
    /// Recover a data key wrapped by [`wrap`](Self::wrap).
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError>;
}

/// A sealed secret: the wrapped data key and the AEAD ciphertext (`nonce‖ct‖tag`).
/// Both are opaque bytes safe to store in the database.
pub struct Sealed {
    pub wrapped_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Seals and opens secrets, using a [`KeyWrapper`] for the per-secret data keys.
/// Holds the wrapper behind a trait object so the deployment can choose env/secret
/// or a cloud KMS without changing callers.
pub struct Vault {
    wrapper: Box<dyn KeyWrapper>,
}

impl Vault {
    pub fn new(wrapper: Box<dyn KeyWrapper>) -> Self {
        Self { wrapper }
    }

    /// Seal `plaintext`: generate a fresh data key, AES-256-GCM encrypt under it,
    /// and wrap the data key with the master key.
    pub fn seal(&self, plaintext: &[u8]) -> Result<Sealed, SecretError> {
        let mut dk = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut dk[..])
            .map_err(|_| SecretError::Crypto)?;
        let ciphertext = aead_seal(&dk, plaintext)?;
        let wrapped_key = self.wrapper.wrap(&dk[..])?;
        Ok(Sealed {
            wrapped_key,
            ciphertext,
        })
    }

    /// Open a [`Sealed`] secret back to its plaintext (zeroised on drop).
    pub fn open(&self, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        let dk = self.wrapper.unwrap(&sealed.wrapped_key)?;
        let key: &[u8; 32] = dk.as_slice().try_into().map_err(|_| SecretError::Crypto)?;
        aead_open(key, &sealed.ciphertext)
    }
}

/// A master key from a 32-byte secret (e.g. an env var, base64). It wraps data
/// keys with AES-256-GCM. A cloud-KMS `KeyWrapper` is the alternative.
pub struct EnvKeyWrapper {
    key: Zeroizing<[u8; 32]>,
}

impl EnvKeyWrapper {
    /// Build from a base64-encoded 32-byte key.
    pub fn from_base64(b64: &str) -> Result<Self, SecretError> {
        use base64::Engine;
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| SecretError::Config("master key is not valid base64".into()))?;
        let key: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            SecretError::Config("master key must decode to exactly 32 bytes".into())
        })?;
        raw.zeroize();
        Ok(Self {
            key: Zeroizing::new(key),
        })
    }
}

impl KeyWrapper for EnvKeyWrapper {
    fn wrap(&self, data_key: &[u8]) -> Result<Vec<u8>, SecretError> {
        aead_seal(&self.key, data_key)
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
        Ok(Zeroizing::new(aead_open(&self.key, wrapped)?.to_vec()))
    }
}

/// AES-256-GCM seal with a random nonce; output is `nonce‖ciphertext‖tag`.
fn aead_seal(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, SecretError> {
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| SecretError::Crypto)?;
    let mut buf = plaintext.to_vec();
    let nonce = k
        .seal_in_place_append_tag(Aad::empty(), &mut buf)
        .map_err(|_| SecretError::Crypto)?;
    let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Inverse of [`aead_seal`]: split off the nonce, decrypt and verify the tag.
fn aead_open(key: &[u8; 32], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    if data.len() < NONCE_LEN {
        return Err(SecretError::Crypto);
    }
    let (nonce_bytes, ct) = data.split_at(NONCE_LEN);
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| SecretError::Crypto)?;
    let nonce = Nonce::try_assume_unique_for_key(nonce_bytes).map_err(|_| SecretError::Crypto)?;
    let mut buf = ct.to_vec();
    let pt = k
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| SecretError::Crypto)?;
    Ok(Zeroizing::new(pt.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed 32-byte test master key, base64-encoded.
    fn wrapper() -> EnvKeyWrapper {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        EnvKeyWrapper::from_base64(&b64).expect("valid key")
    }

    #[test]
    fn seal_then_open_round_trips() {
        let v = Vault::new(Box::new(wrapper()));
        let secret = b"a tenant signing key's PKCS#12 bytes";
        let sealed = v.seal(secret).expect("seal");
        // Nothing stored is the plaintext.
        assert_ne!(sealed.ciphertext, secret);
        assert!(!sealed.wrapped_key.is_empty());
        let opened = v.open(&sealed).expect("open");
        assert_eq!(&opened[..], secret);
    }

    #[test]
    fn a_different_master_key_cannot_open() {
        use base64::Engine;
        let sealed = Vault::new(Box::new(wrapper()))
            .seal(b"secret")
            .expect("seal");
        let other = EnvKeyWrapper::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
        )
        .expect("valid key");
        assert!(matches!(
            Vault::new(Box::new(other)).open(&sealed),
            Err(SecretError::Crypto)
        ));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let v = Vault::new(Box::new(wrapper()));
        let mut sealed = v.seal(b"secret").expect("seal");
        let last = sealed.ciphertext.len() - 1;
        sealed.ciphertext[last] ^= 0x01; // flip a bit in the tag
        assert!(matches!(v.open(&sealed), Err(SecretError::Crypto)));
    }

    #[test]
    fn master_key_must_be_32_bytes() {
        use base64::Engine;
        let short = base64::engine::general_purpose::STANDARD.encode([1u8; 16]);
        assert!(matches!(
            EnvKeyWrapper::from_base64(&short),
            Err(SecretError::Config(_))
        ));
        assert!(matches!(
            EnvKeyWrapper::from_base64("not base64!!"),
            Err(SecretError::Config(_))
        ));
    }
}
