//! Bring-your-own text embeddings: the vector twin of the chat providers.
//!
//! An [`EmbeddingProvider`] turns a batch of texts into vectors (one per input, all the same
//! dimension); cosine similarity between a query vector and stored vectors gives a semantic ranking.
//! A deterministic [`MockEmbedder`] (no network, for tests and dev) and an OpenAI-compatible
//! [`OpenAiEmbedder`] (`POST {base_url}/embeddings` — OpenAI itself, or a local server such as vLLM /
//! Ollama) implement it. As with the chat providers, config and provider-selection stay app-side; this
//! module only turns texts into vectors.

use async_trait::async_trait;

use crate::{LlmError, default_client};

/// A text-embedding provider. Returns one vector per input text, all the same dimension. Errors use
/// the same [`LlmError`] transport/status/decode taxonomy as the chat providers.
#[async_trait]
pub trait EmbeddingProvider: Send + Sync {
    /// Embed a batch of texts into vectors (one per input).
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, LlmError>;

    /// A short provider name for logs (`"openai"`, `"mock"`).
    fn name(&self) -> &str;
}

const MOCK_DIMS: usize = 64;

/// Deterministic, no-network embedder: a hashed bag-of-words unit vector (shared words ⇒ higher
/// cosine). Enough to exercise hybrid-search plumbing without a provider; real semantics need a real
/// one. Stable across calls, so vectors cached from it stay valid.
pub struct MockEmbedder;

#[async_trait]
impl EmbeddingProvider for MockEmbedder {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, LlmError> {
        Ok(texts.iter().map(|t| mock_vector(t)).collect())
    }

    fn name(&self) -> &str {
        "mock"
    }
}

/// Deterministic unit vector from hashed tokens (FNV-1a per token into `MOCK_DIMS` buckets).
fn mock_vector(text: &str) -> Vec<f32> {
    let mut v = vec![0f32; MOCK_DIMS];
    for tok in text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| t.len() >= 2)
    {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for b in tok.to_ascii_lowercase().bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        v[(h as usize) % MOCK_DIMS] += 1.0;
    }
    l2_normalize(&mut v);
    v
}

fn l2_normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in v.iter_mut() {
            *x /= norm;
        }
    }
}

/// Any OpenAI-compatible `/v1/embeddings` endpoint. `api_key` is optional — unauthenticated local
/// servers need none.
pub struct OpenAiEmbedder {
    client: reqwest::Client,
    api_key: Option<String>,
    model: String,
    base_url: String,
}

impl OpenAiEmbedder {
    /// An embedder with a default HTTP client. `base_url` is the OpenAI-compatible base (e.g.
    /// `https://api.openai.com/v1`); a trailing slash is trimmed.
    pub fn new(
        api_key: Option<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        Self::with_client(default_client(), api_key, model, base_url)
    }

    /// Like [`new`](Self::new) but with a caller-supplied client (custom timeout, DNS resolver, proxy).
    pub fn with_client(
        client: reqwest::Client,
        api_key: Option<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Self {
        Self {
            client,
            api_key,
            model: model.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }
}

#[async_trait]
impl EmbeddingProvider for OpenAiEmbedder {
    async fn embed(&self, texts: &[String]) -> Result<Vec<Vec<f32>>, LlmError> {
        let body = serde_json::json!({ "model": self.model, "input": texts });
        let mut req = self
            .client
            .post(format!("{}/embeddings", self.base_url))
            .json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| LlmError::Transport(e.to_string()))?;
        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| LlmError::Transport(e.to_string()))?;
        if !status.is_success() {
            return Err(LlmError::Status {
                status: status.as_u16(),
                body: text,
            });
        }
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| LlmError::Decode(e.to_string()))?;
        let data = v["data"]
            .as_array()
            .ok_or_else(|| LlmError::Decode("no data array in embeddings response".into()))?;
        let mut out = Vec::with_capacity(data.len());
        for d in data {
            let arr = d["embedding"]
                .as_array()
                .ok_or_else(|| LlmError::Decode("no embedding array in response item".into()))?;
            out.push(
                arr.iter()
                    .map(|x| x.as_f64().unwrap_or(0.0) as f32)
                    .collect(),
            );
        }
        Ok(out)
    }

    fn name(&self) -> &str {
        "openai"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_is_deterministic_and_normalized() {
        let e = MockEmbedder;
        let a = e.embed(&["hello world".to_string()]).await.unwrap();
        let b = e.embed(&["hello world".to_string()]).await.unwrap();
        assert_eq!(a, b, "mock embeddings are deterministic");
        assert_eq!(a[0].len(), MOCK_DIMS);
        let norm: f32 = a[0].iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "unit vector");
    }

    #[test]
    fn base_url_trailing_slash_trimmed() {
        let e = OpenAiEmbedder::new(None, "text-embedding-3-small", "http://box:8000/v1/");
        assert_eq!(e.base_url, "http://box:8000/v1");
        assert!(e.api_key.is_none());
    }
}
