//! Bring-your-own-LLM: a small [`LlmProvider`] trait plus a no-network [`MockProvider`] (for tests
//! and dry-runs) and real HTTP providers for the Anthropic Messages API ([`AnthropicProvider`]) and
//! any OpenAI-compatible chat-completions endpoint ([`OpenAiProvider`], e.g. vLLM / Ollama / an
//! external OpenAI-shaped API).
//!
//! The suite had near-identical copies of this client (care0's intent planner, data0's planner,
//! kariz's generator) plus type0's embedder — the same OpenAI-shaped HTTP wire format. This crate is
//! the one place that speaks it, so a fix (a thinking-block parse, an auth header) lands once. Text
//! embeddings live here too: see [`EmbeddingProvider`], [`OpenAiEmbedder`] and [`MockEmbedder`].
//!
//! # What this crate deliberately does NOT do
//! Environment-variable names differ per app (`PLANNER_*`, `ANTHROPIC_*`, `KARIZ_*`), and so do the
//! prompt templates and the egress/consent policy around a call. Those stay app-side: a caller reads
//! its own config, builds a provider, and composes its own prompt. This crate only turns a
//! [`Prompt`] into generated text.
//!
//! # Example
//! ```no_run
//! use zero_llm::{AnthropicProvider, LlmProvider, Prompt};
//! # async fn run() -> zero_llm::LlmResult {
//! let llm = AnthropicProvider::new("sk-...", "claude-haiku-5-5", None, 1024);
//! let text = llm.generate("You are concise.", "Summarise: ...").await?;
//! // Or with per-call options (clamped to the provider's ceiling):
//! let json = llm
//!     .complete(&Prompt::new("Reply with JSON only.", "route this").json_object().max_tokens(256))
//!     .await?;
//! # Ok(text)
//! # }
//! ```

mod anthropic;
mod embeddings;
mod mock;
mod openai;

pub use anthropic::AnthropicProvider;
pub use embeddings::{EmbeddingProvider, MockEmbedder, OpenAiEmbedder};
pub use mock::MockProvider;
pub use openai::OpenAiProvider;

use async_trait::async_trait;
use std::time::Duration;

/// What a provider call returns: generated text, or a [`LlmError`] describing why it failed. Callers
/// typically log the error and fall back to a deterministic path rather than propagate it.
pub type LlmResult = Result<String, LlmError>;

/// Why an LLM call failed.
#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    /// The HTTP request never completed (connect, DNS, timeout, TLS).
    #[error("llm transport error: {0}")]
    Transport(String),
    /// The endpoint answered with a non-success status. `body` carries the provider's reason
    /// (a bad model id, an auth failure) for diagnosis — never the api key, which is only ever a header.
    #[error("llm http {status}: {body}")]
    Status { status: u16, body: String },
    /// The response was not the JSON shape this provider expects, or carried no text block.
    #[error("llm decode error: {0}")]
    Decode(String),
}

/// A single-turn prompt plus the per-call knobs the providers understand. Build one with
/// [`Prompt::new`] and the chainable setters; every knob is optional and falls back to the provider's
/// own default.
#[derive(Clone, Debug, Default)]
pub struct Prompt {
    /// System instruction (Anthropic `system`; OpenAI a leading `system` message).
    pub system: String,
    /// The user turn.
    pub user: String,
    /// Requested output-token ceiling for THIS call. It is clamped down to the provider's configured
    /// maximum (a call can ask for less, never more), so one operator knob still bounds spend.
    pub max_tokens: Option<u32>,
    /// Sampling temperature. Left unset by default — omit it for models (e.g. Claude 5) that reject it.
    pub temperature: Option<f32>,
    /// Ask for a structured JSON object. On OpenAI-compatible endpoints this sets
    /// `response_format: {"type":"json_object"}`; Anthropic has no wire flag, so there it is a no-op
    /// and the caller's system prompt must instruct JSON (the providers are otherwise identical).
    pub json_object: bool,
    /// Per-call timeout override. Unset uses the provider's default.
    pub timeout: Option<Duration>,
}

impl Prompt {
    /// A prompt with just a system instruction and a user turn; all knobs default.
    pub fn new(system: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            system: system.into(),
            user: user.into(),
            ..Self::default()
        }
    }

    /// Request (at most) this many output tokens for the call; clamped to the provider's ceiling.
    #[must_use]
    pub fn max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = Some(n);
        self
    }

    /// Set the sampling temperature.
    #[must_use]
    pub fn temperature(mut self, t: f32) -> Self {
        self.temperature = Some(t);
        self
    }

    /// Ask the model for a JSON object (see [`Prompt::json_object`](struct.Prompt.html#structfield.json_object)).
    #[must_use]
    pub fn json_object(mut self) -> Self {
        self.json_object = true;
        self
    }

    /// Override the provider's default timeout for this call.
    #[must_use]
    pub fn timeout(mut self, d: Duration) -> Self {
        self.timeout = Some(d);
        self
    }
}

/// A chat/completions LLM behind one seam. Implemented by [`AnthropicProvider`], [`OpenAiProvider`]
/// and [`MockProvider`]; a caller holds a `Box<dyn LlmProvider>` chosen from its own config.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    /// Generate text from a (system, user) prompt using the provider's defaults. Convenience for
    /// [`complete`](LlmProvider::complete) with a bare [`Prompt`].
    async fn generate(&self, system: &str, user: &str) -> LlmResult {
        self.complete(&Prompt::new(system, user)).await
    }

    /// Generate text with per-call options.
    async fn complete(&self, prompt: &Prompt) -> LlmResult;

    /// A short provider name for logs (`"anthropic"`, `"openai"`, `"mock"`).
    fn name(&self) -> &str;
}

/// Build a default reqwest client without panicking (the workspace forbids `expect`/`unwrap` in
/// shipped code). Shared by the HTTP providers; a caller that needs a custom client (a specific DNS
/// resolver, a proxy) injects one via each provider's `with_client` constructor.
pub(crate) fn default_client() -> reqwest::Client {
    reqwest::Client::builder().build().unwrap_or_default()
}

/// Clamp a per-call token request to the provider's ceiling: a call may ask for less, never more.
pub(crate) fn effective_max_tokens(requested: Option<u32>, ceiling: u32) -> u32 {
    requested.map_or(ceiling, |r| r.min(ceiling))
}
