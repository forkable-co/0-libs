# zero-llm

Bring-your-own-LLM provider client for the 0 suite: one `LlmProvider` trait with three
implementations —

- `AnthropicProvider` — the native Anthropic Messages API (`/v1/messages`, `x-api-key`),
- `OpenAiProvider` — any OpenAI-compatible `/chat/completions` endpoint (external, or a local
  vLLM / Ollama / LM Studio server; api key optional),
- `MockProvider` — deterministic, no network, for tests and dry-runs.

It exists because the suite had four near-identical copies of these two HTTP shapes (care0's intent
planner, data0's planner, kariz's generator, type0's embedder). This crate owns the wire format so a
fix — a thinking-block parse, an auth header, a timeout — lands once.

## What it does not do

Config lives with the caller. Environment-variable names differ per app (`PLANNER_*`,
`ANTHROPIC_*`, `KARIZ_*`), as do prompt templates and the egress/consent policy around a call. An
app reads its own config, picks a provider, and composes its own prompt; `zero-llm` only turns a
`Prompt` into generated text.

## Usage

```rust
use zero_llm::{AnthropicProvider, LlmProvider, Prompt};

let llm = AnthropicProvider::new("sk-...", "claude-haiku-5-5", None, 1024);

// Simple text generation:
let text = llm.generate("You are concise.", "Summarise: ...").await?;

// Per-call options (max_tokens is clamped DOWN to the provider's ceiling, never up):
let json = llm
    .complete(&Prompt::new("Reply with JSON only.", "route this request")
        .json_object()
        .max_tokens(256))
    .await?;
```

`json_object()` sets `response_format: {"type":"json_object"}` on OpenAI-compatible endpoints; the
Anthropic API has no such flag, so there it is a no-op and your system prompt must instruct JSON.

Need a custom HTTP client (an IPv4-only DNS resolver for an IPv4-only container, a proxy, a shared
pool)? Build the provider with `AnthropicProvider::with_client(...)` /
`OpenAiProvider::with_client(...)`.

Part of [0-libs](https://github.com/forkable-co/0-libs); MPL-2.0.
