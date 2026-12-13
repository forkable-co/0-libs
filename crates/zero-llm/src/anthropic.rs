//! The native Anthropic Messages API (`POST {base_url}/v1/messages`, `x-api-key` auth).

use async_trait::async_trait;

use crate::{LlmError, LlmProvider, LlmResult, Prompt, default_client, effective_max_tokens};

/// Talks to the Anthropic Messages API. `base_url` defaults to `https://api.anthropic.com` but can
/// point at a gateway or proxy. The api key is sent only in the `x-api-key` header, never logged.
pub struct AnthropicProvider {
    client: reqwest::Client,
    api_key: String,
    model: String,
    base_url: String,
    max_tokens: u32,
}

impl AnthropicProvider {
    /// A provider with a default HTTP client. `max_tokens` is the output ceiling every call is
    /// clamped to.
    pub fn new(
        api_key: impl Into<String>,
        model: impl Into<String>,
        base_url: Option<String>,
        max_tokens: u32,
    ) -> Self {
        Self::with_client(default_client(), api_key, model, base_url, max_tokens)
    }

    /// Like [`new`](Self::new) but with a caller-supplied client — for a custom DNS resolver (e.g. an
    /// IPv4-only container), a proxy, or shared connection pooling.
    pub fn with_client(
        client: reqwest::Client,
        api_key: impl Into<String>,
        model: impl Into<String>,
        base_url: Option<String>,
        max_tokens: u32,
    ) -> Self {
        Self {
            client,
            api_key: api_key.into(),
            model: model.into(),
            base_url: base_url
                .unwrap_or_else(|| "https://api.anthropic.com".into())
                .trim_end_matches('/')
                .to_string(),
            max_tokens,
        }
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    async fn complete(&self, prompt: &Prompt) -> LlmResult {
        let mut body = serde_json::json!({
            "model": self.model,
            "max_tokens": effective_max_tokens(prompt.max_tokens, self.max_tokens),
            "system": prompt.system,
            "messages": [ { "role": "user", "content": prompt.user } ],
        });
        // Temperature is deprecated/rejected on some models (Claude 5), so send it only when asked.
        if let Some(t) = prompt.temperature {
            body["temperature"] = serde_json::json!(t);
        }
        // `json_object` has no Messages-API wire flag; the caller's system prompt carries the JSON
        // instruction. Intentionally nothing to set here.

        let mut req = self
            .client
            .post(format!("{}/v1/messages", self.base_url))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body);
        if let Some(d) = prompt.timeout {
            req = req.timeout(d);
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
        anthropic_text(&v).ok_or_else(|| LlmError::Decode("no text block in response".into()))
    }

    fn name(&self) -> &str {
        "anthropic"
    }
}

/// Concatenate every `text` block in a Messages response, skipping non-text blocks. Claude 5 models
/// may prepend a `thinking` block, so the answer is not always `content[0]`.
fn anthropic_text(v: &serde_json::Value) -> Option<String> {
    let blocks = v["content"].as_array()?;
    let text: String = blocks
        .iter()
        .filter(|b| b["type"] == "text")
        .filter_map(|b| b["text"].as_str())
        .collect();
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::anthropic_text;

    #[test]
    fn concatenates_text_blocks_after_thinking() {
        let v = serde_json::json!({
            "content": [
                { "type": "thinking", "thinking": "hmm" },
                { "type": "text", "text": "hello " },
                { "type": "text", "text": "world" }
            ]
        });
        assert_eq!(anthropic_text(&v).as_deref(), Some("hello world"));
    }

    #[test]
    fn missing_content_is_none() {
        assert_eq!(anthropic_text(&serde_json::json!({})), None);
    }
}
