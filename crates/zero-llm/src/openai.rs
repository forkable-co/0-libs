//! Any OpenAI-compatible chat-completions endpoint (`POST {base_url}/chat/completions`).

use async_trait::async_trait;

use crate::{LlmError, LlmProvider, LlmResult, Prompt, default_client, effective_max_tokens};

/// Talks to an OpenAI-shaped `/chat/completions` endpoint — an external OpenAI API, or a local
/// server (vLLM, Ollama, LM Studio). `api_key` is optional: unauthenticated local servers need none.
pub struct OpenAiProvider {
    client: reqwest::Client,
    api_key: Option<String>,
    model: String,
    base_url: String,
    max_tokens: u32,
}

impl OpenAiProvider {
    /// A provider with a default HTTP client. `max_tokens` is the output ceiling every call is
    /// clamped to.
    pub fn new(
        api_key: Option<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
        max_tokens: u32,
    ) -> Self {
        Self::with_client(default_client(), api_key, model, base_url, max_tokens)
    }

    /// Like [`new`](Self::new) but with a caller-supplied client (custom DNS resolver, proxy, pool).
    pub fn with_client(
        client: reqwest::Client,
        api_key: Option<String>,
        model: impl Into<String>,
        base_url: impl Into<String>,
        max_tokens: u32,
    ) -> Self {
        Self {
            client,
            api_key,
            model: model.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            max_tokens,
        }
    }
}

#[async_trait]
impl LlmProvider for OpenAiProvider {
    async fn complete(&self, prompt: &Prompt) -> LlmResult {
        let mut body = serde_json::json!({
            "model": self.model,
            "max_tokens": effective_max_tokens(prompt.max_tokens, self.max_tokens),
            "messages": [
                { "role": "system", "content": prompt.system },
                { "role": "user", "content": prompt.user },
            ],
        });
        if let Some(t) = prompt.temperature {
            body["temperature"] = serde_json::json!(t);
        }
        if prompt.json_object {
            body["response_format"] = serde_json::json!({ "type": "json_object" });
        }

        let mut req = self
            .client
            .post(format!("{}/chat/completions", self.base_url))
            .json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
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
        v["choices"][0]["message"]["content"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| LlmError::Decode("no choices[0].message.content in response".into()))
    }

    fn name(&self) -> &str {
        "openai"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_trailing_slash_trimmed() {
        let p = OpenAiProvider::new(None, "m", "http://localhost:11434/v1/", 10);
        assert_eq!(p.base_url, "http://localhost:11434/v1");
    }
}
