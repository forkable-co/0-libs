//! A Model Context Protocol (MCP) surface over a [`Registry`](crate::Registry).
//!
//! Transport-agnostic on purpose: this handles the MCP JSON-RPC methods (`initialize`, `tools/list`,
//! `tools/call`, `ping`) against a registry, and the app supplies the transport (usually stdio) and the
//! context. Each command becomes one MCP tool; the agent's **write scope** decides which tools it sees and
//! may call (rule 18 — no ambient, all-command access). An app binary is then tiny:
//!
//! ```ignore
//! let mut line = String::new();
//! while stdin.read_line(&mut line)? != 0 {
//!     let req: serde_json::Value = serde_json::from_str(&line)?;
//!     if let Some(resp) = mcp::handle_rpc(&registry, &ctx, allow_writes, &info, &req).await {
//!         println!("{}", serde_json::to_string(&resp)?);
//!     }
//!     line.clear();
//! }
//! ```

use serde_json::{Value, json};

use crate::Registry;

/// MCP protocol version this surface speaks.
pub const PROTOCOL_VERSION: &str = "2024-11-05";

/// What the server reports about itself at `initialize`.
#[derive(Clone, Copy, Debug)]
pub struct ServerInfo {
    pub name: &'static str,
    pub version: &'static str,
}

/// The MCP `tools/list` entries for the commands the given write scope may call.
pub fn tool_definitions<Ctx>(reg: &Registry<Ctx>, allow_writes: bool) -> Vec<Value> {
    reg.callable(allow_writes)
        .into_iter()
        .map(|m| {
            json!({
                "name": m.id,
                "description": if m.writes { format!("{} (writes)", m.summary) } else { m.summary.to_string() },
                "inputSchema": {
                    "type": "object",
                    "description": m.params,
                    "additionalProperties": true
                }
            })
        })
        .collect()
}

/// Handle one MCP JSON-RPC message. Returns the JSON-RPC response to write back, or `None` for a
/// notification (no `id`) that takes no reply.
///
/// `allow_writes` is the caller's scope: with it false, writing tools are neither listed nor callable
/// (a `tools/call` to one returns an error result).
pub async fn handle_rpc<Ctx>(
    reg: &Registry<Ctx>,
    ctx: &Ctx,
    allow_writes: bool,
    info: &ServerInfo,
    req: &Value,
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let ok = |result: Value| Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    let err = |code: i64, message: &str| {
        Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }))
    };

    match method {
        "initialize" => ok(json!({
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": info.name, "version": info.version }
        })),
        "ping" => ok(json!({})),
        "tools/list" => ok(json!({ "tools": tool_definitions(reg, allow_writes) })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match reg.dispatch(ctx, name, args, allow_writes).await {
                Ok(v) => ok(json!({
                    "content": [{ "type": "text", "text": v.to_string() }],
                    "isError": false
                })),
                Err(e) => ok(json!({
                    "content": [{ "type": "text", "text": e.to_string() }],
                    "isError": true
                })),
            }
        }
        // Notifications (no id) take no reply; unknown *requests* are a protocol error.
        _ if id.is_some() => err(-32601, "method not found"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use serde_json::{Value, json};

    use super::*;
    use crate::{Command, CommandError, CommandMeta};

    struct Ctx;
    struct Echo;
    #[async_trait]
    impl Command<Ctx> for Echo {
        fn meta(&self) -> CommandMeta {
            CommandMeta {
                id: "echo.say",
                summary: "echo text",
                params: "{ text }",
                writes: false,
            }
        }
        async fn run(&self, _c: &Ctx, p: Value) -> Result<Value, CommandError> {
            Ok(json!({ "said": p.get("text").cloned().unwrap_or(Value::Null) }))
        }
    }
    struct Wipe;
    #[async_trait]
    impl Command<Ctx> for Wipe {
        fn meta(&self) -> CommandMeta {
            CommandMeta {
                id: "data.wipe",
                summary: "delete everything",
                params: "{}",
                writes: true,
            }
        }
        async fn run(&self, _c: &Ctx, _p: Value) -> Result<Value, CommandError> {
            Ok(json!({ "wiped": true }))
        }
    }

    fn reg() -> Registry<Ctx> {
        let mut r = Registry::new();
        r.register(Arc::new(Echo)).register(Arc::new(Wipe));
        r
    }
    const INFO: ServerInfo = ServerInfo {
        name: "test",
        version: "0",
    };

    #[tokio::test]
    async fn initialize_reports_protocol_and_tools_capability() {
        let resp = handle_rpc(
            &reg(),
            &Ctx,
            true,
            &INFO,
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        )
        .await
        .unwrap();
        assert_eq!(resp["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert!(resp["result"]["capabilities"]["tools"].is_object());
    }

    #[tokio::test]
    async fn tools_list_hides_writes_for_readonly_scope() {
        let ro = handle_rpc(
            &reg(),
            &Ctx,
            false,
            &INFO,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await
        .unwrap();
        let names: Vec<&str> = ro["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["echo.say"]);

        let full = handle_rpc(
            &reg(),
            &Ctx,
            true,
            &INFO,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        )
        .await
        .unwrap();
        assert_eq!(full["result"]["tools"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn tools_call_runs_and_write_scope_is_enforced() {
        let call = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo.say","arguments":{"text":"hi"}}});
        let resp = handle_rpc(&reg(), &Ctx, false, &INFO, &call).await.unwrap();
        assert_eq!(resp["result"]["isError"], json!(false));
        assert!(
            resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("hi")
        );

        // read-only scope cannot call a writing tool
        let wipe = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"data.wipe","arguments":{}}});
        let resp = handle_rpc(&reg(), &Ctx, false, &INFO, &wipe).await.unwrap();
        assert_eq!(
            resp["result"]["isError"],
            json!(true),
            "denied write should surface as an error result"
        );
    }

    #[tokio::test]
    async fn notifications_get_no_reply_unknown_requests_error() {
        assert!(
            handle_rpc(
                &reg(),
                &Ctx,
                true,
                &INFO,
                &json!({"jsonrpc":"2.0","method":"notifications/initialized"})
            )
            .await
            .is_none()
        );
        let resp = handle_rpc(
            &reg(),
            &Ctx,
            true,
            &INFO,
            &json!({"jsonrpc":"2.0","id":9,"method":"bogus"}),
        )
        .await
        .unwrap();
        assert_eq!(resp["error"]["code"], json!(-32601));
    }
}
