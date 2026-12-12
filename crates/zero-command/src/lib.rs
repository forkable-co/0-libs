//! A command registry for the 0 suite.
//!
//! The load-bearing idea (borrowed from FigCraft's engine): **every state change is a registered
//! command**, so the web UI, a CLI, and an MCP/agent surface all drive the *same* code — and every write
//! has one place to audit, undo and gate. A command is one typed, named, documented unit:
//!
//! - [`CommandMeta`] describes it (stable id, summary, parameter doc, whether it writes) — this is what an
//!   agent lists.
//! - [`Command`] runs it against an application context `Ctx` (the DB pool, the authenticated caller, …),
//!   taking and returning JSON.
//! - [`Registry`] collects commands and dispatches by id, and can filter to the set an agent with a given
//!   write scope may call (the basis for rule 18: no ambient, all-command access).
//!
//! The crate is transport- and storage-agnostic: it pulls in no web framework and no database. An app
//! supplies `Ctx`, registers its commands, and exposes the registry however it likes (REST, CLI, MCP).

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Serialize;
use serde_json::Value;

#[cfg(feature = "mcp")]
pub mod mcp;

/// Static description of a command, surfaced to agents, menus and CLIs.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CommandMeta {
    /// Stable, namespaced id, e.g. `"card.update"`.
    pub id: &'static str,
    /// One line on what it does.
    pub summary: &'static str,
    /// Agent-readable parameter documentation (e.g. a JSON shape: `{ id, title?, status? }`).
    pub params: &'static str,
    /// Whether the command mutates state — one audit entry / one undo step. Read-only commands are safe
    /// to expose to an agent that only has read scope.
    pub writes: bool,
}

/// Why a command could not run.
#[derive(Debug, thiserror::Error)]
pub enum CommandError {
    /// No command with this id is registered.
    #[error("unknown command: {0}")]
    Unknown(String),
    /// The parameters did not match what the command expects.
    #[error("invalid parameters: {0}")]
    BadParams(String),
    /// The caller is not allowed to run this command (authz, or write scope on a writing command).
    #[error("not permitted")]
    Denied,
    /// The target does not exist.
    #[error("not found")]
    NotFound,
    /// The command ran but failed.
    #[error("{0}")]
    Failed(String),
}

/// One registered command, parameterised by the application context it runs against.
#[async_trait::async_trait]
pub trait Command<Ctx>: Send + Sync {
    /// Its static description.
    fn meta(&self) -> CommandMeta;
    /// Run it: validate `params`, do the work against `ctx`, return a JSON result.
    async fn run(&self, ctx: &Ctx, params: Value) -> Result<Value, CommandError>;
}

/// A set of commands sharing one application context type.
pub struct Registry<Ctx> {
    by_id: BTreeMap<&'static str, Arc<dyn Command<Ctx>>>,
}

impl<Ctx> Default for Registry<Ctx> {
    fn default() -> Self {
        Self {
            by_id: BTreeMap::new(),
        }
    }
}

impl<Ctx> Registry<Ctx> {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a command. A later registration with the same id replaces the earlier one.
    pub fn register(&mut self, cmd: Arc<dyn Command<Ctx>>) -> &mut Self {
        let id = cmd.meta().id;
        self.by_id.insert(id, cmd);
        self
    }

    /// Every command's description, id-sorted.
    pub fn metas(&self) -> Vec<CommandMeta> {
        self.by_id.values().map(|c| c.meta()).collect()
    }

    /// The descriptions an agent with the given write access may call: read-only commands always, writing
    /// commands only when `allow_writes` is true.
    pub fn callable(&self, allow_writes: bool) -> Vec<CommandMeta> {
        self.by_id
            .values()
            .map(|c| c.meta())
            .filter(|m| allow_writes || !m.writes)
            .collect()
    }

    /// Look up one command by id.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn Command<Ctx>>> {
        self.by_id.get(id)
    }

    /// Dispatch by id. `allow_writes` gates writing commands so an agent with read-only scope cannot run
    /// them even if it knows the id (returns [`CommandError::Denied`]).
    pub async fn dispatch(
        &self,
        ctx: &Ctx,
        id: &str,
        params: Value,
        allow_writes: bool,
    ) -> Result<Value, CommandError> {
        let cmd = self
            .by_id
            .get(id)
            .ok_or_else(|| CommandError::Unknown(id.to_string()))?;
        if cmd.meta().writes && !allow_writes {
            return Err(CommandError::Denied);
        }
        cmd.run(ctx, params).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct Ctx {
        tally: std::sync::Mutex<i64>,
    }

    struct Get;
    #[async_trait::async_trait]
    impl Command<Ctx> for Get {
        fn meta(&self) -> CommandMeta {
            CommandMeta {
                id: "count.get",
                summary: "read the tally",
                params: "{}",
                writes: false,
            }
        }
        async fn run(&self, ctx: &Ctx, _p: Value) -> Result<Value, CommandError> {
            Ok(json!({ "count": *ctx.tally.lock().unwrap() }))
        }
    }

    struct Add;
    #[async_trait::async_trait]
    impl Command<Ctx> for Add {
        fn meta(&self) -> CommandMeta {
            CommandMeta {
                id: "count.add",
                summary: "add n",
                params: "{ n }",
                writes: true,
            }
        }
        async fn run(&self, ctx: &Ctx, p: Value) -> Result<Value, CommandError> {
            let n = p
                .get("n")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| CommandError::BadParams("n".into()))?;
            let mut t = ctx.tally.lock().unwrap();
            *t += n;
            Ok(json!({ "count": *t }))
        }
    }

    fn registry() -> Registry<Ctx> {
        let mut r = Registry::new();
        r.register(Arc::new(Get)).register(Arc::new(Add));
        r
    }

    #[tokio::test]
    async fn dispatch_reads_and_writes() {
        let r = registry();
        let ctx = Ctx {
            tally: std::sync::Mutex::new(0),
        };
        let out = r
            .dispatch(&ctx, "count.add", json!({ "n": 5 }), true)
            .await
            .unwrap();
        assert_eq!(out, json!({ "count": 5 }));
        let out = r
            .dispatch(&ctx, "count.get", json!({}), false)
            .await
            .unwrap();
        assert_eq!(out, json!({ "count": 5 }));
    }

    #[tokio::test]
    async fn write_scope_is_enforced() {
        let r = registry();
        let ctx = Ctx {
            tally: std::sync::Mutex::new(0),
        };
        // read-only agent cannot run a writing command, even by id
        let err = r
            .dispatch(&ctx, "count.add", json!({ "n": 1 }), false)
            .await
            .unwrap_err();
        assert!(matches!(err, CommandError::Denied));
        assert_eq!(
            *ctx.tally.lock().unwrap(),
            0,
            "the write must not have happened"
        );
    }

    #[tokio::test]
    async fn unknown_and_bad_params() {
        let r = registry();
        let ctx = Ctx {
            tally: std::sync::Mutex::new(0),
        };
        assert!(matches!(
            r.dispatch(&ctx, "nope", json!({}), true).await.unwrap_err(),
            CommandError::Unknown(_)
        ));
        assert!(matches!(
            r.dispatch(&ctx, "count.add", json!({}), true)
                .await
                .unwrap_err(),
            CommandError::BadParams(_)
        ));
    }

    #[test]
    fn callable_filters_by_write_scope() {
        let r = registry();
        let read_only: Vec<_> = r.callable(false).into_iter().map(|m| m.id).collect();
        assert_eq!(read_only, vec!["count.get"]);
        let full: Vec<_> = r.callable(true).into_iter().map(|m| m.id).collect();
        assert_eq!(full, vec!["count.add", "count.get"]); // id-sorted
    }
}
