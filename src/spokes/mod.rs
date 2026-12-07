pub mod blender_preset;
pub mod dev_spoke;
pub mod external_bridge;
pub mod fs_spoke;
pub mod sys_spoke;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use rmcp::model::{JsonObject, Tool, ToolAnnotations};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{RwLock, broadcast};

use crate::db::Database;
use crate::db::repo::{NewAuditLog, PermissionProfile};
use crate::error::{AppError, AppResult};
use crate::state::AuditEvent;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Mandatory MCP Tool Safety Annotations per RigPort specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolSafetyHints {
    pub title: String,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolSafetyHints {
    pub fn to_rmcp(&self) -> ToolAnnotations {
        ToolAnnotations::with_title(self.title.clone())
            .read_only(self.read_only_hint)
            .destructive(self.destructive_hint)
            .idempotent(self.idempotent_hint)
            .open_world(self.open_world_hint)
    }
}

/// Tool descriptor owned by a spoke.
#[derive(Debug, Clone)]
pub struct SpokeToolSpec {
    pub spoke_id: String,
    pub name: String,
    pub description: String,
    pub input_schema: Arc<JsonObject>,
    pub hints: ToolSafetyHints,
}

impl SpokeToolSpec {
    pub fn to_rmcp_tool(&self) -> Tool {
        let mut tool = Tool::new(
            self.name.clone(),
            self.description.clone(),
            Arc::clone(&self.input_schema),
        );
        tool = tool.with_title(self.hints.title.clone());
        tool.annotations = Some(self.hints.to_rmcp());
        tool
    }
}

/// Caller context derived from the validated OAuth 2.1 token + PermissionProfile.
#[derive(Debug, Clone)]
pub struct ExecutionContext {
    pub client_id: String,
    pub profile: PermissionProfile,
}

/// Spoke abstraction implemented by built-in spokes (`fs`, `dev`, `sys`)
/// and dynamic external MCP bridges.
pub trait Spoke: Send + Sync {
    fn id(&self) -> &str;
    fn list_tools(&self) -> Vec<SpokeToolSpec>;
    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        args: Map<String, Value>,
        ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, AppResult<Value>>;
}

/// Helper to build a `JsonObject` schema from a `serde_json::Value` object.
pub fn schema_from_value(v: Value) -> Arc<JsonObject> {
    match v {
        Value::Object(map) => Arc::new(map),
        _ => Arc::new(Map::new()),
    }
}

/// Matches a tool name against a profile pattern (`*`, `fs_*`, or exact name).
pub fn pattern_matches(pattern: &str, candidate: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }
    pattern == candidate
}

/// Central dispatcher managing built-in & external spokes, profile filtering, and audit logging.
#[derive(Clone)]
pub struct SpokeManager {
    spokes: Arc<RwLock<HashMap<String, Arc<dyn Spoke>>>>,
    enabled: Arc<RwLock<HashSet<String>>>,
    db: Database,
    audit_tx: broadcast::Sender<AuditEvent>,
    tools_changed_tx: broadcast::Sender<()>,
}

impl SpokeManager {
    pub fn new(db: Database, audit_tx: broadcast::Sender<AuditEvent>) -> Self {
        let (tools_changed_tx, _) = broadcast::channel(32);
        Self {
            spokes: Arc::new(RwLock::new(HashMap::new())),
            enabled: Arc::new(RwLock::new(HashSet::new())),
            db,
            audit_tx,
            tools_changed_tx,
        }
    }

    pub fn subscribe_tools_changed(&self) -> broadcast::Receiver<()> {
        self.tools_changed_tx.subscribe()
    }

    pub fn notify_tools_changed(&self) {
        let _ = self.tools_changed_tx.send(());
    }

    pub async fn register_spoke(&self, spoke: Arc<dyn Spoke>, is_enabled: bool) {
        let id = spoke.id().to_string();
        self.spokes.write().await.insert(id.clone(), spoke);
        let mut en = self.enabled.write().await;
        if is_enabled {
            en.insert(id);
        } else {
            en.remove(&id);
        }
        let _ = self.tools_changed_tx.send(());
    }

    pub async fn unregister_spoke(&self, spoke_id: &str) {
        self.spokes.write().await.remove(spoke_id);
        self.enabled.write().await.remove(spoke_id);
        let _ = self.tools_changed_tx.send(());
    }

    pub async fn set_spoke_enabled(&self, spoke_id: &str, is_enabled: bool) {
        let mut en = self.enabled.write().await;
        if is_enabled {
            en.insert(spoke_id.to_string());
        } else {
            en.remove(spoke_id);
        }
        let _ = self.tools_changed_tx.send(());
    }

    pub async fn is_spoke_enabled(&self, spoke_id: &str) -> bool {
        self.enabled.read().await.contains(spoke_id)
    }

    /// Returns all tools registered for `spoke_id` (even when disabled) for Admin UI inspection.
    pub async fn list_tools_for_spoke(&self, spoke_id: &str) -> Vec<SpokeToolSpec> {
        let spokes = self.spokes.read().await;
        spokes
            .get(spoke_id)
            .map(|s| s.list_tools())
            .unwrap_or_default()
    }

    /// Lists tools visible to the given `PermissionProfile`, respecting enabled spokes.
    pub async fn list_tools_for_profile(&self, profile: &PermissionProfile) -> Vec<SpokeToolSpec> {
        let spokes = self.spokes.read().await;
        let enabled = self.enabled.read().await;
        let mut out = Vec::new();

        for (id, spoke) in spokes.iter() {
            if !enabled.contains(id) {
                continue;
            }
            if !profile
                .allowed_spokes
                .iter()
                .any(|p| pattern_matches(p, id))
            {
                continue;
            }
            for tool in spoke.list_tools() {
                if profile
                    .allowed_tools
                    .iter()
                    .any(|p| pattern_matches(p, &tool.name))
                {
                    out.push(tool);
                }
            }
        }

        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }

    /// Dispatches a tool call, enforcing spoke enabled state & profile rules, and records
    /// the result in `audit_logs` + SSE broadcast.
    pub async fn dispatch_tool(
        &self,
        tool_name: &str,
        args: Map<String, Value>,
        ctx: &ExecutionContext,
    ) -> AppResult<Value> {
        let start = Instant::now();
        let target = {
            let spokes = self.spokes.read().await;
            let enabled = self.enabled.read().await;
            let mut found: Option<Arc<dyn Spoke>> = None;
            for (id, spoke) in spokes.iter() {
                if enabled.contains(id) && spoke.list_tools().iter().any(|t| t.name == tool_name) {
                    found = Some(Arc::clone(spoke));
                    break;
                }
            }
            found
        };

        let Some(spoke) = target else {
            self.record_audit(
                Some(&ctx.client_id),
                Some(&ctx.profile.id),
                "unknown",
                tool_name,
                "denied",
                start.elapsed().as_millis() as i64,
                "tool not found or spoke disabled".to_string(),
            )
            .await;
            return Err(AppError::NotFound(format!(
                "tool '{tool_name}' is not available"
            )));
        };

        let spoke_id = spoke.id().to_string();
        let spoke_allowed = ctx
            .profile
            .allowed_spokes
            .iter()
            .any(|p| pattern_matches(p, &spoke_id));
        let tool_allowed = ctx
            .profile
            .allowed_tools
            .iter()
            .any(|p| pattern_matches(p, tool_name));

        if !spoke_allowed || !tool_allowed {
            self.record_audit(
                Some(&ctx.client_id),
                Some(&ctx.profile.id),
                &spoke_id,
                tool_name,
                "denied",
                start.elapsed().as_millis() as i64,
                format!("profile '{}' forbids tool '{tool_name}'", ctx.profile.id),
            )
            .await;
            return Err(AppError::Forbidden(format!(
                "profile '{}' does not permit '{tool_name}'",
                ctx.profile.name
            )));
        }

        let res = spoke.call_tool(tool_name, args, ctx).await;
        let latency_ms = start.elapsed().as_millis() as i64;

        match &res {
            Ok(_) => {
                self.record_audit(
                    Some(&ctx.client_id),
                    Some(&ctx.profile.id),
                    &spoke_id,
                    tool_name,
                    "ok",
                    latency_ms,
                    "executed".to_string(),
                )
                .await;
            }
            Err(err) => {
                let status = if matches!(err, AppError::Forbidden(_)) {
                    "denied"
                } else {
                    "error"
                };
                self.record_audit(
                    Some(&ctx.client_id),
                    Some(&ctx.profile.id),
                    &spoke_id,
                    tool_name,
                    status,
                    latency_ms,
                    err.to_string(),
                )
                .await;
            }
        }

        res
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit(
        &self,
        client_id: Option<&str>,
        profile_id: Option<&str>,
        spoke: &str,
        tool: &str,
        status: &str,
        latency_ms: i64,
        detail: String,
    ) {
        if let Ok(event) = self
            .db
            .insert_audit_log(NewAuditLog {
                client_id: client_id.map(ToString::to_string),
                profile_id: profile_id.map(ToString::to_string),
                spoke: spoke.to_string(),
                tool: tool.to_string(),
                status: status.to_string(),
                latency_ms,
                detail,
            })
            .await
        {
            let _ = self.audit_tx.send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    struct DummySpoke;

    impl Spoke for DummySpoke {
        fn id(&self) -> &str {
            "dummy"
        }

        fn list_tools(&self) -> Vec<SpokeToolSpec> {
            vec![
                SpokeToolSpec {
                    spoke_id: "dummy".into(),
                    name: "dummy_read".into(),
                    description: "read".into(),
                    input_schema: schema_from_value(json!({"type": "object"})),
                    hints: ToolSafetyHints {
                        title: "Dummy Read".into(),
                        read_only_hint: true,
                        destructive_hint: false,
                        idempotent_hint: true,
                        open_world_hint: false,
                    },
                },
                SpokeToolSpec {
                    spoke_id: "dummy".into(),
                    name: "dummy_write".into(),
                    description: "write".into(),
                    input_schema: schema_from_value(json!({"type": "object"})),
                    hints: ToolSafetyHints {
                        title: "Dummy Write".into(),
                        read_only_hint: false,
                        destructive_hint: true,
                        idempotent_hint: true,
                        open_world_hint: false,
                    },
                },
            ]
        }

        fn call_tool<'a>(
            &'a self,
            tool_name: &'a str,
            _args: Map<String, Value>,
            _ctx: &'a ExecutionContext,
        ) -> BoxFuture<'a, AppResult<Value>> {
            Box::pin(async move { Ok(json!({ "called": tool_name })) })
        }
    }

    #[tokio::test]
    async fn profile_filtering_and_audit_broadcast_work() {
        let db = Database::open_in_memory().await.unwrap();
        let (tx, mut rx) = broadcast::channel(16);
        let mgr = SpokeManager::new(db.clone(), tx);
        mgr.register_spoke(Arc::new(DummySpoke), true).await;

        let profile = PermissionProfile {
            id: "p1".into(),
            name: "Read Only".into(),
            description: "".into(),
            allowed_spokes: vec!["dummy".into()],
            allowed_tools: vec!["dummy_read".into()],
            allowed_root_ids: vec!["*".into()],
            allow_write: false,
            allow_unsafe_dev_flags: false,
            created_at: "".into(),
        };

        let tools = mgr.list_tools_for_profile(&profile).await;
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "dummy_read");
        let rmcp_tool = tools[0].to_rmcp_tool();
        assert_eq!(
            rmcp_tool.annotations.as_ref().unwrap().read_only_hint,
            Some(true)
        );

        let ctx = ExecutionContext {
            client_id: "c1".into(),
            profile,
        };
        let ok = mgr
            .dispatch_tool("dummy_read", Map::new(), &ctx)
            .await
            .unwrap();
        assert_eq!(ok["called"], "dummy_read");
        let ev1 = rx.recv().await.unwrap();
        assert_eq!(ev1.status, "ok");

        let denied = mgr.dispatch_tool("dummy_write", Map::new(), &ctx).await;
        assert!(matches!(denied, Err(AppError::Forbidden(_))));
        let ev2 = rx.recv().await.unwrap();
        assert_eq!(ev2.status, "denied");
    }
}
