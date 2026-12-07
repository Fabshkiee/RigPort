use std::collections::HashMap;
use std::sync::Arc;

use rmcp::ServiceExt;
use rmcp::model::CallToolRequestParams;
use rmcp::service::{RoleClient, RunningService};
use rmcp::transport::{StreamableHttpClientTransport, TokioChildProcess};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::process::Command;
use tokio::sync::RwLock;

use crate::error::{AppError, AppResult};
use crate::spokes::{BoxFuture, ExecutionContext, Spoke, SpokeToolSpec, ToolSafetyHints};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExternalTransport {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env: HashMap<String, String>,
    },
    Http {
        url: String,
        #[serde(default)]
        auth_header: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalSpokeConfig {
    #[serde(flatten)]
    pub transport: ExternalTransport,
}

impl ExternalSpokeConfig {
    /// Parses config stored in `spokes.config_json` (supports both tagged and legacy flat stdio JSON).
    pub fn from_json(v: &Value) -> AppResult<Self> {
        if v.get("type").is_some() {
            return serde_json::from_value(v.clone())
                .map_err(|e| AppError::BadRequest(format!("invalid external spoke config: {e}")));
        }
        if let Some(cmd) = v.get("command").and_then(|c| c.as_str()) {
            let args = v
                .get("args")
                .and_then(|a| a.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let env = v
                .get("env")
                .and_then(|e| serde_json::from_value(e.clone()).ok())
                .unwrap_or_default();
            return Ok(Self {
                transport: ExternalTransport::Stdio {
                    command: cmd.to_string(),
                    args,
                    env,
                },
            });
        }
        if let Some(url) = v.get("url").and_then(|u| u.as_str()) {
            let auth_header = v
                .get("auth_header")
                .and_then(|h| h.as_str())
                .map(ToString::to_string);
            return Ok(Self {
                transport: ExternalTransport::Http {
                    url: url.to_string(),
                    auth_header,
                },
            });
        }
        Err(AppError::BadRequest(
            "external spoke config must specify stdio 'command' or http 'url'".into(),
        ))
    }
}

struct ActiveExternalClient {
    service: RunningService<RoleClient, ()>,
    cached_tools: Vec<SpokeToolSpec>,
}

/// Lazy external MCP bridge (`stdio` child-process or `Streamable HTTP` client)
/// that consumes 0 processes and 0 RAM when disabled.
pub struct ExternalBridgeSpoke {
    id: String,
    config: RwLock<ExternalSpokeConfig>,
    client: Arc<RwLock<Option<ActiveExternalClient>>>,
}

impl ExternalBridgeSpoke {
    pub fn new(id: String, config: ExternalSpokeConfig) -> Self {
        Self {
            id,
            config: RwLock::new(config),
            client: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn is_connected(&self) -> bool {
        self.client.read().await.is_some()
    }

    pub async fn update_config(&self, config: ExternalSpokeConfig) {
        *self.config.write().await = config;
    }

    /// Connects to the external MCP server, fetches its tools, and caches them with `<id>_` prefix.
    pub async fn connect(&self) -> AppResult<usize> {
        self.disconnect().await;
        let cfg = self.config.read().await.clone();

        let service: RunningService<RoleClient, ()> = match cfg.transport {
            ExternalTransport::Stdio { command, args, env } => {
                let mut cmd = Command::new(&command);
                cmd.args(&args).envs(&env);
                let transport = TokioChildProcess::new(cmd).map_err(|e| {
                    AppError::Internal(format!("failed to spawn external MCP '{command}': {e}"))
                })?;
                ().serve(transport).await.map_err(|e| {
                    AppError::Internal(format!("MCP handshake failed for '{command}': {e}"))
                })?
            }
            ExternalTransport::Http { url, auth_header } => {
                let mut http_cfg =
                    rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
                        url.clone(),
                    );
                http_cfg.auth_header = auth_header;
                let transport = StreamableHttpClientTransport::from_config(http_cfg);
                ().serve(transport).await.map_err(|e| {
                    AppError::Internal(format!("HTTP MCP handshake failed for '{url}': {e}"))
                })?
            }
        };

        let remote_tools = service.list_all_tools().await.map_err(|e| {
            AppError::Internal(format!("failed to list tools for spoke '{}': {e}", self.id))
        })?;

        let cached_tools: Vec<SpokeToolSpec> = remote_tools
            .into_iter()
            .map(|t| {
                let prefixed = prefix_tool_name(&self.id, &t.name);
                let hints = match t.annotations {
                    Some(ann) => ToolSafetyHints {
                        title: ann.title.unwrap_or_else(|| prefixed.clone()),
                        read_only_hint: ann.read_only_hint.unwrap_or(false),
                        destructive_hint: ann.destructive_hint.unwrap_or(true),
                        idempotent_hint: ann.idempotent_hint.unwrap_or(false),
                        open_world_hint: ann.open_world_hint.unwrap_or(true),
                    },
                    None => ToolSafetyHints {
                        title: t.title.unwrap_or_else(|| prefixed.clone()),
                        read_only_hint: false,
                        destructive_hint: true,
                        idempotent_hint: false,
                        open_world_hint: true,
                    },
                };
                SpokeToolSpec {
                    spoke_id: self.id.clone(),
                    name: prefixed,
                    description: t.description.map(|d| d.into_owned()).unwrap_or_default(),
                    input_schema: t.input_schema,
                    hints,
                }
            })
            .collect();

        let count = cached_tools.len();
        *self.client.write().await = Some(ActiveExternalClient {
            service,
            cached_tools,
        });
        Ok(count)
    }

    /// Gracefully shuts down the external MCP client and terminates any child process.
    pub async fn disconnect(&self) {
        let prev = self.client.write().await.take();
        if let Some(active) = prev {
            let _ = active.service.cancel().await;
        }
    }

    pub async fn cached_tools_async(&self) -> Vec<SpokeToolSpec> {
        self.client
            .read()
            .await
            .as_ref()
            .map(|c| c.cached_tools.clone())
            .unwrap_or_default()
    }
}

pub fn prefix_tool_name(spoke_id: &str, remote_name: &str) -> String {
    let prefix = format!("{spoke_id}_");
    if remote_name.starts_with(&prefix) {
        remote_name.to_string()
    } else {
        format!("{prefix}{remote_name}")
    }
}

impl Spoke for ExternalBridgeSpoke {
    fn id(&self) -> &str {
        &self.id
    }

    fn list_tools(&self) -> Vec<SpokeToolSpec> {
        self.client
            .try_read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|c| c.cached_tools.clone()))
            .unwrap_or_default()
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        args: Map<String, Value>,
        _ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, AppResult<Value>> {
        Box::pin(async move {
            let prefix = format!("{}_", self.id);
            let remote_name = tool_name
                .strip_prefix(&prefix)
                .unwrap_or(tool_name)
                .to_string();

            let guard = self.client.read().await;
            let active = guard.as_ref().ok_or_else(|| {
                AppError::NotFound(format!("external spoke '{}' is not connected", self.id))
            })?;

            let result = active
                .service
                .call_tool(CallToolRequestParams::new(remote_name).with_arguments(args))
                .await
                .map_err(|e| AppError::Internal(format!("external tool call failed: {e}")))?;

            Ok(json!({
                "content": result.content,
                "is_error": result.is_error,
                "structured_content": result.structured_content,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lazy_external_spoke_starts_disconnected_and_handles_missing_binary() {
        let cfg = ExternalSpokeConfig {
            transport: ExternalTransport::Stdio {
                command: "rigport_nonexistent_mcp_binary_xyz".into(),
                args: vec![],
                env: HashMap::new(),
            },
        };
        let bridge = ExternalBridgeSpoke::new("blender".into(), cfg);
        assert!(!bridge.is_connected().await);
        assert!(bridge.list_tools().is_empty());

        let err = bridge.connect().await.unwrap_err();
        assert!(matches!(err, AppError::Internal(_)));
        assert!(!bridge.is_connected().await);
    }

    #[test]
    fn prefixes_remote_tool_names_without_doubling() {
        assert_eq!(
            prefix_tool_name("blender", "create_cube"),
            "blender_create_cube"
        );
        assert_eq!(
            prefix_tool_name("blender", "blender_create_cube"),
            "blender_create_cube"
        );
    }
}
