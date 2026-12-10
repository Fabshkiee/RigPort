use std::sync::Arc;

use serde_json::{Map, Value, json};
use sysinfo::{Disks, System};
use tokio::sync::RwLock;
use url::Url;

use crate::error::{AppError, AppResult};
use crate::spokes::{
    BoxFuture, ExecutionContext, Spoke, SpokeToolSpec, ToolSafetyHints, schema_from_value,
};
use crate::state::PublicEndpointState;

/// Built-in System & Clipboard Spoke (`sys_*`).
pub struct SysSpoke {
    public_endpoint: Option<Arc<RwLock<PublicEndpointState>>>,
}

impl SysSpoke {
    pub fn new() -> Self {
        Self {
            public_endpoint: None,
        }
    }

    pub fn with_public_endpoint(public_endpoint: Arc<RwLock<PublicEndpointState>>) -> Self {
        Self {
            public_endpoint: Some(public_endpoint),
        }
    }
}

impl Default for SysSpoke {
    fn default() -> Self {
        Self::new()
    }
}

impl Spoke for SysSpoke {
    fn id(&self) -> &str {
        "sys"
    }

    fn list_tools(&self) -> Vec<SpokeToolSpec> {
        vec![
            SpokeToolSpec {
                spoke_id: "sys".into(),
                name: "sys_info".into(),
                description: "Reads host OS, CPU, memory, disk mount statistics, and active public endpoint URL.".into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                })),
                hints: ToolSafetyHints {
                    title: "Read PC System Stats".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "sys".into(),
                name: "sys_clipboard_read".into(),
                description: "Reads plain text from the OS clipboard.".into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                })),
                hints: ToolSafetyHints {
                    title: "Read Clipboard".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "sys".into(),
                name: "sys_clipboard_write".into(),
                description: "Writes plain text to the OS clipboard.".into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "description": "Text to place on the clipboard." }
                    },
                    "required": ["text"]
                })),
                hints: ToolSafetyHints {
                    title: "Write Clipboard".into(),
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "sys".into(),
                name: "sys_open_url".into(),
                description: "Opens an http:// or https:// URL in the default desktop browser."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "description": "HTTP or HTTPS URL to open." }
                    },
                    "required": ["url"]
                })),
                hints: ToolSafetyHints {
                    title: "Open URL in Browser".into(),
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: false,
                    open_world_hint: true,
                },
            },
        ]
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        args: Map<String, Value>,
        _ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, AppResult<Value>> {
        Box::pin(async move {
            match tool_name {
                "sys_info" => {
                    let mut info = tokio::task::spawn_blocking(collect_sys_info)
                        .await
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    if let Some(ref ep) = self.public_endpoint {
                        let ep_guard = ep.read().await;
                        if let Some(obj) = info.as_object_mut() {
                            obj.insert("public_base_url".into(), json!(ep_guard.base_url));
                            obj.insert("ingress_mode".into(), json!(ep_guard.mode.as_str()));
                        }
                    }
                    Ok(info)
                }
                "sys_clipboard_read" => {
                    let text = tokio::task::spawn_blocking(|| {
                        let mut cb = arboard::Clipboard::new().map_err(|e| {
                            AppError::Internal(format!("clipboard unavailable: {e}"))
                        })?;
                        cb.get_text()
                            .map_err(|e| AppError::Internal(format!("clipboard read failed: {e}")))
                    })
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;
                    Ok(json!({ "text": text }))
                }
                "sys_clipboard_write" => {
                    let text = args
                        .get("text")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| AppError::BadRequest("missing required 'text'".into()))?
                        .to_string();
                    tokio::task::spawn_blocking(move || {
                        let mut cb = arboard::Clipboard::new().map_err(|e| {
                            AppError::Internal(format!("clipboard unavailable: {e}"))
                        })?;
                        cb.set_text(text)
                            .map_err(|e| AppError::Internal(format!("clipboard write failed: {e}")))
                    })
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;
                    Ok(json!({ "ok": true }))
                }
                "sys_open_url" => {
                    let raw = args
                        .get("url")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| AppError::BadRequest("missing required 'url'".into()))?;
                    let parsed = validate_http_url(raw)?;
                    let url_str = parsed.to_string();
                    tokio::task::spawn_blocking(move || {
                        open::that_detached(&url_str)
                            .map_err(|e| AppError::Internal(format!("failed to open URL: {e}")))
                    })
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;
                    Ok(json!({ "opened": parsed.as_str() }))
                }
                _ => Err(AppError::NotFound(format!(
                    "unknown sys tool '{tool_name}'"
                ))),
            }
        })
    }
}

pub fn collect_sys_info() -> Value {
    let mut sys = System::new_all();
    sys.refresh_cpu_usage();
    sys.refresh_memory();
    let disks = Disks::new_with_refreshed_list();

    let disk_list: Vec<Value> = disks
        .iter()
        .map(|d| {
            json!({
                "name": d.name().to_string_lossy(),
                "mount_point": d.mount_point().to_string_lossy(),
                "total_bytes": d.total_space(),
                "available_bytes": d.available_space(),
            })
        })
        .collect();

    json!({
        "os_name": System::name(),
        "os_version": System::os_version(),
        "kernel_version": System::kernel_version(),
        "host_name": System::host_name(),
        "cpu_count": sys.cpus().len(),
        "global_cpu_usage_pct": sys.global_cpu_usage(),
        "total_memory_bytes": sys.total_memory(),
        "used_memory_bytes": sys.used_memory(),
        "disks": disk_list,
    })
}

pub fn validate_http_url(raw: &str) -> AppResult<Url> {
    let parsed = Url::parse(raw).map_err(|e| AppError::BadRequest(format!("invalid URL: {e}")))?;
    match parsed.scheme() {
        "http" | "https" => Ok(parsed),
        other => Err(AppError::Forbidden(format!(
            "scheme '{other}' is blocked; only http and https URLs are permitted"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sys_info_collects_host_metrics() {
        let info = collect_sys_info();
        assert!(info["cpu_count"].as_u64().unwrap() >= 1);
        assert!(info["total_memory_bytes"].as_u64().unwrap() > 0);
    }

    #[tokio::test]
    async fn sys_info_includes_public_endpoint_when_configured() {
        let ep = Arc::new(RwLock::new(PublicEndpointState {
            mode: crate::state::IngressMode::TailscaleFunnel,
            base_url: "https://my-rig.tail123.ts.net".into(),
            rp_id: "my-rig.tail123.ts.net".into(),
            is_ephemeral: false,
            status_detail: "ok".into(),
        }));
        let spoke = SysSpoke::with_public_endpoint(ep);
        let ctx = ExecutionContext {
            client_id: "test".into(),
            profile: crate::db::repo::PermissionProfile {
                id: "read_only_vault".into(),
                name: "Test".into(),
                description: "Test".into(),
                allowed_spokes: vec!["sys".into()],
                allowed_tools: vec!["sys_info".into()],
                allowed_root_ids: vec![],
                allow_write: false,
                allow_unsafe_dev_flags: false,
                created_at: String::new(),
            },
        };
        let out = spoke.call_tool("sys_info", Map::new(), &ctx).await.unwrap();
        assert_eq!(out["public_base_url"], "https://my-rig.tail123.ts.net");
        assert_eq!(out["ingress_mode"], "tailscale_funnel");
    }

    #[test]
    fn sys_open_url_blocks_non_http_schemes() {
        assert!(matches!(
            validate_http_url("file:///etc/passwd"),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_http_url("javascript:alert(1)"),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_http_url("ms-msdt:/id"),
            Err(AppError::Forbidden(_))
        ));
        assert!(validate_http_url("https://example.com/docs").is_ok());
        assert!(validate_http_url("http://127.0.0.1:8080").is_ok());
    }
}
