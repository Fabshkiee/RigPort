use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};

/// Supported ingress modes for exposing the public MCP hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IngressMode {
    TailscaleFunnel,
    CloudflaredQuick,
    CustomDomain,
    #[default]
    LocalhostOnly,
}

impl IngressMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tailscale_funnel" | "tailscale" => Some(Self::TailscaleFunnel),
            "cloudflared_quick" | "cloudflared" => Some(Self::CloudflaredQuick),
            "custom_domain" | "custom" => Some(Self::CustomDomain),
            "localhost_only" | "localhost" => Some(Self::LocalhostOnly),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::TailscaleFunnel => "tailscale_funnel",
            Self::CloudflaredQuick => "cloudflared_quick",
            Self::CustomDomain => "custom_domain",
            Self::LocalhostOnly => "localhost_only",
        }
    }
}

/// Active public endpoint state updated dynamically by the IngressManager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicEndpointState {
    pub mode: IngressMode,
    pub base_url: String,
    pub rp_id: String,
    pub is_ephemeral: bool,
    pub status_detail: String,
}

impl PublicEndpointState {
    pub fn localhost(hub_port: u16) -> Self {
        Self {
            mode: IngressMode::LocalhostOnly,
            base_url: format!("http://127.0.0.1:{hub_port}"),
            rp_id: "localhost".to_string(),
            is_ephemeral: false,
            status_detail: "Localhost only".to_string(),
        }
    }

    pub fn mcp_url(&self) -> String {
        format!("{}/mcp", self.base_url.trim_end_matches('/'))
    }
}

/// Real-time audit event broadcast to the Admin SSE stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub timestamp: String,
    pub client_id: Option<String>,
    pub profile_id: Option<String>,
    pub spoke: String,
    pub tool: String,
    pub status: String,
    pub latency_ms: i64,
    pub detail: String,
}

/// Shared application state across both Hub (:3000) and Admin (:8080) servers.
#[derive(Clone)]
pub struct AppState {
    pub hub_port: u16,
    pub admin_port: u16,
    pub csrf_token: String,
    pub started_at: Instant,
    pub kill_switch: Arc<AtomicBool>,
    pub public_endpoint: Arc<RwLock<PublicEndpointState>>,
    pub audit_tx: broadcast::Sender<AuditEvent>,
}

impl AppState {
    pub fn new(hub_port: u16, admin_port: u16, csrf_token: String) -> Self {
        let (audit_tx, _) = broadcast::channel(512);
        Self {
            hub_port,
            admin_port,
            csrf_token,
            started_at: Instant::now(),
            kill_switch: Arc::new(AtomicBool::new(false)),
            public_endpoint: Arc::new(RwLock::new(PublicEndpointState::localhost(hub_port))),
            audit_tx,
        }
    }

    pub fn is_kill_switch_active(&self) -> bool {
        self.kill_switch.load(Ordering::SeqCst)
    }

    pub fn set_kill_switch(&self, paused: bool) {
        self.kill_switch.store(paused, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_toggles_cleanly() {
        let state = AppState::new(3000, 8080, "test-csrf".to_string());
        assert!(!state.is_kill_switch_active());
        state.set_kill_switch(true);
        assert!(state.is_kill_switch_active());
        state.set_kill_switch(false);
        assert!(!state.is_kill_switch_active());
    }

    #[test]
    fn public_endpoint_builds_mcp_url() {
        let ep = PublicEndpointState::localhost(3000);
        assert_eq!(ep.mcp_url(), "http://127.0.0.1:3000/mcp");
        assert_eq!(ep.rp_id, "localhost");
    }
}
