use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, RwLock, broadcast};
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration};

use crate::db::Database;
use crate::security::sandbox::SandboxPool;
use crate::spokes::SpokeManager;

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

/// Ephemeral 30s one-time ticket for enrolling a biometric Passkey on the active public origin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyEnrollTicket {
    pub ticket: String,
    pub label: String,
    pub rp_id: String,
    pub expires_at: DateTime<Utc>,
}

/// Ephemeral OAuth 2.1 authorization request session bound to the consent screen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingAuthSession {
    pub auth_req_id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub code_challenge: String,
    pub scope: String,
    pub resource: Option<String>,
    pub badge_label: String,
    pub badge_verified: bool,
    pub expires_at: DateTime<Utc>,
}

/// Ephemeral Local Push approval request displayed in Admin UI with 4-digit match code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPushApproval {
    pub id: String,
    pub auth_req_id: String,
    pub client_id: String,
    pub client_name: String,
    pub redirect_uri: String,
    pub badge_label: String,
    pub badge_verified: bool,
    pub match_code: String,
    pub profile_id: String,
    pub status: String, // "pending" | "approved" | "denied"
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

pub struct PendingPasskeyReg {
    pub label: String,
    pub rp_id: String,
    pub reg_state: PasskeyRegistration,
}

/// Shared application state across both Hub (:3000) and Admin (:8080) servers.
#[derive(Clone)]
pub struct AppState {
    pub hub_port: u16,
    pub admin_port: u16,
    pub csrf_token: String,
    pub data_dir: PathBuf,
    pub started_at: Instant,
    pub kill_switch: Arc<AtomicBool>,
    pub public_endpoint: Arc<RwLock<PublicEndpointState>>,
    pub audit_tx: broadcast::Sender<AuditEvent>,
    pub db: Database,
    pub sandbox: SandboxPool,
    pub spokes: SpokeManager,
    pub ingress_notify: Arc<Notify>,
    pub passkey_tickets: Arc<RwLock<HashMap<String, PasskeyEnrollTicket>>>,
    pub pending_pushes: Arc<RwLock<HashMap<String, PendingPushApproval>>>,
    pub pending_auth_sessions: Arc<RwLock<HashMap<String, PendingAuthSession>>>,
    pub passkey_reg_states: Arc<RwLock<HashMap<String, PendingPasskeyReg>>>,
    pub passkey_auth_states: Arc<RwLock<HashMap<String, PasskeyAuthentication>>>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        hub_port: u16,
        admin_port: u16,
        csrf_token: String,
        data_dir: PathBuf,
        db: Database,
        sandbox: SandboxPool,
        spokes: SpokeManager,
        audit_tx: broadcast::Sender<AuditEvent>,
    ) -> Self {
        Self {
            hub_port,
            admin_port,
            csrf_token,
            data_dir,
            started_at: Instant::now(),
            kill_switch: Arc::new(AtomicBool::new(false)),
            public_endpoint: Arc::new(RwLock::new(PublicEndpointState::localhost(hub_port))),
            audit_tx,
            db,
            sandbox,
            spokes,
            ingress_notify: Arc::new(Notify::new()),
            passkey_tickets: Arc::new(RwLock::new(HashMap::new())),
            pending_pushes: Arc::new(RwLock::new(HashMap::new())),
            pending_auth_sessions: Arc::new(RwLock::new(HashMap::new())),
            passkey_reg_states: Arc::new(RwLock::new(HashMap::new())),
            passkey_auth_states: Arc::new(RwLock::new(HashMap::new())),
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

    #[tokio::test]
    async fn kill_switch_toggles_cleanly() {
        let db = Database::open_in_memory().await.unwrap();
        let (tx, _) = broadcast::channel(16);
        let spokes = SpokeManager::new(db.clone(), tx.clone());
        let sandbox = SandboxPool::new(None);
        let state = AppState::new(
            3000,
            8080,
            "test-csrf".to_string(),
            PathBuf::from("."),
            db,
            sandbox,
            spokes,
            tx,
        );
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
