pub mod cloudflared;
pub mod static_url;
pub mod tailscale;

use std::sync::Arc;

use tokio::sync::Mutex;

use crate::platform::process_group::ManagedChild;
use crate::state::{AppState, IngressMode, PublicEndpointState};

/// Supervises the active ingress mode and updates `AppState.public_endpoint`.
#[derive(Clone)]
pub struct IngressManager {
    state: AppState,
    active_child: Arc<Mutex<Option<ManagedChild>>>,
}

impl IngressManager {
    pub fn new(state: AppState) -> Self {
        Self {
            state,
            active_child: Arc::new(Mutex::new(None)),
        }
    }

    /// Applies the configured ingress mode from SQLite settings (or CLI initial override).
    pub async fn apply_current(&self) {
        self.stop_child().await;

        let previous_mode = self.state.public_endpoint.read().await.mode;
        let mode_str = self
            .state
            .db
            .get_setting("ingress_mode")
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "localhost_only".to_string());
        let mode = IngressMode::parse(&mode_str).unwrap_or(IngressMode::LocalhostOnly);

        if previous_mode == IngressMode::TailscaleFunnel
            && mode != IngressMode::TailscaleFunnel
            && let Err(err) = tailscale::stop_funnel().await
        {
            tracing::warn!(error = %err, "failed to disable tailscale funnel");
        }

        let new_ep = match mode {
            IngressMode::LocalhostOnly => static_url::localhost_state(self.state.hub_port),
            IngressMode::CustomDomain => {
                let url = self
                    .state
                    .db
                    .get_setting("custom_public_url")
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let token = self
                    .state
                    .db
                    .get_setting("cloudflared_token")
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                if !token.is_empty()
                    && let Ok(child) = cloudflared::spawn_named_tunnel(&token)
                {
                    *self.active_child.lock().await = Some(child);
                }
                match static_url::custom_domain_state(&url) {
                    Ok(ep) => ep,
                    Err(e) => PublicEndpointState {
                        status_detail: format!("Custom domain error: {e}"),
                        ..static_url::localhost_state(self.state.hub_port)
                    },
                }
            }
            IngressMode::TailscaleFunnel => {
                match tailscale::detect_and_start_funnel(self.state.hub_port).await {
                    Ok(ep) => ep,
                    Err(e) => PublicEndpointState {
                        mode: IngressMode::TailscaleFunnel,
                        status_detail: format!("Tailscale unavailable: {e}"),
                        ..static_url::localhost_state(self.state.hub_port)
                    },
                }
            }
            IngressMode::CloudflaredQuick => {
                match cloudflared::spawn_quick_tunnel(self.state.hub_port).await {
                    Ok((child, ep)) => {
                        *self.active_child.lock().await = Some(child);
                        ep
                    }
                    Err(e) => PublicEndpointState {
                        mode: IngressMode::CloudflaredQuick,
                        status_detail: format!("Cloudflared unavailable: {e}"),
                        ..static_url::localhost_state(self.state.hub_port)
                    },
                }
            }
        };

        *self.state.public_endpoint.write().await = new_ep;
    }

    pub async fn stop_child(&self) {
        let prev = self.active_child.lock().await.take();
        if let Some(mut child) = prev {
            child.kill_tree().await;
        }
    }

    /// Background supervisor task that re-applies ingress whenever `state.ingress_notify` fires.
    pub async fn run_supervisor(self) {
        self.apply_current().await;
        loop {
            self.state.ingress_notify.notified().await;
            self.apply_current().await;
        }
    }
}
