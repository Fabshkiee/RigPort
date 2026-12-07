use axum::{Json, extract::State};
use serde::Deserialize;
use serde_json::{Value, json};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

use crate::error::{AppError, AppResult};
use crate::state::{AppState, IngressMode};

pub async fn get_status(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let ep = state.public_endpoint.read().await.clone();
    let tokens = state.db.list_active_tokens().await?;
    let spokes = state.db.list_spokes().await?;
    let active_spokes = spokes.iter().filter(|s| s.enabled).count();
    let rss_bytes = current_rss_bytes();

    Ok(Json(json!({
        "mode": ep.mode.as_str(),
        "base_url": ep.base_url,
        "mcp_url": ep.mcp_url(),
        "rp_id": ep.rp_id,
        "is_ephemeral": ep.is_ephemeral,
        "status_detail": ep.status_detail,
        "kill_switch": state.is_kill_switch_active(),
        "uptime_secs": state.started_at.elapsed().as_secs(),
        "rss_bytes": rss_bytes,
        "active_tokens": tokens.len(),
        "active_spokes": active_spokes,
        "total_spokes": spokes.len(),
    })))
}

#[derive(Debug, Deserialize)]
pub struct KillSwitchPayload {
    pub paused: bool,
    #[serde(default)]
    pub revoke_all: bool,
}

pub async fn post_kill_switch(
    State(state): State<AppState>,
    Json(body): Json<KillSwitchPayload>,
) -> AppResult<Json<Value>> {
    state.set_kill_switch(body.paused);
    let revoked_count = if body.revoke_all {
        state.db.revoke_all_tokens().await?
    } else {
        0
    };
    Ok(Json(json!({
        "kill_switch": state.is_kill_switch_active(),
        "revoked_tokens": revoked_count,
    })))
}

#[derive(Debug, Deserialize)]
pub struct IngressUpdatePayload {
    pub mode: String,
    pub public_url: Option<String>,
    pub cloudflared_token: Option<String>,
}

pub async fn post_ingress(
    State(state): State<AppState>,
    Json(body): Json<IngressUpdatePayload>,
) -> AppResult<Json<Value>> {
    let mode = IngressMode::parse(&body.mode)
        .ok_or_else(|| AppError::BadRequest(format!("unknown ingress mode '{}'", body.mode)))?;
    state.db.set_setting("ingress_mode", mode.as_str()).await?;
    if let Some(url) = &body.public_url {
        state
            .db
            .set_setting("custom_public_url", url.trim())
            .await?;
    }
    if let Some(tok) = &body.cloudflared_token {
        state
            .db
            .set_setting("cloudflared_token", tok.trim())
            .await?;
    }
    state.ingress_notify.notify_one();
    Ok(Json(json!({ "ok": true, "mode": mode.as_str() })))
}

fn current_rss_bytes() -> u64 {
    let pid = Pid::from_u32(std::process::id());
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[pid]),
        false,
        ProcessRefreshKind::nothing().with_memory(),
    );
    sys.process(pid).map(|p| p.memory()).unwrap_or(0)
}
