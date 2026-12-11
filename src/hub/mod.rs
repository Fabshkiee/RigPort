pub mod cimd;
pub mod discovery;
pub mod factors;
pub mod mcp_handler;
pub mod oauth;

use std::sync::Arc;
use std::time::Instant;

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde_json::json;
use tower_http::cors::CorsLayer;

use crate::hub::mcp_handler::{AuthPrincipal, RigPortMcpServer};
use crate::security::crypto::sha256_hex;
use crate::security::rate_limit::{RateLimiter, rate_limit_middleware};
use crate::state::AppState;

/// Builds the public MCP Hub + OAuth 2.1 router (`:3000`).
pub fn build_hub_router(state: AppState) -> Router {
    let limiter = RateLimiter::new(60.0, 2.0);

    let state_mcp = state.clone();
    let mcp_service = StreamableHttpService::new(
        move || Ok(RigPortMcpServer::new(state_mcp.clone())),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default()
            .disable_allowed_hosts()
            .with_legacy_session_mode(false)
            .with_json_response(true),
    );

    let protected_mcp = Router::new()
        .nest_service("/mcp", mcp_service)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            mcp_bearer_auth_middleware,
        ))
        .layer(middleware::from_fn(mcp_probe_and_log_middleware));

    let cors = CorsLayer::very_permissive().expose_headers([
        header::WWW_AUTHENTICATE,
        HeaderName::from_static("mcp-session-id"),
    ]);

    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(discovery::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(discovery::protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery::authorization_server_metadata),
        )
        .route(
            "/.well-known/openid-configuration",
            get(discovery::authorization_server_metadata),
        )
        .route("/oauth/register", post(oauth::register_client))
        .route("/oauth/authorize", get(oauth::authorize_get))
        .route("/oauth/token", post(oauth::token_post))
        .route("/auth/enroll", get(factors::enroll_page))
        .route("/auth/enroll/start", post(factors::enroll_start))
        .route("/auth/enroll/finish", post(factors::enroll_finish))
        .route(
            "/oauth/consent/passkey/start",
            post(factors::consent_passkey_start),
        )
        .route(
            "/oauth/consent/passkey/finish",
            post(factors::consent_passkey_finish),
        )
        .route("/oauth/consent/totp", post(factors::consent_totp))
        .route(
            "/oauth/consent/push/start",
            post(factors::consent_push_start),
        )
        .route(
            "/oauth/consent/push/{id}/status",
            get(factors::consent_push_status),
        )
        .route("/preview", get(serve_preview_index))
        .route("/preview/", get(serve_preview_index))
        .route("/preview/manifest.json", get(serve_preview_manifest))
        .route("/preview/{file}", get(serve_preview_file))
        .merge(protected_mcp)
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

async fn serve_preview_index() -> Response {
    serve_preview_file(axum::extract::Path("index.html".to_string())).await
}

async fn serve_preview_manifest() -> Response {
    let preview_dir = std::path::PathBuf::from("preview");
    let mut items = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&preview_dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if name != "index.html" && is_valid_preview_filename(&name) {
                let is_video = preview_content_type(&name).starts_with("video/");
                let ts = entry
                    .metadata()
                    .await
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                items.push(json!({
                    "file": name,
                    "name": name,
                    "type": if is_video { "video" } else { "image" },
                    "ts": ts,
                }));
            }
        }
    }
    items.sort_by(|a, b| a["file"].as_str().cmp(&b["file"].as_str()));
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(items),
    )
        .into_response()
}

async fn serve_preview_file(axum::extract::Path(file): axum::extract::Path<String>) -> Response {
    if !is_valid_preview_filename(&file) {
        return (StatusCode::BAD_REQUEST, "invalid preview filename").into_response();
    }

    let preview_dir = std::path::PathBuf::from("preview");
    let Ok(canon_dir) = tokio::fs::canonicalize(&preview_dir).await else {
        return (StatusCode::NOT_FOUND, "preview not found").into_response();
    };
    let candidate = canon_dir.join(&file);
    let Ok(canon_file) = tokio::fs::canonicalize(&candidate).await else {
        return (StatusCode::NOT_FOUND, "preview not found").into_response();
    };
    if !canon_file.starts_with(&canon_dir) {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }

    let Ok(bytes) = tokio::fs::read(&canon_file).await else {
        return (StatusCode::NOT_FOUND, "preview not found").into_response();
    };

    let content_type = preview_content_type(&file);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
        ],
        bytes,
    )
        .into_response()
}

fn is_valid_preview_filename(name: &str) -> bool {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return false;
    }
    if name == "index.html" {
        return true;
    }
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    let valid_slot = matches!(stem, "slot1" | "slot2" | "slot3" | "slot4" | "slot5");
    let valid_ext = matches!(
        ext.to_ascii_lowercase().as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "mp4" | "webm" | "mov" | "mkv" | "html"
    );
    valid_slot && valid_ext
}

fn preview_content_type(name: &str) -> &'static str {
    match name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("gif") => "image/gif",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mov") => "video/quicktime",
        Some("mkv") => "video/x-matroska",
        Some("html") => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn mcp_probe_and_log_middleware(mut req: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = req.method().clone();
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let orig_accept = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    let session_id = req
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();

    // Return 405 immediately on GET /mcp so registration probes never hang on an idle SSE stream.
    if method == Method::GET {
        let resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
        tracing::info!(
            method = %method,
            user_agent = %user_agent,
            accept = %orig_accept,
            mcp_session_id = %session_id,
            status = resp.status().as_u16(),
            duration_ms = start.elapsed().as_millis() as u64,
            "mcp request"
        );
        return resp;
    }

    // Normalize POST /mcp Accept header so rmcp never rejects probes with 406 Not Acceptable.
    if method == Method::POST {
        let lower = orig_accept.to_ascii_lowercase();
        if !(lower.contains("application/json") && lower.contains("text/event-stream")) {
            req.headers_mut().insert(
                header::ACCEPT,
                HeaderValue::from_static("application/json, text/event-stream"),
            );
        }
    }

    let resp = next.run(req).await;
    tracing::info!(
        method = %method,
        user_agent = %user_agent,
        accept = %orig_accept,
        mcp_session_id = %session_id,
        status = resp.status().as_u16(),
        duration_ms = start.elapsed().as_millis() as u64,
        "mcp request"
    );
    resp
}

async fn mcp_bearer_auth_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let base = state
        .public_endpoint
        .read()
        .await
        .base_url
        .trim_end_matches('/')
        .to_string();
    let challenge =
        format!(r#"Bearer resource_metadata="{base}/.well-known/oauth-protected-resource""#);

    if state.is_kill_switch_active() {
        return unauthorized_with_challenge(&challenge, "RigPort Global Kill Switch is active");
    }

    let raw_bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim);

    let Some(token) = raw_bearer.filter(|t| !t.is_empty()) else {
        return unauthorized_with_challenge(&challenge, "missing Bearer access token");
    };

    let token_hash = sha256_hex(token);
    let tok_rec = match state.db.find_active_token_by_access_hash(&token_hash).await {
        Ok(Some(t)) => t,
        _ => return unauthorized_with_challenge(&challenge, "invalid, expired, or revoked token"),
    };

    let profile = match state.db.get_profile(&tok_rec.profile_id).await {
        Ok(Some(p)) => p,
        _ => return unauthorized_with_challenge(&challenge, "token profile no longer exists"),
    };

    let db_touch = state.db.clone();
    let tid = tok_rec.id.clone();
    tokio::spawn(async move {
        let _ = db_touch.touch_token_used(&tid).await;
    });

    req.extensions_mut().insert(AuthPrincipal {
        client_id: tok_rec.client_id,
        token_id: tok_rec.id,
        profile,
    });

    next.run(req).await
}

fn unauthorized_with_challenge(challenge: &str, msg: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized", "message": msg })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(challenge) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, val);
    }
    resp
}

#[cfg(test)]
mod preview_tests {
    use super::*;

    #[test]
    fn validates_only_slot_media_filenames() {
        assert!(is_valid_preview_filename("slot1.png"));
        assert!(is_valid_preview_filename("slot5.WEBP"));
        assert!(is_valid_preview_filename("slot3.mp4"));
        assert!(!is_valid_preview_filename("../Cargo.toml"));
        assert!(!is_valid_preview_filename("slot6.png"));
        assert!(!is_valid_preview_filename(".slot"));
        assert!(!is_valid_preview_filename("slot1.exe"));
        assert!(!is_valid_preview_filename("sub/slot1.png"));
    }
}
