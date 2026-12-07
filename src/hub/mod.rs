pub mod cimd;
pub mod discovery;
pub mod factors;
pub mod mcp_handler;
pub mod oauth;

use std::sync::Arc;
use std::time::Instant;

use axum::{
    Json, Router,
    body::{Body, to_bytes},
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
        .merge(protected_mcp)
        .layer(middleware::from_fn(hub_trace_middleware))
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ))
        .layer(cors)
        .with_state(state)
}

fn redact_middle(s: &str) -> String {
    if s.len() <= 14 {
        return "***".to_string();
    }
    format!("{}...{}", &s[..8], &s[s.len() - 4..])
}

fn redact_json_tokens(raw: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return raw.to_string();
    };
    if let Some(obj) = val.as_object_mut() {
        for key in ["access_token", "refresh_token"] {
            if let Some(tok) = obj.get(key).and_then(|v| v.as_str()).map(redact_middle) {
                obj.insert(key.to_string(), serde_json::Value::String(tok));
            }
        }
    }
    val.to_string()
}

/// Temporary verbose trace middleware for `/oauth/token` and `/mcp`.
async fn hub_trace_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if path != "/oauth/token" && !path.starts_with("/mcp") {
        return next.run(req).await;
    }

    let method = req.method().clone();
    let req_headers: Vec<String> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            let val = v.to_str().unwrap_or("<binary>");
            if k == header::AUTHORIZATION
                && let Some(tok) = val.strip_prefix("Bearer ")
            {
                format!("{k}: Bearer {}", redact_middle(tok))
            } else {
                format!("{k}: {val}")
            }
        })
        .collect();

    let resp = next.run(req).await;
    let status = resp.status();
    let (parts, body) = resp.into_parts();
    let bytes = to_bytes(body, 2 * 1024 * 1024).await.unwrap_or_default();
    let body_str = String::from_utf8_lossy(&bytes);
    let redacted_body = redact_json_tokens(&body_str);

    tracing::info!(
        method = %method,
        path = %path,
        status = status.as_u16(),
        req_headers = ?req_headers,
        resp_content_type = ?parts.headers.get(header::CONTENT_TYPE),
        resp_body = %redacted_body,
        "hub_trace"
    );

    Response::from_parts(parts, Body::from(bytes))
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
