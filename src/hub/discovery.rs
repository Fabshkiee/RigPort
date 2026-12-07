use axum::{Json, extract::State};
use serde_json::{Value, json};

use crate::state::AppState;

/// RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource` and `/mcp`).
pub async fn protected_resource_metadata(State(state): State<AppState>) -> Json<Value> {
    let ep = state.public_endpoint.read().await;
    let base = ep.base_url.trim_end_matches('/');
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:coding", "mcp:full"]
    }))
}

/// RFC 8414 Authorization Server Metadata (+ `/.well-known/openid-configuration` alias).
/// Advertises RFC 9207 `iss` parameter support and MCP 2026-07-28 CIMD support.
pub async fn authorization_server_metadata(State(state): State<AppState>) -> Json<Value> {
    let ep = state.public_endpoint.read().await;
    let base = ep.base_url.trim_end_matches('/');
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "code_challenge_methods_supported": ["S256"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true
    }))
}
