pub mod cimd;
pub mod discovery;
pub mod factors;
pub mod oauth;

use axum::{
    Router, middleware,
    routing::{get, post},
};

use crate::security::rate_limit::{RateLimiter, rate_limit_middleware};
use crate::state::AppState;

/// Builds the public MCP Hub + OAuth 2.1 router (`:3000`).
pub fn build_hub_router(state: AppState) -> Router {
    let limiter = RateLimiter::new(60.0, 2.0);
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
        .layer(middleware::from_fn_with_state(
            limiter,
            rate_limit_middleware,
        ))
        .with_state(state)
}
