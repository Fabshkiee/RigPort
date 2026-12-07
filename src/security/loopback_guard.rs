use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::error::AppError;
use crate::security::crypto::constant_time_eq;
use crate::state::AppState;

/// Strict loopback, Host-pinning, Origin/Sec-Fetch-Site, and `X-RigPort-CSRF` middleware
/// protecting the private local Admin Control Plane (`127.0.0.1:8080`).
pub async fn admin_loopback_guard(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    // 1. Socket peer IP must be loopback (when ConnectInfo is present).
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>()
        && !addr.ip().is_loopback()
    {
        return AppError::Forbidden("admin control plane is loopback-only".into()).into_response();
    }

    // 2. Host header pinning (defeats DNS rebinding like Host: evil.com:8080).
    let port = state.admin_port;
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| is_allowed_loopback_host(h, port));
    if !host_ok {
        return AppError::Forbidden("invalid or non-loopback Host header".into()).into_response();
    }

    // 3. Reject cross-site browser requests via Sec-Fetch-Site / Origin.
    if let Some(sfs) = req
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        && sfs.eq_ignore_ascii_case("cross-site")
    {
        return AppError::Forbidden("cross-site request blocked".into()).into_response();
    }

    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        && !is_allowed_loopback_origin(origin, port)
    {
        return AppError::Forbidden("non-loopback Origin header blocked".into()).into_response();
    }

    // 4. Enforce per-boot random CSRF token on all `/api/*` routes.
    let path = req.uri().path();
    if path.starts_with("/api/") {
        let header_token = req
            .headers()
            .get("x-rigport-csrf")
            .and_then(|v| v.to_str().ok());

        let query_token = if path == "/api/audit/stream" {
            req.uri().query().and_then(|q| {
                q.split('&').find_map(|pair| {
                    let (k, v) = pair.split_once('=')?;
                    if k == "csrf" { Some(v) } else { None }
                })
            })
        } else {
            None
        };

        let provided = header_token.or(query_token);
        let csrf_ok = provided.is_some_and(|tok| constant_time_eq(tok, &state.csrf_token));
        if !csrf_ok {
            return AppError::Forbidden("missing or invalid X-RigPort-CSRF token".into())
                .into_response();
        }
    }

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
        ),
    );
    if resp.status() == StatusCode::INTERNAL_SERVER_ERROR {
        return resp;
    }
    resp
}

fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || lower == format!("[::1]:{port}")
        || lower == "127.0.0.1"
        || lower == "localhost"
        || lower == "[::1]"
}

fn is_allowed_loopback_origin(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{port}")
        || lower == format!("http://localhost:{port}")
        || lower == format!("http://[::1]:{port}")
}
