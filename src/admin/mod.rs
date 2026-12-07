use axum::{Json, Router, extract::State, middleware, response::Html, routing::get};
use serde_json::json;

use crate::security::loopback_guard::admin_loopback_guard;
use crate::state::AppState;

/// Builds the private loopback-only Admin Control Plane router (`127.0.0.1:8080`).
pub fn build_admin_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(admin_index_stub))
        .route("/api/ping", get(api_ping))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_loopback_guard,
        ))
        .with_state(state)
}

async fn admin_index_stub(State(state): State<AppState>) -> Html<String> {
    Html(format!(
        r#"<!doctype html><html><head><meta name="rigport-csrf" content="{}"><title>RigPort Admin</title></head><body>RigPort Control Plane</body></html>"#,
        state.csrf_token
    ))
}

async fn api_ping() -> Json<serde_json::Value> {
    Json(json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use tower::ServiceExt;

    fn test_state() -> AppState {
        AppState::new(3000, 8080, "boot-csrf-secret".to_string())
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_cross_site_origin_and_missing_csrf() {
        let app = build_admin_router(test_state());

        // Host: evil.com -> 403
        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "evil.com:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Cross-site Origin -> 403
        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .header(header::ORIGIN, "https://evil.com")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Missing CSRF -> 403
        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Valid loopback Host + CSRF -> 200
        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
