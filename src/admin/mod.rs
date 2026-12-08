pub mod api_audit;
pub mod api_auth;
pub mod api_folders;
pub mod api_profiles;
pub mod api_spokes;
pub mod api_status;

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, State},
    http::{Response, StatusCode, header},
    middleware,
    response::{Html, IntoResponse},
    routing::{delete, get, patch, post},
};
use rust_embed::RustEmbed;
use serde_json::json;

use crate::security::loopback_guard::admin_loopback_guard;
use crate::state::AppState;

#[derive(RustEmbed)]
#[folder = "ui/"]
pub struct UiAssets;

/// Builds the private loopback-only Admin Control Plane router (`127.0.0.1:8080`).
pub fn build_admin_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(admin_index))
        .route("/admin/{*path}", get(admin_static_asset))
        .route("/api/ping", get(api_ping))
        .route("/api/status", get(api_status::get_status))
        .route("/api/kill-switch", post(api_status::post_kill_switch))
        .route("/api/ingress", post(api_status::post_ingress))
        .route("/api/fs/mounts", get(api_folders::get_mounts))
        .route("/api/fs/browse", get(api_folders::get_browse))
        .route(
            "/api/roots",
            get(api_folders::list_roots).post(api_folders::create_root),
        )
        .route(
            "/api/roots/{id}",
            patch(api_folders::update_root).delete(api_folders::delete_root),
        )
        .route(
            "/api/spokes",
            get(api_spokes::list_spokes).post(api_spokes::create_spoke),
        )
        .route(
            "/api/spokes/{id}",
            patch(api_spokes::update_spoke).delete(api_spokes::delete_spoke),
        )
        .route(
            "/api/profiles",
            get(api_profiles::list_profiles).post(api_profiles::create_profile),
        )
        .route(
            "/api/profiles/{id}",
            patch(api_profiles::update_profile).delete(api_profiles::delete_profile),
        )
        .route("/api/auth/overview", get(api_auth::get_auth_overview))
        .route(
            "/api/auth/passkey/ticket",
            post(api_auth::create_passkey_ticket),
        )
        .route("/api/auth/passkey/{id}", delete(api_auth::delete_passkey))
        .route("/api/auth/totp/setup", post(api_auth::setup_totp))
        .route("/api/auth/totp/confirm", post(api_auth::confirm_totp))
        .route("/api/auth/totp/{id}", delete(api_auth::delete_totp))
        .route("/api/auth/push/pending", get(api_auth::list_pending_pushes))
        .route("/api/auth/push/{id}/approve", post(api_auth::approve_push))
        .route("/api/auth/push/{id}/deny", post(api_auth::deny_push))
        .route("/api/auth/clients", post(api_auth::create_manual_client))
        .route("/api/auth/clients/{id}", delete(api_auth::delete_client))
        .route("/api/auth/tokens/{id}", delete(api_auth::revoke_token))
        .route(
            "/api/auth/tokens/revoke-all",
            post(api_auth::revoke_all_tokens),
        )
        .route("/api/audit", get(api_audit::list_audit))
        .route("/api/audit/stream", get(api_audit::stream_audit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_loopback_guard,
        ))
        .with_state(state)
}

async fn admin_index(State(state): State<AppState>) -> impl IntoResponse {
    match UiAssets::get("admin/index.html") {
        Some(file) => {
            let html =
                String::from_utf8_lossy(&file.data).replace("__RIGPORT_CSRF__", &state.csrf_token);
            Html(html).into_response()
        }
        None => (StatusCode::NOT_FOUND, "admin UI missing").into_response(),
    }
}

async fn admin_static_asset(Path(path): Path<String>) -> impl IntoResponse {
    let key = format!("admin/{}", path.trim_start_matches('/'));
    match UiAssets::get(&key) {
        Some(file) => {
            let mime = mime_guess::from_path(&key).first_or_octet_stream();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime.as_ref())
                .body(Body::from(file.data.into_owned()))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        None => (StatusCode::NOT_FOUND, "not found").into_response(),
    }
}

async fn api_ping() -> Json<serde_json::Value> {
    Json(json!({ "ok": true }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::security::sandbox::SandboxPool;
    use crate::spokes::SpokeManager;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use std::path::PathBuf;
    use tokio::sync::broadcast;
    use tower::ServiceExt;

    async fn test_state() -> AppState {
        let db = Database::open_in_memory().await.unwrap();
        let (tx, _) = broadcast::channel(16);
        let spokes = SpokeManager::new(db.clone(), tx.clone());
        let sandbox = SandboxPool::new(None);
        AppState::new(
            3000,
            8080,
            "boot-csrf-secret".to_string(),
            PathBuf::from("."),
            db,
            sandbox,
            spokes,
            tx,
        )
    }

    fn test_tempdir() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    #[tokio::test]
    async fn blocks_dns_rebinding_cross_site_origin_and_missing_csrf() {
        let app = build_admin_router(test_state().await);

        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "evil.com:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .header(header::ORIGIN, "https://evil.com")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            app.clone().oneshot(req).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );

        let req = Request::builder()
            .uri("/api/ping")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(app.oneshot(req).await.unwrap().status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn rejects_denied_os_roots_and_accepts_valid_workspace_root() {
        let state = test_state().await;
        let app = build_admin_router(state.clone());

        // Attempting to add an OS system root must return 403 Forbidden
        let denied_path = if cfg!(windows) { r"C:\Windows" } else { "/etc" };
        let denied_body = json!({
            "alias": "sysroot",
            "path": denied_path,
            "read_only": true
        })
        .to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/api/roots")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(denied_body))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Adding a valid workspace directory succeeds and activates in SandboxPool
        let tmp = test_tempdir();
        let body = json!({
            "alias": "proj",
            "path": tmp.path().to_string_lossy(),
            "read_only": false
        })
        .to_string();
        let req = Request::builder()
            .method("POST")
            .uri("/api/roots")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(state.sandbox.list_roots(None).await.len(), 1);
    }

    #[tokio::test]
    async fn profiles_manual_client_totp_and_audit_endpoints_work() {
        use http_body_util::BodyExt;

        let state = test_state().await;
        let app = build_admin_router(state.clone());

        // Create profile
        let req = Request::builder()
            .method("POST")
            .uri("/api/profiles")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"name":"Custom","allowed_spokes":["fs"],"allowed_tools":["fs_*"],"allowed_root_ids":["*"],"allow_write":false}"#,
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Setup TOTP
        let req = Request::builder()
            .method("POST")
            .uri("/api/auth/totp/setup")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"label":"Owner"}"#))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(
            val["qr_png_data_url"]
                .as_str()
                .unwrap()
                .starts_with("data:image/png;base64,")
        );

        // Manual client
        let req = Request::builder()
            .method("POST")
            .uri("/api/auth/clients")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"client_name":"Manual Test","redirect_uris":["https://example.com/cb"],"confidential":true}"#,
            ))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Audit query
        let req = Request::builder()
            .uri("/api/audit?limit=10")
            .header(header::HOST, "127.0.0.1:8080")
            .header("x-rigport-csrf", "boot-csrf-secret")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Embedded Admin UI injects CSRF token and serves CSS/JS
        let req = Request::builder()
            .uri("/")
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let html_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&html_bytes);
        assert!(html.contains(r#"<meta name="rigport-csrf" content="boot-csrf-secret" />"#));

        let req = Request::builder()
            .uri("/admin/style.css")
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
}
