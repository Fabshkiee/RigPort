use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use rigport::admin::build_admin_router;
use rigport::db::Database;
use rigport::hub::build_hub_router;
use rigport::hub::oauth::{classify_redirect_uri, redirect_uri_matches};
use rigport::security::sandbox::SandboxPool;
use rigport::security::ssrf_guard::resolve_and_validate_https_url;
use rigport::spokes::SpokeManager;
use rigport::spokes::dev_spoke::DevSpoke;
use rigport::spokes::fs_spoke::FsSpoke;
use rigport::spokes::sys_spoke::SysSpoke;
use rigport::state::{AppState, IngressMode, PublicEndpointState};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tower::ServiceExt;
use url::Url;

fn test_tempdir() -> tempfile::TempDir {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
    std::fs::create_dir_all(&base).unwrap();
    tempfile::tempdir_in(base).unwrap()
}

async fn setup_test_rig(work_dir: &std::path::Path) -> (AppState, Router, Router) {
    let db = Database::open_in_memory().await.unwrap();
    let (audit_tx, _) = broadcast::channel(128);
    let sandbox = SandboxPool::new(None);
    sandbox
        .upsert_root("root1".into(), "work".into(), work_dir, false, true)
        .await
        .unwrap();

    let spokes = SpokeManager::new(db.clone(), audit_tx.clone());
    spokes
        .register_spoke(Arc::new(FsSpoke::new(sandbox.clone())), true)
        .await;
    spokes
        .register_spoke(Arc::new(DevSpoke::new(sandbox.clone())), false)
        .await;
    spokes.register_spoke(Arc::new(SysSpoke::new()), true).await;

    let state = AppState::new(
        3000,
        8080,
        "e2e-csrf-token".to_string(),
        PathBuf::from("."),
        db,
        sandbox,
        spokes,
        audit_tx,
    );
    *state.public_endpoint.write().await = PublicEndpointState {
        mode: IngressMode::TailscaleFunnel,
        base_url: "https://rig.tail123.ts.net".to_string(),
        rp_id: "rig.tail123.ts.net".to_string(),
        is_ephemeral: false,
        status_detail: "test".to_string(),
    };

    let hub = build_hub_router(state.clone());
    let admin = build_admin_router(state.clone());
    (state, hub, admin)
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        // Handle SSE "event: message\ndata: {...}" responses from Streamable HTTP
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("data: ")
                && let Ok(v) = serde_json::from_str::<serde_json::Value>(json_str)
            {
                return v;
            }
        }
        serde_json::Value::Null
    })
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn pkce_pair() -> (String, String) {
    let verifier = "rigport_e2e_pkce_verifier_string_0123456789abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier.to_string(), challenge)
}

#[tokio::test]
async fn e2e_oauth_cimd_dcr_mcp_rotation_killswitch_and_guards() {
    let dir = test_tempdir();
    let work = dir.path().join("workspace");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("readme.md"), "# RigPort E2E\nhello").unwrap();
    std::fs::write(work.join(".env"), "TOP_SECRET=1234").unwrap();

    let (state, hub, admin) = setup_test_rig(&work).await;

    // 1a. CORS OPTIONS preflight on /mcp succeeds with permissive headers
    let preflight = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::ORIGIN, "https://gemini.google.com")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(
                    header::ACCESS_CONTROL_REQUEST_HEADERS,
                    "authorization, content-type, accept, mcp-session-id",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(preflight.status(), StatusCode::OK);
    assert!(
        preflight
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );

    // 1. Unauthenticated /mcp returns 401 + WWW-Authenticate
    let unauth_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
    let www_auth = unauth_resp
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(www_auth.contains("https://rig.tail123.ts.net/.well-known/oauth-protected-resource"));

    // 2. Discovery metadata advertises CIMD + RFC 9207 iss
    let as_meta_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(as_meta_resp.status(), StatusCode::OK);
    let as_meta = body_json(as_meta_resp).await;
    assert_eq!(as_meta["client_id_metadata_document_supported"], true);
    assert_eq!(
        as_meta["authorization_response_iss_parameter_supported"],
        true
    );

    // 3. Redirect URI verification for Gemini, Claude, ChatGPT, and ephemeral loopback
    assert!(classify_redirect_uri("https://abc.googleusercontent.com/oauth").1);
    assert!(classify_redirect_uri("https://claude.ai/api/mcp/auth_callback").1);
    assert!(classify_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect").1);
    assert!(redirect_uri_matches(
        "https://chatgpt.com/connector/oauth/*",
        "https://chatgpt.com/connector/oauth/xyz"
    ));
    assert!(redirect_uri_matches(
        "http://127.0.0.1/callback",
        "http://127.0.0.1:54321/callback"
    ));

    // 4. Persistent DCR + Authorize + Local Push Approval + PKCE S256 Token Exchange
    let dcr_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/register")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"client_name":"ChatGPT","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"none"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dcr_resp.status(), StatusCode::CREATED);
    let dcr = body_json(dcr_resp).await;
    let client_id = dcr["client_id"].as_str().unwrap().to_string();

    let (verifier, challenge) = pkce_pair();
    let auth_url = format!(
        "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&state=st123&code_challenge={}&code_challenge_method=S256",
        enc(&client_id),
        enc("https://chatgpt.com/connector_platform_oauth_redirect"),
        enc(&challenge),
    );
    let auth_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .uri(&auth_url)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let set_cookie = auth_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("SameSite=Lax"));
    let auth_req_id = set_cookie
        .split(';')
        .next()
        .unwrap()
        .strip_prefix("rigport_auth=")
        .unwrap()
        .to_string();

    // Start Local Push
    let push_start = body_json(
        hub.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/oauth/consent/push/start")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "auth_req_id": auth_req_id,
                            "profile_id": "read_only_vault"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let push_id = push_start["push_id"].as_str().unwrap();
    let match_code = push_start["match_code"].as_str().unwrap();

    // Approve via Admin UI
    let approve_resp = admin
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/auth/push/{push_id}/approve"))
                .header(header::HOST, "127.0.0.1:8080")
                .header("x-rigport-csrf", "e2e-csrf-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "profile_id": "read_only_vault",
                        "match_code": match_code
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_resp.status(), StatusCode::OK);

    // Poll push status -> receives redirect_url with code + state + RFC 9207 iss
    let push_status = body_json(
        hub.clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/oauth/consent/push/{push_id}/status"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(push_status["status"], "approved");
    let redir = Url::parse(push_status["redirect_url"].as_str().unwrap()).unwrap();
    let mut code = String::new();
    let mut iss = String::new();
    for (k, v) in redir.query_pairs() {
        if k == "code" {
            code = v.into_owned();
        } else if k == "iss" {
            iss = v.into_owned();
        }
    }
    assert!(!code.is_empty());
    assert_eq!(iss, "https://rig.tail123.ts.net");

    // Exchange code for access + refresh tokens
    let form_body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={}&client_id={}",
        enc(&code),
        enc("https://chatgpt.com/connector_platform_oauth_redirect"),
        enc(&verifier),
        enc(&client_id),
    );
    let tok_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tok_resp.status(), StatusCode::OK);
    let tokens = body_json(tok_resp).await;
    let access_token = tokens["access_token"].as_str().unwrap().to_string();
    let refresh_token = tokens["refresh_token"].as_str().unwrap().to_string();

    // 5a. GET /mcp returns 405 Method Not Allowed immediately (prevents idle SSE hang on probes)
    let get_mcp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_mcp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 5b. Authenticated MCP initialize with Accept: application/json only (middleware normalizes Accept)
    let init_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"e2e","version":"1.0"}}}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(init_resp.status(), StatusCode::OK);
    let init_ct = init_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        init_ct.contains("application/json"),
        "expected application/json in stateless json_response mode, got: {init_ct}"
    );
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    // Send notifications/initialized
    let mut notif_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "rig.tail123.ts.net")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = &session_id {
        notif_req = notif_req.header("mcp-session-id", sid);
    }
    let _ = hub
        .clone()
        .oneshot(
            notif_req
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // tools/list -> verifies ToolAnnotations & read_only_vault profile filtering (no fs_write)
    let mut list_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "rig.tail123.ts.net")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = &session_id {
        list_req = list_req.header("mcp-session-id", sid);
    }
    let list_resp = hub
        .clone()
        .oneshot(
            list_req
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = body_json(list_resp).await;
    let tools = list_json["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "fs_read"));
    assert!(!tools.iter().any(|t| t["name"] == "fs_write"));
    for t in tools {
        let ann = &t["annotations"];
        assert!(ann["title"].is_string());
        assert!(ann["readOnlyHint"].is_boolean());
        assert!(ann["destructiveHint"].is_boolean());
        assert!(ann["idempotentHint"].is_boolean());
        assert!(ann["openWorldHint"].is_boolean());
    }

    // tools/call fs_read on readme.md succeeds, .env is denied and logged
    let mut call_ok_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "rig.tail123.ts.net")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = &session_id {
        call_ok_req = call_ok_req.header("mcp-session-id", sid);
    }
    let call_ok = body_json(
        hub.clone()
            .oneshot(
                call_ok_req
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_read","arguments":{"root":"work","path":"readme.md"}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(call_ok["result"]["isError"], false);

    let mut call_env_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "rig.tail123.ts.net")
        .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(sid) = &session_id {
        call_env_req = call_env_req.header("mcp-session-id", sid);
    }
    let call_env = body_json(
        hub.clone()
            .oneshot(
                call_env_req
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fs_read","arguments":{"root":"work","path":".env"}}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(call_env["result"]["isError"], true);
    let logs = state
        .db
        .list_audit_logs(10, 0, None, Some("denied".into()))
        .await
        .unwrap();
    assert!(!logs.is_empty());

    // 6. Global Kill Switch pauses /mcp immediately with 401
    state.set_kill_switch(true);
    let ks_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::AUTHORIZATION, format!("Bearer {access_token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ks_resp.status(), StatusCode::UNAUTHORIZED);
    state.set_kill_switch(false);

    // 7. Refresh token rotation & replay family revocation
    let rot_body = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        enc(&refresh_token),
        enc(&client_id),
    );
    let rot_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rot_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    let rotated = body_json(rot_resp).await;
    let new_access = rotated["access_token"].as_str().unwrap().to_string();

    // Replay old refresh token -> fails & revokes entire family (so new_access becomes 401!)
    let replay_resp = hub
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/oauth/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(rot_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

    let revoked_mcp = hub
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "rig.tail123.ts.net")
                .header(header::AUTHORIZATION, format!("Bearer {new_access}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":6,"method":"tools/list"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(revoked_mcp.status(), StatusCode::UNAUTHORIZED);

    // 8. Admin Host-pinning, CSRF, and Denylist guards
    let evil_host = admin
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/status")
                .header(header::HOST, "evil.com:8080")
                .header("x-rigport-csrf", "e2e-csrf-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(evil_host.status(), StatusCode::FORBIDDEN);

    let denied_path = if cfg!(windows) { r"C:\Windows" } else { "/etc" };
    let denied_body = serde_json::json!({
        "alias": "sysroot",
        "path": denied_path,
        "read_only": true
    })
    .to_string();
    let denied_root = admin
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/roots")
                .header(header::HOST, "127.0.0.1:8080")
                .header("x-rigport-csrf", "e2e-csrf-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(denied_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied_root.status(), StatusCode::FORBIDDEN);

    // 9. SSRF guard blocks CIMD fetches to private/loopback/metadata IPs
    for ip_url in [
        "https://127.0.0.1/c.json",
        "https://10.0.0.1/c.json",
        "https://192.168.1.1/c.json",
        "https://169.254.169.254/c.json",
    ] {
        assert!(
            resolve_and_validate_https_url(&Url::parse(ip_url).unwrap())
                .await
                .is_err()
        );
    }
}
