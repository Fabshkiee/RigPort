use axum::{
    Form, Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::admin::UiAssets;
use crate::db::repo::{OAuthClientRecord, OAuthTokenRecord};
use crate::error::{AppError, AppResult};
use crate::hub::cimd::{is_cimd_client_id, resolve_cimd_client};
use crate::security::crypto::{
    constant_time_eq, random_token_b64url, sha256_hex, verify_pkce_s256,
};
use crate::state::{AppState, PendingAuthSession};

/// Validates a candidate `redirect_uri` for syntax/scheme safety:
/// rejects fragments (`#`), `javascript:`, `data:`, and non-loopback `http://`.
pub fn validate_redirect_uri_syntax(raw: &str) -> AppResult<Url> {
    if raw.contains('#') {
        return Err(AppError::BadRequest(
            "redirect_uri must not contain a fragment (#)".into(),
        ));
    }
    let parsed =
        Url::parse(raw).map_err(|e| AppError::BadRequest(format!("invalid redirect_uri: {e}")))?;
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" => {
            if is_loopback_host(parsed.host_str()) {
                Ok(parsed)
            } else {
                Err(AppError::Forbidden(
                    "non-loopback http:// redirect_uri is forbidden".into(),
                ))
            }
        }
        other => Err(AppError::Forbidden(format!(
            "redirect_uri scheme '{other}' is forbidden"
        ))),
    }
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(
        host.map(|h| h.to_ascii_lowercase()).as_deref(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    )
}

/// Checks whether `candidate` matches `registered` under OAuth 2.1 + RFC 8252 §7.3
/// port-agnostic loopback matching.
pub fn redirect_uri_matches(registered: &str, candidate: &str) -> bool {
    let Ok(reg) = validate_redirect_uri_syntax(registered) else {
        return false;
    };
    let Ok(cand) = validate_redirect_uri_syntax(candidate) else {
        return false;
    };

    if reg.scheme() == "http"
        && cand.scheme() == "http"
        && is_loopback_host(reg.host_str())
        && is_loopback_host(cand.host_str())
    {
        // RFC 8252 §7.3: allow any ephemeral port on loopback with matching path
        let reg_host = reg.host_str().map(|h| h.to_ascii_lowercase());
        let cand_host = cand.host_str().map(|h| h.to_ascii_lowercase());
        let hosts_compat = reg_host == cand_host
            || (matches!(reg_host.as_deref(), Some("127.0.0.1" | "localhost"))
                && matches!(cand_host.as_deref(), Some("127.0.0.1" | "localhost")));
        return hosts_compat && reg.path() == cand.path();
    }

    // Exact match for HTTPS URIs (or wildcard suffix for ChatGPT /connector/oauth/* if registered)
    if let Some(prefix) = registered.strip_suffix('*') {
        return candidate.starts_with(prefix);
    }

    reg.as_str() == cand.as_str()
}

/// Classifies a `redirect_uri` for the consent screen Verified Client Badge.
pub fn classify_redirect_uri(uri: &str) -> (&'static str, bool) {
    let Ok(parsed) = Url::parse(uri) else {
        return ("Unverified Callback", false);
    };
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    let path = parsed.path();

    if parsed.scheme() == "http" && is_loopback_host(Some(&host)) {
        return ("Verified: Local Loopback CLI", true);
    }
    if parsed.scheme() != "https" {
        return ("Unverified Callback", false);
    }

    if host == "googleusercontent.com"
        || host.ends_with(".googleusercontent.com")
        || host == "gemini.google.com"
        || host == "google.com"
        || host.ends_with(".google.com")
    {
        return ("Verified: Google Gemini", true);
    }
    if host == "claude.ai" && (path == "/api/mcp/auth_callback" || path == "/api/auth/callback") {
        return ("Verified: Anthropic Claude", true);
    }
    if (host == "chatgpt.com"
        && (path == "/connector_platform_oauth_redirect"
            || path.starts_with("/connector/oauth/")
            || path == "/oauth/callback"))
        || (host == "chat.openai.com" && path == "/oauth/callback")
    {
        return ("Verified: OpenAI ChatGPT", true);
    }
    if host == "www.cursor.com" && path == "/agents/mcp/oauth/callback" {
        return ("Verified: Cursor", true);
    }

    ("Unverified Domain — Verify Carefully", false)
}

/// Appends query parameters + RFC 9207 `iss` parameter to `redirect_uri`.
pub fn build_redirect_with_iss(
    redirect_uri: &str,
    params: &[(&str, &str)],
    issuer: &str,
) -> AppResult<String> {
    let mut url = Url::parse(redirect_uri)
        .map_err(|e| AppError::BadRequest(format!("invalid redirect_uri: {e}")))?;
    {
        let mut qp = url.query_pairs_mut();
        for (k, v) in params {
            qp.append_pair(k, v);
        }
        qp.append_pair("iss", issuer.trim_end_matches('/'));
    }
    Ok(url.to_string())
}

// ---- POST /oauth/register (RFC 7591 Persistent DCR) ----

#[derive(Debug, Deserialize)]
pub struct DcrRequest {
    #[serde(default)]
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

pub async fn register_client(
    State(state): State<AppState>,
    Json(body): Json<DcrRequest>,
) -> AppResult<(StatusCode, Json<Value>)> {
    if body.redirect_uris.is_empty() {
        return Err(AppError::BadRequest(
            "redirect_uris must contain at least one URI".into(),
        ));
    }
    for uri in &body.redirect_uris {
        validate_redirect_uri_syntax(uri)?;
    }

    let auth_method = body
        .token_endpoint_auth_method
        .unwrap_or_else(|| "none".to_string());
    let confidential = auth_method == "client_secret_post" || auth_method == "client_secret_basic";

    let client_id = format!("rp_dcr_{}", random_token_b64url(12));
    let raw_secret = if confidential {
        Some(random_token_b64url(24))
    } else {
        None
    };
    let secret_hash = raw_secret.as_deref().map(sha256_hex);
    let client_name = body.client_name.unwrap_or_else(|| "MCP Client".to_string());
    let now = Utc::now().to_rfc3339();

    let record = OAuthClientRecord {
        client_id: client_id.clone(),
        client_name: client_name.clone(),
        source: "dcr".to_string(),
        redirect_uris: body.redirect_uris.clone(),
        token_endpoint_auth_method: auth_method.clone(),
        client_secret_hash: secret_hash,
        cimd_expires_at: None,
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.upsert_oauth_client(record).await?;

    let mut resp = json!({
        "client_id": client_id,
        "client_name": client_name,
        "redirect_uris": body.redirect_uris,
        "token_endpoint_auth_method": auth_method,
    });
    if let Some(sec) = raw_secret {
        resp["client_secret"] = json!(sec);
    }

    Ok((StatusCode::CREATED, Json(resp)))
}

// ---- GET /oauth/authorize ----

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub code_challenge: Option<String>,
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
}

pub async fn authorize_get(
    State(state): State<AppState>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    match authorize_inner(&state, q).await {
        Ok(resp) => resp,
        Err(err) => err.into_response(),
    }
}

async fn authorize_inner(state: &AppState, q: AuthorizeQuery) -> AppResult<Response> {
    let ep = state.public_endpoint.read().await.clone();
    let issuer = ep.base_url.trim_end_matches('/');

    // Resolve client via Tier A (CIMD) -> Tier B/C (SQLite DCR / Manual)
    let client = if is_cimd_client_id(&q.client_id) {
        resolve_cimd_client(&state.db, &q.client_id).await?
    } else {
        state
            .db
            .get_oauth_client(&q.client_id)
            .await?
            .ok_or_else(|| AppError::BadRequest("unknown client_id".into()))?
    };

    // Validate redirect_uri strictly against registered URIs
    validate_redirect_uri_syntax(&q.redirect_uri)?;
    let uri_ok = client
        .redirect_uris
        .iter()
        .any(|reg| redirect_uri_matches(reg, &q.redirect_uri));
    if !uri_ok {
        return Err(AppError::Forbidden(
            "redirect_uri is not registered for this client_id".into(),
        ));
    }

    // Validate OAuth 2.1 + PKCE S256 parameters (error redirects also include RFC 9207 `iss`)
    if q.response_type != "code" {
        let mut params = vec![("error", "unsupported_response_type")];
        if let Some(st) = q.state.as_deref() {
            params.push(("state", st));
        }
        let target = build_redirect_with_iss(&q.redirect_uri, &params, issuer)?;
        return Ok(redirect_response(&target));
    }

    let method = q.code_challenge_method.as_deref().unwrap_or("");
    let Some(challenge) = q.code_challenge.as_deref().filter(|c| !c.is_empty()) else {
        let mut params = vec![
            ("error", "invalid_request"),
            ("error_description", "PKCE code_challenge required"),
        ];
        if let Some(st) = q.state.as_deref() {
            params.push(("state", st));
        }
        let target = build_redirect_with_iss(&q.redirect_uri, &params, issuer)?;
        return Ok(redirect_response(&target));
    };
    if method != "S256" {
        let mut params = vec![
            ("error", "invalid_request"),
            ("error_description", "code_challenge_method must be S256"),
        ];
        if let Some(st) = q.state.as_deref() {
            params.push(("state", st));
        }
        let target = build_redirect_with_iss(&q.redirect_uri, &params, issuer)?;
        return Ok(redirect_response(&target));
    }

    let (badge_label, badge_verified) = classify_redirect_uri(&q.redirect_uri);
    let auth_req_id = Uuid::new_v4().to_string();
    let now = Utc::now();
    let session = PendingAuthSession {
        auth_req_id: auth_req_id.clone(),
        client_id: client.client_id,
        client_name: client.client_name.clone(),
        redirect_uri: q.redirect_uri.clone(),
        state: q.state,
        code_challenge: challenge.to_string(),
        scope: q.scope.unwrap_or_else(|| "mcp:read".to_string()),
        resource: q.resource,
        badge_label: badge_label.to_string(),
        badge_verified,
        expires_at: now + Duration::minutes(10),
    };

    {
        let mut map = state.pending_auth_sessions.write().await;
        map.retain(|_, v| v.expires_at > now);
        map.insert(auth_req_id.clone(), session);
    }

    let profiles = state.db.list_profiles().await?;
    let profile_options: String = profiles
        .iter()
        .map(|p| {
            format!(
                r#"<option value="{}">{}</option>"#,
                html_escape(&p.id),
                html_escape(&p.name)
            )
        })
        .collect();

    let has_passkeys = !state.db.list_passkeys().await?.is_empty();
    let has_totp = state
        .db
        .list_totp_secrets()
        .await?
        .iter()
        .any(|t| t.confirmed);

    let template = UiAssets::get("auth/authorize.html")
        .map(|f| String::from_utf8_lossy(&f.data).into_owned())
        .unwrap_or_else(|| "<html><body>authorize.html missing</body></html>".to_string());

    let html = template
        .replace(
            "__BADGE_CLASS__",
            if badge_verified {
                "verified"
            } else {
                "unverified"
            },
        )
        .replace("__BADGE_LABEL__", &html_escape(badge_label))
        .replace("__CLIENT_NAME__", &html_escape(&client.client_name))
        .replace("__REDIRECT_URI__", &html_escape(&q.redirect_uri))
        .replace("__PROFILE_OPTIONS__", &profile_options)
        .replace(
            "__PASSKEY_CLASS__",
            if has_passkeys { "" } else { "hidden" },
        )
        .replace("__TOTP_CLASS__", if has_totp { "" } else { "hidden" })
        .replace("__AUTH_REQ_ID__", &auth_req_id);

    let is_https = ep.base_url.starts_with("https://");
    let cookie = if is_https {
        format!("rigport_auth={auth_req_id}; Path=/; SameSite=Lax; Secure; HttpOnly")
    } else {
        format!("rigport_auth={auth_req_id}; Path=/; SameSite=Lax; HttpOnly")
    };

    let mut resp = Html(html).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    Ok(resp)
}

fn redirect_response(location: &str) -> Response {
    let mut resp = StatusCode::FOUND.into_response();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, val);
    }
    resp
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// ---- POST /oauth/token ----

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

pub async fn token_post(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    match token_inner(&state, &headers, form).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => {
            let status = err.status_code();
            (
                status,
                Json(json!({
                    "error": "invalid_grant",
                    "error_description": err.to_string()
                })),
            )
                .into_response()
        }
    }
}

async fn token_inner(state: &AppState, headers: &HeaderMap, form: TokenForm) -> AppResult<Value> {
    let (basic_id, basic_secret) = parse_basic_auth(headers);

    match form.grant_type.as_str() {
        "authorization_code" => {
            let raw_code = form
                .code
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("missing code".into()))?;
            let verifier = form
                .code_verifier
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("missing code_verifier".into()))?;
            let redir = form
                .redirect_uri
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("missing redirect_uri".into()))?;

            let code_hash = sha256_hex(raw_code);
            let auth_code = state
                .db
                .consume_auth_code(&code_hash)
                .await?
                .ok_or_else(|| AppError::Unauthorized("invalid, used, or expired code".into()))?;

            if let Some(cid) = form.client_id.as_deref().or(basic_id.as_deref())
                && cid != auth_code.client_id
            {
                return Err(AppError::Unauthorized("client_id mismatch".into()));
            }
            if redir != auth_code.redirect_uri {
                return Err(AppError::Unauthorized("redirect_uri mismatch".into()));
            }
            if !verify_pkce_s256(verifier, &auth_code.code_challenge) {
                return Err(AppError::Unauthorized(
                    "PKCE S256 verification failed".into(),
                ));
            }

            let client = state
                .db
                .get_oauth_client(&auth_code.client_id)
                .await?
                .ok_or_else(|| AppError::Unauthorized("unknown client".into()))?;

            verify_client_secret_if_confidential(
                &client,
                form.client_secret.as_deref().or(basic_secret.as_deref()),
            )?;

            let access_raw = format!("rp_at_{}", random_token_b64url(32));
            let refresh_raw = format!("rp_rt_{}", random_token_b64url(32));
            let now = Utc::now();

            let tok = OAuthTokenRecord {
                id: Uuid::new_v4().to_string(),
                family_id: Uuid::new_v4().to_string(),
                client_id: client.client_id,
                client_name: client.client_name,
                profile_id: auth_code.profile_id,
                scope: auth_code.scope.clone(),
                access_token_hash: sha256_hex(&access_raw),
                refresh_token_hash: sha256_hex(&refresh_raw),
                access_expires_at: (now + Duration::minutes(30)).to_rfc3339(),
                refresh_expires_at: (now + Duration::days(30)).to_rfc3339(),
                revoked: false,
                created_at: now.to_rfc3339(),
                last_used_at: None,
            };
            state.db.insert_token(tok).await?;

            Ok(json!({
                "token_type": "Bearer",
                "access_token": access_raw,
                "expires_in": 1800,
                "refresh_token": refresh_raw,
                "scope": auth_code.scope,
            }))
        }
        "refresh_token" => {
            let raw_refresh = form
                .refresh_token
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("missing refresh_token".into()))?;
            let client_id = form
                .client_id
                .as_deref()
                .or(basic_id.as_deref())
                .ok_or_else(|| AppError::BadRequest("missing client_id".into()))?;

            let client = state
                .db
                .get_oauth_client(client_id)
                .await?
                .ok_or_else(|| AppError::Unauthorized("unknown client".into()))?;
            verify_client_secret_if_confidential(
                &client,
                form.client_secret.as_deref().or(basic_secret.as_deref()),
            )?;

            let old_hash = sha256_hex(raw_refresh);
            let access_raw = format!("rp_at_{}", random_token_b64url(32));
            let refresh_raw = format!("rp_rt_{}", random_token_b64url(32));
            let now = Utc::now();

            // Look up existing token metadata via active or revoked row by passing placeholder
            // profile/scope (actually let's read the existing row's profile_id & scope from DB).
            let existing = find_token_meta_by_refresh(&state.db, &old_hash)
                .await?
                .ok_or_else(|| AppError::Unauthorized("invalid refresh_token".into()))?;

            let new_tok = OAuthTokenRecord {
                id: Uuid::new_v4().to_string(),
                family_id: existing.family_id,
                client_id: client.client_id,
                client_name: client.client_name,
                profile_id: existing.profile_id,
                scope: existing.scope.clone(),
                access_token_hash: sha256_hex(&access_raw),
                refresh_token_hash: sha256_hex(&refresh_raw),
                access_expires_at: (now + Duration::minutes(30)).to_rfc3339(),
                refresh_expires_at: (now + Duration::days(30)).to_rfc3339(),
                revoked: false,
                created_at: now.to_rfc3339(),
                last_used_at: None,
            };

            let rotated = state
                .db
                .rotate_refresh_token(&old_hash, new_tok)
                .await?
                .ok_or_else(|| {
                    AppError::Unauthorized(
                        "refresh_token expired or replayed (family revoked)".into(),
                    )
                })?;

            Ok(json!({
                "token_type": "Bearer",
                "access_token": access_raw,
                "expires_in": 1800,
                "refresh_token": refresh_raw,
                "scope": rotated.scope,
            }))
        }
        other => Err(AppError::BadRequest(format!(
            "unsupported grant_type '{other}'"
        ))),
    }
}

async fn find_token_meta_by_refresh(
    db: &crate::db::Database,
    refresh_hash: &str,
) -> AppResult<Option<OAuthTokenRecord>> {
    let hash = refresh_hash.to_string();
    db.conn()
        .call(move |c| {
            let mut stmt = c.prepare(
                "SELECT id, family_id, client_id, client_name, profile_id, scope,
                        access_token_hash, refresh_token_hash, access_expires_at,
                        refresh_expires_at, revoked, created_at, last_used_at
                 FROM oauth_tokens WHERE refresh_token_hash = ?1",
            )?;
            let mut rows = stmt.query([hash])?;
            if let Some(r) = rows.next()? {
                Ok(Some(OAuthTokenRecord {
                    id: r.get(0)?,
                    family_id: r.get(1)?,
                    client_id: r.get(2)?,
                    client_name: r.get(3)?,
                    profile_id: r.get(4)?,
                    scope: r.get(5)?,
                    access_token_hash: r.get(6)?,
                    refresh_token_hash: r.get(7)?,
                    access_expires_at: r.get(8)?,
                    refresh_expires_at: r.get(9)?,
                    revoked: r.get::<_, i64>(10)? != 0,
                    created_at: r.get(11)?,
                    last_used_at: r.get(12)?,
                }))
            } else {
                Ok(None)
            }
        })
        .await
        .map_err(|e: tokio_rusqlite::Error<rusqlite::Error>| AppError::Database(e.to_string()))
}

fn verify_client_secret_if_confidential(
    client: &OAuthClientRecord,
    provided_secret: Option<&str>,
) -> AppResult<()> {
    if let Some(expected_hash) = &client.client_secret_hash {
        let provided = provided_secret
            .ok_or_else(|| AppError::Unauthorized("client_secret required".into()))?;
        let provided_hash = sha256_hex(provided);
        if !constant_time_eq(&provided_hash, expected_hash) {
            return Err(AppError::Unauthorized("invalid client_secret".into()));
        }
    }
    Ok(())
}

fn parse_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    let Some(encoded) = val.strip_prefix("Basic ") else {
        return (None, None);
    };
    let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
        return (None, None);
    };
    let Ok(s) = String::from_utf8(decoded) else {
        return (None, None);
    };
    match s.split_once(':') {
        Some((id, sec)) => (Some(id.to_string()), Some(sec.to_string())),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_gemini_claude_chatgpt_cursor_and_loopback_redirects() {
        assert!(redirect_uri_matches(
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(redirect_uri_matches(
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector_platform_oauth_redirect"
        ));
        assert!(redirect_uri_matches(
            "https://chatgpt.com/connector/oauth/*",
            "https://chatgpt.com/connector/oauth/session_123"
        ));
        // RFC 8252 port-agnostic loopback
        assert!(redirect_uri_matches(
            "http://127.0.0.1/callback",
            "http://127.0.0.1:54321/callback"
        ));
        assert!(redirect_uri_matches(
            "http://localhost/cb",
            "http://localhost:9999/cb"
        ));

        // Rejects fragments, javascript:, and non-loopback http
        assert!(validate_redirect_uri_syntax("https://example.com/cb#frag").is_err());
        assert!(validate_redirect_uri_syntax("javascript:alert(1)").is_err());
        assert!(validate_redirect_uri_syntax("http://evil.com/cb").is_err());

        assert!(classify_redirect_uri("https://1234.googleusercontent.com/cb").1);
        assert!(classify_redirect_uri("https://claude.ai/api/mcp/auth_callback").1);
        assert!(classify_redirect_uri("https://chatgpt.com/connector_platform_oauth_redirect").1);
        assert!(classify_redirect_uri("https://www.cursor.com/agents/mcp/oauth/callback").1);
        assert!(!classify_redirect_uri("https://unknown-app.example.com/cb").1);
    }

    #[test]
    fn appends_rfc9207_iss_parameter_on_redirects() {
        let out = build_redirect_with_iss(
            "https://chatgpt.com/connector_platform_oauth_redirect",
            &[("code", "abc"), ("state", "xyz")],
            "https://mybox.tail123.ts.net",
        )
        .unwrap();
        assert!(out.contains("code=abc"));
        assert!(out.contains("state=xyz"));
        assert!(out.contains("iss=https%3A%2F%2Fmybox.tail123.ts.net"));
    }
}
