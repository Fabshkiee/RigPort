use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::redirect::Policy;
use serde::Deserialize;
use url::Url;

use crate::db::Database;
use crate::db::repo::OAuthClientRecord;
use crate::error::{AppError, AppResult};
use crate::security::ssrf_guard::resolve_and_validate_https_url;

const MAX_CIMD_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_CIMD_TTL_SECS: i64 = 3600;

#[derive(Debug, Deserialize)]
struct CimdDocument {
    client_id: String,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
}

/// Returns `true` if `client_id` is an `https://` URL (MCP 2026-07-28 CIMD identifier).
pub fn is_cimd_client_id(client_id: &str) -> bool {
    client_id.starts_with("https://")
}

/// Fetches, SSRF-validates, verifies, and caches a Client ID Metadata Document (CIMD).
pub async fn resolve_cimd_client(
    db: &Database,
    client_id_url: &str,
) -> AppResult<OAuthClientRecord> {
    let now = Utc::now();
    if let Some(cached) = db.get_oauth_client(client_id_url).await?
        && let Some(exp_str) = &cached.cimd_expires_at
        && let Ok(exp) = DateTime::parse_from_rfc3339(exp_str)
        && exp.with_timezone(&Utc) > now
    {
        return Ok(cached);
    }

    let parsed = Url::parse(client_id_url)
        .map_err(|e| AppError::BadRequest(format!("invalid CIMD client_id URL: {e}")))?;

    // SSRF shield: resolve DNS and block private/loopback/link-local IPs, pinning SocketAddrs.
    let (host, addrs) = resolve_and_validate_https_url(&parsed).await?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(Policy::none())
        .resolve_to_addrs(&host, &addrs)
        .build()
        .map_err(|e| AppError::Internal(format!("failed to build CIMD HTTP client: {e}")))?;

    let resp = client
        .get(parsed.clone())
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| AppError::BadRequest(format!("failed to fetch CIMD metadata: {e}")))?;

    if !resp.status().is_success() {
        return Err(AppError::BadRequest(format!(
            "CIMD endpoint returned HTTP {}",
            resp.status()
        )));
    }

    let ttl_secs = parse_cache_control_max_age(
        resp.headers()
            .get(reqwest::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
    );

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AppError::BadRequest(format!("failed to read CIMD response: {e}")))?;
    if bytes.len() > MAX_CIMD_BODY_BYTES {
        return Err(AppError::BadRequest(
            "CIMD metadata document exceeds 64 KiB limit".into(),
        ));
    }

    let doc: CimdDocument = serde_json::from_slice(&bytes)
        .map_err(|e| AppError::BadRequest(format!("invalid CIMD JSON: {e}")))?;

    if doc.client_id != client_id_url {
        return Err(AppError::Forbidden(
            "CIMD document 'client_id' does not match requested URL".into(),
        ));
    }
    if doc.redirect_uris.is_empty() {
        return Err(AppError::BadRequest(
            "CIMD document must declare at least one redirect_uri".into(),
        ));
    }

    let expires_at = (now + chrono::Duration::seconds(ttl_secs)).to_rfc3339();
    let now_str = now.to_rfc3339();
    let rec = OAuthClientRecord {
        client_id: client_id_url.to_string(),
        client_name: doc.client_name.unwrap_or_else(|| host.clone()),
        source: "cimd".to_string(),
        redirect_uris: doc.redirect_uris,
        token_endpoint_auth_method: doc
            .token_endpoint_auth_method
            .unwrap_or_else(|| "none".to_string()),
        client_secret_hash: None,
        cimd_expires_at: Some(expires_at),
        created_at: now_str.clone(),
        updated_at: now_str,
    };
    db.upsert_oauth_client(rec.clone()).await?;
    Ok(rec)
}

fn parse_cache_control_max_age(header_val: Option<&str>) -> i64 {
    let Some(raw) = header_val else {
        return DEFAULT_CIMD_TTL_SECS;
    };
    for part in raw.split(',') {
        let trimmed = part.trim().to_ascii_lowercase();
        if let Some(secs_str) = trimmed.strip_prefix("max-age=")
            && let Ok(secs) = secs_str.parse::<i64>()
        {
            return secs.clamp(60, 86_400);
        }
    }
    DEFAULT_CIMD_TTL_SECS
}
