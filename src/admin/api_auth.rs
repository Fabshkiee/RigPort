use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

use crate::db::repo::{OAuthClientRecord, TotpRecord};
use crate::error::{AppError, AppResult};
use crate::security::crypto::{constant_time_eq, random_token_b64url, sha256_hex};
use crate::state::{AppState, PasskeyEnrollTicket};

pub async fn get_auth_overview(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let passkeys = state.db.list_passkeys().await?;
    let totp = state.db.list_totp_secrets().await?;
    let clients = state.db.list_oauth_clients().await?;
    let tokens = state.db.list_active_tokens().await?;

    let now = Utc::now();
    let pushes: Vec<_> = {
        let map = state.pending_pushes.read().await;
        map.values()
            .filter(|p| p.status == "pending" && p.expires_at > now)
            .cloned()
            .collect()
    };

    let passkey_views: Vec<Value> = passkeys
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "label": p.label,
                "rp_id": p.rp_id,
                "created_at": p.created_at,
                "last_used_at": p.last_used_at,
            })
        })
        .collect();

    let totp_views: Vec<Value> = totp
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "label": t.label,
                "confirmed": t.confirmed,
                "created_at": t.created_at,
            })
        })
        .collect();

    let token_views: Vec<Value> = tokens
        .into_iter()
        .map(|t| {
            json!({
                "id": t.id,
                "client_id": t.client_id,
                "client_name": t.client_name,
                "profile_id": t.profile_id,
                "scope": t.scope,
                "created_at": t.created_at,
                "last_used_at": t.last_used_at,
                "access_expires_at": t.access_expires_at,
            })
        })
        .collect();

    Ok(Json(json!({
        "passkeys": passkey_views,
        "totp": totp_views,
        "pending_pushes": pushes,
        "clients": clients,
        "tokens": token_views,
    })))
}

// ---- Passkey Enrollment Ticket (30s TTL) ----

#[derive(Debug, Deserialize)]
pub struct PasskeyTicketPayload {
    #[serde(default = "default_passkey_label")]
    pub label: String,
}

fn default_passkey_label() -> String {
    "RigPort Passkey".to_string()
}

pub async fn create_passkey_ticket(
    State(state): State<AppState>,
    Json(body): Json<PasskeyTicketPayload>,
) -> AppResult<Json<Value>> {
    let ep = state.public_endpoint.read().await.clone();
    let ticket = random_token_b64url(24);
    let now = Utc::now();
    let expires_at = now + Duration::seconds(30);

    let entry = PasskeyEnrollTicket {
        ticket: ticket.clone(),
        label: body.label.trim().to_string(),
        rp_id: ep.rp_id.clone(),
        expires_at,
    };
    {
        let mut map = state.passkey_tickets.write().await;
        map.retain(|_, v| v.expires_at > now);
        map.insert(ticket.clone(), entry);
    }

    let enroll_url = format!(
        "{}/auth/enroll?ticket={}",
        ep.base_url.trim_end_matches('/'),
        ticket
    );
    Ok(Json(json!({
        "ticket": ticket,
        "rp_id": ep.rp_id,
        "enroll_url": enroll_url,
        "expires_in_secs": 30,
    })))
}

pub async fn delete_passkey(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_passkey(&id).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("passkey '{id}' not found")));
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---- TOTP Setup & Confirm ----

#[derive(Debug, Deserialize)]
pub struct TotpSetupPayload {
    #[serde(default = "default_totp_label")]
    pub label: String,
}

fn default_totp_label() -> String {
    "RigPort Owner".to_string()
}

pub async fn setup_totp(
    State(state): State<AppState>,
    Json(body): Json<TotpSetupPayload>,
) -> AppResult<Json<Value>> {
    let label = body.label.trim().replace(':', "-");
    let secret = Secret::generate_secret();
    let secret_bytes = secret
        .to_bytes()
        .map_err(|e| AppError::Internal(format!("totp secret error: {e}")))?;
    let secret_b32 = secret.to_encoded().to_string();

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("RigPort".to_string()),
        label.clone(),
    )
    .map_err(|e| AppError::Internal(format!("totp build failed: {e}")))?;

    let otpauth_url = totp.get_url();
    let qr_base64 = totp
        .get_qr_base64()
        .map_err(|e| AppError::Internal(format!("totp qr failed: {e}")))?;

    let id = Uuid::new_v4().to_string();
    state
        .db
        .insert_totp(TotpRecord {
            id: id.clone(),
            label,
            secret_base32: secret_b32.clone(),
            confirmed: false,
            created_at: Utc::now().to_rfc3339(),
        })
        .await?;

    Ok(Json(json!({
        "id": id,
        "secret_base32": secret_b32,
        "otpauth_url": otpauth_url,
        "qr_png_data_url": format!("data:image/png;base64,{qr_base64}"),
    })))
}

#[derive(Debug, Deserialize)]
pub struct TotpConfirmPayload {
    pub id: String,
    pub code: String,
}

pub async fn confirm_totp(
    State(state): State<AppState>,
    Json(body): Json<TotpConfirmPayload>,
) -> AppResult<Json<Value>> {
    let secrets = state.db.list_totp_secrets().await?;
    let rec = secrets
        .into_iter()
        .find(|s| s.id == body.id)
        .ok_or_else(|| AppError::NotFound("totp setup id not found".into()))?;

    let secret_bytes = Secret::Encoded(rec.secret_base32)
        .to_bytes()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("RigPort".to_string()),
        rec.label,
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let valid = totp
        .check_current(body.code.trim())
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if !valid {
        return Err(AppError::Unauthorized("invalid 6-digit TOTP code".into()));
    }

    state.db.confirm_totp(&body.id).await?;
    Ok(Json(json!({ "confirmed": true })))
}

pub async fn delete_totp(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_totp(&id).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("totp '{id}' not found")));
    }
    Ok(Json(json!({ "deleted": true })))
}

// ---- Local Push Approvals ----

pub async fn list_pending_pushes(State(state): State<AppState>) -> Json<Value> {
    let now = Utc::now();
    let items: Vec<_> = {
        let map = state.pending_pushes.read().await;
        map.values()
            .filter(|p| p.status == "pending" && p.expires_at > now)
            .cloned()
            .collect()
    };
    Json(json!({ "pending": items }))
}

#[derive(Debug, Deserialize)]
pub struct ApprovePushPayload {
    pub profile_id: String,
    pub match_code: String,
}

pub async fn approve_push(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ApprovePushPayload>,
) -> AppResult<Json<Value>> {
    // Verify profile exists
    if state.db.get_profile(&body.profile_id).await?.is_none() {
        return Err(AppError::BadRequest(format!(
            "profile '{}' does not exist",
            body.profile_id
        )));
    }

    let mut map = state.pending_pushes.write().await;
    let push = map
        .get_mut(&id)
        .ok_or_else(|| AppError::NotFound("push request not found".into()))?;
    if push.expires_at <= Utc::now() {
        push.status = "denied".into();
        return Err(AppError::Unauthorized("push approval expired".into()));
    }
    if !constant_time_eq(body.match_code.trim(), &push.match_code) {
        return Err(AppError::Forbidden(
            "4-digit match code does not match".into(),
        ));
    }
    push.profile_id = body.profile_id;
    push.status = "approved".into();
    Ok(Json(json!({ "status": "approved" })))
}

pub async fn deny_push(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let mut map = state.pending_pushes.write().await;
    let push = map
        .get_mut(&id)
        .ok_or_else(|| AppError::NotFound("push request not found".into()))?;
    push.status = "denied".into();
    Ok(Json(json!({ "status": "denied" })))
}

// ---- Manual OAuth Clients & Token Revocation ----

#[derive(Debug, Deserialize)]
pub struct CreateManualClientPayload {
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub confidential: bool,
}

pub async fn create_manual_client(
    State(state): State<AppState>,
    Json(body): Json<CreateManualClientPayload>,
) -> AppResult<Json<Value>> {
    let name = body.client_name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("client_name cannot be empty".into()));
    }
    if body.redirect_uris.is_empty() {
        return Err(AppError::BadRequest(
            "at least one redirect_uri is required".into(),
        ));
    }

    let client_id = format!("rp_manual_{}", random_token_b64url(12));
    let raw_secret = if body.confidential {
        Some(random_token_b64url(24))
    } else {
        None
    };
    let secret_hash = raw_secret.as_deref().map(sha256_hex);
    let now = Utc::now().to_rfc3339();

    let rec = OAuthClientRecord {
        client_id: client_id.clone(),
        client_name: name,
        source: "manual".into(),
        redirect_uris: body.redirect_uris,
        token_endpoint_auth_method: if body.confidential {
            "client_secret_post".into()
        } else {
            "none".into()
        },
        client_secret_hash: secret_hash,
        cimd_expires_at: None,
        created_at: now.clone(),
        updated_at: now,
    };
    state.db.upsert_oauth_client(rec.clone()).await?;

    Ok(Json(json!({
        "client": rec,
        "client_secret": raw_secret,
    })))
}

pub async fn delete_client(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_oauth_client(&id).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("client '{id}' not found")));
    }
    Ok(Json(json!({ "deleted": true })))
}

pub async fn revoke_token(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let revoked = state.db.revoke_token(&id).await?;
    if !revoked {
        return Err(AppError::NotFound(format!("token '{id}' not found")));
    }
    Ok(Json(json!({ "revoked": true })))
}

pub async fn revoke_all_tokens(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let count = state.db.revoke_all_tokens().await?;
    Ok(Json(json!({ "revoked_count": count })))
}
