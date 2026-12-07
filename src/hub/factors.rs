use axum::{
    Json,
    extract::{Path, Query, State},
    response::Html,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use totp_rs::{Algorithm, Secret, TOTP};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PublicKeyCredential, RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

use crate::db::repo::{OAuthAuthCodeRecord, PasskeyRecord};
use crate::error::{AppError, AppResult};
use crate::hub::oauth::build_redirect_with_iss;
use crate::security::crypto::{random_4digit_code, random_token_b64url, sha256_hex};
use crate::state::{
    AppState, PendingAuthSession, PendingPasskeyReg, PendingPushApproval, PublicEndpointState,
};

/// Dynamically builds a `Webauthn` verifier matching the active `PublicEndpointState`.
pub fn build_webauthn(ep: &PublicEndpointState, hub_port: u16) -> AppResult<Webauthn> {
    let origin_str = if ep.rp_id == "localhost" && ep.base_url.starts_with("http://127.0.0.1") {
        format!("http://localhost:{hub_port}")
    } else {
        ep.base_url.trim_end_matches('/').to_string()
    };
    let origin = Url::parse(&origin_str)
        .map_err(|e| AppError::Internal(format!("invalid WebAuthn origin '{origin_str}': {e}")))?;

    WebauthnBuilder::new(&ep.rp_id, &origin)
        .map_err(|e| AppError::Internal(format!("WebAuthn builder failed: {e}")))?
        .rp_name("RigPort")
        .build()
        .map_err(|e| AppError::Internal(format!("WebAuthn build failed: {e}")))
}

/// Mints a single-use (<60s TTL) OAuth authorization code and returns the RFC 9207 redirect URL.
pub async fn mint_auth_code_redirect(
    state: &AppState,
    session: &PendingAuthSession,
    profile_id: &str,
) -> AppResult<String> {
    if state.db.get_profile(profile_id).await?.is_none() {
        return Err(AppError::BadRequest(format!(
            "profile '{profile_id}' does not exist"
        )));
    }

    let raw_code = format!("rp_code_{}", random_token_b64url(24));
    let code_hash = sha256_hex(&raw_code);
    let expires_at = (Utc::now() + Duration::seconds(55)).to_rfc3339();

    state
        .db
        .insert_auth_code(OAuthAuthCodeRecord {
            code_hash,
            client_id: session.client_id.clone(),
            redirect_uri: session.redirect_uri.clone(),
            code_challenge: session.code_challenge.clone(),
            scope: session.scope.clone(),
            profile_id: profile_id.to_string(),
            resource: session.resource.clone(),
            expires_at,
            used: false,
        })
        .await?;

    let ep = state.public_endpoint.read().await.clone();
    let issuer = ep.base_url.trim_end_matches('/');
    let mut params: Vec<(&str, &str)> = vec![("code", &raw_code)];
    if let Some(st) = session.state.as_deref() {
        params.push(("state", st));
    }
    build_redirect_with_iss(&session.redirect_uri, &params, issuer)
}

// ---- Passkey Enrollment (on active public origin, gated by 30s ticket) ----

#[derive(Debug, Deserialize)]
pub struct EnrollQuery {
    pub ticket: String,
}

pub async fn enroll_page(
    State(state): State<AppState>,
    Query(q): Query<EnrollQuery>,
) -> AppResult<Html<String>> {
    let valid = {
        let map = state.passkey_tickets.read().await;
        map.get(&q.ticket)
            .is_some_and(|t| t.expires_at > Utc::now())
    };
    if !valid {
        return Err(AppError::Forbidden(
            "passkey enrollment ticket is missing or expired".into(),
        ));
    }

    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>RigPort Passkey Enrollment</title>
<style>body{{background:#0e1014;color:#e6e9ef;font-family:sans-serif;display:grid;place-items:center;min-height:100vh;margin:0}}
.card{{background:#15181f;border:1px solid #272c36;padding:24px;border-radius:4px;width:min(420px,92vw)}}
button{{padding:10px 14px;background:#224b3a;color:#fff;border:1px solid #2f6c52;border-radius:3px;cursor:pointer;width:100%}}</style>
</head><body><div class="card"><h2>Enroll Biometric Passkey</h2>
<p>Register a FIDO2 Passkey (Touch ID / Windows Hello / Security Key) for RigPort.</p>
<button id="enroll-btn">Create Passkey</button><p id="msg"></p></div>
<script>
const TICKET = "{}";
function b64uToBuf(s){{const p="=".repeat((4-(s.length%4))%4);const b=atob((s+p).replace(/-/g,"+").replace(/_/g,"/"));return Uint8Array.from(b,c=>c.charCodeAt(0));}}
function bufToB64u(buf){{let s="";new Uint8Array(buf).forEach(b=>s+=String.fromCharCode(b));return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}}
document.getElementById("enroll-btn").addEventListener("click", async () => {{
  const msg = document.getElementById("msg");
  try {{
    const sRes = await fetch("/auth/enroll/start", {{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{ticket:TICKET}})}});
    const sData = await sRes.json();
    if (!sRes.ok) throw new Error(sData.error || "start failed");
    const pk = sData.publicKey;
    pk.challenge = b64uToBuf(pk.challenge);
    pk.user.id = b64uToBuf(pk.user.id);
    const cred = await navigator.credentials.create({{publicKey:pk}});
    const finRes = await fetch("/auth/enroll/finish", {{method:"POST",headers:{{"Content-Type":"application/json"}},body:JSON.stringify({{
      ticket: TICKET,
      credential: {{
        id: cred.id, rawId: bufToB64u(cred.rawId), type: cred.type,
        response: {{ attestationObject: bufToB64u(cred.response.attestationObject), clientDataJSON: bufToB64u(cred.response.clientDataJSON) }}
      }}
    }})}});
    const finData = await finRes.json();
    if (!finRes.ok) throw new Error(finData.error || "finish failed");
    msg.textContent = "Passkey enrolled! You can close this tab.";
  }} catch(e) {{ msg.textContent = e.message; }}
}});
</script></body></html>"#,
        q.ticket.replace('"', "")
    );
    Ok(Html(html))
}

#[derive(Debug, Deserialize)]
pub struct EnrollStartPayload {
    pub ticket: String,
}

pub async fn enroll_start(
    State(state): State<AppState>,
    Json(body): Json<EnrollStartPayload>,
) -> AppResult<Json<Value>> {
    let ticket = {
        let map = state.passkey_tickets.read().await;
        map.get(&body.ticket).cloned()
    }
    .ok_or_else(|| AppError::Forbidden("invalid enrollment ticket".into()))?;

    if ticket.expires_at <= Utc::now() {
        return Err(AppError::Forbidden("enrollment ticket expired".into()));
    }

    let ep = state.public_endpoint.read().await.clone();
    let webauthn = build_webauthn(&ep, state.hub_port)?;

    let (ccr, reg_state) = webauthn
        .start_passkey_registration(Uuid::new_v4(), "rigport-owner", "RigPort Owner", None)
        .map_err(|e| AppError::Internal(format!("passkey reg start failed: {e}")))?;

    state.passkey_reg_states.write().await.insert(
        body.ticket,
        PendingPasskeyReg {
            label: ticket.label,
            rp_id: ep.rp_id,
            reg_state,
        },
    );

    serde_json::to_value(ccr)
        .map(Json)
        .map_err(|e| AppError::Internal(e.to_string()))
}

#[derive(Debug, Deserialize)]
pub struct EnrollFinishPayload {
    pub ticket: String,
    pub credential: RegisterPublicKeyCredential,
}

pub async fn enroll_finish(
    State(state): State<AppState>,
    Json(body): Json<EnrollFinishPayload>,
) -> AppResult<Json<Value>> {
    // Consume ticket & registration state atomically
    state.passkey_tickets.write().await.remove(&body.ticket);
    let pending_reg = state
        .passkey_reg_states
        .write()
        .await
        .remove(&body.ticket)
        .ok_or_else(|| AppError::BadRequest("passkey registration state not found".into()))?;
    let (label, rp_id, reg_state) = (pending_reg.label, pending_reg.rp_id, pending_reg.reg_state);

    let ep = state.public_endpoint.read().await.clone();
    let webauthn = build_webauthn(&ep, state.hub_port)?;

    let passkey = webauthn
        .finish_passkey_registration(&body.credential, &reg_state)
        .map_err(|e| AppError::Unauthorized(format!("passkey registration failed: {e}")))?;

    let passkey_json =
        serde_json::to_string(&passkey).map_err(|e| AppError::Internal(e.to_string()))?;
    let id = Uuid::new_v4().to_string();
    state
        .db
        .insert_passkey(PasskeyRecord {
            id: id.clone(),
            label,
            rp_id,
            passkey_json,
            created_at: Utc::now().to_rfc3339(),
            last_used_at: None,
        })
        .await?;

    Ok(Json(json!({ "ok": true, "id": id })))
}

// ---- Consent Factor 1: WebAuthn Passkey ----

#[derive(Debug, Deserialize)]
pub struct PasskeyConsentStartPayload {
    pub auth_req_id: String,
}

pub async fn consent_passkey_start(
    State(state): State<AppState>,
    Json(body): Json<PasskeyConsentStartPayload>,
) -> AppResult<Json<Value>> {
    let session = get_active_auth_session(&state, &body.auth_req_id).await?;
    let ep = state.public_endpoint.read().await.clone();
    let webauthn = build_webauthn(&ep, state.hub_port)?;

    let records = state.db.list_passkeys().await?;
    let mut passkeys = Vec::new();
    for rec in records {
        if rec.rp_id == ep.rp_id
            && let Ok(pk) = serde_json::from_str::<Passkey>(&rec.passkey_json)
        {
            passkeys.push(pk);
        }
    }
    if passkeys.is_empty() {
        return Err(AppError::NotFound(format!(
            "no passkeys enrolled for rp_id '{}'",
            ep.rp_id
        )));
    }

    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(format!("passkey auth start failed: {e}")))?;

    state
        .passkey_auth_states
        .write()
        .await
        .insert(session.auth_req_id, auth_state);

    serde_json::to_value(rcr)
        .map(Json)
        .map_err(|e| AppError::Internal(e.to_string()))
}

#[derive(Debug, Deserialize)]
pub struct PasskeyConsentFinishPayload {
    pub auth_req_id: String,
    pub profile_id: String,
    pub credential: PublicKeyCredential,
}

pub async fn consent_passkey_finish(
    State(state): State<AppState>,
    Json(body): Json<PasskeyConsentFinishPayload>,
) -> AppResult<Json<Value>> {
    let session = get_active_auth_session(&state, &body.auth_req_id).await?;
    let auth_state = state
        .passkey_auth_states
        .write()
        .await
        .remove(&body.auth_req_id)
        .ok_or_else(|| AppError::BadRequest("passkey authentication state missing".into()))?;

    let ep = state.public_endpoint.read().await.clone();
    let webauthn = build_webauthn(&ep, state.hub_port)?;

    let auth_res = webauthn
        .finish_passkey_authentication(&body.credential, &auth_state)
        .map_err(|e| AppError::Unauthorized(format!("passkey verification failed: {e}")))?;

    // Update credential counter in SQLite
    let records = state.db.list_passkeys().await?;
    for rec in records {
        if let Ok(mut pk) = serde_json::from_str::<Passkey>(&rec.passkey_json)
            && pk.update_credential(&auth_res) == Some(true)
            && let Ok(updated_json) = serde_json::to_string(&pk)
        {
            let _ = state.db.update_passkey_used(&rec.id, &updated_json).await;
            break;
        }
    }

    state
        .pending_auth_sessions
        .write()
        .await
        .remove(&body.auth_req_id);
    let redirect_url = mint_auth_code_redirect(&state, &session, &body.profile_id).await?;
    Ok(Json(json!({ "redirect_url": redirect_url })))
}

// ---- Consent Factor 2: RFC 6238 TOTP ----

#[derive(Debug, Deserialize)]
pub struct TotpConsentPayload {
    pub auth_req_id: String,
    pub profile_id: String,
    pub code: String,
}

pub async fn consent_totp(
    State(state): State<AppState>,
    Json(body): Json<TotpConsentPayload>,
) -> AppResult<Json<Value>> {
    let session = get_active_auth_session(&state, &body.auth_req_id).await?;
    let secrets = state.db.list_totp_secrets().await?;
    let confirmed: Vec<_> = secrets.into_iter().filter(|s| s.confirmed).collect();
    if confirmed.is_empty() {
        return Err(AppError::NotFound(
            "no confirmed TOTP authenticator enrolled".into(),
        ));
    }

    let mut matched = false;
    for rec in confirmed {
        if verify_totp_code(&rec.secret_base32, &rec.label, body.code.trim())? {
            matched = true;
            break;
        }
    }
    if !matched {
        return Err(AppError::Unauthorized("invalid 6-digit TOTP code".into()));
    }

    state
        .pending_auth_sessions
        .write()
        .await
        .remove(&body.auth_req_id);
    let redirect_url = mint_auth_code_redirect(&state, &session, &body.profile_id).await?;
    Ok(Json(json!({ "redirect_url": redirect_url })))
}

pub fn verify_totp_code(secret_base32: &str, label: &str, code: &str) -> AppResult<bool> {
    let secret_bytes = Secret::Encoded(secret_base32.to_string())
        .to_bytes()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret_bytes,
        Some("RigPort".to_string()),
        label.to_string(),
    )
    .map_err(|e| AppError::Internal(e.to_string()))?;
    totp.check_current(code)
        .map_err(|e| AppError::Internal(e.to_string()))
}

// ---- Consent Factor 3: Local Admin UI Visual Push Approval ----

#[derive(Debug, Deserialize)]
pub struct PushConsentStartPayload {
    pub auth_req_id: String,
    pub profile_id: String,
}

pub async fn consent_push_start(
    State(state): State<AppState>,
    Json(body): Json<PushConsentStartPayload>,
) -> AppResult<Json<Value>> {
    let session = get_active_auth_session(&state, &body.auth_req_id).await?;
    let push_id = Uuid::new_v4().to_string();
    let match_code = random_4digit_code();
    let now = Utc::now();

    let pending = PendingPushApproval {
        id: push_id.clone(),
        auth_req_id: session.auth_req_id,
        client_id: session.client_id,
        client_name: session.client_name,
        redirect_uri: session.redirect_uri,
        badge_label: session.badge_label,
        badge_verified: session.badge_verified,
        match_code: match_code.clone(),
        profile_id: body.profile_id,
        status: "pending".to_string(),
        created_at: now,
        expires_at: now + Duration::minutes(5),
    };

    {
        let mut map = state.pending_pushes.write().await;
        map.retain(|_, v| v.expires_at > now);
        map.insert(push_id.clone(), pending);
    }

    Ok(Json(json!({
        "push_id": push_id,
        "match_code": match_code,
    })))
}

pub async fn consent_push_status(
    State(state): State<AppState>,
    Path(push_id): Path<String>,
) -> AppResult<Json<Value>> {
    let push = {
        let map = state.pending_pushes.read().await;
        map.get(&push_id).cloned()
    }
    .ok_or_else(|| AppError::NotFound("push request not found".into()))?;

    if push.expires_at <= Utc::now() && push.status == "pending" {
        return Ok(Json(json!({ "status": "denied" })));
    }

    if push.status == "approved" {
        let session = get_active_auth_session(&state, &push.auth_req_id).await?;
        state
            .pending_auth_sessions
            .write()
            .await
            .remove(&push.auth_req_id);
        state.pending_pushes.write().await.remove(&push_id);
        let redirect_url = mint_auth_code_redirect(&state, &session, &push.profile_id).await?;
        return Ok(Json(json!({
            "status": "approved",
            "redirect_url": redirect_url,
        })));
    }

    Ok(Json(json!({ "status": push.status })))
}

async fn get_active_auth_session(
    state: &AppState,
    auth_req_id: &str,
) -> AppResult<PendingAuthSession> {
    let session = state
        .pending_auth_sessions
        .read()
        .await
        .get(auth_req_id)
        .cloned()
        .ok_or_else(|| AppError::Unauthorized("authorization session not found".into()))?;
    if session.expires_at <= Utc::now() {
        return Err(AppError::Unauthorized(
            "authorization session expired".into(),
        ));
    }
    Ok(session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::IngressMode;

    #[test]
    fn builds_dynamic_webauthn_for_tailscale_cloudflared_and_localhost() {
        let ts = PublicEndpointState {
            mode: IngressMode::TailscaleFunnel,
            base_url: "https://rig.tail123.ts.net".into(),
            rp_id: "rig.tail123.ts.net".into(),
            is_ephemeral: false,
            status_detail: "".into(),
        };
        assert!(build_webauthn(&ts, 3000).is_ok());

        let cf = PublicEndpointState {
            mode: IngressMode::CloudflaredQuick,
            base_url: "https://cool-frog-42.trycloudflare.com".into(),
            rp_id: "cool-frog-42.trycloudflare.com".into(),
            is_ephemeral: true,
            status_detail: "".into(),
        };
        assert!(build_webauthn(&cf, 3000).is_ok());

        let local = PublicEndpointState::localhost(3000);
        assert!(build_webauthn(&local, 3000).is_ok());
    }

    #[test]
    fn totp_verifies_current_code() {
        let secret = Secret::generate_secret();
        let b32 = secret.to_encoded().to_string();
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret.to_bytes().unwrap(),
            Some("RigPort".into()),
            "owner".into(),
        )
        .unwrap();
        let code = totp.generate_current().unwrap();
        assert!(verify_totp_code(&b32, "owner", &code).unwrap());
        assert!(!verify_totp_code(&b32, "owner", "000000").unwrap_or(false));
    }
}
