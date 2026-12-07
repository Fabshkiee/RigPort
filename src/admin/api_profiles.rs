use axum::{
    Json,
    extract::{Path, State},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::db::repo::PermissionProfile;
use crate::error::{AppError, AppResult};
use crate::state::AppState;

pub async fn list_profiles(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let profiles = state.db.list_profiles().await?;
    Ok(Json(json!({ "profiles": profiles })))
}

#[derive(Debug, Deserialize)]
pub struct UpsertProfilePayload {
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub allowed_spokes: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub allowed_root_ids: Vec<String>,
    #[serde(default)]
    pub allow_write: bool,
    #[serde(default)]
    pub allow_unsafe_dev_flags: bool,
}

pub async fn create_profile(
    State(state): State<AppState>,
    Json(body): Json<UpsertProfilePayload>,
) -> AppResult<Json<Value>> {
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("profile name cannot be empty".into()));
    }
    let id = body
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let profile = PermissionProfile {
        id,
        name,
        description: body.description,
        allowed_spokes: body.allowed_spokes,
        allowed_tools: body.allowed_tools,
        allowed_root_ids: body.allowed_root_ids,
        allow_write: body.allow_write,
        allow_unsafe_dev_flags: body.allow_unsafe_dev_flags,
        created_at: Utc::now().to_rfc3339(),
    };
    state.db.upsert_profile(profile.clone()).await?;
    Ok(Json(json!({ "profile": profile })))
}

pub async fn update_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpsertProfilePayload>,
) -> AppResult<Json<Value>> {
    let existing = state
        .db
        .get_profile(&id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("profile '{id}' not found")))?;

    let profile = PermissionProfile {
        id,
        name: body.name.trim().to_string(),
        description: body.description,
        allowed_spokes: body.allowed_spokes,
        allowed_tools: body.allowed_tools,
        allowed_root_ids: body.allowed_root_ids,
        allow_write: body.allow_write,
        allow_unsafe_dev_flags: body.allow_unsafe_dev_flags,
        created_at: existing.created_at,
    };
    state.db.upsert_profile(profile.clone()).await?;
    Ok(Json(json!({ "profile": profile })))
}

pub async fn delete_profile(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_profile(&id).await?;
    if !deleted {
        return Err(AppError::NotFound(format!("profile '{id}' not found")));
    }
    Ok(Json(json!({ "deleted": true })))
}
