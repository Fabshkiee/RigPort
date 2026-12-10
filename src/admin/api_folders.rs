use std::path::PathBuf;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::db::repo::AllowedRootRecord;
use crate::error::{AppError, AppResult};
use crate::platform::roots_explorer;
use crate::state::AppState;

pub async fn get_mounts() -> Json<Value> {
    let mounts = roots_explorer::list_top_level_mounts();
    Json(json!({ "mounts": mounts }))
}

#[derive(Debug, Deserialize)]
pub struct BrowseQuery {
    pub path: String,
}

pub async fn get_browse(
    State(state): State<AppState>,
    Query(q): Query<BrowseQuery>,
) -> AppResult<Json<Value>> {
    let target = PathBuf::from(&q.path);
    let data_dir = state.data_dir.clone();
    let (canonical, folders) = tokio::task::spawn_blocking(move || {
        roots_explorer::browse_directory(&target, Some(&data_dir))
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(json!({
        "path": canonical,
        "folders": folders,
    })))
}

pub async fn list_roots(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let roots = state.db.list_roots().await?;
    Ok(Json(json!({ "roots": roots })))
}

#[derive(Debug, Deserialize)]
pub struct CreateRootPayload {
    pub alias: String,
    pub path: String,
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub allow_override: bool,
}

fn default_true() -> bool {
    true
}

pub async fn create_root(
    State(state): State<AppState>,
    Json(body): Json<CreateRootPayload>,
) -> AppResult<Json<Value>> {
    let alias = body.alias.trim().to_string();
    if alias.is_empty() {
        return Err(AppError::BadRequest("root alias cannot be empty".into()));
    }
    let id = Uuid::new_v4().to_string();
    let raw_path = PathBuf::from(body.path.trim());

    // Validates against immutable denylist (returns 403 Forbidden if blocked) and opens cap-std Dir.
    let info = state
        .sandbox
        .upsert_root_with_override(
            id.clone(),
            alias.clone(),
            &raw_path,
            body.read_only,
            true,
            body.allow_override,
        )
        .await?;

    let display_path = {
        let raw = info.canonical_path.to_string_lossy();
        if let Some(stripped) = raw.strip_prefix(r"\\?\")
            && stripped.as_bytes().get(1) == Some(&b':')
        {
            stripped.to_string()
        } else {
            raw.into_owned()
        }
    };

    let record = AllowedRootRecord {
        id,
        alias,
        path: display_path,
        read_only: body.read_only,
        enabled: true,
        created_at: Utc::now().to_rfc3339(),
    };
    if let Err(e) = state.db.insert_root(record.clone()).await {
        state.sandbox.remove_root(&record.id).await;
        return Err(e);
    }

    Ok(Json(json!({ "root": record })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateRootPayload {
    pub read_only: Option<bool>,
    pub enabled: Option<bool>,
}

pub async fn update_root(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateRootPayload>,
) -> AppResult<Json<Value>> {
    let updated = state
        .db
        .update_root(&id, body.read_only, body.enabled)
        .await?;
    if !updated {
        return Err(AppError::NotFound(format!("root '{id}' not found")));
    }
    let all = state.db.list_roots().await?;
    if let Some(rec) = all.into_iter().find(|r| r.id == id) {
        state
            .sandbox
            .upsert_root(
                rec.id.clone(),
                rec.alias.clone(),
                &PathBuf::from(&rec.path),
                rec.read_only,
                rec.enabled,
            )
            .await?;
        return Ok(Json(json!({ "root": rec })));
    }
    Err(AppError::NotFound(format!("root '{id}' not found")))
}

pub async fn delete_root(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_root(&id).await?;
    state.sandbox.remove_root(&id).await;
    if !deleted {
        return Err(AppError::NotFound(format!("root '{id}' not found")));
    }
    Ok(Json(json!({ "deleted": true })))
}
