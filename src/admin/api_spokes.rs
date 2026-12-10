use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::db::repo::SpokeRecord;
use crate::error::{AppError, AppResult};
use crate::spokes::external_bridge::{ExternalBridgeSpoke, ExternalSpokeConfig};
use crate::state::AppState;

pub async fn list_spokes(State(state): State<AppState>) -> AppResult<Json<Value>> {
    let spokes = state.db.list_spokes().await?;
    let mut enriched = Vec::with_capacity(spokes.len());
    for sp in spokes {
        let tools: Vec<Value> = state
            .spokes
            .list_tools_for_spoke(&sp.id)
            .await
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "title": t.hints.title,
                    "description": t.description,
                    "read_only": t.hints.read_only_hint,
                    "destructive": t.hints.destructive_hint,
                })
            })
            .collect();
        let mut obj = json!({
            "id": sp.id,
            "name": sp.name,
            "kind": sp.kind,
            "enabled": sp.enabled,
            "config_json": sp.config_json,
            "updated_at": sp.updated_at,
            "tools": tools,
        });
        if sp.id == "dev"
            && let Some(map) = obj.as_object_mut()
        {
            map.insert(
                "builtin_commands".into(),
                json!(crate::spokes::dev_spoke::ALLOWED_BINARIES),
            );
        }
        enriched.push(obj);
    }
    Ok(Json(json!({ "spokes": enriched })))
}

#[derive(Debug, Deserialize)]
pub struct CreateSpokePayload {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub config_json: Value,
    #[serde(default)]
    pub enabled: bool,
}

pub async fn create_spoke(
    State(state): State<AppState>,
    Json(body): Json<CreateSpokePayload>,
) -> AppResult<Json<Value>> {
    let id = body.id.trim().to_lowercase();
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::BadRequest(
            "spoke id must be non-empty alphanumeric/underscore".into(),
        ));
    }
    if body.kind != "external_stdio" && body.kind != "external_http" {
        return Err(AppError::BadRequest(
            "custom spoke kind must be 'external_stdio' or 'external_http'".into(),
        ));
    }
    let cfg = ExternalSpokeConfig::from_json(&body.config_json)?;

    let rec = SpokeRecord {
        id: id.clone(),
        name: body.name.trim().to_string(),
        kind: body.kind,
        enabled: body.enabled,
        config_json: body.config_json,
        updated_at: Utc::now().to_rfc3339(),
    };
    state.db.upsert_spoke(rec.clone()).await?;

    let bridge = Arc::new(ExternalBridgeSpoke::new(id.clone(), cfg));
    if body.enabled {
        bridge.connect().await?;
    }
    state.spokes.register_spoke(bridge, body.enabled).await;

    Ok(Json(json!({ "spoke": rec })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateSpokePayload {
    pub enabled: Option<bool>,
    pub name: Option<String>,
    pub config_json: Option<Value>,
}

pub async fn update_spoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<UpdateSpokePayload>,
) -> AppResult<Json<Value>> {
    let mut spokes = state.db.list_spokes().await?;
    let Some(mut rec) = spokes.drain(..).find(|s| s.id == id) else {
        return Err(AppError::NotFound(format!("spoke '{id}' not found")));
    };

    if let Some(name) = body.name {
        rec.name = name.trim().to_string();
    }
    if let Some(cfg_val) = body.config_json {
        if rec.kind != "builtin" {
            let _ = ExternalSpokeConfig::from_json(&cfg_val)?;
        }
        rec.config_json = cfg_val;
    }
    if let Some(en) = body.enabled {
        rec.enabled = en;
    }
    rec.updated_at = Utc::now().to_rfc3339();

    if rec.kind == "builtin" {
        state.spokes.set_spoke_enabled(&id, rec.enabled).await;
    } else {
        let cfg = ExternalSpokeConfig::from_json(&rec.config_json)?;
        let bridge = Arc::new(ExternalBridgeSpoke::new(id.clone(), cfg));
        if rec.enabled {
            bridge.connect().await?;
        }
        state.spokes.register_spoke(bridge, rec.enabled).await;
    }

    state.db.upsert_spoke(rec.clone()).await?;
    Ok(Json(json!({ "spoke": rec })))
}

pub async fn delete_spoke(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let deleted = state.db.delete_spoke(&id).await?;
    if !deleted {
        return Err(AppError::Forbidden(
            "cannot delete built-in spoke or spoke not found".into(),
        ));
    }
    state.spokes.unregister_spoke(&id).await;
    Ok(Json(json!({ "deleted": true })))
}
