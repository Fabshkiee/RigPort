use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::state::AuditEvent;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedRootRecord {
    pub id: String,
    pub alias: String,
    pub path: String,
    pub read_only: bool,
    pub enabled: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub allowed_spokes: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub allowed_root_ids: Vec<String>,
    pub allow_write: bool,
    pub allow_unsafe_dev_flags: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: String,
    pub label: String,
    pub rp_id: String,
    pub passkey_json: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpRecord {
    pub id: String,
    pub label: String,
    pub secret_base32: String,
    pub confirmed: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientRecord {
    pub client_id: String,
    pub client_name: String,
    pub source: String,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub client_secret_hash: Option<String>,
    pub cimd_expires_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthAuthCodeRecord {
    pub code_hash: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub scope: String,
    pub profile_id: String,
    pub resource: Option<String>,
    pub expires_at: String,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthTokenRecord {
    pub id: String,
    pub family_id: String,
    pub client_id: String,
    pub client_name: String,
    pub profile_id: String,
    pub scope: String,
    pub access_token_hash: String,
    pub refresh_token_hash: String,
    pub access_expires_at: String,
    pub refresh_expires_at: String,
    pub revoked: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpokeRecord {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub config_json: Value,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub client_id: Option<String>,
    pub profile_id: Option<String>,
    pub spoke: String,
    pub tool: String,
    pub status: String,
    pub latency_ms: i64,
    pub detail: String,
}

fn db_err(e: tokio_rusqlite::Error<rusqlite::Error>) -> AppError {
    AppError::Database(e.to_string())
}

fn parse_json_vec(raw: &str) -> Vec<String> {
    serde_json::from_str(raw).unwrap_or_default()
}

impl Database {
    // ---- Settings ----

    pub async fn get_setting(&self, key: &str) -> AppResult<Option<String>> {
        let key = key.to_string();
        self.conn()
            .call(move |c| {
                let mut stmt = c.prepare("SELECT value FROM settings WHERE key = ?1")?;
                let mut rows = stmt.query([key])?;
                if let Some(row) = rows.next()? {
                    Ok(Some(row.get(0)?))
                } else {
                    Ok(None)
                }
            })
            .await
            .map_err(db_err)
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> AppResult<()> {
        let key = key.to_string();
        let value = value.to_string();
        let now = Utc::now().to_rfc3339();
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    rusqlite::params![key, value, now],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    // ---- Allowed Roots ----

    pub async fn list_roots(&self) -> AppResult<Vec<AllowedRootRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, alias, path, read_only, enabled, created_at FROM allowed_roots ORDER BY created_at ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(AllowedRootRecord {
                        id: r.get(0)?,
                        alias: r.get(1)?,
                        path: r.get(2)?,
                        read_only: r.get::<_, i64>(3)? != 0,
                        enabled: r.get::<_, i64>(4)? != 0,
                        created_at: r.get(5)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn insert_root(&self, root: AllowedRootRecord) -> AppResult<()> {
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO allowed_roots (id, alias, path, read_only, enabled, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        root.id,
                        root.alias,
                        root.path,
                        i64::from(root.read_only),
                        i64::from(root.enabled),
                        root.created_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn update_root(
        &self,
        id: &str,
        read_only: Option<bool>,
        enabled: Option<bool>,
    ) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let mut changed = 0usize;
                if let Some(ro) = read_only {
                    changed += c.execute(
                        "UPDATE allowed_roots SET read_only = ?1 WHERE id = ?2",
                        rusqlite::params![i64::from(ro), id],
                    )?;
                }
                if let Some(en) = enabled {
                    changed += c.execute(
                        "UPDATE allowed_roots SET enabled = ?1 WHERE id = ?2",
                        rusqlite::params![i64::from(en), id],
                    )?;
                }
                Ok(changed > 0)
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_root(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("DELETE FROM allowed_roots WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    // ---- Permission Profiles ----

    pub async fn list_profiles(&self) -> AppResult<Vec<PermissionProfile>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, name, description, allowed_spokes_json, allowed_tools_json,
                            allowed_root_ids_json, allow_write, allow_unsafe_dev_flags, created_at
                     FROM permission_profiles ORDER BY created_at ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    let spokes_raw: String = r.get(3)?;
                    let tools_raw: String = r.get(4)?;
                    let roots_raw: String = r.get(5)?;
                    Ok(PermissionProfile {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        allowed_spokes: parse_json_vec(&spokes_raw),
                        allowed_tools: parse_json_vec(&tools_raw),
                        allowed_root_ids: parse_json_vec(&roots_raw),
                        allow_write: r.get::<_, i64>(6)? != 0,
                        allow_unsafe_dev_flags: r.get::<_, i64>(7)? != 0,
                        created_at: r.get(8)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn get_profile(&self, id: &str) -> AppResult<Option<PermissionProfile>> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, name, description, allowed_spokes_json, allowed_tools_json,
                            allowed_root_ids_json, allow_write, allow_unsafe_dev_flags, created_at
                     FROM permission_profiles WHERE id = ?1",
                )?;
                let mut rows = stmt.query([id])?;
                if let Some(r) = rows.next()? {
                    let spokes_raw: String = r.get(3)?;
                    let tools_raw: String = r.get(4)?;
                    let roots_raw: String = r.get(5)?;
                    Ok(Some(PermissionProfile {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        description: r.get(2)?,
                        allowed_spokes: parse_json_vec(&spokes_raw),
                        allowed_tools: parse_json_vec(&tools_raw),
                        allowed_root_ids: parse_json_vec(&roots_raw),
                        allow_write: r.get::<_, i64>(6)? != 0,
                        allow_unsafe_dev_flags: r.get::<_, i64>(7)? != 0,
                        created_at: r.get(8)?,
                    }))
                } else {
                    Ok(None)
                }
            })
            .await
            .map_err(db_err)
    }

    pub async fn upsert_profile(&self, p: PermissionProfile) -> AppResult<()> {
        let spokes_json = serde_json::to_string(&p.allowed_spokes)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let tools_json = serde_json::to_string(&p.allowed_tools)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let roots_json = serde_json::to_string(&p.allowed_root_ids)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO permission_profiles
                     (id, name, description, allowed_spokes_json, allowed_tools_json,
                      allowed_root_ids_json, allow_write, allow_unsafe_dev_flags, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                       name = excluded.name,
                       description = excluded.description,
                       allowed_spokes_json = excluded.allowed_spokes_json,
                       allowed_tools_json = excluded.allowed_tools_json,
                       allowed_root_ids_json = excluded.allowed_root_ids_json,
                       allow_write = excluded.allow_write,
                       allow_unsafe_dev_flags = excluded.allow_unsafe_dev_flags",
                    rusqlite::params![
                        p.id,
                        p.name,
                        p.description,
                        spokes_json,
                        tools_json,
                        roots_json,
                        i64::from(p.allow_write),
                        i64::from(p.allow_unsafe_dev_flags),
                        p.created_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_profile(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("DELETE FROM permission_profiles WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    // ---- Passkeys & TOTP ----

    pub async fn list_passkeys(&self) -> AppResult<Vec<PasskeyRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, label, rp_id, passkey_json, created_at, last_used_at
                     FROM passkey_credentials ORDER BY created_at DESC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(PasskeyRecord {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        rp_id: r.get(2)?,
                        passkey_json: r.get(3)?,
                        created_at: r.get(4)?,
                        last_used_at: r.get(5)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn insert_passkey(&self, rec: PasskeyRecord) -> AppResult<()> {
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO passkey_credentials (id, label, rp_id, passkey_json, created_at, last_used_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        rec.id,
                        rec.label,
                        rec.rp_id,
                        rec.passkey_json,
                        rec.created_at,
                        rec.last_used_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn update_passkey_used(&self, id: &str, passkey_json: &str) -> AppResult<()> {
        let id = id.to_string();
        let passkey_json = passkey_json.to_string();
        let now = Utc::now().to_rfc3339();
        self.conn()
            .call(move |c| {
                c.execute(
                    "UPDATE passkey_credentials SET passkey_json = ?1, last_used_at = ?2 WHERE id = ?3",
                    rusqlite::params![passkey_json, now, id],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_passkey(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("DELETE FROM passkey_credentials WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    pub async fn list_totp_secrets(&self) -> AppResult<Vec<TotpRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, label, secret_base32, confirmed, created_at FROM totp_secrets ORDER BY created_at DESC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(TotpRecord {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        secret_base32: r.get(2)?,
                        confirmed: r.get::<_, i64>(3)? != 0,
                        created_at: r.get(4)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn insert_totp(&self, rec: TotpRecord) -> AppResult<()> {
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO totp_secrets (id, label, secret_base32, confirmed, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![
                        rec.id,
                        rec.label,
                        rec.secret_base32,
                        i64::from(rec.confirmed),
                        rec.created_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn confirm_totp(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("UPDATE totp_secrets SET confirmed = 1 WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_totp(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("DELETE FROM totp_secrets WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    // ---- OAuth Clients (CIMD cache + Persistent DCR + Manual) ----

    pub async fn get_oauth_client(&self, client_id: &str) -> AppResult<Option<OAuthClientRecord>> {
        let client_id = client_id.to_string();
        self.conn()
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT client_id, client_name, source, redirect_uris_json,
                            token_endpoint_auth_method, client_secret_hash,
                            cimd_expires_at, created_at, updated_at
                     FROM oauth_clients WHERE client_id = ?1",
                )?;
                let mut rows = stmt.query([client_id])?;
                if let Some(r) = rows.next()? {
                    let uris_raw: String = r.get(3)?;
                    Ok(Some(OAuthClientRecord {
                        client_id: r.get(0)?,
                        client_name: r.get(1)?,
                        source: r.get(2)?,
                        redirect_uris: parse_json_vec(&uris_raw),
                        token_endpoint_auth_method: r.get(4)?,
                        client_secret_hash: r.get(5)?,
                        cimd_expires_at: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    }))
                } else {
                    Ok(None)
                }
            })
            .await
            .map_err(db_err)
    }

    pub async fn list_oauth_clients(&self) -> AppResult<Vec<OAuthClientRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT client_id, client_name, source, redirect_uris_json,
                            token_endpoint_auth_method, client_secret_hash,
                            cimd_expires_at, created_at, updated_at
                     FROM oauth_clients ORDER BY updated_at DESC",
                )?;
                let rows = stmt.query_map([], |r| {
                    let uris_raw: String = r.get(3)?;
                    Ok(OAuthClientRecord {
                        client_id: r.get(0)?,
                        client_name: r.get(1)?,
                        source: r.get(2)?,
                        redirect_uris: parse_json_vec(&uris_raw),
                        token_endpoint_auth_method: r.get(4)?,
                        client_secret_hash: r.get(5)?,
                        cimd_expires_at: r.get(6)?,
                        created_at: r.get(7)?,
                        updated_at: r.get(8)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn upsert_oauth_client(&self, client: OAuthClientRecord) -> AppResult<()> {
        let uris_json = serde_json::to_string(&client.redirect_uris)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO oauth_clients
                     (client_id, client_name, source, redirect_uris_json,
                      token_endpoint_auth_method, client_secret_hash, cimd_expires_at,
                      created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(client_id) DO UPDATE SET
                       client_name = excluded.client_name,
                       source = excluded.source,
                       redirect_uris_json = excluded.redirect_uris_json,
                       token_endpoint_auth_method = excluded.token_endpoint_auth_method,
                       client_secret_hash = COALESCE(excluded.client_secret_hash, oauth_clients.client_secret_hash),
                       cimd_expires_at = excluded.cimd_expires_at,
                       updated_at = excluded.updated_at",
                    rusqlite::params![
                        client.client_id,
                        client.client_name,
                        client.source,
                        uris_json,
                        client.token_endpoint_auth_method,
                        client.client_secret_hash,
                        client.cimd_expires_at,
                        client.created_at,
                        client.updated_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_oauth_client(&self, client_id: &str) -> AppResult<bool> {
        let client_id = client_id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute(
                    "DELETE FROM oauth_clients WHERE client_id = ?1",
                    [client_id],
                )?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    // ---- OAuth Auth Codes ----

    pub async fn insert_auth_code(&self, code: OAuthAuthCodeRecord) -> AppResult<()> {
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO oauth_auth_codes
                     (code_hash, client_id, redirect_uri, code_challenge, scope, profile_id, resource, expires_at, used)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        code.code_hash,
                        code.client_id,
                        code.redirect_uri,
                        code.code_challenge,
                        code.scope,
                        code.profile_id,
                        code.resource,
                        code.expires_at,
                        i64::from(code.used)
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    /// Atomically consumes a single-use auth code if it exists, is unused, and has not expired.
    pub async fn consume_auth_code(
        &self,
        code_hash: &str,
    ) -> AppResult<Option<OAuthAuthCodeRecord>> {
        let code_hash = code_hash.to_string();
        let now = Utc::now();
        self.conn()
            .call(move |c| {
                let tx = c.transaction()?;
                let mut stmt = tx.prepare(
                    "SELECT code_hash, client_id, redirect_uri, code_challenge, scope, profile_id, resource, expires_at, used
                     FROM oauth_auth_codes WHERE code_hash = ?1",
                )?;
                let mut rows = stmt.query([&code_hash])?;
                let record = if let Some(r) = rows.next()? {
                    Some(OAuthAuthCodeRecord {
                        code_hash: r.get(0)?,
                        client_id: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        code_challenge: r.get(3)?,
                        scope: r.get(4)?,
                        profile_id: r.get(5)?,
                        resource: r.get(6)?,
                        expires_at: r.get(7)?,
                        used: r.get::<_, i64>(8)? != 0,
                    })
                } else {
                    None
                };
                drop(rows);
                drop(stmt);

                let Some(rec) = record else {
                    tx.commit()?;
                    return Ok(None);
                };

                if rec.used {
                    tx.commit()?;
                    return Ok(None);
                }

                let expired = DateTime::parse_from_rfc3339(&rec.expires_at)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(true);
                if expired {
                    tx.execute("DELETE FROM oauth_auth_codes WHERE code_hash = ?1", [&code_hash])?;
                    tx.commit()?;
                    return Ok(None);
                }

                tx.execute(
                    "UPDATE oauth_auth_codes SET used = 1 WHERE code_hash = ?1",
                    [&code_hash],
                )?;
                tx.commit()?;
                Ok(Some(rec))
            })
            .await
            .map_err(db_err)
    }

    // ---- OAuth Tokens & Refresh Rotation ----

    pub async fn insert_token(&self, token: OAuthTokenRecord) -> AppResult<()> {
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO oauth_tokens
                     (id, family_id, client_id, client_name, profile_id, scope,
                      access_token_hash, refresh_token_hash, access_expires_at,
                      refresh_expires_at, revoked, created_at, last_used_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        token.id,
                        token.family_id,
                        token.client_id,
                        token.client_name,
                        token.profile_id,
                        token.scope,
                        token.access_token_hash,
                        token.refresh_token_hash,
                        token.access_expires_at,
                        token.refresh_expires_at,
                        i64::from(token.revoked),
                        token.created_at,
                        token.last_used_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn find_active_token_by_access_hash(
        &self,
        access_hash: &str,
    ) -> AppResult<Option<OAuthTokenRecord>> {
        let access_hash = access_hash.to_string();
        let now = Utc::now();
        self.conn()
            .call(move |c| {
                let mut stmt = c.prepare(
                    "SELECT id, family_id, client_id, client_name, profile_id, scope,
                            access_token_hash, refresh_token_hash, access_expires_at,
                            refresh_expires_at, revoked, created_at, last_used_at
                     FROM oauth_tokens WHERE access_token_hash = ?1",
                )?;
                let mut rows = stmt.query([&access_hash])?;
                let Some(r) = rows.next()? else {
                    return Ok(None);
                };
                let rec = OAuthTokenRecord {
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
                };
                if rec.revoked {
                    return Ok(None);
                }
                let expired = DateTime::parse_from_rfc3339(&rec.access_expires_at)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(true);
                if expired {
                    return Ok(None);
                }
                Ok(Some(rec))
            })
            .await
            .map_err(db_err)
    }

    pub async fn touch_token_used(&self, id: &str) -> AppResult<()> {
        let id = id.to_string();
        let now = Utc::now().to_rfc3339();
        self.conn()
            .call(move |c| {
                c.execute(
                    "UPDATE oauth_tokens SET last_used_at = ?1 WHERE id = ?2",
                    rusqlite::params![now, id],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    /// Rotates a refresh token atomically.
    /// If the presented refresh token was already revoked (replay!), immediately revokes
    /// the entire `family_id` and returns `Ok(None)`.
    pub async fn rotate_refresh_token(
        &self,
        old_refresh_hash: &str,
        new_token: OAuthTokenRecord,
    ) -> AppResult<Option<OAuthTokenRecord>> {
        let old_refresh_hash = old_refresh_hash.to_string();
        let now = Utc::now();
        self.conn()
            .call(move |c| {
                let tx = c.transaction()?;
                let mut stmt = tx.prepare(
                    "SELECT id, family_id, client_id, refresh_expires_at, revoked
                     FROM oauth_tokens WHERE refresh_token_hash = ?1",
                )?;
                let mut rows = stmt.query([&old_refresh_hash])?;
                let found: Option<(String, String, String, String, bool)> =
                    if let Some(r) = rows.next()? {
                        Some((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get::<_, i64>(4)? != 0,
                        ))
                    } else {
                        None
                    };
                drop(rows);
                drop(stmt);

                let Some((old_id, family_id, expected_client_id, exp_str, already_revoked)) = found
                else {
                    tx.commit()?;
                    return Ok(None);
                };

                if already_revoked {
                    // Refresh token replay detected: revoke the entire token family.
                    tx.execute(
                        "UPDATE oauth_tokens SET revoked = 1 WHERE family_id = ?1",
                        [&family_id],
                    )?;
                    tx.commit()?;
                    return Ok(None);
                }

                if expected_client_id != new_token.client_id {
                    tx.commit()?;
                    return Ok(None);
                }

                let expired = DateTime::parse_from_rfc3339(&exp_str)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(true);
                if expired {
                    tx.execute(
                        "UPDATE oauth_tokens SET revoked = 1 WHERE id = ?1",
                        [&old_id],
                    )?;
                    tx.commit()?;
                    return Ok(None);
                }

                // Mark old token revoked (spent) and insert rotated successor in same family.
                tx.execute(
                    "UPDATE oauth_tokens SET revoked = 1 WHERE id = ?1",
                    [&old_id],
                )?;
                tx.execute(
                    "INSERT INTO oauth_tokens
                     (id, family_id, client_id, client_name, profile_id, scope,
                      access_token_hash, refresh_token_hash, access_expires_at,
                      refresh_expires_at, revoked, created_at, last_used_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    rusqlite::params![
                        new_token.id,
                        family_id,
                        new_token.client_id,
                        new_token.client_name,
                        new_token.profile_id,
                        new_token.scope,
                        new_token.access_token_hash,
                        new_token.refresh_token_hash,
                        new_token.access_expires_at,
                        new_token.refresh_expires_at,
                        0i64,
                        new_token.created_at,
                        new_token.last_used_at
                    ],
                )?;
                tx.commit()?;
                Ok(Some(OAuthTokenRecord {
                    family_id,
                    ..new_token
                }))
            })
            .await
            .map_err(db_err)
    }

    pub async fn list_active_tokens(&self) -> AppResult<Vec<OAuthTokenRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, family_id, client_id, client_name, profile_id, scope,
                            access_token_hash, refresh_token_hash, access_expires_at,
                            refresh_expires_at, revoked, created_at, last_used_at
                     FROM oauth_tokens WHERE revoked = 0 ORDER BY created_at DESC",
                )?;
                let rows = stmt.query_map([], |r| {
                    Ok(OAuthTokenRecord {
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
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn revoke_token(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute("UPDATE oauth_tokens SET revoked = 1 WHERE id = ?1", [id])?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    pub async fn revoke_all_tokens(&self) -> AppResult<usize> {
        self.conn()
            .call(|c| {
                let n = c.execute("UPDATE oauth_tokens SET revoked = 1 WHERE revoked = 0", [])?;
                Ok(n)
            })
            .await
            .map_err(db_err)
    }

    // ---- Spokes ----

    pub async fn list_spokes(&self) -> AppResult<Vec<SpokeRecord>> {
        self.conn()
            .call(|c| {
                let mut stmt = c.prepare(
                    "SELECT id, name, kind, enabled, config_json, updated_at FROM spokes ORDER BY id ASC",
                )?;
                let rows = stmt.query_map([], |r| {
                    let raw: String = r.get(4)?;
                    let config_json = serde_json::from_str(&raw).unwrap_or(Value::Object(Default::default()));
                    Ok(SpokeRecord {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        kind: r.get(2)?,
                        enabled: r.get::<_, i64>(3)? != 0,
                        config_json,
                        updated_at: r.get(5)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }

    pub async fn upsert_spoke(&self, spoke: SpokeRecord) -> AppResult<()> {
        let config_raw = serde_json::to_string(&spoke.config_json)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        self.conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO spokes (id, name, kind, enabled, config_json, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(id) DO UPDATE SET
                       name = excluded.name,
                       kind = excluded.kind,
                       enabled = excluded.enabled,
                       config_json = excluded.config_json,
                       updated_at = excluded.updated_at",
                    rusqlite::params![
                        spoke.id,
                        spoke.name,
                        spoke.kind,
                        i64::from(spoke.enabled),
                        config_raw,
                        spoke.updated_at
                    ],
                )?;
                Ok(())
            })
            .await
            .map_err(db_err)
    }

    pub async fn delete_spoke(&self, id: &str) -> AppResult<bool> {
        let id = id.to_string();
        self.conn()
            .call(move |c| {
                let n = c.execute(
                    "DELETE FROM spokes WHERE id = ?1 AND kind != 'builtin'",
                    [id],
                )?;
                Ok(n > 0)
            })
            .await
            .map_err(db_err)
    }

    // ---- Audit Logs ----

    pub async fn insert_audit_log(&self, entry: NewAuditLog) -> AppResult<AuditEvent> {
        let timestamp = Utc::now().to_rfc3339();
        let ts_clone = timestamp.clone();
        let cid = entry.client_id.clone();
        let pid = entry.profile_id.clone();
        let sp = entry.spoke.clone();
        let tl = entry.tool.clone();
        let st = entry.status.clone();
        let dt = entry.detail.clone();
        let latency_ms = entry.latency_ms;

        let id = self
            .conn()
            .call(move |c| {
                c.execute(
                    "INSERT INTO audit_logs (timestamp, client_id, profile_id, spoke, tool, status, latency_ms, detail)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    rusqlite::params![ts_clone, cid, pid, sp, tl, st, latency_ms, dt],
                )?;
                Ok(c.last_insert_rowid())
            })
            .await
            .map_err(db_err)?;

        Ok(AuditEvent {
            id,
            timestamp,
            client_id: entry.client_id,
            profile_id: entry.profile_id,
            spoke: entry.spoke,
            tool: entry.tool,
            status: entry.status,
            latency_ms,
            detail: entry.detail,
        })
    }

    pub async fn list_audit_logs(
        &self,
        limit: i64,
        offset: i64,
        spoke_filter: Option<String>,
        status_filter: Option<String>,
    ) -> AppResult<Vec<AuditEvent>> {
        self.conn()
            .call(move |c| {
                let mut sql = String::from(
                    "SELECT id, timestamp, client_id, profile_id, spoke, tool, status, latency_ms, detail
                     FROM audit_logs WHERE 1=1",
                );
                let mut params: Vec<rusqlite::types::Value> = Vec::new();
                if let Some(sp) = spoke_filter {
                    sql.push_str(" AND spoke = ?");
                    params.push(sp.into());
                }
                if let Some(st) = status_filter {
                    sql.push_str(" AND status = ?");
                    params.push(st.into());
                }
                sql.push_str(" ORDER BY id DESC LIMIT ? OFFSET ?");
                params.push(limit.into());
                params.push(offset.into());

                let mut stmt = c.prepare(&sql)?;
                let rows = stmt.query_map(rusqlite::params_from_iter(params), |r| {
                    Ok(AuditEvent {
                        id: r.get(0)?,
                        timestamp: r.get(1)?,
                        client_id: r.get(2)?,
                        profile_id: r.get(3)?,
                        spoke: r.get(4)?,
                        tool: r.get(5)?,
                        status: r.get(6)?,
                        latency_ms: r.get(7)?,
                        detail: r.get(8)?,
                    })
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .await
            .map_err(db_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[tokio::test]
    async fn seeds_default_profiles_and_spokes_idempotently() {
        let db = Database::open_in_memory().await.unwrap();
        let profiles = db.list_profiles().await.unwrap();
        assert_eq!(profiles.len(), 3);
        assert!(profiles.iter().any(|p| p.id == "read_only_vault"));
        assert!(profiles.iter().any(|p| p.id == "coding_workspace"));
        assert!(profiles.iter().any(|p| p.id == "full_pc_3d"));

        let spokes = db.list_spokes().await.unwrap();
        assert_eq!(spokes.len(), 4);
        let blender = spokes.iter().find(|s| s.id == "blender").unwrap();
        assert!(!blender.enabled);
    }

    #[tokio::test]
    async fn persists_dcr_client_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("rigport.db");
        let now = Utc::now().to_rfc3339();

        {
            let db = Database::open(&db_path).await.unwrap();
            db.upsert_oauth_client(OAuthClientRecord {
                client_id: "dcr_client_1".into(),
                client_name: "ChatGPT".into(),
                source: "dcr".into(),
                redirect_uris: vec!["https://chatgpt.com/connector_platform_oauth_redirect".into()],
                token_endpoint_auth_method: "none".into(),
                client_secret_hash: None,
                cimd_expires_at: None,
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .unwrap();
        }

        let db2 = Database::open(&db_path).await.unwrap();
        let loaded = db2.get_oauth_client("dcr_client_1").await.unwrap().unwrap();
        assert_eq!(loaded.client_name, "ChatGPT");
        assert_eq!(loaded.source, "dcr");
    }

    #[tokio::test]
    async fn refresh_token_rotation_and_replay_revokes_family() {
        let db = Database::open_in_memory().await.unwrap();
        let now = Utc::now();
        let t1 = OAuthTokenRecord {
            id: "tok1".into(),
            family_id: "fam1".into(),
            client_id: "c1".into(),
            client_name: "Claude".into(),
            profile_id: "read_only_vault".into(),
            scope: "mcp:read".into(),
            access_token_hash: "acc_1".into(),
            refresh_token_hash: "ref_1".into(),
            access_expires_at: (now + Duration::minutes(30)).to_rfc3339(),
            refresh_expires_at: (now + Duration::days(30)).to_rfc3339(),
            revoked: false,
            created_at: now.to_rfc3339(),
            last_used_at: None,
        };
        db.insert_token(t1).await.unwrap();

        let t2 = OAuthTokenRecord {
            id: "tok2".into(),
            family_id: "ignored".into(),
            client_id: "c1".into(),
            client_name: "Claude".into(),
            profile_id: "read_only_vault".into(),
            scope: "mcp:read".into(),
            access_token_hash: "acc_2".into(),
            refresh_token_hash: "ref_2".into(),
            access_expires_at: (now + Duration::minutes(30)).to_rfc3339(),
            refresh_expires_at: (now + Duration::days(30)).to_rfc3339(),
            revoked: false,
            created_at: now.to_rfc3339(),
            last_used_at: None,
        };
        let rotated = db.rotate_refresh_token("ref_1", t2).await.unwrap().unwrap();
        assert_eq!(rotated.family_id, "fam1");
        assert!(
            db.find_active_token_by_access_hash("acc_2")
                .await
                .unwrap()
                .is_some()
        );

        // Replaying ref_1 MUST fail AND revoke acc_2 / fam1!
        let t3 = OAuthTokenRecord {
            id: "tok3".into(),
            family_id: "ignored".into(),
            client_id: "c1".into(),
            client_name: "Claude".into(),
            profile_id: "read_only_vault".into(),
            scope: "mcp:read".into(),
            access_token_hash: "acc_3".into(),
            refresh_token_hash: "ref_3".into(),
            access_expires_at: (now + Duration::minutes(30)).to_rfc3339(),
            refresh_expires_at: (now + Duration::days(30)).to_rfc3339(),
            revoked: false,
            created_at: now.to_rfc3339(),
            last_used_at: None,
        };
        let replay = db.rotate_refresh_token("ref_1", t3).await.unwrap();
        assert!(replay.is_none());
        assert!(
            db.find_active_token_by_access_hash("acc_2")
                .await
                .unwrap()
                .is_none()
        );
    }
}
