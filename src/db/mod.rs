pub mod repo;

use std::path::Path;

use chrono::Utc;
use tokio_rusqlite::Connection;

use crate::error::{AppError, AppResult};
use crate::platform::permissions::{ensure_private_dir, ensure_private_file};

const MIGRATIONS_SQL: &str = include_str!("migrations.sql");

/// Async SQLite database handle backed by `tokio-rusqlite`.
#[derive(Clone)]
pub struct Database {
    conn: Connection,
}

impl Database {
    /// Opens (or creates) a SQLite database at `path`, enables WAL mode, runs migrations,
    /// and seeds default profiles and spokes idempotently.
    pub async fn open(path: &Path) -> AppResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_private_dir(parent)?;
        }
        let conn = Connection::open(path)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let db = Self { conn };
        db.init(true).await?;
        ensure_private_file(path)?;
        Ok(db)
    }

    /// Opens an in-memory SQLite database for tests.
    pub async fn open_in_memory() -> AppResult<Self> {
        let conn = Connection::open_in_memory()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        let db = Self { conn };
        db.init(false).await?;
        Ok(db)
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    async fn init(&self, enable_wal: bool) -> AppResult<()> {
        let now = Utc::now().to_rfc3339();
        self.conn
            .call(move |c| {
                if enable_wal {
                    c.pragma_update(None, "journal_mode", "WAL")?;
                }
                c.pragma_update(None, "foreign_keys", "ON")?;
                c.pragma_update(None, "busy_timeout", 5000)?;
                c.execute_batch(MIGRATIONS_SQL)?;
                seed_defaults(c, &now)?;
                Ok::<(), rusqlite::Error>(())
            })
            .await
            .map_err(|e| AppError::Database(e.to_string()))
    }
}

fn seed_defaults(c: &rusqlite::Connection, now: &str) -> rusqlite::Result<()> {
    // Seed default permission profiles idempotently.
    let profiles = [
        (
            "read_only_vault",
            "Read-Only Vault",
            "Read-only access to allowed folders and system info",
            r#"["fs","sys"]"#,
            r#"["fs_list_roots","fs_list","fs_read","fs_search","fs_diff","sys_info"]"#,
            r#"["*"]"#,
            0i64,
            0i64,
        ),
        (
            "coding_workspace",
            "Coding Workspace",
            "Read/write files and scoped dev command execution",
            r#"["fs","dev","sys"]"#,
            r#"["*"]"#,
            r#"["*"]"#,
            1i64,
            0i64,
        ),
        (
            "full_pc_3d",
            "Full PC + 3D Studio",
            "Full access to all enabled spokes including Blender and external MCPs",
            r#"["*"]"#,
            r#"["*"]"#,
            r#"["*"]"#,
            1i64,
            0i64,
        ),
    ];

    for (id, name, desc, spokes, tools, roots, allow_write, allow_unsafe) in profiles {
        c.execute(
            "INSERT OR IGNORE INTO permission_profiles
             (id, name, description, allowed_spokes_json, allowed_tools_json, allowed_root_ids_json, allow_write, allow_unsafe_dev_flags, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            rusqlite::params![id, name, desc, spokes, tools, roots, allow_write, allow_unsafe, now],
        )?;
    }

    // Seed built-in spokes and Blender preset idempotently.
    let spokes = [
        ("fs", "Filesystem Sandbox", "builtin", 1i64, "{}"),
        ("dev", "Scoped Dev Runner", "builtin", 0i64, "{}"),
        ("sys", "System & Clipboard", "builtin", 1i64, "{}"),
        (
            "blender",
            "Blender 3D MCP",
            "external_stdio",
            0i64,
            r#"{"command":"uvx","args":["blender-mcp"],"env":{}}"#,
        ),
    ];

    for (id, name, kind, enabled, config_json) in spokes {
        c.execute(
            "INSERT OR IGNORE INTO spokes (id, name, kind, enabled, config_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![id, name, kind, enabled, config_json, now],
        )?;
    }

    Ok(())
}
