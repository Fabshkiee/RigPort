use std::collections::HashMap;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cap_std::ambient_authority;
use cap_std::fs::Dir;
use serde::Serialize;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::platform::denylist;

pub const MAX_READ_BYTES: usize = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, Serialize)]
pub struct SandboxRootInfo {
    pub id: String,
    pub alias: String,
    pub canonical_path: PathBuf,
    pub read_only: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadResult {
    pub content: String,
    pub total_lines: usize,
    pub returned_lines: usize,
    pub start_line: usize,
    pub truncated: bool,
}

struct SandboxRoot {
    id: String,
    alias: String,
    canonical_path: PathBuf,
    read_only: bool,
    enabled: bool,
    dir: Dir,
}

/// Double-layer `cap-std` sandbox registry managing all user-approved folders.
#[derive(Clone)]
pub struct SandboxPool {
    roots: Arc<RwLock<HashMap<String, SandboxRoot>>>,
    rigport_data_dir: Option<PathBuf>,
}

impl SandboxPool {
    pub fn new(rigport_data_dir: Option<PathBuf>) -> Self {
        Self {
            roots: Arc::new(RwLock::new(HashMap::new())),
            rigport_data_dir,
        }
    }

    /// Validates, canonicalizes, and opens a `cap_std::fs::Dir` handle for an allowed root.
    pub async fn upsert_root(
        &self,
        id: String,
        alias: String,
        raw_path: &Path,
        read_only: bool,
        enabled: bool,
    ) -> AppResult<SandboxRootInfo> {
        self.upsert_root_with_override(id, alias, raw_path, read_only, enabled, false)
            .await
    }

    /// Same as `upsert_root`, with optional `allow_override` for parent directories of `rigport_data_dir`.
    pub async fn upsert_root_with_override(
        &self,
        id: String,
        alias: String,
        raw_path: &Path,
        read_only: bool,
        enabled: bool,
        allow_override: bool,
    ) -> AppResult<SandboxRootInfo> {
        let canon = std::fs::canonicalize(raw_path).map_err(|e| {
            AppError::BadRequest(format!(
                "cannot canonicalize root '{}': {e}",
                raw_path.display()
            ))
        })?;

        if !canon.is_dir() {
            return Err(AppError::BadRequest(
                "allowed root must be a directory".into(),
            ));
        }

        if let Some(reason) = denylist::is_denied_root_with_override(
            &canon,
            self.rigport_data_dir.as_deref(),
            allow_override,
        ) {
            return Err(AppError::Forbidden(format!(
                "root '{}' is blocked by immutable denylist: {reason}",
                canon.display()
            )));
        }

        let dir = Dir::open_ambient_dir(&canon, ambient_authority()).map_err(|e| {
            AppError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to open sandbox dir '{}': {e}", canon.display()),
            ))
        })?;

        let info = SandboxRootInfo {
            id: id.clone(),
            alias: alias.clone(),
            canonical_path: canon.clone(),
            read_only,
            enabled,
        };

        let mut map = self.roots.write().await;
        map.insert(
            id.clone(),
            SandboxRoot {
                id,
                alias,
                canonical_path: canon,
                read_only,
                enabled,
                dir,
            },
        );
        Ok(info)
    }

    pub async fn remove_root(&self, id: &str) -> bool {
        let mut map = self.roots.write().await;
        map.remove(id).is_some()
    }

    pub async fn list_roots(&self, filter_ids: Option<&[String]>) -> Vec<SandboxRootInfo> {
        let map = self.roots.read().await;
        let mut out: Vec<SandboxRootInfo> = map
            .values()
            .filter(|r| r.enabled)
            .filter(|r| match filter_ids {
                None => true,
                Some(ids) => ids.iter().any(|x| x == "*" || x == &r.id),
            })
            .map(|r| SandboxRootInfo {
                id: r.id.clone(),
                alias: r.alias.clone(),
                canonical_path: r.canonical_path.clone(),
                read_only: r.read_only,
                enabled: r.enabled,
            })
            .collect();
        out.sort_by(|a, b| a.alias.cmp(&b.alias));
        out
    }

    /// Resolves a root by ID or alias, checking `enabled` and optional `filter_ids`.
    async fn resolve_root_by_key<F, R>(
        &self,
        root_key: &str,
        filter_ids: Option<&[String]>,
        f: F,
    ) -> AppResult<R>
    where
        F: FnOnce(&SandboxRoot) -> AppResult<R>,
    {
        let map = self.roots.read().await;
        let root = map
            .values()
            .find(|r| r.enabled && (r.id == root_key || r.alias == root_key))
            .ok_or_else(|| {
                AppError::NotFound(format!("allowed root '{root_key}' not found or disabled"))
            })?;

        if let Some(ids) = filter_ids
            && !ids.iter().any(|x| x == "*" || x == &root.id)
        {
            return Err(AppError::Forbidden(format!(
                "profile does not permit access to root '{}'",
                root.alias
            )));
        }

        f(root)
    }

    /// Returns the canonical path of an enabled root (used by `ignore::WalkBuilder` / `dev_exec` cwd).
    pub async fn root_canonical_path(
        &self,
        root_key: &str,
        filter_ids: Option<&[String]>,
    ) -> AppResult<PathBuf> {
        self.resolve_root_by_key(root_key, filter_ids, |r| Ok(r.canonical_path.clone()))
            .await
    }

    /// Lists directory entries inside `(root_key, rel_path)` filtering out denylisted items
    /// and symlinks pointing outside the root.
    pub async fn list_dir(
        &self,
        root_key: &str,
        rel_path: &str,
        filter_ids: Option<&[String]>,
    ) -> AppResult<Vec<DirEntryInfo>> {
        let clean = sanitize_relative_path(rel_path, true)?;
        self.resolve_root_by_key(root_key, filter_ids, |root| {
            let entries = if clean.as_os_str().is_empty() || clean == Path::new(".") {
                root.dir.entries()?
            } else {
                verify_not_symlink_escape(&root.canonical_path, &clean)?;
                root.dir.read_dir(&clean)?
            };

            let mut out = Vec::new();
            for item in entries {
                let entry = item?;
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = if clean == Path::new(".") || clean.as_os_str().is_empty() {
                    PathBuf::from(&name)
                } else {
                    clean.join(&name)
                };
                if denylist::is_denied_relative_path(&child_rel).is_some() {
                    continue;
                }
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(_) => continue,
                };
                out.push(DirEntryInfo {
                    name,
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                });
            }
            out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            Ok(out)
        })
        .await
    }

    /// Reads a UTF-8 file inside `(root_key, rel_path)` capped at 1 MiB, with optional line pagination.
    pub async fn read_file_paginated(
        &self,
        root_key: &str,
        rel_path: &str,
        start_line: Option<usize>,
        limit_lines: Option<usize>,
        filter_ids: Option<&[String]>,
    ) -> AppResult<ReadResult> {
        let clean = sanitize_relative_path(rel_path, false)?;
        self.resolve_root_by_key(root_key, filter_ids, |root| {
            verify_not_symlink_escape(&root.canonical_path, &clean)?;
            let mut file = root.dir.open(&clean).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => {
                    AppError::NotFound(format!("file '{}' not found", clean.display()))
                }
                std::io::ErrorKind::PermissionDenied => {
                    AppError::Forbidden(format!("permission denied for '{}'", clean.display()))
                }
                _ => AppError::Io(e),
            })?;

            let mut buf = Vec::new();
            let mut limited = (&mut file).take((MAX_READ_BYTES + 1) as u64);
            limited.read_to_end(&mut buf)?;
            let byte_truncated = buf.len() > MAX_READ_BYTES;
            if byte_truncated {
                buf.truncate(MAX_READ_BYTES);
            }

            let text = String::from_utf8(buf)
                .map_err(|_| AppError::BadRequest("file is not valid UTF-8 text".to_string()))?;

            let all_lines: Vec<&str> = text.lines().collect();
            let total_lines = all_lines.len();
            let start = start_line.unwrap_or(1).max(1);
            let start_idx = start.saturating_sub(1).min(total_lines);
            let limit = limit_lines.unwrap_or(total_lines.saturating_sub(start_idx));
            let end_idx = start_idx.saturating_add(limit).min(total_lines);

            let selected = all_lines[start_idx..end_idx].join("\n");
            let truncated = byte_truncated || end_idx < total_lines;

            Ok(ReadResult {
                content: selected,
                total_lines,
                returned_lines: end_idx.saturating_sub(start_idx),
                start_line: start,
                truncated,
            })
        })
        .await
    }

    /// Atomically writes `content` to `(root_key, rel_path)` via temp-file rename inside the same `Dir`.
    pub async fn write_atomic(
        &self,
        root_key: &str,
        rel_path: &str,
        content: &str,
        profile_allow_write: bool,
        filter_ids: Option<&[String]>,
    ) -> AppResult<usize> {
        if !profile_allow_write {
            return Err(AppError::Forbidden(
                "permission profile does not allow file writes".into(),
            ));
        }

        let clean = sanitize_relative_path(rel_path, false)?;
        self.resolve_root_by_key(root_key, filter_ids, |root| {
            if root.read_only {
                return Err(AppError::Forbidden(format!(
                    "root '{}' is configured as read-only",
                    root.alias
                )));
            }

            if let Some(parent) = clean.parent()
                && !parent.as_os_str().is_empty()
                && parent != Path::new(".")
            {
                root.dir.create_dir_all(parent)?;
                verify_not_symlink_escape(&root.canonical_path, parent)?;
            }

            if root.dir.exists(&clean) {
                verify_not_symlink_escape(&root.canonical_path, &clean)?;
            }

            let tmp_name = format!(".rigport-tmp-{}", Uuid::new_v4());
            let tmp_rel = match clean.parent() {
                Some(p) if !p.as_os_str().is_empty() && p != Path::new(".") => p.join(&tmp_name),
                _ => PathBuf::from(&tmp_name),
            };

            root.dir.write(&tmp_rel, content.as_bytes())?;
            if let Err(e) = root.dir.rename(&tmp_rel, &root.dir, &clean) {
                let _ = root.dir.remove_file(&tmp_rel);
                return Err(AppError::Io(e));
            }

            Ok(content.len())
        })
        .await
    }
}

/// Sanitizes a relative path inside a sandbox root.
/// - Rejects null bytes, absolute paths, Windows drive prefixes, and `..` traversal.
/// - Trims trailing `/` and `\` (RUSTSEC-2026-0482 mitigation).
/// - Rejects empty / `.` paths when `allow_root_dir == false`.
/// - Enforces immutable `denylist::is_denied_relative_path`.
pub fn sanitize_relative_path(raw: &str, allow_root_dir: bool) -> AppResult<PathBuf> {
    if raw.contains('\0') {
        return Err(AppError::Forbidden("null byte in path".into()));
    }

    // RUSTSEC-2026-0482: strip trailing slashes before passing to cap-std
    let trimmed = raw.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed == "." {
        if allow_root_dir {
            return Ok(PathBuf::from("."));
        }
        return Err(AppError::BadRequest(
            "relative file path cannot be empty or '.'".into(),
        ));
    }

    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(AppError::Forbidden("absolute paths are not allowed".into()));
    }

    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(AppError::Forbidden(
            "drive-prefixed paths are not allowed".into(),
        ));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::Forbidden(
                    "path traversal ('..') or root component is forbidden".into(),
                ));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        if allow_root_dir {
            return Ok(PathBuf::from("."));
        }
        return Err(AppError::BadRequest("empty sanitized path".into()));
    }

    if let Some(reason) = denylist::is_denied_relative_path(&clean) {
        return Err(AppError::Forbidden(format!(
            "path '{}' blocked: {reason}",
            clean.display()
        )));
    }

    Ok(clean)
}

/// Secondary defense-in-depth check ensuring a target path inside `canon_root`
/// does not resolve outside `canon_root` via symlink or hit a denylisted path.
fn verify_not_symlink_escape(canon_root: &Path, rel: &Path) -> AppResult<()> {
    let joined = canon_root.join(rel);
    if let Ok(resolved) = std::fs::canonicalize(&joined)
        && !resolved.starts_with(canon_root)
    {
        return Err(AppError::Forbidden(
            "symlink target escapes allowed root".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tempdir() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    #[tokio::test]
    async fn blocks_secret_files_and_trailing_slash_and_traversal() {
        let dir = test_tempdir();
        let work = dir.path().join("workspace");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(work.join(".env"), "SECRET=123").unwrap();
        std::fs::write(work.join("id_ed25519"), "PRIVATE").unwrap();
        std::fs::write(work.join("hello.txt"), "line1\nline2\nline3\n").unwrap();

        let pool = SandboxPool::new(None);
        pool.upsert_root("r1".into(), "work".into(), &work, false, true)
            .await
            .unwrap();

        // Blocked secrets
        assert!(matches!(
            pool.read_file_paginated("r1", ".env", None, None, None)
                .await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            pool.read_file_paginated("r1", "id_ed25519", None, None, None)
                .await,
            Err(AppError::Forbidden(_))
        ));
        // Traversal & trailing slash
        assert!(matches!(
            pool.read_file_paginated("r1", "../etc/passwd", None, None, None)
                .await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            sanitize_relative_path("hello.txt/", false),
            Ok(p) if p == Path::new("hello.txt")
        ));
        assert!(matches!(
            sanitize_relative_path("///", false),
            Err(AppError::BadRequest(_))
        ));

        // Valid read
        let res = pool
            .read_file_paginated("r1", "hello.txt", Some(2), Some(1), None)
            .await
            .unwrap();
        assert_eq!(res.content, "line2");
        assert!(res.truncated);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn blocks_symlink_escaping_root() {
        let dir = test_tempdir();
        let work = dir.path().join("workspace");
        let outside = dir.path().join("outside.txt");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(&outside, "top-secret").unwrap();
        std::os::unix::fs::symlink(&outside, work.join("escape.txt")).unwrap();

        let pool = SandboxPool::new(None);
        pool.upsert_root("r1".into(), "work".into(), &work, false, true)
            .await
            .unwrap();

        let err = pool
            .read_file_paginated("r1", "escape.txt", None, None, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)));
    }

    #[tokio::test]
    async fn atomic_write_respects_root_and_profile_flags() {
        let dir = test_tempdir();
        let work = dir.path().join("workspace");
        std::fs::create_dir_all(&work).unwrap();

        let pool = SandboxPool::new(None);
        pool.upsert_root("r1".into(), "work".into(), &work, true, true)
            .await
            .unwrap();

        // Root is read_only -> rejected even if profile allows write
        assert!(matches!(
            pool.write_atomic("r1", "sub/a.txt", "hi", true, None).await,
            Err(AppError::Forbidden(_))
        ));

        // Flip root to writable
        pool.upsert_root("r1".into(), "work".into(), &work, false, true)
            .await
            .unwrap();

        // Profile read-only -> rejected
        assert!(matches!(
            pool.write_atomic("r1", "sub/a.txt", "hi", false, None)
                .await,
            Err(AppError::Forbidden(_))
        ));

        // Both writable -> succeeds
        let bytes = pool
            .write_atomic("r1", "sub/a.txt", "hello world", true, None)
            .await
            .unwrap();
        assert_eq!(bytes, 11);
        assert_eq!(
            std::fs::read_to_string(work.join("sub/a.txt")).unwrap(),
            "hello world"
        );
    }
}
