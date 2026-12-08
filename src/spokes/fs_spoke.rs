use std::path::Path;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use ignore::WalkBuilder;
use serde_json::{Map, Value, json};
use similar::TextDiff;

use crate::error::{AppError, AppResult};
use crate::platform::denylist;
use crate::security::sandbox::{SandboxPool, sanitize_relative_path};
use crate::spokes::{
    BoxFuture, ExecutionContext, Spoke, SpokeToolSpec, ToolSafetyHints, schema_from_value,
};

const MAX_SEARCH_HITS: usize = 100;

/// Built-in Filesystem Spoke (`fs_*`) backed by `SandboxPool` (`cap-std`).
pub struct FsSpoke {
    sandbox: SandboxPool,
}

impl FsSpoke {
    pub fn new(sandbox: SandboxPool) -> Self {
        Self { sandbox }
    }

    fn req_str<'a>(args: &'a Map<String, Value>, key: &str) -> AppResult<&'a str> {
        args.get(key).and_then(|v| v.as_str()).ok_or_else(|| {
            AppError::BadRequest(format!("missing required string argument '{key}'"))
        })
    }

    fn opt_str<'a>(args: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
        args.get(key).and_then(|v| v.as_str())
    }

    fn opt_usize(args: &Map<String, Value>, key: &str) -> Option<usize> {
        args.get(key)
            .and_then(|v| v.as_u64())
            .and_then(|n| usize::try_from(n).ok())
    }
}

impl Spoke for FsSpoke {
    fn id(&self) -> &str {
        "fs"
    }

    fn list_tools(&self) -> Vec<SpokeToolSpec> {
        vec![
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_list_roots".into(),
                description: "Lists enabled allowed folders and their effective read/write status."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                })),
                hints: ToolSafetyHints {
                    title: "List Allowed Folders".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_list".into(),
                description: "Lists files and subdirectories inside an allowed folder, hiding denylisted items."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative directory path (default '.')." }
                    },
                    "required": ["root"]
                })),
                hints: ToolSafetyHints {
                    title: "List Directory Contents".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_read".into(),
                description: "Reads a UTF-8 file inside an allowed root (capped at 1 MiB, optional line pagination)."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative file path." },
                        "start_line": { "type": "integer", "minimum": 1 },
                        "limit_lines": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["root", "path"]
                })),
                hints: ToolSafetyHints {
                    title: "Read File".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_search".into(),
                description: "Searches files and text inside an allowed root using gitignore rules (max 100 hits)."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "query": { "type": "string", "description": "Case-insensitive text substring to search inside files." },
                        "filename": { "type": "string", "description": "Case-insensitive filename substring filter." }
                    },
                    "required": ["root"]
                })),
                hints: ToolSafetyHints {
                    title: "Search Files & Code".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_diff".into(),
                description: "Computes a unified diff preview between the current file on disk and proposed content without modifying disk."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative file path." },
                        "proposed_content": { "type": "string", "description": "Proposed new file contents." }
                    },
                    "required": ["root", "path", "proposed_content"]
                })),
                hints: ToolSafetyHints {
                    title: "Preview Unified Diff".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_write".into(),
                description: "Atomically writes or creates a file inside a writable allowed root (requires allow_write)."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative file path." },
                        "content": { "type": "string", "description": "UTF-8 file content to write." }
                    },
                    "required": ["root", "path", "content"]
                })),
                hints: ToolSafetyHints {
                    title: "Write or Create File".into(),
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_patch".into(),
                description: "Applies one or more surgical search-and-replace edits to an existing file atomically and returns a unified diff (requires allow_write)."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative file path." },
                        "target": { "type": "string", "description": "Exact existing text to replace (for a single edit)." },
                        "replacement": { "type": "string", "description": "Replacement text (for a single edit)." },
                        "replace_all": { "type": "boolean", "description": "Replace all occurrences instead of requiring a unique match (default false)." },
                        "edits": {
                            "type": "array",
                            "description": "Optional list of sequential {target, replacement, replace_all} edits applied atomically.",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "target": { "type": "string" },
                                    "replacement": { "type": "string" },
                                    "replace_all": { "type": "boolean" }
                                },
                                "required": ["target", "replacement"]
                            }
                        }
                    },
                    "required": ["root", "path"]
                })),
                hints: ToolSafetyHints {
                    title: "Patch File".into(),
                    read_only_hint: false,
                    destructive_hint: true,
                    idempotent_hint: false,
                    open_world_hint: false,
                },
            },
            SpokeToolSpec {
                spoke_id: "fs".into(),
                name: "fs_read_image".into(),
                description: "Reads an image file (PNG/JPG/WebP/GIF, max 8MB) from an allowed folder and returns it inline in chat. Use this by default when the user asks to see an image; if the user specifically asks for a link or a full-res/desktop preview, run scripts/preview.ps1 instead."
                    .into(),
                input_schema: schema_from_value(json!({
                    "type": "object",
                    "properties": {
                        "root": { "type": "string", "description": "Allowed root ID or alias." },
                        "path": { "type": "string", "description": "Relative image file path inside root." }
                    },
                    "required": ["root", "path"]
                })),
                hints: ToolSafetyHints {
                    title: "Read Image Inline".into(),
                    read_only_hint: true,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
        ]
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        args: Map<String, Value>,
        ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, AppResult<Value>> {
        Box::pin(async move {
            let filter = Some(ctx.profile.allowed_root_ids.as_slice());

            match tool_name {
                "fs_list_roots" => {
                    let roots = self.sandbox.list_roots(filter).await;
                    let items: Vec<Value> = roots
                        .into_iter()
                        .map(|r| {
                            json!({
                                "id": r.id,
                                "alias": r.alias,
                                "read_only": r.read_only,
                                "effective_writable": !r.read_only && ctx.profile.allow_write
                            })
                        })
                        .collect();
                    Ok(json!({ "roots": items }))
                }
                "fs_list" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::opt_str(&args, "path").unwrap_or(".");
                    let entries = self.sandbox.list_dir(root, path, filter).await?;
                    Ok(json!({ "root": root, "path": path, "entries": entries }))
                }
                "fs_read" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::req_str(&args, "path")?;
                    let start = Self::opt_usize(&args, "start_line");
                    let limit = Self::opt_usize(&args, "limit_lines");
                    let res = self
                        .sandbox
                        .read_file_paginated(root, path, start, limit, filter)
                        .await?;
                    Ok(serde_json::to_value(res).map_err(|e| AppError::Internal(e.to_string()))?)
                }
                "fs_read_image" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::req_str(&args, "path")?;
                    let rel = sanitize_relative_path(path, false)?;
                    if let Some(reason) = denylist::is_denied_relative_path(&rel) {
                        return Err(AppError::Forbidden(format!("path blocked: {reason}")));
                    }
                    let canon = self.sandbox.root_canonical_path(root, filter).await?;
                    let full = canon.join(&rel);
                    let ext = full
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|s| s.to_lowercase())
                        .unwrap_or_default();
                    let mime_type = match ext.as_str() {
                        "png" => "image/png",
                        "jpg" | "jpeg" => "image/jpeg",
                        "webp" => "image/webp",
                        "gif" => "image/gif",
                        _ => {
                            return Err(AppError::BadRequest(format!(
                                "unsupported image extension '.{ext}' (allowed: png, jpg, jpeg, webp, gif)"
                            )));
                        }
                    };
                    let bytes = tokio::fs::read(&full).await.map_err(|e| {
                        AppError::BadRequest(format!("failed to read image '{}': {e}", path))
                    })?;
                    const MAX_RAW_IMAGE_BYTES: usize = 25 * 1024 * 1024;
                    if bytes.len() > MAX_RAW_IMAGE_BYTES {
                        return Err(AppError::BadRequest(format!(
                            "image exceeds 25MB limit ({} bytes); use scripts/preview.ps1 for a link instead",
                            bytes.len()
                        )));
                    }
                    // Gemini web chat drops large base64 MCP ImageContent payloads (> ~500KB).
                    // On Windows, auto-downscale large images to <=1024px JPEG using built-in .NET System.Drawing (zero Rust crates).
                    const INLINE_RESIZE_THRESHOLD: usize = 400 * 1024;
                    let (final_data, final_mime) = if cfg!(windows)
                        && bytes.len() > INLINE_RESIZE_THRESHOLD
                    {
                        let ps_script = r#"
param([string]$p)
Add-Type -AssemblyName System.Drawing
$img = [System.Drawing.Image]::FromFile($p)
try {
    $max = 1024
    $scale = [Math]::Min(1.0, $max / [Math]::Max($img.Width, $img.Height))
    $w = [int]([Math]::Max(1, [Math]::Round($img.Width * $scale)))
    $h = [int]([Math]::Max(1, [Math]::Round($img.Height * $scale)))
    $bmp = New-Object System.Drawing.Bitmap($w, $h)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.DrawImage($img, 0, 0, $w, $h)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $enc = [System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' } | Select-Object -First 1
    $ep = New-Object System.Drawing.Imaging.EncoderParameters(1)
    $ep.Param[0] = New-Object System.Drawing.Imaging.EncoderParameter([System.Drawing.Imaging.Encoder]::Quality, [long]80)
    $bmp.Save($ms, $enc, $ep)
    $bmp.Dispose()
    [Convert]::ToBase64String($ms.ToArray())
    $ms.Dispose()
} finally {
    $img.Dispose()
}
"#;
                        let out = tokio::process::Command::new("powershell")
                            .args(["-NoProfile", "-NonInteractive", "-Command", ps_script, "-p"])
                            .arg(&full)
                            .output()
                            .await;
                        match out {
                            Ok(o) if o.status.success() => {
                                let b64 = String::from_utf8_lossy(&o.stdout).trim().to_string();
                                if !b64.is_empty() {
                                    (b64, "image/jpeg")
                                } else {
                                    (BASE64.encode(&bytes), mime_type)
                                }
                            }
                            _ => (BASE64.encode(&bytes), mime_type),
                        }
                    } else {
                        (BASE64.encode(&bytes), mime_type)
                    };
                    Ok(json!({
                        "__rigport_image": {
                            "data": final_data,
                            "mime_type": final_mime
                        }
                    }))
                }
                "fs_search" => {
                    let root_key = Self::req_str(&args, "root")?;
                    let query = Self::opt_str(&args, "query").map(|s| s.to_lowercase());
                    let filename_pat = Self::opt_str(&args, "filename").map(|s| s.to_lowercase());
                    let canon = self.sandbox.root_canonical_path(root_key, filter).await?;

                    let hits = tokio::task::spawn_blocking(move || {
                        search_inside_root(&canon, query.as_deref(), filename_pat.as_deref())
                    })
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))??;

                    Ok(json!({
                        "root": root_key,
                        "hits": hits,
                        "capped": hits.len() >= MAX_SEARCH_HITS
                    }))
                }
                "fs_diff" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::req_str(&args, "path")?;
                    let proposed = Self::req_str(&args, "proposed_content")?;
                    let current = match self
                        .sandbox
                        .read_file_paginated(root, path, None, None, filter)
                        .await
                    {
                        Ok(r) => r.content,
                        Err(AppError::NotFound(_)) => String::new(),
                        Err(e) => return Err(e),
                    };
                    let diff = TextDiff::from_lines(current.as_str(), proposed)
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();
                    Ok(json!({ "path": path, "diff": diff }))
                }
                "fs_write" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::req_str(&args, "path")?;
                    let content = Self::req_str(&args, "content")?;
                    let bytes = self
                        .sandbox
                        .write_atomic(root, path, content, ctx.profile.allow_write, filter)
                        .await?;
                    Ok(json!({ "written_bytes": bytes, "path": path }))
                }
                "fs_patch" => {
                    let root = Self::req_str(&args, "root")?;
                    let path = Self::req_str(&args, "path")?;
                    if !ctx.profile.allow_write {
                        return Err(AppError::Forbidden(
                            "permission profile does not allow file writes".into(),
                        ));
                    }

                    let edits = parse_patch_edits(&args)?;
                    let current = self
                        .sandbox
                        .read_file_paginated(root, path, None, None, filter)
                        .await?
                        .content;

                    let (updated, replacements) = apply_patch_edits(&current, &edits)?;
                    let bytes = self
                        .sandbox
                        .write_atomic(root, path, &updated, ctx.profile.allow_write, filter)
                        .await?;
                    let diff = TextDiff::from_lines(current.as_str(), updated.as_str())
                        .unified_diff()
                        .context_radius(3)
                        .header(&format!("a/{path}"), &format!("b/{path}"))
                        .to_string();

                    Ok(json!({
                        "path": path,
                        "replacements": replacements,
                        "written_bytes": bytes,
                        "diff": diff,
                    }))
                }
                _ => Err(AppError::NotFound(format!("unknown fs tool '{tool_name}'"))),
            }
        })
    }
}

struct PatchEdit {
    target: String,
    replacement: String,
    replace_all: bool,
}

fn parse_patch_edits(args: &Map<String, Value>) -> AppResult<Vec<PatchEdit>> {
    if let Some(arr) = args.get("edits").and_then(|v| v.as_array()) {
        if arr.is_empty() {
            return Err(AppError::BadRequest("'edits' array cannot be empty".into()));
        }
        let mut out = Vec::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let target = item.get("target").and_then(|v| v.as_str()).ok_or_else(|| {
                AppError::BadRequest(format!("edits[{idx}] missing string 'target'"))
            })?;
            let replacement = item
                .get("replacement")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    AppError::BadRequest(format!("edits[{idx}] missing string 'replacement'"))
                })?;
            let replace_all = item
                .get("replace_all")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            out.push(PatchEdit {
                target: target.to_string(),
                replacement: replacement.to_string(),
                replace_all,
            });
        }
        return Ok(out);
    }

    let target = args.get("target").and_then(|v| v.as_str()).ok_or_else(|| {
        AppError::BadRequest("provide either 'edits' array or 'target' + 'replacement'".into())
    })?;
    let replacement = args
        .get("replacement")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("missing required string 'replacement'".into()))?;
    let replace_all = args
        .get("replace_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(vec![PatchEdit {
        target: target.to_string(),
        replacement: replacement.to_string(),
        replace_all,
    }])
}

fn apply_patch_edits(original: &str, edits: &[PatchEdit]) -> AppResult<(String, usize)> {
    let mut current = original.to_string();
    let mut total_replacements = 0usize;

    for (idx, edit) in edits.iter().enumerate() {
        if edit.target.is_empty() {
            return Err(AppError::BadRequest(format!(
                "edit[{idx}] target cannot be empty"
            )));
        }
        let count = current.matches(&edit.target).count();
        if count == 0 {
            return Err(AppError::BadRequest(format!(
                "edit[{idx}] target text not found in file"
            )));
        }
        if count > 1 && !edit.replace_all {
            return Err(AppError::Conflict(format!(
                "edit[{idx}] matched {count} occurrences; include more surrounding context or set replace_all=true"
            )));
        }
        if edit.replace_all {
            current = current.replace(&edit.target, &edit.replacement);
            total_replacements += count;
        } else {
            current = current.replacen(&edit.target, &edit.replacement, 1);
            total_replacements += 1;
        }
    }

    Ok((current, total_replacements))
}

fn search_inside_root(
    canon_root: &Path,
    query_lower: Option<&str>,
    filename_lower: Option<&str>,
) -> AppResult<Vec<Value>> {
    let mut hits = Vec::new();
    let walker = WalkBuilder::new(canon_root)
        .follow_links(false)
        .hidden(false)
        .build();

    for entry in walker {
        if hits.len() >= MAX_SEARCH_HITS {
            break;
        }
        let Ok(dent) = entry else {
            continue;
        };
        if !dent.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let Ok(rel) = dent.path().strip_prefix(canon_root) else {
            continue;
        };
        if denylist::is_denied_relative_path(rel).is_some() {
            continue;
        }

        let rel_str = rel.to_string_lossy().into_owned();
        if let Some(pat) = filename_lower
            && !rel_str.to_lowercase().contains(pat)
        {
            continue;
        }

        if let Some(q) = query_lower {
            let Ok(meta) = dent.metadata() else {
                continue;
            };
            if meta.len() > 1024 * 1024 {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(dent.path()) else {
                continue;
            };
            for (idx, line) in text.lines().enumerate() {
                if line.to_lowercase().contains(q) {
                    hits.push(json!({
                        "path": rel_str,
                        "line": idx + 1,
                        "snippet": line.chars().take(200).collect::<String>()
                    }));
                    if hits.len() >= MAX_SEARCH_HITS {
                        break;
                    }
                }
            }
        } else {
            hits.push(json!({ "path": rel_str }));
        }
    }

    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::repo::PermissionProfile;
    use std::path::PathBuf;

    fn test_tempdir() -> tempfile::TempDir {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    }

    fn test_ctx(allow_write: bool) -> ExecutionContext {
        ExecutionContext {
            client_id: "c1".into(),
            profile: PermissionProfile {
                id: "p1".into(),
                name: "Test".into(),
                description: "".into(),
                allowed_spokes: vec!["fs".into()],
                allowed_tools: vec!["*".into()],
                allowed_root_ids: vec!["*".into()],
                allow_write,
                allow_unsafe_dev_flags: false,
                created_at: "".into(),
            },
        }
    }

    #[tokio::test]
    async fn fs_spoke_tools_end_to_end_and_denylist() {
        let dir = test_tempdir();
        let work = dir.path().join("proj");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::write(
            work.join("main.rs"),
            "fn main() {\n    println!(\"hi\");\n}\n",
        )
        .unwrap();
        std::fs::write(work.join(".env"), "API_KEY=secret").unwrap();

        let sandbox = SandboxPool::new(None);
        sandbox
            .upsert_root("r1".into(), "proj".into(), &work, false, true)
            .await
            .unwrap();
        let spoke = FsSpoke::new(sandbox);
        let ro_ctx = test_ctx(false);
        let rw_ctx = test_ctx(true);

        // List roots
        let roots = spoke
            .call_tool("fs_list_roots", Map::new(), &ro_ctx)
            .await
            .unwrap();
        assert_eq!(roots["roots"].as_array().unwrap().len(), 1);
        assert_eq!(roots["roots"][0]["effective_writable"], false);

        // List dir hides .env
        let mut list_args = Map::new();
        list_args.insert("root".into(), json!("proj"));
        let listed = spoke
            .call_tool("fs_list", list_args, &ro_ctx)
            .await
            .unwrap();
        let names: Vec<&str> = listed["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"main.rs"));
        assert!(!names.contains(&".env"));

        // Search skips .env and finds main.rs
        let mut search_args = Map::new();
        search_args.insert("root".into(), json!("proj"));
        search_args.insert("query".into(), json!("println"));
        let searched = spoke
            .call_tool("fs_search", search_args, &ro_ctx)
            .await
            .unwrap();
        assert_eq!(searched["hits"].as_array().unwrap().len(), 1);

        // Diff preview
        let mut diff_args = Map::new();
        diff_args.insert("root".into(), json!("proj"));
        diff_args.insert("path".into(), json!("main.rs"));
        diff_args.insert("proposed_content".into(), json!("fn main() {}\n"));
        let diff = spoke
            .call_tool("fs_diff", diff_args, &ro_ctx)
            .await
            .unwrap();
        assert!(diff["diff"].as_str().unwrap().contains("-    println!"));

        // Write rejected on read-only profile, succeeds on read-write profile
        let mut write_args = Map::new();
        write_args.insert("root".into(), json!("proj"));
        write_args.insert("path".into(), json!("notes.txt"));
        write_args.insert("content".into(), json!("hello"));
        assert!(matches!(
            spoke
                .call_tool("fs_write", write_args.clone(), &ro_ctx)
                .await,
            Err(AppError::Forbidden(_))
        ));
        let written = spoke
            .call_tool("fs_write", write_args, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(written["written_bytes"], 5);

        // Surgical fs_patch: unique match succeeds, ambiguous match fails, read-only profile fails
        let mut patch_args = Map::new();
        patch_args.insert("root".into(), json!("proj"));
        patch_args.insert("path".into(), json!("main.rs"));
        patch_args.insert("target".into(), json!("println!(\"hi\");"));
        patch_args.insert("replacement".into(), json!("println!(\"rigport\");"));
        assert!(matches!(
            spoke
                .call_tool("fs_patch", patch_args.clone(), &ro_ctx)
                .await,
            Err(AppError::Forbidden(_))
        ));
        let patched = spoke
            .call_tool("fs_patch", patch_args, &rw_ctx)
            .await
            .unwrap();
        assert_eq!(patched["replacements"], 1);
        assert!(
            patched["diff"]
                .as_str()
                .unwrap()
                .contains("+    println!(\"rigport\");")
        );

        // Ambiguous target without replace_all returns Conflict
        std::fs::write(work.join("dup.txt"), "foo\nfoo\n").unwrap();
        let mut ambig = Map::new();
        ambig.insert("root".into(), json!("proj"));
        ambig.insert("path".into(), json!("dup.txt"));
        ambig.insert("target".into(), json!("foo"));
        ambig.insert("replacement".into(), json!("bar"));
        assert!(matches!(
            spoke.call_tool("fs_patch", ambig, &rw_ctx).await,
            Err(AppError::Conflict(_))
        ));
    }
}
