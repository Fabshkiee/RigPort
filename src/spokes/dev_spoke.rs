use std::path::Path;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::process::Command;

use crate::db::Database;
use crate::error::{AppError, AppResult};
use crate::platform::{denylist, process_group};
use crate::security::sandbox::{SandboxPool, sanitize_relative_path};
use crate::spokes::{
    BoxFuture, ExecutionContext, Spoke, SpokeToolSpec, ToolSafetyHints, schema_from_value,
};

pub const ALLOWED_BINARIES: &[&str] = &[
    "git",
    "cargo",
    "rustc",
    "npm",
    "npx",
    "pnpm",
    "yarn",
    "node",
    "netlify",
    "pwsh",
    "powershell",
    "python",
    "python3",
    "pytest",
    "uv",
    "go",
    "make",
    "cmake",
    "rg",
    "fd",
    "ls",
    "cat",
    "head",
    "tail",
    "wc",
    "grep",
    "find",
];

const SAFE_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "RUSTUP_HOME",
    "CARGO_HOME",
    "SystemRoot",
];

const MAX_DEV_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 120;

/// Built-in Scoped Dev Runner Spoke (`dev_exec`).
pub struct DevSpoke {
    sandbox: SandboxPool,
    db: Option<Database>,
}

impl DevSpoke {
    pub fn new(sandbox: SandboxPool) -> Self {
        Self { sandbox, db: None }
    }

    pub fn with_db(sandbox: SandboxPool, db: Database) -> Self {
        Self {
            sandbox,
            db: Some(db),
        }
    }

    async fn load_extra_binaries(&self) -> Vec<String> {
        let Some(db) = &self.db else {
            return Vec::new();
        };
        let Ok(spokes) = db.list_spokes().await else {
            return Vec::new();
        };
        spokes
            .into_iter()
            .find(|s| s.id == "dev")
            .and_then(|s| {
                s.config_json
                    .get("extra_binaries")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
            })
            .unwrap_or_default()
    }
}

impl Spoke for DevSpoke {
    fn id(&self) -> &str {
        "dev"
    }

    fn list_tools(&self) -> Vec<SpokeToolSpec> {
        vec![SpokeToolSpec {
            spoke_id: "dev".into(),
            name: "dev_exec".into(),
            description: "Executes an allowlisted developer CLI binary without a shell inside a scoped allowed root."
                .into(),
            input_schema: schema_from_value(json!({
                "type": "object",
                "properties": {
                    "root": { "type": "string", "description": "Allowed root ID or alias for working directory." },
                    "subdir": { "type": "string", "description": "Optional relative subdirectory inside root." },
                    "program": { "type": "string", "description": "Allowlisted binary name (e.g. git, cargo, rg, python3)." },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Command arguments." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                },
                "required": ["root", "program"]
            })),
            hints: ToolSafetyHints {
                title: "Run Scoped Dev Command".into(),
                read_only_hint: false,
                destructive_hint: true,
                idempotent_hint: false,
                open_world_hint: true,
            },
        }]
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        args: Map<String, Value>,
        ctx: &'a ExecutionContext,
    ) -> BoxFuture<'a, AppResult<Value>> {
        Box::pin(async move {
            if tool_name != "dev_exec" {
                return Err(AppError::NotFound(format!(
                    "unknown dev tool '{tool_name}'"
                )));
            }

            let root_key = args
                .get("root")
                .and_then(|v| v.as_str())
                .ok_or_else(|| AppError::BadRequest("missing required 'root'".into()))?;
            let program = args
                .get("program")
                .and_then(|v| v.as_str())
                .ok_or_else(|| AppError::BadRequest("missing required 'program'".into()))?;
            let cmd_args: Vec<String> = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS);

            let extra_binaries = self.load_extra_binaries().await;
            validate_program_with_extra(program, &extra_binaries)?;
            let resolved_bin = which::which(program).map_err(|_| {
                AppError::NotFound(format!("allowlisted program '{program}' not found in PATH"))
            })?;

            let filter = Some(ctx.profile.allowed_root_ids.as_slice());
            let root_canon = self.sandbox.root_canonical_path(root_key, filter).await?;
            let cwd = if let Some(sub) = args.get("subdir").and_then(|v| v.as_str()) {
                let rel = sanitize_relative_path(sub, true)?;
                let joined = root_canon.join(&rel);
                let canon_sub = std::fs::canonicalize(&joined).map_err(|e| {
                    AppError::BadRequest(format!("invalid subdir '{}': {e}", rel.display()))
                })?;
                if !canon_sub.starts_with(&root_canon) {
                    return Err(AppError::Forbidden(
                        "subdir symlink escapes allowed root".into(),
                    ));
                }
                canon_sub
            } else {
                root_canon.clone()
            };

            validate_args(
                program,
                &cmd_args,
                &root_canon,
                ctx.profile.allow_unsafe_dev_flags,
            )?;

            let mut cmd = Command::new(resolved_bin);
            cmd.current_dir(&cwd).args(&cmd_args).env_clear();
            for var in SAFE_ENV_VARS {
                if let Ok(val) = std::env::var(var) {
                    cmd.env(var, val);
                }
            }

            let out = process_group::run_with_timeout(
                cmd,
                Duration::from_secs(timeout_secs),
                MAX_DEV_OUTPUT_BYTES,
            )
            .await?;

            Ok(json!({
                "exit_code": out.exit_code,
                "stdout": out.stdout,
                "stderr": out.stderr,
                "truncated": out.truncated,
            }))
        })
    }
}

pub fn validate_program(program: &str) -> AppResult<()> {
    validate_program_with_extra(program, &[])
}

pub fn validate_program_with_extra(program: &str, extra_binaries: &[String]) -> AppResult<()> {
    if program.contains('/') || program.contains('\\') {
        return Err(AppError::Forbidden(
            "program must be a bare binary name without path separators".into(),
        ));
    }
    let in_env = std::env::var("RIGPORT_EXTRA_BINARIES")
        .ok()
        .is_some_and(|list| {
            list.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(|s| s.eq_ignore_ascii_case(program))
        });
    let in_db = extra_binaries
        .iter()
        .any(|s| s.eq_ignore_ascii_case(program));
    if !ALLOWED_BINARIES.contains(&program) && !in_env && !in_db {
        return Err(AppError::Forbidden(format!(
            "program '{program}' is not in the dev_exec binary allowlist (add it under Spokes & Tools -> Scoped Dev Runner)"
        )));
    }
    Ok(())
}

pub fn validate_args(
    program: &str,
    args: &[String],
    root_canon: &Path,
    allow_unsafe_dev_flags: bool,
) -> AppResult<()> {
    // Always block arguments referencing denylisted secret segments.
    for arg in args {
        if let Some(reason) = denylist::is_denied_relative_path(Path::new(arg)) {
            return Err(AppError::Forbidden(format!(
                "argument '{arg}' references denylisted path: {reason}"
            )));
        }
    }

    if allow_unsafe_dev_flags {
        return Ok(());
    }

    // Check multi-token dangerous patterns like `npm exec`
    if program == "npm" && args.first().map(String::as_str) == Some("exec") {
        return Err(AppError::Forbidden(
            "'npm exec' is blocked unless allow_unsafe_dev_flags is enabled".into(),
        ));
    }

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let lower = a.to_lowercase();

        if matches!(a, "-e" | "--eval" | "-c" | "--exec" | "-exec")
            || a.starts_with("--eval=")
            || a.starts_with("--git-dir")
            || a.starts_with("--work-tree")
            || lower.contains("core.sshcommand")
            || lower.contains("core.fsmonitor")
            || a == "npx"
        {
            return Err(AppError::Forbidden(format!(
                "flag '{a}' is blocked unless allow_unsafe_dev_flags is enabled"
            )));
        }

        if a == "-C" || a.starts_with("-C") {
            let target = if a == "-C" {
                args.get(i + 1).map(String::as_str).unwrap_or("")
            } else {
                &a[2..]
            };
            let candidate = if Path::new(target).is_absolute() {
                Path::new(target).to_path_buf()
            } else {
                root_canon.join(target)
            };
            let escapes = std::fs::canonicalize(&candidate)
                .map(|c| !c.starts_with(root_canon))
                .unwrap_or(true);
            if escapes {
                return Err(AppError::Forbidden(
                    "'-C' target escapes the allowed root".into(),
                ));
            }
        }

        i += 1;
    }

    Ok(())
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

    fn dev_ctx(unsafe_flags: bool) -> ExecutionContext {
        ExecutionContext {
            client_id: "c1".into(),
            profile: PermissionProfile {
                id: "p1".into(),
                name: "Dev".into(),
                description: "".into(),
                allowed_spokes: vec!["dev".into()],
                allowed_tools: vec!["*".into()],
                allowed_root_ids: vec!["*".into()],
                allow_write: true,
                allow_unsafe_dev_flags: unsafe_flags,
                created_at: "".into(),
            },
        }
    }

    #[test]
    fn rejects_shell_and_disallowed_binaries_and_flags() {
        let root = Path::new("/tmp/workspace");
        assert!(matches!(
            validate_program("sh"),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_program("bash"),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_program("/bin/ls"),
            Err(AppError::Forbidden(_))
        ));
        assert!(validate_program("git").is_ok());

        assert!(matches!(
            validate_args(
                "git",
                &["-c".into(), "core.sshCommand=sh".into()],
                root,
                false
            ),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_args(
                "node",
                &["-e".into(), "process.exit(1)".into()],
                root,
                false
            ),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_args("npm", &["exec".into(), "evil".into()], root, false),
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            validate_args("cat", &[".env".into()], root, false),
            Err(AppError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn executes_allowed_git_version_cleanly() {
        let dir = test_tempdir();
        let work = dir.path().join("repo");
        std::fs::create_dir_all(&work).unwrap();

        let sandbox = SandboxPool::new(None);
        sandbox
            .upsert_root("r1".into(), "repo".into(), &work, false, true)
            .await
            .unwrap();
        let spoke = DevSpoke::new(sandbox);
        let ctx = dev_ctx(false);

        let mut args = Map::new();
        args.insert("root".into(), json!("repo"));
        args.insert("program".into(), json!("git"));
        args.insert("args".into(), json!(["--version"]));

        let res = spoke.call_tool("dev_exec", args, &ctx).await.unwrap();
        assert_eq!(res["exit_code"], 0);
        assert!(res["stdout"].as_str().unwrap().contains("git version"));
    }
}
