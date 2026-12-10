use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{AppError, AppResult};
use crate::platform::denylist;

#[derive(Debug, Clone, Serialize)]
pub struct MountPoint {
    pub label: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderNode {
    pub name: String,
    pub path: String,
    pub denied: bool,
    pub deny_reason: Option<String>,
}

/// Enumerates top-level OS mounts/drives for the Admin UI folder picker.
pub fn list_top_level_mounts() -> Vec<MountPoint> {
    let mut mounts = Vec::new();

    #[cfg(windows)]
    {
        for byte in b'A'..=b'Z' {
            let letter = byte as char;
            let path = format!("{letter}:\\");
            if Path::new(&path).exists() {
                mounts.push(MountPoint {
                    label: format!("{letter}: Drive"),
                    path,
                });
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            mounts.push(MountPoint {
                label: "Home".into(),
                path: home,
            });
        }
        if let Ok(entries) = std::fs::read_dir("/Volumes") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let path = entry.path().to_string_lossy().into_owned();
                mounts.push(MountPoint {
                    label: format!("Volume: {name}"),
                    path,
                });
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(home) = std::env::var("HOME") {
            mounts.push(MountPoint {
                label: "Home".into(),
                path: home,
            });
        }
        for base in ["/mnt", "/media"] {
            if Path::new(base).is_dir() {
                mounts.push(MountPoint {
                    label: base.to_string(),
                    path: base.to_string(),
                });
            }
        }
        mounts.push(MountPoint {
            label: "Root (/)".into(),
            path: "/".into(),
        });
    }

    mounts
}

fn clean_display_path(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\")
        && stripped.as_bytes().get(1) == Some(&b':')
    {
        return stripped.to_string();
    }
    s.into_owned()
}

/// Safely lists child subdirectories of `dir_path`, annotating denylisted folders with
/// `denied: true` and `deny_reason`. Never reads file contents and never follows escaping symlinks.
pub fn browse_directory(
    dir_path: &Path,
    rigport_data_dir: Option<&Path>,
) -> AppResult<(String, Vec<FolderNode>)> {
    let canon = std::fs::canonicalize(dir_path)
        .map_err(|e| AppError::BadRequest(format!("cannot open '{}': {e}", dir_path.display())))?;
    if !canon.is_dir() {
        return Err(AppError::BadRequest("path is not a directory".into()));
    }

    let entries = std::fs::read_dir(&canon)?;
    let mut folders = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_path: PathBuf = canon.join(&name);
        let deny_reason = denylist::is_denied_root(&child_path, rigport_data_dir)
            .or_else(|| {
                if denylist::is_denied_segment(&name) {
                    Some("secret directory blocked by denylist")
                } else {
                    None
                }
            })
            .map(ToString::to_string);

        folders.push(FolderNode {
            name,
            path: clean_display_path(&child_path),
            denied: deny_reason.is_some(),
            deny_reason,
        });
    }

    folders.sort_by_key(|a| a.name.to_lowercase());
    Ok((clean_display_path(&canon), folders))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mounts_and_browse_badge_denylisted_dirs() {
        let mounts = list_top_level_mounts();
        assert!(!mounts.is_empty());

        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-tmp");
        std::fs::create_dir_all(&base).unwrap();
        let tmp = tempfile::tempdir_in(base).unwrap();
        std::fs::create_dir_all(tmp.path().join(".ssh")).unwrap();
        std::fs::create_dir_all(tmp.path().join("projects")).unwrap();

        let (_canon, nodes) = browse_directory(tmp.path(), None).unwrap();
        let ssh = nodes.iter().find(|n| n.name == ".ssh").unwrap();
        let proj = nodes.iter().find(|n| n.name == "projects").unwrap();
        assert!(ssh.denied);
        assert!(!proj.denied);
    }
}
