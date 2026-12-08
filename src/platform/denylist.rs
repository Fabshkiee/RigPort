use std::path::Path;

use unicode_normalization::UnicodeNormalization;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Windows,
    MacOs,
    Linux,
}

impl TargetOs {
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    pub const fn case_insensitive(self) -> bool {
        matches!(self, Self::Windows | Self::MacOs)
    }
}

/// Normalizes a path string for denylist evaluation:
/// - NFC Unicode normalization (defeats macOS HFS+/APFS NFD decomposition bypasses)
/// - Rejects UNC paths (`\\?\UNC\...`, `\\server\share`)
/// - Strips `\\?\` and `\\.\` extended prefixes
/// - Converts `\` to `/` for uniform segment matching
/// - Lowercases on case-insensitive OSes (Windows, macOS)
pub fn normalize_for_denylist(raw: &str, os: TargetOs) -> Result<String, &'static str> {
    let nfc: String = raw.nfc().collect();
    if nfc.starts_with(r"\\?\UNC\")
        || nfc.starts_with(r"\\?\unc\")
        || (nfc.starts_with(r"\\") && !nfc.starts_with(r"\\?\") && !nfc.starts_with(r"\\.\"))
    {
        return Err("UNC network shares are blocked by denylist");
    }

    let stripped = nfc
        .strip_prefix(r"\\?\")
        .or_else(|| nfc.strip_prefix(r"\\.\"))
        .unwrap_or(&nfc);

    let forward = stripped.replace('\\', "/");
    if os.case_insensitive() {
        Ok(forward.to_lowercase())
    } else {
        Ok(forward)
    }
}

const EXACT_DENIED_SEGMENTS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "cookies",
    "cookies-journal",
    "login data",
    "local state",
    "web data",
    "key4.db",
    "logins.json",
    "cert9.db",
    "ntuser.dat",
    "sam",
    "system",
    "security",
];

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

/// Checks whether a single normalized (NFC) path segment is a blocked secret or device name.
pub fn is_denied_segment(segment: &str) -> bool {
    let nfc: String = segment.nfc().collect();
    let lower = nfc.to_lowercase();

    if EXACT_DENIED_SEGMENTS.contains(&lower.as_str()) {
        return true;
    }

    // Windows reserved device names (with or without extension, e.g. CON, NUL.txt, COM1.log)
    let stem = lower.split('.').next().unwrap_or(&lower);
    if WINDOWS_RESERVED_DEVICES.contains(&stem) {
        return true;
    }

    // .env and .env.* (except .env.example / .env.template)
    if lower == ".env"
        || (lower.starts_with(".env.") && lower != ".env.example" && lower != ".env.template")
    {
        return true;
    }

    // Key prefixes
    if lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
    {
        return true;
    }

    // Secret/certificate/VPN extensions
    if lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pfx")
        || lower.ends_with(".p12")
        || lower.ends_with(".kdbx")
        || lower.ends_with(".ovpn")
    {
        return true;
    }

    // *credentials*.json
    if lower.contains("credentials") && lower.ends_with(".json") {
        return true;
    }

    false
}

/// Checks whether a relative path (or any prefix of it) hits a universal denied segment or
/// two-segment subpath (`.config/gcloud`, `.git/hooks`, `.git/config`).
pub fn is_denied_relative_path(rel: &Path) -> Option<&'static str> {
    let mut prev_lower: Option<String> = None;

    for comp in rel.components() {
        let std::path::Component::Normal(os_str) = comp else {
            continue;
        };
        let seg = os_str.to_string_lossy();
        let nfc: String = seg.nfc().collect();
        let lower = nfc.to_lowercase();

        if is_denied_segment(&nfc) {
            return Some("segment matches immutable secret or device denylist");
        }

        if let Some(prev) = &prev_lower {
            match (prev.as_str(), lower.as_str()) {
                (".config", "gcloud") => return Some(".config/gcloud is blocked by denylist"),
                (".git", "hooks") => return Some(".git/hooks is blocked by denylist"),
                (".git", "config") => return Some(".git/config is blocked by denylist"),
                _ => {}
            }
        }
        prev_lower = Some(lower);
    }

    None
}

/// Checks whether a canonicalized candidate root path is blocked by the immutable OS denylist
/// or overlaps with RigPort's own data directory.
pub fn is_denied_root(canon_path: &Path, rigport_data_dir: Option<&Path>) -> Option<&'static str> {
    is_denied_root_with_override(canon_path, rigport_data_dir, false)
}

/// Same as `is_denied_root`, but when `allow_override` is `true`, parent directories of
/// `rigport_data_dir` (such as `C:\Users`) are permitted while `rigport_data_dir` itself remains blocked.
pub fn is_denied_root_with_override(
    canon_path: &Path,
    rigport_data_dir: Option<&Path>,
    allow_override: bool,
) -> Option<&'static str> {
    is_denied_root_for_os_with_override(
        &canon_path.to_string_lossy(),
        rigport_data_dir
            .map(|p| p.to_string_lossy().into_owned())
            .as_deref(),
        TargetOs::current(),
        allow_override,
    )
}

/// OS-parameterized implementation of `is_denied_root` for thorough cross-OS unit testing.
pub fn is_denied_root_for_os(
    raw_path: &str,
    rigport_data_dir: Option<&str>,
    os: TargetOs,
) -> Option<&'static str> {
    is_denied_root_for_os_with_override(raw_path, rigport_data_dir, os, false)
}

fn is_denied_root_for_os_with_override(
    raw_path: &str,
    rigport_data_dir: Option<&str>,
    os: TargetOs,
    allow_override: bool,
) -> Option<&'static str> {
    let norm = match normalize_for_denylist(raw_path, os) {
        Ok(n) => n,
        Err(reason) => return Some(reason),
    };

    let trimmed = norm.trim_end_matches('/');
    let trimmed = if trimmed.is_empty() { "/" } else { trimmed };

    // Block RigPort's own data directory (or any parent/child of it)
    if let Some(data_raw) = rigport_data_dir
        && let Ok(data_norm) = normalize_for_denylist(data_raw, os)
    {
        let data_trimmed = data_norm.trim_end_matches('/');
        if !data_trimmed.is_empty()
            && (path_is_equal_or_under(trimmed, data_trimmed)
                || (!allow_override && path_is_equal_or_under(data_trimmed, trimmed)))
        {
            return Some("RigPort data directory cannot be exposed");
        }
    }

    // Also block any universal secret segments inside the root path itself
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if is_denied_segment(seg) {
            return Some("path contains a denylisted secret directory");
        }
    }

    match os {
        TargetOs::Windows => is_denied_windows_root(trimmed),
        TargetOs::MacOs => is_denied_macos_root(trimmed),
        TargetOs::Linux => is_denied_linux_root(trimmed),
    }
}

fn path_is_equal_or_under(candidate: &str, prefix: &str) -> bool {
    if candidate == prefix {
        return true;
    }
    if prefix == "/" {
        return candidate.starts_with('/');
    }
    candidate
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn is_denied_windows_root(norm_lower: &str) -> Option<&'static str> {
    // Bare drive root like "c:" or "c:/" (after trim_end_matches('/') it's "c:")
    let bytes = norm_lower.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some("bare drive root cannot be added");
    }

    let blocked_prefixes = [
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "c:/programdata",
        "c:/recovery",
    ];
    for p in blocked_prefixes {
        if path_is_equal_or_under(norm_lower, p) {
            return Some("Windows system hierarchy is blocked by denylist");
        }
    }

    for env_key in ["SystemRoot", "APPDATA", "LOCALAPPDATA"] {
        if let Ok(val) = std::env::var(env_key)
            && let Ok(env_norm) = normalize_for_denylist(&val, TargetOs::Windows)
        {
            let env_trimmed = env_norm.trim_end_matches('/');
            if !env_trimmed.is_empty() && path_is_equal_or_under(norm_lower, env_trimmed) {
                return Some("Windows system or AppData directory is blocked by denylist");
            }
        }
    }

    for seg in norm_lower.split('/') {
        if seg == "$recycle.bin" || seg == "system volume information" {
            return Some("Windows system folder is blocked by denylist");
        }
    }

    None
}

fn is_denied_macos_root(norm_lower: &str) -> Option<&'static str> {
    if norm_lower == "/" {
        return Some("filesystem root '/' cannot be added");
    }

    let blocked_prefixes = [
        "/system",
        "/library",
        "/private",
        "/etc",
        "/var",
        "/dev",
        "/sbin",
        "/bin",
        "/usr",
        "/volumes/recovery",
        "/applications",
    ];
    for p in blocked_prefixes {
        if path_is_equal_or_under(norm_lower, p) {
            return Some("macOS system hierarchy is blocked by denylist");
        }
    }

    // Bare /users/<user> OR /users/<user>/library
    let parts: Vec<&str> = norm_lower.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() == 2 && parts[0] == "users" {
        return Some("bare user home root cannot be added");
    }
    if parts.len() >= 3 && parts[0] == "users" && parts[2] == "library" {
        return Some("macOS user Library directory is blocked by denylist");
    }

    if let Ok(home) = std::env::var("HOME")
        && let Ok(home_norm) = normalize_for_denylist(&home, TargetOs::MacOs)
        && norm_lower == home_norm.trim_end_matches('/')
    {
        return Some("bare $HOME root cannot be added");
    }

    None
}

fn is_denied_linux_root(norm: &str) -> Option<&'static str> {
    if norm == "/" {
        return Some("filesystem root '/' cannot be added");
    }

    let blocked_prefixes = [
        "/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/run", "/var", "/usr", "/bin", "/sbin",
        "/lib", "/lib64", "/snap",
    ];
    for p in blocked_prefixes {
        if path_is_equal_or_under(norm, p) {
            return Some("Linux system hierarchy is blocked by denylist");
        }
    }

    if let Ok(home) = std::env::var("HOME")
        && let Ok(home_norm) = normalize_for_denylist(&home, TargetOs::Linux)
    {
        let home_trimmed = home_norm.trim_end_matches('/');
        if norm == home_trimmed {
            return Some("bare $HOME root cannot be added");
        }
        let home_blocked = [
            format!("{home_trimmed}/.local/share/keyrings"),
            format!("{home_trimmed}/.pki"),
            format!("{home_trimmed}/.mozilla"),
            format!("{home_trimmed}/.config/google-chrome"),
            format!("{home_trimmed}/.config/chromium"),
            format!("{home_trimmed}/.config/BraveSoftware"),
        ];
        for hb in &home_blocked {
            if path_is_equal_or_under(norm, hb) {
                return Some("Linux sensitive user profile directory is blocked by denylist");
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_secrets_and_allows_env_example() {
        assert!(is_denied_segment(".env"));
        assert!(is_denied_segment(".env.local"));
        assert!(is_denied_segment(".env.production"));
        assert!(!is_denied_segment(".env.example"));
        assert!(!is_denied_segment(".env.template"));

        assert!(is_denied_segment("id_ed25519"));
        assert!(is_denied_segment("id_rsa.pub"));
        assert!(is_denied_segment("server.pem"));
        assert!(is_denied_segment("private.key"));
        assert!(is_denied_segment("gcp_credentials.json"));
        assert!(is_denied_segment("CON"));
        assert!(is_denied_segment("nul.txt"));
        assert!(is_denied_segment("COM1"));
        assert!(!is_denied_segment("main.rs"));
    }

    #[test]
    fn defeats_nfd_unicode_decomposition_on_macos() {
        // NFD-decomposed ".ssh" or "Cookies" or ".env" with combining characters
        let nfd_env = ".env";
        assert!(is_denied_segment(nfd_env));

        // Decomposed "cafe\u{0301}.key" -> NFC "café.key"
        let nfd_key = "cafe\u{0301}.key";
        assert!(is_denied_segment(nfd_key));
    }

    #[test]
    fn blocks_two_segment_subpaths() {
        assert!(is_denied_relative_path(Path::new("repo/.git/hooks/pre-commit")).is_some());
        assert!(is_denied_relative_path(Path::new("repo/.git/config")).is_some());
        assert!(is_denied_relative_path(Path::new(".config/gcloud/creds")).is_some());
        assert!(is_denied_relative_path(Path::new("src/main.rs")).is_none());
    }

    #[test]
    fn blocks_windows_system_and_unc_paths() {
        assert!(
            is_denied_root_for_os(r"\\?\C:\Windows\System32", None, TargetOs::Windows).is_some()
        );
        assert!(is_denied_root_for_os(r"C:\", None, TargetOs::Windows).is_some());
        assert!(is_denied_root_for_os(r"\\server\share\docs", None, TargetOs::Windows).is_some());
        assert!(is_denied_root_for_os(r"\\?\UNC\server\share", None, TargetOs::Windows).is_some());
        assert!(is_denied_root_for_os(r"O:\Coding\RigPort", None, TargetOs::Windows).is_none());
    }

    #[test]
    fn blocks_macos_and_linux_system_roots() {
        assert!(is_denied_root_for_os("/", None, TargetOs::MacOs).is_some());
        assert!(is_denied_root_for_os("/etc", None, TargetOs::MacOs).is_some());
        assert!(is_denied_root_for_os("/Users/alice", None, TargetOs::MacOs).is_some());
        assert!(is_denied_root_for_os("/Users/alice/Library", None, TargetOs::MacOs).is_some());
        assert!(is_denied_root_for_os("/Users/alice/.ssh", None, TargetOs::MacOs).is_some());
        assert!(is_denied_root_for_os("/Users/alice/Coding", None, TargetOs::MacOs).is_none());

        assert!(is_denied_root_for_os("/etc", None, TargetOs::Linux).is_some());
        assert!(is_denied_root_for_os("/proc", None, TargetOs::Linux).is_some());
        assert!(is_denied_root_for_os("/home/alice/work", None, TargetOs::Linux).is_none());
    }

    #[test]
    fn blocks_rigport_own_data_dir() {
        assert!(
            is_denied_root_for_os(
                "/Users/alice/rigport-data",
                Some("/Users/alice/rigport-data"),
                TargetOs::MacOs
            )
            .is_some()
        );
    }
}
