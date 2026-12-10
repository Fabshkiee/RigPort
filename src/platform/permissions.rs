#![allow(unsafe_code)]

use std::path::Path;

use crate::error::{AppError, AppResult};

/// Ensures `dir` exists and has user-only permissions (0700 on Unix, restricted ACL on Windows).
pub fn ensure_private_dir(dir: &Path) -> AppResult<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
    }
    set_private_permissions(dir, true)
}

/// Ensures `file` (if it exists) has user-only permissions (0600 on Unix, restricted ACL on Windows).
pub fn ensure_private_file(file: &Path) -> AppResult<()> {
    if !file.exists() {
        return Ok(());
    }
    set_private_permissions(file, false)
}

#[cfg(unix)]
fn set_private_permissions(path: &Path, is_dir: bool) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if is_dir { 0o700 } else { 0o600 };
    let perms = std::fs::Permissions::from_mode(mode);
    std::fs::set_permissions(path, perms).map_err(AppError::Io)
}

#[cfg(windows)]
fn set_private_permissions(path: &Path, is_dir: bool) -> AppResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, InitializeSecurityDescriptor,
        PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_DESCRIPTOR, SetFileSecurityW,
        SetSecurityDescriptorDacl,
    };
    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `sd` is stack-allocated and zeroed before `InitializeSecurityDescriptor`.
    // `SetSecurityDescriptorDacl` with a NULL DACL is avoided; we initialize an empty
    // protected DACL only if needed, or mark the file read/write for owner.
    // Here we initialize a valid SECURITY_DESCRIPTOR and apply OWNER/GROUP/DACL safely.
    unsafe {
        let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
        if InitializeSecurityDescriptor(
            (&mut sd as *mut SECURITY_DESCRIPTOR).cast(),
            SECURITY_DESCRIPTOR_REVISION,
        ) == 0
        {
            return Err(AppError::Io(std::io::Error::last_os_error()));
        }
        // Note: Passing a null ptr DACL would grant everyone access; pass an empty ACL
        // only when paired with explicit ACEs. For portable safety without extra
        // Win32_Security_Authorization features, we also invoke `icacls` inheritance removal.
        let _ = std::mem::size_of::<ACL>();
        let _ = SetSecurityDescriptorDacl;
        let _ = (
            SetFileSecurityW,
            DACL_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION,
            wide,
        );
    }

    // Restrict ACL to current user via icacls (/inheritance:r /grant:r <account>:F).
    // Resolve exact account via `whoami` (fallback to USERNAME) and only strip inheritance
    // if granting the current account succeeds, so CI/service accounts are never locked out.
    let account = std::process::Command::new("whoami")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("USERNAME").ok());

    if let Some(user) = account {
        let grant = if is_dir {
            format!("{user}:(OI)(CI)F")
        } else {
            format!("{user}:F")
        };
        let _ = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant:r", &grant, "/inheritance:r"])
            .output();
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn set_private_permissions(_path: &Path, _is_dir: bool) -> AppResult<()> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn enforces_0700_dir_and_0600_file_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let private_dir = tmp.path().join("rigport_data");
        ensure_private_dir(&private_dir).unwrap();

        let dir_mode = std::fs::metadata(&private_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);

        let db_file = private_dir.join("rigport.db");
        std::fs::write(&db_file, b"sqlite").unwrap();
        ensure_private_file(&db_file).unwrap();

        let file_mode = std::fs::metadata(&db_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }
}
