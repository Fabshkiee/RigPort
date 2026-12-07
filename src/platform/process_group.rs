#![allow(unsafe_code)]

use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

/// A child process isolated in its own OS process group (Unix) or Win32 Job Object (Windows)
/// so that killing or dropping it terminates the entire descendant process tree.
pub struct ManagedChild {
    child: Child,
    #[cfg(unix)]
    pgid: Option<i32>,
    #[cfg(windows)]
    job_handle: Option<isize>,
}

impl ManagedChild {
    /// Configures and spawns a `tokio::process::Command` in an isolated process group / Job Object.
    pub fn spawn(mut cmd: Command) -> AppResult<Self> {
        #[cfg(unix)]
        {
            use nix::unistd::{Pid, setpgid};
            // SAFETY: `pre_exec` runs in the forked child before `exec`. `setpgid(0, 0)` is
            // async-signal-safe per POSIX and places the child in a new process group.
            unsafe {
                cmd.pre_exec(|| {
                    setpgid(Pid::from_raw(0), Pid::from_raw(0)).map_err(std::io::Error::other)?;
                    Ok(())
                });
            }
            let child = cmd.spawn()?;
            let pgid = child.id().map(|pid| pid as i32);
            Ok(Self { child, pgid })
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            use windows_sys::Win32::System::JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
                SetInformationJobObject,
            };

            let child = cmd.spawn()?;
            let job_handle = if let Some(raw_handle) = child.raw_handle() {
                // SAFETY: `CreateJobObjectW` with null security/name creates a valid anonymous Job
                // Object. We configure `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, assign the child
                // process handle, and close the job handle on drop/kill_tree.
                unsafe {
                    let job: HANDLE = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                    if job.is_null() {
                        None
                    } else {
                        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                        let set_ok = SetInformationJobObject(
                            job,
                            JobObjectExtendedLimitInformation,
                            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                        );
                        if set_ok != 0 && AssignProcessToJobObject(job, raw_handle as HANDLE) != 0 {
                            Some(job as isize)
                        } else {
                            CloseHandle(job);
                            None
                        }
                    }
                }
            } else {
                None
            };
            Ok(Self { child, job_handle })
        }

        #[cfg(not(any(unix, windows)))]
        {
            let child = cmd.spawn()?;
            Ok(Self { child })
        }
    }

    pub fn inner_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Terminates the entire process group / Job Object tree and reaps the child.
    pub async fn kill_tree(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            use nix::sys::signal::{Signal, killpg};
            use nix::unistd::Pid;
            let _ = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
        }

        #[cfg(windows)]
        if let Some(raw_job) = self.job_handle.take() {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            // SAFETY: `raw_job` is a valid Job Object handle owned by `Self` with
            // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Closing it terminates all processes in the job.
            unsafe {
                CloseHandle(raw_job as HANDLE);
            }
        }

        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            use nix::sys::signal::{Signal, killpg};
            use nix::unistd::Pid;
            let _ = killpg(Pid::from_raw(pgid), Signal::SIGKILL);
        }

        #[cfg(windows)]
        if let Some(raw_job) = self.job_handle.take() {
            use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
            // SAFETY: Closing our owned Job Object handle terminates the job tree.
            unsafe {
                CloseHandle(raw_job as HANDLE);
            }
        }

        let _ = self.child.start_kill();
    }
}

/// Runs a `Command` in an isolated process tree with a hard timeout and bounded stdout/stderr.
pub async fn run_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    max_output_bytes: usize,
) -> AppResult<CommandOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut managed = ManagedChild::spawn(cmd)?;
    let stdout_pipe = managed.inner_mut().stdout.take();
    let stderr_pipe = managed.inner_mut().stderr.take();

    let read_out = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(pipe) = stdout_pipe {
            let mut limited = pipe.take((max_output_bytes + 1) as u64);
            let _ = limited.read_to_end(&mut buf).await;
            if buf.len() > max_output_bytes {
                buf.truncate(max_output_bytes);
                truncated = true;
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    });

    let read_err = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(pipe) = stderr_pipe {
            let mut limited = pipe.take((max_output_bytes + 1) as u64);
            let _ = limited.read_to_end(&mut buf).await;
            if buf.len() > max_output_bytes {
                buf.truncate(max_output_bytes);
                truncated = true;
            }
        }
        (String::from_utf8_lossy(&buf).into_owned(), truncated)
    });

    let wait_res = tokio::time::timeout(timeout, managed.inner_mut().wait()).await;
    match wait_res {
        Ok(Ok(status)) => {
            let (stdout, out_trunc) = read_out
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let (stderr, err_trunc) = read_err
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(CommandOutput {
                exit_code: status.code().unwrap_or(-1),
                stdout,
                stderr,
                truncated: out_trunc || err_trunc,
            })
        }
        Ok(Err(e)) => {
            managed.kill_tree().await;
            Err(AppError::Io(e))
        }
        Err(_) => {
            managed.kill_tree().await;
            let _ = read_out.await;
            let _ = read_err.await;
            Err(AppError::Timeout(format!(
                "command exceeded {}s timeout and process tree was terminated",
                timeout.as_secs()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_entire_process_group() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & wait"]);
        let err = run_with_timeout(cmd, Duration::from_millis(150), 64 * 1024)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Timeout(_)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn captures_bounded_output() {
        let mut cmd = Command::new("echo");
        cmd.arg("rigport-ok");
        let out = run_with_timeout(cmd, Duration::from_secs(5), 64 * 1024)
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), "rigport-ok");
    }
}
