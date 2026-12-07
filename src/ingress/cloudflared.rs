use std::process::Stdio;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use url::Url;

use crate::error::{AppError, AppResult};
use crate::platform::process_group::ManagedChild;
use crate::state::{IngressMode, PublicEndpointState};

/// Extracts `https://<subdomain>.trycloudflare.com` from a cloudflared stderr line.
pub fn parse_trycloudflare_url(line: &str) -> Option<String> {
    let marker = "https://";
    let mut start = 0usize;
    while let Some(pos) = line[start..].find(marker) {
        let abs_start = start + pos;
        let rest = &line[abs_start..];
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | ':' | '/')))
            .unwrap_or(rest.len());
        let candidate = rest[..end].trim_end_matches('/');
        if let Ok(parsed) = Url::parse(candidate)
            && let Some(host) = parsed.host_str()
            && host.ends_with(".trycloudflare.com")
            && host.len() > ".trycloudflare.com".len()
        {
            return Some(format!("https://{host}"));
        }
        start = abs_start + marker.len();
    }
    None
}

/// Spawns `cloudflared tunnel --url http://127.0.0.1:<hub_port>` and reads stderr until the
/// ephemeral `.trycloudflare.com` URL is printed, returning both the `ManagedChild` and state.
pub async fn spawn_quick_tunnel(hub_port: u16) -> AppResult<(ManagedChild, PublicEndpointState)> {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "--url", &format!("http://127.0.0.1:{hub_port}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = ManagedChild::spawn(cmd).map_err(|e| {
        AppError::Internal(format!("failed to spawn cloudflared quick tunnel: {e}"))
    })?;

    let stderr = child
        .inner_mut()
        .stderr
        .take()
        .ok_or_else(|| AppError::Internal("cloudflared stderr pipe unavailable".into()))?;
    let mut lines = BufReader::new(stderr).lines();

    let found = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(url) = parse_trycloudflare_url(&line) {
                return Some(url);
            }
        }
        None
    })
    .await
    .map_err(|_| AppError::Timeout("timed out waiting for cloudflared quick tunnel URL".into()))?;

    let base_url = found.ok_or_else(|| {
        AppError::Internal("cloudflared exited before emitting trycloudflare URL".into())
    })?;
    let rp_id = Url::parse(&base_url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "localhost".to_string());

    // Drain remaining stderr in background so cloudflared never blocks on pipe buffer.
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });

    let ep = PublicEndpointState {
        mode: IngressMode::CloudflaredQuick,
        base_url,
        rp_id,
        is_ephemeral: true,
        status_detail: "Cloudflare Quick Tunnel active (ephemeral)".to_string(),
    };
    Ok((child, ep))
}

/// Spawns a named Cloudflare Tunnel using `cloudflared tunnel run --token <token>`.
pub fn spawn_named_tunnel(token: &str) -> AppResult<ManagedChild> {
    let mut cmd = Command::new("cloudflared");
    cmd.args(["tunnel", "run", "--token", token])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ManagedChild::spawn(cmd)
        .map_err(|e| AppError::Internal(format!("failed to spawn named cloudflared tunnel: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_trycloudflare_url_from_stderr_banner() {
        let line = "2026-12-07T10:00:00Z INF |  https://silver-bridge-9812.trycloudflare.com   |";
        assert_eq!(
            parse_trycloudflare_url(line).as_deref(),
            Some("https://silver-bridge-9812.trycloudflare.com")
        );
        assert_eq!(parse_trycloudflare_url("no url here"), None);
    }
}
