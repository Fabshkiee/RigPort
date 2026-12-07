use serde_json::Value;
use tokio::process::Command;

use crate::error::{AppError, AppResult};
use crate::state::{IngressMode, PublicEndpointState};

/// Parses `tailscale status --json` output to extract the machine's `.ts.net` FQDN.
pub fn parse_tailscale_dns_name(json_str: &str) -> AppResult<String> {
    let val: Value = serde_json::from_str(json_str)
        .map_err(|e| AppError::Internal(format!("invalid tailscale status JSON: {e}")))?;
    let raw = val
        .get("Self")
        .and_then(|s| s.get("DNSName"))
        .and_then(|d| d.as_str())
        .ok_or_else(|| AppError::NotFound("Self.DNSName missing in tailscale status".into()))?;
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(AppError::NotFound("Tailscale DNSName is empty".into()));
    }
    Ok(trimmed.to_string())
}

/// Detects the Tailscale `.ts.net` FQDN and optionally enables `tailscale funnel --bg <hub_port>`.
pub async fn detect_and_start_funnel(hub_port: u16) -> AppResult<PublicEndpointState> {
    let out = Command::new("tailscale")
        .args(["status", "--json"])
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("failed to run tailscale CLI: {e}")))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "tailscale status failed: {}",
            stderr.trim()
        )));
    }

    let fqdn = parse_tailscale_dns_name(&String::from_utf8_lossy(&out.stdout))?;
    let funnel = Command::new("tailscale")
        .args(["funnel", "--bg", &hub_port.to_string()])
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("failed to run tailscale funnel: {e}")))?;
    if !funnel.status.success() {
        let stderr = String::from_utf8_lossy(&funnel.stderr);
        return Err(AppError::Internal(format!(
            "tailscale funnel failed: {}",
            if stderr.trim().is_empty() {
                "unknown error"
            } else {
                stderr.trim()
            }
        )));
    }

    Ok(PublicEndpointState {
        mode: IngressMode::TailscaleFunnel,
        base_url: format!("https://{fqdn}"),
        rp_id: fqdn,
        is_ephemeral: false,
        status_detail: "Tailscale Funnel active".to_string(),
    })
}

/// Disables the persistent background funnel created by `detect_and_start_funnel`.
pub async fn stop_funnel() -> AppResult<()> {
    let out = Command::new("tailscale")
        .args(["funnel", "--bg", "off"])
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("failed to run tailscale funnel off: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!(
            "tailscale funnel off failed: {}",
            if stderr.trim().is_empty() {
                "unknown error"
            } else {
                stderr.trim()
            }
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tailscale_dns_name_and_strips_trailing_dot() {
        let sample = r#"{"Self":{"DNSName":"workstation.tail1234.ts.net."}}"#;
        assert_eq!(
            parse_tailscale_dns_name(sample).unwrap(),
            "workstation.tail1234.ts.net"
        );
    }
}
