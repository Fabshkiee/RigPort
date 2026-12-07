use url::Url;

use crate::error::{AppError, AppResult};
use crate::state::{IngressMode, PublicEndpointState};

/// Builds `PublicEndpointState` for `CustomDomain` (`https://mcp.example.com`)
/// and derives `rp_id` from the URL host.
pub fn custom_domain_state(public_base_url: &str) -> AppResult<PublicEndpointState> {
    let trimmed = public_base_url.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|e| AppError::BadRequest(format!("invalid custom public URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(AppError::BadRequest(
            "custom_domain public URL must use https://".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| AppError::BadRequest("custom public URL missing host".into()))?
        .to_string();

    Ok(PublicEndpointState {
        mode: IngressMode::CustomDomain,
        base_url: trimmed.to_string(),
        rp_id: host,
        is_ephemeral: false,
        status_detail: "Custom HTTPS domain active".to_string(),
    })
}

/// Builds `PublicEndpointState` for `LocalhostOnly`.
pub fn localhost_state(hub_port: u16) -> PublicEndpointState {
    PublicEndpointState::localhost(hub_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_rp_id_from_custom_domain() {
        let ep = custom_domain_state("https://mcp.example.com/").unwrap();
        assert_eq!(ep.base_url, "https://mcp.example.com");
        assert_eq!(ep.rp_id, "mcp.example.com");
        assert!(!ep.is_ephemeral);

        assert!(custom_domain_state("http://mcp.example.com").is_err());
    }
}
