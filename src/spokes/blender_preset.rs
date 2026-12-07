use serde_json::{Value, json};

use crate::spokes::external_bridge::{ExternalSpokeConfig, ExternalTransport};

/// Returns the default pre-configured Blender 3D MCP external spoke config (`uvx blender-mcp`).
pub fn blender_default_config() -> ExternalSpokeConfig {
    ExternalSpokeConfig {
        transport: ExternalTransport::Stdio {
            command: "uvx".to_string(),
            args: vec!["blender-mcp".to_string()],
            env: Default::default(),
        },
    }
}

pub fn blender_default_json() -> Value {
    serde_json::to_value(blender_default_config()).unwrap_or_else(|_| json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blender_preset_uses_uvx_blender_mcp() {
        let cfg = blender_default_config();
        match cfg.transport {
            ExternalTransport::Stdio { command, args, .. } => {
                assert_eq!(command, "uvx");
                assert_eq!(args, vec!["blender-mcp"]);
            }
            ExternalTransport::Http { .. } => panic!("expected stdio transport"),
        }
    }
}
