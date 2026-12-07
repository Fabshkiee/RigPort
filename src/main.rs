#![deny(unsafe_code)]

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use rigport::state::AppState;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "rigport",
    version,
    about = "Self-hosted Rust Hub-and-Spoke MCP Gateway with OAuth 2.1, Passkeys, and Sandboxed OS Spokes"
)]
struct Cli {
    /// Port for the public MCP Hub listener (exposed via ingress).
    #[arg(long, env = "RIGPORT_HUB_PORT", default_value_t = 3000)]
    hub_port: u16,

    /// Port for the private loopback-only Admin Control Plane.
    #[arg(long, env = "RIGPORT_ADMIN_PORT", default_value_t = 8080)]
    admin_port: u16,

    /// Directory for SQLite database and persistent state.
    #[arg(long, env = "RIGPORT_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Ingress mode: tailscale_funnel, cloudflared_quick, custom_domain, or localhost_only.
    #[arg(long, env = "RIGPORT_INGRESS", default_value = "localhost_only")]
    ingress: String,

    /// Public HTTPS base URL (used when --ingress custom_domain).
    #[arg(long, env = "RIGPORT_PUBLIC_URL")]
    public_url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let _state = AppState::new(
        cli.hub_port,
        cli.admin_port,
        uuid::Uuid::new_v4().to_string(),
    );
    tracing::info!(
        hub_port = cli.hub_port,
        admin_port = cli.admin_port,
        ingress = %cli.ingress,
        "rigport initialized"
    );
    Ok(())
}
