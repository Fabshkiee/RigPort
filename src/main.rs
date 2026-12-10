#![deny(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use directories::ProjectDirs;
use rigport::admin::build_admin_router;
use rigport::db::Database;
use rigport::hub::build_hub_router;
use rigport::ingress::IngressManager;
use rigport::security::crypto::random_token_b64url;
use rigport::security::sandbox::SandboxPool;
use rigport::spokes::SpokeManager;
use rigport::spokes::dev_spoke::DevSpoke;
use rigport::spokes::external_bridge::{ExternalBridgeSpoke, ExternalSpokeConfig};
use rigport::spokes::fs_spoke::FsSpoke;
use rigport::spokes::sys_spoke::SysSpoke;
use rigport::state::{AppState, IngressMode};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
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
    #[arg(long, env = "RIGPORT_INGRESS")]
    ingress: Option<String>,

    /// Public HTTPS base URL (used when --ingress custom_domain).
    #[arg(long, env = "RIGPORT_PUBLIC_URL")]
    public_url: Option<String>,
}

fn default_data_dir() -> PathBuf {
    ProjectDirs::from("io", "rigport", "RigPort")
        .map(|d| d.data_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from("./data"))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let data_dir = cli.data_dir.unwrap_or_else(default_data_dir);
    let db_path = data_dir.join("rigport.db");
    let db = Database::open(&db_path).await?;
    let (audit_tx, _) = broadcast::channel(512);
    let sandbox = SandboxPool::new(Some(data_dir.clone()));
    let spokes = SpokeManager::new(db.clone(), audit_tx.clone());
    let csrf_token = random_token_b64url(32);

    // Apply CLI ingress overrides if supplied
    if let Some(mode_raw) = &cli.ingress
        && let Some(mode) = IngressMode::parse(mode_raw)
    {
        db.set_setting("ingress_mode", mode.as_str()).await?;
    }
    if let Some(url) = &cli.public_url {
        db.set_setting("custom_public_url", url.trim()).await?;
    }

    // Load persisted allowed roots into SandboxPool
    for root in db.list_roots().await? {
        if let Err(err) = sandbox
            .upsert_root_with_override(
                root.id,
                root.alias,
                &PathBuf::from(&root.path),
                root.read_only,
                root.enabled,
                true,
            )
            .await
        {
            tracing::warn!(error = %err, "skipped persisted root on startup");
        }
    }

    // Register built-in spokes and external spoke presets
    let spoke_records = db.list_spokes().await?;
    let is_enabled = |id: &str| -> bool {
        spoke_records
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.enabled)
            .unwrap_or(false)
    };
    spokes
        .register_spoke(Arc::new(FsSpoke::new(sandbox.clone())), is_enabled("fs"))
        .await;
    spokes
        .register_spoke(
            Arc::new(DevSpoke::with_db(sandbox.clone(), db.clone())),
            is_enabled("dev"),
        )
        .await;
    let sys_enabled = is_enabled("sys");

    for rec in spoke_records {
        if rec.kind != "builtin"
            && let Ok(cfg) = ExternalSpokeConfig::from_json(&rec.config_json)
        {
            let bridge = Arc::new(ExternalBridgeSpoke::new(rec.id.clone(), cfg));
            if rec.enabled
                && let Err(err) = bridge.connect().await
            {
                tracing::warn!(spoke = %rec.id, error = %err, "external spoke failed to connect");
            }
            spokes.register_spoke(bridge, rec.enabled).await;
        }
    }

    let state = AppState::new(
        cli.hub_port,
        cli.admin_port,
        csrf_token,
        data_dir,
        db,
        sandbox,
        spokes,
        audit_tx,
    );
    state
        .spokes
        .register_spoke(
            Arc::new(SysSpoke::with_public_endpoint(Arc::clone(
                &state.public_endpoint,
            ))),
            sys_enabled,
        )
        .await;

    let ingress_mgr = IngressManager::new(state.clone());
    ingress_mgr.apply_current().await;
    let supervisor_mgr = ingress_mgr.clone();
    tokio::spawn(async move {
        supervisor_mgr.run_supervisor().await;
    });

    let hub_addr: SocketAddr = format!("127.0.0.1:{}", cli.hub_port).parse()?;
    let admin_addr: SocketAddr = format!("127.0.0.1:{}", cli.admin_port).parse()?;

    let hub_listener = TcpListener::bind(hub_addr).await?;
    let admin_listener = TcpListener::bind(admin_addr).await?;

    let ep = state.public_endpoint.read().await.clone();
    println!("RigPort v{}", env!("CARGO_PKG_VERSION"));
    println!("  Admin Control Plane : http://{admin_addr}");
    println!("  Public MCP Endpoint : {}", ep.mcp_url());
    println!("  Ingress Mode        : {}", ep.mode.as_str());

    let hub_router = build_hub_router(state.clone());
    let admin_router = build_admin_router(state.clone());

    let hub_srv = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            hub_listener,
            hub_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!(error = %err, "hub server exited");
        }
    });

    let admin_srv = tokio::spawn(async move {
        if let Err(err) = axum::serve(
            admin_listener,
            admin_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        {
            tracing::error!(error = %err, "admin server exited");
        }
    });

    tokio::signal::ctrl_c().await?;
    tracing::info!("shutting down rigport gracefully");
    ingress_mgr.stop_child().await;
    hub_srv.abort();
    admin_srv.abort();
    Ok(())
}
