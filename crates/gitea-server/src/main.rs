use std::{net::SocketAddr, process::ExitCode, sync::Arc};

use anyhow::Context;
use clap::Parser;
use gitea_api::{GiteaClient, TokenLifecycleClient};
use gitea_server::{config::Settings, server};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Debug, Parser)]
#[command(name = "mcp-gitea-rs", version)]
struct Cli {
    #[arg(long)]
    healthcheck: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let settings = match Settings::from_env() {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("configuration error: {error}");
            return ExitCode::from(2);
        }
    };
    let (filter, invalid_level) = match EnvFilter::try_new(&settings.log_level) {
        Ok(filter) => (filter, None),
        Err(error) => (EnvFilter::new("info"), Some(error)),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().json())
        .init();
    if let Some(error) = invalid_level {
        tracing::warn!(target: "gitea_server::diagnostics", %error, "GITEA_MCP_LOG_LEVEL is invalid; logging at info");
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("failed to initialize runtime: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli, settings)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(target: "gitea_server::diagnostics", error = format!("{error:#}"), "server failed");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, settings: Settings) -> anyhow::Result<()> {
    if cli.healthcheck {
        return server::healthcheck(&settings.host, settings.port).await;
    }
    let client = Arc::new(
        GiteaClient::new(
            &settings.upstream_url,
            &settings.service_token,
            settings.timeout,
        )?
        .with_max_response_bytes(settings.max_response_bytes),
    );
    let token_client = settings
        .token_credentials
        .as_ref()
        .map(|credentials| {
            TokenLifecycleClient::new(
                &settings.upstream_url,
                &credentials.username,
                &credentials.password,
                settings.timeout,
            )
            .map(Arc::new)
        })
        .transpose()?;
    if gitea_mcp::package_upload::set_max_file_bytes(settings.package_uploads.max_bytes).is_err() {
        anyhow::bail!("the package file size limit was set twice");
    }
    let files = settings
        .file_public_origin
        .as_deref()
        .map(|origin| {
            gitea_mcp::files::FilePlane::with_package_staging(
                origin,
                std::time::Duration::from_mins(1),
                settings.max_stored_bytes,
                settings.package_uploads.staging(),
            )
            .map_err(|message| anyhow::anyhow!("file transfers could not start: {message}"))
        })
        .transpose()?;
    let cancellation = CancellationToken::new();
    let app = server::router(&settings, client, token_client, files, &cancellation)?;
    let address: SocketAddr = format!("{}:{}", settings.host, settings.port)
        .parse()
        .context("invalid bind address")?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    let address = listener.local_addr()?;
    tracing::info!(target: "gitea_server::diagnostics", %address, "listening");
    // The approval page trusts only exact proxy socket addresses, so the
    // router needs each connection's peer address.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        cancellation.cancel();
    })
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = ctrl_c => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = ctrl_c.await;
}
