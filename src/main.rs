use std::io::IsTerminal;
use std::time::Duration;

use anyhow::Context;
use authforge::config::Config;
use authforge::router::build_router;
use authforge::state::AppState;
use sqlx::postgres::PgPoolOptions;
use tracing_subscriber::EnvFilter;

/// How long requests and emails may take to finish once the server is told to stop.
/// Platforms usually kill it after 30 seconds.
const DRAIN_TIME: Duration = Duration::from_secs(20);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,sqlx=warn"));
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::stdout().is_terminal());
    if std::env::var("LOG_FORMAT").is_ok_and(|v| v == "json") {
        logs.json().init();
    } else {
        logs.init();
    }

    let config = Config::from_env()?;
    let db = PgPoolOptions::new()
        .max_connections(config.database_max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context("could not connect to the database")?;
    authforge::migrator()
        .run(&db)
        .await
        .context("could not update the database schema")?;

    let address = format!("{}:{}", config.host, config.port);
    let state = AppState::new(db.clone(), config).await?;
    if state.config.admin_api_key.is_none() {
        tracing::warn!("ADMIN_API_KEY is not set: apps can't be registered or changed");
    }

    let listener = tokio::net::TcpListener::bind(&address)
        .await
        .with_context(|| format!("could not listen on {address}"))?;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "listening on http://{}",
        listener.local_addr()?
    );

    let (stopping, mut stopped) = tokio::sync::watch::channel(false);
    let server =
        axum::serve(listener, build_router(state.clone())).with_graceful_shutdown(async move {
            stop_signal().await;
            tracing::info!("stopping: finishing what is under way");
            let _ = stopping.send(true);
        });
    let drained = async {
        server.await?;
        state.finish().await;
        anyhow::Ok(())
    };
    let too_long = async {
        let _ = stopped.wait_for(|s| *s).await;
        tokio::time::sleep(DRAIN_TIME).await;
    };
    tokio::select! {
        result = drained => result?,
        () = too_long => tracing::warn!("gave up waiting for requests to finish"),
    }
    db.close().await;
    Ok(())
}

async fn stop_signal() {
    let interrupt = async { tokio::signal::ctrl_c().await.expect("Ctrl+C handler") };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        signal(SignalKind::terminate())
            .expect("SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { () = interrupt => {}, () = terminate => {} }
}
