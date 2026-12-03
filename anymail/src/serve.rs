//! Service orchestration: SMTP receiver + delivery queue + metrics endpoint.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use anymail_core::queue::OutboundQueue;
use anymail_core::{build_sender, AnyMailConfig, QueueWorker};
use anymail_smtp::server::{tls_acceptor, SmtpServer};
use anymail_smtp::session::{SessionConfig, SessionContext};
use anymail_smtp::{MailHandler, ReceivePolicy, SpfEvaluator};
use anymail_store::{build_attachment_store, Database, MaildirWriter};
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use tokio::sync::watch;

use crate::metrics::Metrics;

/// Shared state for the HTTP endpoints.
#[derive(Clone)]
struct AppState {
    db: Arc<Database>,
    worker: Arc<QueueWorker<Database>>,
    metrics: Arc<Metrics>,
}

/// Starts every long-running component and blocks until shutdown.
pub async fn run(config_path: &Path) -> Result<()> {
    let config = AnyMailConfig::load(config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;

    tracing::info!(
        backend = anymail_send::BACKEND_NAME,
        config = %config_path.display(),
        "starting AnyMail"
    );

    let db = Arc::new(
        Database::open(&config.store.db_path)
            .with_context(|| format!("opening database {}", config.store.db_path.display()))?,
    );
    let attachments = build_attachment_store(&config.store).context("attachment store")?;
    std::fs::create_dir_all(&config.store.maildir)
        .with_context(|| format!("creating maildir {}", config.store.maildir.display()))?;

    let handler = Arc::new(MailHandler::new(
        Arc::clone(&db),
        MaildirWriter::new(&config.store.maildir),
        attachments,
        config.store.attachment_threshold,
    ));

    let spf = match SpfEvaluator::new() {
        Ok(evaluator) => Some(Arc::new(evaluator)),
        Err(err) => {
            tracing::warn!(error = %err, "SPF evaluation disabled; Authentication-Results will say spf=unknown");
            None
        }
    };

    let tls = match (&config.smtp.tls_cert, &config.smtp.tls_key) {
        (Some(cert), Some(key)) => Some(
            tls_acceptor(cert, key)
                .with_context(|| format!("loading TLS certificate {}", cert.display()))?,
        ),
        _ => {
            tracing::warn!("no [smtp].tls_cert/tls_key configured; STARTTLS is disabled");
            None
        }
    };

    let policy = Arc::new(ReceivePolicy::new(
        config.smtp.clone(),
        config.server.helo_domain.clone(),
    ));
    let session_ctx = Arc::new(SessionContext {
        config: SessionConfig {
            policy,
            tls_offered: tls.is_some(),
        },
        handler,
        db: Arc::clone(&db),
        spf,
    });

    let sender = build_sender(&config).context("building the send backend")?;
    let worker = Arc::new(QueueWorker::new(
        Arc::clone(&db),
        Arc::new(sender),
        config.queue.clone(),
    ));
    let metrics = Metrics::new().context("initialising metrics")?;

    let smtp = SmtpServer::bind(&config.server.listen, session_ctx, tls)
        .await
        .with_context(|| format!("binding SMTP listener on {}", config.server.listen))?;
    tracing::info!(addr = %smtp.local_addr()?, "SMTP receiver listening");

    let (stop_tx, stop_rx) = watch::channel(false);

    let http_state = AppState {
        db: Arc::clone(&db),
        worker: Arc::clone(&worker),
        metrics: Arc::clone(&metrics),
    };
    let http_listen = config.metrics.listen.clone();
    let http_stop = wait_stop(stop_rx.clone());
    let http_task =
        tokio::spawn(async move { serve_http(http_state, http_listen, http_stop).await });

    let worker_stop = wait_stop(stop_rx.clone());
    let worker_task = tokio::spawn({
        let worker = Arc::clone(&worker);
        async move { worker.run_until(worker_stop).await }
    });
    let smtp_task = tokio::spawn(smtp.run(wait_stop(stop_rx.clone())));
    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown signal")?;
    tracing::info!("shutdown requested");
    let _ = stop_tx.send(true);

    let (http_result, _, _) = tokio::join!(http_task, worker_task, smtp_task);
    if let Ok(Err(err)) = http_result {
        tracing::error!(error = %err, "metrics server stopped with an error");
    }
    Ok(())
}

/// Resolves once the shutdown flag is set (or the sender is dropped).
fn wait_stop(mut rx: watch::Receiver<bool>) -> impl std::future::Future<Output = ()> + Send {
    async move {
        loop {
            if *rx.borrow_and_update() {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

async fn serve_http<S>(state: AppState, listen: String, shutdown: S) -> Result<()>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .with_state(state);
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding metrics endpoint on {listen}"))?;
    tracing::info!(addr = %listen, "health/metrics endpoint listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("metrics server failed")?;
    Ok(())
}

async fn healthz(State(state): State<AppState>) -> Response {
    match state.db.stats().await {
        Ok(_) => (StatusCode::OK, "ok").into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("database unavailable: {err}"),
        )
            .into_response(),
    }
}

async fn metrics(State(state): State<AppState>) -> Response {
    if let Ok(stats) = state.db.stats().await {
        state.metrics.refresh(stats, state.worker.counters());
    }
    match state.metrics.encode() {
        Ok(body) => (
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encoding metrics failed: {err}"),
        )
            .into_response(),
    }
}
