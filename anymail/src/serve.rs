//! Service orchestration: SMTP receiver + delivery queue + metrics endpoint.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use anymail_core::queue::OutboundQueue;
use anymail_core::{build_sender, AnyMailConfig, LoginThrottle, QueueWorker};
use anymail_imap::{ImapContext, ImapOptions, ImapServer};
use anymail_smtp::server::{tls_acceptor, SmtpServer};
use anymail_smtp::session::{SessionConfig, SessionContext};
use anymail_smtp::submission::{SubmissionConfig, SubmissionContext, SubmissionServer};
use anymail_smtp::{FilterChain, InboundAuth, MailHandler, ReceivePolicy, SpfEvaluator};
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
    started: std::time::Instant,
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

    // The writer is stateless aside from its root, so one instance can be
    // shared with IMAP while the receiving handler gets its own.
    let imap_maildir = Arc::new(MaildirWriter::new(&config.store.maildir));
    // One bounded bus shared by the SMTP handler (publisher) and the API
    // (subscriber). Slow SSE clients observe a `lagged` marker rather than
    // stalling delivery.
    let (event_tx, _) = tokio::sync::broadcast::channel(1024);
    let handler = Arc::new(
        MailHandler::new(
            Arc::clone(&db),
            MaildirWriter::new(&config.store.maildir),
            attachments,
            config.store.attachment_threshold,
            config.store.mailbox_quota_bytes,
        )
        .with_events(event_tx.clone()),
    );
    let throttle = Arc::new(LoginThrottle::from_config(&config.security));

    // Authentication failures must be fatal, not silently downgraded: an
    // unauthenticated inbox is worse than an unavailable service.
    let spf =
        Some(Arc::new(SpfEvaluator::new().map_err(|err| {
            anyhow::anyhow!("initialising SPF evaluator: {err}")
        })?));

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
    // Refuse to start an authenticated listener that can never authenticate:
    // without TLS and without an explicit plaintext-auth opt-in every AUTH
    // attempt would be rejected.
    if tls.is_none()
        && (!config.submission.allow_plaintext_auth || !config.imap.allow_plaintext_auth)
    {
        anyhow::bail!(
            "no TLS certificate configured ([smtp].tls_cert/tls_key): submission/IMAP would \
             reject every authentication attempt. Configure TLS or set \
             allow_plaintext_auth = true for local testing."
        );
    }

    let auth = Some(Arc::new(InboundAuth::new().map_err(|err| {
        anyhow::anyhow!("initialising DKIM/DMARC verifier: {err}")
    })?));

    let policy = Arc::new(ReceivePolicy::new(
        config.smtp.clone(),
        config.server.helo_domain.clone(),
    ));
    let filters = FilterChain::from_config(&config.filter)
        .map_err(|error| anyhow::anyhow!("configuring content filters: {error}"))?;
    let session_ctx = Arc::new(SessionContext {
        config: SessionConfig {
            policy,
            tls_offered: tls.is_some(),
        },
        handler,
        db: Arc::clone(&db),
        spf,
        auth,
        filters,
    });

    let sender = build_sender(&config).context("building the send backend")?;
    let mut queue_config = config.queue.clone();
    if queue_config.bounce_from.is_none() {
        queue_config.bounce_from = Some(format!("MAILER-DAEMON@{}", config.server.helo_domain));
    }
    let worker = Arc::new(QueueWorker::new(
        Arc::clone(&db),
        Arc::new(sender),
        queue_config,
    ));
    let metrics = Metrics::new().context("initialising metrics")?;

    let submission_ctx = Arc::new(SubmissionContext {
        config: SubmissionConfig {
            max_message_size: config.submission.max_message_size as usize,
            allow_plaintext_auth: config.submission.allow_plaintext_auth,
        },
        db: Arc::clone(&db),
        helo_domain: config.server.helo_domain.clone(),
        tls_offered: tls.is_some(),
        throttle: Arc::clone(&throttle),
    });
    let imap_ctx = Arc::new(ImapContext {
        options: ImapOptions {
            max_append_size: config.imap.max_append_size as usize,
            allow_plaintext_auth: config.imap.allow_plaintext_auth,
            tls_offered: tls.is_some(),
            helo_domain: config.server.helo_domain.clone(),
        },
        db: Arc::clone(&db),
        maildir: imap_maildir,
        throttle,
    });

    let smtp = SmtpServer::bind(&config.server.listen, session_ctx, tls.clone())
        .await
        .with_context(|| format!("binding SMTP listener on {}", config.server.listen))?
        .with_connection_limits(
            config.smtp.max_connections,
            config.smtp.max_connections_per_ip,
        )
        .with_rejections(metrics.rejection_counter());
    tracing::info!(addr = %smtp.local_addr()?, "SMTP receiver listening");

    let submission = SubmissionServer::bind(&config.submission.listen, submission_ctx, tls.clone())
        .await
        .with_context(|| {
            format!(
                "binding submission listener on {}",
                config.submission.listen
            )
        })?
        .with_connection_limits(
            config.submission.max_connections,
            config.submission.max_connections_per_ip,
        )
        .with_rejections(metrics.rejection_counter());
    tracing::info!(addr = %submission.local_addr()?, "submission listener listening");

    let imap = ImapServer::bind(&config.imap.listen, Arc::clone(&imap_ctx), tls.clone())
        .await
        .with_context(|| format!("binding IMAP listener on {}", config.imap.listen))?
        .with_connection_limits(
            config.imap.max_connections,
            config.imap.max_connections_per_ip,
        )
        .with_rejections(metrics.rejection_counter());
    tracing::info!(addr = %imap.local_addr()?, "IMAP listener listening");

    let imaps = match (&config.imap.imaps_listen, &tls) {
        (Some(addr), Some(acceptor)) => {
            let server = ImapServer::bind_implicit(addr, Arc::clone(&imap_ctx), acceptor.clone())
                .await
                .with_context(|| format!("binding IMAPS listener on {addr}"))?
                .with_connection_limits(
                    config.imap.max_connections,
                    config.imap.max_connections_per_ip,
                )
                .with_rejections(metrics.rejection_counter());
            tracing::info!(addr = %server.local_addr()?, "IMAPS listener listening");
            Some(server)
        }
        (Some(addr), None) => {
            tracing::warn!(addr = %addr, "[imap].imaps_listen ignored without TLS");
            None
        }
        _ => None,
    };

    let (stop_tx, stop_rx) = watch::channel(false);

    let http_state = AppState {
        db: Arc::clone(&db),
        worker: Arc::clone(&worker),
        metrics: Arc::clone(&metrics),
        started: std::time::Instant::now(),
    };
    let http_listen = config.metrics.listen.clone();
    let http_stop = wait_stop(stop_rx.clone());
    let http_task =
        tokio::spawn(async move { serve_http(http_state, http_listen, http_stop).await });

    // The API is opt-in: without configured bearer tokens there is no
    // listener, so an empty `[api]` section cannot accidentally expose a
    // send endpoint.
    let api_task = if config.api.enabled() {
        let api_state = crate::api::state(Arc::clone(&db), config.api.clone())
            .with_events(event_tx.clone())
            .with_app_config(config.clone())
            .with_runtime(Arc::clone(&metrics), Arc::clone(&worker));
        let api_listen = config.api.listen.clone();
        let read_state = crate::status_surface::HttpState::new(
            Arc::clone(&db),
            Arc::new(crate::status_surface::LiveWorker::new(
                Arc::clone(&worker),
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
            )),
            Arc::clone(&metrics),
            Arc::new(config.clone()),
            crate::status_surface::SendProbe::from_config(&config),
        );
        let app = crate::api::router(api_state)
            .merge(crate::read_api::api_router(Arc::clone(&read_state)))
            .merge(crate::status_surface::status_router(read_state));
        Some(tokio::spawn(crate::api::serve_router(
            app,
            api_listen,
            wait_stop(stop_rx.clone()),
        )))
    } else {
        tracing::info!("[api] has no tokens; HTTP API disabled");
        None
    };

    let worker_stop = wait_stop(stop_rx.clone());
    let worker_task = tokio::spawn({
        let worker = Arc::clone(&worker);
        async move { worker.run_until(worker_stop).await }
    });
    let smtp_task = tokio::spawn(smtp.run(wait_stop(stop_rx.clone())));
    let submission_task = tokio::spawn(submission.run(wait_stop(stop_rx.clone())));
    let imap_task = tokio::spawn(imap.run(wait_stop(stop_rx.clone())));
    let imaps_task = imaps.map(|server| tokio::spawn(server.run(wait_stop(stop_rx.clone()))));

    // Greylist rows are only useful for a few days; purge them periodically
    // so the table (and every RCPT lookup) does not grow without bound.
    let purge_db = Arc::clone(&db);
    let purge_stop = stop_rx.clone();
    let dead_retention = Duration::from_secs(config.queue.dead_retention_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(3600));
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match purge_db.purge_greylist(Duration::from_secs(7 * 24 * 3600)) {
                        Ok(removed) if removed > 0 => {
                            tracing::info!(removed, "purged expired greylist entries");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "greylist purge failed"),
                    }
                    match purge_db.purge_dead(dead_retention) {
                        Ok(removed) if removed > 0 => {
                            tracing::info!(removed, "purged expired dead queue rows");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "dead queue purge failed"),
                    }
                    match purge_db.purge_idempotency() {
                        Ok(removed) if removed > 0 => {
                            tracing::info!(removed, "purged expired idempotency records");
                        }
                        Ok(_) => {}
                        Err(err) => tracing::warn!(error = %err, "idempotency purge failed"),
                    }
                }
                _ = wait_stop(purge_stop.clone()) => break,
            }
        }
    });

    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown signal")?;
    tracing::info!("shutdown requested");
    let _ = stop_tx.send(true);

    let (http_result, worker_result, smtp_result, submission_result, imap_result) = tokio::join!(
        http_task,
        worker_task,
        smtp_task,
        submission_task,
        imap_task
    );
    match http_result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            tracing::error!(task = "metrics", error = %err, "task stopped with an error")
        }
        Err(err) => {
            tracing::error!(task = "metrics", error = %err, "task panicked or was cancelled")
        }
    }
    log_join("queue worker", worker_result);
    log_join("smtp", smtp_result);
    log_join("submission", submission_result);
    log_join("imap", imap_result);
    if let Some(task) = imaps_task {
        log_join("imaps", task.await);
    }
    if let Some(task) = api_task {
        log_join("api", task.await);
    }
    Ok(())
}

/// Surfaces a listener/worker that panicked or was cancelled instead of
/// silently dropping its join result.
fn log_join<T>(name: &str, result: Result<T, tokio::task::JoinError>) {
    if let Err(err) = result {
        tracing::error!(task = name, error = %err, "task panicked or was cancelled");
    }
}

/// Resolves once the shutdown flag is set (or the sender is dropped).
async fn wait_stop(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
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
        .route("/status/live", get(status_live))
        .route("/status/ready", get(status_ready))
        .route("/status/startup", get(status_startup))
        .route("/status/summary", get(status_summary))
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

/// Liveness: the process is running. Never touches the database, so a
/// transient storage stall cannot restart a healthy process.
async fn status_live() -> Response {
    (StatusCode::OK, "ok").into_response()
}

/// Builds a JSON response without axum's optional `json` feature.
fn json_response(status: StatusCode, value: serde_json::Value) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Readiness: traffic can be served, which requires a working database.
async fn status_ready(State(state): State<AppState>) -> Response {
    match state.db.stats().await {
        Ok(stats) => json_response(
            StatusCode::OK,
            serde_json::json!({
                "ready": true,
                "queue_pending": stats.pending,
                "queue_dead": stats.dead,
            }),
        ),
        Err(err) => json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({ "ready": false, "error": err.to_string() }),
        ),
    }
}

/// Startup probe: reports how long this process has been up.
async fn status_startup(State(state): State<AppState>) -> Response {
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "started": true,
            "version": env!("CARGO_PKG_VERSION"),
            "uptime_secs": state.started.elapsed().as_secs(),
        }),
    )
}

/// Human/machine readable overview for dashboards.
async fn status_summary(State(state): State<AppState>) -> Response {
    let queue = match state.db.stats().await {
        Ok(stats) => serde_json::json!({
            "pending": stats.pending,
            "sent": stats.sent,
            "dead": stats.dead,
        }),
        Err(err) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": err.to_string() }),
            )
        }
    };
    let store = match state.db.summary() {
        Ok(summary) => serde_json::json!({
            "messages": summary.messages,
            "accounts": summary.accounts,
            "message_bytes": summary.message_bytes,
        }),
        Err(err) => {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({ "error": err.to_string() }),
            )
        }
    };
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "backend": anymail_send::BACKEND_NAME,
            "uptime_secs": state.started.elapsed().as_secs(),
            "queue": queue,
            "store": store,
        }),
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_core::{build_sender, AnyMailConfig, QueueWorker};

    fn state() -> AppState {
        let db = Arc::new(Database::open_in_memory().unwrap());
        let mut config = AnyMailConfig::default();
        config.send.direct.dkim_selector = None;
        #[cfg(feature = "backend-directmail")]
        {
            config.send.backend = anymail_core::SendBackend::DirectMail;
            config.send.directmail.token = Some("test-token".into());
        }
        let sender = build_sender(&config).expect("sender");
        let worker = Arc::new(QueueWorker::new(
            Arc::clone(&db),
            Arc::new(sender),
            config.queue.clone(),
        ));
        AppState {
            db,
            worker,
            metrics: Metrics::new().unwrap(),
            started: std::time::Instant::now(),
        }
    }

    async fn body_of(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[tokio::test]
    async fn probes_report_liveness_readiness_and_summary() {
        use axum::extract::State;

        let state = state();
        assert_eq!(status_live().await.status(), StatusCode::OK);

        let response = status_ready(State(state.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(body_of(response).await.contains("\"ready\":true"));

        let response = status_startup(State(state.clone())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(body_of(response).await.contains("\"started\":true"));

        let response = status_summary(State(state)).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_of(response).await;
        assert!(body.contains("\"messages\":0"), "{body}");
        assert!(body.contains("\"queue\""), "{body}");
    }
}
