//! Service orchestration: SMTP receiver + delivery queue + metrics endpoint.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use anymail_core::queue::OutboundQueue;
use anymail_core::{build_sender, AnyMailConfig, LoginThrottle, QueueWorker};
use anymail_imap::{ImapContext, ImapOptions, ImapServer};
use anymail_smtp::server::{tls_acceptor, SmtpServer};
use anymail_smtp::session::{SessionConfig, SessionContext};
use anymail_smtp::submission::{SubmissionConfig, SubmissionContext, SubmissionServer};
use anymail_smtp::{InboundAuth, MailHandler, ReceivePolicy, SpfEvaluator};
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

    // The writer is stateless aside from its root, so one instance can be
    // shared with IMAP while the receiving handler gets its own.
    let imap_maildir = Arc::new(MaildirWriter::new(&config.store.maildir));
    let handler = Arc::new(MailHandler::new(
        Arc::clone(&db),
        MaildirWriter::new(&config.store.maildir),
        attachments,
        config.store.attachment_threshold,
        config.store.mailbox_quota_bytes,
    ));
    let throttle = Arc::new(LoginThrottle::from_config(&config.security));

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

    let auth = match InboundAuth::new() {
        Ok(auth) => Some(Arc::new(auth)),
        Err(err) => {
            tracing::warn!(error = %err, "DKIM/DMARC verification disabled");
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
        auth,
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
        .with_context(|| format!("binding SMTP listener on {}", config.server.listen))?;
    tracing::info!(addr = %smtp.local_addr()?, "SMTP receiver listening");

    let submission = SubmissionServer::bind(&config.submission.listen, submission_ctx, tls.clone())
        .await
        .with_context(|| {
            format!(
                "binding submission listener on {}",
                config.submission.listen
            )
        })?;
    tracing::info!(addr = %submission.local_addr()?, "submission listener listening");

    let imap = ImapServer::bind(&config.imap.listen, Arc::clone(&imap_ctx), tls.clone())
        .await
        .with_context(|| format!("binding IMAP listener on {}", config.imap.listen))?;
    tracing::info!(addr = %imap.local_addr()?, "IMAP listener listening");

    let imaps = match (&config.imap.imaps_listen, &tls) {
        (Some(addr), Some(acceptor)) => {
            let server = ImapServer::bind_implicit(addr, Arc::clone(&imap_ctx), acceptor.clone())
                .await
                .with_context(|| format!("binding IMAPS listener on {addr}"))?;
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
    let submission_task = tokio::spawn(submission.run(wait_stop(stop_rx.clone())));
    let imap_task = tokio::spawn(imap.run(wait_stop(stop_rx.clone())));
    let imaps_task = imaps.map(|server| tokio::spawn(server.run(wait_stop(stop_rx.clone()))));

    tokio::signal::ctrl_c()
        .await
        .context("waiting for shutdown signal")?;
    tracing::info!("shutdown requested");
    let _ = stop_tx.send(true);

    let (http_result, _, _, _, _) = tokio::join!(
        http_task,
        worker_task,
        smtp_task,
        submission_task,
        imap_task
    );
    if let Some(task) = imaps_task {
        let _ = task.await;
    }
    if let Ok(Err(err)) = http_result {
        tracing::error!(error = %err, "metrics server stopped with an error");
    }
    Ok(())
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
