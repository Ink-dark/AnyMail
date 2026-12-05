//! Service orchestration: SMTP receiver + delivery queue + metrics endpoint.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use anymail_core::{build_sender, AnyMailConfig, LoginThrottle, QueueWorker};
use anymail_imap::{ImapContext, ImapOptions, ImapServer};
use anymail_smtp::server::{tls_acceptor, SmtpServer};
use anymail_smtp::session::{SessionConfig, SessionContext};
use anymail_smtp::submission::{SubmissionConfig, SubmissionContext, SubmissionServer};
use anymail_smtp::{InboundAuth, MailHandler, ReceivePolicy, SpfEvaluator};
use anymail_store::{build_attachment_store, Database, MaildirWriter};
use axum::Router;
use tokio::sync::watch;

use crate::http::{HttpState, LiveWorker, SendProbe};
use crate::metrics::Metrics;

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

    let config = Arc::new(config);
    if config.api.admin_token.is_none() {
        tracing::warn!(
            "/_ops has no [api].admin_token configured; only loopback peers are accepted"
        );
    }
    let worker_alive = Arc::new(AtomicBool::new(true));
    let state = HttpState::new(
        Arc::clone(&db),
        Arc::new(LiveWorker::new(
            Arc::clone(&worker),
            Arc::clone(&worker_alive),
        )),
        Arc::clone(&metrics),
        Arc::clone(&config),
        SendProbe::from_config(&config),
    );

    let api_listen = config.api.listen.clone();
    let api_task = tokio::spawn({
        let router = crate::http::status_router(Arc::clone(&state))
            .merge(crate::api::api_router(Arc::clone(&state)));
        let shutdown = wait_stop(stop_rx.clone());
        async move { serve_http(router, api_listen, shutdown, "api").await }
    });
    let ops_listen = config.metrics.listen.clone();
    let ops_task = tokio::spawn({
        let router = crate::http::ops_router(Arc::clone(&state));
        let shutdown = wait_stop(stop_rx.clone());
        async move { serve_http(router, ops_listen, shutdown, "ops").await }
    });

    let worker_stop = wait_stop(stop_rx.clone());
    let worker_task = tokio::spawn({
        let worker = Arc::clone(&worker);
        let alive = Arc::clone(&worker_alive);
        async move {
            worker.run_until(worker_stop).await;
            alive.store(false, Ordering::Relaxed);
        }
    });
    let smtp_task = tokio::spawn(smtp.run(wait_stop(stop_rx.clone())));
    let submission_task = tokio::spawn(submission.run(wait_stop(stop_rx.clone())));
    let imap_task = tokio::spawn(imap.run(wait_stop(stop_rx.clone())));
    let imaps_task = imaps.map(|server| tokio::spawn(server.run(wait_stop(stop_rx.clone()))));

    // Greylist rows are only useful for a few days; purge them periodically
    // so the table (and every RCPT lookup) does not grow without bound. Dead
    // queue rows are retained for diagnosis, then dropped by the same tick.
    let purge_db = Arc::clone(&db);
    let purge_stop = stop_rx.clone();
    let dead_retention = config.queue.dead_retention_secs;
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
                    if dead_retention > 0 {
                        match purge_db
                            .purge_dead_older_than(Duration::from_secs(dead_retention))
                            .await
                        {
                            Ok(removed) if removed > 0 => {
                                tracing::info!(removed, "purged expired dead queue rows");
                            }
                            Ok(_) => {}
                            Err(err) => tracing::warn!(error = %err, "dead queue purge failed"),
                        }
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

    let (api_result, ops_result, worker_result, smtp_result, submission_result, imap_result) = tokio::join!(
        api_task,
        ops_task,
        worker_task,
        smtp_task,
        submission_task,
        imap_task
    );
    log_join("api", api_result);
    log_join("ops", ops_result);
    log_join("queue worker", worker_result);
    log_join("smtp", smtp_result);
    log_join("submission", submission_result);
    log_join("imap", imap_result);
    if let Some(task) = imaps_task {
        log_join("imaps", task.await);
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

/// Serves one HTTP router until `shutdown` fires.
async fn serve_http<S>(
    router: Router,
    listen: String,
    shutdown: S,
    name: &'static str,
) -> Result<()>
where
    S: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .with_context(|| format!("binding {name} endpoint on {listen}"))?;
    tracing::info!(addr = %listen, name, "HTTP endpoint listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .with_context(|| format!("{name} server failed"))?;
    Ok(())
}
