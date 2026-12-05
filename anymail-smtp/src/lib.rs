//! # anymail-smtp
//!
//! Inbound SMTP (RFC 5321) for AnyMail:
//!
//! * [`server`] — TCP listener, per-connection tasks, optional STARTTLS
//!   (RFC 3207) with a Let's Encrypt certificate chain.
//! * [`session`] — the command state machine (EHLO/MAIL/RCPT/DATA).
//! * [`spf`] — SPF evaluation (RFC 7208) of the envelope sender, whose
//!   verdict is written into an `Authentication-Results` header (FR-R3).
//!
//! Policy implemented by the session:
//! * open-relay defence: only configured local domains are accepted (FR-R4);
//! * greylisting with a 450 soft defer (FR-R6);
//! * messages above `max_message_size` are rejected with 552;
//! * accepted messages are handed to [`MailHandler`], which writes them to
//!   the maildir and records metadata (FR-R5).

pub mod auth;
pub mod filter;
pub mod server;
pub mod session;
pub mod spf;
pub mod submission;

pub use auth::{AuthVerdicts, InboundAuth};
pub use filter::{ClamAvFilter, FilterChain, MessageFilter, RspamdFilter, ScanRequest, Verdict};
pub use server::{tls_acceptor, SmtpServer, TlsError};
pub use session::{SessionConfig, SessionContext, SessionOutcome};
pub use spf::{SpfEvaluator, SpfVerdict};
pub use submission::{
    SubmissionConfig, SubmissionConnection, SubmissionContext, SubmissionOutcome, SubmissionServer,
};

use std::sync::Arc;

use anymail_core::config::SmtpConfig;
use anymail_store::{
    offload_attachments, AttachmentStore, Database, MaildirWriter, ReceivedMessage,
};
use tokio::sync::broadcast;

/// Notification published after a message has been committed to storage.
///
/// Deliberately metadata-only: subscribers learn that a mailbox changed and
/// can fetch the message through IMAP or the future read API. Message bodies
/// never travel through the broadcast channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundEvent {
    pub message_id: i64,
    pub mailbox: String,
    pub sender: String,
    pub subject: String,
    pub size: u64,
    pub received_at: i64,
}

/// A message accepted at the end of DATA.
#[derive(Debug, Clone)]
pub struct IncomingMessage {
    /// Envelope sender (empty string for a null reverse-path).
    pub sender: String,
    /// Accepted local recipients.
    pub recipients: Vec<String>,
    /// Raw RFC 5322 bytes (dot-unstuffed, CRLF line endings).
    pub data: Vec<u8>,
    /// Peer IP address as text.
    pub peer_ip: String,
    /// HELO/EHLO identity announced by the client.
    pub helo: String,
    /// SPF verdict (`pass`, `fail`, `none`, …) or `unknown`.
    pub spf: String,
    /// DKIM verdict (`pass`, `fail`, `none`, …).
    pub dkim: String,
    /// DMARC verdict (`pass`, `fail`, `none`, …).
    pub dmarc: String,
    /// Deliver to the recipient's `Quarantine` folder instead of `INBOX`.
    pub quarantine: bool,
    pub received_at: i64,
}

/// Failure while persisting an accepted message.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HandlerError {
    #[error("local mailbox {0} does not exist")]
    UnknownMailbox(String),
    #[error("mailbox {0} is over quota")]
    QuotaExceeded(String),
    #[error("storage failure: {0}")]
    Storage(String),
}

/// Writes accepted messages to the maildir and metadata database.
pub struct MailHandler {
    db: Arc<Database>,
    maildir: MaildirWriter,
    attachments: Arc<dyn AttachmentStore>,
    attachment_threshold: u64,
    mailbox_quota_bytes: u64,
    events: Option<broadcast::Sender<InboundEvent>>,
}

/// Destination mailbox for a recipient. DMARC-quarantined mail is delivered
/// to a dedicated folder so it can be reviewed without reaching the inbox.
fn mailbox_for(recipient: &str, quarantine: bool) -> String {
    let base = recipient.to_ascii_lowercase();
    if quarantine {
        format!("{base}/Quarantine")
    } else {
        base
    }
}

impl MailHandler {
    /// Builds a handler from the store configuration pieces assembled by the
    /// binary.
    pub fn new(
        db: Arc<Database>,
        maildir: MaildirWriter,
        attachments: Arc<dyn AttachmentStore>,
        attachment_threshold: u64,
        mailbox_quota_bytes: u64,
    ) -> Self {
        Self {
            db,
            maildir,
            attachments,
            attachment_threshold,
            mailbox_quota_bytes,
            events: None,
        }
    }

    /// Publishes an [`InboundEvent`] for every stored recipient. Optional:
    /// when no API listener is configured the channel is absent and delivery
    /// behaves exactly as before.
    pub fn with_events(mut self, events: broadcast::Sender<InboundEvent>) -> Self {
        self.events = Some(events);
        self
    }

    /// Persists one message for every recipient, returning the metadata ids.
    ///
    /// Attachments above the configured threshold are offloaded first
    /// (FR-R5); the message body itself always stays in the maildir.
    pub async fn deliver(&self, msg: IncomingMessage) -> Result<Vec<i64>, HandlerError> {
        let raw = Arc::new(msg.data);
        let attachments = {
            let raw = Arc::clone(&raw);
            let store = Arc::clone(&self.attachments);
            let threshold = self.attachment_threshold;
            tokio::task::spawn_blocking(move || {
                offload_attachments(&raw, threshold, store.as_ref())
            })
            .await
            .map_err(|e| HandlerError::Storage(format!("attachment task panicked: {e}")))?
            .map_err(|e| HandlerError::Storage(e.to_string()))?
        };

        let subject = mail_parser::MessageParser::default()
            .parse(raw.as_slice())
            .and_then(|m| m.subject().map(str::to_owned))
            .unwrap_or_default();

        if self.mailbox_quota_bytes > 0 {
            for recipient in &msg.recipients {
                let mailbox = mailbox_for(recipient, msg.quarantine);
                let usage = self
                    .db
                    .mailbox_usage(&mailbox)
                    .map_err(|e| HandlerError::Storage(e.to_string()))?;
                if usage.saturating_add(raw.len() as u64) > self.mailbox_quota_bytes {
                    return Err(HandlerError::QuotaExceeded(mailbox));
                }
            }
        }

        let mut ids = Vec::with_capacity(msg.recipients.len());
        for recipient in &msg.recipients {
            let mailbox = mailbox_for(recipient, msg.quarantine);
            let path = self
                .maildir
                .deliver(&mailbox, &raw)
                .map_err(|e| HandlerError::Storage(e.to_string()))?;
            let id = self
                .db
                .insert_message(&ReceivedMessage {
                    mailbox: mailbox.clone(),
                    sender: msg.sender.clone(),
                    subject: subject.clone(),
                    message_id: mail_parser::MessageParser::default()
                        .parse(raw.as_slice())
                        .and_then(|m| m.message_id().map(str::to_owned)),
                    maildir_path: path.to_string_lossy().into_owned(),
                    size: raw.len() as u64,
                    spf: Some(msg.spf.clone()),
                    dkim: Some(msg.dkim.clone()),
                    dmarc: Some(msg.dmarc.clone()),
                    attachments: attachments.clone(),
                    received_at: msg.received_at,
                })
                .map_err(|e| HandlerError::Storage(e.to_string()))?;
            if let Some(events) = &self.events {
                // Lagged receivers are expected (slow SSE clients); the
                // broadcast channel already drops the oldest entries.
                let _ = events.send(InboundEvent {
                    message_id: id,
                    mailbox: mailbox.clone(),
                    sender: msg.sender.clone(),
                    subject: subject.clone(),
                    size: raw.len() as u64,
                    received_at: msg.received_at,
                });
            }
            ids.push(id);
        }

        tracing::info!(
            peer = %msg.peer_ip,
            sender = %msg.sender,
            recipients = msg.recipients.len(),
            bytes = raw.len(),
            spf = %msg.spf,
            "message accepted"
        );
        Ok(ids)
    }
}

/// Policy knobs shared by the session and the accept loop.
#[derive(Debug, Clone)]
pub struct ReceivePolicy {
    /// Receiving policy from `[smtp]`.
    pub smtp: SmtpConfig,
    /// Domain announced in the greeting and used for `Received:` headers.
    pub helo_domain: String,
    /// Idle timeout for a single command / DATA line.
    pub idle_timeout: std::time::Duration,
}

impl ReceivePolicy {
    /// Builds the policy from configuration.
    pub fn new(smtp: SmtpConfig, helo_domain: impl Into<String>) -> Self {
        Self {
            smtp,
            helo_domain: helo_domain.into(),
            idle_timeout: std::time::Duration::from_secs(300),
        }
    }

    /// Whether `domain` is one this server accepts mail for.
    pub fn is_local_domain(&self, domain: &str) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.smtp
            .local_domains
            .iter()
            .any(|d| d.to_ascii_lowercase() == domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anymail_store::LocalAttachmentStore;

    #[tokio::test]
    async fn accepted_messages_publish_inbound_events() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_in_memory().unwrap());
        let attachments: Arc<dyn AttachmentStore> =
            Arc::new(LocalAttachmentStore::new(dir.path().join("attachments")));
        let (tx, mut rx) = broadcast::channel(8);
        let handler = MailHandler::new(
            db,
            MaildirWriter::new(dir.path().join("maildir")),
            attachments,
            1024,
            0,
        )
        .with_events(tx);

        let raw = b"From: sender@remote.org\r\nTo: alice@example.com\r\n\
                    Subject: event test\r\n\r\nhello\r\n"
            .to_vec();
        let ids = handler
            .deliver(IncomingMessage {
                sender: "sender@remote.org".into(),
                recipients: vec!["alice@example.com".into()],
                data: raw.clone(),
                peer_ip: "192.0.2.1".into(),
                helo: "remote.org".into(),
                spf: "pass".into(),
                dkim: "none".into(),
                dmarc: "none".into(),
                quarantine: false,
                received_at: 1_700_000_000,
            })
            .await
            .expect("delivery");
        assert_eq!(ids.len(), 1);

        let event = rx.recv().await.expect("event");
        assert_eq!(event.message_id, ids[0]);
        assert_eq!(event.mailbox, "alice@example.com");
        assert_eq!(event.sender, "sender@remote.org");
        assert_eq!(event.subject, "event test");
        assert_eq!(event.size, raw.len() as u64);
    }
}
