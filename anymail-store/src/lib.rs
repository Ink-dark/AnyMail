//! # anymail-store
//!
//! Storage layer for AnyMail:
//! * SQLite metadata ([`db`]): received messages, accounts, greylist and the
//!   outbound delivery queue.
//! * Maildir ([`maildir`]): the raw RFC 5322 message, one file per message,
//!   atomically renamed from `tmp/` to `new/`.
//! * Attachments ([`attachments`]): messages above the configured threshold
//!   get their attachments offloaded to local disk or Aliyun OSS, with the
//!   reference recorded in the metadata DB (FR-R5 / FR-ST1).

pub mod attachments;
pub mod db;
pub mod maildir;

pub use attachments::{
    extract_attachments, offload_attachments, AttachmentStore, LocalAttachmentStore,
    OssAttachmentStore, ParsedAttachment,
};
pub use db::{
    Database, GreylistDecision, IdempotencyRecord, MailboxStatus, OutboundBatchStatus,
    OutboundRecipientStatus, ReceivedMessage, StoreSummary, StoredMessage, SCHEMA_VERSION,
};
pub use maildir::MaildirWriter;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anymail_core::config::StoreConfig;

/// Errors surfaced by the storage layer.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("attachment store error: {0}")]
    Attachment(String),
    #[error("invalid folder name: {0:?}")]
    InvalidFolder(String),
    #[error("{0}")]
    Other(String),
}

/// Result alias for storage operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// A stored attachment reference.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttachmentRef {
    /// Attachment filename (Content-Disposition `filename`).
    pub filename: String,
    /// MIME type, e.g. `application/pdf`.
    pub content_type: String,
    /// Size in bytes.
    pub size: u64,
    /// URI where the content lives (absolute path or `oss://` URL).
    pub uri: String,
}

/// Builds the attachment store described by `[store]` config.
pub fn build_attachment_store(config: &StoreConfig) -> StoreResult<Arc<dyn AttachmentStore>> {
    match config.attachment_store.as_str() {
        "local" => Ok(Arc::new(LocalAttachmentStore::new(
            config.maildir.join("_attachments"),
        ))),
        "oss" => {
            let bucket = config.oss_bucket.as_deref().ok_or_else(|| {
                StoreError::Other("attachment_store = \"oss\" requires store.oss_bucket".into())
            })?;
            Ok(Arc::new(OssAttachmentStore::from_env(
                bucket,
                config.oss_region.as_deref().unwrap_or("oss-cn-hangzhou"),
                config.oss_endpoint.as_deref(),
            )?))
        }
        other => Err(StoreError::Other(format!(
            "unknown store.attachment_store {other:?} (expected \"local\" or \"oss\")"
        ))),
    }
}

/// Canonical maildir directory for a mailbox (`user@domain`).
///
/// Layout: `<root>/<domain>/<user>`, so backups and quota accounting can be
/// done per domain.
pub fn mailbox_dir(maildir_root: &Path, mailbox: &str) -> PathBuf {
    let (user, domain) = mailbox.rsplit_once('@').unwrap_or((mailbox, "unknown"));
    maildir_root.join(sanitize(domain)).join(sanitize(user))
}

/// Filesystem-safe path component (defense against `../` in mailbox names).
///
/// Only a single literal `.`/`..` component is dangerous, so those are
/// rewritten; separators and other odd characters become `_`.
fn sanitize(component: &str) -> String {
    let cleaned: String = component
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    match cleaned.as_str() {
        "" | "." | ".." => "_".to_string(),
        _ => cleaned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_dir_is_sanitized() {
        let root = Path::new("/var/mail");
        assert_eq!(
            mailbox_dir(root, "alice@example.com"),
            PathBuf::from("/var/mail/example.com/alice")
        );
        // Separators cannot introduce new path components.
        let evil = mailbox_dir(root, "../../etc/passwd@evil.com");
        assert!(evil.starts_with(root));
        assert_eq!(evil.components().count(), root.components().count() + 2);
        // A mailbox that would collapse to a traversal component is rewritten.
        assert_eq!(mailbox_dir(root, "x@.."), PathBuf::from("/var/mail/_/x"));
        assert_eq!(mailbox_dir(root, "..@.."), PathBuf::from("/var/mail/_/_"));
        // A local-part without a domain still lands somewhere predictable.
        assert_eq!(
            mailbox_dir(root, "postmaster"),
            PathBuf::from("/var/mail/unknown/postmaster")
        );
    }

    #[test]
    fn oss_store_requires_bucket() {
        let cfg = StoreConfig {
            attachment_store: "oss".into(),
            oss_bucket: None,
            ..StoreConfig::default()
        };
        assert!(build_attachment_store(&cfg).is_err());
    }

    #[test]
    fn unknown_attachment_store_is_rejected() {
        let cfg = StoreConfig {
            attachment_store: "s3".into(),
            ..StoreConfig::default()
        };
        assert!(build_attachment_store(&cfg).is_err());
    }
}
