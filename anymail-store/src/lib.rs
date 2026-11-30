//! # anymail-store
//!
//! Storage layer for AnyMail:
//! * SQLite metadata ([`db`]): received messages, accounts, greylist, and
//!   the outbound queue.
//! * Maildir ([`maildir`]): RFC-compliant message spool per mailbox.
//! * Attachments ([`attachments`]): messages > threshold bytes get their
//!   large attachments offloaded to local disk or Aliyun OSS, with
//!   references recorded in the metadata DB (FR-R5/FR-ST1).

pub mod attachments;
pub mod db;
pub mod maildir;

pub use attachments::{AttachmentStore, LocalAttachmentStore, OssAttachmentStore};
pub use db::Database;
pub use maildir::MaildirWriter;

use std::path::PathBuf;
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
    #[error("{0}")]
    Other(String),
}

/// Result alias for storage operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// A stored attachment reference.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttachmentRef {
    /// Attachment filename (Content-Disposition).
    pub filename: String,
    /// Content type.
    pub content_type: String,
    /// Size in bytes.
    pub size: u64,
    /// URI where the content lives (file path or OSS URL).
    pub uri: String,
}

/// Builds the attachment store described by `[store]` config.
pub fn build_attachment_store(config: &StoreConfig) -> Result<Arc<dyn AttachmentStore>, StoreError> {
    match config.attachment_store.as_str() {
        "local" => Ok(Arc::new(LocalAttachmentStore::new(
            config.maildir.join("_attachments"),
        ))),
        "oss" => {
            let bucket = config.oss_bucket.as_deref().ok_or_else(|| {
                StoreError::Other("attachment_store = oss requires store.oss_bucket".into())
            })?;
            let region = config.oss_region.as_deref().unwrap_or("oss-cn-hangzhou");
            Ok(Arc::new(OssAttachmentStore::new(bucket, region, config.oss_endpoint.as_deref())))
        }
        other => Err(StoreError::Other(format!(
            "unknown attachment_store {other:?} (expected \"local\" or \"oss\")"
        ))),
    }
}

/// Canonical maildir path for a mailbox (`user@domain`): keeps one
/// directory per domain, one per user, matching maildir conventions.
pub fn mailbox_dir(maildir_root: &std::path::Path, mailbox: &str) -> PathBuf {
    let (user, domain) = mailbox
        .rsplit_once('@')
        .unwrap_or((mailbox, "unknown"));
    maildir_root.join(sanitize(domain)).join(sanitize(user))
}

/// Filesystem-safe component (defense against `../` style mailbox names).
fn sanitize(component: &str) -> String {
    component
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_dir_is_sanitized() {
        let root = PathBuf::from("/var/mail");
        assert_eq!(
            mailbox_dir(&root, "alice@example.com"),
            PathBuf::from("/var/mail/example.com/alice")
        );
        assert_eq!(
            mailbox_dir(&root, "../../etc/passwd@evil.com"),
            PathBuf::from("/var/mail/evil.com/______etc_passwd")
        );
    }
}
