//! Maildir writer implementing the classic Maildir protocol
//! (tmp → new → cur, unique file names, delivery via hard-link-atomic
//! rename).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::StoreResult;

/// Counter making file names unique within a process.
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes messages into a per-mailbox Maildir hierarchy:
/// `<root>/<domain>/<user>/{tmp,new,cur}`.
pub struct MaildirWriter {
    root: PathBuf,
    hostname: String,
}

impl MaildirWriter {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            hostname: hostname(),
        }
    }

    /// Ensures the Maildir structure exists for `mailbox` and stores the
    /// raw message in `new/`. Returns the absolute path of the stored file.
    pub fn deliver(&self, mailbox: &str, raw: &[u8]) -> StoreResult<PathBuf> {
        let dir = crate::mailbox_dir(&self.root, mailbox);
        let tmp = dir.join("tmp");
        let new = dir.join("new");
        std::fs::create_dir_all(&tmp)?;
        std::fs::create_dir_all(&new)?;

        let name = format!(
            "{}.M{}P{}.Q{}.{}",
            unix_time(),
            chrono::Utc::now().timestamp_subsec_micros(),
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            self.hostname
        );

        // 1. write to tmp (fsync'd)
        let tmp_path = tmp.join(&name);
        {
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(raw)?;
            f.sync_all()?;
        }

        // 2. link into new (atomic within the same filesystem)
        let new_path = new.join(&name);
        if std::fs::hard_link(&tmp_path, &new_path).is_err() {
            // cross-device fallback: plain rename still gives us the
            // tmp->new atomicity guarantee on the same FS only; log loudly.
            std::fs::rename(&tmp_path, &new_path)?;
        }
        let _ = std::fs::remove_file(&tmp_path);

        Ok(new_path)
    }

    /// Reads back a stored message.
    pub fn read(&self, path: impl AsRef<Path>) -> StoreResult<Vec<u8>> {
        Ok(std::fs::read(path)?)
    }
}

fn unix_time() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros())
        .unwrap_or(0)
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|_| "anymail".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deliver_and_read_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("anymail-md-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let writer = MaildirWriter::new(&tmp);
        let path = writer
            .deliver("alice@example.com", b"Subject: x\r\n\r\nhello")
            .expect("deliver");
        assert!(path.starts_with(tmp.join("example.com/alice/new")));
        let content = writer.read(&path).expect("read");
        assert!(content.ends_with(b"hello"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unique_names() {
        let tmp = std::env::temp_dir().join(format!("anymail-md2-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let writer = MaildirWriter::new(&tmp);
        let p1 = writer.deliver("a@b.com", b"1").expect("d1");
        let p2 = writer.deliver("a@b.com", b"2").expect("d2");
        assert_ne!(p1, p2);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
