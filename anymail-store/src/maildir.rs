//! Maildir writer (the spool for raw RFC 5322 messages).
//!
//! Delivery is the classic maildir dance: write to `tmp/`, `fsync`, then
//! `rename(2)` into `new/`. The rename is atomic, so a reader never observes
//! a half-written message.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{mailbox_dir, StoreError, StoreResult};

/// Validates one IMAP folder path and returns its Maildir++ directory name.
///
/// `Archive/2025` becomes `.Archive.2025`. Empty hierarchy levels and the
/// literal `.`/`..` levels are rejected: a folder of `.` would otherwise
/// produce `..` and resolve to the account's parent directory.
pub fn folder_maildir_name(folder: &str) -> StoreResult<String> {
    if folder.is_empty() {
        return Err(StoreError::InvalidFolder(folder.to_string()));
    }
    let mut name = String::with_capacity(folder.len() + 1);
    name.push('.');
    for (index, segment) in folder.split('/').enumerate() {
        if !is_valid_folder_segment(segment) {
            return Err(StoreError::InvalidFolder(folder.to_string()));
        }
        if index > 0 {
            name.push('.');
        }
        name.push_str(segment);
    }
    Ok(name)
}

fn is_valid_folder_segment(segment: &str) -> bool {
    !segment.is_empty() && segment != "." && segment != ".." && !segment.contains('\0')
}

/// Writes messages into a maildir tree rooted at `root`.
pub struct MaildirWriter {
    root: PathBuf,
    counter: AtomicU64,
    hostname: String,
}

impl MaildirWriter {
    /// Creates a writer for the given maildir root (directories are created
    /// lazily on the first delivery).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let hostname = std::env::var("HOSTNAME")
            .ok()
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "localhost".to_string());
        Self {
            root: root.into(),
            counter: AtomicU64::new(0),
            hostname: hostname
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect(),
        }
    }

    /// Maildir root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Creates the `tmp`/`new`/`cur` triplet for a mailbox and returns the
    /// mailbox directory.
    pub fn ensure_maildir(&self, mailbox: &str) -> StoreResult<PathBuf> {
        self.ensure_folder(mailbox, None)
    }

    /// Directory of a folder inside an account's maildir.
    ///
    /// `folder` is the IMAP path relative to the account (e.g. `Archive/2025`);
    /// `None` is the INBOX itself. Folders use the Maildir++ convention: a
    /// leading dot and `.` as the hierarchy separator.
    ///
    /// The folder path is validated first: every hierarchy level must be a
    /// non-empty component that is neither `.` nor `..`, so a crafted name
    /// such as `.` cannot resolve to the account's parent directory.
    pub fn folder_dir(&self, mailbox: &str, folder: Option<&str>) -> StoreResult<PathBuf> {
        let base = mailbox_dir(&self.root, mailbox);
        match folder {
            None => Ok(base),
            Some(folder) => Ok(base.join(folder_maildir_name(folder)?)),
        }
    }

    /// Creates the triplet for `folder` and returns its directory.
    pub fn ensure_folder(&self, mailbox: &str, folder: Option<&str>) -> StoreResult<PathBuf> {
        let dir = self.folder_dir(mailbox, folder)?;
        for sub in ["tmp", "new", "cur"] {
            std::fs::create_dir_all(dir.join(sub))?;
        }
        // Defense in depth: after the directories exist, the canonical path
        // must still be inside the account directory (catches symlinks and
        // any validation gap in `folder_dir`).
        let base = mailbox_dir(&self.root, mailbox);
        let canonical_dir = dir.canonicalize()?;
        let canonical_base = base.canonicalize()?;
        if !canonical_dir.starts_with(&canonical_base) {
            return Err(StoreError::InvalidFolder(
                folder.unwrap_or_default().to_string(),
            ));
        }
        Ok(dir)
    }

    /// Delivers `raw` into `mailbox` and returns the absolute path of the
    /// resulting file in `new/`.
    pub fn deliver(&self, mailbox: &str, raw: &[u8]) -> StoreResult<PathBuf> {
        self.deliver_to(mailbox, None, raw)
    }

    /// Delivers `raw` into a folder of `mailbox`.
    pub fn deliver_to(
        &self,
        mailbox: &str,
        folder: Option<&str>,
        raw: &[u8],
    ) -> StoreResult<PathBuf> {
        let dir = self.ensure_folder(mailbox, folder)?;
        let name = self.unique_name();
        let tmp = dir.join("tmp").join(&name);
        let dest = dir.join("new").join(&name);

        {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(raw)?;
            // Durability before the rename: otherwise a crash can leave an
            // empty file in new/.
            file.sync_all()?;
        }

        match std::fs::rename(&tmp, &dest) {
            Ok(()) => {
                // The rename itself is atomic, but it must be flushed to
                // disk before the metadata row is committed; otherwise a
                // power loss can leave a message row pointing at no file.
                if let Ok(dir_handle) = std::fs::File::open(dir.join("new")) {
                    let _ = dir_handle.sync_all();
                }
                Ok(dest)
            }
            Err(e) => {
                // Best effort cleanup; the message never became visible.
                let _ = std::fs::remove_file(&tmp);
                Err(StoreError::Io(e))
            }
        }
    }

    /// Reads a previously delivered message.
    pub fn read(&self, path: impl AsRef<Path>) -> StoreResult<Vec<u8>> {
        Ok(std::fs::read(path)?)
    }

    /// Unique maildir filename: `<secs>.<nanos>_<pid>_<counter>.<host>`.
    ///
    /// Maildir requires names that are unique even with multiple processes
    /// delivering concurrently to the same mailbox.
    fn unique_name(&self) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        format!(
            "{}.{:09}_M{}N{}.{}",
            now.as_secs(),
            now.subsec_nanos(),
            std::process::id(),
            seq,
            self.hostname
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn delivers_into_new_and_is_readable() {
        let dir = tempfile::tempdir().unwrap();
        let maildir = MaildirWriter::new(dir.path());
        let path = maildir
            .deliver("alice@example.com", b"Subject: hi\r\n\r\nbody\r\n")
            .unwrap();

        assert!(path.starts_with(dir.path().join("example.com/alice/new")));
        assert_eq!(maildir.read(&path).unwrap(), b"Subject: hi\r\n\r\nbody\r\n");
        // tmp must be empty after a successful delivery.
        let tmp = dir.path().join("example.com/alice/tmp");
        assert_eq!(std::fs::read_dir(tmp).unwrap().count(), 0);
    }

    #[test]
    fn names_are_unique_across_threads() {
        let dir = tempfile::tempdir().unwrap();
        let maildir = Arc::new(MaildirWriter::new(dir.path()));
        let mut handles = Vec::new();
        for i in 0..8 {
            let maildir = Arc::clone(&maildir);
            handles.push(std::thread::spawn(move || {
                maildir
                    .deliver("bob@example.com", format!("msg {i}").as_bytes())
                    .unwrap()
            }));
        }
        let mut paths: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 8);
    }

    #[test]
    fn folder_names_are_validated_per_level() {
        assert_eq!(
            folder_maildir_name("Archive/2025").unwrap(),
            ".Archive.2025"
        );
        for bad in [".", "..", "/", "a//b", "a/.", "a/../b", "./a", ""] {
            assert!(
                matches!(folder_maildir_name(bad), Err(StoreError::InvalidFolder(_))),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn traversal_folder_cannot_escape_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let maildir = MaildirWriter::new(dir.path());
        let account = dir.path().join("example.com/alice");
        std::fs::create_dir_all(&account).unwrap();
        let victim = dir.path().join("example.com/bob");
        std::fs::create_dir_all(victim.join("new")).unwrap();

        for bad in [".", "..", "a/../../b"] {
            let err = maildir.folder_dir("alice@example.com", Some(bad));
            assert!(err.is_err(), "{bad:?} must not resolve");
            assert!(maildir
                .ensure_folder("alice@example.com", Some(bad))
                .is_err());
            assert!(maildir
                .deliver_to("alice@example.com", Some(bad), b"x")
                .is_err());
        }
        // The sibling account directory was untouched.
        assert!(victim.join("new").is_dir());
    }

    #[test]
    fn concurrent_mailboxes_are_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let maildir = MaildirWriter::new(dir.path());
        let a = maildir.deliver("a@one.test", b"a").unwrap();
        let b = maildir.deliver("a@two.test", b"b").unwrap();
        assert!(a.starts_with(dir.path().join("one.test/a")));
        assert!(b.starts_with(dir.path().join("two.test/a")));
    }
}
