//! SQLite metadata store.
//!
//! One connection behind a mutex: SQLite writes are serialized anyway, and
//! every query here is short. Async callers (the queue worker) hand the work
//! to `spawn_blocking` so the runtime is never blocked on disk I/O.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anymail_core::queue::{
    decode_mail, encode_mail, OutboundQueue, QueueError, QueueItem, QueueStats, QueueStatus,
};
use anymail_core::{Mail, Receipt};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{AttachmentRef, StoreError, StoreResult};

/// Current unix time in seconds.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A message that has just been received and stored.
#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    pub mailbox: String,
    pub sender: String,
    pub subject: String,
    pub message_id: Option<String>,
    /// Absolute path of the raw message inside the maildir.
    pub maildir_path: String,
    pub size: u64,
    /// SPF verdict written by the receiving SMTP server (`pass`, `fail`, …).
    pub spf: Option<String>,
    pub attachments: Vec<AttachmentRef>,
    pub received_at: i64,
}

/// A message read back from the metadata store.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub id: i64,
    pub mailbox: String,
    pub sender: String,
    pub subject: String,
    pub message_id: Option<String>,
    pub maildir_path: String,
    pub size: u64,
    pub spf: Option<String>,
    pub attachments: Vec<AttachmentRef>,
    pub received_at: i64,
}

/// Outcome of a greylist check (FR-R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GreylistDecision {
    /// Triple has been seen long enough: accept the message.
    Pass,
    /// Triple is new or too young: soft-defer with a 4xx.
    Defer { retry_after: Duration },
}

/// Metadata database handle.
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Opens (creating if needed) the database at `path` and runs migrations.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Self::from_connection(Connection::open(path)?)
    }

    /// Opens a private in-memory database (tests).
    pub fn open_in_memory() -> StoreResult<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    fn from_connection(conn: Connection) -> StoreResult<Self> {
        // WAL keeps readers (exports, dashboards) from blocking the writer.
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> StoreResult<()> {
        let conn = self.lock();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS messages (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox      TEXT    NOT NULL,
                sender       TEXT    NOT NULL,
                subject      TEXT    NOT NULL,
                message_id   TEXT,
                maildir_path TEXT    NOT NULL,
                size         INTEGER NOT NULL,
                spf          TEXT,
                attachments  TEXT    NOT NULL DEFAULT '[]',
                received_at  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_mailbox
                ON messages (mailbox, received_at DESC);

            CREATE TABLE IF NOT EXISTS accounts (
                address       TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                created_at    INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS greylist (
                ip         TEXT    NOT NULL,
                sender     TEXT    NOT NULL,
                recipient  TEXT    NOT NULL,
                first_seen INTEGER NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (ip, sender, recipient)
            );

            CREATE TABLE IF NOT EXISTS outbound_queue (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                envelope        TEXT    NOT NULL,
                status          TEXT    NOT NULL DEFAULT 'pending',
                attempts        INTEGER NOT NULL DEFAULT 0,
                next_attempt_at INTEGER NOT NULL,
                last_error      TEXT,
                receipt         TEXT,
                created_at      INTEGER NOT NULL,
                updated_at      INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_queue_due
                ON outbound_queue (status, next_attempt_at);
            "#,
        )?;
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        // A poisoned mutex only means some earlier query panicked; the
        // connection itself is still usable.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` on the blocking pool with exclusive access to the connection.
    async fn blocking<T, F>(&self, f: F) -> Result<T, QueueError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> StoreResult<T> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            f(&mut guard).map_err(|e| QueueError::Storage(e.to_string()))
        })
        .await
        .map_err(|e| QueueError::Storage(format!("blocking task panicked: {e}")))?
    }

    // ---------------------------------------------------------------- mail

    /// Stores metadata for a received message and returns its id.
    pub fn insert_message(&self, msg: &ReceivedMessage) -> StoreResult<i64> {
        let attachments = serde_json::to_string(&msg.attachments)?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO messages
                 (mailbox, sender, subject, message_id, maildir_path, size, spf, attachments, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                msg.mailbox,
                msg.sender,
                msg.subject,
                msg.message_id,
                msg.maildir_path,
                msg.size as i64,
                msg.spf,
                attachments,
                msg.received_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Fetches one message by id.
    pub fn get_message(&self, id: i64) -> StoreResult<Option<StoredMessage>> {
        let conn = self.lock();
        let msg = conn
            .query_row(
                "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf,
                        attachments, received_at
                 FROM messages WHERE id = ?1",
                params![id],
                row_to_message,
            )
            .optional()?;
        msg.transpose()
    }

    /// Most recent messages in a mailbox (newest first).
    pub fn list_mailbox(&self, mailbox: &str, limit: usize) -> StoreResult<Vec<StoredMessage>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf,
                    attachments, received_at
             FROM messages WHERE mailbox = ?1
             ORDER BY received_at DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![mailbox, limit as i64], row_to_message)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    // ------------------------------------------------------------ accounts

    /// Inserts or updates an account (password must already be hashed).
    pub fn upsert_account(&self, address: &str, password_hash: &str) -> StoreResult<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO accounts (address, password_hash, created_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(address) DO UPDATE SET password_hash = excluded.password_hash",
            params![address, password_hash, now()],
        )?;
        Ok(())
    }

    /// Whether `address` exists as a local account (anti-open-relay check).
    pub fn account_exists(&self, address: &str) -> StoreResult<bool> {
        let conn = self.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM accounts WHERE address = ?1",
                params![address.to_ascii_lowercase()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// All local account addresses.
    pub fn list_accounts(&self) -> StoreResult<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT address FROM accounts ORDER BY address")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    // ------------------------------------------------------------ greylist

    /// Records/checks a greylisting triple.
    ///
    /// * first sighting → defer for `window`
    /// * seen before but younger than `window` → defer for the remainder
    /// * older than `window` → pass
    pub fn greylist_check(
        &self,
        ip: &str,
        sender: &str,
        recipient: &str,
        window: Duration,
    ) -> StoreResult<GreylistDecision> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let first_seen: Option<i64> = tx
            .query_row(
                "SELECT first_seen FROM greylist WHERE ip = ?1 AND sender = ?2 AND recipient = ?3",
                params![ip, sender, recipient],
                |r| r.get(0),
            )
            .optional()?;

        let decision = match first_seen {
            None => {
                tx.execute(
                    "INSERT INTO greylist (ip, sender, recipient, first_seen, seen_count)
                     VALUES (?1, ?2, ?3, ?4, 1)",
                    params![ip, sender, recipient, now()],
                )?;
                GreylistDecision::Defer {
                    retry_after: window,
                }
            }
            Some(first_seen) => {
                let elapsed = (now() - first_seen).max(0) as u64;
                if elapsed >= window.as_secs() {
                    tx.execute(
                        "UPDATE greylist SET seen_count = seen_count + 1
                         WHERE ip = ?1 AND sender = ?2 AND recipient = ?3",
                        params![ip, sender, recipient],
                    )?;
                    GreylistDecision::Pass
                } else {
                    GreylistDecision::Defer {
                        retry_after: Duration::from_secs(window.as_secs() - elapsed),
                    }
                }
            }
        };
        tx.commit()?;
        Ok(decision)
    }

    /// Removes greylist entries older than `max_age` (housekeeping).
    pub fn purge_greylist(&self, max_age: Duration) -> StoreResult<usize> {
        let conn = self.lock();
        let cutoff = now() - max_age.as_secs() as i64;
        Ok(conn.execute(
            "DELETE FROM greylist WHERE first_seen <= ?1",
            params![cutoff],
        )?)
    }
}

fn row_to_message(row: &Row<'_>) -> rusqlite::Result<StoreResult<StoredMessage>> {
    let attachments_raw: String = row.get(8)?;
    let attachments = match serde_json::from_str::<Vec<AttachmentRef>>(&attachments_raw) {
        Ok(list) => list,
        Err(e) => return Ok(Err(StoreError::Serde(e))),
    };
    Ok(Ok(StoredMessage {
        id: row.get(0)?,
        mailbox: row.get(1)?,
        sender: row.get(2)?,
        subject: row.get(3)?,
        message_id: row.get(4)?,
        maildir_path: row.get(5)?,
        size: row.get::<_, i64>(6)? as u64,
        spf: row.get(7)?,
        attachments,
        received_at: row.get(9)?,
    }))
}

impl OutboundQueue for Database {
    async fn enqueue(&self, mail: Mail) -> Result<i64, QueueError> {
        let envelope = serde_json::to_string(&encode_mail(&mail))?;
        self.blocking(move |conn| {
            let ts = now();
            conn.execute(
                "INSERT INTO outbound_queue
                     (envelope, status, attempts, next_attempt_at, created_at, updated_at)
                 VALUES (?1, 'pending', 0, ?2, ?2, ?2)",
                params![envelope, ts],
            )?;
            Ok(conn.last_insert_rowid())
        })
        .await
    }

    async fn claim_due(&self, limit: usize) -> Result<Vec<QueueItem>, QueueError> {
        self.blocking(move |conn| {
            let ts = now();
            // Invisible lease: a crashed worker's messages become due again
            // after LEASE seconds instead of being stuck forever.
            const LEASE_SECS: i64 = 300;
            let tx = conn.transaction()?;
            let mut stmt = tx.prepare(
                "SELECT id, envelope, attempts FROM outbound_queue
                 WHERE status = 'pending' AND next_attempt_at <= ?1
                 ORDER BY next_attempt_at ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![ts, limit as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut items = Vec::with_capacity(rows.len());
            for (id, envelope, attempts) in rows {
                tx.execute(
                    "UPDATE outbound_queue
                     SET attempts = attempts + 1, next_attempt_at = ?2, updated_at = ?3
                     WHERE id = ?1",
                    params![id, ts + LEASE_SECS, ts],
                )?;
                let value: serde_json::Value = serde_json::from_str(&envelope)?;
                let mail = decode_mail(&value).map_err(|e| StoreError::Other(e.to_string()))?;
                items.push(QueueItem {
                    id,
                    mail,
                    attempts: attempts.max(0) as u32 + 1,
                });
            }
            tx.commit()?;
            Ok(items)
        })
        .await
    }

    async fn mark_sent(&self, id: i64, receipt: &Receipt) -> Result<(), QueueError> {
        let receipt = serde_json::json!({
            "backend": receipt.backend,
            "message_id": receipt.message_id,
            "request_id": receipt.request_id,
            "env_id": receipt.env_id,
        })
        .to_string();
        self.blocking(move |conn| {
            conn.execute(
                "UPDATE outbound_queue
                 SET status = 'sent', receipt = ?2, last_error = NULL, updated_at = ?3
                 WHERE id = ?1",
                params![id, receipt, now()],
            )?;
            Ok(())
        })
        .await
    }

    async fn mark_retry(&self, id: i64, delay: Duration, error: &str) -> Result<(), QueueError> {
        let error = error.to_owned();
        self.blocking(move |conn| {
            let ts = now();
            conn.execute(
                "UPDATE outbound_queue
                 SET next_attempt_at = ?2, last_error = ?3, updated_at = ?4
                 WHERE id = ?1",
                params![id, ts + delay.as_secs() as i64, error, ts],
            )?;
            Ok(())
        })
        .await
    }

    async fn mark_dead(&self, id: i64, error: &str) -> Result<(), QueueError> {
        let error = error.to_owned();
        self.blocking(move |conn| {
            conn.execute(
                "UPDATE outbound_queue
                 SET status = 'dead', last_error = ?2, updated_at = ?3
                 WHERE id = ?1",
                params![id, error, now()],
            )?;
            Ok(())
        })
        .await
    }

    async fn stats(&self) -> Result<QueueStats, QueueError> {
        self.blocking(|conn| {
            let mut stmt =
                conn.prepare("SELECT status, COUNT(*) FROM outbound_queue GROUP BY status")?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            let mut stats = QueueStats::default();
            for (status, count) in rows {
                let count = count.max(0) as u64;
                match QueueStatus::parse(&status) {
                    Some(QueueStatus::Pending) => stats.pending = count,
                    Some(QueueStatus::Sent) => stats.sent = count,
                    Some(QueueStatus::Dead) => stats.dead = count,
                    None => tracing::warn!(status, "unknown queue status in database"),
                }
            }
            Ok(stats)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Database {
        Database::open_in_memory().expect("in-memory db")
    }

    fn sample_mail() -> Mail {
        Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["them@remote.org".into()],
            subject: "hello".into(),
            text: Some("body".into()),
            html: None,
        }
    }

    #[test]
    fn message_metadata_roundtrip() {
        let db = db();
        let id = db
            .insert_message(&ReceivedMessage {
                mailbox: "alice@example.com".into(),
                sender: "bob@remote.org".into(),
                subject: "hi".into(),
                message_id: Some("<abc@remote.org>".into()),
                maildir_path: "/var/mail/example.com/alice/new/1".into(),
                size: 1234,
                spf: Some("pass".into()),
                attachments: vec![AttachmentRef {
                    filename: "a.txt".into(),
                    content_type: "text/plain".into(),
                    size: 3,
                    uri: "/var/mail/_attachments/a.txt".into(),
                }],
                received_at: now(),
            })
            .expect("insert");

        let msg = db.get_message(id).unwrap().expect("exists");
        assert_eq!(msg.subject, "hi");
        assert_eq!(msg.size, 1234);
        assert_eq!(msg.attachments.len(), 1);
        assert_eq!(msg.attachments[0].filename, "a.txt");

        let list = db.list_mailbox("alice@example.com", 10).unwrap();
        assert_eq!(list.len(), 1);
        assert!(db
            .list_mailbox("nobody@example.com", 10)
            .unwrap()
            .is_empty());
        assert!(db.get_message(9999).unwrap().is_none());
    }

    #[test]
    fn accounts_are_case_insensitive_on_lookup() {
        let db = db();
        db.upsert_account("alice@example.com", "hash").unwrap();
        assert!(db.account_exists("alice@example.com").unwrap());
        assert!(db.account_exists("ALICE@example.com").unwrap());
        assert!(!db.account_exists("bob@example.com").unwrap());
        assert_eq!(db.list_accounts().unwrap(), vec!["alice@example.com"]);
    }

    #[test]
    fn greylist_defers_then_passes() {
        let db = db();
        let window = Duration::from_secs(300);
        assert!(matches!(
            db.greylist_check("192.0.2.1", "a@b.c", "x@y.z", window)
                .unwrap(),
            GreylistDecision::Defer { .. }
        ));
        assert!(matches!(
            db.greylist_check("192.0.2.1", "a@b.c", "x@y.z", window)
                .unwrap(),
            GreylistDecision::Defer { .. }
        ));
        // Pretend the first sighting was long ago.
        {
            let conn = db.lock();
            conn.execute("UPDATE greylist SET first_seen = first_seen - 400", [])
                .unwrap();
        }
        assert_eq!(
            db.greylist_check("192.0.2.1", "a@b.c", "x@y.z", window)
                .unwrap(),
            GreylistDecision::Pass
        );
        // A different triple is still deferred.
        assert!(matches!(
            db.greylist_check("192.0.2.1", "a@b.c", "other@y.z", window)
                .unwrap(),
            GreylistDecision::Defer { .. }
        ));
    }

    #[tokio::test]
    async fn queue_enqueue_claim_and_sent() {
        let db = db();
        let id = db.enqueue(sample_mail()).await.unwrap();
        assert_eq!(db.stats().await.unwrap().pending, 1);

        let claimed = db.claim_due(10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, id);
        assert_eq!(claimed[0].attempts, 1);
        assert_eq!(claimed[0].mail.to, vec!["them@remote.org"]);

        // Claimed messages are leased: a second scan must not return them.
        assert!(db.claim_due(10).await.unwrap().is_empty());

        db.mark_sent(
            id,
            &Receipt {
                backend: "direct",
                message_id: Some("<x@example.com>".into()),
                request_id: None,
                env_id: None,
            },
        )
        .await
        .unwrap();
        let stats = db.stats().await.unwrap();
        assert_eq!(stats.sent, 1);
        assert_eq!(stats.pending, 0);
    }

    #[tokio::test]
    async fn queue_retry_and_dead_paths() {
        let db = db();
        let retry_id = db.enqueue(sample_mail()).await.unwrap();
        let dead_id = db.enqueue(sample_mail()).await.unwrap();
        assert_eq!(db.claim_due(10).await.unwrap().len(), 2);

        db.mark_retry(retry_id, Duration::from_secs(3600), "temp fail")
            .await
            .unwrap();
        db.mark_dead(dead_id, "permanent").await.unwrap();

        let stats = db.stats().await.unwrap();
        assert_eq!(stats.dead, 1);
        assert_eq!(stats.pending, 1);

        // The retried message is not due yet.
        assert!(db.claim_due(10).await.unwrap().is_empty());
        {
            let conn = db.lock();
            conn.execute(
                "UPDATE outbound_queue SET next_attempt_at = 0 WHERE id = ?1",
                params![retry_id],
            )
            .unwrap();
        }
        let claimed = db.claim_due(10).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].attempts, 2);
        assert_eq!(claimed[0].mail.subject, "hello");
    }

    #[test]
    fn greylist_purge() {
        let db = db();
        db.greylist_check("1.2.3.4", "s@a", "r@b", Duration::from_secs(60))
            .unwrap();
        assert_eq!(db.purge_greylist(Duration::from_secs(3600)).unwrap(), 0);
        assert_eq!(db.purge_greylist(Duration::ZERO).unwrap(), 1);
    }
}
