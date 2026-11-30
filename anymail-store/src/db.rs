//! SQLite-backed metadata store: received messages, accounts, greylist and
//! the outbound queue (implementing [`anymail_core::queue::OutboundQueue`]).

use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, Row};

use anymail_core::queue::{OutboundQueue, QueueItem};
use anymail_send::Mail;

use crate::{AttachmentRef, StoreResult};

/// Handle to the metadata database. Cheap to clone-safe: internal mutex
/// serializes access (rusqlite Connection is Send but not Sync).
#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

/// A received message row (metadata only; raw content lives in Maildir).
#[derive(Debug, Clone)]
pub struct MessageRow {
    pub id: i64,
    pub message_id: Option<String>,
    pub mailbox: String,
    pub envelope_from: Option<String>,
    pub envelope_to: String,
    pub subject: Option<String>,
    pub size: i64,
    pub spf_result: Option<String>,
    pub received_at: i64,
    pub storage_path: String,
    pub attachments: Vec<AttachmentRef>,
}

/// An account row.
#[derive(Debug, Clone)]
pub struct AccountRow {
    pub username: String,
    pub domain: String,
    pub password_hash: String,
    pub enabled: bool,
    pub created_at: i64,
}

impl Database {
    /// Opens (creating if needed) the database and applies migrations.
    pub fn open(path: impl AsRef<Path>) -> StoreResult<Self> {
        if let Some(parent) = path.as_ref().parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path.as_ref())?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS messages (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id    TEXT,
                mailbox       TEXT NOT NULL,
                envelope_from TEXT,
                envelope_to   TEXT NOT NULL,
                subject       TEXT,
                size          INTEGER NOT NULL,
                spf_result    TEXT,
                received_at   INTEGER NOT NULL,
                storage_path  TEXT NOT NULL,
                attachments   TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX IF NOT EXISTS idx_messages_mailbox
                ON messages(mailbox, received_at DESC);

            CREATE TABLE IF NOT EXISTS accounts (
                username      TEXT NOT NULL,
                domain        TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled       INTEGER NOT NULL DEFAULT 1,
                created_at    INTEGER NOT NULL,
                PRIMARY KEY (username, domain)
            );

            CREATE TABLE IF NOT EXISTS greylist (
                ip_hash    TEXT NOT NULL,
                sender     TEXT NOT NULL,
                recipient  TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                count      INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (ip_hash, sender, recipient)
            );

            CREATE TABLE IF NOT EXISTS outbound (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                mail            TEXT NOT NULL,   -- JSON Mail struct
                attempts        INTEGER NOT NULL DEFAULT 0,
                status          TEXT NOT NULL DEFAULT 'pending', -- pending|sent|dead
                next_attempt_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_outbound_due
                ON outbound(status, next_attempt_at);
            "#,
        )?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// Opens an in-memory database (tests).
    pub fn open_in_memory() -> StoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let db = Self { conn: Arc::new(Mutex::new(conn)) };
        // Re-run migrations by opening a file db is overkill; replicate here.
        db.conn.lock().unwrap().execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS messages (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id    TEXT,
                mailbox       TEXT NOT NULL,
                envelope_from TEXT,
                envelope_to   TEXT NOT NULL,
                subject       TEXT,
                size          INTEGER NOT NULL,
                spf_result    TEXT,
                received_at   INTEGER NOT NULL,
                storage_path  TEXT NOT NULL,
                attachments   TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS accounts (
                username      TEXT NOT NULL,
                domain        TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                enabled       INTEGER NOT NULL DEFAULT 1,
                created_at    INTEGER NOT NULL,
                PRIMARY KEY (username, domain)
            );
            CREATE TABLE IF NOT EXISTS greylist (
                ip_hash    TEXT NOT NULL,
                sender     TEXT NOT NULL,
                recipient  TEXT NOT NULL,
                first_seen INTEGER NOT NULL,
                count      INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (ip_hash, sender, recipient)
            );
            CREATE TABLE IF NOT EXISTS outbound (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                mail            TEXT NOT NULL,
                attempts        INTEGER NOT NULL DEFAULT 0,
                status          TEXT NOT NULL DEFAULT 'pending',
                next_attempt_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(db)
    }

    // ---------------- messages ----------------

    /// Records a received message.
    pub fn insert_message(
        &self,
        message_id: Option<&str>,
        mailbox: &str,
        envelope_from: Option<&str>,
        envelope_to: &str,
        subject: Option<&str>,
        size: i64,
        spf_result: Option<&str>,
        received_at: i64,
        storage_path: &str,
        attachments: &[AttachmentRef],
    ) -> StoreResult<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO messages (message_id, mailbox, envelope_from, envelope_to, subject, \
             size, spf_result, received_at, storage_path, attachments)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                message_id,
                mailbox,
                envelope_from,
                envelope_to,
                subject,
                size,
                spf_result,
                received_at,
                storage_path,
                serde_json::to_string(attachments)?,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists messages for a mailbox, newest first.
    pub fn list_messages(&self, mailbox: &str, limit: u32, offset: u32) -> StoreResult<Vec<MessageRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, message_id, mailbox, envelope_from, envelope_to, subject, size, \
             spf_result, received_at, storage_path, attachments
             FROM messages WHERE mailbox = ?1 ORDER BY received_at DESC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![mailbox, limit, offset], Self::map_message_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Fetches a single message row.
    pub fn get_message(&self, id: i64) -> StoreResult<Option<MessageRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, message_id, mailbox, envelope_from, envelope_to, subject, size, \
             spf_result, received_at, storage_path, attachments
             FROM messages WHERE id = ?1",
        )?;
        let mut rows = stmt.query_map(params![id], Self::map_message_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    fn map_message_row(row: &Row<'_>) -> rusqlite::Result<MessageRow> {
        let attachments_json: String = row.get("attachments")?;
        Ok(MessageRow {
            id: row.get("id")?,
            message_id: row.get("message_id")?,
            mailbox: row.get("mailbox")?,
            envelope_from: row.get("envelope_from")?,
            envelope_to: row.get("envelope_to")?,
            subject: row.get("subject")?,
            size: row.get("size")?,
            spf_result: row.get("spf_result")?,
            received_at: row.get("received_at")?,
            storage_path: row.get("storage_path")?,
            attachments: serde_json::from_str(&attachments_json).unwrap_or_default(),
        })
    }

    // ---------------- accounts ----------------

    /// Creates or updates an account (password already hashed by caller).
    pub fn upsert_account(
        &self,
        username: &str,
        domain: &str,
        password_hash: &str,
        created_at: i64,
    ) -> StoreResult<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO accounts (username, domain, password_hash, enabled, created_at)
             VALUES (?1, ?2, ?3, 1, ?4)
             ON CONFLICT(username, domain) DO UPDATE SET password_hash = excluded.password_hash",
            params![username, domain, password_hash, created_at],
        )?;
        Ok(())
    }

    /// Lists all accounts.
    pub fn list_accounts(&self) -> StoreResult<Vec<AccountRow>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT username, domain, password_hash, enabled, created_at FROM accounts ORDER BY domain, username",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(AccountRow {
                    username: row.get(0)?,
                    domain: row.get(1)?,
                    password_hash: row.get(2)?,
                    enabled: row.get::<_, i64>(3)? != 0,
                    created_at: row.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Whether the mailbox is a local, enabled account (anti-open-relay).
    pub fn account_exists(&self, username: &str, domain: &str) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT COUNT(*) FROM accounts WHERE username = ?1 AND domain = ?2 AND enabled = 1",
        )?;
        let n: i64 = stmt.query_row(params![username, domain], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// The stored hash for a local account, if any.
    pub fn account_password_hash(&self, username: &str, domain: &str) -> StoreResult<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT password_hash FROM accounts WHERE username = ?1 AND domain = ?2 AND enabled = 1")?;
        let mut rows = stmt.query_map(params![username, domain], |r| r.get::<_, String>(0))?;
        Ok(rows.next().transpose()?)
    }

    // ---------------- greylist ----------------

    /// Greylist check (FR-R6): returns true when the triple is seen for the
    /// first time (should be deferred with 4xx) or older than the window;
    /// false when the triple is known and fresh (accept).
    pub fn greylist_check(
        &self,
        ip_hash: &str,
        sender: &str,
        recipient: &str,
        now: i64,
        window_secs: i64,
    ) -> StoreResult<bool> {
        let conn = self.conn.lock().unwrap();
        let existing: Option<(i64, i64)> = conn
            .query_row(
                "SELECT first_seen, count FROM greylist WHERE ip_hash = ?1 AND sender = ?2 AND recipient = ?3",
                params![ip_hash, sender, recipient],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        match existing {
            None => {
                conn.execute(
                    "INSERT INTO greylist (ip_hash, sender, recipient, first_seen, count) VALUES (?1, ?2, ?3, ?4, 1)",
                    params![ip_hash, sender, recipient, now],
                )?;
                Ok(true) // defer
            }
            Some((first_seen, _count)) => {
                let fresh = now - first_seen <= window_secs;
                conn.execute(
                    "UPDATE greylist SET count = count + 1 WHERE ip_hash = ?1 AND sender = ?2 AND recipient = ?3",
                    params![ip_hash, sender, recipient],
                )?;
                Ok(!fresh) // fresh triple was already deferred once -> accept
            }
        }
    }

    /// Removes greylist entries older than `max_age_secs` (housekeeping).
    pub fn greylist_prune(&self, now: i64, max_age_secs: i64) -> StoreResult<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "DELETE FROM greylist WHERE first_seen < ?1",
            params![now - max_age_secs],
        )?;
        Ok(n)
    }

    // ---------------- outbound queue ----------------

    /// Enqueues an outbound message for delivery via the queue worker.
    pub fn enqueue_outbound(&self, mail: &Mail, now: i64) -> StoreResult<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO outbound (mail, attempts, status, next_attempt_at) VALUES (?1, 0, 'pending', ?2)",
            params![serde_json::to_string(mail)?, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Queue length gauges for metrics.
    pub fn queue_counts(&self) -> StoreResult<(i64, i64)> {
        let conn = self.conn.lock().unwrap();
        let pending: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbound WHERE status = 'pending'", [], |r| r.get(0),
        )?;
        let dead: i64 = conn.query_row(
            "SELECT COUNT(*) FROM outbound WHERE status = 'dead'", [], |r| r.get(0),
        )?;
        Ok((pending, dead))
    }

    fn map_queue_item(row: &Row<'_>) -> rusqlite::Result<QueueItem> {
        let mail_json: String = row.get("mail")?;
        Ok(QueueItem {
            id: row.get("id")?,
            mail: serde_json::from_str(&mail_json)
                .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?,
            attempts: row.get::<_, i64>("attempts")? as u32,
        })
    }
}

impl OutboundQueue for Database {

    async fn due(&self, limit: u32) -> Vec<QueueItem> {
        let now = anymail_core::queue::unix_now();
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut stmt = match conn.prepare(
            "SELECT id, mail, attempts FROM outbound
             WHERE status = 'pending' AND next_attempt_at <= ?1
             ORDER BY next_attempt_at ASC LIMIT ?2",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };
        stmt.query_map(params![now, limit], Self::map_queue_item)
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    async fn mark_sent(&self, id: i64) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute("UPDATE outbound SET status = 'sent' WHERE id = ?1", params![id]);
        }
    }

    async fn mark_retry(&self, id: i64, attempts: u32, retry_at: i64) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE outbound SET attempts = ?2, next_attempt_at = ?3 WHERE id = ?1",
                params![id, attempts, retry_at],
            );
        }
    }

    async fn mark_dead(&self, id: i64) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute("UPDATE outbound SET status = 'dead' WHERE id = ?1", params![id]);
        }
    }
}

impl QueueStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            QueueStatus::Pending => "pending",
            QueueStatus::Sent => "sent",
            QueueStatus::Dead => "dead",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AttachmentRef;

    #[test]
    fn message_roundtrip() {
        let db = Database::open_in_memory().expect("db");
        let refs = vec![AttachmentRef {
            filename: "big.bin".into(),
            content_type: "application/octet-stream".into(),
            size: 3_000_000,
            uri: "local://_attachments/abc".into(),
        }];
        let id = db
            .insert_message(Some("<m1@x>"), "alice@example.com", Some("bob@other.org"),
                "alice@example.com", Some("hi"), 1024, Some("pass"), 1700000000,
                "example.com/alice/new/1", &refs)
            .expect("insert");
        let row = db.get_message(id).expect("get").expect("exists");
        assert_eq!(row.subject.as_deref(), Some("hi"));
        assert_eq!(row.attachments.len(), 1);
        assert_eq!(row.attachments[0].filename, "big.bin");
    }

    #[test]
    fn greylist_defers_once_then_accepts() {
        let db = Database::open_in_memory().expect("db");
        let t = 1_700_000_000;
        // First contact -> defer.
        assert!(db.greylist_check("iphash", "a@b", "c@d", t, 300).expect("check"));
        // Retry within window -> accept.
        assert!(!db.greylist_check("iphash", "a@b", "c@d", t + 100, 300).expect("check"));
        // Very old entry pruned.
        assert_eq!(db.greylist_prune(t + 10_000, 3_600).expect("prune"), 1);
    }

    #[tokio::test]
    async fn outbound_queue_roundtrip() {
        let db = Database::open_in_memory().expect("db");
        let mail = Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["x@y.org".into()],
            subject: "q".into(),
            text: Some("body".into()),
            html: None,
        };
        let id = db.enqueue_outbound(&mail, 0).expect("enqueue");
        let due = OutboundQueue::due(&db, 10).await;
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].id, id);
        OutboundQueue::mark_retry(&db, id, 3, 9999).await;
        let due = OutboundQueue::due(&db, 10).await;
        assert!(due.is_empty());
        let (pending, dead) = db.queue_counts().expect("counts");
        assert_eq!((pending, dead), (1, 0));
    }
}
