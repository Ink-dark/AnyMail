//! SQLite metadata store.
//!
//! One connection behind a mutex: SQLite writes are serialized anyway, and
//! every query here is short. Async callers (the queue worker) hand the work
//! to `spawn_blocking` so the runtime is never blocked on disk I/O.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anymail_core::queue::{
    decode_payload, encode_payload, DeadBatch, OutboundQueue, QueueError, QueueItem, QueuePayload,
    QueueStats, QueueStatus,
};
use anymail_core::{Mail, Receipt};
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::{AttachmentRef, StoreError, StoreResult};

/// Current unix time in seconds.
fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// Schema version stored in `PRAGMA user_version`. Bump whenever a step is
/// appended to [`Database::migrate`]; downgrades are refused at startup.
pub const SCHEMA_VERSION: i64 = 2;

/// Case-insensitive membership test for a space-separated IMAP flag list.
fn has_flag(flags: &str, wanted: &str) -> bool {
    flags
        .split_whitespace()
        .any(|flag| flag.eq_ignore_ascii_case(wanted))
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
    /// DKIM verdict (`pass`, `fail`, …) when evaluated.
    pub dkim: Option<String>,
    /// DMARC verdict (`pass`, `fail`, …) when evaluated.
    pub dmarc: Option<String>,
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
    pub dkim: Option<String>,
    pub dmarc: Option<String>,
    pub attachments: Vec<AttachmentRef>,
    pub received_at: i64,
}

/// IMAP mailbox counters (`STATUS` / `SELECT`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MailboxStatus {
    /// Number of messages in the mailbox.
    pub messages: u64,
    /// Messages without the `\Seen` flag.
    pub unseen: u64,
    /// UID that will be assigned to the next delivered message.
    pub uidnext: i64,
    /// UID validity value (immutable for the lifetime of this store).
    pub uidvalidity: i64,
}

/// Storage totals used by `/status/summary` and operational dashboards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StoreSummary {
    pub messages: u64,
    pub accounts: u64,
    pub message_bytes: u64,
}

/// Per-recipient state of an outbound submission batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundRecipientStatus {
    pub recipient: String,
    /// `pending`, `sent` or `dead`.
    pub status: String,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub receipt: Option<String>,
}

/// Aggregated state of every queue row created by one API submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundBatchStatus {
    pub batch_id: String,
    pub total: u64,
    pub pending: u64,
    pub sent: u64,
    pub dead: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub recipients: Vec<OutboundRecipientStatus>,
}

/// A stored API response, replayed for a repeated `Idempotency-Key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecord {
    pub request_hash: String,
    pub status: u16,
    pub response: String,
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
        // FULL fsyncs the WAL on every commit. A mail server must not lose
        // metadata for mail it already acknowledged with 250.
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    /// Current schema version recorded in the database file.
    pub fn schema_version(&self) -> StoreResult<i64> {
        let conn = self.lock();
        Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    fn migrate(&self) -> StoreResult<()> {
        let conn = self.lock();
        let current: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if current > SCHEMA_VERSION {
            return Err(StoreError::Other(format!(
                "database schema version {current} is newer than this binary supports \
                 ({SCHEMA_VERSION}); refusing to start"
            )));
        }
        if current >= SCHEMA_VERSION {
            return Ok(());
        }
        // Step 1 / base schema. `IF NOT EXISTS` keeps this safe for databases
        // created before versioning was introduced.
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
                dkim         TEXT,
                dmarc        TEXT,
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
                updated_at      INTEGER NOT NULL,
                batch_id        TEXT,
                blob_id         INTEGER,
                envelope_from   TEXT,
                recipient       TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_queue_due
                ON outbound_queue (status, next_attempt_at);
            CREATE INDEX IF NOT EXISTS idx_queue_blob
                ON outbound_queue (blob_id);
            CREATE INDEX IF NOT EXISTS idx_queue_batch
                ON outbound_queue (batch_id);

            -- Raw messages shared by every per-recipient queue row.
            CREATE TABLE IF NOT EXISTS queue_blobs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                data       BLOB    NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS message_flags (
                message_id INTEGER PRIMARY KEY,
                flags      TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS folders (
                mailbox    TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL
            );
            "#,
        )?;
        // Additive migrations for databases created before the columns
        // existed. `ALTER TABLE ... ADD COLUMN` is not idempotent, so check
        // the current schema first.
        ensure_column(&conn, "messages", "dkim", "TEXT")?;
        ensure_column(&conn, "messages", "dmarc", "TEXT")?;
        ensure_column(&conn, "outbound_queue", "batch_id", "TEXT")?;
        ensure_column(&conn, "outbound_queue", "blob_id", "INTEGER")?;
        ensure_column(&conn, "outbound_queue", "envelope_from", "TEXT")?;
        ensure_column(&conn, "outbound_queue", "recipient", "TEXT")?;
        // Step 2: API idempotency records. Keyed by (token, key) so two
        // tenants can never read each other's replayed response.
        if current < 2 {
            conn.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS idempotency_keys (
                    token       TEXT    NOT NULL,
                    key         TEXT    NOT NULL,
                    request_hash TEXT   NOT NULL,
                    status      INTEGER NOT NULL,
                    response    TEXT    NOT NULL,
                    created_at  INTEGER NOT NULL,
                    expires_at  INTEGER NOT NULL,
                    PRIMARY KEY (token, key)
                );
                CREATE INDEX IF NOT EXISTS idx_idempotency_expiry
                    ON idempotency_keys (expires_at);
                "#,
            )?;
        }
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        tracing::info!(
            from = current,
            to = SCHEMA_VERSION,
            "database schema migrated"
        );
        Ok(())
    }

    /// Runs SQLite's integrity check. Returns an error describing the first
    /// problem instead of silently serving a corrupt database.
    pub fn integrity_check(&self) -> StoreResult<()> {
        let conn = self.lock();
        let result: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if result.eq_ignore_ascii_case("ok") {
            Ok(())
        } else {
            Err(StoreError::Other(format!(
                "SQLite integrity check failed: {result}"
            )))
        }
    }

    /// Writes a consistent online snapshot of the database to `dest`.
    ///
    /// `VACUUM INTO` produces a single-file copy without blocking writers, so
    /// it is safe to run on a live server. Existing targets are refused to
    /// avoid overwriting a previous backup by accident.
    pub fn backup_to(&self, dest: impl AsRef<Path>) -> StoreResult<()> {
        let dest = dest.as_ref();
        if dest.exists() {
            return Err(StoreError::Other(format!(
                "backup target already exists: {}",
                dest.display()
            )));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let dest_str = dest.to_str().ok_or_else(|| {
            StoreError::Other(format!(
                "backup path is not valid UTF-8: {}",
                dest.display()
            ))
        })?;
        let conn = self.lock();
        conn.execute("VACUUM INTO ?1", params![dest_str])?;
        Ok(())
    }

    /// Every stored message, oldest first. Used by `anymail verify` and
    /// backup manifests; not on the serving hot path.
    pub fn all_messages(&self) -> StoreResult<Vec<StoredMessage>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf, dkim, dmarc,
                    attachments, received_at
             FROM messages ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], row_to_message)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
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

    /// Inserts every recipient row in one transaction.
    ///
    /// `blob` holds the raw message once; rows reference it through
    /// `blob_id` instead of each carrying a full copy.
    async fn enqueue_batch(
        &self,
        payloads: Vec<QueuePayload>,
        recipients: Vec<String>,
        envelope_from: String,
        blob: Option<Vec<u8>>,
    ) -> Result<i64, QueueError> {
        self.blocking(move |conn| {
            let ts = now();
            // A UUID survives restarts and concurrent processes, unlike a
            // per-process counter that resets to zero on every boot.
            let batch_id = uuid::Uuid::new_v4().to_string();
            let tx = conn.transaction()?;
            let blob_id = match blob {
                Some(data) => {
                    tx.execute(
                        "INSERT INTO queue_blobs (data, created_at) VALUES (?1, ?2)",
                        params![data, ts],
                    )?;
                    Some(tx.last_insert_rowid())
                }
                None => None,
            };
            let mut first = None;
            for (payload, recipient) in payloads.iter().zip(recipients.iter()) {
                let envelope = serde_json::to_string(&encode_payload(payload))?;
                tx.execute(
                    "INSERT INTO outbound_queue
                         (envelope, status, attempts, next_attempt_at, created_at, updated_at,
                          batch_id, blob_id, envelope_from, recipient)
                     VALUES (?1, 'pending', 0, ?2, ?2, ?2, ?3, ?4, ?5, ?6)",
                    params![envelope, ts, batch_id, blob_id, envelope_from, recipient],
                )?;
                if first.is_none() {
                    first = Some(tx.last_insert_rowid());
                }
            }
            tx.commit()?;
            Ok(first.unwrap_or(0))
        })
        .await
    }

    // ---------------------------------------------------------------- mail

    /// Stores metadata for a received message and returns its id.
    pub fn insert_message(&self, msg: &ReceivedMessage) -> StoreResult<i64> {
        let attachments = serde_json::to_string(&msg.attachments)?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO messages
                 (mailbox, sender, subject, message_id, maildir_path, size, spf, dkim, dmarc,
                  attachments, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                msg.mailbox,
                msg.sender,
                msg.subject,
                msg.message_id,
                msg.maildir_path,
                msg.size as i64,
                msg.spf,
                msg.dkim,
                msg.dmarc,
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
                "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf, dkim,
                        dmarc, attachments, received_at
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
            "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf, dkim, dmarc,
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

    /// Messages in a mailbox ordered by UID (ascending), i.e. IMAP sequence
    /// order. The message id doubles as the IMAP UID.
    pub fn list_mailbox_by_uid(&self, mailbox: &str) -> StoreResult<Vec<StoredMessage>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf, dkim, dmarc,
                    attachments, received_at
             FROM messages WHERE mailbox = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![mailbox], row_to_message)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Total bytes stored for a mailbox (quota accounting).
    pub fn mailbox_usage(&self, mailbox: &str) -> StoreResult<u64> {
        let conn = self.lock();
        let total: i64 = conn.query_row(
            "SELECT COALESCE(SUM(size), 0) FROM messages WHERE mailbox = ?1",
            params![mailbox],
            |row| row.get(0),
        )?;
        Ok(total.max(0) as u64)
    }

    /// IMAP `STATUS` counters for a mailbox.
    pub fn mailbox_status(&self, mailbox: &str) -> StoreResult<MailboxStatus> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT m.id, COALESCE(f.flags, '')
             FROM messages m
             LEFT JOIN message_flags f ON f.message_id = m.id
             WHERE m.mailbox = ?1",
        )?;
        let rows = stmt.query_map(params![mailbox], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut status = MailboxStatus {
            uidnext: 1,
            uidvalidity: 1,
            ..MailboxStatus::default()
        };
        for row in rows {
            let (id, flags) = row?;
            status.messages += 1;
            if !has_flag(&flags, "\\Seen") {
                status.unseen += 1;
            }
            status.uidnext = status.uidnext.max(id + 1);
        }
        Ok(status)
    }

    /// Flags for one message, space-separated (empty when never set).
    pub fn flags_for(&self, message_id: i64) -> StoreResult<String> {
        let conn = self.lock();
        let flags: Option<String> = conn
            .query_row(
                "SELECT flags FROM message_flags WHERE message_id = ?1",
                params![message_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(flags.unwrap_or_default())
    }

    /// Replaces the flags of one message.
    pub fn set_flags(&self, message_id: i64, flags: &str) -> StoreResult<()> {
        let conn = self.lock();
        conn.execute(
            "INSERT INTO message_flags (message_id, flags) VALUES (?1, ?2)
             ON CONFLICT(message_id) DO UPDATE SET flags = excluded.flags",
            params![message_id, flags],
        )?;
        Ok(())
    }

    /// Deletes a message row (and its flags), returning the removed metadata
    /// so the caller can unlink the maildir file.
    pub fn delete_message(&self, message_id: i64) -> StoreResult<Option<StoredMessage>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let message = tx
            .query_row(
                "SELECT id, mailbox, sender, subject, message_id, maildir_path, size, spf, dkim,
                        dmarc, attachments, received_at
                 FROM messages WHERE id = ?1",
                params![message_id],
                row_to_message,
            )
            .optional()?;
        tx.execute(
            "DELETE FROM message_flags WHERE message_id = ?1",
            params![message_id],
        )?;
        tx.execute("DELETE FROM messages WHERE id = ?1", params![message_id])?;
        tx.commit()?;
        message.transpose()
    }

    // ------------------------------------------------------------- folders

    /// Creates a folder row; returns `false` when it already existed.
    pub fn create_mailbox(&self, mailbox: &str) -> StoreResult<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "INSERT OR IGNORE INTO folders (mailbox, created_at) VALUES (?1, ?2)",
            params![mailbox, now()],
        )?;
        Ok(changed > 0)
    }

    /// Whether a folder exists (has metadata or holds messages).
    pub fn mailbox_exists(&self, mailbox: &str) -> StoreResult<bool> {
        let conn = self.lock();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM folders WHERE mailbox = ?1
                 UNION SELECT 1 FROM messages WHERE mailbox = ?1 LIMIT 1",
                params![mailbox],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// All mailbox keys belonging to `account`, including `account` itself
    /// (INBOX). Sorted and deduplicated.
    pub fn list_mailboxes(&self, account: &str) -> StoreResult<Vec<String>> {
        let conn = self.lock();
        let prefix = format!("{account}/");
        let mut stmt = conn.prepare(
            "SELECT mailbox FROM folders
             WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3
             UNION
             SELECT mailbox FROM messages
             WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3
             ORDER BY mailbox",
        )?;
        let rows = stmt.query_map(params![account, prefix.len() as i64, prefix], |row| {
            row.get::<_, String>(0)
        })?;
        let mut out: Vec<String> = rows.collect::<Result<Vec<_>, _>>()?;
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Deletes a folder and every message inside it (including child
    /// folders), returning the maildir paths that should be unlinked.
    pub fn delete_mailbox(&self, mailbox: &str) -> StoreResult<Vec<String>> {
        let mut conn = self.lock();
        let prefix = format!("{mailbox}/");
        let tx = conn.transaction()?;

        let paths = {
            let mut stmt = tx.prepare(
                "SELECT maildir_path FROM messages
                 WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3",
            )?;
            let rows = stmt.query_map(params![mailbox, prefix.len() as i64, prefix], |row| {
                row.get::<_, String>(0)
            })?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        tx.execute(
            "DELETE FROM message_flags WHERE message_id IN (
                SELECT id FROM messages
                WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3
             )",
            params![mailbox, prefix.len() as i64, prefix],
        )?;
        tx.execute(
            "DELETE FROM messages WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3",
            params![mailbox, prefix.len() as i64, prefix],
        )?;
        tx.execute(
            "DELETE FROM folders WHERE mailbox = ?1 OR substr(mailbox, 1, ?2) = ?3",
            params![mailbox, prefix.len() as i64, prefix],
        )?;
        tx.commit()?;
        Ok(paths)
    }

    /// Renames a folder (and its children), rewriting stored maildir paths
    /// from `old_dir` to `new_dir`.
    pub fn rename_mailbox(
        &self,
        from: &str,
        to: &str,
        old_dir: &str,
        new_dir: &str,
    ) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;

        // Exact folder.
        tx.execute(
            "UPDATE folders SET mailbox = ?2 WHERE mailbox = ?1",
            params![from, to],
        )?;
        // Child folders.
        tx.execute(
            "UPDATE folders SET mailbox = ?2 || substr(mailbox, length(?1) + 1)
             WHERE substr(mailbox, 1, length(?1) + 1) = ?1 || '/'",
            params![from, to],
        )?;
        // Messages in the exact folder: mailbox + maildir path.
        tx.execute(
            "UPDATE messages
             SET mailbox = ?2,
                 maildir_path = CASE
                     WHEN substr(maildir_path, 1, length(?3)) = ?3
                     THEN ?4 || substr(maildir_path, length(?3) + 1)
                     ELSE maildir_path END
             WHERE mailbox = ?1",
            params![from, to, old_dir, new_dir],
        )?;
        // Messages in child folders.
        tx.execute(
            "UPDATE messages
             SET mailbox = ?2 || substr(mailbox, length(?1) + 1),
                 maildir_path = CASE
                     WHEN substr(maildir_path, 1, length(?3)) = ?3
                     THEN ?4 || substr(maildir_path, length(?3) + 1)
                     ELSE maildir_path END
             WHERE substr(mailbox, 1, length(?1) + 1) = ?1 || '/'",
            params![from, to, old_dir, new_dir],
        )?;
        tx.commit()?;
        Ok(())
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

    /// Verifies a plaintext password against the stored Argon2 hash.
    ///
    /// Unknown accounts and malformed hashes both return `false` so callers
    /// cannot distinguish them.
    pub fn verify_account(&self, address: &str, password: &str) -> StoreResult<bool> {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};

        let hash: Option<String> = {
            let conn = self.lock();
            conn.query_row(
                "SELECT password_hash FROM accounts WHERE address = ?1",
                params![address.to_ascii_lowercase()],
                |row| row.get(0),
            )
            .optional()?
        };
        let Some(hash) = hash else {
            return Ok(false);
        };
        let Ok(parsed) = PasswordHash::new(&hash) else {
            return Ok(false);
        };
        Ok(argon2::Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok())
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

    /// Removes dead queue rows older than `max_age` so the queue table does
    /// not grow without bound. Diagnostics are already in the logs.
    pub fn purge_dead(&self, max_age: Duration) -> StoreResult<usize> {
        let conn = self.lock();
        let cutoff = now() - max_age.as_secs() as i64;
        let removed = conn.execute(
            "DELETE FROM outbound_queue WHERE status = 'dead' AND updated_at <= ?1",
            params![cutoff],
        )?;
        // Dead rows keep their raw blob for operator re-arming; once the row
        // is gone the blob is unreachable and must be reclaimed.
        conn.execute(
            "DELETE FROM queue_blobs WHERE id NOT IN (
                 SELECT DISTINCT blob_id FROM outbound_queue WHERE blob_id IS NOT NULL
             )",
            [],
        )?;
        Ok(removed)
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

    /// Returns the batch id assigned to an enqueued row. The API needs it to
    /// answer `POST /api/v1/messages` without changing the queue trait.
    pub fn batch_id_for_row(&self, row_id: i64) -> StoreResult<Option<String>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT batch_id FROM outbound_queue WHERE id = ?1",
                params![row_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Aggregates every per-recipient row of one submission batch.
    pub fn outbound_batch(&self, batch_id: &str) -> StoreResult<Option<OutboundBatchStatus>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT COALESCE(recipient, ''), status, attempts, last_error, receipt,
                    created_at, updated_at
             FROM outbound_queue WHERE batch_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map(params![batch_id], |row| {
                Ok((
                    OutboundRecipientStatus {
                        recipient: row.get(0)?,
                        status: row.get(1)?,
                        attempts: row.get::<_, i64>(2)?.max(0) as u32,
                        last_error: row.get(3)?,
                        receipt: row.get(4)?,
                    },
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            return Ok(None);
        }

        let mut pending = 0u64;
        let mut sent = 0u64;
        let mut dead = 0u64;
        let mut created_at = i64::MAX;
        let mut updated_at = i64::MIN;
        let mut recipients = Vec::with_capacity(rows.len());
        for (recipient, created, updated) in rows {
            match recipient.status.as_str() {
                "sent" => sent += 1,
                "dead" => dead += 1,
                _ => pending += 1,
            }
            created_at = created_at.min(created);
            updated_at = updated_at.max(updated);
            recipients.push(recipient);
        }
        let total = recipients.len() as u64;
        Ok(Some(OutboundBatchStatus {
            batch_id: batch_id.to_owned(),
            total,
            pending,
            sent,
            dead,
            created_at,
            updated_at,
            recipients,
        }))
    }

    /// Fetches a stored idempotent response, dropping it first when expired.
    pub fn idempotency_get(
        &self,
        token: &str,
        key: &str,
    ) -> StoreResult<Option<IdempotencyRecord>> {
        let conn = self.lock();
        let ts = now();
        conn.execute(
            "DELETE FROM idempotency_keys WHERE token = ?1 AND key = ?2 AND expires_at <= ?3",
            params![token, key, ts],
        )?;
        Ok(conn
            .query_row(
                "SELECT request_hash, status, response FROM idempotency_keys
                 WHERE token = ?1 AND key = ?2",
                params![token, key],
                |row| {
                    Ok(IdempotencyRecord {
                        request_hash: row.get(0)?,
                        status: row.get::<_, i64>(1)?.clamp(0, u16::MAX as i64) as u16,
                        response: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    /// Remembers a successful API response for `ttl`.
    pub fn idempotency_put(
        &self,
        token: &str,
        key: &str,
        request_hash: &str,
        status: u16,
        response: &str,
        ttl: Duration,
    ) -> StoreResult<()> {
        let conn = self.lock();
        let ts = now();
        let expires_at = ts + ttl.as_secs().max(1) as i64;
        conn.execute(
            "INSERT INTO idempotency_keys
                 (token, key, request_hash, status, response, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(token, key) DO UPDATE SET
                 request_hash = excluded.request_hash,
                 status = excluded.status,
                 response = excluded.response,
                 created_at = excluded.created_at,
                 expires_at = excluded.expires_at",
            params![
                token,
                key,
                request_hash,
                status as i64,
                response,
                ts,
                expires_at
            ],
        )?;
        Ok(())
    }

    /// Removes expired idempotency records (hourly housekeeping).
    pub fn purge_idempotency(&self) -> StoreResult<usize> {
        let conn = self.lock();
        Ok(conn.execute(
            "DELETE FROM idempotency_keys WHERE expires_at <= ?1",
            params![now()],
        )?)
    }

    /// Message/account/byte totals for operational status.
    pub fn summary(&self) -> StoreResult<StoreSummary> {
        let conn = self.lock();
        let (messages, message_bytes): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM messages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let accounts: i64 =
            conn.query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))?;
        Ok(StoreSummary {
            messages: messages.max(0) as u64,
            accounts: accounts.max(0) as u64,
            message_bytes: message_bytes.max(0) as u64,
        })
    }

    /// Re-arms every permanently failed row of one batch.
    ///
    /// Attempts are reset so the refreshed batch gets the full retry budget.
    /// Returns the number of rows moved back to `pending`.
    pub fn retry_batch(&self, batch_id: &str) -> StoreResult<usize> {
        let conn = self.lock();
        let ts = now();
        Ok(conn.execute(
            "UPDATE outbound_queue
             SET status = 'pending', attempts = 0, next_attempt_at = ?2,
                 last_error = NULL, updated_at = ?2
             WHERE batch_id = ?1 AND status = 'dead'",
            params![batch_id, ts],
        )?)
    }

    /// Age in seconds of the oldest pending queue row, if any.
    pub fn oldest_pending_age_secs(&self) -> StoreResult<Option<u64>> {
        let conn = self.lock();
        let oldest: Option<i64> = conn.query_row(
            "SELECT MIN(next_attempt_at) FROM outbound_queue WHERE status = 'pending'",
            [],
            |row| row.get(0),
        )?;
        Ok(oldest.map(|ts| (now() - ts).max(0) as u64))
    }

    /// Re-arms up to `limit` permanently failed rows, oldest first.
    ///
    /// Used by `/_ops/queue/retry` when the operator does not name a batch.
    pub fn retry_dead(&self, limit: usize) -> StoreResult<usize> {
        let conn = self.lock();
        let ts = now();
        Ok(conn.execute(
            "UPDATE outbound_queue
             SET status = 'pending', attempts = 0, next_attempt_at = ?1,
                 last_error = NULL, updated_at = ?1
             WHERE id IN (
                 SELECT id FROM outbound_queue WHERE status = 'dead'
                 ORDER BY id ASC LIMIT ?2
             )",
            params![ts, limit as i64],
        )?)
    }
}

/// Adds a column when the table does not already have it.
fn ensure_column(conn: &Connection, table: &str, column: &str, kind: &str) -> StoreResult<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let existing: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !existing.iter().any(|name| name == column) {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {kind}"),
            [],
        )?;
    }
    Ok(())
}

/// Cleans up a terminal queue row's shared blob and decides whether its
/// submission batch is finished.
///
/// Returns a [`DeadBatch`] exactly once per original submission — when the
/// last recipient reaches a terminal state and at least one recipient failed.
fn finish_queue_row(
    tx: &rusqlite::Transaction<'_>,
    id: i64,
    trigger_dead: bool,
) -> StoreResult<Option<DeadBatch>> {
    let (envelope, blob_id, batch_id, envelope_from, last_error): (
        String,
        Option<i64>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = tx.query_row(
        "SELECT envelope, blob_id, batch_id, envelope_from, last_error
         FROM outbound_queue WHERE id = ?1",
        params![id],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )?;

    if let Some(blob_id) = blob_id {
        let remaining: i64 = tx.query_row(
            "SELECT COUNT(*) FROM outbound_queue
             WHERE blob_id = ?1 AND status = 'pending'",
            params![blob_id],
            |row| row.get(0),
        )?;
        if remaining == 0 {
            // Keep the blob while a dead row exists so operators can re-arm
            // the batch (`/_ops/queue/retry`). Purge removes it later.
            let dead: i64 = tx.query_row(
                "SELECT COUNT(*) FROM outbound_queue
                 WHERE blob_id = ?1 AND status = 'dead'",
                params![blob_id],
                |row| row.get(0),
            )?;
            if dead == 0 {
                tx.execute("DELETE FROM queue_blobs WHERE id = ?1", params![blob_id])?;
            }
        }
    }

    let Some(batch_id) = batch_id else {
        // Row enqueued before batches existed (or a standalone DSN).
        if !trigger_dead {
            return Ok(None);
        }
        let value: serde_json::Value = serde_json::from_str(&envelope)?;
        let payload = decode_payload(&value).map_err(|e| StoreError::Other(e.to_string()))?;
        return Ok(Some(DeadBatch {
            from: payload.envelope_from().to_owned(),
            recipients: payload.recipients().to_vec(),
            diagnostic: last_error.unwrap_or_default(),
        }));
    };

    let pending: i64 = tx.query_row(
        "SELECT COUNT(*) FROM outbound_queue
         WHERE batch_id = ?1 AND status = 'pending'",
        params![batch_id],
        |row| row.get(0),
    )?;
    if pending > 0 {
        return Ok(None);
    }

    let mut stmt = tx.prepare(
        "SELECT recipient, COALESCE(last_error, 'delivery failed')
         FROM outbound_queue
         WHERE batch_id = ?1 AND status = 'dead'
         ORDER BY id",
    )?;
    let failed = stmt
        .query_map(params![batch_id], |row| {
            Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    if failed.is_empty() {
        return Ok(None);
    }
    let recipients: Vec<String> = failed.iter().filter_map(|(r, _)| r.clone()).collect();
    let diagnostic = failed
        .iter()
        .map(|(recipient, error)| match recipient {
            Some(recipient) => format!("{recipient}: {error}"),
            None => error.clone(),
        })
        .collect::<Vec<_>>()
        .join("; ");
    Ok(Some(DeadBatch {
        from: envelope_from.unwrap_or_default(),
        recipients,
        diagnostic,
    }))
}

fn row_to_message(row: &Row<'_>) -> rusqlite::Result<StoreResult<StoredMessage>> {
    let attachments_raw: String = row.get(10)?;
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
        dkim: row.get(8)?,
        dmarc: row.get(9)?,
        attachments,
        received_at: row.get(11)?,
    }))
}

impl OutboundQueue for Database {
    /// Enqueues one row per recipient.
    ///
    /// Splitting here is what makes delivery idempotent across recipients: a
    /// failure for one address can only retry that address, so recipients
    /// already delivered by an earlier attempt are never sent the message
    /// twice.
    async fn enqueue(&self, mail: Mail) -> Result<i64, QueueError> {
        if mail.to.is_empty() {
            return Err(QueueError::Storage("no recipients".into()));
        }
        let recipients = mail.to.clone();
        let payloads = recipients
            .iter()
            .map(|recipient| {
                let mut single = mail.clone();
                single.to = vec![recipient.clone()];
                QueuePayload::Mail(single)
            })
            .collect();
        self.enqueue_batch(payloads, recipients, mail.from.clone(), None)
            .await
    }

    async fn enqueue_raw(&self, from: &str, to: &[String], data: &[u8]) -> Result<i64, QueueError> {
        if to.is_empty() {
            return Err(QueueError::Storage("no recipients".into()));
        }
        // The raw bytes live in `queue_blobs`; each row only carries its
        // recipient and a reference to the shared blob.
        let payloads = to
            .iter()
            .map(|recipient| QueuePayload::Raw {
                from: from.to_owned(),
                to: vec![recipient.clone()],
                data: Vec::new(),
            })
            .collect();
        self.enqueue_batch(payloads, to.to_vec(), from.to_owned(), Some(data.to_vec()))
            .await
    }

    async fn claim_due(&self, limit: usize, lease: Duration) -> Result<Vec<QueueItem>, QueueError> {
        // The lease must outlive the delivery attempt; the worker enforces
        // this at config validation and passes the same value here.
        let lease_secs = lease.as_secs().max(1) as i64;
        self.blocking(move |conn| {
            let ts = now();
            let tx = conn.transaction()?;
            let mut stmt = tx.prepare(
                "SELECT id, envelope, attempts, blob_id, batch_id FROM outbound_queue
                 WHERE status = 'pending' AND next_attempt_at <= ?1
                 ORDER BY next_attempt_at ASC LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(params![ts, limit as i64], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut items = Vec::with_capacity(rows.len());
            for (id, envelope, attempts, blob_id, batch_id) in rows {
                tx.execute(
                    "UPDATE outbound_queue
                     SET attempts = attempts + 1, next_attempt_at = ?2, updated_at = ?3
                     WHERE id = ?1",
                    params![id, ts + lease_secs, ts],
                )?;
                let value: serde_json::Value = serde_json::from_str(&envelope)?;
                let mut payload =
                    decode_payload(&value).map_err(|e| StoreError::Other(e.to_string()))?;
                if let Some(blob_id) = blob_id {
                    let data: Vec<u8> = tx.query_row(
                        "SELECT data FROM queue_blobs WHERE id = ?1",
                        params![blob_id],
                        |r| r.get(0),
                    )?;
                    if let QueuePayload::Raw { data: bytes, .. } = &mut payload {
                        *bytes = data;
                    }
                }
                items.push(QueueItem {
                    id,
                    payload,
                    attempts: attempts.max(0) as u32 + 1,
                    batch_id,
                });
            }
            tx.commit()?;
            Ok(items)
        })
        .await
    }

    async fn mark_sent(&self, id: i64, receipt: &Receipt) -> Result<Option<DeadBatch>, QueueError> {
        let receipt = serde_json::json!({
            "backend": receipt.backend,
            "message_id": receipt.message_id,
            "request_id": receipt.request_id,
            "env_id": receipt.env_id,
        })
        .to_string();
        self.blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE outbound_queue
                 SET status = 'sent', receipt = ?2, last_error = NULL, updated_at = ?3
                 WHERE id = ?1",
                params![id, receipt, now()],
            )?;
            let dead = finish_queue_row(&tx, id, false)?;
            tx.commit()?;
            Ok(dead)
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

    async fn mark_dead(&self, id: i64, error: &str) -> Result<Option<DeadBatch>, QueueError> {
        let error = error.to_owned();
        self.blocking(move |conn| {
            let tx = conn.transaction()?;
            tx.execute(
                "UPDATE outbound_queue
                 SET status = 'dead', last_error = ?2, updated_at = ?3
                 WHERE id = ?1",
                params![id, error, now()],
            )?;
            let dead = finish_queue_row(&tx, id, true)?;
            tx.commit()?;
            Ok(dead)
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

    fn sample_received() -> ReceivedMessage {
        ReceivedMessage {
            mailbox: "alice@example.com".into(),
            sender: "bob@remote.org".into(),
            subject: "backup".into(),
            message_id: Some("<backup@remote.org>".into()),
            maildir_path: "/var/mail/example.com/alice/new/1".into(),
            size: 10,
            spf: None,
            dkim: None,
            dmarc: None,
            attachments: Vec::new(),
            received_at: now(),
        }
    }

    #[test]
    fn schema_version_is_recorded_and_databases_are_verified() {
        let db = db();
        assert_eq!(db.schema_version().unwrap(), SCHEMA_VERSION);
        db.integrity_check().unwrap();
    }

    #[test]
    fn backup_produces_an_openable_snapshot_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let db = db();
        db.insert_message(&sample_received()).unwrap();

        let dest = dir.path().join("snapshot.db");
        db.backup_to(&dest).unwrap();
        assert!(dest.is_file());
        assert!(
            db.backup_to(&dest).is_err(),
            "an existing backup must not be overwritten"
        );

        let restored = Database::open(&dest).unwrap();
        assert_eq!(restored.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(restored.all_messages().unwrap().len(), 1);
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
                dkim: Some("pass".into()),
                dmarc: None,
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
    fn verify_account_checks_argon2_password() {
        use argon2::password_hash::SaltString;
        use argon2::{Argon2, PasswordHasher};

        let db = db();
        let salt = SaltString::from_b64("c2FsdC1mb3ItdGVzdA").unwrap();
        let hash = Argon2::default()
            .hash_password(b"correct-horse", &salt)
            .unwrap()
            .to_string();
        db.upsert_account("alice@example.com", &hash).unwrap();

        assert!(db
            .verify_account("alice@example.com", "correct-horse")
            .unwrap());
        // Lookup is case-insensitive, the password is not.
        assert!(db
            .verify_account("ALICE@example.com", "correct-horse")
            .unwrap());
        assert!(!db.verify_account("alice@example.com", "wrong").unwrap());
        assert!(!db
            .verify_account("bob@example.com", "correct-horse")
            .unwrap());
        // A malformed stored hash must not panic or authenticate.
        db.upsert_account("broken@example.com", "not-a-hash")
            .unwrap();
        assert!(!db.verify_account("broken@example.com", "anything").unwrap());
    }

    #[test]
    fn flags_and_mailbox_status() {
        let db = db();
        let mailbox = "alice@example.com";
        let first = db
            .insert_message(&ReceivedMessage {
                mailbox: mailbox.into(),
                sender: "bob@remote.org".into(),
                subject: "one".into(),
                message_id: None,
                maildir_path: "/tmp/1".into(),
                size: 10,
                spf: None,
                dkim: None,
                dmarc: None,
                attachments: Vec::new(),
                received_at: now(),
            })
            .unwrap();
        let _second = db
            .insert_message(&ReceivedMessage {
                mailbox: mailbox.into(),
                sender: "bob@remote.org".into(),
                subject: "two".into(),
                message_id: None,
                maildir_path: "/tmp/2".into(),
                size: 20,
                spf: None,
                dkim: None,
                dmarc: None,
                attachments: Vec::new(),
                received_at: now(),
            })
            .unwrap();

        assert_eq!(db.flags_for(first).unwrap(), "");
        let status = db.mailbox_status(mailbox).unwrap();
        assert_eq!(status.messages, 2);
        assert_eq!(status.unseen, 2);
        assert_eq!(status.uidnext, first + 2);
        assert_eq!(status.uidvalidity, 1);

        db.set_flags(first, "\\Seen \\Flagged").unwrap();
        assert_eq!(db.flags_for(first).unwrap(), "\\Seen \\Flagged");
        let status = db.mailbox_status(mailbox).unwrap();
        assert_eq!(status.unseen, 1);

        let ordered = db.list_mailbox_by_uid(mailbox).unwrap();
        assert_eq!(ordered.len(), 2);
        assert!(ordered[0].id < ordered[1].id);

        let deleted = db.delete_message(first).unwrap().expect("exists");
        assert_eq!(deleted.maildir_path, "/tmp/1");
        assert!(db.get_message(first).unwrap().is_none());
        assert_eq!(db.mailbox_status(mailbox).unwrap().messages, 1);
    }

    #[test]
    fn folders_create_list_rename_and_delete() {
        let db = db();
        let account = "alice@example.com";
        assert!(db.create_mailbox(account).unwrap());
        assert!(!db.create_mailbox(account).unwrap());
        assert!(db.create_mailbox("alice@example.com/Archive").unwrap());
        assert!(db.create_mailbox("alice@example.com/Archive/2025").unwrap());
        assert!(db.mailbox_exists("alice@example.com/Archive").unwrap());
        assert!(!db.mailbox_exists("alice@example.com/Nope").unwrap());

        let mailboxes = db.list_mailboxes(account).unwrap();
        assert_eq!(
            mailboxes,
            vec![
                "alice@example.com".to_string(),
                "alice@example.com/Archive".to_string(),
                "alice@example.com/Archive/2025".to_string()
            ]
        );
        // Another account's folders are not visible.
        assert!(db.list_mailboxes("bob@example.com").unwrap().is_empty());

        db.rename_mailbox(
            "alice@example.com/Archive",
            "alice@example.com/Old",
            "/mail/example.com/alice/.Archive",
            "/mail/example.com/alice/.Old",
        )
        .unwrap();
        assert_eq!(
            db.list_mailboxes(account).unwrap(),
            vec![
                "alice@example.com".to_string(),
                "alice@example.com/Old".to_string(),
                "alice@example.com/Old/2025".to_string()
            ]
        );

        let removed = db.delete_mailbox("alice@example.com/Old").unwrap();
        assert!(removed.is_empty());
        // Only the account's own (INBOX) row remains.
        assert_eq!(
            db.list_mailboxes(account).unwrap(),
            vec![account.to_string()]
        );
    }

    #[tokio::test]
    async fn queue_enqueue_raw_preserves_bytes() {
        let db = db();
        let raw = b"From: you@example.com\r\n\r\nhello\r\n";
        let id = db
            .enqueue_raw("you@example.com", &["them@remote.org".into()], raw)
            .await
            .unwrap();
        let claimed = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, id);
        match &claimed[0].payload {
            QueuePayload::Raw { from, to, data } => {
                assert_eq!(from, "you@example.com");
                assert_eq!(to, &vec!["them@remote.org".to_string()]);
                assert_eq!(data.as_slice(), raw);
            }
            other => panic!("expected raw payload, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn batch_ids_are_unique_across_enqueues() {
        let db = db();
        for subject in ["a", "b"] {
            db.enqueue(Mail {
                from: "you@example.com".into(),
                from_alias: None,
                to: vec!["them@remote.org".into()],
                subject: subject.into(),
                text: Some("body".into()),
                html: None,
            })
            .await
            .unwrap();
        }
        let conn = db.lock();
        let mut stmt = conn
            .prepare("SELECT DISTINCT batch_id FROM outbound_queue")
            .unwrap();
        let ids: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(ids.len(), 2, "{ids:?}");
        // UUIDs, not timestamp+counter values.
        assert!(ids.iter().all(|id| id.len() == 36), "{ids:?}");
    }

    #[test]
    fn purge_dead_respects_retention_and_keeps_pending_rows() {
        let db = db();
        {
            let conn = db.lock();
            let old = now() - 10_000;
            for (status, updated_at) in [("dead", old), ("dead", now()), ("pending", old)] {
                conn.execute(
                    "INSERT INTO outbound_queue
                         (envelope, status, attempts, next_attempt_at, created_at, updated_at)
                     VALUES ('{}', ?1, 0, 0, ?2, ?2)",
                    params![status, updated_at],
                )
                .unwrap();
            }
        }
        let removed = db.purge_dead(Duration::from_secs(5_000)).unwrap();
        assert_eq!(removed, 1, "only the expired dead row is purged");
        let conn = db.lock();
        let dead: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM outbound_queue WHERE status = 'dead'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(dead, 1);
    }

    #[tokio::test]
    async fn multi_recipient_messages_are_split_per_recipient() {
        let db = db();
        let raw = b"From: you@example.com\r\n\r\nhello\r\n";
        db.enqueue_raw(
            "you@example.com",
            &["a@remote.org".into(), "b@remote.org".into()],
            raw,
        )
        .await
        .unwrap();
        db.enqueue(Mail {
            from: "you@example.com".into(),
            from_alias: None,
            to: vec!["c@remote.org".into(), "d@remote.org".into()],
            subject: "hi".into(),
            text: Some("body".into()),
            html: None,
        })
        .await
        .unwrap();

        // Four independent rows, each with a single recipient.
        let claimed = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert_eq!(claimed.len(), 4);
        let mut recipients: Vec<String> = claimed
            .iter()
            .flat_map(|item| item.payload.recipients().to_vec())
            .collect();
        recipients.sort();
        assert_eq!(
            recipients,
            vec![
                "a@remote.org".to_string(),
                "b@remote.org".to_string(),
                "c@remote.org".to_string(),
                "d@remote.org".to_string(),
            ]
        );
        assert!(claimed
            .iter()
            .all(|item| item.payload.recipients().len() == 1));
    }

    #[tokio::test]
    async fn one_batch_shares_one_blob_and_emits_one_dsn() {
        let db = db();
        let raw = b"From: you@example.com\r\n\r\nhello\r\n";
        db.enqueue_raw(
            "you@example.com",
            &["a@remote.org".into(), "b@remote.org".into()],
            raw,
        )
        .await
        .unwrap();

        let blobs: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM queue_blobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(blobs, 1, "both rows share a single raw blob");

        let items = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert_eq!(items.len(), 2);
        // First terminal row must not bounce yet.
        assert!(db
            .mark_dead(items[0].id, "550 5.1.1 a")
            .await
            .unwrap()
            .is_none());
        let batch = db
            .mark_dead(items[1].id, "550 5.1.1 b")
            .await
            .unwrap()
            .expect("last terminal row finishes the batch");
        assert_eq!(batch.from, "you@example.com");
        let mut recipients = batch.recipients.clone();
        recipients.sort();
        assert_eq!(
            recipients,
            vec!["a@remote.org".to_string(), "b@remote.org".to_string()]
        );
        assert!(batch.diagnostic.contains("a@remote.org"));
        assert!(batch.diagnostic.contains("b@remote.org"));

        let blobs: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM queue_blobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            blobs, 1,
            "blob is retained while dead rows can still be retried"
        );
        db.purge_dead(Duration::ZERO).unwrap();
        let blobs: i64 = db
            .lock()
            .query_row("SELECT COUNT(*) FROM queue_blobs", [], |row| row.get(0))
            .unwrap();
        assert_eq!(blobs, 0, "purging dead rows reclaims the blob");
    }

    #[tokio::test]
    async fn a_successful_final_recipient_still_reports_earlier_failures() {
        let db = db();
        db.enqueue_raw(
            "you@example.com",
            &["bad@remote.org".into(), "good@remote.org".into()],
            b"From: you@example.com\r\n\r\nhello\r\n",
        )
        .await
        .unwrap();
        let items = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert!(db.mark_dead(items[0].id, "550").await.unwrap().is_none());
        let batch = db
            .mark_sent(items[1].id, &Receipt::default())
            .await
            .unwrap()
            .expect("final successful row reports the earlier failure");
        assert_eq!(batch.recipients, vec!["bad@remote.org".to_string()]);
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

        let claimed = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, id);
        assert_eq!(claimed[0].attempts, 1);
        match &claimed[0].payload {
            QueuePayload::Mail(mail) => assert_eq!(mail.to, vec!["them@remote.org"]),
            other => panic!("expected mail payload, got {other:?}"),
        }

        // Claimed messages are leased: a second scan must not return them.
        assert!(db
            .claim_due(10, Duration::from_secs(300))
            .await
            .unwrap()
            .is_empty());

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
        assert_eq!(
            db.claim_due(10, Duration::from_secs(300))
                .await
                .unwrap()
                .len(),
            2
        );

        db.mark_retry(retry_id, Duration::from_secs(3600), "temp fail")
            .await
            .unwrap();
        db.mark_dead(dead_id, "permanent").await.unwrap();

        let stats = db.stats().await.unwrap();
        assert_eq!(stats.dead, 1);
        assert_eq!(stats.pending, 1);

        // The retried message is not due yet.
        assert!(db
            .claim_due(10, Duration::from_secs(300))
            .await
            .unwrap()
            .is_empty());
        {
            let conn = db.lock();
            conn.execute(
                "UPDATE outbound_queue SET next_attempt_at = 0 WHERE id = ?1",
                params![retry_id],
            )
            .unwrap();
        }
        let claimed = db.claim_due(10, Duration::from_secs(300)).await.unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].attempts, 2);
        match &claimed[0].payload {
            QueuePayload::Mail(mail) => assert_eq!(mail.subject, "hello"),
            other => panic!("expected mail payload, got {other:?}"),
        }
    }

    #[test]
    fn greylist_purge() {
        let db = db();
        db.greylist_check("1.2.3.4", "s@a", "r@b", Duration::from_secs(60))
            .unwrap();
        assert_eq!(db.purge_greylist(Duration::from_secs(3600)).unwrap(), 0);
        assert_eq!(db.purge_greylist(Duration::ZERO).unwrap(), 1);
    }

    #[tokio::test]
    async fn outbound_batch_aggregates_recipients() {
        let db = db();
        let row = db
            .enqueue(Mail {
                from: "you@example.com".into(),
                from_alias: None,
                to: vec!["a@remote.org".into(), "b@remote.org".into()],
                subject: "batch".into(),
                text: Some("body".into()),
                html: None,
            })
            .await
            .unwrap();
        let batch_id = db.batch_id_for_row(row).unwrap().expect("batch id");

        let status = db.outbound_batch(&batch_id).unwrap().expect("batch");
        assert_eq!(status.total, 2);
        assert_eq!(status.pending, 2);
        assert_eq!(status.sent, 0);
        assert_eq!(status.dead, 0);
        assert_eq!(status.recipients.len(), 2);

        let ids: Vec<i64> = {
            let conn = db.lock();
            let mut stmt = conn
                .prepare("SELECT id FROM outbound_queue WHERE batch_id = ?1 ORDER BY id")
                .unwrap();
            stmt.query_map(params![batch_id], |r| r.get(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        db.mark_sent(ids[0], &Receipt::default()).await.unwrap();
        db.mark_dead(ids[1], "550 no such user").await.unwrap();

        let status = db.outbound_batch(&batch_id).unwrap().expect("batch");
        assert_eq!(status.pending, 0);
        assert_eq!(status.sent, 1);
        assert_eq!(status.dead, 1);
        assert!(status
            .recipients
            .iter()
            .any(|r| r.last_error.as_deref() == Some("550 no such user")));
        assert!(db.outbound_batch("missing-batch").unwrap().is_none());
    }

    #[test]
    fn idempotency_records_are_tenant_scoped_and_expire() {
        let db = db();
        let hash = "sha256:abc";
        db.idempotency_put(
            "token-a",
            "key-1",
            hash,
            202,
            r#"{"ok":true}"#,
            Duration::from_secs(3600),
        )
        .unwrap();

        let record = db
            .idempotency_get("token-a", "key-1")
            .unwrap()
            .expect("stored");
        assert_eq!(record.status, 202);
        assert_eq!(record.request_hash, hash);
        assert_eq!(record.response, r#"{"ok":true}"#);

        // Another tenant must not see the response.
        assert!(db.idempotency_get("token-b", "key-1").unwrap().is_none());

        // Expired records are dropped on read.
        db.idempotency_put("token-a", "key-2", hash, 202, "{}", Duration::from_secs(1))
            .unwrap();
        {
            let conn = db.lock();
            conn.execute(
                "UPDATE idempotency_keys SET expires_at = ?1 WHERE key = 'key-2'",
                params![now() - 1],
            )
            .unwrap();
        }
        assert!(db.idempotency_get("token-a", "key-2").unwrap().is_none());
        assert_eq!(db.purge_idempotency().unwrap(), 0);
    }

    #[tokio::test]
    async fn summary_and_dead_batch_retry() {
        let db = db();
        db.insert_message(&sample_received()).unwrap();
        let accounts_before = db.summary().unwrap().accounts;

        let row = db.enqueue(sample_mail()).await.unwrap();
        let batch_id = db.batch_id_for_row(row).unwrap().expect("batch");
        assert_eq!(
            db.claim_due(10, Duration::from_secs(300))
                .await
                .unwrap()
                .len(),
            1
        );
        db.mark_dead(row, "550").await.unwrap();

        let summary = db.summary().unwrap();
        assert_eq!(summary.messages, 1);
        assert_eq!(summary.message_bytes, 10);
        assert_eq!(summary.accounts, accounts_before);

        assert_eq!(db.retry_batch(&batch_id).unwrap(), 1);
        let status = db.outbound_batch(&batch_id).unwrap().unwrap();
        assert_eq!(status.pending, 1);
        assert_eq!(status.dead, 0);
        assert_eq!(status.recipients[0].attempts, 0);
        // Nothing dead left to re-arm.
        assert_eq!(db.retry_batch(&batch_id).unwrap(), 0);
    }
}
