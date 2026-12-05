//! IMAP4rev1 command state machine.
//!
//! The implemented subset covers what a mail client needs to read and manage
//! a mailbox: authentication, mailbox selection, listing, FETCH/SEARCH/STORE,
//! COPY/APPEND/EXPUNGE and folder management. UIDs are the SQLite message ids,
//! so they are stable for the lifetime of the store (UIDVALIDITY = 1).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anymail_core::LoginThrottle;
use anymail_store::{Database, MaildirWriter, ReceivedMessage, StoredMessage};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use mail_parser::MessageParser;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::parser::{nstring, parse_seq_set, quote, tokenize_line, wildcard_match, Token};

/// Maximum command line accepted.
const MAX_COMMAND_LINE: usize = 8192;
/// Upper bound for a single literal (APPEND size is checked separately).
const MAX_LITERAL: usize = 64 * 1024 * 1024;
/// Longest idle period before the connection is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(1800);

/// Runtime options for one IMAP listener.
#[derive(Debug, Clone)]
pub struct ImapOptions {
    /// Maximum accepted APPEND size in bytes.
    pub max_append_size: usize,
    /// Whether LOGIN/AUTHENTICATE are allowed without TLS.
    pub allow_plaintext_auth: bool,
    /// Whether the listener can upgrade to TLS (advertises STARTTLS).
    pub tls_offered: bool,
    /// Domain announced in the greeting.
    pub helo_domain: String,
}

impl Default for ImapOptions {
    fn default() -> Self {
        Self {
            max_append_size: 25 * 1024 * 1024,
            allow_plaintext_auth: false,
            tls_offered: false,
            helo_domain: "mail.example.com".into(),
        }
    }
}

/// Shared state for all IMAP sessions.
pub struct ImapContext {
    pub options: ImapOptions,
    pub db: Arc<Database>,
    pub maildir: Arc<MaildirWriter>,
    /// Shared failed-login throttle.
    pub throttle: Arc<LoginThrottle>,
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImapOutcome {
    /// The connection was closed.
    Done,
    /// The client asked for STARTTLS.
    StartTls,
}

/// A framed IMAP connection.
pub struct ImapConnection<S> {
    io: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S> ImapConnection<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Wraps a byte stream.
    pub fn new(io: S) -> Self {
        Self {
            io,
            buf: Vec::with_capacity(8192),
            pos: 0,
        }
    }

    /// Consumes the connection, returning the stream and pipelined bytes.
    pub fn into_parts(self) -> (S, Vec<u8>) {
        (self.io, self.buf[self.pos..].to_vec())
    }

    fn compact(&mut self) {
        if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    async fn read_line(&mut self, max: usize) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(index) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + index;
                let mut line = self.buf[self.pos..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos = end + 1;
                self.compact();
                return Ok(Some(line));
            }
            if self.buf.len() - self.pos > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            let mut chunk = [0u8; 4096];
            let read = tokio::time::timeout(IDLE_TIMEOUT, self.io.read(&mut chunk))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "session idle timeout")
                })??;
            if read == 0 {
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..read]);
        }
    }

    async fn read_exact_bytes(&mut self, length: usize) -> std::io::Result<Vec<u8>> {
        if length > MAX_LITERAL {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "literal too large",
            ));
        }
        let mut out = Vec::with_capacity(length);
        let available = self.buf.len() - self.pos;
        let take = available.min(length);
        out.extend_from_slice(&self.buf[self.pos..self.pos + take]);
        self.pos += take;
        self.compact();
        while out.len() < length {
            let mut chunk = vec![0u8; (length - out.len()).min(65536)];
            let read = self.io.read(&mut chunk).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "connection closed inside a literal",
                ));
            }
            out.extend_from_slice(&chunk[..read]);
        }
        Ok(out)
    }

    /// Reads a full command, including any literals it contains.
    async fn read_command(&mut self) -> std::io::Result<Option<Vec<Token>>> {
        let mut tokens = Vec::new();
        let mut line = match self.read_line(MAX_COMMAND_LINE).await? {
            Some(line) => line,
            None => return Ok(None),
        };
        loop {
            let parsed = tokenize_line(&line);
            tokens.extend(parsed.tokens);
            match parsed.literal {
                Some(length) => {
                    let bytes = self.read_exact_bytes(length).await?;
                    tokens.push(Token::Literal(bytes));
                    line = match self.read_line(MAX_COMMAND_LINE).await? {
                        Some(line) => line,
                        None => return Ok(None),
                    };
                }
                None => break,
            }
        }
        Ok(Some(tokens))
    }

    async fn reply(&mut self, text: &str) -> std::io::Result<()> {
        let mut payload = String::with_capacity(text.len() + 2);
        payload.push_str(text);
        payload.push_str("\r\n");
        self.io.write_all(payload.as_bytes()).await?;
        self.io.flush().await
    }

    async fn write_bytes(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.io.write_all(bytes).await?;
        self.io.flush().await
    }

    /// Runs the session. `encrypted` reports whether the stream is already
    /// protected by TLS; `greet` is false after a STARTTLS handshake.
    pub async fn run(
        &mut self,
        peer: SocketAddr,
        ctx: &ImapContext,
        encrypted: bool,
        greet: bool,
    ) -> std::io::Result<ImapOutcome> {
        if greet {
            self.reply(&greeting(ctx)).await?;
        }

        let mut account: Option<String> = None;
        let mut selected: Option<Selected> = None;

        loop {
            let tokens = match self.read_command().await {
                Ok(Some(tokens)) => tokens,
                Ok(None) => return Ok(ImapOutcome::Done),
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                    let _ = self.reply("* BYE Idle timeout").await;
                    return Ok(ImapOutcome::Done);
                }
                Err(err) => return Err(err),
            };
            if tokens.len() < 2 {
                let tag = tokens
                    .first()
                    .and_then(Token::text)
                    .unwrap_or_else(|| "*".into());
                self.tagged_bad(&tag, "Malformed command").await?;
                continue;
            }

            let tag = tokens[0].text().unwrap_or_else(|| "*".into());
            let verb = tokens[1].upper().unwrap_or_default();
            let args = &tokens[2..];

            match verb.as_str() {
                "CAPABILITY" => {
                    self.reply(&format!("* CAPABILITY {}", capabilities(ctx)))
                        .await?;
                    self.tagged_ok(&tag, "CAPABILITY completed").await?;
                }
                "NOOP" => self.tagged_ok(&tag, "NOOP completed").await?,
                "LOGOUT" => {
                    self.reply("* BYE AnyMail IMAP server logging out").await?;
                    self.tagged_ok(&tag, "LOGOUT completed").await?;
                    return Ok(ImapOutcome::Done);
                }
                "STARTTLS" => {
                    if !ctx.options.tls_offered {
                        self.tagged_no(&tag, "STARTTLS not available").await?;
                        continue;
                    }
                    if account.is_some() {
                        self.tagged_bad(&tag, "STARTTLS not allowed after authentication")
                            .await?;
                        continue;
                    }
                    self.reply(&format!("{tag} OK Begin TLS negotiation now"))
                        .await?;
                    return Ok(ImapOutcome::StartTls);
                }
                "LOGIN" => {
                    if account.is_some() {
                        self.tagged_bad(&tag, "Already authenticated").await?;
                        continue;
                    }
                    if !encrypted && !ctx.options.allow_plaintext_auth {
                        self.tagged_no(&tag, "[PRIVACYREQUIRED] Encryption required")
                            .await?;
                        continue;
                    }
                    let Some(username) = args.first().and_then(Token::text) else {
                        self.tagged_bad(&tag, "LOGIN requires a username").await?;
                        continue;
                    };
                    let Some(password) = args.get(1).and_then(Token::text) else {
                        self.tagged_bad(&tag, "LOGIN requires a password").await?;
                        continue;
                    };
                    match verify(ctx, &username, &password, &peer.ip().to_string()).await? {
                        ImapAuth::Authenticated(user) => {
                            account = Some(user);
                            self.tagged_ok(&tag, "LOGIN completed").await?;
                        }
                        ImapAuth::Invalid => {
                            self.tagged_no(&tag, "[AUTHENTICATIONFAILED] Invalid credentials")
                                .await?;
                        }
                        ImapAuth::Throttled(remaining) => {
                            self.tagged_no(
                                &tag,
                                &format!(
                                    "[UNAVAILABLE] Too many failed attempts, retry in {} seconds",
                                    remaining.as_secs().max(1)
                                ),
                            )
                            .await?;
                        }
                    }
                }
                "AUTHENTICATE" => {
                    if account.is_some() {
                        self.tagged_bad(&tag, "Already authenticated").await?;
                        continue;
                    }
                    if !encrypted && !ctx.options.allow_plaintext_auth {
                        self.tagged_no(&tag, "[PRIVACYREQUIRED] Encryption required")
                            .await?;
                        continue;
                    }
                    let mechanism = args
                        .first()
                        .and_then(Token::upper)
                        .unwrap_or_else(|| "PLAIN".into());
                    let initial = args.get(1).and_then(Token::text);
                    match self
                        .authenticate(&mechanism, initial, ctx, &peer.ip().to_string())
                        .await?
                    {
                        ImapAuth::Authenticated(user) => {
                            account = Some(user);
                            self.tagged_ok(&tag, "AUTHENTICATE completed").await?;
                        }
                        ImapAuth::Invalid => {
                            self.tagged_no(&tag, "[AUTHENTICATIONFAILED] Invalid credentials")
                                .await?;
                        }
                        ImapAuth::Throttled(remaining) => {
                            self.tagged_no(
                                &tag,
                                &format!(
                                    "[UNAVAILABLE] Too many failed attempts, retry in {} seconds",
                                    remaining.as_secs().max(1)
                                ),
                            )
                            .await?;
                        }
                    }
                }
                "LIST" | "LSUB" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.list(&tag, &user, args, ctx).await?;
                }
                "STATUS" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.status(&tag, &user, args, ctx).await?;
                }
                "CREATE" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.create(&tag, &user, args, ctx).await?;
                }
                "DELETE" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.delete(&tag, &user, args, ctx).await?;
                }
                "RENAME" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.rename(&tag, &user, args, ctx).await?;
                }
                "SELECT" | "EXAMINE" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let read_only = verb == "EXAMINE";
                    match self.select(&tag, &user, args, read_only, ctx).await? {
                        Some(mailbox) => selected = Some(Selected { mailbox, read_only }),
                        None => selected = None,
                    }
                }
                "FETCH" => {
                    let Some(_user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    self.fetch(&tag, &current.mailbox, args, false, ctx).await?;
                }
                "SEARCH" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    self.search(&tag, &user, &current.mailbox, args, false, ctx)
                        .await?;
                }
                "STORE" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    if current.read_only {
                        self.tagged_no(&tag, "Mailbox is read-only").await?;
                        continue;
                    }
                    let mailbox = current.mailbox.clone();
                    self.store(&tag, &user, &mailbox, args, false, ctx).await?;
                }
                "COPY" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    let mailbox = current.mailbox.clone();
                    self.copy(&tag, &user, &mailbox, args, false, ctx).await?;
                }
                "APPEND" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    self.append(&tag, &user, args, ctx).await?;
                }
                "CHECK" => self.tagged_ok(&tag, "CHECK completed").await?,
                "CLOSE" => {
                    let Some(current) = selected.take() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    if !current.read_only {
                        expunge::<S>(&current.mailbox, ctx, None).await?;
                    }
                    self.tagged_ok(&tag, "CLOSE completed").await?;
                }
                "EXPUNGE" => {
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    if current.read_only {
                        self.tagged_no(&tag, "Mailbox is read-only").await?;
                        continue;
                    }
                    expunge(&current.mailbox, ctx, Some(&mut *self)).await?;
                    self.tagged_ok(&tag, "EXPUNGE completed").await?;
                }
                "UID" => {
                    let Some(user) = require_auth(self, &tag, &account).await? else {
                        continue;
                    };
                    let Some(current) = selected.as_ref() else {
                        self.tagged_bad(&tag, "No mailbox selected").await?;
                        continue;
                    };
                    let Some(subcommand) = args.first().and_then(Token::upper) else {
                        self.tagged_bad(&tag, "UID requires a subcommand").await?;
                        continue;
                    };
                    let rest = &args[1..];
                    match subcommand.as_str() {
                        "FETCH" => {
                            let mailbox = current.mailbox.clone();
                            self.fetch(&tag, &mailbox, rest, true, ctx).await?;
                        }
                        "SEARCH" => {
                            let mailbox = current.mailbox.clone();
                            self.search(&tag, &user, &mailbox, rest, true, ctx).await?;
                        }
                        "STORE" => {
                            if current.read_only {
                                self.tagged_no(&tag, "Mailbox is read-only").await?;
                                continue;
                            }
                            let mailbox = current.mailbox.clone();
                            self.store(&tag, &user, &mailbox, rest, true, ctx).await?;
                        }
                        "COPY" => {
                            let mailbox = current.mailbox.clone();
                            self.copy(&tag, &user, &mailbox, rest, true, ctx).await?;
                        }
                        _ => self.tagged_bad(&tag, "Unsupported UID subcommand").await?,
                    }
                }
                _ => {
                    self.tagged_bad(&tag, "Unknown command").await?;
                }
            }
        }
    }

    async fn tagged_ok(&mut self, tag: &str, text: &str) -> std::io::Result<()> {
        self.reply(&format!("{tag} OK {text}")).await
    }

    async fn tagged_no(&mut self, tag: &str, text: &str) -> std::io::Result<()> {
        self.reply(&format!("{tag} NO {text}")).await
    }

    async fn tagged_bad(&mut self, tag: &str, text: &str) -> std::io::Result<()> {
        self.reply(&format!("{tag} BAD {text}")).await
    }

    async fn authenticate(
        &mut self,
        mechanism: &str,
        initial: Option<String>,
        ctx: &ImapContext,
        peer_ip: &str,
    ) -> std::io::Result<ImapAuth> {
        match mechanism {
            "PLAIN" => {
                let response = match initial {
                    Some(value) => value,
                    None => self.continue_auth("").await?,
                };
                let decoded = match STANDARD.decode(response.trim()) {
                    Ok(decoded) => decoded,
                    Err(_) => return Ok(ImapAuth::Invalid),
                };
                let parts: Vec<&[u8]> = decoded.split(|byte| *byte == 0).collect();
                let (Some(username), Some(password)) = (
                    parts.len().checked_sub(2).and_then(|i| parts.get(i)),
                    parts.last(),
                ) else {
                    return Ok(ImapAuth::Invalid);
                };
                let (Ok(username), Ok(password)) =
                    (std::str::from_utf8(username), std::str::from_utf8(password))
                else {
                    return Ok(ImapAuth::Invalid);
                };
                verify(ctx, username, password, peer_ip).await
            }
            "LOGIN" => {
                let username = match initial {
                    Some(value) => match decode_text(&value) {
                        Some(value) => value,
                        None => return Ok(ImapAuth::Invalid),
                    },
                    None => {
                        let response = self.continue_auth("VXNlcm5hbWU6").await?;
                        match decode_text(&response) {
                            Some(value) => value,
                            None => return Ok(ImapAuth::Invalid),
                        }
                    }
                };
                let response = self.continue_auth("UGFzc3dvcmQ6").await?;
                let Some(password) = decode_text(&response) else {
                    return Ok(ImapAuth::Invalid);
                };
                verify(ctx, &username, &password, peer_ip).await
            }
            _ => Ok(ImapAuth::Invalid),
        }
    }

    async fn continue_auth(&mut self, challenge: &str) -> std::io::Result<String> {
        self.reply(&format!("+ {challenge}")).await?;
        match self.read_line(MAX_COMMAND_LINE).await? {
            Some(line) => Ok(String::from_utf8_lossy(&line).into_owned()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "client closed during AUTHENTICATE",
            )),
        }
    }

    async fn list(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        // Accept both `LIST "" "*"` and the common single-pattern form.
        let pattern = match args.len() {
            0 => String::new(),
            1 => args[0].text().unwrap_or_default(),
            _ => args[1].text().unwrap_or_default(),
        };
        if pattern.is_empty() {
            self.reply("* LIST (\\Noselect) \"/\" \"\"\"").await?;
            return self.tagged_ok(tag, "LIST completed").await;
        }

        let mut names = Vec::new();
        for key in ctx.db.list_mailboxes(account).map_err(store_err)? {
            names.push(display_name(account, &key));
        }
        if !names.iter().any(|name| name.eq_ignore_ascii_case("INBOX")) {
            names.push("INBOX".to_string());
        }
        names.sort();
        names.dedup();

        for name in &names {
            if !wildcard_match(&pattern, name) {
                continue;
            }
            let has_children = names
                .iter()
                .any(|other| other.starts_with(&format!("{name}/")));
            let attributes = if has_children {
                "\\HasChildren"
            } else {
                "\\HasNoChildren"
            };
            self.reply(&format!("* LIST ({attributes}) \"/\" {}", quote(name)))
                .await?;
        }
        self.tagged_ok(tag, "LIST completed").await
    }

    async fn status(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(name) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "STATUS requires a mailbox").await;
        };
        let Some(key) = resolve(ctx, account, &name).map_err(store_err)? else {
            return self.tagged_no(tag, "[NONEXISTENT] No such mailbox").await;
        };
        let status = ctx.db.mailbox_status(&key).map_err(store_err)?;
        let items: Vec<String> = args
            .iter()
            .filter_map(Token::upper)
            .map(|item| match item.as_str() {
                "MESSAGES" => format!("MESSAGES {}", status.messages),
                "UNSEEN" => format!("UNSEEN {}", status.unseen),
                "UIDNEXT" => format!("UIDNEXT {}", status.uidnext),
                "UIDVALIDITY" => format!("UIDVALIDITY {}", status.uidvalidity),
                "RECENT" => "RECENT 0".to_string(),
                _ => String::new(),
            })
            .filter(|item| !item.is_empty())
            .collect();
        self.reply(&format!(
            "* STATUS {} ({})",
            quote(&display_name(account, &key)),
            items.join(" ")
        ))
        .await?;
        self.tagged_ok(tag, "STATUS completed").await
    }

    async fn create(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(name) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "CREATE requires a mailbox").await;
        };
        if name.eq_ignore_ascii_case("INBOX") {
            return self.tagged_no(tag, "INBOX already exists").await;
        }
        if anymail_store::maildir::folder_maildir_name(&name).is_err() {
            return self.tagged_no(tag, "[CANNOT] Invalid mailbox name").await;
        }
        let key = mailbox_key(account, &name);
        if ctx.db.create_mailbox(&key).map_err(store_err)? {
            let folder = folder_name(account, &key);
            ctx.maildir
                .ensure_folder(account, folder.as_deref())
                .map_err(store_err)?;
            self.tagged_ok(tag, "CREATE completed").await
        } else {
            self.tagged_no(tag, "[ALREADYEXISTS] Mailbox already exists")
                .await
        }
    }

    async fn delete(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(name) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "DELETE requires a mailbox").await;
        };
        if name.eq_ignore_ascii_case("INBOX") {
            return self.tagged_no(tag, "Cannot delete INBOX").await;
        }
        if anymail_store::maildir::folder_maildir_name(&name).is_err() {
            return self.tagged_no(tag, "[CANNOT] Invalid mailbox name").await;
        }
        let Some(key) = resolve(ctx, account, &name).map_err(store_err)? else {
            return self.tagged_no(tag, "[NONEXISTENT] No such mailbox").await;
        };
        let paths = ctx.db.delete_mailbox(&key).map_err(store_err)?;
        for path in paths {
            let _ = std::fs::remove_file(path);
        }
        let folder = folder_name(account, &key);
        if let Some(folder) = folder {
            let dir = ctx
                .maildir
                .folder_dir(account, Some(&folder))
                .map_err(store_err)?;
            let _ = std::fs::remove_dir_all(dir);
        }
        self.tagged_ok(tag, "DELETE completed").await
    }

    async fn rename(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let (Some(from), Some(to)) = (
            args.first().and_then(Token::text),
            args.get(1).and_then(Token::text),
        ) else {
            return self.tagged_bad(tag, "RENAME requires two mailboxes").await;
        };
        if from.eq_ignore_ascii_case("INBOX") {
            return self.tagged_no(tag, "Cannot rename INBOX").await;
        }
        if anymail_store::maildir::folder_maildir_name(&from).is_err()
            || anymail_store::maildir::folder_maildir_name(&to).is_err()
        {
            return self.tagged_no(tag, "[CANNOT] Invalid mailbox name").await;
        }
        let Some(from_key) = resolve(ctx, account, &from).map_err(store_err)? else {
            return self.tagged_no(tag, "[NONEXISTENT] No such mailbox").await;
        };
        let to_key = mailbox_key(account, &to);
        if resolve(ctx, account, &to).map_err(store_err)?.is_some() {
            return self
                .tagged_no(tag, "[ALREADYEXISTS] Mailbox already exists")
                .await;
        }

        let from_folder = folder_name(account, &from_key);
        let to_folder = folder_name(account, &to_key);
        let old_dir = ctx
            .maildir
            .folder_dir(account, from_folder.as_deref())
            .map_err(store_err)?;
        let new_dir = ctx
            .maildir
            .folder_dir(account, to_folder.as_deref())
            .map_err(store_err)?;
        if old_dir.exists() {
            if let Some(parent) = new_dir.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            std::fs::rename(&old_dir, &new_dir).map_err(store_err)?;
        }
        ctx.db
            .rename_mailbox(
                &from_key,
                &to_key,
                &old_dir.to_string_lossy(),
                &new_dir.to_string_lossy(),
            )
            .map_err(store_err)?;
        self.tagged_ok(tag, "RENAME completed").await
    }

    async fn select(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        read_only: bool,
        ctx: &ImapContext,
    ) -> std::io::Result<Option<String>> {
        let Some(name) = args.first().and_then(Token::text) else {
            self.tagged_bad(tag, "SELECT requires a mailbox").await?;
            return Ok(None);
        };
        let Some(key) = resolve(ctx, account, &name).map_err(store_err)? else {
            self.tagged_no(tag, "[NONEXISTENT] No such mailbox").await?;
            return Ok(None);
        };
        let status = ctx.db.mailbox_status(&key).map_err(store_err)?;
        let messages = ctx.db.list_mailbox_by_uid(&key).map_err(store_err)?;
        let first_unseen = messages.iter().find(|message| {
            !ctx.db
                .flags_for(message.id)
                .map(|flags| has_flag(&flags, "\\Seen"))
                .unwrap_or(false)
        });

        self.reply("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)")
            .await?;
        self.reply(&format!("* {} EXISTS", status.messages)).await?;
        self.reply("* 0 RECENT").await?;
        if let Some(message) = first_unseen {
            let sequence = messages
                .iter()
                .position(|candidate| candidate.id == message.id)
                .unwrap_or(0)
                + 1;
            self.reply(&format!("* OK [UNSEEN {sequence}] First unseen message"))
                .await?;
        }
        self.reply(&format!(
            "* OK [UIDVALIDITY {}] UIDs valid",
            status.uidvalidity
        ))
        .await?;
        self.reply(&format!(
            "* OK [UIDNEXT {}] Predicted next UID",
            status.uidnext
        ))
        .await?;
        self.reply(
            "* OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Limited",
        )
        .await?;
        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        self.tagged_ok(tag, &format!("[{mode}] SELECT completed"))
            .await?;
        Ok(Some(key))
    }

    async fn fetch(
        &mut self,
        tag: &str,
        mailbox: &str,
        args: &[Token],
        uid_mode: bool,
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(set_spec) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "FETCH requires a message set").await;
        };
        let items: Vec<String> = args[1..].iter().filter_map(Token::text).collect();
        if items.is_empty() {
            return self.tagged_bad(tag, "FETCH requires data items").await;
        }
        let messages = ctx.db.list_mailbox_by_uid(mailbox).map_err(store_err)?;
        let max = if uid_mode {
            messages
                .last()
                .map(|message| message.id as u32)
                .unwrap_or(0)
        } else {
            messages.len() as u32
        };
        let Some(set) = parse_seq_set(&set_spec, max) else {
            return self.tagged_bad(tag, "Invalid message set").await;
        };

        for (index, message) in messages.iter().enumerate() {
            let sequence = index as u32 + 1;
            let matches = if uid_mode {
                set.contains(&(message.id as u32))
            } else {
                set.contains(&sequence)
            };
            if !matches {
                continue;
            }
            let response = render_fetch(sequence, message, &items, ctx)?;
            self.write_bytes(&response).await?;
        }
        self.tagged_ok(tag, "FETCH completed").await
    }

    async fn search(
        &mut self,
        tag: &str,
        _account: &str,
        mailbox: &str,
        args: &[Token],
        uid_mode: bool,
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let criteria = match SearchCriteria::parse(args) {
            Some(criteria) => criteria,
            None => return self.tagged_bad(tag, "Unsupported SEARCH criterion").await,
        };
        let messages = ctx.db.list_mailbox_by_uid(mailbox).map_err(store_err)?;
        let mut hits = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let flags = ctx.db.flags_for(message.id).map_err(store_err)?;
            if criteria.matches(message, &flags, message.id as u32) {
                hits.push(if uid_mode {
                    message.id.to_string()
                } else {
                    (index + 1).to_string()
                });
            }
        }
        if hits.is_empty() {
            self.reply("* SEARCH").await?;
        } else {
            self.reply(&format!("* SEARCH {}", hits.join(" "))).await?;
        }
        self.tagged_ok(tag, "SEARCH completed").await
    }

    async fn store(
        &mut self,
        tag: &str,
        _account: &str,
        mailbox: &str,
        args: &[Token],
        uid_mode: bool,
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(set_spec) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "STORE requires a message set").await;
        };
        let Some(operation) = args.get(1).and_then(Token::upper) else {
            return self.tagged_bad(tag, "STORE requires an operation").await;
        };
        let silent = operation.ends_with(".SILENT");
        let operation = operation.trim_end_matches(".SILENT").to_string();
        let flags: Vec<String> = args[2..]
            .iter()
            .filter_map(Token::text)
            .filter(|token| token.starts_with('\\') || !token.starts_with('('))
            .map(|flag| canonical_flag(&flag))
            .collect();

        let messages = ctx.db.list_mailbox_by_uid(mailbox).map_err(store_err)?;
        let max = if uid_mode {
            messages
                .last()
                .map(|message| message.id as u32)
                .unwrap_or(0)
        } else {
            messages.len() as u32
        };
        let Some(set) = parse_seq_set(&set_spec, max) else {
            return self.tagged_bad(tag, "Invalid message set").await;
        };

        for (index, message) in messages.iter().enumerate() {
            let sequence = index as u32 + 1;
            let matches = if uid_mode {
                set.contains(&(message.id as u32))
            } else {
                set.contains(&sequence)
            };
            if !matches {
                continue;
            }
            let current = ctx.db.flags_for(message.id).map_err(store_err)?;
            let mut list = parse_flags(&current);
            match operation.as_str() {
                "+FLAGS" => {
                    for flag in &flags {
                        if !list.iter().any(|item| item.eq_ignore_ascii_case(flag)) {
                            list.push(flag.clone());
                        }
                    }
                }
                "-FLAGS" => {
                    list.retain(|item| !flags.iter().any(|flag| flag.eq_ignore_ascii_case(item)))
                }
                "FLAGS" => list = flags.clone(),
                _ => return self.tagged_bad(tag, "Unsupported STORE operation").await,
            }
            let value = list.join(" ");
            ctx.db.set_flags(message.id, &value).map_err(store_err)?;
            if !silent {
                self.reply(&format!(
                    "* {sequence} FETCH (UID {} FLAGS {})",
                    message.id,
                    format_flags(&list)
                ))
                .await?;
            }
        }
        self.tagged_ok(tag, "STORE completed").await
    }

    async fn copy(
        &mut self,
        tag: &str,
        account: &str,
        mailbox: &str,
        args: &[Token],
        uid_mode: bool,
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let (Some(set_spec), Some(target)) = (
            args.first().and_then(Token::text),
            args.get(1).and_then(Token::text),
        ) else {
            return self
                .tagged_bad(tag, "COPY requires a message set and mailbox")
                .await;
        };
        let Some(target_key) = resolve(ctx, account, &target).map_err(store_err)? else {
            return self
                .tagged_no(tag, "[TRYCREATE] Target mailbox does not exist")
                .await;
        };
        let messages = ctx.db.list_mailbox_by_uid(mailbox).map_err(store_err)?;
        let max = if uid_mode {
            messages
                .last()
                .map(|message| message.id as u32)
                .unwrap_or(0)
        } else {
            messages.len() as u32
        };
        let Some(set) = parse_seq_set(&set_spec, max) else {
            return self.tagged_bad(tag, "Invalid message set").await;
        };
        let folder = folder_name(account, &target_key);
        for (index, message) in messages.iter().enumerate() {
            let sequence = index as u32 + 1;
            let matches = if uid_mode {
                set.contains(&(message.id as u32))
            } else {
                set.contains(&sequence)
            };
            if !matches {
                continue;
            }
            let raw = std::fs::read(&message.maildir_path).map_err(store_err)?;
            let path = ctx
                .maildir
                .deliver_to(account, folder.as_deref(), &raw)
                .map_err(store_err)?;
            let id = ctx
                .db
                .insert_message(&ReceivedMessage {
                    mailbox: target_key.clone(),
                    sender: message.sender.clone(),
                    subject: message.subject.clone(),
                    message_id: message.message_id.clone(),
                    maildir_path: path.to_string_lossy().into_owned(),
                    size: message.size,
                    spf: message.spf.clone(),
                    dkim: message.dkim.clone(),
                    dmarc: message.dmarc.clone(),
                    attachments: message.attachments.clone(),
                    received_at: message.received_at,
                })
                .map_err(store_err)?;
            let flags = ctx.db.flags_for(message.id).map_err(store_err)?;
            if !flags.is_empty() {
                ctx.db.set_flags(id, &flags).map_err(store_err)?;
            }
        }
        self.tagged_ok(tag, "COPY completed").await
    }

    async fn append(
        &mut self,
        tag: &str,
        account: &str,
        args: &[Token],
        ctx: &ImapContext,
    ) -> std::io::Result<()> {
        let Some(name) = args.first().and_then(Token::text) else {
            return self.tagged_bad(tag, "APPEND requires a mailbox").await;
        };
        let Some(data) = args.iter().find_map(|token| match token {
            Token::Literal(bytes) => Some(bytes.clone()),
            _ => None,
        }) else {
            return self
                .tagged_bad(tag, "APPEND requires a literal message")
                .await;
        };
        if data.len() > ctx.options.max_append_size {
            return self
                .tagged_no(tag, "[TOOBIG] Message exceeds the append limit")
                .await;
        }
        let Some(key) = resolve(ctx, account, &name).map_err(store_err)? else {
            return self
                .tagged_no(tag, "[TRYCREATE] Mailbox does not exist")
                .await;
        };
        let flags: Vec<String> = args
            .iter()
            .filter_map(Token::text)
            .filter(|token| token.starts_with('\\'))
            .map(|flag| canonical_flag(&flag))
            .collect();

        let (sender, subject, message_id) = describe_message(&data);
        let folder = folder_name(account, &key);
        let path = ctx
            .maildir
            .deliver_to(account, folder.as_deref(), &data)
            .map_err(store_err)?;
        let id = ctx
            .db
            .insert_message(&ReceivedMessage {
                mailbox: key.clone(),
                sender,
                subject,
                message_id,
                maildir_path: path.to_string_lossy().into_owned(),
                size: data.len() as u64,
                spf: None,
                dkim: None,
                dmarc: None,
                attachments: Vec::new(),
                received_at: Utc::now().timestamp(),
            })
            .map_err(store_err)?;
        if !flags.is_empty() {
            ctx.db.set_flags(id, &flags.join(" ")).map_err(store_err)?;
        }
        self.tagged_ok(tag, &format!("[APPENDUID 1 {id}] APPEND completed"))
            .await
    }
}

struct Selected {
    mailbox: String,
    read_only: bool,
}

async fn require_auth<S>(
    connection: &mut ImapConnection<S>,
    tag: &str,
    account: &Option<String>,
) -> std::io::Result<Option<String>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match account {
        Some(account) => Ok(Some(account.clone())),
        None => {
            connection.tagged_bad(tag, "Authenticate first").await?;
            Ok(None)
        }
    }
}

fn greeting(ctx: &ImapContext) -> String {
    format!("* OK [CAPABILITY {}] AnyMail IMAP ready", capabilities(ctx))
}

fn capabilities(ctx: &ImapContext) -> String {
    let mut capabilities = vec!["IMAP4rev1", "AUTH=PLAIN", "AUTH=LOGIN"];
    if ctx.options.tls_offered {
        capabilities.push("STARTTLS");
    }
    capabilities.join(" ")
}

/// Result of one authentication attempt.
enum ImapAuth {
    /// Credentials are valid; carries the canonical account address.
    Authenticated(String),
    /// Credentials are invalid.
    Invalid,
    /// The account/IP pair is temporarily locked out.
    Throttled(Duration),
}

async fn verify(
    ctx: &ImapContext,
    username: &str,
    password: &str,
    peer_ip: &str,
) -> std::io::Result<ImapAuth> {
    let key = LoginThrottle::key(username, peer_ip);
    if let Some(remaining) = ctx.throttle.check(&key) {
        return Ok(ImapAuth::Throttled(remaining));
    }
    let db = Arc::clone(&ctx.db);
    let account = username.to_owned();
    let verify_user = account.clone();
    let password = password.to_owned();
    let verified = tokio::task::spawn_blocking(move || db.verify_account(&verify_user, &password))
        .await
        .map_err(store_err)?
        .map_err(store_err)?;
    if verified {
        ctx.throttle.record_success(&key);
        Ok(ImapAuth::Authenticated(account.to_ascii_lowercase()))
    } else {
        Ok(match ctx.throttle.record_failure(&key) {
            Some(remaining) => ImapAuth::Throttled(remaining),
            None => ImapAuth::Invalid,
        })
    }
}

fn decode_text(encoded: &str) -> Option<String> {
    STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
}

fn store_err(error: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(error.to_string())
}

fn inbox_key(account: &str) -> String {
    account.to_ascii_lowercase()
}

fn mailbox_key(account: &str, name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        inbox_key(account)
    } else {
        format!("{}/{}", account.to_ascii_lowercase(), name)
    }
}

fn display_name(account: &str, key: &str) -> String {
    if key.eq_ignore_ascii_case(account) {
        "INBOX".to_string()
    } else {
        key.strip_prefix(&format!("{account}/"))
            .unwrap_or(key)
            .to_string()
    }
}

fn folder_name(account: &str, key: &str) -> Option<String> {
    if key.eq_ignore_ascii_case(account) {
        None
    } else {
        key.strip_prefix(&format!("{account}/")).map(str::to_owned)
    }
}

/// Resolves a client mailbox name to a store key. INBOX always exists.
fn resolve(
    ctx: &ImapContext,
    account: &str,
    name: &str,
) -> anymail_store::StoreResult<Option<String>> {
    if name.eq_ignore_ascii_case("INBOX") {
        return Ok(Some(inbox_key(account)));
    }
    let key = mailbox_key(account, name);
    Ok(ctx.db.mailbox_exists(&key)?.then_some(key))
}

/// Expunges `\Deleted` messages; `connection` receives `* n EXPUNGE` lines.
async fn expunge<S>(
    mailbox: &str,
    ctx: &ImapContext,
    mut connection: Option<&mut ImapConnection<S>>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let messages = ctx.db.list_mailbox_by_uid(mailbox).map_err(store_err)?;
    let mut removed = 0u32;
    for (index, message) in messages.iter().enumerate() {
        let flags = ctx.db.flags_for(message.id).map_err(store_err)?;
        if !has_flag(&flags, "\\Deleted") {
            continue;
        }
        ctx.db.delete_message(message.id).map_err(store_err)?;
        let _ = std::fs::remove_file(&message.maildir_path);
        if let Some(connection) = connection.as_deref_mut() {
            let sequence = index as u32 + 1 - removed;
            connection.reply(&format!("* {sequence} EXPUNGE")).await?;
        }
        removed += 1;
    }
    Ok(())
}

fn canonical_flag(flag: &str) -> String {
    match flag.to_ascii_lowercase().as_str() {
        "\\seen" => "\\Seen".into(),
        "\\answered" => "\\Answered".into(),
        "\\flagged" => "\\Flagged".into(),
        "\\deleted" => "\\Deleted".into(),
        "\\draft" => "\\Draft".into(),
        _ => flag.to_string(),
    }
}

fn parse_flags(flags: &str) -> Vec<String> {
    flags
        .split_whitespace()
        .map(canonical_flag)
        .collect::<Vec<_>>()
}

fn has_flag(flags: &str, wanted: &str) -> bool {
    flags
        .split_whitespace()
        .any(|flag| flag.eq_ignore_ascii_case(wanted))
}

fn format_flags(flags: &[String]) -> String {
    format!("({})", flags.join(" "))
}

fn describe_message(raw: &[u8]) -> (String, String, Option<String>) {
    match MessageParser::default().parse(raw) {
        Some(message) => {
            let sender = message
                .from()
                .and_then(|address| address.first())
                .and_then(|address| address.address())
                .unwrap_or_default()
                .to_string();
            (
                sender,
                message.subject().unwrap_or_default().to_string(),
                message.message_id().map(str::to_owned),
            )
        }
        None => (String::new(), String::new(), None),
    }
}

// --------------------------------------------------------------- FETCH ------

/// Renders one `* n FETCH (...)` response, including literals.
fn render_fetch(
    sequence: u32,
    message: &StoredMessage,
    items: &[String],
    ctx: &ImapContext,
) -> std::io::Result<Vec<u8>> {
    let mut flags = parse_flags(&ctx.db.flags_for(message.id).map_err(store_err)?);
    let mut response = Vec::new();
    response.extend_from_slice(format!("* {sequence} FETCH (UID {}", message.id).as_bytes());

    let raw = std::fs::read(&message.maildir_path).map_err(store_err)?;
    let mut sets_seen = false;
    let mut rendered: Vec<Vec<u8>> = Vec::new();

    for item in items {
        let upper = item.to_ascii_uppercase();
        match upper.as_str() {
            "UID" => {}
            "FLAGS" => {
                rendered.push(format!("FLAGS {}", format_flags(&flags)).into_bytes());
            }
            "RFC822.SIZE" => {
                rendered.push(format!("RFC822.SIZE {}", message.size).into_bytes());
            }
            "INTERNALDATE" => {
                rendered.push(
                    format!(
                        "INTERNALDATE {}",
                        quote(&internal_date(message.received_at))
                    )
                    .into_bytes(),
                );
            }
            "ENVELOPE" => {
                rendered.push(format!("ENVELOPE {}", envelope(&raw)).into_bytes());
            }
            "FAST" | "ALL" => {
                let mut parts = vec![
                    format!("FLAGS {}", format_flags(&flags)),
                    format!(
                        "INTERNALDATE {}",
                        quote(&internal_date(message.received_at))
                    ),
                    format!("RFC822.SIZE {}", message.size),
                ];
                if upper == "ALL" {
                    parts.push(format!("ENVELOPE {}", envelope(&raw)));
                }
                rendered.push(parts.join(" ").into_bytes());
            }
            "RFC822" => {
                sets_seen = true;
                rendered.push(literal_item("RFC822", &raw));
            }
            "RFC822.HEADER" => {
                rendered.push(literal_item("RFC822.HEADER", &header_part(&raw)));
            }
            "RFC822.TEXT" => {
                sets_seen = true;
                rendered.push(literal_item("RFC822.TEXT", &body_part(&raw)));
            }
            _ => {
                if let Some(request) = BodyRequest::parse(item) {
                    if !request.peek {
                        sets_seen = true;
                    }
                    rendered.push(literal_item(&request.label, &request.content(&raw)));
                } else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("unsupported FETCH item {item:?}"),
                    ));
                }
            }
        }
    }

    if sets_seen && !flags.iter().any(|flag| flag.eq_ignore_ascii_case("\\Seen")) {
        flags.push("\\Seen".into());
        ctx.db
            .set_flags(message.id, &flags.join(" "))
            .map_err(store_err)?;
    }

    for part in rendered {
        response.push(b' ');
        response.extend_from_slice(&part);
    }
    response.extend_from_slice(b")\r\n");
    Ok(response)
}

fn literal_item(label: &str, content: &[u8]) -> Vec<u8> {
    let mut out = format!("{label} {{{}}}\r\n", content.len()).into_bytes();
    out.extend_from_slice(content);
    out
}

fn internal_date(timestamp: i64) -> String {
    chrono::DateTime::<Utc>::from_timestamp(timestamp, 0)
        .unwrap_or_else(|| chrono::DateTime::<Utc>::from_timestamp(0, 0).expect("epoch"))
        .format("%d-%b-%Y %H:%M:%S +0000")
        .to_string()
}

struct BodyRequest {
    label: String,
    peek: bool,
    section: Section,
}

enum Section {
    Full,
    Header,
    Text,
    HeaderFields(Vec<String>),
}

impl BodyRequest {
    fn parse(item: &str) -> Option<Self> {
        let upper = item.to_ascii_uppercase();
        let (peek, rest) = if upper.starts_with("BODY.PEEK[") {
            (true, &item["BODY.PEEK".len()..])
        } else if upper.starts_with("BODY[") {
            (false, &item["BODY".len()..])
        } else {
            return None;
        };
        let end = rest.find(']')?;
        let section = &rest[1..end];
        let label = format!("BODY[{}]", section.to_ascii_uppercase());
        let normalized = section.trim().to_ascii_uppercase();
        let section = if normalized.is_empty() {
            Section::Full
        } else if normalized == "HEADER" {
            Section::Header
        } else if normalized == "TEXT" {
            Section::Text
        } else if normalized.starts_with("HEADER.FIELDS") {
            let names = normalized
                .split_once('(')
                .and_then(|(_, rest)| rest.split_once(')'))
                .map(|(names, _)| names.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default();
            Section::HeaderFields(names)
        } else {
            return None;
        };
        Some(Self {
            label,
            peek,
            section,
        })
    }

    fn content(&self, raw: &[u8]) -> Vec<u8> {
        match &self.section {
            Section::Full => raw.to_vec(),
            Section::Header => header_part(raw),
            Section::Text => body_part(raw),
            Section::HeaderFields(names) => header_fields(raw, names),
        }
    }
}

fn find_separator(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn header_part(raw: &[u8]) -> Vec<u8> {
    match find_separator(raw) {
        Some(index) => {
            let mut headers = raw[..index + 2].to_vec();
            headers.extend_from_slice(b"\r\n");
            headers
        }
        None => {
            let mut headers = raw.to_vec();
            if !headers.ends_with(b"\r\n") {
                headers.extend_from_slice(b"\r\n");
            }
            headers.extend_from_slice(b"\r\n");
            headers
        }
    }
}

fn body_part(raw: &[u8]) -> Vec<u8> {
    match find_separator(raw) {
        Some(index) => raw[index + 4..].to_vec(),
        None => Vec::new(),
    }
}

fn header_fields(raw: &[u8], names: &[String]) -> Vec<u8> {
    let headers = header_part(raw);
    let text = String::from_utf8_lossy(&headers);
    let mut out = Vec::new();
    let mut capturing = false;
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if capturing {
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            continue;
        }
        capturing = line
            .split_once(':')
            .map(|(name, _)| {
                names
                    .iter()
                    .any(|wanted| wanted.eq_ignore_ascii_case(name.trim()))
            })
            .unwrap_or(false);
        if capturing {
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn address_list(address: Option<&mail_parser::Address<'_>>) -> String {
    let Some(list) = address.and_then(|address| address.as_list()) else {
        return "NIL".to_string();
    };
    if list.is_empty() {
        return "NIL".to_string();
    }
    let entries: Vec<String> = list
        .iter()
        .map(|entry| {
            let name = nstring(entry.name());
            let address = entry.address().unwrap_or_default();
            let (mailbox, host) = match address.rsplit_once('@') {
                Some((mailbox, host)) => (Some(mailbox), Some(host)),
                None => (None, None),
            };
            format!(
                "({} NIL {} {})",
                name,
                nstring(mailbox.filter(|part| !part.is_empty())),
                nstring(host.filter(|part| !part.is_empty()))
            )
        })
        .collect();
    format!("({})", entries.join(" "))
}

fn envelope(raw: &[u8]) -> String {
    let parsed = MessageParser::default().parse(raw);
    let date = header_value(raw, "date");
    let subject = parsed
        .as_ref()
        .and_then(|message| message.subject())
        .map(str::to_owned);
    let from = parsed.as_ref().and_then(|message| message.from());
    let to = parsed.as_ref().and_then(|message| message.to());
    let cc = parsed.as_ref().and_then(|message| message.cc());
    let bcc = parsed.as_ref().and_then(|message| message.bcc());
    let reply_to = parsed.as_ref().and_then(|message| message.reply_to());
    let message_id = parsed
        .as_ref()
        .and_then(|message| message.message_id())
        .map(str::to_owned);
    let in_reply_to = header_value(raw, "in-reply-to");

    let from_list = address_list(from);
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        nstring(date.as_deref()),
        nstring(subject.as_deref()),
        from_list,
        from_list,
        address_list(reply_to),
        address_list(to),
        address_list(cc),
        address_list(bcc),
        nstring(in_reply_to.as_deref()),
        nstring(message_id.as_deref()),
    )
}

fn header_value(raw: &[u8], name: &str) -> Option<String> {
    let separator = find_separator(raw).unwrap_or(raw.len());
    let text = String::from_utf8_lossy(&raw[..separator]);
    let lines: Vec<&str> = text.split("\r\n").collect();
    let mut index = 0;
    while index < lines.len() {
        if let Some((field, value)) = lines[index].split_once(':') {
            if field.eq_ignore_ascii_case(name) {
                let mut value = value.trim().to_string();
                while index + 1 < lines.len()
                    && (lines[index + 1].starts_with(' ') || lines[index + 1].starts_with('\t'))
                {
                    index += 1;
                    value.push(' ');
                    value.push_str(lines[index].trim());
                }
                return Some(value);
            }
        }
        index += 1;
    }
    None
}

// -------------------------------------------------------------- SEARCH ------

#[derive(Debug, Default)]
struct SearchCriteria {
    seen: Option<bool>,
    deleted: Option<bool>,
    flagged: Option<bool>,
    answered: Option<bool>,
    draft: Option<bool>,
    uid: Option<Vec<(u32, u32)>>,
    larger: Option<u64>,
    smaller: Option<u64>,
}

impl SearchCriteria {
    fn parse(tokens: &[Token]) -> Option<Self> {
        let mut criteria = SearchCriteria::default();
        let mut index = 0;
        while index < tokens.len() {
            let Some(token) = tokens[index].upper() else {
                index += 1;
                continue;
            };
            match token.as_str() {
                "(" | ")" => index += 1,
                "ALL" | "OLD" => index += 1,
                "NEW" => {
                    criteria.seen = Some(false);
                    index += 1;
                }
                "SEEN" => {
                    criteria.seen = Some(true);
                    index += 1;
                }
                "UNSEEN" => {
                    criteria.seen = Some(false);
                    index += 1;
                }
                "DELETED" => {
                    criteria.deleted = Some(true);
                    index += 1;
                }
                "UNDELETED" => {
                    criteria.deleted = Some(false);
                    index += 1;
                }
                "FLAGGED" => {
                    criteria.flagged = Some(true);
                    index += 1;
                }
                "UNFLAGGED" => {
                    criteria.flagged = Some(false);
                    index += 1;
                }
                "ANSWERED" => {
                    criteria.answered = Some(true);
                    index += 1;
                }
                "UNANSWERED" => {
                    criteria.answered = Some(false);
                    index += 1;
                }
                "DRAFT" => {
                    criteria.draft = Some(true);
                    index += 1;
                }
                "UNDRAFT" => {
                    criteria.draft = Some(false);
                    index += 1;
                }
                "CHARSET" => index += 2,
                "LARGER" | "SMALLER" => {
                    let value: u64 = tokens.get(index + 1)?.text()?.parse().ok()?;
                    if token == "LARGER" {
                        criteria.larger = Some(value);
                    } else {
                        criteria.smaller = Some(value);
                    }
                    index += 2;
                }
                "UID" => {
                    let spec = tokens.get(index + 1)?.text()?;
                    criteria.uid = Some(parse_uid_ranges(&spec)?);
                    index += 2;
                }
                _ => return None,
            }
        }
        Some(criteria)
    }

    fn matches(&self, message: &StoredMessage, flags: &str, uid: u32) -> bool {
        let check = |flag: &str, wanted: Option<bool>| match wanted {
            None => true,
            Some(expected) => has_flag(flags, flag) == expected,
        };
        check("\\Seen", self.seen)
            && check("\\Deleted", self.deleted)
            && check("\\Flagged", self.flagged)
            && check("\\Answered", self.answered)
            && check("\\Draft", self.draft)
            && self
                .uid
                .as_ref()
                .map(|ranges| uid_in_ranges(ranges, uid))
                .unwrap_or(true)
            && self.larger.map(|size| message.size > size).unwrap_or(true)
            && self.smaller.map(|size| message.size < size).unwrap_or(true)
    }
}

/// Parses a UID set into ranges without expanding `1:*`.
fn parse_uid_ranges(spec: &str) -> Option<Vec<(u32, u32)>> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        match part.split_once(':') {
            None => {
                let value = parse_uid(part)?;
                out.push((value, value));
            }
            Some((start, end)) => {
                let start = parse_uid(start)?;
                let end = parse_uid(end)?;
                out.push(if start <= end {
                    (start, end)
                } else {
                    (end, start)
                });
            }
        }
    }
    Some(out)
}

fn parse_uid(value: &str) -> Option<u32> {
    if value == "*" {
        return Some(u32::MAX);
    }
    let number: u32 = value.parse().ok()?;
    (number > 0).then_some(number)
}

fn uid_in_ranges(ranges: &[(u32, u32)], uid: u32) -> bool {
    ranges.iter().any(|(low, high)| uid >= *low && uid <= *high)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::SaltString;
    use argon2::{Argon2, PasswordHasher};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    struct Setup {
        db: Arc<Database>,
        maildir: Arc<MaildirWriter>,
        dir: tempfile::TempDir,
    }

    impl Setup {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db = Arc::new(Database::open_in_memory().unwrap());
            let salt = SaltString::from_b64("aW1hcC10ZXN0").unwrap();
            let hash = Argon2::default()
                .hash_password(b"secret-password", &salt)
                .unwrap()
                .to_string();
            db.upsert_account("alice@example.com", &hash).unwrap();
            let maildir = Arc::new(MaildirWriter::new(dir.path()));
            Self { db, maildir, dir }
        }

        fn seed(&self, subject: &str, body: &str) -> i64 {
            let raw = format!(
                "From: bob@remote.org\r\nTo: alice@example.com\r\nSubject: {subject}\r\n\r\n{body}\r\n"
            );
            let path = self
                .maildir
                .deliver("alice@example.com", raw.as_bytes())
                .unwrap();
            self.db
                .insert_message(&ReceivedMessage {
                    mailbox: "alice@example.com".into(),
                    sender: "bob@remote.org".into(),
                    subject: subject.into(),
                    message_id: Some(format!("<{subject}@remote.org>")),
                    maildir_path: path.to_string_lossy().into_owned(),
                    size: raw.len() as u64,
                    spf: None,
                    dkim: None,
                    dmarc: None,
                    attachments: Vec::new(),
                    received_at: Utc::now().timestamp(),
                })
                .unwrap()
        }

        fn connection(&self) -> Harness {
            let ctx = ImapContext {
                options: ImapOptions {
                    max_append_size: 4096,
                    allow_plaintext_auth: true,
                    tls_offered: false,
                    helo_domain: "mail.example.com".into(),
                },
                db: Arc::clone(&self.db),
                maildir: Arc::clone(&self.maildir),
                throttle: Arc::new(LoginThrottle::default()),
            };
            let (server_io, client_io) = tokio::io::duplex(128 * 1024);
            let (client_read, client_write) = tokio::io::split(client_io);
            let peer: SocketAddr = "192.0.2.10:143".parse().unwrap();
            let server = tokio::spawn(async move {
                let mut connection = ImapConnection::new(server_io);
                connection.run(peer, &ctx, false, true).await
            });
            Harness {
                client: BufReader::new(client_read),
                writer: client_write,
                server,
                _dir: self.dir.path().to_path_buf(),
            }
        }
    }

    struct Harness {
        client: BufReader<ReadHalf<DuplexStream>>,
        writer: WriteHalf<DuplexStream>,
        server: tokio::task::JoinHandle<std::io::Result<ImapOutcome>>,
        _dir: std::path::PathBuf,
    }

    impl Harness {
        async fn send(&mut self, line: &str) {
            self.writer
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            self.writer.flush().await.unwrap();
        }

        /// Reads one response line, consuming any literal it announces.
        async fn read_line(&mut self) -> String {
            let mut line = String::new();
            let read = self.client.read_line(&mut line).await.unwrap();
            assert!(read > 0, "server closed the connection");
            let mut line = line.trim_end_matches(['\r', '\n']).to_string();
            if line.ends_with('}') {
                if let Some(start) = line.rfind('{') {
                    if let Ok(length) = line[start + 1..line.len() - 1].parse::<usize>() {
                        let mut literal = vec![0u8; length];
                        self.client.read_exact(&mut literal).await.unwrap();
                        // Include the payload so tests can assert on it.
                        line.push_str(&String::from_utf8_lossy(&literal));
                    }
                }
            }
            line
        }

        async fn read_until(&mut self, tag: &str) -> Vec<String> {
            let mut lines = Vec::new();
            loop {
                let line = self.read_line().await;
                let done = line.starts_with(&format!("{tag} "));
                lines.push(line);
                if done {
                    return lines;
                }
            }
        }

        async fn command(&mut self, line: &str) -> Vec<String> {
            let tag = line.split(' ').next().unwrap().to_string();
            self.send(line).await;
            self.read_until(&tag).await
        }

        async fn login(&mut self) {
            let lines = self
                .command("a1 LOGIN alice@example.com secret-password")
                .await;
            assert!(lines.last().unwrap().starts_with("a1 OK"), "{lines:?}");
        }

        async fn close(mut self) -> ImapOutcome {
            // `tokio::io::split` shares the stream, so dropping one half is
            // not enough to signal EOF to the server.
            let _ = self.writer.shutdown().await;
            drop(self.writer);
            self.server.await.unwrap().unwrap()
        }
    }

    #[tokio::test]
    async fn greeting_capability_and_login() {
        let setup = Setup::new();
        let mut h = setup.connection();
        let greeting = h.read_line().await;
        assert!(greeting.starts_with("* OK"), "{greeting}");
        assert!(greeting.contains("IMAP4rev1"), "{greeting}");

        let lines = h.command("a1 CAPABILITY").await;
        assert!(
            lines.iter().any(|line| line.contains("IMAP4rev1")),
            "{lines:?}"
        );

        let lines = h.command("a2 LOGIN alice@example.com wrong-password").await;
        assert!(lines.last().unwrap().starts_with("a2 NO"), "{lines:?}");
        h.login().await;
        let lines = h.command("a3 LOGOUT").await;
        assert!(lines.last().unwrap().starts_with("a3 OK"), "{lines:?}");
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn auth_login_challenge() {
        let setup = Setup::new();
        let mut h = setup.connection();
        h.read_line().await;
        h.send("a1 AUTHENTICATE LOGIN").await;
        let challenge = h.read_line().await;
        assert!(challenge.starts_with('+'), "{challenge}");
        h.send(&STANDARD.encode(b"alice@example.com")).await;
        let challenge = h.read_line().await;
        assert!(challenge.starts_with('+'), "{challenge}");
        h.send(&STANDARD.encode(b"secret-password")).await;
        let lines = h.read_until("a1").await;
        assert!(lines.last().unwrap().starts_with("a1 OK"), "{lines:?}");
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn commands_require_authentication() {
        let setup = Setup::new();
        let mut h = setup.connection();
        h.read_line().await;
        let lines = h.command("a1 SELECT INBOX").await;
        assert!(lines.last().unwrap().starts_with("a1 BAD"), "{lines:?}");
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn select_fetch_and_store_flags() {
        let setup = Setup::new();
        let id = setup.seed("hello", "body text");
        let mut h = setup.connection();
        h.read_line().await;
        h.login().await;

        let lines = h.command("a2 SELECT INBOX").await;
        assert!(lines.iter().any(|line| line == "* 1 EXISTS"), "{lines:?}");
        assert!(
            lines.iter().any(|line| line.contains("[UIDNEXT 2]")),
            "{lines:?}"
        );
        assert!(lines.last().unwrap().contains("READ-WRITE"), "{lines:?}");

        let lines = h
            .command("a3 FETCH 1 (UID FLAGS RFC822.SIZE ENVELOPE)")
            .await;
        let fetch = &lines[0];
        assert!(fetch.contains(&format!("UID {id}")), "{fetch}");
        assert!(fetch.contains("FLAGS ()"), "{fetch}");
        assert!(fetch.contains("RFC822.SIZE"), "{fetch}");
        assert!(fetch.contains("ENVELOPE"), "{fetch}");

        let lines = h
            .command("a4 FETCH 1 (BODY.PEEK[HEADER.FIELDS (Subject)])")
            .await;
        assert!(
            lines.iter().any(|line| line.contains("Subject: hello")),
            "{lines:?}"
        );

        let lines = h.command("a5 STORE 1 +FLAGS (\\Seen \\Flagged)").await;
        let response = &lines[0];
        assert!(response.contains("\\Seen"), "{response}");
        assert!(response.contains("\\Flagged"), "{response}");

        let lines = h.command("a6 SEARCH UNSEEN").await;
        assert_eq!(lines[0], "* SEARCH");
        let lines = h.command("a7 SEARCH SEEN").await;
        assert_eq!(lines[0], "* SEARCH 1");
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn expunge_removes_deleted_messages() {
        let setup = Setup::new();
        setup.seed("one", "first");
        setup.seed("two", "second");
        let mut h = setup.connection();
        h.read_line().await;
        h.login().await;
        h.command("a2 SELECT INBOX").await;

        let lines = h.command("a3 STORE 1 +FLAGS (\\Deleted)").await;
        assert!(
            lines.iter().any(|line| line.contains("\\Deleted")),
            "{lines:?}"
        );
        let lines = h.command("a4 EXPUNGE").await;
        assert!(lines.iter().any(|line| line == "* 1 EXPUNGE"), "{lines:?}");

        let lines = h.command("a5 STATUS INBOX (MESSAGES UIDNEXT)").await;
        assert!(
            lines.iter().any(|line| line.contains("MESSAGES 1")),
            "{lines:?}"
        );
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn append_copy_and_folder_management() {
        let setup = Setup::new();
        let mut h = setup.connection();
        h.read_line().await;
        h.login().await;

        let lines = h.command("a2 CREATE Archive").await;
        assert!(lines.last().unwrap().starts_with("a2 OK"), "{lines:?}");
        let lines = h.command("a3 LIST \"\" \"*\"").await;
        assert!(
            lines.iter().any(|line| line.contains("\"Archive\"")),
            "{lines:?}"
        );

        let message =
            "From: alice@example.com\r\nTo: bob@remote.org\r\nSubject: saved\r\n\r\nkept\r\n";
        h.send(&format!("a4 APPEND Archive (\\Seen) {{{}}}", message.len()))
            .await;
        h.writer.write_all(message.as_bytes()).await.unwrap();
        h.writer.write_all(b"\r\n").await.unwrap();
        h.writer.flush().await.unwrap();
        let lines = h.read_until("a4").await;
        assert!(lines.last().unwrap().contains("APPENDUID"), "{lines:?}");

        h.command("a5 SELECT Archive").await;
        let lines = h.command("a6 FETCH 1 (UID FLAGS BODY.PEEK[])").await;
        assert!(
            lines.iter().any(|line| line.contains("\\Seen")),
            "{lines:?}"
        );
        assert!(lines.iter().any(|line| line.contains("kept")), "{lines:?}");

        let lines = h.command("a7 RENAME Archive Saved").await;
        assert!(lines.last().unwrap().starts_with("a7 OK"), "{lines:?}");
        let lines = h.command("a8 LIST \"\" \"*\"").await;
        assert!(
            lines.iter().any(|line| line.contains("\"Saved\"")),
            "{lines:?}"
        );

        let lines = h.command("a9 DELETE Saved").await;
        assert!(lines.last().unwrap().starts_with("a9 OK"), "{lines:?}");
        let lines = h.command("a10 LIST \"\" \"*\"").await;
        assert!(
            !lines.iter().any(|line| line.contains("Saved")),
            "{lines:?}"
        );
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn folder_traversal_is_rejected() {
        let setup = Setup::new();
        // A sibling account inside the same domain; a `.` folder would
        // resolve to the domain directory and wipe this out.
        let victim = setup.dir.path().join("example.com/bob");
        std::fs::create_dir_all(victim.join("new")).unwrap();

        let mut h = setup.connection();
        h.read_line().await;
        h.login().await;

        for line in ["a2 CREATE .", "a3 DELETE .", "a4 RENAME . escaped"] {
            let tag = line.split(' ').next().unwrap();
            let lines = h.command(line).await;
            assert!(
                lines.last().unwrap().starts_with(&format!("{tag} NO")),
                "{lines:?}"
            );
            assert!(
                lines.last().unwrap().contains("[CANNOT]"),
                "expected a permission-style rejection: {lines:?}"
            );
        }

        let lines = h.command("a5 CREATE Archive").await;
        assert!(lines.last().unwrap().starts_with("a5 OK"), "{lines:?}");
        let lines = h.command("a6 RENAME Archive .").await;
        assert!(lines.last().unwrap().starts_with("a6 NO"), "{lines:?}");
        let lines = h.command("a7 LIST \"\" \"*\"").await;
        assert!(
            lines.iter().any(|line| line.contains("\"Archive\"")),
            "{lines:?}"
        );

        assert!(victim.join("new").is_dir(), "sibling account was touched");
        assert_eq!(h.close().await, ImapOutcome::Done);
    }

    #[tokio::test]
    async fn copy_moves_message_bytes() {
        let setup = Setup::new();
        setup.seed("copy me", "payload");
        let mut h = setup.connection();
        h.read_line().await;
        h.login().await;
        h.command("a2 CREATE Target").await;
        h.command("a3 SELECT INBOX").await;
        let lines = h.command("a4 COPY 1 Target").await;
        assert!(lines.last().unwrap().starts_with("a4 OK"), "{lines:?}");
        h.command("a5 SELECT Target").await;
        let lines = h.command("a6 FETCH 1 (BODY.PEEK[])").await;
        assert!(
            lines.iter().any(|line| line.contains("payload")),
            "{lines:?}"
        );
        assert_eq!(h.close().await, ImapOutcome::Done);
    }
}
