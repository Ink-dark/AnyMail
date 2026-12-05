//! RFC 5321 command state machine.
//!
//! The protocol logic lives in [`Connection::run`], which is generic over the
//! stream so tests can drive it over `tokio::io::duplex` without sockets.
//! STARTTLS is handled by returning [`SessionOutcome::StartTls`]; the accept
//! loop performs the TLS handshake and starts a fresh session (state MUST be
//! reset after the handshake, RFC 3207 §4.2).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anymail_store::{Database, GreylistDecision};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::filter::{FilterChain, ScanRequest, Verdict};
use crate::{
    AuthVerdicts, HandlerError, IncomingMessage, MailHandler, ReceivePolicy, SpfEvaluator,
    SpfVerdict,
};

/// Maximum length of a command line we accept (RFC 5321 requires at least
/// 512; real clients send longer AUTH-free lines rarely, so be lenient).
const MAX_COMMAND_LINE: usize = 4096;
/// Maximum length of a single DATA line.
const MAX_DATA_LINE: usize = 64 * 1024;

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    /// The connection was closed (QUIT, EOF, timeout or fatal error).
    Done,
    /// The client asked for STARTTLS; the caller must upgrade the stream.
    StartTls,
}

/// Per-session policy.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub policy: Arc<ReceivePolicy>,
    /// Whether STARTTLS may be advertised in this session.
    pub tls_offered: bool,
}

/// Everything a session needs to accept and store mail.
pub struct SessionContext {
    pub config: SessionConfig,
    pub handler: Arc<MailHandler>,
    pub db: Arc<Database>,
    /// `None` disables SPF evaluation (verdict recorded as `unknown`).
    pub spf: Option<Arc<SpfEvaluator>>,
    /// `None` disables DKIM/DMARC verification.
    pub auth: Option<Arc<crate::InboundAuth>>,
    /// Optional spam/virus scanner chain run after DATA.
    pub filters: Option<Arc<FilterChain>>,
}

/// A framed SMTP connection.
pub struct Connection<S> {
    io: S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S> Connection<S>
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

    /// Consumes the connection, returning the stream and any bytes the client
    /// pipelined after the last processed command (must be empty before a
    /// TLS handshake).
    pub fn into_parts(self) -> (S, Vec<u8>) {
        (self.io, self.buf[self.pos..].to_vec())
    }

    /// Reads one CRLF-terminated line (without the terminator).
    ///
    /// Returns `Ok(None)` on EOF and an error on timeout or oversized lines.
    async fn read_line(
        &mut self,
        max: usize,
        timeout: Duration,
    ) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(idx) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + idx;
                let mut line = self.buf[self.pos..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.pos = end + 1;
                if self.pos > 64 * 1024 {
                    self.buf.drain(..self.pos);
                    self.pos = 0;
                }
                return Ok(Some(line));
            }
            if self.buf.len() - self.pos > max {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            let mut chunk = [0u8; 4096];
            let read = tokio::time::timeout(timeout, self.io.read(&mut chunk))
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

    async fn reply(&mut self, text: &str) -> std::io::Result<()> {
        let mut payload = String::with_capacity(text.len() + 2);
        payload.push_str(text);
        payload.push_str("\r\n");
        self.io.write_all(payload.as_bytes()).await?;
        self.io.flush().await
    }

    /// Runs the state machine until the client disconnects or asks for TLS.
    pub async fn run(
        &mut self,
        peer: SocketAddr,
        ctx: &SessionContext,
    ) -> std::io::Result<SessionOutcome> {
        self.run_inner(peer, ctx, true).await
    }

    /// Runs a session on a stream that already completed a TLS handshake.
    ///
    /// RFC 3207 §4.2 forbids a second greeting after STARTTLS, so the state
    /// machine starts directly at the command loop.
    pub async fn run_after_tls(
        &mut self,
        peer: SocketAddr,
        ctx: &SessionContext,
    ) -> std::io::Result<SessionOutcome> {
        self.run_inner(peer, ctx, false).await
    }

    async fn run_inner(
        &mut self,
        peer: SocketAddr,
        ctx: &SessionContext,
        greet: bool,
    ) -> std::io::Result<SessionOutcome> {
        let policy = Arc::clone(&ctx.config.policy);
        let timeout = policy.idle_timeout;

        if greet {
            self.reply(&format!("220 {} ESMTP AnyMail", policy.helo_domain))
                .await?;
        }

        let mut helo: Option<String> = None;
        let mut tx: Option<Transaction> = None;

        loop {
            let line = match self.read_line(MAX_COMMAND_LINE, timeout).await {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(SessionOutcome::Done),
                Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                    let _ = self
                        .reply("421 4.4.2 Idle timeout, closing connection")
                        .await;
                    return Ok(SessionOutcome::Done);
                }
                Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                    let _ = self.reply("500 5.5.2 Line too long").await;
                    return Ok(SessionOutcome::Done);
                }
                Err(err) => return Err(err),
            };

            let text = String::from_utf8_lossy(&line).into_owned();
            let (verb, rest) = split_command(&text);
            let verb_upper = verb.to_ascii_uppercase();

            match verb_upper.as_str() {
                "EHLO" | "HELO" => {
                    if rest.is_empty() {
                        self.reply("501 5.5.4 Syntax: EHLO hostname").await?;
                        continue;
                    }
                    helo = Some(rest.to_string());
                    // A new EHLO implicitly resets the transaction (RFC 5321 §4.1.4).
                    tx = None;
                    if verb_upper == "EHLO" {
                        let mut capabilities = vec![
                            policy.helo_domain.clone(),
                            format!("SIZE {}", policy.smtp.max_message_size),
                            "8BITMIME".to_string(),
                        ];
                        if ctx.config.tls_offered {
                            capabilities.push("STARTTLS".to_string());
                        }
                        capabilities.push("HELP".to_string());
                        let mut response = String::new();
                        for (index, cap) in capabilities.iter().enumerate() {
                            let last = index + 1 == capabilities.len();
                            response.push_str(if last { "250 " } else { "250-" });
                            response.push_str(cap);
                            response.push_str("\r\n");
                        }
                        self.io.write_all(response.as_bytes()).await?;
                        self.io.flush().await?;
                    } else {
                        self.reply(&format!("250 {}", policy.helo_domain)).await?;
                    }
                }

                "MAIL" => {
                    let Some(helo_identity) = helo.clone() else {
                        self.reply("503 5.5.1 Send HELO/EHLO first").await?;
                        continue;
                    };
                    if tx.is_some() {
                        self.reply("503 5.5.1 Nested MAIL command").await?;
                        continue;
                    }
                    let Some((sender, params)) = parse_mail_from(rest) else {
                        self.reply("501 5.5.4 Syntax: MAIL FROM:<address>").await?;
                        continue;
                    };
                    if !sender.is_empty() && !is_valid_address(&sender) {
                        self.reply("501 5.1.7 Bad sender address syntax").await?;
                        continue;
                    }
                    if let Some(size) = declared_size(&params) {
                        if size > policy.smtp.max_message_size as u64 {
                            self.reply("552 5.3.4 Message size exceeds fixed maximum")
                                .await?;
                            continue;
                        }
                    }

                    let spf = match &ctx.spf {
                        Some(evaluator) => {
                            evaluator
                                .check(peer.ip(), Some(sender.as_str()), &helo_identity)
                                .await
                        }
                        None => SpfVerdict::unknown(if sender.is_empty() {
                            helo_identity.clone()
                        } else {
                            sender.clone()
                        }),
                    };

                    tx = Some(Transaction {
                        sender,
                        spf,
                        recipients: Vec::new(),
                    });
                    self.reply("250 2.1.0 Ok").await?;
                }

                "RCPT" => {
                    let Some(mut transaction) = tx.take() else {
                        self.reply("503 5.5.1 Need MAIL command first").await?;
                        continue;
                    };
                    let Some((recipient, _params)) = parse_rcpt_to(rest) else {
                        self.reply("501 5.5.4 Syntax: RCPT TO:<address>").await?;
                        tx = Some(transaction);
                        continue;
                    };
                    if transaction.recipients.len() >= 100 {
                        self.reply("452 4.5.3 Too many recipients").await?;
                        tx = Some(transaction);
                        continue;
                    }
                    if !is_valid_address(&recipient) {
                        self.reply("501 5.1.3 Bad recipient address syntax").await?;
                        tx = Some(transaction);
                        continue;
                    }
                    let domain = domain_of(&recipient);
                    // Anti-open-relay (FR-R4): never accept third-party mail.
                    if !policy.is_local_domain(&domain) {
                        self.reply("550 5.7.1 Relaying denied").await?;
                        tx = Some(transaction);
                        continue;
                    }
                    // If the deployment has provisioned accounts, unknown
                    // local mailboxes are rejected at RCPT time (no backscatter).
                    match account_state(Arc::clone(&ctx.db), recipient.clone()).await {
                        Ok((exists, any_accounts)) if any_accounts && !exists => {
                            self.reply("550 5.1.1 No such local mailbox").await?;
                            tx = Some(transaction);
                            continue;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::error!(error = %err, "account lookup failed");
                            self.reply("451 4.3.0 Temporary lookup failure").await?;
                            tx = Some(transaction);
                            continue;
                        }
                    }
                    if policy.smtp.greylist {
                        let window = Duration::from_secs(policy.smtp.greylist_window_secs);
                        let ip = peer.ip().to_string();
                        let sender = transaction.sender.clone();
                        let rcpt = recipient.clone();
                        let db = Arc::clone(&ctx.db);
                        let decision = tokio::task::spawn_blocking(move || {
                            db.greylist_check(&ip, &sender, &rcpt, window)
                        })
                        .await;
                        match decision {
                            Ok(Ok(GreylistDecision::Defer { retry_after })) => {
                                self.reply(&format!(
                                    "450 4.7.1 Greylisted, please retry in {} seconds",
                                    retry_after.as_secs().max(1)
                                ))
                                .await?;
                                tx = Some(transaction);
                                continue;
                            }
                            Ok(Ok(GreylistDecision::Pass)) => {}
                            Ok(Err(err)) => {
                                tracing::error!(error = %err, "greylist check failed");
                                self.reply("451 4.7.1 Temporary greylist failure").await?;
                                tx = Some(transaction);
                                continue;
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "greylist task failed");
                                self.reply("451 4.7.1 Temporary greylist failure").await?;
                                tx = Some(transaction);
                                continue;
                            }
                        }
                    }
                    transaction.recipients.push(recipient);
                    tx = Some(transaction);
                    self.reply("250 2.1.5 Ok").await?;
                }

                "DATA" => {
                    let Some(transaction) = tx.as_ref() else {
                        self.reply("503 5.5.1 Need MAIL command first").await?;
                        continue;
                    };
                    if transaction.recipients.is_empty() {
                        self.reply("503 5.5.1 Need RCPT command first").await?;
                        continue;
                    }
                    self.reply("354 End data with <CR><LF>.<CR><LF>").await?;

                    let max = policy.smtp.max_message_size as usize;
                    let mut data = Vec::new();
                    let mut too_big = false;
                    loop {
                        let line = match self.read_line(MAX_DATA_LINE, timeout).await {
                            Ok(Some(line)) => line,
                            Ok(None) => return Ok(SessionOutcome::Done),
                            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => {
                                let _ = self
                                    .reply("421 4.4.2 Timeout while reading message data")
                                    .await;
                                return Ok(SessionOutcome::Done);
                            }
                            Err(err) => return Err(err),
                        };
                        if line == b"." {
                            break;
                        }
                        // RFC 5321 §4.5.2: strip one leading dot (dot-stuffing).
                        let line = if line.first() == Some(&b'.') {
                            &line[1..]
                        } else {
                            &line[..]
                        };
                        if !too_big {
                            if data.len() + line.len() + 2 > max {
                                too_big = true;
                                data.clear();
                            } else {
                                data.extend_from_slice(line);
                                data.extend_from_slice(b"\r\n");
                            }
                        }
                    }

                    if too_big {
                        tx = None;
                        self.reply("552 5.3.4 Message size exceeds fixed maximum")
                            .await?;
                        continue;
                    }

                    let Some(transaction) = tx.take() else {
                        continue;
                    };

                    // Loop defence before any expensive verification: a
                    // message that already travelled through us (or has an
                    // implausible hop count) must not be stored again.
                    let received = received_headers(&data);
                    if received.len() > policy.smtp.max_received_hops {
                        tracing::warn!(
                            hops = received.len(),
                            sender = %transaction.sender,
                            "rejecting message: too many Received headers"
                        );
                        self.reply("554 5.4.6 Too many hops (message loop)").await?;
                        continue;
                    }
                    if policy.smtp.reject_loops && is_mail_loop(&received, &policy.helo_domain) {
                        tracing::warn!(
                            sender = %transaction.sender,
                            "rejecting message: Received chain names this server"
                        );
                        self.reply("554 5.4.6 Mail loop detected").await?;
                        continue;
                    }

                    if let Some(filters) = &ctx.filters {
                        let peer_ip = peer.ip().to_string();
                        let request = ScanRequest {
                            peer_ip: &peer_ip,
                            helo: helo.as_deref().unwrap_or(""),
                            sender: &transaction.sender,
                            recipients: &transaction.recipients,
                            data: &data,
                        };
                        match filters.check(&request).await {
                            Verdict::Accept => {}
                            Verdict::Reject(reason) => {
                                tracing::warn!(
                                    sender = %transaction.sender,
                                    reason,
                                    "rejecting message: content filter"
                                );
                                self.reply(&format!(
                                    "550 5.7.1 Message rejected by content filter: {reason}"
                                ))
                                .await?;
                                continue;
                            }
                            Verdict::TempFail(reason) => {
                                tracing::warn!(
                                    sender = %transaction.sender,
                                    reason,
                                    "content filter unavailable"
                                );
                                self.reply(&format!(
                                    "451 4.7.1 Content filter temporarily unavailable: {reason}"
                                ))
                                .await?;
                                continue;
                            }
                        }
                    }

                    // DKIM/DMARC need the complete message, so they run here
                    // (SPF was already evaluated from MAIL FROM).
                    let verdicts = match &ctx.auth {
                        Some(auth) => {
                            auth.evaluate(
                                &data,
                                &transaction.sender,
                                transaction.spf.as_str(),
                                &policy.helo_domain,
                            )
                            .await
                        }
                        None => AuthVerdicts::spf_only(transaction.spf.as_str()),
                    };
                    if verdicts.dmarc_reject() {
                        tracing::warn!(
                            sender = %transaction.sender,
                            peer = %peer.ip(),
                            "rejecting message: DMARC policy is reject"
                        );
                        self.reply(
                            "550 5.7.1 Message rejected by the sender domain's DMARC policy",
                        )
                        .await?;
                        continue;
                    }
                    let raw = decorate_message(
                        &policy.helo_domain,
                        peer,
                        helo.as_deref().unwrap_or("unknown"),
                        &verdicts,
                        &transaction.sender,
                        &transaction.recipients[0],
                        &data,
                    );
                    let incoming = IncomingMessage {
                        sender: transaction.sender.clone(),
                        recipients: transaction.recipients.clone(),
                        data: raw,
                        peer_ip: peer.ip().to_string(),
                        helo: helo.clone().unwrap_or_default(),
                        spf: verdicts.spf.clone(),
                        dkim: verdicts.dkim.clone(),
                        dmarc: verdicts.dmarc.clone(),
                        quarantine: verdicts.dmarc_quarantine(),
                        received_at: chrono::Utc::now().timestamp(),
                    };
                    match ctx.handler.deliver(incoming).await {
                        Ok(ids) => {
                            let first = ids.first().copied().unwrap_or_default();
                            self.reply(&format!("250 2.0.0 Ok: queued as {first}"))
                                .await?;
                        }
                        Err(HandlerError::QuotaExceeded(mailbox)) => {
                            tracing::warn!(%mailbox, "rejecting message: mailbox over quota");
                            self.reply("452 4.2.2 Mailbox full, over quota").await?;
                        }
                        Err(err) => {
                            tracing::error!(error = %err, "message delivery failed");
                            self.reply("451 4.3.0 Local error in processing").await?;
                        }
                    }
                }

                "RSET" => {
                    tx = None;
                    self.reply("250 2.0.0 Ok").await?;
                }

                "NOOP" => self.reply("250 2.0.0 Ok").await?,

                "VRFY" => self.reply("252 2.5.2 Cannot VRFY user").await?,

                "HELP" => self.reply("214 2.0.0 See RFC 5321").await?,

                "STARTTLS" => {
                    if !ctx.config.tls_offered {
                        self.reply("502 5.5.1 STARTTLS not available").await?;
                        continue;
                    }
                    if tx.is_some() {
                        self.reply("503 5.5.1 STARTTLS not allowed during a transaction")
                            .await?;
                        continue;
                    }
                    self.reply("220 2.0.0 Ready to start TLS").await?;
                    return Ok(SessionOutcome::StartTls);
                }

                "QUIT" => {
                    self.reply("221 2.0.0 Bye").await?;
                    return Ok(SessionOutcome::Done);
                }

                "AUTH" => {
                    self.reply("502 5.5.1 AUTH not supported on the receiving port")
                        .await?;
                }

                _ => {
                    self.reply("500 5.5.2 Command unrecognized").await?;
                }
            }
        }
    }
}

struct Transaction {
    sender: String,
    spf: SpfVerdict,
    recipients: Vec<String>,
}

pub(crate) fn split_command(line: &str) -> (&str, &str) {
    match line.split_once(' ') {
        Some((verb, rest)) => (verb, rest.trim_start()),
        None => (line, ""),
    }
}

fn strip_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

/// Parses `FROM:<addr> [SIZE=n]` and returns the address plus raw parameters.
pub(crate) fn parse_mail_from(rest: &str) -> Option<(String, String)> {
    let rest = strip_prefix_ci(rest, "FROM:")?.trim_start();
    parse_path(rest)
}

/// Parses `TO:<addr> [params]`.
pub(crate) fn parse_rcpt_to(rest: &str) -> Option<(String, String)> {
    let rest = strip_prefix_ci(rest, "TO:")?.trim_start();
    parse_path(rest)
}

fn parse_path(rest: &str) -> Option<(String, String)> {
    if let Some(inner) = rest.strip_prefix('<') {
        let end = inner.find('>')?;
        Some((
            inner[..end].to_string(),
            inner[end + 1..].trim().to_string(),
        ))
    } else if rest.is_empty() {
        None
    } else {
        let mut parts = rest.splitn(2, ' ');
        let addr = parts.next().unwrap_or_default().to_string();
        Some((addr, parts.next().unwrap_or_default().trim().to_string()))
    }
}

/// `SIZE=` parameter from a MAIL command, if present.
pub(crate) fn declared_size(params: &str) -> Option<u64> {
    params
        .split_whitespace()
        .find_map(|param| strip_prefix_ci(param, "SIZE="))
        .and_then(|value| value.parse().ok())
}

/// Pragmatic address validation: one `@`, non-empty local part, dotted domain.
pub(crate) fn is_valid_address(address: &str) -> bool {
    if address.contains(' ') || address.contains('<') || address.contains('>') {
        return false;
    }
    let Some((local, domain)) = address.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn domain_of(address: &str) -> String {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain.trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

/// `(mailbox_exists, deployment_has_any_account)`.
async fn account_state(db: Arc<Database>, recipient: String) -> Result<(bool, bool), String> {
    tokio::task::spawn_blocking(move || {
        let accounts = db.list_accounts().map_err(|e| e.to_string())?;
        let exists = accounts.iter().any(|a| a.eq_ignore_ascii_case(&recipient));
        Ok((exists, !accounts.is_empty()))
    })
    .await
    .map_err(|e| format!("account task failed: {e}"))?
}

/// Received header values from the raw message, unfolded and in order.
pub(crate) fn received_headers(raw: &[u8]) -> Vec<String> {
    let header_block = match raw.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(index) => &raw[..index],
        None => raw,
    };
    let text = String::from_utf8_lossy(header_block);
    let mut values = Vec::new();
    let mut current: Option<String> = None;
    for line in text.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(value) = current.as_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some(value) = current.take() {
            values.push(value);
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("received") {
                current = Some(value.trim().to_string());
            }
        }
    }
    if let Some(value) = current {
        values.push(value);
    }
    values
}

/// Whether a `Received:` value was written by this server (loop).
pub(crate) fn is_mail_loop(received: &[String], helo_domain: &str) -> bool {
    let needle = format!(" by {} ", helo_domain.to_ascii_lowercase());
    received.iter().any(|value| {
        let value = format!(" {} ", value.to_ascii_lowercase());
        value.contains(&needle)
    })
}

/// Prepends `Received:` and `Authentication-Results:` headers (FR-R3).
fn decorate_message(
    helo_domain: &str,
    peer: SocketAddr,
    client_helo: &str,
    verdicts: &AuthVerdicts,
    sender: &str,
    first_recipient: &str,
    data: &[u8],
) -> Vec<u8> {
    let now = chrono::Utc::now();
    let id = format!(
        "{:x}{:x}",
        now.timestamp_nanos_opt().unwrap_or_default() as u64,
        std::process::id()
    );
    let date = now.format("%a, %d %b %Y %H:%M:%S +0000");
    let identity = if sender.is_empty() {
        client_helo
    } else {
        sender
    };

    let quarantine = if verdicts.dmarc_quarantine() {
        "X-AnyMail-Quarantine: dmarc\r\n"
    } else {
        ""
    };
    let headers = format!(
        "Received: from {client_helo} ([{}]) by {helo_domain} with ESMTP id {id} for <{first_recipient}>; {date}\r\n\
         Authentication-Results: {helo_domain}; spf={} smtp.mailfrom={identity}; dkim={}; dmarc={}\r\n\
         {quarantine}",
        peer.ip(),
        verdicts.spf,
        verdicts.dkim,
        verdicts.dmarc,
    );

    let mut out = Vec::with_capacity(headers.len() + data.len());
    out.extend_from_slice(headers.as_bytes());
    out.extend_from_slice(data);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::MessageFilter;
    use anymail_core::config::{SmtpConfig, StoreConfig};
    use anymail_store::{build_attachment_store, MaildirWriter};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    /// Shared storage for several simulated connections.
    struct Setup {
        db: Arc<Database>,
        dir: tempfile::TempDir,
        greylist_window_secs: u64,
    }

    impl Setup {
        fn new(greylist_window_secs: u64) -> Self {
            Self {
                db: Arc::new(Database::open_in_memory().unwrap()),
                dir: tempfile::tempdir().unwrap(),
                greylist_window_secs,
            }
        }

        fn connection(&self, greylist: bool, tls_offered: bool) -> Harness {
            self.connection_with(greylist, tls_offered, None)
        }

        fn connection_with(
            &self,
            greylist: bool,
            tls_offered: bool,
            filters: Option<Arc<FilterChain>>,
        ) -> Harness {
            let policy = ReceivePolicy::new(
                SmtpConfig {
                    local_domains: vec!["example.com".into()],
                    greylist,
                    greylist_window_secs: self.greylist_window_secs,
                    max_message_size: 4096,
                    ..SmtpConfig::default()
                },
                "mail.example.com",
            );
            let store_cfg = StoreConfig {
                maildir: self.dir.path().to_path_buf(),
                attachment_store: "local".into(),
                ..StoreConfig::default()
            };
            let attachments = build_attachment_store(&store_cfg).unwrap();
            let handler = Arc::new(MailHandler::new(
                Arc::clone(&self.db),
                MaildirWriter::new(self.dir.path()),
                attachments,
                2 * 1024 * 1024,
                0,
            ));
            let ctx = SessionContext {
                config: SessionConfig {
                    policy: Arc::new(policy),
                    tls_offered,
                },
                handler,
                db: Arc::clone(&self.db),
                spf: None,
                auth: None,
                filters,
            };

            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let (client_read, client_write) = tokio::io::split(client_io);
            let peer: SocketAddr = "192.0.2.10:2525".parse().unwrap();
            let server = tokio::spawn(async move {
                let mut conn = Connection::new(server_io);
                conn.run(peer, &ctx).await
            });

            Harness {
                client: BufReader::new(client_read),
                writer: client_write,
                server,
            }
        }
    }

    struct Harness {
        client: BufReader<ReadHalf<DuplexStream>>,
        writer: WriteHalf<DuplexStream>,
        server: tokio::task::JoinHandle<std::io::Result<SessionOutcome>>,
    }

    impl Harness {
        async fn send(&mut self, line: &str) {
            self.writer
                .write_all(format!("{line}\r\n").as_bytes())
                .await
                .unwrap();
            self.writer.flush().await.unwrap();
        }

        /// Reads one complete (possibly multi-line) reply.
        async fn reply(&mut self) -> Vec<String> {
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = self.client.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end().to_string();
                let last = trimmed.as_bytes().get(3) == Some(&b' ');
                lines.push(trimmed);
                if last {
                    break;
                }
            }
            lines
        }

        async fn expect(&mut self, code: &str) -> Vec<String> {
            let lines = self.reply().await;
            assert!(
                lines.first().map(|l| l.starts_with(code)).unwrap_or(false),
                "expected {code}, got {lines:?}"
            );
            lines
        }

        async fn ehlo(&mut self) {
            self.expect("220").await;
            self.send("EHLO client.test").await;
            self.expect("250").await;
        }

        async fn close(self) -> SessionOutcome {
            // Dropping the client half makes the server observe EOF.
            drop(self.writer);
            self.server.await.unwrap().unwrap()
        }
    }

    #[tokio::test]
    async fn greeting_and_ehlo_capabilities() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        let lines = h.expect("250").await;
        assert!(lines.iter().any(|l| l.contains("SIZE 4096")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("8BITMIME")));
        assert!(lines.iter().any(|l| l.contains("STARTTLS")));
        h.send("QUIT").await;
        h.expect("221").await;
        assert_eq!(h.close().await, SessionOutcome::Done);
    }

    #[tokio::test]
    async fn starttls_is_advertised_only_when_available() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        let lines = h.expect("250").await;
        assert!(!lines.iter().any(|l| l.contains("STARTTLS")), "{lines:?}");
        h.send("STARTTLS").await;
        h.expect("502").await;
        drop(h);
    }

    #[tokio::test]
    async fn starttls_returns_upgrade_outcome() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, true);
        h.expect("220").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.send("STARTTLS").await;
        h.expect("220").await;
        assert_eq!(h.close().await, SessionOutcome::StartTls);
    }

    #[tokio::test]
    async fn full_transaction_is_stored() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("Subject: hello").await;
        h.send("").await;
        h.send("..dotted body").await;
        h.send(".").await;
        h.expect("250").await;
        h.send("QUIT").await;
        h.expect("221").await;
        assert_eq!(h.close().await, SessionOutcome::Done);

        let messages = setup.db.list_mailbox("alice@example.com", 10).unwrap();
        assert_eq!(messages.len(), 1);
        let msg = &messages[0];
        assert_eq!(msg.subject, "hello");
        assert_eq!(msg.sender, "bob@remote.org");
        assert_eq!(msg.spf.as_deref(), Some("unknown"));
        // Dot-stuffing was removed and the incoming headers were added.
        let raw = std::fs::read(&msg.maildir_path).unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("Received: from client.test"));
        assert!(text.contains("Authentication-Results: mail.example.com; spf=unknown"));
        assert!(text.contains("\r\n.dotted body\r\n"));
    }

    #[tokio::test]
    async fn too_many_received_headers_are_rejected() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        for _ in 0..=SmtpConfig::default().max_received_hops {
            h.send("Received: from somewhere.test by relay.test; for <alice@example.com>")
                .await;
        }
        h.send("Subject: looped").await;
        h.send("").await;
        h.send("body").await;
        h.send(".").await;
        h.expect("554").await;
        assert!(setup
            .db
            .list_mailbox("alice@example.com", 10)
            .unwrap()
            .is_empty());
        drop(h);
    }

    #[tokio::test]
    async fn a_received_chain_naming_this_server_is_a_loop() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("Received: from client.test by mail.example.com with ESMTP")
            .await;
        h.send("Subject: looped").await;
        h.send("").await;
        h.send("body").await;
        h.send(".").await;
        h.expect("554").await;
        drop(h);
    }

    struct FixedVerdict(Verdict);

    #[async_trait::async_trait]
    impl MessageFilter for FixedVerdict {
        async fn check(&self, _request: &ScanRequest<'_>) -> Verdict {
            self.0.clone()
        }
    }

    #[tokio::test]
    async fn content_filter_rejection_is_a_permanent_failure() {
        let setup = Setup::new(300);
        let chain = Arc::new(FilterChain::new(
            vec![Arc::new(FixedVerdict(Verdict::Reject(
                "spam score too high".into(),
            )))],
            Duration::from_secs(1),
        ));
        let mut h = setup.connection_with(false, false, Some(chain));
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("Subject: spam").await;
        h.send("").await;
        h.send("body").await;
        h.send(".").await;
        h.expect("550").await;
        drop(h);
    }

    #[tokio::test]
    async fn content_filter_tempfail_asks_the_client_to_retry() {
        let setup = Setup::new(300);
        let chain = Arc::new(FilterChain::new(
            vec![Arc::new(FixedVerdict(Verdict::TempFail(
                "scanner offline".into(),
            )))],
            Duration::from_secs(1),
        ));
        let mut h = setup.connection_with(false, false, Some(chain));
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        h.send("Subject: later").await;
        h.send("").await;
        h.send("body").await;
        h.send(".").await;
        h.expect("451").await;
        drop(h);
    }

    #[test]
    fn received_headers_are_unfolded_and_loop_is_detected() {
        let raw = b"From: a@b.test\r\n\
Received: from client.test by mail.example.com\r\n\
\twith ESMTP id 1\r\n\
Received: from relay.test by other.test\r\n\
\r\n\
body\r\n";
        let received = received_headers(raw);
        assert_eq!(received.len(), 2);
        assert!(received[0].contains("with ESMTP id 1"), "{received:?}");
        assert!(is_mail_loop(&received, "mail.example.com"));
        assert!(!is_mail_loop(&received, "unrelated.test"));
    }

    #[tokio::test]
    async fn open_relay_is_rejected() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<victim@other.org>").await;
        h.expect("550").await;
        h.send("DATA").await;
        h.expect("503").await;
        drop(h);
    }

    #[tokio::test]
    async fn command_sequence_is_enforced() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.expect("220").await;
        h.send("DATA").await;
        h.expect("503").await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("503").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("503").await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("503").await;
        h.send("RSET").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("503").await;
        drop(h);
    }

    #[tokio::test]
    async fn syntax_errors_are_reported() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.expect("220").await;
        h.send("EHLO").await;
        h.expect("501").await;
        h.send("EHLO client.test").await;
        h.expect("250").await;
        h.send("MAIL FROM:bob").await;
        h.expect("501").await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice>").await;
        h.expect("501").await;
        h.send("WHAT").await;
        h.expect("500").await;
        h.send("NOOP").await;
        h.expect("250").await;
        drop(h);
    }

    #[tokio::test]
    async fn oversized_message_is_rejected() {
        let setup = Setup::new(300);
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org> SIZE=99999").await;
        h.expect("552").await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        h.send("DATA").await;
        h.expect("354").await;
        let big = "x".repeat(5000);
        h.send(&big).await;
        h.send(".").await;
        h.expect("552").await;
        assert!(setup
            .db
            .list_mailbox("alice@example.com", 10)
            .unwrap()
            .is_empty());
        drop(h);
    }

    #[tokio::test]
    async fn greylisting_soft_defers_then_passes() {
        let setup = Setup::new(1);
        let mut h = setup.connection(true, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        let lines = h.expect("450").await;
        assert!(lines[0].contains("Greylisted"), "{lines:?}");
        drop(h);

        // First sighting was 1s+ ago: the same triple now passes.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let mut h = setup.connection(true, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        drop(h);
    }

    #[tokio::test]
    async fn unknown_local_mailbox_is_rejected_when_accounts_exist() {
        let setup = Setup::new(300);
        setup
            .db
            .upsert_account("alice@example.com", "hash")
            .unwrap();
        let mut h = setup.connection(false, false);
        h.ehlo().await;
        h.send("MAIL FROM:<bob@remote.org>").await;
        h.expect("250").await;
        h.send("RCPT TO:<nobody@example.com>").await;
        h.expect("550").await;
        h.send("RCPT TO:<alice@example.com>").await;
        h.expect("250").await;
        drop(h);
    }

    #[test]
    fn address_validation() {
        assert!(is_valid_address("alice@example.com"));
        assert!(!is_valid_address("alice"));
        assert!(!is_valid_address("alice@localhost"));
        assert!(!is_valid_address("alice@ example.com"));
        assert!(!is_valid_address("@example.com"));
        assert_eq!(domain_of("Alice@Example.COM."), "example.com");
    }

    #[test]
    fn path_parsing() {
        assert_eq!(
            parse_mail_from("FROM:<bob@remote.org> SIZE=120"),
            Some(("bob@remote.org".into(), "SIZE=120".into()))
        );
        assert_eq!(
            parse_mail_from("from:<>"),
            Some((String::new(), String::new()))
        );
        assert_eq!(
            parse_rcpt_to("to:<a@b.co>"),
            Some(("a@b.co".into(), String::new()))
        );
        assert_eq!(parse_mail_from("bogus"), None);
        assert_eq!(declared_size("SIZE=10 BODY=8BITMIME"), Some(10));
        assert_eq!(declared_size("BODY=8BITMIME"), None);
    }
}
