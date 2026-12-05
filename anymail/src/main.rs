//! AnyMail — self-hosted mail service.
//!
//! Subcommands:
//! * `serve` — SMTP receiver + delivery queue + health/metrics endpoint.
//! * `check-config` — validate `anymail.toml` and print a summary.
//! * `gen-dkim-key` — create a 2048-bit DKIM key and print the DNS record.
//! * `send` — send one message through the compiled backend (M1 check).
//! * `accounts` — manage local mailboxes.
//! * `backup` — snapshot SQLite + Maildir into a directory.
//! * `verify` — integrity-check the database and referenced files.

mod api;
mod audit;
mod http;
mod metrics;
mod serve;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use anymail_core::{build_sender, AnyMailConfig, Mail};
use anymail_store::Database;
use argon2::password_hash::SaltString;
use argon2::{Argon2, PasswordHasher};
use clap::{Parser, Subcommand};
use rand::RngCore;

#[derive(Debug, Parser)]
#[command(name = "anymail", version, about = "Self-hosted mail service")]
struct Cli {
    /// Path to anymail.toml
    #[arg(
        long,
        global = true,
        default_value = "anymail.toml",
        env = "ANYMAIL_CONFIG"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the SMTP receiver, delivery queue and metrics endpoint
    Serve,
    /// Validate the configuration file and print a summary
    CheckConfig,
    /// Generate a 2048-bit DKIM private key (PKCS#1 PEM)
    GenDkimKey {
        /// Output path for the private key
        #[arg(long, default_value = "dkim.key")]
        out: PathBuf,
        /// Selector printed in the DNS record hint
        #[arg(long, default_value = "default")]
        selector: String,
    },
    /// Send one message through the compiled backend
    Send {
        #[arg(long)]
        from: String,
        /// Recipient (repeatable)
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        #[arg(long, default_value = "AnyMail test")]
        subject: String,
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        html: Option<String>,
    },
    /// Manage local accounts
    Accounts {
        #[command(subcommand)]
        command: AccountsCommand,
    },
    /// Snapshot the database and Maildir into a backup directory
    Backup {
        /// Destination directory (must not exist)
        #[arg(long)]
        out: PathBuf,
    },
    /// Check database integrity and that every referenced file exists
    Verify,
}

#[derive(Debug, Subcommand)]
enum AccountsCommand {
    /// Create or update a local mailbox
    Add {
        address: String,
        /// Password (omit to read from ANYMAIL_PASSWORD)
        #[arg(long)]
        password: Option<String>,
    },
    /// List local mailboxes
    List,
}

fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Serve => serve::run(&cli.config).await,
        Command::CheckConfig => check_config(&cli.config),
        Command::GenDkimKey { out, selector } => gen_dkim_key(&out, &selector),
        Command::Send {
            from,
            to,
            subject,
            text,
            html,
        } => send_test(&cli.config, from, to, subject, text, html).await,
        Command::Accounts { command } => accounts(&cli.config, command),
        Command::Backup { out } => backup(&cli.config, &out),
        Command::Verify => verify(&cli.config),
    }
}

/// Copies a directory tree, skipping symlinks. Used for Maildir and local
/// attachments; OSS-backed attachments are not local and are skipped.
fn copy_tree(src: &Path, dest: &Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    std::fs::create_dir_all(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dest.join(entry.file_name());
        if file_type.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn backup(config_path: &Path, out: &Path) -> Result<()> {
    let config = AnyMailConfig::load(config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;
    if out.exists() {
        bail!("backup destination already exists: {}", out.display());
    }
    std::fs::create_dir_all(out)?;

    let db = Database::open(&config.store.db_path)
        .with_context(|| format!("opening database {}", config.store.db_path.display()))?;
    db.integrity_check()
        .context("refusing to back up a corrupt database")?;
    let messages = db.all_messages()?;
    let schema_version = db.schema_version()?;
    db.backup_to(out.join("anymail.db"))?;
    copy_tree(&config.store.maildir, &out.join("maildir"))?;

    let manifest = serde_json::json!({
        "created_at": chrono::Utc::now().to_rfc3339(),
        "schema_version": schema_version,
        "messages": messages.len(),
        "database": "anymail.db",
        "maildir": "maildir",
    });
    std::fs::write(
        out.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    println!(
        "backup written to {} ({} messages, schema v{})",
        out.display(),
        messages.len(),
        schema_version
    );
    Ok(())
}

fn verify(config_path: &Path) -> Result<()> {
    let config = AnyMailConfig::load(config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;
    let db = Database::open(&config.store.db_path)
        .with_context(|| format!("opening database {}", config.store.db_path.display()))?;
    db.integrity_check().context("database integrity")?;
    let messages = db.all_messages()?;

    let mut missing = Vec::new();
    let mut local_attachments = 0usize;
    for message in &messages {
        if !Path::new(&message.maildir_path).is_file() {
            missing.push(message.maildir_path.clone());
        }
        for attachment in &message.attachments {
            // Remote object-storage URIs cannot be checked from here.
            if attachment.uri.contains("://") {
                continue;
            }
            local_attachments += 1;
            if !Path::new(&attachment.uri).is_file() {
                missing.push(attachment.uri.clone());
            }
        }
    }
    if !missing.is_empty() {
        for path in missing.iter().take(20) {
            eprintln!("missing: {path}");
        }
        bail!(
            "verify failed: {} referenced file(s) missing ({} messages, {} local attachments)",
            missing.len(),
            messages.len(),
            local_attachments
        );
    }
    println!(
        "verify ok: {} messages, {} local attachments, schema v{}",
        messages.len(),
        local_attachments,
        db.schema_version()?
    );
    Ok(())
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("anymail=info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

fn check_config(path: &Path) -> Result<()> {
    let config =
        AnyMailConfig::load(path).with_context(|| format!("loading {}", path.display()))?;
    println!("config OK: {}", path.display());
    println!("  backend        : {}", anymail_send::BACKEND_NAME);
    println!("  smtp listen    : {}", config.server.listen);
    println!("  helo domain    : {}", config.server.helo_domain);
    println!(
        "  local domains  : {}",
        config.smtp.local_domains.join(", ")
    );
    println!(
        "  starttls       : {}",
        if config.smtp.tls_enabled() {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("  maildir        : {}", config.store.maildir.display());
    println!("  database       : {}", config.store.db_path.display());
    println!(
        "  attachments    : {} (threshold {} bytes)",
        config.store.attachment_store, config.store.attachment_threshold
    );
    println!(
        "  queue          : max_attempts={} backoff={}s..{}s",
        config.queue.max_attempts, config.queue.backoff_base_secs, config.queue.backoff_max_secs
    );
    println!("  metrics listen : {}", config.metrics.listen);
    println!(
        "  http api       : {} ({} token(s))",
        if config.api.enabled() {
            config.api.listen.as_str()
        } else {
            "disabled"
        },
        config.api.tokens.len()
    );
    Ok(())
}

fn gen_dkim_key(out: &Path, selector: &str) -> Result<()> {
    use base64::Engine as _;
    use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey, LineEnding};

    let mut rng = rand::thread_rng();
    let private =
        rsa::RsaPrivateKey::new(&mut rng, 2048).context("generating a 2048-bit RSA key")?;
    let pem = private
        .to_pkcs1_pem(LineEnding::LF)
        .context("encoding the private key")?;

    if out.exists() {
        bail!(
            "{} already exists; refusing to overwrite a DKIM key",
            out.display()
        );
    }
    std::fs::write(out, pem.as_bytes()).with_context(|| format!("writing {}", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600))
            .context("restricting DKIM key permissions")?;
    }

    let public = rsa::RsaPublicKey::from(&private);
    let der = public.to_pkcs1_der().context("encoding the public key")?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der.as_bytes());

    println!("wrote private key to {}", out.display());
    println!("publish this TXT record (2048-bit key per FR-A2):");
    println!("{selector}._domainkey.<yourdomain> IN TXT \"v=DKIM1; k=rsa; p={encoded}\"");
    Ok(())
}

async fn send_test(
    config_path: &Path,
    from: String,
    to: Vec<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
) -> Result<()> {
    let config = AnyMailConfig::load(config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;
    let sender = build_sender(&config).context("building the send backend")?;
    let mail = Mail {
        from,
        from_alias: None,
        to,
        subject,
        text,
        html,
    };
    mail.validate().map_err(|e| anyhow::anyhow!("{e}"))?;

    let receipt = tokio::time::timeout(Duration::from_secs(120), sender.send(&mail))
        .await
        .context("send timed out")?
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    println!(
        "{}",
        serde_json::json!({
            "backend": receipt.backend,
            "message_id": receipt.message_id,
            "request_id": receipt.request_id,
            "env_id": receipt.env_id,
        })
    );
    Ok(())
}

fn accounts(config_path: &Path, command: AccountsCommand) -> Result<()> {
    let config = AnyMailConfig::load(config_path)
        .with_context(|| format!("loading {}", config_path.display()))?;
    let db = Database::open(&config.store.db_path).context("opening database")?;
    match command {
        AccountsCommand::Add { address, password } => {
            if !address.contains('@') {
                bail!("{address:?} is not an email address");
            }
            let password = match password {
                Some(password) => password,
                None => std::env::var("ANYMAIL_PASSWORD")
                    .context("set --password or ANYMAIL_PASSWORD")?,
            };
            if password.len() < 8 {
                bail!("password must be at least 8 characters");
            }
            let mut salt_bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt_bytes);
            let salt = SaltString::encode_b64(&salt_bytes)
                .map_err(|e| anyhow::anyhow!("encoding salt: {e}"))?;
            let hash = Argon2::default()
                .hash_password(password.as_bytes(), &salt)
                .map_err(|e| anyhow::anyhow!("hashing password: {e}"))?
                .to_string();
            db.upsert_account(&address.to_ascii_lowercase(), &hash)
                .context("storing account")?;
            println!("account {address} saved");
            Ok(())
        }
        AccountsCommand::List => {
            let accounts = db.list_accounts().context("listing accounts")?;
            if accounts.is_empty() {
                println!("no local accounts yet (any local-domain recipient is accepted)");
            }
            for account in accounts {
                println!("{account}");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_serve() {
        let cli = Cli::try_parse_from(["anymail", "serve"]).unwrap();
        assert!(matches!(cli.command, Command::Serve));
        assert_eq!(cli.config, PathBuf::from("anymail.toml"));
    }

    #[test]
    fn cli_requires_recipient_for_send() {
        assert!(Cli::try_parse_from(["anymail", "send", "--from", "a@b.co"]).is_err());
        let cli = Cli::try_parse_from([
            "anymail", "send", "--from", "a@b.co", "--to", "c@d.co", "--text", "hi",
        ])
        .unwrap();
        match cli.command {
            Command::Send { to, .. } => assert_eq!(to, vec!["c@d.co".to_string()]),
            _ => panic!("expected send"),
        }
    }

    #[test]
    fn cli_parses_accounts_subcommands() {
        let cli = Cli::try_parse_from([
            "anymail",
            "--config",
            "/tmp/x.toml",
            "accounts",
            "add",
            "a@b.co",
            "--password",
            "12345678",
        ])
        .unwrap();
        assert_eq!(cli.config, PathBuf::from("/tmp/x.toml"));
        assert!(matches!(cli.command, Command::Accounts { .. }));
    }

    #[test]
    fn check_config_reports_errors_for_missing_file() {
        let err = check_config(Path::new("/nonexistent/anymail.toml")).unwrap_err();
        assert!(err.to_string().contains("loading"), "{err}");
    }

    #[test]
    fn gen_dkim_key_refuses_to_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dkim.key");
        std::fs::write(&path, "existing").unwrap();
        assert!(gen_dkim_key(&path, "default").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "existing");
    }

    #[test]
    fn gen_dkim_key_writes_pkcs1_pem() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dkim.key");
        gen_dkim_key(&path, "default").unwrap();
        let pem = std::fs::read_to_string(&path).unwrap();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"), "{pem}");
        assert!(pem.trim_end().ends_with("-----END RSA PRIVATE KEY-----"));
    }
}
