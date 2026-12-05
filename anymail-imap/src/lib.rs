//! # anymail-imap
//!
//! A self-contained IMAP4rev1 subset for AnyMail:
//!
//! * plaintext listener with STARTTLS ([`ImapServer::bind`]);
//! * implicit-TLS listener ([`ImapServer::bind_implicit`], port 993);
//! * LOGIN and AUTHENTICATE PLAIN/LOGIN verified against Argon2 hashes;
//! * LIST/LSUB, CREATE/DELETE/RENAME, STATUS, SELECT/EXAMINE;
//! * FETCH/UID FETCH, SEARCH/UID SEARCH, STORE/UID STORE, COPY/UID COPY,
//!   APPEND, CHECK, CLOSE and EXPUNGE.
//!
//! UIDs are the SQLite message ids and UIDVALIDITY is fixed at 1. Folders are
//! stored as `<address>/<folder>` and backed by Maildir++ directories.

pub mod parser;
pub mod server;
pub mod session;

pub use server::{tls_acceptor, ImapServer, TlsError};
pub use session::{ImapConnection, ImapContext, ImapOptions, ImapOutcome};
