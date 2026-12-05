//! DKIM key ring: several signing domains and selectors with rotation.
//!
//! A deployment that sends for more than one domain needs one key per
//! domain, and key rotation needs old and new selectors to coexist while
//! the DNS change propagates. [`DkimKeyRing`] owns all loaded keys, picks
//! the signer whose `d=` matches the message's From domain, and round-robins
//! between selectors configured for the same domain.
//!
//! The legacy single-key fields (`dkim_selector` / `dkim_key_path`) keep
//! working: they are loaded as a *fallback* signer so messages for domains
//! without an explicit key entry are still signed like before.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use lettre::message::dkim::{
    DkimCanonicalization, DkimCanonicalizationType, DkimConfig, DkimSigningAlgorithm,
    DkimSigningKey,
};
use lettre::message::header::HeaderName;
use mail_auth::common::crypto::{RsaKey, Sha256};
use mail_auth::dkim::{Canonicalization, DkimSigner, Done};

use crate::SendError;

/// Headers covered by a raw-message DKIM signature. Missing headers are
/// skipped by the signer (RFC 6376 §3.4).
pub(crate) const RAW_DKIM_HEADERS: [&str; 8] = [
    "From",
    "To",
    "Cc",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
    "Content-Type",
];

/// Headers covered by the structured (lettre builder) signature.
const STRUCTURED_DKIM_HEADERS: [&str; 6] = [
    "From",
    "To",
    "Subject",
    "Date",
    "Message-ID",
    "MIME-Version",
];

/// One `[[send.direct.dkim]]` entry: a key published at
/// `<selector>._domainkey.<domain>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimSignerConfig {
    /// Signing domain (`d=`). `*` means "use the message's From domain".
    pub domain: String,
    /// Selector (`s=`), e.g. `default` or `20241201`.
    pub selector: String,
    /// Path to the PKCS#1 PEM private key.
    pub key_path: PathBuf,
}

/// Legacy single-key configuration, kept for backwards compatibility.
#[derive(Debug, Clone)]
pub struct LegacyDkim {
    /// Optional fixed `d=`; `None` derives the signing domain from `From`.
    pub domain: Option<String>,
    pub selector: String,
    pub key_path: PathBuf,
}

/// A loaded private key plus its selector and optional pinned domain.
pub struct DkimKey {
    pem: String,
    selector: String,
    /// `None` when the key follows the message's From domain.
    domain: Option<String>,
    /// Whether this key may sign messages for a domain that has no explicit
    /// key entry (legacy behaviour).
    fallback: bool,
}

impl DkimKey {
    /// Signing domain (`d=`) for a message whose envelope sender is `from`.
    pub fn signing_domain(&self, from: &str) -> String {
        self.domain.clone().unwrap_or_else(|| domain_of(from))
    }

    /// Selector (`s=`) advertised at `<selector>._domainkey.<domain>`.
    pub fn selector(&self) -> &str {
        &self.selector
    }

    /// Whether this key is used when no domain-specific key exists.
    pub fn is_fallback(&self) -> bool {
        self.fallback
    }

    /// lettre signer used by the structured message builder.
    pub fn structured(&self, signing_domain: &str) -> Result<DkimConfig, SendError> {
        let key = DkimSigningKey::new(&self.pem, DkimSigningAlgorithm::Rsa)
            .map_err(|e| SendError::Dkim(format!("parse dkim key: {e}")))?;
        let headers = STRUCTURED_DKIM_HEADERS
            .iter()
            .map(|h| HeaderName::new_from_ascii_str(h))
            .collect();
        Ok(DkimConfig::new(
            self.selector.clone(),
            signing_domain.to_owned(),
            key,
            headers,
            DkimCanonicalization {
                header: DkimCanonicalizationType::Relaxed,
                body: DkimCanonicalizationType::Relaxed,
            },
        ))
    }

    /// mail-auth signer used for raw (submission) messages.
    pub fn raw(&self, signing_domain: &str) -> Result<DkimSigner<RsaKey<Sha256>, Done>, SendError> {
        let key = RsaKey::<Sha256>::from_rsa_pem(&self.pem)
            .map_err(|e| SendError::Dkim(format!("parse dkim key: {e}")))?;
        Ok(DkimSigner::from_key(key)
            .domain(signing_domain.to_owned())
            .selector(self.selector.clone())
            .headers(RAW_DKIM_HEADERS)
            .header_canonicalization(Canonicalization::Relaxed)
            .body_canonicalization(Canonicalization::Relaxed))
    }
}

/// All signing keys available to the direct backend.
pub struct DkimKeyRing {
    keys: Vec<DkimKey>,
    /// Monotonic cursor used for selector rotation.
    cursor: AtomicUsize,
}

impl std::fmt::Debug for DkimKeyRing {
    /// Never print private key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkimKeyRing")
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl DkimKeyRing {
    /// Loads a key ring without the legacy single-key fallback.
    pub fn from_signers(signers: &[DkimSignerConfig]) -> Result<Self, SendError> {
        Self::load(None, signers)
    }

    /// Loads and validates every key eagerly so misconfiguration fails at
    /// startup instead of mid-delivery.
    pub fn load(
        legacy: Option<LegacyDkim>,
        signers: &[DkimSignerConfig],
    ) -> Result<Self, SendError> {
        let mut keys = Vec::with_capacity(signers.len() + usize::from(legacy.is_some()));

        if let Some(legacy) = legacy {
            keys.push(load_key(
                &legacy.selector,
                &legacy.key_path,
                legacy.domain,
                true,
            )?);
        }

        for signer in signers {
            if signer.selector.trim().is_empty() {
                return Err(SendError::Config(
                    "[[send.direct.dkim]] selector must not be empty".into(),
                ));
            }
            if signer.domain.trim().is_empty() {
                return Err(SendError::Config(
                    "[[send.direct.dkim]] domain must not be empty".into(),
                ));
            }
            let domain = normalize_domain(&signer.domain);
            // `*` follows each message's From domain, so it acts as a
            // fallback for any domain without an explicit entry.
            let fallback = domain.is_none();
            keys.push(load_key(
                &signer.selector,
                &signer.key_path,
                domain,
                fallback,
            )?);
        }

        // Two entries with the same (domain, selector) would publish two
        // different keys under one DNS name; reject the ambiguity.
        for (index, key) in keys.iter().enumerate() {
            for other in &keys[..index] {
                if key.selector == other.selector && key.domain == other.domain {
                    return Err(SendError::Config(format!(
                        "duplicate DKIM selector {:?} for domain {:?}",
                        key.selector,
                        key.domain.as_deref().unwrap_or("(from domain)")
                    )));
                }
            }
        }

        Ok(Self {
            keys,
            cursor: AtomicUsize::new(0),
        })
    }

    /// Whether no key is configured (messages are sent unsigned).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Picks the key for a message from `from`.
    ///
    /// Keys pinned to the From domain win; when several are configured for
    /// that domain they rotate in round-robin order. Only when no domain
    /// entry exists do legacy/fallback keys apply.
    pub fn select(&self, from: &str) -> Option<&DkimKey> {
        let domain = domain_of(from);
        let exact: Vec<&DkimKey> = self
            .keys
            .iter()
            .filter(|key| {
                key.domain
                    .as_deref()
                    .is_some_and(|key_domain| key_domain.eq_ignore_ascii_case(&domain))
            })
            .collect();
        if !exact.is_empty() {
            return Some(self.rotate(&exact));
        }

        let fallback: Vec<&DkimKey> = self.keys.iter().filter(|key| key.fallback).collect();
        if fallback.is_empty() {
            return None;
        }
        Some(self.rotate(&fallback))
    }

    fn rotate<'a>(&self, candidates: &[&'a DkimKey]) -> &'a DkimKey {
        let index = self.cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
        candidates[index]
    }
}

fn load_key(
    selector: &str,
    path: &PathBuf,
    domain: Option<String>,
    fallback: bool,
) -> Result<DkimKey, SendError> {
    if selector.trim().is_empty() {
        return Err(SendError::Config("DKIM selector must not be empty".into()));
    }
    let pem = std::fs::read_to_string(path)
        .map_err(|e| SendError::Config(format!("read dkim key {path:?}: {e}")))?;
    // Fail at startup, not mid-send, when the key cannot be parsed by either
    // signing path.
    DkimSigningKey::new(&pem, DkimSigningAlgorithm::Rsa)
        .map_err(|e| SendError::Dkim(format!("parse dkim key {path:?}: {e}")))?;
    RsaKey::<Sha256>::from_rsa_pem(&pem)
        .map_err(|e| SendError::Dkim(format!("parse dkim key {path:?}: {e}")))?;
    Ok(DkimKey {
        pem,
        selector: selector.to_owned(),
        domain,
        fallback,
    })
}

/// `*` becomes `None` (follow the From domain); everything else is
/// lower-cased and trimmed so duplicate detection is case-insensitive.
fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain == "*" || domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

pub(crate) fn domain_of(addr: &str) -> String {
    addr.rsplit_once('@')
        .map(|(_, domain)| domain.to_owned())
        .unwrap_or_else(|| addr.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::RsaPrivateKey;

    struct KeyFile {
        dir: PathBuf,
        path: PathBuf,
    }

    impl Drop for KeyFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn write_key(tag: &str) -> KeyFile {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
        let pem = key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
        let dir = std::env::temp_dir().join(format!(
            "anymail-dkim-ring-{}-{tag}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("dkim.key");
        std::fs::write(&path, pem.as_bytes()).expect("write key");
        KeyFile { dir, path }
    }

    fn signer(domain: &str, selector: &str, key: &KeyFile) -> DkimSignerConfig {
        DkimSignerConfig {
            domain: domain.into(),
            selector: selector.into(),
            key_path: key.path.clone(),
        }
    }

    #[test]
    fn selects_the_key_for_the_from_domain() {
        let example = write_key("example");
        let other = write_key("other");
        let ring = DkimKeyRing::load(
            None,
            &[
                signer("example.com", "s1", &example),
                signer("other.test", "s2", &other),
            ],
        )
        .expect("ring");

        let key = ring.select("alice@example.com").expect("key");
        assert_eq!(key.selector(), "s1");
        assert_eq!(key.signing_domain("alice@example.com"), "example.com");

        let key = ring.select("ALICE@EXAMPLE.COM").expect("case-insensitive");
        assert_eq!(key.selector(), "s1");
    }

    #[test]
    fn rotates_between_selectors_of_the_same_domain() {
        let key_a = write_key("rot-a");
        let key_b = write_key("rot-b");
        let ring = DkimKeyRing::load(
            None,
            &[
                signer("example.com", "20240101", &key_a),
                signer("example.com", "20240201", &key_b),
            ],
        )
        .expect("ring");

        let selectors: Vec<&str> = (0..4)
            .map(|_| ring.select("alice@example.com").expect("key").selector())
            .collect();
        assert_eq!(selectors.len(), 4);
        assert_eq!(selectors[0], selectors[2]);
        assert_eq!(selectors[1], selectors[3]);
        assert_ne!(selectors[0], selectors[1]);
    }

    #[test]
    fn wildcard_key_signs_with_the_from_domain() {
        let key = write_key("wildcard");
        let ring = DkimKeyRing::load(None, &[signer("*", "wild", &key)]).expect("ring");
        let selected = ring.select("alice@random.test").expect("key");
        assert_eq!(selected.signing_domain("alice@random.test"), "random.test");
    }

    #[test]
    fn legacy_key_is_the_fallback() {
        let legacy = write_key("legacy");
        let explicit = write_key("explicit");
        let ring = DkimKeyRing::load(
            Some(LegacyDkim {
                domain: None,
                selector: "legacy".into(),
                key_path: legacy.path.clone(),
            }),
            &[signer("example.com", "new", &explicit)],
        )
        .expect("ring");

        assert_eq!(ring.select("a@example.com").expect("key").selector(), "new");
        // A domain without an explicit key still uses the legacy fallback.
        assert_eq!(
            ring.select("a@elsewhere.test").expect("key").selector(),
            "legacy"
        );
        assert_eq!(
            ring.select("a@elsewhere.test")
                .expect("key")
                .signing_domain("a@elsewhere.test"),
            "elsewhere.test"
        );
    }

    #[test]
    fn legacy_pinned_domain_still_applies_to_other_from_domains() {
        let legacy = write_key("pinned");
        let ring = DkimKeyRing::load(
            Some(LegacyDkim {
                domain: Some("signer.example".into()),
                selector: "pinned".into(),
                key_path: legacy.path.clone(),
            }),
            &[],
        )
        .expect("ring");
        let key = ring.select("a@unrelated.test").expect("key");
        assert_eq!(key.signing_domain("a@unrelated.test"), "signer.example");
    }

    #[test]
    fn rejects_duplicate_domain_selector_pairs() {
        let key = write_key("dup");
        let err = DkimKeyRing::load(
            None,
            &[
                signer("example.com", "default", &key),
                signer("EXAMPLE.com", "default", &key),
            ],
        )
        .expect_err("duplicate selector must fail");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[test]
    fn rejects_unreadable_key_at_startup() {
        let err = DkimKeyRing::load(
            None,
            &[DkimSignerConfig {
                domain: "example.com".into(),
                selector: "default".into(),
                key_path: PathBuf::from("/nonexistent/anymail-dkim.key"),
            }],
        )
        .expect_err("missing key must fail");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[test]
    fn empty_ring_selects_nothing() {
        let ring = DkimKeyRing::load(None, &[]).expect("ring");
        assert!(ring.is_empty());
        assert!(ring.select("a@example.com").is_none());
    }
}
