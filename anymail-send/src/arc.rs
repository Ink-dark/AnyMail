//! ARC (Authenticated Received Chain, RFC 8617) sealing for forwarded mail.
//!
//! AnyMail only *adds* a seal; it never removes an existing chain. The
//! caller supplies the authentication results and the result of verifying
//! the inbound chain, so this module stays free of DNS and trusting
//! decisions.

use std::path::PathBuf;

use mail_auth::arc::ArcSealer;
use mail_auth::common::crypto::{RsaKey, Sha256};
use mail_auth::common::headers::HeaderWriter;
use mail_auth::dkim::Canonicalization;
use mail_auth::{ArcOutput, AuthenticatedMessage, AuthenticationResults};

use crate::dkim::RAW_DKIM_HEADERS;
use crate::SendError;

/// `[send.direct.arc]` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcSignerConfig {
    /// Sealing domain (`d=`), normally the HELO domain.
    pub domain: String,
    /// Selector (`s=`); the ARC key is published like a DKIM key.
    pub selector: String,
    /// Path to the PKCS#1 PEM private key.
    pub key_path: PathBuf,
}

/// Signs ARC sets. Holds the PEM and re-parses it per seal because the
/// underlying RSA key type is not cloneable.
pub struct ArcSigner {
    pem: String,
    domain: String,
    selector: String,
}

impl std::fmt::Debug for ArcSigner {
    /// Never print private key material.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArcSigner")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .finish_non_exhaustive()
    }
}

impl ArcSigner {
    /// Loads the key eagerly so a missing/malformed key fails at startup.
    pub fn from_config(config: &ArcSignerConfig) -> Result<Self, SendError> {
        if config.domain.trim().is_empty() {
            return Err(SendError::Config(
                "[send.direct.arc].domain must not be empty".into(),
            ));
        }
        if config.selector.trim().is_empty() {
            return Err(SendError::Config(
                "[send.direct.arc].selector must not be empty".into(),
            ));
        }
        let pem = std::fs::read_to_string(&config.key_path)
            .map_err(|e| SendError::Config(format!("read arc key {:?}: {e}", config.key_path)))?;
        RsaKey::<Sha256>::from_rsa_pem(&pem)
            .map_err(|e| SendError::Dkim(format!("parse arc key: {e}")))?;
        Ok(Self {
            pem,
            domain: config.domain.clone(),
            selector: config.selector.clone(),
        })
    }

    /// Seals `raw` with `cv=none` (no prior chain) or the chain validation
    /// result in `arc_output`, returning the message with the three ARC
    /// headers prepended.
    pub fn seal(
        &self,
        raw: &[u8],
        results: &AuthenticationResults<'_>,
        arc_output: &ArcOutput<'_>,
    ) -> Result<Vec<u8>, SendError> {
        let message = AuthenticatedMessage::parse(raw)
            .ok_or_else(|| SendError::Dkim("ARC: message could not be parsed".into()))?;
        let key = RsaKey::<Sha256>::from_rsa_pem(&self.pem)
            .map_err(|e| SendError::Dkim(format!("parse arc key: {e}")))?;
        let set = ArcSealer::from_key(key)
            .domain(self.domain.clone())
            .selector(self.selector.clone())
            .headers(RAW_DKIM_HEADERS)
            .header_canonicalization(Canonicalization::Relaxed)
            .body_canonicalization(Canonicalization::Relaxed)
            .seal(&message, results, arc_output)
            .map_err(|e| SendError::Dkim(format!("ARC sealing failed: {e}")))?;

        let mut sealed = set.to_header().into_bytes();
        sealed.extend_from_slice(raw);
        Ok(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::RsaPrivateKey;

    fn signer(tag: &str) -> (ArcSigner, PathBuf) {
        let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
        let pem = key.to_pkcs1_pem(rsa::pkcs1::LineEnding::LF).expect("pem");
        let dir = std::env::temp_dir().join(format!(
            "anymail-arc-{}-{tag}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let path = dir.join("arc.key");
        std::fs::write(&path, pem.as_bytes()).expect("write key");
        let signer = ArcSigner::from_config(&ArcSignerConfig {
            domain: "forwarder.example".into(),
            selector: "arc".into(),
            key_path: path.clone(),
        })
        .expect("signer");
        (signer, dir)
    }

    const MESSAGE: &[u8] = b"From: Alice <alice@example.com>\r\n\
To: bob@example.net\r\n\
Subject: forwarded\r\n\
Date: Sat, 6 Dec 2026 10:00:00 +0000\r\n\
Message-ID: <abc@example.com>\r\n\
\r\n\
hello\r\n";

    #[test]
    fn seals_an_unbroken_message_with_cv_none() {
        let (signer, dir) = signer("seal");
        let results = AuthenticationResults::new("mx.forwarder.example");
        let sealed = signer
            .seal(MESSAGE, &results, &ArcOutput::default())
            .expect("seal");

        let text = String::from_utf8(sealed.clone()).expect("utf8");
        assert!(text.starts_with("ARC-Seal:"), "{text}");
        assert!(text.contains("ARC-Message-Signature:"), "{text}");
        assert!(text.contains("ARC-Authentication-Results:"), "{text}");
        assert!(text.contains("cv=none"), "{text}");
        assert!(text.contains("i=1"), "{text}");
        assert!(text.contains("d=forwarder.example"), "{text}");
        assert!(text.contains("s=arc"), "{text}");

        // The seal must reproduce the original message byte-for-byte after
        // the three headers.
        assert!(sealed.ends_with(MESSAGE), "original message lost");

        let parsed = AuthenticatedMessage::parse(&sealed).expect("reparse");
        assert_eq!(parsed.as_headers.len(), 1);
        assert_eq!(parsed.ams_headers.len(), 1);
        assert_eq!(parsed.aar_headers.len(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_a_missing_key() {
        let err = ArcSigner::from_config(&ArcSignerConfig {
            domain: "forwarder.example".into(),
            selector: "arc".into(),
            key_path: PathBuf::from("/nonexistent/anymail-arc.key"),
        })
        .expect_err("missing key");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }

    #[test]
    fn rejects_empty_domain() {
        let err = ArcSigner::from_config(&ArcSignerConfig {
            domain: String::new(),
            selector: "arc".into(),
            key_path: PathBuf::from("/tmp/unused"),
        })
        .expect_err("empty domain");
        assert!(matches!(err, SendError::Config(_)), "{err}");
    }
}
