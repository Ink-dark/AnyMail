//! t9 integration coverage: multi-domain DKIM selection, DMARC report
//! rendering, MTA-STS policy matching and ARC sealing through the public
//! `anymail-send` API.

#![cfg(feature = "backend-direct")]

use std::path::{Path, PathBuf};

use anymail_send::{
    AggregateRecord, ArcSigner, ArcSignerConfig, DirectConfig, DkimAuth, DkimKeyRing,
    DkimSignerConfig, DmarcAggregate, MtaStsPolicy, PolicyMode, SpfAuth,
};
use mail_auth::report::{ActionDisposition, DkimResult, DmarcResult, SPFDomainScope, SpfResult};
use mail_auth::{ArcOutput, AuthenticatedMessage, AuthenticationResults};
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

fn key(tag: &str) -> KeyFile {
    let private = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("keygen");
    let pem = private
        .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
        .expect("pem");
    let dir = std::env::temp_dir().join(format!(
        "anymail-t9-{}-{tag}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let path = dir.join("key.pem");
    std::fs::write(&path, pem.as_bytes()).expect("write");
    KeyFile { dir, path }
}

fn signer(domain: &str, selector: &str, key: &Path) -> DkimSignerConfig {
    DkimSignerConfig {
        domain: domain.into(),
        selector: selector.into(),
        key_path: key.to_path_buf(),
    }
}

#[test]
fn dkim_ring_selects_by_domain_and_rotates_selectors() {
    let a = key("a");
    let b = key("b");
    let c = key("c");
    let ring = DkimKeyRing::from_signers(&[
        signer("example.com", "old", &a.path),
        signer("example.com", "new", &b.path),
        signer("other.test", "one", &c.path),
    ])
    .expect("ring");

    let selectors: Vec<&str> = (0..4)
        .map(|_| ring.select("alice@example.com").expect("key").selector())
        .collect();
    assert_eq!(selectors[0], selectors[2]);
    assert_eq!(selectors[1], selectors[3]);
    assert_ne!(selectors[0], selectors[1]);

    assert_eq!(
        ring.select("bob@other.test")
            .expect("key")
            .signing_domain("bob@other.test"),
        "other.test"
    );
    // Unknown domains are not signed by domain-specific keys.
    assert!(ring.select("eve@unconfigured.test").is_none());
}

#[test]
fn duplicate_selectors_are_rejected_at_startup() {
    let k = key("dup");
    let err = DkimKeyRing::from_signers(&[
        signer("example.com", "same", &k.path),
        signer("Example.COM", "same", &k.path),
    ])
    .expect_err("duplicate");
    assert!(err.to_string().contains("duplicate"), "{err}");
}

#[test]
fn dmarc_aggregate_renders_rfc7489_xml() {
    let mut aggregate = DmarcAggregate::new("example.com", "AnyMail", "dmarc@example.com")
        .with_window(1_700_000_000, 1_700_086_400);
    for count in [1, 2] {
        aggregate.add(AggregateRecord {
            source_ip: "203.0.113.9".parse().expect("ip"),
            count,
            disposition: ActionDisposition::Pass,
            dkim_result: DmarcResult::Pass,
            spf_result: DmarcResult::Pass,
            envelope_from: "bounce@example.com".into(),
            header_from: "example.com".into(),
            envelope_to: None,
            dkim_auth: vec![DkimAuth {
                domain: "example.com".into(),
                selector: "default".into(),
                result: DkimResult::Pass,
            }],
            spf_auth: vec![SpfAuth {
                domain: "example.com".into(),
                scope: SPFDomainScope::MailFrom,
                result: SpfResult::Pass,
            }],
        });
    }

    let xml = aggregate.to_xml();
    assert!(xml.contains("<feedback>"));
    assert!(xml.contains("<report_id>"));
    assert!(xml.contains("<count>3</count>"), "{xml}");
    assert!(xml.contains("<source_ip>203.0.113.9</source_ip>"));
    assert!(xml.contains("<dkim>pass</dkim>"));

    let gz = aggregate.to_gzip().expect("gzip");
    assert!(gz.starts_with(&[0x1f, 0x8b]));
}

#[test]
fn mta_sts_policy_gates_enforce_only() {
    let enforce = MtaStsPolicy::parse(
        "version: STSv1\nmode: enforce\nmx: mx.example.com\nmx: *.example.net\nmax_age: 3600\n",
    )
    .expect("policy");
    assert_eq!(enforce.mode, PolicyMode::Enforce);
    assert!(enforce.requires_tls("mx.example.com"));
    assert!(enforce.requires_tls("mail.example.net"));
    assert!(!enforce.requires_tls("mx.elsewhere.test"));

    let testing =
        MtaStsPolicy::parse("version: STSv1\nmode: testing\nmx: mx.example.com\n").expect("policy");
    assert!(!testing.requires_tls("mx.example.com"));
}

#[test]
fn arc_seal_can_be_parsed_back() {
    let k = key("arc");
    let signer = ArcSigner::from_config(&ArcSignerConfig {
        domain: "forwarder.example".into(),
        selector: "arc".into(),
        key_path: k.path.clone(),
    })
    .expect("arc signer");

    let raw = b"From: Alice <alice@example.com>\r\n\
To: bob@example.net\r\n\
Subject: fwd\r\n\
Date: Sat, 6 Dec 2026 10:00:00 +0000\r\n\
Message-ID: <id@example.com>\r\n\
\r\n\
body\r\n";
    let results = AuthenticationResults::new("mx.forwarder.example");
    let sealed = signer
        .seal(raw, &results, &ArcOutput::default())
        .expect("seal");

    let text = String::from_utf8_lossy(&sealed);
    assert!(text.starts_with("ARC-Seal:"));
    assert!(text.contains("cv=none"));
    assert!(sealed.ends_with(raw));

    let parsed = AuthenticatedMessage::parse(&sealed).expect("reparse");
    assert_eq!(parsed.as_headers.len(), 1);
    assert_eq!(parsed.ams_headers.len(), 1);
    assert_eq!(parsed.aar_headers.len(), 1);
}

#[test]
fn sender_rejects_invalid_dkim_configuration() {
    let k = key("sender");
    let err = match anymail_send::Sender::from_config(DirectConfig {
        dkim_selector: None,
        dkim_key_path: None,
        dkim_signers: vec![
            signer("example.com", "same", &k.path),
            signer("example.com", "same", &k.path),
        ],
        mta_sts_probe: false,
        dane_probe: false,
        ..Default::default()
    }) {
        Ok(_) => panic!("duplicate selectors must fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("duplicate"), "{err}");
}
