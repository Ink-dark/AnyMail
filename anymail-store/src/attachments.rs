//! Attachment offload backends (FR-R5: attachments > 2MB go to object
//! storage, the message metadata keeps a reference).

use std::path::{Path, PathBuf};

/// A storage backend for large attachments.
pub trait AttachmentStore: Send + Sync {
    /// Stores `data` under a backend-chosen key derived from `key_hint`;
    /// returns the URI a reader can fetch it from.
    fn put(&self, key_hint: &str, content_type: &str, data: &[u8]) -> crate::StoreResult<String>;

    fn kind(&self) -> &'static str;
}

/// Filesystem-backed attachment store under the maildir root.
pub struct LocalAttachmentStore {
    base: PathBuf,
}

impl LocalAttachmentStore {
    pub fn new(base: impl Into<PathBuf>) -> Self {
        Self { base: base.into() }
    }
}

impl AttachmentStore for LocalAttachmentStore {
    fn put(&self, key_hint: &str, _content_type: &str, data: &[u8]) -> crate::StoreResult<String> {
        // Two-level fanout to avoid giant directories.
        let digest = sha1_hex(key_hint.as_bytes());
        let key = format!("{}/{}", &digest[..2], digest);
        let path = self.base.join(&key);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, data)?;
        Ok(format!("file://{path}"))
    }

    fn kind(&self) -> &'static str {
        "local"
    }
}

/// Aliyun OSS-backed attachment store (PutObject with OSS v1 signature).
pub struct OssAttachmentStore {
    bucket: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
    client: reqwest::blocking::Client,
}

impl OssAttachmentStore {
    /// Credentials follow the Alibaba Cloud SDK convention from the
    /// environment; missing keys fail at `put` time with a clear message.
    pub fn new(bucket: &str, region: &str, endpoint: Option<&str>) -> Self {
        Self {
            bucket: bucket.to_owned(),
            endpoint: endpoint
                .map(str::to_owned)
                .unwrap_or_else(|| format!("https://{bucket}.{region}.aliyuncs.com")),
            access_key_id: std::env::var("ALIBABA_CLOUD_ACCESS_KEY_ID")
                .or_else(|_| std::env::var("ALIYUN_ACCESS_KEY_ID"))
                .unwrap_or_default(),
            access_key_secret: std::env::var("ALIBABA_CLOUD_ACCESS_KEY_SECRET")
                .or_else(|_| std::env::var("ALIYUN_ACCESS_KEY_SECRET"))
                .unwrap_or_default(),
            client: reqwest::blocking::Client::new(),
        }
    }
}

impl AttachmentStore for OssAttachmentStore {
    fn put(&self, key_hint: &str, content_type: &str, data: &[u8]) -> crate::StoreResult<String> {
        if self.access_key_id.is_empty() || self.access_key_secret.is_empty() {
            return Err(crate::StoreError::Other(
                "OSS credentials missing: set ALIBABA_CLOUD_ACCESS_KEY_ID(+_SECRET)".into(),
            ));
        }
        let digest = sha1_hex(key_hint.as_bytes());
        let key = format!("attachments/{}/{}", &digest[..2], digest);

        // OSS signature v1: VERB\nContent-MD5\nContent-Type\nDate\n/{bucket}/{key}
        let date = chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let resource = format!("/{}/{}", self.bucket, key);
        let string_to_sign = format!("PUT\n\n{}\n{}\n{}", content_type, date, resource);
        let sig = hmac_sha1_base64(self.access_key_secret.as_bytes(), string_to_sign.as_bytes());

        let url = format!("{}{}", self.endpoint, resource);
        let resp = self
            .client
            .put(&url)
            .header("Date", &date)
            .header("Content-Type", content_type)
            .header(
                "Authorization",
                format!("OSS {}:{}", self.access_key_id, sig),
            )
            .body(data.to_vec())
            .send()
            .map_err(|e| crate::StoreError::Other(format!("OSS request failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().unwrap_or_default();
            return Err(crate::StoreError::Other(format!(
                "OSS put {key} failed: HTTP {status}: {}",
                truncate(&body, 300)
            )));
        }
        Ok(url)
    }

    fn kind(&self) -> &'static str {
        "oss"
    }
}

// ---- small crypto helpers (shared with tests) ----

fn hmac_sha1_base64(key: &[u8], data: &[u8]) -> String {
    use base64::Engine as _;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

fn sha1_hex(data: &[u8]) -> String {
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(data);
    let out = hasher.finalize();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Extracts attachment references from a raw RFC 5322 message, offloading
/// attachments larger than `threshold` to `store`.
///
/// The raw message is stored verbatim in the Maildir; this function only
/// produces the metadata references (FR-R5: "邮件内保留引用").
pub fn collect_attachment_refs(
    raw: &[u8],
    threshold: u64,
    message_id: &str,
    store: Option<&dyn AttachmentStore>,
) -> crate::StoreResult<Vec<crate::AttachmentRef>> {
    use mail_parser::{MessageParser, MimeHeaders};

    let mut refs = Vec::new();
    let parsed = MessageParser::default().parse(raw);
    let Some(parsed) = parsed else {
        return Ok(refs);
    };

    if let Some(attachments) = parsed.attachments() {
        for a in attachments.iter() {
            let size = a.contents().len() as u64;
            let filename = a
                .attachment_name()
                .unwrap_or("unnamed")
                .to_string();
            let content_type = a
                .content_type()
                .map(|ct| ct.ctype().to_string())
                .unwrap_or_else(|| "application/octet-stream".to_string());

            if size > threshold {
                if let Some(store) = store {
                    let uri = store.put(
                        &format!("{message_id}/{filename}"),
                        &content_type,
                        a.contents(),
                    )?;
                    refs.push(crate::AttachmentRef { filename, content_type, size, uri });
                    continue;
                }
            }
            refs.push(crate::AttachmentRef {
                filename,
                content_type,
                size,
                uri: String::new(), // inline in the Maildir message
            });
        }
    }
    Ok(refs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AttachmentRef;

    const MIME_WITH_BIG_ATTACHMENT: &str = "From: a@b.c\r\nSubject: t\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nbody\r\n--XX\r\nContent-Type: application/octet-stream; name=\"blob.bin\"\r\nContent-Disposition: attachment; filename=\"blob.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQg\r\n--XX--\r\n";

    struct FailingStore;
    impl AttachmentStore for FailingStore {
        fn put(&self, key_hint: &str, _ct: &str, _d: &[u8]) -> crate::StoreResult<String> {
            Ok(format!("fake://{key_hint}"))
        }
        fn kind(&self) -> &'static str {
            "fake"
        }
    }

    #[test]
    fn small_attachments_stay_inline() {
        let refs = collect_attachment_refs(MIME_WITH_BIG_ATTACHMENT.as_bytes(), 1_000_000, "<m>", None)
            .expect("refs");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].filename, "blob.bin");
        assert!(refs[0].uri.is_empty());
    }

    #[test]
    fn large_attachments_offloaded() {
        let refs = collect_attachment_refs(MIME_WITH_BIG_ATTACHMENT.as_bytes(), 10, "<m1>", Some(&FailingStore))
            .expect("refs");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].uri, "fake://<m1>/blob.bin");
    }

    #[test]
    fn local_store_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("anymail-att-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("tmp");
        let store = LocalAttachmentStore::new(&tmp);
        let uri = store.put("k1", "text/plain", b"data").expect("put");
        assert!(uri.starts_with("file://"));
        let path = uri.trim_start_matches("file://");
        assert_eq!(std::fs::read(Path::new(path)).expect("read"), b"data");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn oss_signature_shape_is_stable() {
        // Sanity check on the OSS v1 signature helper.
        let sig = hmac_sha1_base64(b"secret&", b"PUT\n\ntext/plain\nnow\n/bucket/key");
        assert_eq!(sig.len(), 28);
    }

    #[test]
    fn attachment_ref_serializes() {
        let r = AttachmentRef {
            filename: "x".into(),
            content_type: "text/plain".into(),
            size: 1,
            uri: "".into(),
        };
        assert_eq!(serde_json::to_string(&r).expect("ser").len() > 10, true);
    }
}
