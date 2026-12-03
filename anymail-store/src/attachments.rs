//! Attachment offload (FR-R5): messages larger than the configured threshold
//! have their attachments written to a backing store (local disk or Aliyun
//! OSS) and referenced from the metadata DB.

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use hmac::{Hmac, Mac};
use mail_parser::{MessageParser, MimeHeaders};
use sha1::Sha1;

use crate::{AttachmentRef, StoreError, StoreResult};

type HmacSha1 = Hmac<Sha1>;

/// An attachment extracted from a raw message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAttachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

/// Backing store for attachment bodies.
pub trait AttachmentStore: Send + Sync {
    /// Persists one attachment and returns its reference.
    fn put(&self, filename: &str, content_type: &str, data: &[u8]) -> StoreResult<AttachmentRef>;

    /// Reads an attachment back by reference.
    fn get(&self, reference: &AttachmentRef) -> StoreResult<Vec<u8>>;

    /// Human-readable backend name (`local`, `oss`) for logs/metrics.
    fn describe(&self) -> &'static str;
}

/// Extracts every MIME attachment from a raw RFC 5322 message.
pub fn extract_attachments(raw: &[u8]) -> Vec<ParsedAttachment> {
    let Some(message) = MessageParser::default().parse(raw) else {
        return Vec::new();
    };
    message
        .attachments()
        .enumerate()
        .map(|(index, part)| {
            let content_type = part
                .content_type()
                .map(|ct| format!("{}/{}", ct.ctype(), ct.subtype().unwrap_or("octet-stream")))
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let filename = part
                .attachment_name()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("attachment-{index}"));
            ParsedAttachment {
                filename,
                content_type,
                data: part.contents().to_vec(),
            }
        })
        .collect()
}

/// Offloads attachments when `raw` exceeds `threshold` bytes, returning the
/// references to record in the message metadata. Small messages are left
/// fully inline and return an empty vector.
pub fn offload_attachments(
    raw: &[u8],
    threshold: u64,
    store: &dyn AttachmentStore,
) -> StoreResult<Vec<AttachmentRef>> {
    if raw.len() as u64 <= threshold {
        return Ok(Vec::new());
    }
    let mut refs = Vec::new();
    for attachment in extract_attachments(raw) {
        let reference = store.put(
            &attachment.filename,
            &attachment.content_type,
            &attachment.data,
        )?;
        refs.push(reference);
    }
    Ok(refs)
}

/// Filesystem-backed attachment store (default for single-node deployments).
pub struct LocalAttachmentStore {
    root: PathBuf,
    counter: AtomicU64,
}

impl LocalAttachmentStore {
    /// Creates a store rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            counter: AtomicU64::new(0),
        }
    }

    /// Root directory.
    pub fn root(&self) -> &std::path::Path {
        &self.root
    }
}

impl AttachmentStore for LocalAttachmentStore {
    fn put(&self, filename: &str, content_type: &str, data: &[u8]) -> StoreResult<AttachmentRef> {
        std::fs::create_dir_all(&self.root)?;
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let stamp = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let safe_name = sanitize_filename(filename);
        let uri = self.root.join(format!("{stamp}-{seq}-{safe_name}"));
        let mut file = std::fs::File::create(&uri)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(AttachmentRef {
            filename: filename.to_string(),
            content_type: content_type.to_string(),
            size: data.len() as u64,
            uri: uri.to_string_lossy().into_owned(),
        })
    }

    fn get(&self, reference: &AttachmentRef) -> StoreResult<Vec<u8>> {
        Ok(std::fs::read(&reference.uri)?)
    }

    fn describe(&self) -> &'static str {
        "local"
    }
}

/// Aliyun OSS-backed attachment store.
///
/// Credentials come from the environment (never from `anymail.toml`):
/// `ALIBABA_CLOUD_ACCESS_KEY_ID` and `ALIBABA_CLOUD_ACCESS_KEY_SECRET`.
/// Uses OSS signature V1 (HMAC-SHA1 over the canonical request).
pub struct OssAttachmentStore {
    bucket: String,
    region: String,
    endpoint: String,
    access_key_id: String,
    access_key_secret: String,
    client: reqwest::blocking::Client,
    counter: AtomicU64,
}

impl OssAttachmentStore {
    /// Builds a store from environment credentials.
    pub fn from_env(bucket: &str, region: &str, endpoint: Option<&str>) -> StoreResult<Self> {
        let access_key_id = std::env::var("ALIBABA_CLOUD_ACCESS_KEY_ID")
            .map_err(|_| StoreError::Attachment("ALIBABA_CLOUD_ACCESS_KEY_ID is not set".into()))?;
        let access_key_secret = std::env::var("ALIBABA_CLOUD_ACCESS_KEY_SECRET").map_err(|_| {
            StoreError::Attachment("ALIBABA_CLOUD_ACCESS_KEY_SECRET is not set".into())
        })?;
        Ok(Self::new(
            bucket,
            region,
            endpoint,
            access_key_id,
            access_key_secret,
        ))
    }

    /// Builds a store with explicit credentials (tests, secret managers).
    pub fn new(
        bucket: &str,
        region: &str,
        endpoint: Option<&str>,
        access_key_id: String,
        access_key_secret: String,
    ) -> Self {
        let endpoint = endpoint
            .map(str::to_owned)
            .unwrap_or_else(|| format!("https://{bucket}.{region}.aliyuncs.com"));
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap_or_default();
        Self {
            bucket: bucket.to_string(),
            region: region.to_string(),
            endpoint,
            access_key_id,
            access_key_secret,
            client,
            counter: AtomicU64::new(0),
        }
    }

    /// Region this store targets.
    pub fn region(&self) -> &str {
        &self.region
    }

    /// Object key for a new attachment.
    fn object_key(&self, filename: &str) -> String {
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let date = chrono::Utc::now().format("%Y/%m/%d");
        format!(
            "attachments/{date}/{}-{seq}-{}",
            std::process::id(),
            sanitize_filename(filename)
        )
    }

    /// Canonical string for OSS signature V1.
    fn string_to_sign(
        method: &str,
        content_type: &str,
        date: &str,
        key: &str,
        bucket: &str,
    ) -> String {
        // VERB \n Content-MD5 \n Content-Type \n Date \n CanonicalizedOSSHeaders
        //      \n CanonicalizedResource
        format!("{method}\n\n{content_type}\n{date}\n/{bucket}/{key}")
    }

    /// `Authorization` header value for a request.
    fn authorization(&self, method: &str, content_type: &str, date: &str, key: &str) -> String {
        let to_sign = Self::string_to_sign(method, content_type, date, key, &self.bucket);
        let mut mac = HmacSha1::new_from_slice(self.access_key_secret.as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(to_sign.as_bytes());
        let signature =
            base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes());
        format!("OSS {}:{signature}", self.access_key_id)
    }

    fn object_url(&self, key: &str) -> String {
        format!("{}/{}", self.endpoint.trim_end_matches('/'), key)
    }
}

impl AttachmentStore for OssAttachmentStore {
    fn put(&self, filename: &str, content_type: &str, data: &[u8]) -> StoreResult<AttachmentRef> {
        let key = self.object_key(filename);
        let date = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let authorization = self.authorization("PUT", content_type, &date, &key);
        let url = self.object_url(&key);

        let response = self
            .client
            .put(&url)
            .header("Date", &date)
            .header("Content-Type", content_type)
            .header("Authorization", authorization)
            .body(data.to_vec())
            .send()
            .map_err(|e| StoreError::Attachment(format!("OSS PUT {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(StoreError::Attachment(format!(
                "OSS PUT {url} returned {}",
                response.status()
            )));
        }

        Ok(AttachmentRef {
            filename: filename.to_string(),
            content_type: content_type.to_string(),
            size: data.len() as u64,
            uri: format!("oss://{}/{}", self.bucket, key),
        })
    }

    fn get(&self, reference: &AttachmentRef) -> StoreResult<Vec<u8>> {
        let key = reference
            .uri
            .strip_prefix(&format!("oss://{}/", self.bucket))
            .ok_or_else(|| {
                StoreError::Attachment(format!(
                    "reference {} does not belong to bucket {}",
                    reference.uri, self.bucket
                ))
            })?;
        let date = chrono::Utc::now()
            .format("%a, %d %b %Y %H:%M:%S GMT")
            .to_string();
        let authorization = self.authorization("GET", "", &date, key);
        let url = self.object_url(key);
        let response = self
            .client
            .get(&url)
            .header("Date", &date)
            .header("Authorization", authorization)
            .send()
            .map_err(|e| StoreError::Attachment(format!("OSS GET {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(StoreError::Attachment(format!(
                "OSS GET {url} returned {}",
                response.status()
            )));
        }
        response
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| StoreError::Attachment(format!("OSS GET body: {e}")))
    }

    fn describe(&self) -> &'static str {
        "oss"
    }
}

/// Replaces path separators, dot runs and control characters so an
/// attachment name can be used as an object key / file name without ever
/// forming `.` or `..` path components.
fn sanitize_filename(filename: &str) -> String {
    let mut cleaned = String::with_capacity(filename.len());
    let mut previous_was_dot = false;
    for c in filename.chars() {
        match c {
            c if c.is_ascii_alphanumeric() || c == '-' || c == '_' => {
                cleaned.push(c);
                previous_was_dot = false;
            }
            '.' => {
                // Collapse `.` runs and leading dots: ".." never survives.
                if previous_was_dot || cleaned.is_empty() {
                    cleaned.push('_');
                    previous_was_dot = false;
                } else {
                    cleaned.push('.');
                    previous_was_dot = true;
                }
            }
            _ => {
                cleaned.push('_');
                previous_was_dot = false;
            }
        }
    }
    let trimmed = cleaned.trim_matches('.');
    let trimmed = if trimmed.is_empty() {
        "attachment"
    } else {
        trimmed
    };
    trimmed.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MULTIPART: &str = concat!(
        "From: bob@remote.org\r\n",
        "To: alice@example.com\r\n",
        "Subject: files\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND\"\r\n",
        "\r\n",
        "--BOUND\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
        "see attachment\r\n",
        "--BOUND\r\n",
        "Content-Type: text/plain; name=\"notes.txt\"\r\n",
        "Content-Disposition: attachment; filename=\"notes.txt\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "aGVsbG8gYXR0YWNobWVudA==\r\n",
        "--BOUND--\r\n",
    );

    #[test]
    fn extracts_mime_attachments() {
        let attachments = extract_attachments(MULTIPART.as_bytes());
        assert_eq!(attachments.len(), 1, "{attachments:?}");
        assert_eq!(attachments[0].filename, "notes.txt");
        assert_eq!(attachments[0].content_type, "text/plain");
        assert_eq!(attachments[0].data, b"hello attachment");
    }

    #[test]
    fn local_store_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalAttachmentStore::new(dir.path());
        let reference = store
            .put("../../evil name.txt", "text/plain", b"hello")
            .unwrap();
        assert_eq!(reference.size, 5);
        assert!(reference.uri.contains("evil_name.txt"));
        assert!(!reference.uri.contains(".."));
        assert_eq!(store.get(&reference).unwrap(), b"hello");
        assert_eq!(store.describe(), "local");
    }

    #[test]
    fn small_messages_are_not_offloaded() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalAttachmentStore::new(dir.path());
        let refs = offload_attachments(MULTIPART.as_bytes(), 1 << 20, &store).unwrap();
        assert!(refs.is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path())
                .map(|d| d.count())
                .unwrap_or(0),
            0
        );
    }

    #[test]
    fn large_messages_offload_attachments() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalAttachmentStore::new(dir.path());
        let refs = offload_attachments(MULTIPART.as_bytes(), 16, &store).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].filename, "notes.txt");
        assert_eq!(store.get(&refs[0]).unwrap(), b"hello attachment");
    }

    #[test]
    fn oss_signature_is_stable_and_secret_dependent() {
        let date = "Wed, 03 Dec 2025 00:00:00 GMT";
        let canonical = OssAttachmentStore::string_to_sign(
            "PUT",
            "text/plain",
            date,
            "attachments/a.txt",
            "bucket",
        );
        assert_eq!(
            canonical,
            "PUT\n\ntext/plain\nWed, 03 Dec 2025 00:00:00 GMT\n/bucket/attachments/a.txt"
        );

        let store =
            OssAttachmentStore::new("bucket", "cn-hangzhou", None, "id".into(), "secret".into());
        let auth1 = store.authorization("PUT", "text/plain", date, "attachments/a.txt");
        let auth2 = store.authorization("PUT", "text/plain", date, "attachments/a.txt");
        assert_eq!(auth1, auth2);
        assert!(auth1.starts_with("OSS id:"));

        // Signature payload is 20 bytes → 28 base64 chars.
        let sig = auth1.rsplit(':').next().unwrap();
        assert_eq!(sig.len(), 28);

        let other =
            OssAttachmentStore::new("bucket", "cn-hangzhou", None, "id".into(), "other".into());
        assert_ne!(
            auth1,
            other.authorization("PUT", "text/plain", date, "attachments/a.txt")
        );
    }

    #[test]
    fn oss_rejects_foreign_bucket_reference() {
        let store =
            OssAttachmentStore::new("bucket", "cn-hangzhou", None, "id".into(), "secret".into());
        let reference = AttachmentRef {
            filename: "a".into(),
            content_type: "text/plain".into(),
            size: 1,
            uri: "oss://other-bucket/key".into(),
        };
        assert!(store.get(&reference).is_err());
    }

    #[test]
    fn oss_default_endpoint_uses_bucket_and_region() {
        let store =
            OssAttachmentStore::new("bkt", "cn-shanghai", None, "id".into(), "secret".into());
        assert_eq!(
            store.object_url("k"),
            "https://bkt.cn-shanghai.aliyuncs.com/k"
        );
        assert_eq!(store.region(), "cn-shanghai");
    }
}
