//! Outbound TLS policy probing: MTA-STS (RFC 8461) and DANE (RFC 7672).
//!
//! [`TlsPolicyProbe`] answers one question per (recipient domain, MX):
//! *must* this hop be encrypted even when `[send.direct].require_tls` is
//! false? Probes are advisory on failure: a DNS/HTTP error never downgrades
//! an already-required TLS setting, it only fails to raise it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hickory_resolver::TokioAsyncResolver;
use mail_auth::common::parse::TxtRecordParser;
use mail_auth::mta_sts::MtaSts;

/// MTA-STS policy mode from the `mode:` field of the HTTPS policy file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyMode {
    Enforce,
    Testing,
    None,
}

/// Parsed `/.well-known/mta-sts.txt` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtaStsPolicy {
    pub mode: PolicyMode,
    /// `max_age` in seconds (0 is legal but discouraged by the RFC).
    pub max_age: u64,
    /// MX patterns, lower-cased. `*.example.com` matches one label only.
    pub mx: Vec<String>,
}

impl MtaStsPolicy {
    /// Parses the policy body. Unknown keys are ignored as RFC 8461 allows.
    pub fn parse(body: &str) -> Result<Self, String> {
        let mut version = false;
        let mut mode = None;
        let mut max_age = 0;
        let mut mx = Vec::new();

        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| format!("malformed policy line {line:?}"))?;
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "version" => {
                    if value != "STSv1" {
                        return Err(format!("unsupported MTA-STS version {value:?}"));
                    }
                    version = true;
                }
                "mode" => {
                    mode = Some(match value.to_ascii_lowercase().as_str() {
                        "enforce" => PolicyMode::Enforce,
                        "testing" => PolicyMode::Testing,
                        "none" => PolicyMode::None,
                        other => return Err(format!("unknown MTA-STS mode {other:?}")),
                    });
                }
                "max_age" => {
                    max_age = value
                        .parse()
                        .map_err(|_| format!("invalid max_age {value:?}"))?;
                }
                "mx" => mx.push(value.trim_end_matches('.').to_ascii_lowercase()),
                _ => {}
            }
        }

        if !version {
            return Err("policy is missing version: STSv1".into());
        }
        let mode = mode.ok_or_else(|| "policy is missing mode".to_string())?;
        if mx.is_empty() {
            return Err("policy is missing at least one mx pattern".into());
        }
        Ok(Self { mode, max_age, mx })
    }

    /// Whether the MX host matches one of the policy's patterns.
    pub fn matches_mx(&self, mx: &str) -> bool {
        let host = mx.trim_end_matches('.').to_ascii_lowercase();
        self.mx
            .iter()
            .any(|pattern| pattern_matches(pattern, &host))
    }

    /// Whether the policy requires authenticated TLS for this MX.
    pub fn requires_tls(&self, mx: &str) -> bool {
        self.mode == PolicyMode::Enforce && self.matches_mx(mx)
    }
}

/// RFC 8461 §4.1: `*.example.com` matches `mail.example.com` but neither
/// `example.com` nor `a.b.example.com`.
fn pattern_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(suffix) = pattern.strip_prefix("*.") {
        let Some(prefix) = host.strip_suffix(suffix).and_then(|p| p.strip_suffix('.')) else {
            return false;
        };
        !prefix.is_empty() && !prefix.contains('.')
    } else {
        pattern == host
    }
}

/// Result of probing one delivery hop.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TlsRequirement {
    /// The hop must use STARTTLS even if opportunistic TLS is configured.
    pub require_tls: bool,
    /// Human-readable policy source, for logs.
    pub reason: Option<String>,
}

impl TlsRequirement {
    fn none() -> Self {
        Self::default()
    }
}

/// How long a probe result is reused for a given (domain, MX) pair.
const CACHE_TTL: Duration = Duration::from_secs(600);
/// Upper bound on the HTTPS policy body we are willing to read.
const MAX_POLICY_BYTES: usize = 64 * 1024;

/// Probes MTA-STS and DANE for outbound MX hops.
pub struct TlsPolicyProbe {
    resolver: TokioAsyncResolver,
    mta_sts: bool,
    dane: bool,
    cache: Mutex<HashMap<String, (Instant, TlsRequirement)>>,
}

impl TlsPolicyProbe {
    pub fn new(resolver: TokioAsyncResolver, mta_sts: bool, dane: bool) -> Self {
        Self {
            resolver,
            mta_sts,
            dane,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the TLS requirement for delivering `domain` mail via `mx`.
    pub async fn assess(&self, domain: &str, mx: &str) -> TlsRequirement {
        let key = format!("{domain}\n{mx}");
        {
            let cache = self.cache.lock().expect("TLS policy cache poisoned");
            if let Some((at, requirement)) = cache.get(&key) {
                if at.elapsed() < CACHE_TTL {
                    return requirement.clone();
                }
            }
        }

        let requirement = self.probe(domain, mx).await;
        self.cache
            .lock()
            .expect("TLS policy cache poisoned")
            .insert(key, (Instant::now(), requirement.clone()));
        requirement
    }

    async fn probe(&self, domain: &str, mx: &str) -> TlsRequirement {
        let mut reasons = Vec::new();

        if self.dane && self.has_tlsa(mx).await {
            reasons.push(format!("DANE TLSA at _25._tcp.{mx}"));
        }

        if self.mta_sts && self.mta_sts_advertised(domain).await {
            match self.fetch_policy(domain).await {
                Ok(policy) if policy.requires_tls(mx) => {
                    reasons.push(format!("MTA-STS enforce (max_age={})", policy.max_age));
                }
                Ok(_) => {}
                Err(error) => {
                    // A transient fetch failure must not break delivery, but
                    // it is worth surfacing because the domain opted in.
                    tracing::warn!(domain, error, "MTA-STS policy fetch failed");
                }
            }
        }

        if reasons.is_empty() {
            TlsRequirement::none()
        } else {
            TlsRequirement {
                require_tls: true,
                reason: Some(reasons.join("; ")),
            }
        }
    }

    /// `_mta-sts.<domain>` TXT whose value parses as `v=STSv1`.
    async fn mta_sts_advertised(&self, domain: &str) -> bool {
        let name = format!("_mta-sts.{domain}.");
        let Ok(lookup) = self.resolver.txt_lookup(name).await else {
            return false;
        };
        lookup.iter().any(|txt| {
            let mut record = Vec::new();
            for chunk in txt.txt_data() {
                record.extend_from_slice(chunk);
            }
            MtaSts::parse(&record).is_ok()
        })
    }

    /// Fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
    async fn fetch_policy(&self, domain: &str) -> Result<MtaStsPolicy, String> {
        // The domain comes from the recipient address; keep it to a plain
        // DNS name so it cannot inject a different URL path or host.
        if !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            return Err(format!("refusing to fetch policy for {domain:?}"));
        }
        let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| e.to_string())?;
        let response = client.get(url).send().await.map_err(|e| e.to_string())?;
        let response = response.error_for_status().map_err(|e| e.to_string())?;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_POLICY_BYTES as u64)
        {
            return Err("MTA-STS policy exceeds size limit".into());
        }
        let body = response.text().await.map_err(|e| e.to_string())?;
        if body.len() > MAX_POLICY_BYTES {
            return Err("MTA-STS policy exceeds size limit".into());
        }
        MtaStsPolicy::parse(&body)
    }

    /// Presence of any TLSA record at `_25._tcp.<mx>` means the MX publishes
    /// DANE. Full certificate matching requires access to the TLS peer
    /// certificate, which the SMTP client does not expose; requiring
    /// authenticated TLS here is the safe subset.
    async fn has_tlsa(&self, mx: &str) -> bool {
        let name = format!("_25._tcp.{}.", mx.trim_end_matches('.'));
        match self.resolver.tlsa_lookup(name).await {
            Ok(lookup) => lookup.iter().next().is_some(),
            Err(error) => {
                tracing::debug!(mx, error = %error, "TLSA lookup failed");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENFORCE_POLICY: &str = "\
version: STSv1
mode: enforce
mx: mail.example.com
mx: *.example.net
max_age: 86400
";

    #[test]
    fn parses_enforce_policy() {
        let policy = MtaStsPolicy::parse(ENFORCE_POLICY).expect("policy");
        assert_eq!(policy.mode, PolicyMode::Enforce);
        assert_eq!(policy.max_age, 86400);
        assert_eq!(policy.mx, vec!["mail.example.com", "*.example.net"]);
        assert!(policy.requires_tls("mail.example.com"));
        assert!(policy.requires_tls("mx1.example.net"));
    }

    #[test]
    fn testing_mode_does_not_require_tls() {
        let policy =
            MtaStsPolicy::parse("version: STSv1\nmode: testing\nmx: mx.example.com\n").expect("p");
        assert_eq!(policy.mode, PolicyMode::Testing);
        assert!(!policy.requires_tls("mx.example.com"));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        assert!(pattern_matches("*.example.net", "mx1.example.net"));
        assert!(!pattern_matches("*.example.net", "example.net"));
        assert!(!pattern_matches("*.example.net", "a.b.example.net"));
        assert!(!pattern_matches("*.example.net", "evil-example.net"));
        assert!(pattern_matches("mx.example.com", "MX.EXAMPLE.COM"));
    }

    #[test]
    fn policy_for_another_mx_is_not_enforced() {
        let policy = MtaStsPolicy::parse(ENFORCE_POLICY).expect("policy");
        assert!(!policy.requires_tls("mx.other.test"));
    }

    #[test]
    fn rejects_malformed_policies() {
        assert!(MtaStsPolicy::parse("mode: enforce\nmx: mx.example.com\n").is_err());
        assert!(MtaStsPolicy::parse("version: STSv2\nmode: enforce\nmx: mx\n").is_err());
        assert!(MtaStsPolicy::parse("version: STSv1\nmx: mx.example.com\n").is_err());
        assert!(MtaStsPolicy::parse("version: STSv1\nmode: bogus\nmx: mx\n").is_err());
        assert!(MtaStsPolicy::parse("version: STSv1\nmode: enforce\n").is_err());
    }

    #[test]
    fn trailing_dots_and_case_are_normalized() {
        let policy =
            MtaStsPolicy::parse("version: STSv1\nmode: enforce\nmx: MX.Example.COM.\n").expect("p");
        assert!(policy.requires_tls("mx.example.com."));
    }
}
