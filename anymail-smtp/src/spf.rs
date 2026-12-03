//! SPF (RFC 7208) evaluation for the envelope sender (FR-R3).
//!
//! viaspf needs a [`Lookup`]; we implement it on top of hickory-resolver so
//! AnyMail shares the system resolver configuration with the rest of the
//! process.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use async_trait::async_trait;
use hickory_resolver::TokioAsyncResolver;
use viaspf::lookup::{Lookup, LookupError, LookupResult, Name};
use viaspf::{evaluate_sender, Config, Sender};

/// Outcome of an SPF check, rendered for `Authentication-Results`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfVerdict {
    /// `pass`, `fail`, `softfail`, `neutral`, `none`, `temperror`, `permerror`.
    pub result: String,
    /// Identity that was checked (MAIL FROM address or HELO domain).
    pub identity: String,
}

impl SpfVerdict {
    /// Verdict used when SPF evaluation is disabled or the identity is
    /// unparseable.
    pub fn unknown(identity: impl Into<String>) -> Self {
        Self {
            result: "unknown".into(),
            identity: identity.into(),
        }
    }

    /// Value for the `spf=` method in `Authentication-Results`.
    pub fn as_str(&self) -> &str {
        &self.result
    }
}

/// SPF evaluator holding a resolver and the viaspf configuration.
pub struct SpfEvaluator {
    lookup: HickoryLookup,
    config: Config,
}

impl SpfEvaluator {
    /// Builds an evaluator using the system resolver configuration.
    pub fn new() -> Result<Self, String> {
        let resolver = TokioAsyncResolver::tokio_from_system_conf()
            .map_err(|e| format!("DNS resolver init for SPF failed: {e}"))?;
        Ok(Self {
            lookup: HickoryLookup {
                resolver: Arc::new(resolver),
            },
            config: Config::default(),
        })
    }

    /// Evaluates SPF for `ip` against the MAIL FROM identity, falling back to
    /// HELO when the reverse-path is null (bounces).
    pub async fn check(&self, ip: IpAddr, mail_from: Option<&str>, helo: &str) -> SpfVerdict {
        let identity = match mail_from {
            Some(from) if !from.is_empty() => from.to_string(),
            _ => helo.to_string(),
        };
        let sender = match Sender::from_address(&identity) {
            Ok(sender) => sender,
            Err(_) => return SpfVerdict::unknown(identity),
        };
        let helo_domain = helo.parse().ok();

        let query = evaluate_sender(
            &self.lookup,
            &self.config,
            ip,
            &sender,
            helo_domain.as_ref(),
        )
        .await;
        SpfVerdict {
            result: verdict_name(&query.spf_result).to_string(),
            identity,
        }
    }
}

fn verdict_name(result: &viaspf::SpfResult) -> &'static str {
    use viaspf::SpfResult;
    match result {
        SpfResult::Pass => "pass",
        SpfResult::Fail(_) => "fail",
        SpfResult::Softfail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::None => "none",
        SpfResult::Temperror => "temperror",
        SpfResult::Permerror => "permerror",
    }
}

/// `Lookup` adapter over hickory-resolver.
struct HickoryLookup {
    resolver: Arc<TokioAsyncResolver>,
}

fn without_root(name: &Name) -> &str {
    name.as_str().trim_end_matches('.')
}

fn map_err(err: hickory_resolver::error::ResolveError) -> LookupError {
    use hickory_resolver::error::ResolveErrorKind;
    match err.kind() {
        ResolveErrorKind::NoRecordsFound { .. } => LookupError::NoRecords,
        _ => LookupError::Dns(Some(Box::new(err))),
    }
}

fn to_name(raw: &str) -> Option<Name> {
    Name::new(raw).ok()
}

#[async_trait]
impl Lookup for HickoryLookup {
    async fn lookup_a(&self, name: &Name) -> LookupResult<Vec<Ipv4Addr>> {
        let lookup = self
            .resolver
            .lookup_ip(without_root(name))
            .await
            .map_err(map_err)?;
        Ok(lookup
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .collect())
    }

    async fn lookup_aaaa(&self, name: &Name) -> LookupResult<Vec<Ipv6Addr>> {
        let lookup = self
            .resolver
            .lookup_ip(without_root(name))
            .await
            .map_err(map_err)?;
        Ok(lookup
            .iter()
            .filter_map(|ip| match ip {
                IpAddr::V6(v6) => Some(v6),
                IpAddr::V4(_) => None,
            })
            .collect())
    }

    async fn lookup_mx(&self, name: &Name) -> LookupResult<Vec<Name>> {
        let lookup = self
            .resolver
            .mx_lookup(without_root(name))
            .await
            .map_err(map_err)?;
        let mut exchanges: Vec<(u16, Name)> = lookup
            .iter()
            .filter_map(|mx| to_name(&mx.exchange().to_utf8()).map(|n| (mx.preference(), n)))
            .collect();
        // viaspf asks for MX names; preference order keeps `mx` matching
        // deterministic in traces.
        exchanges.sort_by_key(|(preference, _)| *preference);
        Ok(exchanges.into_iter().map(|(_, name)| name).collect())
    }

    async fn lookup_txt(&self, name: &Name) -> LookupResult<Vec<String>> {
        let lookup = self
            .resolver
            .txt_lookup(without_root(name))
            .await
            .map_err(map_err)?;
        Ok(lookup
            .iter()
            .map(|txt| {
                // RFC 7208: concatenate the character-strings of one record.
                txt.txt_data()
                    .iter()
                    .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                    .collect::<String>()
            })
            .collect())
    }

    async fn lookup_ptr(&self, ip: IpAddr) -> LookupResult<Vec<Name>> {
        let lookup = self.resolver.reverse_lookup(ip).await.map_err(map_err)?;
        Ok(lookup
            .iter()
            .filter_map(|n| to_name(&n.to_utf8()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viaspf::QueryResult;

    /// Stub resolver: answers TXT with a fixed record, everything else empty.
    struct StubLookup {
        txt: Vec<String>,
        fail: bool,
    }

    #[async_trait]
    impl Lookup for StubLookup {
        async fn lookup_a(&self, _name: &Name) -> LookupResult<Vec<Ipv4Addr>> {
            Ok(Vec::new())
        }
        async fn lookup_aaaa(&self, _name: &Name) -> LookupResult<Vec<Ipv6Addr>> {
            Ok(Vec::new())
        }
        async fn lookup_mx(&self, _name: &Name) -> LookupResult<Vec<Name>> {
            Ok(Vec::new())
        }
        async fn lookup_txt(&self, _name: &Name) -> LookupResult<Vec<String>> {
            if self.fail {
                Err(LookupError::NoRecords)
            } else {
                Ok(self.txt.clone())
            }
        }
        async fn lookup_ptr(&self, _ip: IpAddr) -> LookupResult<Vec<Name>> {
            Ok(Vec::new())
        }
    }

    async fn evaluate(lookup: &StubLookup, ip: &str, from: &str) -> QueryResult {
        let sender = Sender::from_address(from).expect("valid sender");
        evaluate_sender(
            lookup,
            &Config::default(),
            ip.parse().unwrap(),
            &sender,
            None,
        )
        .await
    }

    #[tokio::test]
    async fn authorized_ip_passes() {
        let lookup = StubLookup {
            txt: vec!["v=spf1 ip4:192.0.2.1 -all".into()],
            fail: false,
        };
        let result = evaluate(&lookup, "192.0.2.1", "bob@remote.org").await;
        assert_eq!(verdict_name(&result.spf_result), "pass");
    }

    #[tokio::test]
    async fn other_ip_fails() {
        let lookup = StubLookup {
            txt: vec!["v=spf1 ip4:192.0.2.1 -all".into()],
            fail: false,
        };
        let result = evaluate(&lookup, "198.51.100.7", "bob@remote.org").await;
        assert_eq!(verdict_name(&result.spf_result), "fail");
    }

    #[tokio::test]
    async fn missing_record_is_none() {
        let lookup = StubLookup {
            txt: Vec::new(),
            fail: true,
        };
        let result = evaluate(&lookup, "192.0.2.1", "bob@remote.org").await;
        assert_eq!(verdict_name(&result.spf_result), "none");
    }

    #[test]
    fn unknown_verdict_is_reported_as_unknown() {
        let verdict = SpfVerdict::unknown("bob@remote.org");
        assert_eq!(verdict.as_str(), "unknown");
    }
}
