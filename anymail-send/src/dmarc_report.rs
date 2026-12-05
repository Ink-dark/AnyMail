//! DMARC aggregate (`rua`) report generation (RFC 7489 §7.2).
//!
//! The receiving path feeds one [`AggregateRecord`] per authenticated
//! message; [`DmarcAggregate`] folds identical rows together, then renders
//! the RFC 7489 Appendix C XML (optionally gzip-compressed, which is what
//! `rua=mailto:` recipients expect as an attachment).
//!
//! Report generation is transport-agnostic on purpose: the caller decides
//! how to submit the message (queue, direct SMTP, ...).

use std::io::Write;
use std::net::IpAddr;

use mail_auth::flate2::{write::GzEncoder, Compression};
use mail_auth::report::{
    ActionDisposition, Alignment, DKIMAuthResult, Disposition, DkimResult, DmarcResult, Record,
    Report, SPFAuthResult, SPFDomainScope, SpfResult,
};

/// One DKIM authentication result inside a report row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimAuth {
    pub domain: String,
    pub selector: String,
    pub result: DkimResult,
}

/// One SPF authentication result inside a report row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfAuth {
    pub domain: String,
    pub scope: SPFDomainScope,
    pub result: SpfResult,
}

/// A single (already aggregated) row of a DMARC feedback report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregateRecord {
    pub source_ip: IpAddr,
    /// Number of messages represented by this row.
    pub count: u32,
    /// DMARC disposition applied to the message(s).
    pub disposition: ActionDisposition,
    pub dkim_result: DmarcResult,
    pub spf_result: DmarcResult,
    pub envelope_from: String,
    pub header_from: String,
    pub envelope_to: Option<String>,
    pub dkim_auth: Vec<DkimAuth>,
    pub spf_auth: Vec<SpfAuth>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RowKey {
    source_ip: IpAddr,
    disposition: ActionDisposition,
    dkim_result: DmarcResult,
    spf_result: DmarcResult,
    envelope_from: String,
    header_from: String,
}

/// Accumulates rows and renders them as a DMARC aggregate report.
pub struct DmarcAggregate {
    domain: String,
    org_name: String,
    email: String,
    report_id: String,
    begin: u64,
    end: u64,
    rows: std::collections::HashMap<RowKey, AggregateRecord>,
}

impl DmarcAggregate {
    /// Starts a report for `domain` covering "now".
    pub fn new(
        domain: impl Into<String>,
        org_name: impl Into<String>,
        email: impl Into<String>,
    ) -> Self {
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        Self {
            domain: domain.into(),
            org_name: org_name.into(),
            email: email.into(),
            report_id: uuid::Uuid::new_v4().to_string(),
            begin: now.saturating_sub(86_400),
            end: now,
            rows: std::collections::HashMap::new(),
        }
    }

    /// Sets the reporting window (Unix seconds).
    pub fn with_window(mut self, begin: u64, end: u64) -> Self {
        self.begin = begin;
        self.end = end;
        self
    }

    /// Adds a row. Rows with the same sender, IP and verdicts are merged by
    /// summing their counts, as RFC 7489 §3.2 allows.
    pub fn add(&mut self, record: AggregateRecord) {
        let key = RowKey {
            source_ip: record.source_ip,
            disposition: record.disposition,
            dkim_result: record.dkim_result,
            spf_result: record.spf_result,
            envelope_from: record.envelope_from.clone(),
            header_from: record.header_from.clone(),
        };
        match self.rows.get_mut(&key) {
            Some(existing) => {
                existing.count = existing.count.saturating_add(record.count);
            }
            None => {
                self.rows.insert(key, record);
            }
        }
    }

    /// Number of distinct rows collected so far.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Builds the mail-auth report structure.
    pub fn to_report(&self) -> Report {
        let mut report = Report::new()
            .with_version(1.0)
            .with_org_name(self.org_name.clone())
            .with_email(self.email.clone())
            .with_report_id(self.report_id.clone())
            .with_date_range_begin(self.begin)
            .with_date_range_end(self.end)
            .with_domain(self.domain.clone())
            .with_adkim(Alignment::Relaxed)
            .with_aspf(Alignment::Relaxed)
            .with_p(Disposition::None)
            .with_sp(Disposition::None)
            .with_testing(false);

        for record in self.rows.values() {
            let mut row = Record::new()
                .with_source_ip(record.source_ip)
                .with_count(record.count)
                .with_action_disposition(record.disposition)
                .with_dmarc_dkim_result(record.dkim_result)
                .with_dmarc_spf_result(record.spf_result)
                .with_envelope_from(record.envelope_from.clone())
                .with_header_from(record.header_from.clone());
            if let Some(envelope_to) = &record.envelope_to {
                row = row.with_envelope_to(envelope_to.clone());
            }
            for dkim in &record.dkim_auth {
                row = row.with_dkim_auth_result(
                    DKIMAuthResult::new()
                        .with_domain(dkim.domain.clone())
                        .with_selector(dkim.selector.clone())
                        .with_result(dkim.result),
                );
            }
            for spf in &record.spf_auth {
                row = row.with_spf_auth_result(
                    SPFAuthResult::new()
                        .with_domain(spf.domain.clone())
                        .with_scope(spf.scope)
                        .with_result(spf.result),
                );
            }
            report.add_record(row);
        }

        report
    }

    /// Renders the uncompressed XML report.
    pub fn to_xml(&self) -> String {
        self.to_report().to_xml()
    }

    /// Renders the gzip-compressed XML report (the usual attachment form).
    pub fn to_gzip(&self) -> Result<Vec<u8>, String> {
        let xml = self.to_xml();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(xml.as_bytes())
            .map_err(|e| e.to_string())?;
        encoder.finish().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(count: u32, dkim: DmarcResult) -> AggregateRecord {
        AggregateRecord {
            source_ip: "192.0.2.1".parse().expect("ip"),
            count,
            disposition: ActionDisposition::Pass,
            dkim_result: dkim,
            spf_result: DmarcResult::Pass,
            envelope_from: "bounce@example.com".into(),
            header_from: "example.com".into(),
            envelope_to: Some("alice@example.net".into()),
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
        }
    }

    #[test]
    fn identical_rows_are_aggregated() {
        let mut aggregate = DmarcAggregate::new("example.com", "AnyMail", "dmarc@example.com")
            .with_window(1_700_000_000, 1_700_086_400);
        aggregate.add(record(1, DmarcResult::Pass));
        aggregate.add(record(2, DmarcResult::Pass));
        assert_eq!(aggregate.len(), 1);

        let xml = aggregate.to_xml();
        assert!(xml.contains("<feedback>"), "{xml}");
        assert!(xml.contains("<domain>example.com</domain>"), "{xml}");
        assert!(xml.contains("<count>3</count>"), "{xml}");
        assert!(xml.contains("<source_ip>192.0.2.1</source_ip>"), "{xml}");
        assert!(
            xml.contains("<disposition>pass</disposition>")
                || xml.contains("<disposition>none</disposition>"),
            "{xml}"
        );
        assert!(xml.contains("<dkim>pass</dkim>"), "{xml}");
        assert!(
            xml.contains("header.d=example.com") || xml.contains("<domain>example.com</domain>"),
            "{xml}"
        );
    }

    #[test]
    fn different_verdicts_stay_as_separate_rows() {
        let mut aggregate = DmarcAggregate::new("example.com", "AnyMail", "dmarc@example.com");
        aggregate.add(record(1, DmarcResult::Pass));
        aggregate.add(record(1, DmarcResult::Fail));
        assert_eq!(aggregate.len(), 2);
    }

    #[test]
    fn gzip_output_is_compressed_xml() {
        let mut aggregate = DmarcAggregate::new("example.com", "AnyMail", "dmarc@example.com");
        aggregate.add(record(1, DmarcResult::Pass));
        let gz = aggregate.to_gzip().expect("gzip");
        assert!(gz.starts_with(&[0x1f, 0x8b]), "gzip magic");
    }
}
