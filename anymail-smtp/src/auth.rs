//! Inbound DKIM and DMARC evaluation (FR-R3).
//!
//! SPF is evaluated while the envelope sender is known (MAIL FROM). DKIM and
//! DMARC need the complete message, so they run after DATA. Their verdicts are
//! recorded in the `Authentication-Results` header and in the message
//! metadata.

use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::{
    AuthenticatedMessage, DkimOutput, DkimResult, DmarcOutput, DmarcResult, MessageAuthenticator,
    SpfOutput, SpfResult,
};

/// Verdicts written into `Authentication-Results`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthVerdicts {
    pub spf: String,
    pub dkim: String,
    pub dmarc: String,
}

impl AuthVerdicts {
    /// Verdicts used when no authenticator is configured.
    pub fn spf_only(spf: impl Into<String>) -> Self {
        Self {
            spf: spf.into(),
            dkim: "none".into(),
            dmarc: "none".into(),
        }
    }
}

/// DNS-backed authenticator shared by all receiving sessions.
pub struct InboundAuth {
    authenticator: MessageAuthenticator,
}

impl InboundAuth {
    /// Builds an authenticator from the system resolver configuration.
    pub fn new() -> Result<Self, String> {
        MessageAuthenticator::new_system_conf()
            .map(|authenticator| Self { authenticator })
            .map_err(|err| err.to_string())
    }

    /// Verifies DKIM signatures and evaluates DMARC for `raw`.
    ///
    /// `spf` is the verdict already obtained from the envelope sender; it is
    /// fed into DMARC to avoid a second SPF lookup.
    pub async fn evaluate(
        &self,
        raw: &[u8],
        sender: &str,
        spf: &str,
        helo_domain: &str,
    ) -> AuthVerdicts {
        let Some(message) = AuthenticatedMessage::parse(raw) else {
            return AuthVerdicts::spf_only(spf);
        };
        let dkim_output = self.authenticator.verify_dkim(&message).await;
        let dkim = summarize_dkim(&dkim_output);

        let mail_from_domain = sender
            .rsplit_once('@')
            .map(|(_, domain)| domain)
            .unwrap_or(helo_domain);
        let spf_output = SpfOutput::new(mail_from_domain.to_owned()).with_result(spf_result(spf));
        let dmarc_output = self
            .authenticator
            .verify_dmarc(DmarcParameters::new(
                &message,
                &dkim_output,
                mail_from_domain,
                &spf_output,
            ))
            .await;

        AuthVerdicts {
            spf: spf.to_owned(),
            dkim,
            dmarc: summarize_dmarc(&dmarc_output),
        }
    }
}

fn summarize_dkim(outputs: &[DkimOutput<'_>]) -> String {
    if outputs.is_empty() {
        return "none".to_owned();
    }
    if outputs
        .iter()
        .any(|output| matches!(output.result(), DkimResult::Pass))
    {
        return "pass".to_owned();
    }
    if outputs
        .iter()
        .any(|output| matches!(output.result(), DkimResult::TempError(_)))
    {
        return "temperror".to_owned();
    }
    if outputs
        .iter()
        .any(|output| matches!(output.result(), DkimResult::PermError(_)))
    {
        return "permerror".to_owned();
    }
    if outputs
        .iter()
        .all(|output| matches!(output.result(), DkimResult::None))
    {
        return "none".to_owned();
    }
    "fail".to_owned()
}

fn summarize_dmarc(output: &DmarcOutput) -> String {
    let dkim = output.dkim_result();
    let spf = output.spf_result();
    if matches!(dkim, DmarcResult::Pass) || matches!(spf, DmarcResult::Pass) {
        return "pass".to_owned();
    }
    if matches!(dkim, DmarcResult::None) && matches!(spf, DmarcResult::None) {
        return "none".to_owned();
    }
    if matches!(dkim, DmarcResult::TempError(_)) || matches!(spf, DmarcResult::TempError(_)) {
        return "temperror".to_owned();
    }
    if matches!(dkim, DmarcResult::PermError(_)) || matches!(spf, DmarcResult::PermError(_)) {
        return "permerror".to_owned();
    }
    "fail".to_owned()
}

fn spf_result(verdict: &str) -> SpfResult {
    match verdict.to_ascii_lowercase().as_str() {
        "pass" => SpfResult::Pass,
        "fail" => SpfResult::Fail,
        "softfail" => SpfResult::SoftFail,
        "neutral" => SpfResult::Neutral,
        "temperror" => SpfResult::TempError,
        "permerror" => SpfResult::PermError,
        _ => SpfResult::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_verdicts_map_to_mail_auth_results() {
        assert_eq!(spf_result("pass"), SpfResult::Pass);
        assert_eq!(spf_result("SoftFail"), SpfResult::SoftFail);
        assert_eq!(spf_result("unknown"), SpfResult::None);
    }

    #[test]
    fn spf_only_defaults_dkim_and_dmarc_to_none() {
        let verdicts = AuthVerdicts::spf_only("pass");
        assert_eq!(verdicts.spf, "pass");
        assert_eq!(verdicts.dkim, "none");
        assert_eq!(verdicts.dmarc, "none");
    }

    #[test]
    fn unsigned_message_reports_none() {
        // Exercises the parser path without touching DNS.
        let message = AuthenticatedMessage::parse(
            b"From: a@example.com\r\nTo: b@example.org\r\nSubject: hi\r\n\r\nbody\r\n",
        )
        .expect("parses");
        let outputs = Vec::<DkimOutput<'_>>::new();
        assert_eq!(summarize_dkim(&outputs), "none");
        let _ = message;
    }
}
