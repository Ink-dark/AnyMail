//! Construction of the compiled send backend from `anymail.toml`.
//!
//! Backend-specific glue lives here so the binary never branches on the
//! feature flags (FR-S3/S4): it just calls [`build_sender`].

use std::time::Duration;

use anymail_send::{SendError, Sender};

use crate::config::AnyMailConfig;

/// Builds the sender for the compiled backend.
pub fn build_sender(config: &AnyMailConfig) -> Result<Sender, SendError> {
    #[cfg(feature = "backend-direct")]
    {
        let direct = &config.send.direct;
        let dkim_signers = direct
            .dkim
            .iter()
            .map(|signer| anymail_send::DkimSignerConfig {
                domain: signer.domain.clone(),
                selector: signer.selector.clone(),
                key_path: signer.key_path.clone(),
            })
            .collect();
        let arc = direct
            .arc
            .as_ref()
            .map(|arc| anymail_send::ArcSignerConfig {
                domain: arc.domain.clone(),
                selector: arc.selector.clone(),
                key_path: arc.key_path.clone(),
            });
        Sender::from_config(anymail_send::DirectConfig {
            helo_domain: config.server.helo_domain.clone(),
            dkim_domain: direct.dkim_domain.clone(),
            dkim_selector: direct.dkim_selector.clone(),
            dkim_key_path: direct.dkim_key_path.clone(),
            dkim_signers,
            mta_sts_probe: direct.mta_sts_probe,
            dane_probe: direct.dane_probe,
            arc,
            connect_timeout: Duration::from_secs(direct.connect_timeout_secs.max(1)),
            require_tls: direct.require_tls,
            opportunistic_tls: direct.opportunistic_tls,
            rate_limit_per_minute: direct.rate_limit_per_minute,
        })
    }

    #[cfg(feature = "backend-directmail")]
    {
        let dm = &config.send.directmail;
        Sender::from_config(anymail_send::DirectMailConfig {
            service_url: dm.service_url.clone(),
            token: dm.token.clone(),
            from_alias: dm.from_alias.clone(),
            region: dm.region.clone(),
            timeout: Duration::from_secs(dm.timeout_secs.max(1)),
        })
    }
}
