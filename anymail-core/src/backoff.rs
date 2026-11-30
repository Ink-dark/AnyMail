//! Exponential backoff computation for outbound retries (FR-R6: 4xx soft
//! failures are retried with exponential backoff).

use std::time::Duration;

/// Delay before attempt number `attempt` (1-based). `attempt=1` is the first
/// send, so a failure of attempt 1 schedules attempt 2 after
/// `base * 2^0`.
pub fn backoff_delay(attempt: u32, base: Duration, max: Duration) -> Duration {
    let exp = attempt.saturating_sub(1).min(62);
    let mult = 1u64 << exp;
    Duration::from_secs(base.as_secs().saturating_mul(mult)).min(max)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_and_caps() {
        let base = Duration::from_secs(60);
        let max = Duration::from_secs(3600);
        assert_eq!(backoff_delay(1, base, max), Duration::from_secs(60));
        assert_eq!(backoff_delay(2, base, max), Duration::from_secs(120));
        assert_eq!(backoff_delay(3, base, max), Duration::from_secs(240));
        assert_eq!(backoff_delay(7, base, max), Duration::from_secs(3600)); // capped
        assert_eq!(backoff_delay(50, base, max), Duration::from_secs(3600));
    }
}
