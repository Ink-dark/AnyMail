//! Outbound retry policy (FR-R6: soft bounces are retried with exponential
//! backoff, hard bounces are dropped).

use std::time::Duration;

/// Exponential backoff delay for the given attempt number.
///
/// Attempt `n` (1-based) waits `base * 2^(n-1)`, capped at `max`. The
/// multiplication saturates instead of overflowing, so absurd attempt counts
/// simply clamp to `max`.
///
/// # Examples
/// ```
/// use std::time::Duration;
/// use anymail_core::backoff::backoff_delay;
///
/// let base = Duration::from_secs(60);
/// let max = Duration::from_secs(3600);
/// assert_eq!(backoff_delay(1, base, max), Duration::from_secs(60));
/// assert_eq!(backoff_delay(3, base, max), Duration::from_secs(240));
/// assert_eq!(backoff_delay(64, base, max), Duration::from_secs(3600));
/// ```
pub fn backoff_delay(attempt: u32, base: Duration, max: Duration) -> Duration {
    if attempt == 0 {
        return base;
    }
    let shift = attempt - 1;
    let secs = base
        .as_secs()
        .checked_mul(1u64.checked_shl(shift).unwrap_or(u64::MAX))
        .unwrap_or(u64::MAX);
    Duration::from_secs(secs.min(max.as_secs().max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles_until_cap() {
        let base = Duration::from_secs(60);
        let max = Duration::from_secs(3600);
        assert_eq!(backoff_delay(1, base, max), Duration::from_secs(60));
        assert_eq!(backoff_delay(2, base, max), Duration::from_secs(120));
        assert_eq!(backoff_delay(4, base, max), Duration::from_secs(480));
        assert_eq!(backoff_delay(7, base, max), Duration::from_secs(3600));
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let base = Duration::from_secs(60);
        let max = Duration::from_secs(43200);
        assert_eq!(
            backoff_delay(u32::MAX, base, max),
            Duration::from_secs(43200)
        );
    }

    #[test]
    fn zero_attempt_returns_base() {
        let base = Duration::from_secs(5);
        assert_eq!(backoff_delay(0, base, Duration::from_secs(60)), base);
    }
}
