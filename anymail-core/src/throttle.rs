//! Failed-login throttling shared by the submission and IMAP listeners.
//!
//! Keys are `account|peer-ip`, so one noisy client cannot lock out an account
//! for everyone, and one account cannot be brute-forced from any single IP.
//! State is process-local: restarting the service clears outstanding lockouts.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::SecurityConfig;

struct Entry {
    failures: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

/// Tracks failed authentication attempts and applies a temporary lockout.
pub struct LoginThrottle {
    max_attempts: u32,
    window: Duration,
    lockout: Duration,
    entries: Mutex<HashMap<String, Entry>>,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::from_config(&SecurityConfig::default())
    }
}

impl LoginThrottle {
    /// Builds a throttle with explicit limits.
    pub fn new(max_attempts: u32, window: Duration, lockout: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window,
            lockout,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Builds a throttle from the `[security]` section.
    pub fn from_config(config: &SecurityConfig) -> Self {
        Self::new(
            config.max_login_attempts,
            Duration::from_secs(config.login_window_secs.max(1)),
            Duration::from_secs(config.lockout_secs.max(1)),
        )
    }

    /// Canonical key for an account and peer address.
    pub fn key(account: &str, peer_ip: &str) -> String {
        format!("{}|{}", account.to_ascii_lowercase(), peer_ip)
    }

    /// Remaining lockout for `key`, if it is currently locked.
    pub fn check(&self, key: &str) -> Option<Duration> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.get_mut(key)?;
        match entry.locked_until {
            Some(until) if until > now => Some(until - now),
            Some(_) => {
                // Lockout elapsed: start a fresh counting window.
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    /// Records a failed attempt, returning the lockout duration if this
    /// attempt triggered (or extended) a lockout.
    pub fn record_failure(&self, key: &str) -> Option<Duration> {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.retain(|_, entry| match entry.locked_until {
            Some(until) => until > now,
            None => now.duration_since(entry.window_start) < self.window,
        });
        let entry = entries.entry(key.to_owned()).or_insert(Entry {
            failures: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(entry.window_start) >= self.window {
            entry.failures = 0;
            entry.window_start = now;
        }
        entry.failures += 1;
        if entry.failures >= self.max_attempts {
            let until = now + self.lockout;
            entry.locked_until = Some(until);
            Some(self.lockout)
        } else {
            None
        }
    }

    /// Clears the failure state after a successful authentication.
    pub fn record_success(&self, key: &str) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.remove(key);
    }

    /// Number of tracked keys (test/diagnostic helper).
    pub fn tracked(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn throttle(max: u32) -> LoginThrottle {
        LoginThrottle::new(max, Duration::from_secs(60), Duration::from_secs(300))
    }

    #[test]
    fn locks_after_max_failures() {
        let throttle = throttle(2);
        let key = LoginThrottle::key("alice@example.com", "192.0.2.1");
        assert!(throttle.check(&key).is_none());
        assert!(throttle.record_failure(&key).is_none());
        assert_eq!(
            throttle.record_failure(&key),
            Some(Duration::from_secs(300))
        );
        let remaining = throttle.check(&key).expect("locked");
        assert!(remaining <= Duration::from_secs(300));
        assert!(remaining > Duration::from_secs(299));
    }

    #[test]
    fn success_clears_failures() {
        let throttle = throttle(2);
        let key = LoginThrottle::key("alice@example.com", "192.0.2.1");
        throttle.record_failure(&key);
        throttle.record_success(&key);
        // The counter restarted: one more failure must not lock.
        assert!(throttle.record_failure(&key).is_none());
        assert!(throttle.check(&key).is_none());
        assert_eq!(throttle.tracked(), 1);
    }

    #[test]
    fn keys_are_case_and_peer_specific() {
        assert_eq!(
            LoginThrottle::key("Alice@Example.com", "192.0.2.1"),
            LoginThrottle::key("alice@example.com", "192.0.2.1")
        );
        let throttle = throttle(1);
        let first = LoginThrottle::key("alice@example.com", "192.0.2.1");
        let second = LoginThrottle::key("alice@example.com", "192.0.2.2");
        throttle.record_failure(&first);
        assert!(throttle.check(&first).is_some());
        assert!(throttle.check(&second).is_none());
    }
}
