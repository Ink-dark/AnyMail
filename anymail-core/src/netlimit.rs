//! Per-IP concurrent connection limiting shared by the protocol listeners.
//!
//! A listener admits a connection only while the peer has fewer than `limit`
//! sessions open. `limit == 0` disables the cap. The returned [`IpSlot`]
//! decrements the counter when the session task drops it, including panics.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Counts connections rejected by a listener. Cheap to clone and read from
/// metrics.
#[derive(Clone, Default)]
pub struct RejectionCounter(Arc<AtomicU64>);

impl RejectionCounter {
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Per-IP concurrency table.
pub struct IpConcurrency {
    limit: usize,
    active: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl IpConcurrency {
    /// Creates a limiter; `limit == 0` means unlimited.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            active: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Reserves a slot for `ip`, or returns `None` when the peer is at the
    /// limit. The caller must hold the returned slot for the session.
    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpSlot> {
        if self.limit == 0 {
            return Some(IpSlot { active: None, ip });
        }
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let count = active.entry(ip).or_insert(0);
        if *count >= self.limit {
            return None;
        }
        *count += 1;
        Some(IpSlot {
            active: Some(Arc::clone(&self.active)),
            ip,
        })
    }

    /// Number of tracked IPs (tests / diagnostics).
    pub fn tracked_ips(&self) -> usize {
        self.active.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// RAII reservation. Dropping it releases both the per-IP count and, when it
/// reaches zero, the map entry.
pub struct IpSlot {
    active: Option<Arc<Mutex<HashMap<IpAddr, usize>>>>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let Some(active) = &self.active else {
            return;
        };
        let mut active = active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = active.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                active.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    #[test]
    fn enforces_the_per_ip_limit_and_releases_on_drop() {
        let limiter = IpConcurrency::new(2);
        let first = limiter.try_acquire(ip(1)).expect("first");
        let second = limiter.try_acquire(ip(1)).expect("second");
        assert!(limiter.try_acquire(ip(1)).is_none());
        // Another peer is unaffected.
        let other = limiter.try_acquire(ip(2)).expect("other peer");

        drop(first);
        let _third = limiter.try_acquire(ip(1)).expect("released slot");
        assert!(limiter.try_acquire(ip(1)).is_none());
        drop(second);
        assert_eq!(limiter.tracked_ips(), 2); // ip 1 and ip 2 still active
        drop(other);
        assert_eq!(limiter.tracked_ips(), 1);
    }

    #[test]
    fn zero_limit_disables_the_cap() {
        let limiter = IpConcurrency::new(0);
        for _ in 0..1000 {
            assert!(limiter.try_acquire(ip(3)).is_some());
        }
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn rejection_counter_is_shared() {
        let counter = RejectionCounter::default();
        let clone = counter.clone();
        assert_eq!(clone.get(), 0);
        counter.inc();
        assert_eq!(clone.get(), 1);
    }
}
