//! Per-peer concurrency limiting for inbound protocol listeners.
//!
//! A global semaphore protects the process from resource exhaustion, but one
//! peer opening thousands of connections can still starve every other client.
//! [`IpConcurrency`] adds a per-IP cap on top; a [`IpSlot`] releases its slot
//! on drop so panics and early returns cannot leak capacity.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

struct State {
    active: HashMap<IpAddr, usize>,
}

/// Tracks active connections per peer IP.
#[derive(Clone)]
pub struct IpConcurrency {
    inner: Arc<IpConcurrencyInner>,
}

struct IpConcurrencyInner {
    limit: usize,
    state: Mutex<State>,
}

impl IpConcurrency {
    /// Creates a limiter allowing at most `limit` concurrent connections per
    /// IP. A limit of `0` disables the per-IP check.
    pub fn new(limit: usize) -> Self {
        Self {
            inner: Arc::new(IpConcurrencyInner {
                limit,
                state: Mutex::new(State {
                    active: HashMap::new(),
                }),
            }),
        }
    }

    /// Claims a slot for `ip`, or returns `None` when the peer is at its cap.
    pub fn try_acquire(&self, ip: IpAddr) -> Option<IpSlot> {
        if self.inner.limit == 0 {
            return Some(IpSlot { inner: None, ip });
        }
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let active = state.active.entry(ip).or_insert(0);
        if *active >= self.inner.limit {
            return None;
        }
        *active += 1;
        Some(IpSlot {
            inner: Some(Arc::clone(&self.inner)),
            ip,
        })
    }

    /// Number of peers with at least one active connection (tests/diagnostics).
    pub fn tracked_ips(&self) -> usize {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active.len()
    }
}

/// A claimed per-IP slot, released on drop.
pub struct IpSlot {
    inner: Option<Arc<IpConcurrencyInner>>,
    ip: IpAddr,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        if let Some(inner) = &self.inner {
            let mut state = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(active) = state.active.get_mut(&self.ip) {
                *active = active.saturating_sub(1);
                if *active == 0 {
                    state.active.remove(&self.ip);
                }
            }
        }
    }
}

/// Monotonic count of rejected connections, shared with the metrics layer.
#[derive(Clone, Default)]
pub struct RejectionCounter {
    count: Arc<AtomicU64>,
}

impl RejectionCounter {
    /// Records one rejection.
    pub fn record(&self) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Total rejections so far.
    pub fn get(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    #[test]
    fn enforces_the_per_ip_limit_and_releases_on_drop() {
        let limiter = IpConcurrency::new(2);
        let first = limiter.try_acquire(ip(1)).expect("first slot");
        let second = limiter.try_acquire(ip(1)).expect("second slot");
        assert!(limiter.try_acquire(ip(1)).is_none());

        // Another peer is unaffected.
        let other = limiter.try_acquire(ip(2)).expect("other peer");

        drop(first);
        let _third = limiter.try_acquire(ip(1)).expect("released slot");
        assert!(limiter.try_acquire(ip(1)).is_none());
        drop(second);
        assert_eq!(limiter.tracked_ips(), 2);
        drop(other);
        assert_eq!(limiter.tracked_ips(), 1);
    }

    #[test]
    fn zero_limit_disables_the_check() {
        let limiter = IpConcurrency::new(0);
        for _ in 0..1000 {
            assert!(limiter.try_acquire(ip(9)).is_some());
        }
        assert_eq!(limiter.tracked_ips(), 0);
    }

    #[test]
    fn rejections_are_counted_across_clones() {
        let counter = RejectionCounter::default();
        let clone = counter.clone();
        counter.record();
        clone.record();
        assert_eq!(counter.get(), 2);
    }
}
