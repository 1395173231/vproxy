//! Stateless, deterministic IP lease resolution.
//!
//! Unlike the hash-derived extensions in [`crate::ext`], which map a session id
//! onto a CIDR slot with no expiry, a sticky lease folds a wall-clock window
//! into the derivation: the address is stable for the rest of the window and
//! rotates when the window rolls over. Because the address is a pure function
//! of the request, there is no table to cap, sweep, or persist.

use std::time::{SystemTime, UNIX_EPOCH};

use cidr::IpCidr;

use super::{
    derive,
    username::{Lifetime, StickySpec},
};
use crate::ext::Extension;

/// Configured bounds on what a caller may request.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Applied when a username omits `lifetime_`.
    pub default_lifetime: Lifetime,
    /// Ceiling for `number_`.
    pub max_ips: usize,
}

/// Resolves sticky requests into outbound source addresses.
///
/// The allocator keeps no state at all: every call recomputes the same answer
/// from the same inputs, in any process, across restarts.
pub struct StickyAllocator {
    cidr: IpCidr,
    limits: Limits,
    seed: u64,
}

impl StickyAllocator {
    /// Builds an allocator deriving addresses from `cidr` under `limits`.
    pub fn new(cidr: IpCidr, limits: Limits, seed: u64) -> Self {
        StickyAllocator { cidr, limits, seed }
    }

    /// Returns the configured limits.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Resolves `spec` into the outbound source address to bind.
    ///
    /// A spec without a session asks for rotation rather than stickiness, which
    /// is exactly the connector's default behaviour, so it yields
    /// [`Extension::None`].
    pub fn acquire(&self, spec: &StickySpec) -> Extension {
        self.acquire_at(spec, unix_now())
    }

    /// [`Self::acquire`] against an explicit clock, so window arithmetic is
    /// testable.
    fn acquire_at(&self, spec: &StickySpec, now: u64) -> Extension {
        let Some(session) = spec.session.as_deref() else {
            return Extension::None;
        };

        let number = spec.number.clamp(1, self.limits.max_ips.max(1)) as u64;
        // A permanent lease has no window (`0` never moves the derivation) and
        // rotates its pool on a fixed cadence; an expiring lease lives in the
        // wall-clock window covering `now` and spreads its pool across it.
        let (window, index) = match spec.lifetime {
            Lifetime::Permanent => (0, (now / derive::PERMANENT_ROTATE_SECS) % number),
            Lifetime::Expiring(duration) => {
                let secs = duration.as_secs().max(1);
                (
                    derive::window_start(now, secs),
                    derive::pool_index(now, secs, number as usize),
                )
            }
        };

        let address =
            derive::derive_address(self.cidr, self.seed, &spec.user, session, window, index);
        tracing::debug!(
            user = &*spec.user,
            session,
            window,
            index,
            %address,
            "derived sticky address"
        );
        Extension::Bound(address)
    }
}

/// Current unix timestamp in seconds.
pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::{net::IpAddr, time::Duration};

    use super::*;

    const HOUR: u64 = 3600;

    fn allocator(seed: u64) -> StickyAllocator {
        StickyAllocator::new(
            "10.7.0.0/16".parse().expect("valid CIDR"),
            Limits {
                default_lifetime: Lifetime::Expiring(Duration::from_secs(600)),
                max_ips: 64,
            },
            seed,
        )
    }

    fn spec(user: &str, session: &str, number: usize) -> StickySpec {
        StickySpec {
            user: user.into(),
            session: Some(session.into()),
            lifetime: Lifetime::Expiring(Duration::from_secs(HOUR)),
            number,
        }
    }

    /// Unwraps the leased address, failing on any other outcome.
    fn address(extension: Extension) -> IpAddr {
        match extension {
            Extension::Bound(ip) => ip,
            other => panic!("expected a bound address, got {other:?}"),
        }
    }

    #[test]
    fn a_session_keeps_its_address_for_the_rest_of_the_window() {
        let allocator = allocator(7);
        let spec = spec("alice", "s1", 1);

        let first = address(allocator.acquire_at(&spec, HOUR));
        for now in [HOUR, HOUR + 1, HOUR + 1_797, 2 * HOUR - 1] {
            assert_eq!(address(allocator.acquire_at(&spec, now)), first, "at {now}");
        }
    }

    #[test]
    fn a_new_address_is_derived_once_the_window_rolls_over() {
        let allocator = allocator(7);
        let spec = spec("alice", "s1", 1);

        let first = address(allocator.acquire_at(&spec, HOUR));
        let renewed = address(allocator.acquire_at(&spec, 2 * HOUR));
        assert_ne!(renewed, first);

        // ...and the next window is stable in turn.
        assert_eq!(address(allocator.acquire_at(&spec, 2 * HOUR + 1)), renewed);
    }

    #[test]
    fn the_same_username_reaches_across_processes() {
        // A restart means a fresh allocator; the derivation must not care.
        let first = allocator(7);
        let restarted = allocator(7);
        let spec = spec("alice", "s1", 1);

        assert_eq!(
            address(first.acquire_at(&spec, HOUR)),
            address(restarted.acquire_at(&spec, HOUR))
        );
    }

    #[test]
    fn a_permanent_lease_never_moves() {
        let allocator = allocator(7);
        let spec = StickySpec {
            lifetime: Lifetime::Permanent,
            ..spec("alice", "s1", 1)
        };

        let first = address(allocator.acquire_at(&spec, 1_000));
        assert_eq!(address(allocator.acquire_at(&spec, u64::MAX - 1)), first);
    }

    #[test]
    fn users_and_sessions_are_distinguished() {
        let allocator = allocator(7);

        let alice = address(allocator.acquire_at(&spec("alice", "same", 1), HOUR));
        let bob = address(allocator.acquire_at(&spec("bob", "same", 1), HOUR));
        let other = address(allocator.acquire_at(&spec("alice", "other", 1), HOUR));

        assert_ne!(alice, bob);
        assert_ne!(alice, other);
    }

    #[test]
    fn a_pool_rotates_through_distinct_addresses() {
        let allocator = allocator(7);
        // One-hour window, pool of 10: one rotation step per 6 minutes.
        let spec = spec("alice", "s1", 10);

        // Sample one address per step, every sample inside the same window.
        let cycle = (0..10)
            .map(|step| address(allocator.acquire_at(&spec, HOUR + step * 360 + 10)))
            .collect::<Vec<_>>();
        assert_eq!(
            cycle.iter().collect::<std::collections::HashSet<_>>().len(),
            10
        );

        // The window rolls over before the pool can wrap, so the next window
        // starts a fresh pool from its own index 0 rather than reusing this
        // window's addresses.
        let next_window = address(allocator.acquire_at(&spec, 2 * HOUR));
        assert!(!cycle.contains(&next_window));
        assert_eq!(
            next_window,
            address(allocator.acquire_at(&spec, 2 * HOUR + 10))
        );
    }

    #[test]
    fn every_derived_address_comes_from_the_configured_block() {
        let allocator = allocator(7);
        let cidr: IpCidr = "10.7.0.0/16".parse().expect("valid CIDR");

        for index in 0..8 {
            let spec = spec("alice", &format!("s{index}"), 4);
            for minute in 0..4 {
                let ip = address(allocator.acquire_at(&spec, HOUR + minute * 900));
                assert!(cidr.contains(&ip), "{ip} escaped {cidr}");
            }
        }
    }

    #[test]
    fn a_different_seed_derives_a_different_lease() {
        let a = allocator(7);
        let b = allocator(8);
        let spec = spec("alice", "s1", 1);

        assert_ne!(
            address(a.acquire_at(&spec, HOUR)),
            address(b.acquire_at(&spec, HOUR))
        );
    }

    #[test]
    fn a_number_larger_than_the_ceiling_is_clamped() {
        let allocator = allocator(7);
        // `number` bypasses the username parser here, so the allocator has to
        // apply the ceiling itself. The clamp cannot be observed directly, but
        // an out-of-range index would panic or escape the window math.
        let spec = spec("alice", "s1", 500);
        let ip = address(allocator.acquire_at(&spec, HOUR));
        assert!("10.7.0.0/16".parse::<IpCidr>().unwrap().contains(&ip));
    }

    #[test]
    fn a_session_less_spec_is_left_to_the_connector() {
        let allocator = allocator(7);
        let spec = StickySpec {
            user: "alice".into(),
            session: None,
            lifetime: Lifetime::Permanent,
            number: 4,
        };

        assert!(matches!(allocator.acquire_at(&spec, HOUR), Extension::None));
    }
}
