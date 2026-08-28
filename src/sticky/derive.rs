//! Stateless, deterministic derivation of leased source addresses.
//!
//! A lease is not a record, it is a pure function of the request:
//!
//! ```text
//! address = H(seed, user, session, window, index) mapped into the CIDR
//! ```
//!
//! `H` is FNV-1a over length-prefixed fields, finalized by two rounds of the
//! murmur3 `fmix64` avalanche into a 128-bit value. The algorithm is
//! implemented here rather than taken from a crate so the mapping is fixed for
//! good: the same inputs derive the same address in every process and across
//! restarts, compiler upgrades included. The 128-bit width matters for IPv6:
//! a 64-bit value would already be free of modulo bias (it never wraps a
//! larger capacity), but it could only ever reach the low 2^64 hosts of a
//! wider block.
//!
//! The fields mean:
//! - `seed`: the operator-fixed [`crate::sticky::DEFAULT_SEED`] or `--sticky-seed`.
//! - `user` / `session`: the lease identity.
//! - `window`: the wall-clock window the lease belongs to (see [`window_start`]).
//!   `0` for a permanent lease, which therefore never moves.
//! - `index`: the position inside the `number_` pool for this request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};

/// FNV-1a offset basis.
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a prime.
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Rotation cadence, in seconds, applied to the pool of a permanent lease.
///
/// A permanent lease has no window to step through, so its `number_` pool
/// rotates on a fixed wall-clock cadence instead.
pub(super) const PERMANENT_ROTATE_SECS: u64 = 300;

/// Returns the unix-second start of the wall-clock window covering `now`.
///
/// Windows are aligned to the epoch, exactly like the `-ttl-` extension: every
/// lease with the same `lifetime_` rolls over at the same instant. `window`
/// must be at least 1.
pub(super) fn window_start(now: u64, window: u64) -> u64 {
    now - now % window.max(1)
}

/// Returns the position of `now` inside the `number`-sized pool of a window of
/// `window` seconds, advancing one step every `window / number` seconds.
///
/// The whole pool is covered exactly once per window; the step is at least one
/// second so pools larger than their window still rotate.
pub(super) fn pool_index(now: u64, window: u64, number: usize) -> u64 {
    let number = number.max(1) as u64;
    let step = (window.max(1) / number).max(1);
    ((now % window.max(1)) / step) % number
}

/// Derives the leased address for one slot of the pool.
pub(super) fn derive_address(
    cidr: IpCidr,
    seed: u64,
    user: &str,
    session: &str,
    window: u64,
    index: u64,
) -> IpAddr {
    let host = fingerprint(seed, user, session, window, index);
    match cidr {
        IpCidr::V4(cidr) => IpAddr::V4(map_ipv4(cidr, host)),
        IpCidr::V6(cidr) => IpAddr::V6(map_ipv6(cidr, host)),
    }
}

/// Hashes a lease slot onto a 128-bit host value.
///
/// Fields are length-prefixed before being fed in, so no concatenation of the
/// variable-length parts can alias another: `("ab", "c")` and `("a", "bc")`
/// diverge before the final avalanche.
///
/// Two independent `fmix64` rounds turn the FNV state into 128 bits. The wide
/// output is what keeps the later modulo honest for huge IPv6 blocks: a 64-bit
/// value would map without bias, but could reach only the low 2^64 hosts of a
/// /48.
fn fingerprint(seed: u64, user: &str, session: &str, window: u64, index: u64) -> u128 {
    let mut hash = fnv1a(FNV_OFFSET, &seed.to_le_bytes());
    hash = feed(hash, user.as_bytes());
    hash = feed(hash, session.as_bytes());
    hash = feed(hash, &window.to_le_bytes());
    hash = feed(hash, &index.to_le_bytes());

    let lo = fmix64(hash);
    // The golden-ratio offset decorrelates the second avalanche from the first.
    let hi = fmix64(hash ^ 0x9e37_79b9_7f4a_7c15);
    u128::from(lo) | (u128::from(hi) << 64)
}

/// Mixes one length-prefixed field into `hash`.
fn feed(hash: u64, field: &[u8]) -> u64 {
    let hash = fnv1a(hash, &(field.len() as u64).to_le_bytes());
    fnv1a(hash, field)
}

/// One round of FNV-1a.
fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// The murmur3 `fmix64` finalizer: FNV-1a alone avalanches poorly, and a lease
/// address must move when any single input bit flips.
fn fmix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

/// Places `host` inside `cidr`, preserving the network part.
///
/// Mirrors the `-session-` extension arithmetic in `connect.rs` (right down to
/// the `capacity - 1` modulus) so a derived lease occupies the same host range
/// as a hashed session. Modulo bias against the 128-bit fingerprint is at most
/// `capacity / 2^128` — for a /48 that is below 2^-48, and exactly zero for any
/// power-of-two capacity that divides 2^128.
fn map_ipv4(cidr: Ipv4Cidr, host: u128) -> Ipv4Addr {
    let network_length = u32::from(cidr.network_length());
    if network_length >= Ipv4Addr::BITS {
        return cidr.first_address();
    }

    let base = u32::from(cidr.first_address()) & network_mask(32, network_length) as u32;
    Ipv4Addr::from(base | (host % capacity(32, network_length)) as u32)
}

/// Places `host` inside `cidr`, preserving the network part.
fn map_ipv6(cidr: Ipv6Cidr, host: u128) -> Ipv6Addr {
    let network_length = u32::from(cidr.network_length());
    if network_length >= Ipv6Addr::BITS {
        return cidr.first_address();
    }

    let base = u128::from(cidr.first_address()) & network_mask(128, network_length);
    Ipv6Addr::from(base | (host % capacity(128, network_length)))
}

/// All-ones mask over the network part of a `bits`-wide block. A /0 block has
/// no network part, and the shift would overflow, so it yields 0.
fn network_mask(bits: u32, network_length: u32) -> u128 {
    if network_length == 0 {
        0
    } else {
        !((1u128 << (bits - network_length)) - 1)
    }
}

/// Number of assignable hosts in a block of `bits` width and `network_length`
/// prefix: 2^host_bits - 1, mirroring the historical exclusion of the last
/// host. A /0 block keeps `u128::MAX` so the shift never overflows.
fn capacity(bits: u32, network_length: u32) -> u128 {
    let host_bits = bits - network_length;
    if host_bits >= bits {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: u64 = 42;

    fn derive(cidr: &str, user: &str, session: &str, window: u64, index: u64) -> IpAddr {
        derive_address(
            cidr.parse().expect("valid CIDR"),
            SEED,
            user,
            session,
            window,
            index,
        )
    }

    #[test]
    fn the_same_slot_always_derives_the_same_address() {
        for cidr in ["10.6.0.0/16", "2001:db8::/48"] {
            let first = derive(cidr, "alice", "s1", 3_600, 0);
            let second = derive(cidr, "alice", "s1", 3_600, 0);
            assert_eq!(first, second);
        }
    }

    #[test]
    fn every_input_field_moves_the_result() {
        let base = derive("10.6.0.0/16", "alice", "s1", 3_600, 0);
        let varied = [
            derive("10.6.0.0/16", "alice", "s1", 3_600, 1), // index
            derive("10.6.0.0/16", "alice", "s1", 7_200, 0), // window
            derive("10.6.0.0/16", "alice", "s2", 3_600, 0), // session
            derive("10.6.0.0/16", "bob", "s1", 3_600, 0),   // user
            derive(
                "10.6.0.0/16",
                "alice",
                "s1",
                3_600,
                u64::from(u32::from_le_bytes(*b"seed")),
            ),
        ];
        for (n, other) in varied.iter().enumerate() {
            assert_ne!(&base, other, "variation {n} left the address unchanged");
        }
    }

    #[test]
    fn field_boundaries_cannot_alias() {
        // ("ab", "c") must not collide with ("a", "bc") even though the
        // concatenated bytes are identical.
        let left = fingerprint(SEED, "ab", "c", 1, 0);
        let right = fingerprint(SEED, "a", "bc", 1, 0);
        assert_ne!(left, right);
    }

    #[test]
    fn a_different_seed_derives_a_different_address() {
        let cidr = "10.6.0.0/16".parse().unwrap();
        let a = derive_address(cidr, 1, "alice", "s1", 3_600, 0);
        let b = derive_address(cidr, 2, "alice", "s1", 3_600, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn the_network_part_is_preserved() {
        let v4 = derive("192.168.0.0/24", "alice", "s1", 0, 0);
        assert!(v4.to_string().starts_with("192.168.0."));

        let v6 = derive("2001:db8:abcd::/48", "alice", "s1", 0, 0);
        let v6 = match v6 {
            IpAddr::V6(addr) => addr,
            _ => panic!("expected IPv6"),
        };
        assert_eq!(v6.octets()[..6], [0x20, 0x01, 0x0d, 0xb8, 0xab, 0xcd]);
    }

    #[test]
    fn a_single_address_block_yields_that_address() {
        assert_eq!(
            derive("192.168.0.1/32", "alice", "s1", 0, 0),
            IpAddr::V4("192.168.0.1".parse().unwrap())
        );
        assert_eq!(
            derive("2001:db8::1/128", "alice", "s1", 0, 0),
            IpAddr::V6("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn derived_addresses_stay_inside_the_block() {
        for cidr in [
            "10.6.0.0/16",
            "10.6.0.0/30",
            "2001:db8::/48",
            "2001:db8::/120",
        ] {
            let cidr = cidr.parse::<IpCidr>().unwrap();
            for index in 0..64 {
                let address = derive_address(cidr, SEED, "alice", "s1", 3_600, index);
                assert!(cidr.contains(&address), "{address} escaped {cidr}");
            }
        }
    }

    #[test]
    fn windows_align_to_the_epoch() {
        assert_eq!(window_start(0, 600), 0);
        assert_eq!(window_start(599, 600), 0);
        assert_eq!(window_start(600, 600), 600);
        assert_eq!(window_start(10_000, 3_600), 7_200);
        assert_eq!(window_start(u64::MAX, 600), u64::MAX - u64::MAX % 600);
    }

    #[test]
    fn the_pool_covers_every_index_once_per_window() {
        // Window 100, pool 10: one step per 10 seconds, no repeats.
        let mut seen = [0usize; 10];
        for now in 0..100 {
            seen[pool_index(now, 100, 10) as usize] += 1;
        }
        assert!(seen.iter().all(|&count| count == 10), "{seen:?}");
    }

    #[test]
    fn a_pool_larger_than_its_window_still_rotates() {
        // Window 4s, pool 8: the step clamps to 1s, so the pool wraps twice
        // across the window instead of freezing on the first four indexes.
        let cycle = (0..8).map(|now| pool_index(now, 4, 8)).collect::<Vec<_>>();
        assert_eq!(cycle, vec![0, 1, 2, 3, 0, 1, 2, 3]);
    }

    #[test]
    fn a_wide_block_uses_the_whole_host_space() {
        // A /48 leaves 80 host bits. A 64-bit fingerprint would leave the top
        // 16 of them permanently zero; the 128-bit one must reach them.
        let cidr = "2001:db8::/48".parse::<IpCidr>().unwrap();
        let reaches_high_bits = (0..256).any(|index| {
            let address = derive_address(cidr, SEED, "alice", &format!("s{index}"), 3_600, 0);
            let IpAddr::V6(address) = address else {
                panic!("expected IPv6");
            };
            u128::from(address) >> 64 != 0
        });
        assert!(reaches_high_bits, "the top host bits were never used");
    }

    #[test]
    fn distinct_sessions_rarely_collide_in_a_large_block() {
        // 1000 sessions over 65535 hosts: the birthday bound predicts a handful
        // of collisions, far below this floor.
        let cidr = "10.6.0.0/16".parse().unwrap();
        let distinct = (0..1000)
            .map(|n| derive_address(cidr, SEED, "alice", &format!("s{n}"), 3_600, 0))
            .collect::<std::collections::HashSet<_>>();
        assert!(distinct.len() > 900, "only {} distinct", distinct.len());
    }
}
