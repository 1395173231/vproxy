//! Stateless sticky proxy leases.
//!
//! A dedicated listener authenticates every caller against one shared secret and
//! reads the requested behaviour out of the username:
//!
//! ```text
//! user_<id>-session_<sid>-lifetime_<dur>-number_<n>
//! ```
//!
//! `user_` namespaces the lease, `session_` pins it, `lifetime_` sets the
//! wall-clock window it is derived for, and `number_` sizes the pool the
//! session rotates through.
//!
//! Nothing is stored: the leased address is derived as
//! `H(seed, user, session, window, index)` mapped into the CIDR (see
//! [`derive`]), so the same username yields the same address in every process
//! and across restarts, with no lease file and no in-memory table.

mod derive;
mod lease;
mod username;

use std::sync::Arc;

pub use self::{
    lease::{Limits, StickyAllocator},
    username::{Lifetime, ParseError, parse_lifetime},
};
use crate::ext::Extension;

/// Compile-time fixed seed for the address derivation, overridable with
/// `--sticky-seed`.
///
/// Changing the seed remaps every lease at once, which is the supported way to
/// rotate an entire deployment away from a leaked address mapping.
pub const DEFAULT_SEED: u64 = 0x7670_726f_7879_3031;

/// Why a sticky request was turned away.
#[derive(Debug, thiserror::Error)]
pub enum StickyError {
    #[error("invalid sticky username: {0}")]
    Malformed(#[from] ParseError),
    #[error("incorrect sticky secret")]
    Unauthorized,
}

/// Authenticates sticky callers and resolves them to a derived source address.
pub struct StickyAuth {
    secret: String,
    allocator: Arc<StickyAllocator>,
}

impl StickyAuth {
    /// Builds an authenticator over `allocator`, guarded by `secret`.
    pub fn new(secret: String, allocator: Arc<StickyAllocator>) -> Self {
        StickyAuth { secret, allocator }
    }

    /// Returns the underlying allocator.
    pub fn allocator(&self) -> &Arc<StickyAllocator> {
        &self.allocator
    }

    /// Verifies `password` and resolves `username` into an outbound binding.
    ///
    /// The secret is checked first so an unauthenticated caller can neither probe
    /// the username grammar nor resolve leases.
    pub fn authenticate(&self, username: &str, password: &str) -> Result<Extension, StickyError> {
        if !ct_eq(password, &self.secret) {
            return Err(StickyError::Unauthorized);
        }

        let limits = self.allocator.limits();
        let spec = username::parse(username, limits.default_lifetime, limits.max_ips)?;

        Ok(self.allocator.acquire(&spec))
    }
}

/// Compares two secrets without an early return on the first differing byte.
///
/// The lengths are allowed to short-circuit: that leaks only how long the
/// candidate is, which is of far less use to an attacker than the position of
/// the first mismatching byte.
pub(crate) fn ct_eq(candidate: &str, expected: &str) -> bool {
    let (candidate, expected) = (candidate.as_bytes(), expected.as_bytes());
    if candidate.len() != expected.len() {
        return false;
    }

    // Accumulating the differences keeps the work independent of where a
    // mismatch falls.
    let mut difference = 0u8;
    for (left, right) in candidate.iter().zip(expected) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn auth() -> StickyAuth {
        let limits = Limits {
            default_lifetime: Lifetime::Expiring(Duration::from_secs(600)),
            max_ips: 64,
        };
        let allocator = StickyAllocator::new(
            "10.9.0.0/16".parse().expect("valid CIDR"),
            limits,
            DEFAULT_SEED,
        );
        StickyAuth::new("s3cret".to_owned(), Arc::new(allocator))
    }

    #[test]
    fn ct_eq_matches_string_equality() {
        assert!(ct_eq("", ""));
        assert!(ct_eq("s3cret", "s3cret"));
        assert!(!ct_eq("s3cret", "s3cres"));
        assert!(!ct_eq("s3cre", "s3cret"));
        assert!(!ct_eq("", "s3cret"));
    }

    #[test]
    fn rejects_a_wrong_secret_before_parsing_the_username() {
        // The username is nonsense, so a parse-first implementation would report
        // a grammar error and reveal that the secret check had not run.
        let error = auth()
            .authenticate("not-a-valid-spec", "wrong")
            .expect_err("must reject");
        assert!(matches!(error, StickyError::Unauthorized));
    }

    #[test]
    fn rejects_a_malformed_username() {
        let error = auth()
            .authenticate("session_only", "s3cret")
            .expect_err("must reject");
        assert!(matches!(error, StickyError::Malformed(_)));
    }

    #[test]
    fn resolves_an_authorized_caller_to_a_bound_address() {
        let extension = auth()
            .authenticate("user_alice-session_a1-lifetime_1h", "s3cret")
            .expect("accepted");
        assert!(matches!(extension, Extension::Bound(_)));
    }

    #[test]
    fn a_username_without_a_session_asks_for_rotation() {
        let extension = auth()
            .authenticate("user_alice", "s3cret")
            .expect("accepted");
        assert!(matches!(extension, Extension::None));
    }
}
