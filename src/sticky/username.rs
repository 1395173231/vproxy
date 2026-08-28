//! Parser for sticky proxy usernames.
//!
//! Grammar: `user_<id>-session_<sid>-lifetime_<dur>-number_<n>`
//!
//! Fields are separated by `-` and each field splits on its *first* `_`, so a
//! value may contain `_` (`user_a_b` yields the id `a_b`) but never `-`.
//! Fields may appear in any order. `user_` is the only required field.
//!
//! `lifetime_` selects the wall-clock window the lease is derived for (aligned
//! to the epoch, like the `-ttl-` extension), not a deadline measured from
//! first use; see the module docs of `sticky` for the full derivation.

use std::time::Duration;

/// Longest accepted `user_` / `session_` value.
///
/// Callers mint these freely and they feed the derivation on every request,
/// so the input size stays bounded.
const MAX_ID_LEN: usize = 64;

/// Upper bound for `lifetime_`, guarding against absurd or overflowing values.
const MAX_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// How long a lease is held.
///
/// An expiring lease belongs to the wall-clock window of this length that
/// covers the request; a permanent one is derived without any time component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lifetime {
    /// The lease rotates when the wall-clock window of this length rolls over.
    Expiring(Duration),
    /// Never rotates.
    Permanent,
}

/// A parsed sticky username.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StickySpec {
    /// Isolation namespace. Two users never share leased addresses.
    pub user: Box<str>,
    /// Wall-clock window the lease is derived for. `None` requests a fresh
    /// address per connection.
    pub session: Option<Box<str>>,
    /// Window length of the lease.
    pub lifetime: Lifetime,
    /// Pool size: addresses derived per window, rotated through.
    pub number: usize,
}

/// Reasons a sticky username is rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("field {0:?} is missing a '_' separator")]
    MalformedField(String),
    #[error("unknown field key {0:?}")]
    UnknownKey(String),
    #[error("duplicate field key {0:?}")]
    DuplicateKey(&'static str),
    #[error("missing required field 'user_'")]
    MissingUser,
    #[error("{0} value is empty")]
    EmptyValue(&'static str),
    #[error("{0} value exceeds {MAX_ID_LEN} characters")]
    IdTooLong(&'static str),
    #[error("{0} value contains a control character")]
    ControlCharacter(&'static str),
    #[error("invalid lifetime {0:?}")]
    InvalidLifetime(String),
    #[error("invalid number {0:?}")]
    InvalidNumber(String),
}

/// Parses `username`, applying `default_lifetime` when `lifetime_` is absent and
/// clamping `number_` to `max_ips`.
pub fn parse(
    username: &str,
    default_lifetime: Lifetime,
    max_ips: usize,
) -> Result<StickySpec, ParseError> {
    let mut user = None;
    let mut session = None;
    let mut lifetime = None;
    let mut number = None;

    for field in username.split('-') {
        // Skip the empty segments produced by a leading, trailing or doubled '-'.
        if field.is_empty() {
            continue;
        }

        let (key, value) = field
            .split_once('_')
            .ok_or_else(|| ParseError::MalformedField(field.to_owned()))?;

        match key {
            "user" => set(&mut user, "user", validate_id("user", value)?)?,
            "session" => set(&mut session, "session", validate_id("session", value)?)?,
            "lifetime" => set(&mut lifetime, "lifetime", parse_lifetime(value)?)?,
            "number" => set(&mut number, "number", parse_number(value, max_ips)?)?,
            _ => return Err(ParseError::UnknownKey(key.to_owned())),
        }
    }

    Ok(StickySpec {
        user: user.ok_or(ParseError::MissingUser)?,
        session,
        lifetime: lifetime.unwrap_or(default_lifetime),
        number: number.unwrap_or(1),
    })
}

/// Stores `value` in `slot`, rejecting a key that appeared twice.
fn set<T>(slot: &mut Option<T>, key: &'static str, value: T) -> Result<(), ParseError> {
    if slot.replace(value).is_some() {
        return Err(ParseError::DuplicateKey(key));
    }
    Ok(())
}

/// Validates a `user_` / `session_` value.
///
/// Control characters are rejected so an identifier cannot inject a line into
/// the logs, and the length bound keeps the derivation input small.
fn validate_id(key: &'static str, value: &str) -> Result<Box<str>, ParseError> {
    if value.is_empty() {
        return Err(ParseError::EmptyValue(key));
    }
    if value.chars().count() > MAX_ID_LEN {
        return Err(ParseError::IdTooLong(key));
    }
    if value.chars().any(char::is_control) {
        return Err(ParseError::ControlCharacter(key));
    }
    Ok(value.into())
}

/// Parses a lifetime such as `30s`, `10m`, `1h`, `7d`, a bare second count, or
/// one of the permanent spellings.
///
/// The value selects the wall-clock window the lease is derived for. Also used
/// as the `--sticky-lifetime` command line value parser.
pub fn parse_lifetime(value: &str) -> Result<Lifetime, ParseError> {
    if matches!(value, "forever" | "permanent" | "inf") {
        return Ok(Lifetime::Permanent);
    }

    let invalid = || ParseError::InvalidLifetime(value.to_owned());
    let (digits, unit) = match value.as_bytes().last() {
        Some(b's') => (&value[..value.len() - 1], 1),
        Some(b'm') => (&value[..value.len() - 1], 60),
        Some(b'h') => (&value[..value.len() - 1], 60 * 60),
        Some(b'd') => (&value[..value.len() - 1], 24 * 60 * 60),
        // A bare number is a second count.
        Some(b'0'..=b'9') => (value, 1),
        _ => return Err(invalid()),
    };

    let seconds = digits
        .parse::<u64>()
        .map_err(|_| invalid())?
        .checked_mul(unit)
        .ok_or_else(invalid)?;

    // A zero lifetime would expire instantly, which is never what a caller
    // means; every spelling of it requests a permanent lease.
    if seconds == 0 {
        return Ok(Lifetime::Permanent);
    }

    Ok(Lifetime::Expiring(
        Duration::from_secs(seconds).min(MAX_LIFETIME),
    ))
}

/// Parses a pool size, clamping it to `max_ips`.
fn parse_number(value: &str, max_ips: usize) -> Result<usize, ParseError> {
    let number = value
        .parse::<usize>()
        .map_err(|_| ParseError::InvalidNumber(value.to_owned()))?;

    if number == 0 {
        return Err(ParseError::InvalidNumber(value.to_owned()));
    }

    Ok(number.min(max_ips.max(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT: Lifetime = Lifetime::Expiring(Duration::from_secs(600));

    fn spec(username: &str) -> Result<StickySpec, ParseError> {
        parse(username, DEFAULT, 64)
    }

    #[test]
    fn parses_every_field() {
        let parsed = spec("user_zxklcnasdld-session_l2ljz4cm-lifetime_1h-number_10")
            .expect("valid username");
        assert_eq!(&*parsed.user, "zxklcnasdld");
        assert_eq!(parsed.session.as_deref(), Some("l2ljz4cm"));
        assert_eq!(
            parsed.lifetime,
            Lifetime::Expiring(Duration::from_secs(3600))
        );
        assert_eq!(parsed.number, 10);
    }

    #[test]
    fn field_order_does_not_matter() {
        let ordered = spec("user_a-session_b-lifetime_1h-number_3").expect("valid username");
        let shuffled = spec("number_3-lifetime_1h-user_a-session_b").expect("valid username");
        assert_eq!(ordered, shuffled);
    }

    #[test]
    fn applies_defaults_for_absent_fields() {
        let parsed = spec("user_a").expect("valid username");
        assert_eq!(parsed.session, None);
        assert_eq!(parsed.lifetime, DEFAULT);
        assert_eq!(parsed.number, 1);
    }

    #[test]
    fn value_may_contain_underscores() {
        let parsed = spec("user_a_b_c").expect("valid username");
        assert_eq!(&*parsed.user, "a_b_c");
    }

    #[test]
    fn rejects_a_typo_instead_of_silently_defaulting() {
        assert_eq!(
            spec("user_a-lifetimee_1h"),
            Err(ParseError::UnknownKey("lifetimee".to_owned()))
        );
    }

    #[test]
    fn rejects_malformed_duplicate_and_missing_fields() {
        assert_eq!(
            spec("user_a-session"),
            Err(ParseError::MalformedField("session".to_owned()))
        );
        assert_eq!(spec("user_a-user_b"), Err(ParseError::DuplicateKey("user")));
        assert_eq!(spec("session_a"), Err(ParseError::MissingUser));
        assert_eq!(spec("user_"), Err(ParseError::EmptyValue("user")));
    }

    #[test]
    fn rejects_oversized_and_control_bearing_identifiers() {
        let long = format!("user_{}", "a".repeat(MAX_ID_LEN + 1));
        assert_eq!(spec(&long), Err(ParseError::IdTooLong("user")));

        let boundary = format!("user_{}", "a".repeat(MAX_ID_LEN));
        assert!(spec(&boundary).is_ok());

        // A tab is a control character; identifiers stay log-safe.
        assert_eq!(spec("user_a\tb"), Err(ParseError::ControlCharacter("user")));
        assert_eq!(
            spec("user_a-session_x\ny"),
            Err(ParseError::ControlCharacter("session"))
        );
    }

    #[test]
    fn parses_all_lifetime_units() {
        let cases = [
            ("30s", 30),
            ("10m", 600),
            ("1h", 3600),
            ("7d", 7 * 24 * 3600),
            ("45", 45),
        ];
        for (input, seconds) in cases {
            let parsed = spec(&format!("user_a-lifetime_{input}")).expect("valid lifetime");
            assert_eq!(
                parsed.lifetime,
                Lifetime::Expiring(Duration::from_secs(seconds)),
                "lifetime {input}"
            );
        }
    }

    #[test]
    fn every_zero_and_forever_spelling_is_permanent() {
        for input in ["0", "0s", "0h", "forever", "permanent", "inf"] {
            let parsed = spec(&format!("user_a-lifetime_{input}")).expect("valid lifetime");
            assert_eq!(parsed.lifetime, Lifetime::Permanent, "lifetime {input}");
        }
    }

    #[test]
    fn clamps_lifetime_and_rejects_nonsense() {
        let parsed = spec("user_a-lifetime_3650d").expect("valid lifetime");
        assert_eq!(parsed.lifetime, Lifetime::Expiring(MAX_LIFETIME));

        for input in ["abc", "1x", "s", "1.5h"] {
            assert_eq!(
                spec(&format!("user_a-lifetime_{input}")),
                Err(ParseError::InvalidLifetime(input.to_owned())),
                "lifetime {input}"
            );
        }
    }

    #[test]
    fn a_negative_lifetime_cannot_even_reach_the_value() {
        // '-' is the field separator, so `lifetime_-5s` splits into an empty
        // lifetime followed by a stray `5s` field. Either way it is rejected.
        assert_eq!(
            spec("user_a-lifetime_-5s"),
            Err(ParseError::InvalidLifetime(String::new()))
        );
    }

    #[test]
    fn clamps_number_to_the_configured_ceiling() {
        let parsed = parse("user_a-number_500", DEFAULT, 64).expect("valid number");
        assert_eq!(parsed.number, 64);
    }

    #[test]
    fn rejects_a_zero_or_unparsable_number() {
        assert_eq!(
            spec("user_a-number_0"),
            Err(ParseError::InvalidNumber("0".to_owned()))
        );
        assert_eq!(
            spec("user_a-number_x"),
            Err(ParseError::InvalidNumber("x".to_owned()))
        );
    }
}
