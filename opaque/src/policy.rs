//! The password rule a client enforces before it sets or changes a password.
//!
//! Passwords never reach the server (OPAQUE), so only the client can enforce a rule. It guards
//! an honest app against forgetting the rule; a modified client can skip it. The protection against
//! weak passwords that holds regardless is the key stretching (Argon2) and rate limiting.

use std::{fmt, ops::RangeInclusive};

/// The values allowed for a configured minimum length.
pub const MIN_LENGTH_BOUNDS: RangeInclusive<usize> = 8..=128;
/// The largest maximum length a policy may set.
pub const MAX_LENGTH_LIMIT: usize = 1024;

/// A minimum length (and optional maximum), counted in Unicode scalar values of the password as typed.
/// The password is not trimmed or normalized: normalizing would change the bytes, hence the derived keys,
/// and lock out users who typed the other form. Applications decide that before calling the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordPolicy {
    min: usize,
    max: Option<usize>,
}

/// The configured bounds are not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPolicy;

impl fmt::Display for InvalidPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "INVALID_PASSWORD_POLICY: min must be {MIN_LENGTH_BOUNDS:?}, max between min and {MAX_LENGTH_LIMIT}")
    }
}

impl std::error::Error for InvalidPolicy {}

/// Why a password was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyViolation {
    /// Fewer characters than the minimum.
    TooShort,
    /// More characters than the maximum.
    TooLong,
    /// Not valid UTF-8, so it cannot be counted.
    NotText,
    /// Refused by an application-supplied denylist.
    Denied,
}

impl PolicyViolation {
    /// The stable code (also what the browser client throws).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::TooShort => "PASSWORD_TOO_SHORT",
            Self::TooLong => "PASSWORD_TOO_LONG",
            Self::NotText => "PASSWORD_NOT_TEXT",
            Self::Denied => "PASSWORD_DENIED",
        }
    }
}

impl PasswordPolicy {
    /// A policy with `min` characters minimum (8 to 128) and an optional `max` (at least `min`, at most 1024).
    pub fn new(min: usize, max: Option<usize>) -> Result<Self, InvalidPolicy> {
        let max_ok = max.is_none_or(|max| (min..=MAX_LENGTH_LIMIT).contains(&max));
        if MIN_LENGTH_BOUNDS.contains(&min) && max_ok { Ok(Self { min, max }) } else { Err(InvalidPolicy) }
    }

    /// The minimum length.
    #[must_use]
    pub fn min(&self) -> usize {
        self.min
    }

    /// The maximum length, if any.
    #[must_use]
    pub fn max(&self) -> Option<usize> {
        self.max
    }

    /// Check a password given as UTF-8 bytes.
    pub fn check(&self, password: &[u8]) -> Result<(), PolicyViolation> {
        let length = std::str::from_utf8(password).map_err(|_| PolicyViolation::NotText)?.chars().count();
        if length < self.min {
            Err(PolicyViolation::TooShort)
        } else if self.max.is_some_and(|max| length > max) {
            Err(PolicyViolation::TooLong)
        } else {
            Ok(())
        }
    }
}
