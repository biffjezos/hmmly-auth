//! The single error type shared by every hmmly-auth crate.

use std::fmt;

/// Every failure the library can report. Carries a stable [`code`](Error::code) and an HTTP
/// [`status`](Error::status), never user-facing text; applications map codes to messages.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// No bearer token was presented.
    NoToken,
    /// Bad signature, expired or malformed token.
    TokenInvalid,
    /// The token version no longer matches, or the account is gone.
    TokenRevoked,
    /// The session is locked and the caller's policy does not allow locked sessions.
    SessionLocked,
    /// No service token was presented.
    NoServiceToken,
    /// The service token is invalid or expired.
    ServiceTokenInvalid,
    /// A valid token whose role is not `service`.
    NotServiceToken,
    /// No identity assertion was presented.
    NoAssertion,
    /// The assertion is invalid, expired, for another audience or of the wrong type.
    AssertionInvalid,
    /// The attestation is invalid, expired, not yet valid, for another audience, too long-lived or of the wrong type.
    AttestationInvalid,
    /// The attestation was already used once.
    AttestationUsed,
    /// A policy refused the caller; carries the policy's own stable code.
    Denied(&'static str),
    /// A base64 or OPAQUE message did not parse; carries the field name.
    Malformed(&'static str),
    /// Unknown, used or expired OPAQUE state token.
    LoginSessionExpired,
    /// The login proof failed.
    InvalidCredentials,
    /// Over a rate limit; wait `retry_after_secs` before trying again.
    RateLimited {
        /// Whole seconds to wait (at least 1).
        retry_after_secs: u64,
    },
    /// The proof of the current password failed during a password change.
    InvalidCurrentPassword,
    /// The account has no OPAQUE record.
    NoCredential,
    /// Too many failed attempts.
    LockedOut,
    /// Store or crypto failure. The detail is for the application's logs and is never sent to clients.
    Internal(String),
}

impl Error {
    /// Wrap a store or crypto failure.
    pub fn internal(cause: impl fmt::Display) -> Self {
        Self::Internal(cause.to_string())
    }

    /// The stable machine-readable code.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoToken => "NO_TOKEN",
            Self::TokenInvalid => "TOKEN_INVALID",
            Self::TokenRevoked => "TOKEN_REVOKED",
            Self::SessionLocked => "SESSION_LOCKED",
            Self::NoServiceToken => "NO_SERVICE_TOKEN",
            Self::ServiceTokenInvalid => "SERVICE_TOKEN_INVALID",
            Self::NotServiceToken => "NOT_SERVICE_TOKEN",
            Self::NoAssertion => "NO_ASSERTION",
            Self::AssertionInvalid => "ASSERTION_INVALID",
            Self::AttestationInvalid => "ATTESTATION_INVALID",
            Self::AttestationUsed => "ATTESTATION_USED",
            Self::Denied(code) => code,
            Self::Malformed(_) => "MALFORMED_MESSAGE",
            Self::LoginSessionExpired => "LOGIN_SESSION_EXPIRED",
            Self::InvalidCredentials => "INVALID_CREDENTIALS",
            Self::InvalidCurrentPassword => "INVALID_CURRENT_PASSWORD",
            Self::NoCredential => "NO_CREDENTIAL",
            Self::LockedOut => "LOCKED_OUT",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::Internal(_) => "INTERNAL",
        }
    }

    /// The HTTP status an application should answer with.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::NoToken
            | Self::TokenInvalid
            | Self::TokenRevoked
            | Self::NoServiceToken
            | Self::ServiceTokenInvalid
            | Self::NoAssertion
            | Self::AssertionInvalid
            | Self::AttestationInvalid
            | Self::AttestationUsed
            | Self::InvalidCredentials => 401,
            Self::NotServiceToken | Self::SessionLocked | Self::Denied(_) | Self::InvalidCurrentPassword => 403,
            Self::Malformed(_) | Self::LoginSessionExpired => 400,
            Self::NoCredential => 404,
            Self::LockedOut | Self::RateLimited { .. } => 429,
            Self::Internal(_) => 500,
        }
    }

    /// The offending field of a [`Error::Malformed`] message, if any.
    #[must_use]
    pub fn field(&self) -> Option<&'static str> {
        match self {
            Self::Malformed(field) => Some(field),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    /// Prints the code only, so formatting an error can never leak detail.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for Error {}
