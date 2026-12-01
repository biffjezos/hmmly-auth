//! The client side of the protocol, shared by the WASM build and by tests.
//! One [`Client`] holds the state between a `*_start` and its `*_finish`.

use std::fmt;

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters,
    CredentialResponse, RegistrationResponse, rand::rngs::OsRng,
};

use crate::{DefaultCs, PasswordPolicy, PolicyViolation, wire};

/// Why a client step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientError {
    /// Registration was attempted before a [`PasswordPolicy`] was set.
    NoPolicy,
    /// The new password breaks the policy.
    Policy(PolicyViolation),
    /// `*_finish` was called without the matching `*_start`.
    NoRegistration,
    /// `login_finish` was called without `login_start`.
    NoLogin,
    /// The login proof failed: wrong password (or unknown account).
    WrongPassword,
    /// Bad base64 or protocol error; carries the underlying message.
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPolicy => f.write_str("NO_PASSWORD_POLICY"),
            Self::Policy(violation) => f.write_str(violation.code()),
            Self::NoRegistration => f.write_str("no registration in progress — call register_start first"),
            Self::NoLogin => f.write_str("no login in progress — call login_start first"),
            Self::WrongPassword => f.write_str("Incorrect password."),
            Self::Protocol(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ClientError {}

fn protocol(cause: impl fmt::Display) -> ClientError {
    ClientError::Protocol(cause.to_string())
}

/// What a successful login yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginProof {
    /// Base64 message to send to the server.
    pub finalization: String,
    /// Base64 export key; stays on the client (e.g. to protect local data).
    pub export_key: String,
}

/// What a finished registration yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationResult {
    /// Base64 message to send to the server, which stores the record from it.
    pub upload: String,
    /// Base64 export key; stays on the client. It is the same key every later login returns, until the next
    /// registration (a password change) replaces it.
    pub export_key: String,
}

/// In-progress client state. Holds at most one registration and one login, and the password policy
/// that registration (which includes a password change) must satisfy.
#[derive(Default)]
pub struct Client {
    policy: Option<PasswordPolicy>,
    registration: Option<ClientRegistration<DefaultCs>>,
    login: Option<ClientLogin<DefaultCs>>,
}

impl Client {
    /// A client with nothing in progress.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the rule every new password must satisfy. Registration refuses to start until this was called,
    /// so a consumer cannot forget the rule.
    pub fn set_password_policy(&mut self, policy: PasswordPolicy) {
        self.policy = Some(policy);
    }

    /// Check a new password against the policy without starting anything.
    pub fn check_new_password(&self, password: &[u8]) -> Result<(), ClientError> {
        self.policy.ok_or(ClientError::NoPolicy)?.check(password).map_err(ClientError::Policy)
    }

    /// Start registration; returns the base64 request for the server. Needs a policy, and a password that meets it.
    pub fn register_start(&mut self, password: &[u8]) -> Result<String, ClientError> {
        self.check_new_password(password)?;
        let started = ClientRegistration::<DefaultCs>::start(&mut OsRng, password).map_err(protocol)?;
        self.registration = Some(started.state);
        Ok(wire::encode(started.message.serialize()))
    }

    /// Finish registration with the server's base64 response; returns the base64 upload to store.
    /// The password is checked again: it is passed in again here, so it could differ from the one checked at the start.
    pub fn register_finish(&mut self, password: &[u8], response: &str) -> Result<String, ClientError> {
        self.register_finish_with_key(password, response).map(|result| result.upload)
    }

    /// Like [`Client::register_finish`], and also returns the export key. Use it when something on the client is
    /// protected with the export key (for example a wrapped private key): at registration and at a password change
    /// the new key is only available from this call.
    pub fn register_finish_with_key(
        &mut self,
        password: &[u8],
        response: &str,
    ) -> Result<RegistrationResult, ClientError> {
        self.check_new_password(password)?;
        let response = RegistrationResponse::<DefaultCs>::deserialize(&wire::decode(response).map_err(protocol)?)
            .map_err(protocol)?;
        let state = self.registration.take().ok_or(ClientError::NoRegistration)?;
        let finished = state
            .finish(&mut OsRng, password, response, ClientRegistrationFinishParameters::default())
            .map_err(protocol)?;
        Ok(RegistrationResult {
            upload: wire::encode(finished.message.serialize()),
            export_key: wire::encode(finished.export_key.as_slice()),
        })
    }

    /// Start login; returns the base64 request for the server.
    pub fn login_start(&mut self, password: &[u8]) -> Result<String, ClientError> {
        let started = ClientLogin::<DefaultCs>::start(&mut OsRng, password).map_err(protocol)?;
        self.login = Some(started.state);
        Ok(wire::encode(started.message.serialize()))
    }

    /// Finish login with the server's base64 response.
    pub fn login_finish(&mut self, password: &[u8], response: &str) -> Result<LoginProof, ClientError> {
        let response = CredentialResponse::<DefaultCs>::deserialize(&wire::decode(response).map_err(protocol)?)
            .map_err(protocol)?;
        let state = self.login.take().ok_or(ClientError::NoLogin)?;
        let finished = state
            .finish(&mut OsRng, password, response, ClientLoginFinishParameters::default())
            .map_err(|_| ClientError::WrongPassword)?;
        Ok(LoginProof {
            finalization: wire::encode(finished.message.serialize()),
            export_key: wire::encode(finished.export_key.as_slice()),
        })
    }
}
