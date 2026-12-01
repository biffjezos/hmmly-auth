//! The client side of the protocol, shared by the WASM build and by tests.
//! One [`Client`] holds the state between a `*_start` and its `*_finish`.

use std::fmt;

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters,
    CredentialResponse, RegistrationResponse, rand::rngs::OsRng,
};

use crate::{DefaultCs, wire};

/// Why a client step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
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

/// In-progress client state. Holds at most one registration and one login.
#[derive(Default)]
pub struct Client {
    registration: Option<ClientRegistration<DefaultCs>>,
    login: Option<ClientLogin<DefaultCs>>,
}

impl Client {
    /// A client with nothing in progress.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Start registration; returns the base64 request for the server.
    pub fn register_start(&mut self, password: &[u8]) -> Result<String, ClientError> {
        let started = ClientRegistration::<DefaultCs>::start(&mut OsRng, password).map_err(protocol)?;
        self.registration = Some(started.state);
        Ok(wire::encode(started.message.serialize()))
    }

    /// Finish registration with the server's base64 response; returns the base64 upload to store.
    pub fn register_finish(&mut self, password: &[u8], response: &str) -> Result<String, ClientError> {
        let response = RegistrationResponse::<DefaultCs>::deserialize(&wire::decode(response).map_err(protocol)?)
            .map_err(protocol)?;
        let state = self.registration.take().ok_or(ClientError::NoRegistration)?;
        let finished = state
            .finish(&mut OsRng, password, response, ClientRegistrationFinishParameters::default())
            .map_err(protocol)?;
        Ok(wire::encode(finished.message.serialize()))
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
