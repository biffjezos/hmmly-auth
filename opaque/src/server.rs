//! The server side of register, login and password change.

use std::time::Duration;

use hmmly_auth_core::{Error, Reauthenticated};
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload, ServerLogin,
    ServerLoginParameters, ServerRegistration, ServerSetup,
    rand::{RngCore, rngs::OsRng},
};

use crate::{AttemptStore, CredentialStore, DefaultCs, Identifier, Lockout, Lockouts, SessionStore, wire};

/// How long a started login or password change can be finished.
const SESSION_TTL: Duration = Duration::from_secs(120);
const LOGIN_FLOW: u8 = 1;
const PASSWORD_FLOW: u8 = 2;
const REAUTH_FLOW: u8 = 3;

/// Generate fresh server setup bytes (keys and OPRF seed). Persist them as a secret and hand
/// them to [`OpaqueServer::new`]; losing them invalidates every record.
#[must_use]
pub fn new_setup() -> Vec<u8> {
    ServerSetup::<DefaultCs>::new(&mut OsRng).serialize().to_vec()
}

/// The server's first login message and the token that ties it to the second.
#[derive(Debug, Clone)]
pub struct LoginChallenge {
    /// Base64 credential response for the client.
    pub response: String,
    /// One-time token the client sends back with its proof.
    pub state_token: String,
}

/// The server's first password-change message.
#[derive(Debug, Clone)]
pub struct PasswordChallenge {
    /// Base64 credential response (proof of the current password).
    pub credential_response: String,
    /// Base64 registration response (the new password).
    pub registration_response: String,
    /// One-time token the client sends back with its proof and upload.
    pub state_token: String,
}

/// Runs the OPAQUE flows over the application's stores.
pub struct OpaqueServer<C, S, A> {
    setup: ServerSetup<DefaultCs>,
    credentials: C,
    sessions: S,
    attempts: A,
    lockouts: Lockouts,
}

impl<C: CredentialStore, S: SessionStore, A: AttemptStore> OpaqueServer<C, S, A> {
    /// `setup` is the serialized server setup (see [`new_setup`]), handed in by the application.
    pub fn new(setup: &[u8], credentials: C, sessions: S, attempts: A, lockouts: Lockouts) -> Result<Self, Error> {
        let setup = ServerSetup::deserialize(setup).map_err(Error::internal)?;
        Ok(Self { setup, credentials, sessions, attempts, lockouts })
    }

    /// First registration message. Returns the base64 response for the client.
    pub fn register_start(&self, identifier: &Identifier, request: &str) -> Result<String, Error> {
        let request = message("registrationRequest", request, RegistrationRequest::<DefaultCs>::deserialize)?;
        let started = ServerRegistration::<DefaultCs>::start(&self.setup, request, identifier.as_bytes())
            .map_err(Error::internal)?;
        Ok(wire::encode(started.message.serialize()))
    }

    /// Second registration message. Returns the record to store with the new account.
    pub fn register_finish(&self, upload: &str) -> Result<Vec<u8>, Error> {
        let upload = message("registrationUpload", upload, RegistrationUpload::<DefaultCs>::deserialize)?;
        Ok(ServerRegistration::<DefaultCs>::finish(upload).serialize().to_vec())
    }

    /// First login message. Unknown identifiers get an indistinguishable dummy response.
    pub async fn login_start(&self, identifier: &Identifier, request: &str) -> Result<LoginChallenge, Error> {
        let request = message("credentialRequest", request, CredentialRequest::<DefaultCs>::deserialize)?;
        let lock_key = format!("login:{}", hex::encode(identifier.as_bytes()));
        self.ensure_unlocked(self.lockouts.login, &lock_key).await?;

        let credential = self.credentials.by_identifier(identifier).await?;
        let record = credential.as_ref().and_then(|c| ServerRegistration::<DefaultCs>::deserialize(&c.record).ok());
        let account = credential.map(|c| c.account).unwrap_or_default();
        self.challenge(LOGIN_FLOW, record, request, identifier.as_bytes(), &account, &lock_key).await
    }

    /// First message of a re-authentication: a login challenge for a session that already exists, under the
    /// account's own stored identifier, so the person types only the password. `account` is the session's `sub`,
    /// never client input. Finish with [`OpaqueServer::reauth_finish`]; the client side is the ordinary login.
    pub async fn reauth_start(&self, account: &str, request: &str) -> Result<LoginChallenge, Error> {
        let request = message("credentialRequest", request, CredentialRequest::<DefaultCs>::deserialize)?;
        let lock_key = format!("pw:{account}");
        self.ensure_unlocked(self.lockouts.current_password, &lock_key).await?;

        let credential = self.credentials.by_account(account).await?.ok_or(Error::NoCredential)?;
        let record = ServerRegistration::<DefaultCs>::deserialize(&credential.record).map_err(Error::internal)?;
        self.challenge(REAUTH_FLOW, Some(record), request, credential.identifier.as_bytes(), account, &lock_key).await
    }

    /// Second message of a re-authentication: the [`Reauthenticated`] proof only if the proof of the password of
    /// `account` verifies and the state was started for that same account. The caller then refreshes the session
    /// with it (`Claims::reauthenticated`) and, if the session was locked, unlocks it in its own store.
    pub async fn reauth_finish(
        &self,
        account: &str,
        state_token: &str,
        finalization: &str,
    ) -> Result<Reauthenticated, Error> {
        let finalization =
            message("credentialFinalization", finalization, CredentialFinalization::<DefaultCs>::deserialize)?;
        if self.prove(REAUTH_FLOW, account, state_token, finalization).await? {
            Ok(Reauthenticated::new(account))
        } else {
            Err(Error::InvalidCurrentPassword)
        }
    }

    /// Second login message. Returns the account id once the proof verifies.
    pub async fn login_finish(&self, state_token: &str, finalization: &str) -> Result<String, Error> {
        let (state, account, lock_key) = self.unpark(LOGIN_FLOW, state_token).await?;
        let finalization =
            message("credentialFinalization", finalization, CredentialFinalization::<DefaultCs>::deserialize)?;
        // Verify even for an unknown account, so both paths do the same work.
        let proven = verify(&state, finalization) && !account.is_empty();
        self.settle(self.lockouts.login, &lock_key, proven).await?;
        if proven { Ok(account) } else { Err(Error::InvalidCredentials) }
    }

    /// First password-change message: a login challenge for the current password and a
    /// registration response for the new one, both under the account's stored identifier.
    pub async fn change_password_start(
        &self,
        account: &str,
        credential_request: &str,
        registration_request: &str,
    ) -> Result<PasswordChallenge, Error> {
        let registration_request =
            message("registrationRequest", registration_request, RegistrationRequest::<DefaultCs>::deserialize)?;
        let credential_request =
            message("credentialRequest", credential_request, CredentialRequest::<DefaultCs>::deserialize)?;
        let lock_key = format!("pw:{account}");
        self.ensure_unlocked(self.lockouts.current_password, &lock_key).await?;

        let credential = self.credentials.by_account(account).await?.ok_or(Error::NoCredential)?;
        let record = ServerRegistration::<DefaultCs>::deserialize(&credential.record).map_err(Error::internal)?;
        let identifier = credential.identifier.as_bytes();
        let login =
            self.challenge(PASSWORD_FLOW, Some(record), credential_request, identifier, account, &lock_key).await?;
        let registration = ServerRegistration::<DefaultCs>::start(&self.setup, registration_request, identifier)
            .map_err(Error::internal)?;
        Ok(PasswordChallenge {
            credential_response: login.response,
            registration_response: wire::encode(registration.message.serialize()),
            state_token: login.state_token,
        })
    }

    /// Second password-change message. Returns the new record to store, but only if the proof of
    /// the current password verifies.
    pub async fn change_password_finish(
        &self,
        account: &str,
        state_token: &str,
        finalization: &str,
        upload: &str,
    ) -> Result<Vec<u8>, Error> {
        let upload = message("registrationUpload", upload, RegistrationUpload::<DefaultCs>::deserialize)?;
        let finalization =
            message("credentialFinalization", finalization, CredentialFinalization::<DefaultCs>::deserialize)?;
        if self.prove(PASSWORD_FLOW, account, state_token, finalization).await? {
            Ok(ServerRegistration::<DefaultCs>::finish(upload).serialize().to_vec())
        } else {
            Err(Error::InvalidCurrentPassword)
        }
    }

    /// Start a login of `flow` and park its state: the first message of login, re-authentication and
    /// password change.
    async fn challenge(
        &self,
        flow: u8,
        record: Option<ServerRegistration<DefaultCs>>,
        request: CredentialRequest<DefaultCs>,
        identifier: &[u8],
        account: &str,
        lock_key: &str,
    ) -> Result<LoginChallenge, Error> {
        let started = ServerLogin::<DefaultCs>::start(
            &mut OsRng,
            &self.setup,
            record,
            request,
            identifier,
            ServerLoginParameters::default(),
        )
        .map_err(Error::internal)?;
        let state_token = self.park(flow, &started.state.serialize(), account, lock_key).await?;
        Ok(LoginChallenge { response: wire::encode(started.message.serialize()), state_token })
    }

    /// Finish a proof of the current password of an authenticated `account` (re-authentication, password change):
    /// the state must be of `flow` and bound to `account`. Counts against the shared lockout.
    async fn prove(
        &self,
        flow: u8,
        account: &str,
        state_token: &str,
        finalization: CredentialFinalization<DefaultCs>,
    ) -> Result<bool, Error> {
        let (state, owner, lock_key) = self.unpark(flow, state_token).await?;
        if owner != account {
            return Err(Error::LoginSessionExpired);
        }
        let proven = verify(&state, finalization);
        self.settle(self.lockouts.current_password, &lock_key, proven).await?;
        Ok(proven)
    }

    async fn ensure_unlocked(&self, policy: Option<Lockout>, key: &str) -> Result<(), Error> {
        match policy {
            Some(lockout) if self.attempts.count(key).await? >= lockout.max_failures => Err(Error::LockedOut),
            _ => Ok(()),
        }
    }

    async fn settle(&self, policy: Option<Lockout>, key: &str, proven: bool) -> Result<(), Error> {
        match policy {
            Some(_) if proven => self.attempts.clear(key).await,
            Some(lockout) => self.attempts.fail(key, lockout.window).await,
            None => Ok(()),
        }
    }

    /// Store one-time state; returns its token.
    async fn park(&self, flow: u8, state: &[u8], account: &str, lock_key: &str) -> Result<String, Error> {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let value = pack(flow, [state, account.as_bytes(), lock_key.as_bytes()])?;
        self.sessions.put(&token, value, SESSION_TTL).await?;
        Ok(token)
    }

    /// Take one-time state of the given flow: `(state, account, lock key)`.
    async fn unpark(&self, flow: u8, token: &str) -> Result<(Vec<u8>, String, String), Error> {
        let value = self.sessions.take(token).await?.ok_or(Error::LoginSessionExpired)?;
        let [state, account, lock_key] = unpack(&value, flow).ok_or(Error::LoginSessionExpired)?;
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).map_err(Error::internal);
        Ok((state, text(account)?, text(lock_key)?))
    }
}

/// Decode a base64 wire field and parse it; any failure names the field.
fn message<T, E>(field: &'static str, text: &str, parse: impl FnOnce(&[u8]) -> Result<T, E>) -> Result<T, Error> {
    wire::decode(text).ok().and_then(|bytes| parse(&bytes).ok()).ok_or(Error::Malformed(field))
}

/// Check the client's proof against stored login state. Corrupt state counts as a failed proof.
fn verify(state: &[u8], finalization: CredentialFinalization<DefaultCs>) -> bool {
    ServerLogin::<DefaultCs>::deserialize(state)
        .and_then(|login| login.finish(finalization, ServerLoginParameters::default()))
        .is_ok()
}

/// `flow byte` then three length-prefixed fields.
fn pack(flow: u8, fields: [&[u8]; 3]) -> Result<Vec<u8>, Error> {
    let mut out = vec![flow];
    for field in fields {
        out.extend(u32::try_from(field.len()).map_err(Error::internal)?.to_be_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

fn unpack(bytes: &[u8], flow: u8) -> Option<[Vec<u8>; 3]> {
    let (&tag, mut rest) = bytes.split_first()?;
    if tag != flow {
        return None;
    }
    let mut fields = [Vec::new(), Vec::new(), Vec::new()];
    for field in &mut fields {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let (value, tail) = tail.split_at_checked(usize::try_from(u32::from_be_bytes(*len)).ok()?)?;
        *field = value.to_vec();
        rest = tail;
    }
    rest.is_empty().then_some(fields)
}
