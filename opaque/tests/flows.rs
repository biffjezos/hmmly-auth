//! End-to-end OPAQUE flows: a real client against the server, over in-memory stores.

use std::{sync::Mutex, time::Duration};

use hmmly_auth_core::Error;
use hmmly_auth_opaque::{
    AttemptStore, Credential, CredentialStore, HmacPepper, Identifier, IdentifierDeriver, Lockout, Lockouts,
    MemoryAttempts, MemorySessions, OpaqueServer, PolicyViolation, client::Client, client::ClientError, conformance,
    new_setup, wire,
};

/// A client with the policy registration requires (minimum 8 characters).
fn new_client() -> Client {
    let mut client = Client::new();
    client.set_password_policy(hmmly_auth_opaque::PasswordPolicy::new(8, None).unwrap());
    client
}

#[derive(Default)]
struct Credentials(Mutex<Vec<Credential>>);

impl Credentials {
    fn set(&self, account: &str, identifier: &Identifier, record: Vec<u8>) {
        let mut all = self.0.lock().unwrap();
        all.retain(|c| c.account != account);
        all.push(Credential { account: account.into(), identifier: identifier.clone(), record });
    }
}

impl CredentialStore for &Credentials {
    async fn by_identifier(&self, id: &Identifier) -> Result<Option<Credential>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|c| &c.identifier == id).cloned())
    }
    async fn by_account(&self, account: &str) -> Result<Option<Credential>, Error> {
        Ok(self.0.lock().unwrap().iter().find(|c| c.account == account).cloned())
    }
}

type Server<'a> = OpaqueServer<&'a Credentials, MemorySessions, MemoryAttempts>;

fn server(creds: &Credentials, lockouts: Lockouts) -> Server<'_> {
    OpaqueServer::new(&new_setup(), creds, MemorySessions::default(), MemoryAttempts::default(), lockouts).unwrap()
}

fn pepper() -> HmacPepper {
    HmacPepper::new(b"a-test-pepper-a-test-pepper-1234").unwrap()
}

fn register(server: &Server<'_>, creds: &Credentials, account: &str, input: &str, password: &[u8]) -> Identifier {
    let id = pepper().derive(input);
    let mut client = new_client();
    let request = client.register_start(password).unwrap();
    let response = server.register_start(&id, &request).unwrap();
    let upload = client.register_finish(password, &response).unwrap();
    creds.set(account, &id, server.register_finish(&upload).unwrap());
    id
}

/// Flip the last byte of a base64 message: a proof that no longer verifies.
fn tamper(message: &str) -> String {
    let mut bytes = wire::decode(message).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    wire::encode(bytes)
}

async fn login(server: &Server<'_>, id: &Identifier, password: &[u8]) -> Result<(String, String), Error> {
    let mut client = new_client();
    let challenge = server.login_start(id, &client.login_start(password).unwrap()).await?;
    let proof = client.login_finish(password, &challenge.response).map_err(|_| Error::InvalidCredentials)?;
    let account = server.login_finish(&challenge.state_token, &proof.finalization).await?;
    Ok((account, proof.export_key))
}

#[tokio::test]
async fn register_then_login_returns_the_account() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"correct horse");
    let (account, key) = login(&server, &id, b"correct horse").await.unwrap();
    assert_eq!(account, "acct1");
    // The export key is a function of the password, so it is stable across logins.
    assert_eq!(login(&server, &id, b"correct horse").await.unwrap().1, key);
}

#[tokio::test]
async fn wrong_password_and_unknown_identifier_fail_the_same_way() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"correct horse");
    assert_eq!(login(&server, &id, b"wrong").await, Err(Error::InvalidCredentials));
    let unknown = pepper().derive("nobody");
    assert_eq!(login(&server, &unknown, b"anything").await, Err(Error::InvalidCredentials));
}

#[tokio::test]
async fn a_tampered_proof_is_rejected_by_the_server() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"password-one");
    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(b"password-one").unwrap()).await.unwrap();
    let proof = client.login_finish(b"password-one", &challenge.response).unwrap();
    let result = server.login_finish(&challenge.state_token, &tamper(&proof.finalization)).await;
    assert_eq!(result, Err(Error::InvalidCredentials));
}

#[tokio::test]
async fn state_is_one_time_and_flows_are_separate() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"password-one");
    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(b"password-one").unwrap()).await.unwrap();
    let proof = client.login_finish(b"password-one", &challenge.response).unwrap();
    assert_eq!(server.login_finish(&challenge.state_token, &proof.finalization).await.unwrap(), "acct1");
    assert_eq!(server.login_finish(&challenge.state_token, &proof.finalization).await, Err(Error::LoginSessionExpired));
    assert_eq!(server.login_finish("unknown-token", &proof.finalization).await, Err(Error::LoginSessionExpired));

    // A login token cannot finish a password change, and the reverse.
    let mut a = new_client();
    let login_challenge = server.login_start(&id, &a.login_start(b"password-one").unwrap()).await.unwrap();
    let proof = a.login_finish(b"password-one", &login_challenge.response).unwrap();
    let mut fresh = new_client();
    let response = server.register_start(&id, &fresh.register_start(b"new-password").unwrap()).unwrap();
    let upload = fresh.register_finish(b"new-password", &response).unwrap();
    let swapped =
        server.change_password_finish("acct1", &login_challenge.state_token, &proof.finalization, &upload).await;
    assert_eq!(swapped, Err(Error::LoginSessionExpired));
}

async fn change_password(
    server: &Server<'_>,
    account: &str,
    current: &[u8],
    new: &[u8],
    tamper_proof: bool,
) -> Result<Vec<u8>, Error> {
    let mut client = new_client();
    let credential_request = client.login_start(current).unwrap();
    let registration_request = client.register_start(new).unwrap();
    let challenge = server.change_password_start(account, &credential_request, &registration_request).await?;
    let proof =
        client.login_finish(current, &challenge.credential_response).map_err(|_| Error::InvalidCurrentPassword)?;
    let upload = client.register_finish(new, &challenge.registration_response).unwrap();
    let finalization = if tamper_proof { tamper(&proof.finalization) } else { proof.finalization };
    server.change_password_finish(account, &challenge.state_token, &finalization, &upload).await
}

#[tokio::test]
async fn password_change_replaces_the_record_only_after_a_valid_proof() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"old-password");

    assert_eq!(
        change_password(&server, "acct1", b"old-password", b"new-password", true).await,
        Err(Error::InvalidCurrentPassword)
    );
    assert!(login(&server, &id, b"old-password").await.is_ok(), "a failed change leaves the old password working");

    let record = change_password(&server, "acct1", b"old-password", b"new-password", false).await.unwrap();
    creds.set("acct1", &id, record);
    assert!(login(&server, &id, b"new-password").await.is_ok());
    assert_eq!(login(&server, &id, b"old-password").await, Err(Error::InvalidCredentials));
}

#[tokio::test]
async fn password_change_state_is_bound_to_the_account() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"password-1111");
    register(&server, &creds, "acct2", "input-2", b"password-2222");
    let mut client = new_client();
    let challenge = server
        .change_password_start(
            "acct1",
            &client.login_start(b"password-1111").unwrap(),
            &client.register_start(b"x-password").unwrap(),
        )
        .await
        .unwrap();
    let proof = client.login_finish(b"password-1111", &challenge.credential_response).unwrap();
    let upload = client.register_finish(b"x-password", &challenge.registration_response).unwrap();
    let result = server.change_password_finish("acct2", &challenge.state_token, &proof.finalization, &upload).await;
    assert_eq!(result, Err(Error::LoginSessionExpired));
}

#[tokio::test]
async fn password_change_locks_out_after_repeated_bad_proofs_and_success_resets() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"old-password");
    for _ in 0..4 {
        assert_eq!(
            change_password(&server, "acct1", b"old-password", b"new-password", true).await,
            Err(Error::InvalidCurrentPassword)
        );
    }
    assert!(
        change_password(&server, "acct1", b"old-password", b"new-password", false).await.is_ok(),
        "success clears the count"
    );
    for _ in 0..5 {
        assert_eq!(
            change_password(&server, "acct1", b"old-password", b"new-password", true).await,
            Err(Error::InvalidCurrentPassword)
        );
    }
    assert_eq!(change_password(&server, "acct1", b"old-password", b"new-password", false).await, Err(Error::LockedOut));
}

#[tokio::test]
async fn login_lockout_is_opt_in_and_does_not_reveal_which_identifiers_exist() {
    let creds = Credentials::default();
    let lockouts =
        Lockouts { login: Some(Lockout { max_failures: 2, window: Duration::from_secs(60) }), ..Lockouts::default() };
    let server = server(&creds, lockouts);
    let id = register(&server, &creds, "acct1", "input-1", b"password-one");
    let unknown = pepper().derive("nobody");

    for target in [&id, &unknown] {
        for _ in 0..2 {
            let mut client = new_client();
            let challenge = server.login_start(target, &client.login_start(b"password-one").unwrap()).await.unwrap();
            let bogus = wire::encode([7u8; 64]); // well-formed (a MAC-sized value) but not a valid proof
            assert!(server.login_finish(&challenge.state_token, &bogus).await.is_err());
        }
        let blocked = server.login_start(target, &new_client().login_start(b"password-one").unwrap()).await;
        assert!(matches!(blocked, Err(Error::LockedOut)), "existing and unknown identifiers lock alike");
    }
    // Other identifiers are unaffected.
    let other = pepper().derive("someone-else");
    assert!(server.login_start(&other, &new_client().login_start(b"password-one").unwrap()).await.is_ok());

    let default_policy = Lockouts::default();
    assert!(default_policy.login.is_none() && default_policy.current_password.is_some());
}

#[tokio::test]
async fn malformed_messages_name_their_field() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = pepper().derive("x");
    assert_eq!(server.register_start(&id, "!!!not base64").unwrap_err().field(), Some("registrationRequest"));
    assert_eq!(server.register_start(&id, &wire::encode(b"garbage")).unwrap_err().field(), Some("registrationRequest"));
    assert_eq!(server.register_finish("").unwrap_err().field(), Some("registrationUpload"));
    assert_eq!(server.login_start(&id, "AAAA").await.unwrap_err().field(), Some("credentialRequest"));
}

#[test]
fn identifiers_match_the_documented_derivation() {
    // hex(HMAC-SHA256(key = "pepper", message = "prehash")), computed independently.
    let id = HmacPepper::new(b"pepper").unwrap().derive("prehash");
    assert_eq!(id.as_bytes(), b"c7e960765d00b645fd97357f26f7b449238284f16986bc1aa391466a328ab120".as_slice());
    assert_ne!(HmacPepper::new(b"other").unwrap().derive("prehash"), id);
    assert!(HmacPepper::new(b"").is_err());
}

#[test]
fn argon2_parameters_are_pinned() {
    let params = opaque_ke_argon2_defaults();
    assert_eq!(params, (19 * 1024, 2, 1), "changing these breaks every stored record");
}

fn opaque_ke_argon2_defaults() -> (u32, u32, u32) {
    let ksf = <<hmmly_auth_opaque::DefaultCs as opaque_ke::CipherSuite>::Ksf as Default>::default();
    let p = ksf.params();
    (p.m_cost(), p.t_cost(), p.p_cost())
}

#[tokio::test]
async fn memory_stores_pass_conformance() {
    conformance::sessions(&MemorySessions::default()).await;
    conformance::attempts(&MemoryAttempts::default()).await;
}

#[tokio::test]
async fn memory_sessions_refuse_to_grow_without_bound() {
    use hmmly_auth_opaque::SessionStore;
    let store = MemorySessions::new(2);
    store.put("a", vec![1], Duration::from_secs(60)).await.unwrap();
    store.put("b", vec![1], Duration::from_secs(60)).await.unwrap();
    assert!(store.put("c", vec![1], Duration::from_secs(60)).await.is_err());
    assert!(AttemptStore::count(&MemoryAttempts::default(), "x").await.is_ok());
}

#[tokio::test]
async fn registration_needs_a_policy_and_checks_the_password_at_both_steps() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = pepper().derive("policy-input");

    // Without a policy registration refuses to start, but login does not need one.
    let mut bare = Client::new();
    assert_eq!(bare.register_start(b"long-enough-password"), Err(ClientError::NoPolicy));
    assert!(bare.login_start(b"anything").is_ok());

    let mut client = new_client();
    assert_eq!(client.register_start(b"short"), Err(ClientError::Policy(PolicyViolation::TooShort)));
    let request = client.register_start(b"long-enough-password").unwrap();
    let response = server.register_start(&id, &request).unwrap();

    // The password is passed in again at the second step; swapping in a weak one there is refused too,
    // and the registration can still be finished with the right password afterwards.
    assert_eq!(client.register_finish(b"weak", &response), Err(ClientError::Policy(PolicyViolation::TooShort)));
    assert!(client.register_finish(b"long-enough-password", &response).is_ok());

    // The variant that returns the export key checks the password the same way.
    let mut keyed = new_client();
    let response = server.register_start(&id, &keyed.register_start(b"long-enough-password").unwrap()).unwrap();
    assert_eq!(keyed.register_finish_with_key(b"weak", &response), Err(ClientError::Policy(PolicyViolation::TooShort)));
    assert!(keyed.register_finish_with_key(b"long-enough-password", &response).is_ok());
}

/// Register like `register`, but also return the export key the client gets from `register_finish_with_key`.
fn register_keeping_export_key(
    server: &Server<'_>,
    creds: &Credentials,
    account: &str,
    input: &str,
    password: &[u8],
) -> (Identifier, Vec<u8>) {
    let id = pepper().derive(input);
    let mut client = new_client();
    let request = client.register_start(password).unwrap();
    let response = server.register_start(&id, &request).unwrap();
    let finished = client.register_finish_with_key(password, &response).unwrap();
    creds.set(account, &id, server.register_finish(&finished.upload).unwrap());
    (id, wire::decode(&finished.export_key).unwrap())
}

#[tokio::test]
async fn the_export_key_is_fixed_by_the_registration_and_changes_with_a_new_one() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());

    // Registration time and every later login give the same export key.
    let (id, first) = register_keeping_export_key(&server, &creds, "acct1", "input-1", b"password-one");
    let (_, login_key) = login(&server, &id, b"password-one").await.unwrap();
    assert_eq!(wire::decode(&login_key).unwrap(), first, "registration and login agree");
    assert_eq!(login(&server, &id, b"password-one").await.unwrap().1, login_key, "stable across logins");

    // A new registration (a password change, even to the same password) gets a new export key.
    let (_, second) = register_keeping_export_key(&server, &creds, "acct1", "input-1", b"password-one");
    assert_ne!(second, first, "re-registering changes the export key even with the same password");
    assert_eq!(wire::decode(&login(&server, &id, b"password-one").await.unwrap().1).unwrap(), second);

    // Another password, another key; another identifier under the same setup, another key.
    let (_, other_password) = register_keeping_export_key(&server, &creds, "acct1", "input-1", b"password-two");
    assert_ne!(other_password, second);
    let (_, other_account) = register_keeping_export_key(&server, &creds, "acct2", "input-2", b"password-one");
    assert_ne!(other_account, second);
    assert_eq!(first.len(), 64, "a 64-byte key");
}

/// A re-authentication as a browser does it: the ordinary client login, started by the server from the account.
/// Returns the export key the client gets.
async fn reauth(
    server: &Server<'_>,
    session_account: &str,
    finish_as: &str,
    password: &[u8],
    tamper_proof: bool,
) -> Result<String, Error> {
    let mut client = new_client();
    let challenge = server.reauth_start(session_account, &client.login_start(password).unwrap()).await?;
    let proof = client.login_finish(password, &challenge.response).map_err(|_| Error::InvalidCurrentPassword)?;
    let finalization = if tamper_proof { tamper(&proof.finalization) } else { proof.finalization };
    let _proof = server.reauth_finish(finish_as, &challenge.state_token, &finalization).await?;
    Ok(proof.export_key)
}

#[tokio::test]
async fn reauth_needs_only_the_password_and_returns_the_same_export_key_as_login() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"the-password");
    let (_, login_key) = login(&server, &id, b"the-password").await.unwrap();
    // The session's account is the only input besides the password: no email, no identifier.
    assert_eq!(reauth(&server, "acct1", "acct1", b"the-password", false).await, Ok(login_key));
}

#[tokio::test]
async fn reauth_refuses_a_wrong_password_and_an_unknown_account() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"the-password");
    assert_eq!(
        reauth(&server, "acct1", "acct1", b"the-password", true).await,
        Err(Error::InvalidCurrentPassword),
        "a proof that does not verify"
    );
    assert_eq!(reauth(&server, "nobody", "nobody", b"the-password", false).await, Err(Error::NoCredential));
}

#[tokio::test]
async fn reauth_state_is_bound_to_the_account_and_to_its_own_flow() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"password-1111");
    register(&server, &creds, "acct2", "input-2", b"password-2222");
    // Started for acct1, finished as acct2: refused even though the proof itself is valid.
    assert_eq!(reauth(&server, "acct1", "acct2", b"password-1111", false).await, Err(Error::LoginSessionExpired));
    // A login state cannot be finished as a re-authentication, whoever started it.
    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(b"password-1111").unwrap()).await.unwrap();
    let proof = client.login_finish(b"password-1111", &challenge.response).unwrap();
    assert_eq!(
        server.reauth_finish("acct1", &challenge.state_token, &proof.finalization).await,
        Err(Error::LoginSessionExpired)
    );
}

#[tokio::test]
async fn reauth_shares_the_password_lockout_with_password_change() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"old-password");
    for _ in 0..3 {
        assert_eq!(reauth(&server, "acct1", "acct1", b"old-password", true).await, Err(Error::InvalidCurrentPassword));
    }
    for _ in 0..2 {
        assert_eq!(
            change_password(&server, "acct1", b"old-password", b"new-password", true).await,
            Err(Error::InvalidCurrentPassword)
        );
    }
    // Five failures across both flows: one guess budget, not one per endpoint.
    assert_eq!(reauth(&server, "acct1", "acct1", b"old-password", false).await, Err(Error::LockedOut));
}

#[tokio::test]
async fn reauth_returns_a_proof_that_refreshes_only_that_accounts_session() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"the-password");
    let mut client = new_client();
    let challenge = server.reauth_start("acct1", &client.login_start(b"the-password").unwrap()).await.unwrap();
    let proof = client.login_finish(b"the-password", &challenge.response).unwrap();
    let reauthenticated = server.reauth_finish("acct1", &challenge.state_token, &proof.finalization).await.unwrap();

    let session = hmmly_auth_core::Claims::new("acct2", "user", Some(1), Duration::from_secs(60), ());
    assert!(session.reauthenticated(reauthenticated, Duration::from_secs(60)).is_err(), "another account's session");
    // The proof was used up by the attempt above; a new one is needed for the right account.
    let challenge = server.reauth_start("acct1", &client.login_start(b"the-password").unwrap()).await.unwrap();
    let proof = client.login_finish(b"the-password", &challenge.response).unwrap();
    let reauthenticated = server.reauth_finish("acct1", &challenge.state_token, &proof.finalization).await.unwrap();
    let own = hmmly_auth_core::Claims::new("acct1", "user", Some(1), Duration::from_secs(60), ());
    let renewed = own.reauthenticated(reauthenticated, Duration::from_secs(60)).unwrap();
    assert_eq!(renewed.auth_time, Some(renewed.iat));
}
