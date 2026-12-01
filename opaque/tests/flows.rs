//! End-to-end OPAQUE flows: a real client against the server, over in-memory stores.

use std::{sync::Mutex, time::Duration};

use hmmly_auth_core::Error;
use hmmly_auth_opaque::{
    AttemptStore, Credential, CredentialStore, HmacPepper, Identifier, IdentifierDeriver, Lockout, Lockouts,
    MemoryAttempts, MemorySessions, OpaqueServer, client::Client, conformance, new_setup, wire,
};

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
    let mut client = Client::new();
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
    let mut client = Client::new();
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
    let id = register(&server, &creds, "acct1", "input-1", b"pw");
    let mut client = Client::new();
    let challenge = server.login_start(&id, &client.login_start(b"pw").unwrap()).await.unwrap();
    let proof = client.login_finish(b"pw", &challenge.response).unwrap();
    let result = server.login_finish(&challenge.state_token, &tamper(&proof.finalization)).await;
    assert_eq!(result, Err(Error::InvalidCredentials));
}

#[tokio::test]
async fn state_is_one_time_and_flows_are_separate() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    let id = register(&server, &creds, "acct1", "input-1", b"pw");
    let mut client = Client::new();
    let challenge = server.login_start(&id, &client.login_start(b"pw").unwrap()).await.unwrap();
    let proof = client.login_finish(b"pw", &challenge.response).unwrap();
    assert_eq!(server.login_finish(&challenge.state_token, &proof.finalization).await.unwrap(), "acct1");
    assert_eq!(server.login_finish(&challenge.state_token, &proof.finalization).await, Err(Error::LoginSessionExpired));
    assert_eq!(server.login_finish("unknown-token", &proof.finalization).await, Err(Error::LoginSessionExpired));

    // A login token cannot finish a password change, and the reverse.
    let mut a = Client::new();
    let login_challenge = server.login_start(&id, &a.login_start(b"pw").unwrap()).await.unwrap();
    let proof = a.login_finish(b"pw", &login_challenge.response).unwrap();
    let mut fresh = Client::new();
    let response = server.register_start(&id, &fresh.register_start(b"new").unwrap()).unwrap();
    let upload = fresh.register_finish(b"new", &response).unwrap();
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
    let mut client = Client::new();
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
    let id = register(&server, &creds, "acct1", "input-1", b"old");

    assert_eq!(change_password(&server, "acct1", b"old", b"new", true).await, Err(Error::InvalidCurrentPassword));
    assert!(login(&server, &id, b"old").await.is_ok(), "a failed change leaves the old password working");

    let record = change_password(&server, "acct1", b"old", b"new", false).await.unwrap();
    creds.set("acct1", &id, record);
    assert!(login(&server, &id, b"new").await.is_ok());
    assert_eq!(login(&server, &id, b"old").await, Err(Error::InvalidCredentials));
}

#[tokio::test]
async fn password_change_state_is_bound_to_the_account() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"pw1");
    register(&server, &creds, "acct2", "input-2", b"pw2");
    let mut client = Client::new();
    let challenge = server
        .change_password_start("acct1", &client.login_start(b"pw1").unwrap(), &client.register_start(b"x").unwrap())
        .await
        .unwrap();
    let proof = client.login_finish(b"pw1", &challenge.credential_response).unwrap();
    let upload = client.register_finish(b"x", &challenge.registration_response).unwrap();
    let result = server.change_password_finish("acct2", &challenge.state_token, &proof.finalization, &upload).await;
    assert_eq!(result, Err(Error::LoginSessionExpired));
}

#[tokio::test]
async fn password_change_locks_out_after_repeated_bad_proofs_and_success_resets() {
    let creds = Credentials::default();
    let server = server(&creds, Lockouts::default());
    register(&server, &creds, "acct1", "input-1", b"old");
    for _ in 0..4 {
        assert_eq!(change_password(&server, "acct1", b"old", b"new", true).await, Err(Error::InvalidCurrentPassword));
    }
    assert!(change_password(&server, "acct1", b"old", b"new", false).await.is_ok(), "success clears the count");
    for _ in 0..5 {
        assert_eq!(change_password(&server, "acct1", b"old", b"new", true).await, Err(Error::InvalidCurrentPassword));
    }
    assert_eq!(change_password(&server, "acct1", b"old", b"new", false).await, Err(Error::LockedOut));
}

#[tokio::test]
async fn login_lockout_is_opt_in_and_does_not_reveal_which_identifiers_exist() {
    let creds = Credentials::default();
    let lockouts =
        Lockouts { login: Some(Lockout { max_failures: 2, window: Duration::from_secs(60) }), ..Lockouts::default() };
    let server = server(&creds, lockouts);
    let id = register(&server, &creds, "acct1", "input-1", b"pw");
    let unknown = pepper().derive("nobody");

    for target in [&id, &unknown] {
        for _ in 0..2 {
            let mut client = Client::new();
            let challenge = server.login_start(target, &client.login_start(b"pw").unwrap()).await.unwrap();
            let bogus = wire::encode([7u8; 64]); // well-formed (a MAC-sized value) but not a valid proof
            assert!(server.login_finish(&challenge.state_token, &bogus).await.is_err());
        }
        let blocked = server.login_start(target, &Client::new().login_start(b"pw").unwrap()).await;
        assert!(matches!(blocked, Err(Error::LockedOut)), "existing and unknown identifiers lock alike");
    }
    // Other identifiers are unaffected.
    let other = pepper().derive("someone-else");
    assert!(server.login_start(&other, &Client::new().login_start(b"pw").unwrap()).await.is_ok());

    let default_policy = Lockouts::default();
    assert!(default_policy.login.is_none() && default_policy.password_change.is_some());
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
