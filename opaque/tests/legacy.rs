//! Wire interchangeability with the code this library replaced.
//!
//! `old` reproduces, call for call, how the previous browser client and server used `opaque-ke`
//! (its own cipher suite type, default parameters, no library code). Records and messages must
//! cross freely between `old` and the library in both directions, and a record frozen from the old
//! code must keep working: if the suite or the Argon2 parameters ever drift, these tests fail.

use std::sync::Mutex;

use hmmly_auth_core::Error;
use hmmly_auth_opaque::{
    Credential, CredentialStore, HmacPepper, Identifier, IdentifierDeriver, Lockouts, MemoryAttempts, MemorySessions,
    OpaqueServer, client::Client, wire,
};

mod old {
    use opaque_ke::{
        CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration, ClientRegistrationFinishParameters,
        CredentialFinalization, CredentialRequest, CredentialResponse, RegistrationRequest, RegistrationResponse,
        RegistrationUpload, ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup, rand::rngs::OsRng,
    };

    pub struct Cs;
    impl CipherSuite for Cs {
        type OprfCs = opaque_ke::Ristretto255;
        type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
        type Ksf = opaque_ke::argon2::Argon2<'static>;
    }

    // ---- old client (browser) ----
    pub struct ClientSide {
        reg: Option<ClientRegistration<Cs>>,
        login: Option<ClientLogin<Cs>>,
    }
    impl ClientSide {
        pub fn new() -> Self {
            Self { reg: None, login: None }
        }
        pub fn register_start(&mut self, pw: &[u8]) -> Vec<u8> {
            let r = ClientRegistration::<Cs>::start(&mut OsRng, pw).unwrap();
            self.reg = Some(r.state);
            r.message.serialize().to_vec()
        }
        pub fn register_finish(&mut self, pw: &[u8], response: &[u8]) -> Vec<u8> {
            let resp = RegistrationResponse::<Cs>::deserialize(response).unwrap();
            let r = self
                .reg
                .take()
                .unwrap()
                .finish(&mut OsRng, pw, resp, ClientRegistrationFinishParameters::default())
                .unwrap();
            r.message.serialize().to_vec()
        }
        pub fn login_start(&mut self, pw: &[u8]) -> Vec<u8> {
            let r = ClientLogin::<Cs>::start(&mut OsRng, pw).unwrap();
            self.login = Some(r.state);
            r.message.serialize().to_vec()
        }
        pub fn login_finish(&mut self, pw: &[u8], response: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ()> {
            let resp = CredentialResponse::<Cs>::deserialize(response).unwrap();
            let r = self
                .login
                .take()
                .unwrap()
                .finish(&mut OsRng, pw, resp, ClientLoginFinishParameters::default())
                .map_err(|_| ())?;
            Ok((r.message.serialize().to_vec(), r.export_key.to_vec()))
        }
    }

    // ---- old server (authority) ----
    pub fn new_setup() -> ServerSetup<Cs> {
        ServerSetup::<Cs>::new(&mut OsRng)
    }
    pub fn register_start(setup: &ServerSetup<Cs>, request: &[u8], id: &[u8]) -> Vec<u8> {
        let req = RegistrationRequest::<Cs>::deserialize(request).unwrap();
        ServerRegistration::<Cs>::start(setup, req, id).unwrap().message.serialize().to_vec()
    }
    pub fn register_finish(upload: &[u8]) -> Vec<u8> {
        let up = RegistrationUpload::<Cs>::deserialize(upload).unwrap();
        ServerRegistration::<Cs>::finish(up).serialize().to_vec()
    }
    /// Returns the response and the serialized login state.
    pub fn login_start(
        setup: &ServerSetup<Cs>,
        record: &[u8],
        request: &[u8],
        id: &[u8],
    ) -> (Vec<u8>, ServerLogin<Cs>) {
        let file = ServerRegistration::<Cs>::deserialize(record).ok();
        let req = CredentialRequest::<Cs>::deserialize(request).unwrap();
        let r = ServerLogin::<Cs>::start(&mut OsRng, setup, file, req, id, ServerLoginParameters::default()).unwrap();
        (r.message.serialize().to_vec(), r.state)
    }
    pub fn login_finish(state: ServerLogin<Cs>, finalization: &[u8]) -> bool {
        let fin = CredentialFinalization::<Cs>::deserialize(finalization).unwrap();
        state.finish(fin, ServerLoginParameters::default()).is_ok()
    }
}

/// A client with the policy registration requires (minimum 8 characters).
fn new_client() -> Client {
    let mut client = Client::new();
    client.set_password_policy(hmmly_auth_opaque::PasswordPolicy::new(8, None).unwrap());
    client
}

#[derive(Default)]
struct One(Mutex<Option<Credential>>);
impl CredentialStore for &One {
    async fn by_identifier(&self, id: &Identifier) -> Result<Option<Credential>, Error> {
        Ok(self.0.lock().unwrap().clone().filter(|c| &c.identifier == id))
    }
    async fn by_account(&self, account: &str) -> Result<Option<Credential>, Error> {
        Ok(self.0.lock().unwrap().clone().filter(|c| c.account == account))
    }
}

fn pepper() -> HmacPepper {
    HmacPepper::new(b"legacy-test-pepper-legacy-test-1").unwrap()
}

fn library_server<'a>(setup: &[u8], store: &'a One) -> OpaqueServer<&'a One, MemorySessions, MemoryAttempts> {
    OpaqueServer::new(setup, store, MemorySessions::default(), MemoryAttempts::default(), Lockouts::default()).unwrap()
}

#[tokio::test]
async fn old_client_and_old_records_work_with_the_library_server() {
    let setup = old::new_setup();
    let store = One::default();
    let server = library_server(&setup.serialize(), &store);
    let id = pepper().derive("legacy-input");

    // Register: old client, library server.
    let mut client = old::ClientSide::new();
    let request = wire::encode(client.register_start(b"password-one"));
    let response = wire::decode(&server.register_start(&id, &request).unwrap()).unwrap();
    let upload = wire::encode(client.register_finish(b"password-one", &response));
    *store.0.lock().unwrap() = Some(Credential {
        account: "acct".into(),
        identifier: id.clone(),
        record: server.register_finish(&upload).unwrap(),
    });

    // Login: old client, library server.
    let mut client = old::ClientSide::new();
    let challenge = server.login_start(&id, &wire::encode(client.login_start(b"password-one"))).await.unwrap();
    let (finalization, _) = client.login_finish(b"password-one", &wire::decode(&challenge.response).unwrap()).unwrap();
    assert_eq!(server.login_finish(&challenge.state_token, &wire::encode(finalization)).await.unwrap(), "acct");
}

#[tokio::test]
async fn library_client_and_records_work_with_the_old_server() {
    let setup = old::new_setup();
    let id = pepper().derive("legacy-input");

    // Register: library client, old server.
    let mut client = new_client();
    let request = wire::decode(&client.register_start(b"password-one").unwrap()).unwrap();
    let response = wire::encode(old::register_start(&setup, &request, id.as_bytes()));
    let upload = wire::decode(&client.register_finish(b"password-one", &response).unwrap()).unwrap();
    let record = old::register_finish(&upload);

    // Login: library client, old server.
    let mut client = new_client();
    let request = wire::decode(&client.login_start(b"password-one").unwrap()).unwrap();
    let (response, state) = old::login_start(&setup, &record, &request, id.as_bytes());
    let proof = client.login_finish(b"password-one", &wire::encode(response)).unwrap();
    assert!(old::login_finish(state, &wire::decode(&proof.finalization).unwrap()));
}

/// A record, server setup and identifier produced by the old code and frozen here. Throwaway test
/// values, not secrets. Regenerate only with a deliberate, announced breaking change.
const FIXTURE_SETUP: &str = include_str!("legacy_fixture/setup.b64");
const FIXTURE_RECORD: &str = include_str!("legacy_fixture/record.b64");
const FIXTURE_IDENTIFIER: &str = include_str!("legacy_fixture/identifier.txt");
const FIXTURE_EXPORT_KEY: &str = include_str!("legacy_fixture/export_key.b64");
const FIXTURE_PASSWORD: &[u8] = b"fixture-password";

#[tokio::test]
async fn a_record_frozen_from_the_old_code_still_logs_in() {
    let store = One::default();
    let server = library_server(&wire::decode(FIXTURE_SETUP.trim()).unwrap(), &store);
    let id = Identifier::from_stored(FIXTURE_IDENTIFIER.trim().as_bytes());
    *store.0.lock().unwrap() = Some(Credential {
        account: "fixture".into(),
        identifier: id.clone(),
        record: wire::decode(FIXTURE_RECORD.trim()).unwrap(),
    });

    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(FIXTURE_PASSWORD).unwrap()).await.unwrap();
    let proof = client.login_finish(FIXTURE_PASSWORD, &challenge.response).unwrap();
    assert_eq!(server.login_finish(&challenge.state_token, &proof.finalization).await.unwrap(), "fixture");

    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(b"wrong").unwrap()).await.unwrap();
    assert!(client.login_finish(b"wrong", &challenge.response).is_err());
}

/// Regenerates the frozen fixture from the old code: `cargo test -p hmmly-auth-opaque --test legacy -- --ignored regenerate`.
#[test]
#[ignore = "writes the frozen fixture files; run deliberately"]
fn regenerate_fixture() {
    let setup = old::new_setup();
    let id = "legacy-fixture-identifier-0123456789abcdef0123456789abcdef0123456789abcdef";
    let mut client = old::ClientSide::new();
    let response = old::register_start(&setup, &client.register_start(FIXTURE_PASSWORD), id.as_bytes());
    let record = old::register_finish(&client.register_finish(FIXTURE_PASSWORD, &response));
    let mut login_client = old::ClientSide::new();
    let (login_response, _state) =
        old::login_start(&setup, &record, &login_client.login_start(FIXTURE_PASSWORD), id.as_bytes());
    let (_, export_key) = login_client.login_finish(FIXTURE_PASSWORD, &login_response).unwrap();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/legacy_fixture");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(format!("{dir}/setup.b64"), wire::encode(setup.serialize())).unwrap();
    std::fs::write(format!("{dir}/record.b64"), wire::encode(record)).unwrap();
    std::fs::write(format!("{dir}/identifier.txt"), id).unwrap();
    std::fs::write(format!("{dir}/export_key.b64"), wire::encode(export_key)).unwrap();
}

/// The export key of the frozen record is a compatibility contract too: keys wrapped with it (for example a
/// password-wrapped private key) become undecryptable if a dependency update changes how it is derived.
#[tokio::test]
async fn the_export_key_of_the_frozen_record_never_changes() {
    let frozen = FIXTURE_EXPORT_KEY.trim();

    // Through the library.
    let store = One::default();
    let server = library_server(&wire::decode(FIXTURE_SETUP.trim()).unwrap(), &store);
    let id = Identifier::from_stored(FIXTURE_IDENTIFIER.trim().as_bytes());
    let record = wire::decode(FIXTURE_RECORD.trim()).unwrap();
    *store.0.lock().unwrap() =
        Some(Credential { account: "fixture".into(), identifier: id.clone(), record: record.clone() });
    let mut client = new_client();
    let challenge = server.login_start(&id, &client.login_start(FIXTURE_PASSWORD).unwrap()).await.unwrap();
    let proof = client.login_finish(FIXTURE_PASSWORD, &challenge.response).unwrap();
    assert_eq!(proof.export_key, frozen, "library client");

    // Through the old code's own calls, against the same record.
    let setup = opaque_ke::ServerSetup::<old::Cs>::deserialize(&wire::decode(FIXTURE_SETUP.trim()).unwrap()).unwrap();
    let mut old_client = old::ClientSide::new();
    let (response, _state) =
        old::login_start(&setup, &record, &old_client.login_start(FIXTURE_PASSWORD), id.as_bytes());
    let (_, old_export_key) = old_client.login_finish(FIXTURE_PASSWORD, &response).unwrap();
    assert_eq!(wire::encode(old_export_key), frozen, "old code");
}
