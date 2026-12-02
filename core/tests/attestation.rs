//! Attestations: a short-lived proof about a session with no account, issued by one service for one consumer, accepted once.

use std::{
    collections::HashSet,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use hmmly_auth_core::{
    Assertion, Attestation, AttestationSigner, AttestationVerifier, Attested, Claims, Error, Forwarded,
    MAX_ATTESTATION_TTL, Service, ServiceClaims, Signer, UsedTokens, User, Verifier, Verify, consume_attestation,
    generate_ed25519, new_jti,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::task::JoinSet;

const TTL: Duration = Duration::from_secs(300);
const GOOD_JTI: &str = "0123456789abcdef0123456789abcdef";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Ext {
    challenge: String,
    passed: bool,
}

fn ext() -> Ext {
    Ext { challenge: "blink".into(), passed: true }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// One issuer `verification`, its signer, and a verifier for the consumer `authority`.
struct Setup {
    private: Vec<u8>,
    public: Vec<u8>,
    signer: AttestationSigner,
    verifier: AttestationVerifier,
}

fn setup() -> Setup {
    let (private, public) = generate_ed25519().unwrap();
    Setup {
        signer: Signer::<Attested>::ed25519(&private, "verification").unwrap(),
        verifier: Verifier::<Attested>::new()
            .with_ed25519("verification", &public)
            .unwrap()
            .expect_audience("authority"),
        private,
        public,
    }
}

fn attestation(ttl: Duration) -> Attestation<Ext> {
    Attestation::new("verification", "session-1", "authority", ttl, ext()).unwrap()
}

fn verified(s: &Setup, token: &str) -> bool {
    s.verifier.verify_attestation::<Ext>(token).is_ok()
}

/// A token made by hand with the issuer's real key, for payloads the signer would never make.
fn forge(private: &[u8], kid: &str, typ: Option<&str>, payload: &Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some(kid.into());
    header.typ = typ.map(str::to_owned);
    encode(&header, payload, &EncodingKey::from_ed_der(private)).unwrap()
}

fn payload(iat: u64, exp: u64) -> Value {
    json!({ "sub": "s1", "iss": "verification", "aud": "authority", "jti": GOOD_JTI, "iat": iat, "exp": exp,
            "challenge": "blink", "passed": true })
}

fn forge_good(s: &Setup, payload: &Value) -> String {
    forge(&s.private, "verification", Some("hmmly-attestation+jwt"), payload)
}

#[test]
fn a_valid_attestation_round_trips_with_its_extension_and_a_fresh_jti() {
    let s = setup();
    let made = attestation(TTL);
    let token = s.signer.issue(&made).unwrap();
    let got = s.verifier.verify_attestation::<Ext>(&token).unwrap();
    assert_eq!(got, made);
    assert_eq!((got.iss.as_str(), got.aud.as_str(), got.ext), ("verification", "authority", ext()));
    assert_eq!(got.exp - got.iat, 300);
    // The jti is exposed to the caller and is 128 random bits as hex; two attestations never share one.
    assert_eq!(got.jti.len(), 32);
    assert_ne!(got.jti, attestation(TTL).jti);
}

#[test]
fn the_header_names_its_own_type_and_the_key_id() {
    let s = setup();
    let token = s.signer.issue(&attestation(TTL)).unwrap();
    let header = jsonwebtoken::decode_header(&token).unwrap();
    assert_eq!(header.typ.as_deref(), Some("hmmly-attestation+jwt"));
    assert_eq!((header.alg, header.kid.as_deref()), (Algorithm::EdDSA, Some("verification")));
}

#[test]
fn a_verifier_without_an_audience_refuses_everything() {
    let s = setup();
    let (_, public) = generate_ed25519().unwrap();
    assert!(
        Verifier::<Attested>::new()
            .with_ed25519("verification", &public)
            .unwrap()
            .verify_attestation::<Ext>("x")
            .is_err()
    );
    let no_audience = {
        let (private, public) = generate_ed25519().unwrap();
        let signer = Signer::<Attested>::ed25519(&private, "verification").unwrap();
        (signer, Verifier::<Attested>::new().with_ed25519("verification", &public).unwrap())
    };
    let token = no_audience.0.issue(&attestation(TTL)).unwrap();
    assert_eq!(no_audience.1.verify_attestation::<Ext>(&token), Err(Error::AttestationInvalid));
    assert!(verified(&s, &s.signer.issue(&attestation(TTL)).unwrap()), "sanity: with an audience it verifies");
}

#[test]
fn another_consumers_attestation_is_refused() {
    let s = setup();
    let other = Attestation::new("verification", "s1", "users", TTL, ext()).unwrap();
    assert!(!verified(&s, &s.signer.issue(&other).unwrap()));
    // And an attestation with no audience at all.
    let mut p = payload(now(), now() + 60);
    p.as_object_mut().unwrap().remove("aud");
    assert!(!verified(&s, &forge_good(&s, &p)));
}

#[test]
fn expiry_and_not_yet_valid_respect_a_five_second_leeway() {
    let s = setup();
    let t = now();
    assert!(verified(&s, &forge_good(&s, &payload(t - 60, t + 60))), "sanity");
    // Expired: inside the leeway is accepted, beyond it is not.
    assert!(verified(&s, &forge_good(&s, &payload(t - 60, t - 3))));
    assert!(!verified(&s, &forge_good(&s, &payload(t - 60, t - 10))));
    // Not yet valid: issued in the future.
    assert!(verified(&s, &forge_good(&s, &payload(t + 3, t + 60))));
    assert!(!verified(&s, &forge_good(&s, &payload(t + 30, t + 90))));
    assert!(!verified(&s, &forge_good(&s, &payload(t + 3600, t + 3660))));
}

#[test]
fn the_issuer_must_be_the_key_id() {
    let s = setup();
    // The signer refuses to name another issuer (and a differing `.issuer()`).
    let other = Attestation::new("someone-else", "s1", "authority", TTL, ext()).unwrap();
    assert!(s.signer.issue(&other).is_err());
    let (private, _) = generate_ed25519().unwrap();
    let with_issuer = Signer::<Attested>::ed25519(&private, "verification").unwrap().issuer("elsewhere");
    assert!(with_issuer.issue(&attestation(TTL)).is_err());

    // Made by hand: the right key under the right kid, but `iss` names another issuer, or is absent.
    let mut p = payload(now(), now() + 60);
    p["iss"] = "other-issuer".into();
    assert!(!verified(&s, &forge_good(&s, &p)));
    p.as_object_mut().unwrap().remove("iss");
    assert!(!verified(&s, &forge_good(&s, &p)));
    // A kid nobody configured, or no kid at all.
    assert!(!verified(&s, &forge(&s.private, "unknown", Some("hmmly-attestation+jwt"), &payload(now(), now() + 60))));
    let mut header = Header::new(Algorithm::EdDSA);
    header.typ = Some("hmmly-attestation+jwt".into());
    let no_kid = encode(&header, &payload(now(), now() + 60), &EncodingKey::from_ed_der(&s.private)).unwrap();
    assert!(!verified(&s, &no_kid));
}

#[test]
fn one_issuer_cannot_mint_for_another() {
    // Two issuers, each with its own key. `b` signs a token claiming to be `a`: the signature checks out with b's
    // key under kid `b`, but `iss` says `a`, so it is refused; under kid `a` the signature does not match.
    let (a_private, a_public) = generate_ed25519().unwrap();
    let (b_private, b_public) = generate_ed25519().unwrap();
    let _ = a_private;
    let verifier = Verifier::<Attested>::new()
        .with_ed25519("a", &a_public)
        .unwrap()
        .with_ed25519("b", &b_public)
        .unwrap()
        .expect_audience("authority");
    let mut p = payload(now(), now() + 60);
    p["iss"] = "a".into();
    let typ = Some("hmmly-attestation+jwt");
    assert!(verifier.verify_attestation::<Ext>(&forge(&b_private, "b", typ, &p)).is_err());
    assert!(verifier.verify_attestation::<Ext>(&forge(&b_private, "a", typ, &p)).is_err());
    p["iss"] = "b".into();
    assert!(verifier.verify_attestation::<Ext>(&forge(&b_private, "b", typ, &p)).is_ok(), "sanity");
}

#[test]
fn the_jti_is_required_and_must_be_at_least_128_bits_of_lowercase_hex() {
    let s = setup();
    let t = now();
    let with_jti = |jti: Value| {
        let mut p = payload(t, t + 60);
        p["jti"] = jti;
        forge_good(&s, &p)
    };
    assert!(verified(&s, &with_jti(GOOD_JTI.into())), "sanity");
    assert!(verified(&s, &with_jti("a".repeat(64).into())), "up to 64 characters");
    for (name, bad) in [
        ("31 characters", Value::from("a".repeat(31))),
        ("empty", "".into()),
        ("65 characters", "a".repeat(65).into()),
        ("uppercase hex", GOOD_JTI.to_uppercase().into()),
        ("not hex", "g".repeat(32).into()),
        ("not a string", 12_345.into()),
    ] {
        assert!(!verified(&s, &with_jti(bad)), "{name}");
    }
    let mut missing = payload(t, t + 60);
    missing.as_object_mut().unwrap().remove("jti");
    assert!(!verified(&s, &forge_good(&s, &missing)), "missing");
}

#[test]
fn the_lifetime_is_limited_on_both_sides() {
    let s = setup();
    let t = now();
    let max = MAX_ATTESTATION_TTL.as_secs();
    assert_eq!(max, 1800);
    // The issuer cannot make one longer, or an empty one.
    assert!(Attestation::new("verification", "s1", "authority", MAX_ATTESTATION_TTL, ext()).is_ok());
    assert!(
        Attestation::new("verification", "s1", "authority", MAX_ATTESTATION_TTL + Duration::from_secs(1), ext())
            .is_err()
    );
    assert!(Attestation::new("verification", "s1", "authority", Duration::ZERO, ext()).is_err());
    // A hand-made token is held to the same limit by the verifier.
    assert!(verified(&s, &forge_good(&s, &payload(t, t + max))));
    assert!(!verified(&s, &forge_good(&s, &payload(t, t + max + 1))));
    assert!(!verified(&s, &forge_good(&s, &payload(t, t))), "exp equal to iat");
    assert!(!verified(&s, &forge_good(&s, &payload(t, t - 1))), "exp before iat");
    // Without `iat` there is no way to tell, so it is refused.
    let mut p = payload(t, t + 60);
    p.as_object_mut().unwrap().remove("iat");
    assert!(!verified(&s, &forge_good(&s, &p)));
}

#[test]
fn a_verifier_can_only_lower_the_ceiling() {
    let s = setup();
    let t = now();
    let with_limit = |ttl: Duration| {
        Verifier::<Attested>::new()
            .with_ed25519("verification", &s.public)
            .unwrap()
            .expect_audience("authority")
            .max_ttl(ttl)
    };
    let (five_minutes, ten_minutes) = (forge_good(&s, &payload(t, t + 300)), forge_good(&s, &payload(t, t + 600)));
    assert!(s.verifier.verify_attestation::<Ext>(&ten_minutes).is_ok(), "sanity: the default ceiling allows it");
    let lowered = with_limit(Duration::from_secs(300));
    assert!(lowered.verify_attestation::<Ext>(&five_minutes).is_ok());
    assert_eq!(lowered.verify_attestation::<Ext>(&ten_minutes), Err(Error::AttestationInvalid));
    // Asking for more than the ceiling changes nothing.
    let raised = with_limit(Duration::from_secs(7200));
    assert!(raised.verify_attestation::<Ext>(&forge_good(&s, &payload(t, t + 1800))).is_ok());
    assert!(raised.verify_attestation::<Ext>(&forge_good(&s, &payload(t, t + 1801))).is_err());
}

#[test]
fn extensions_cannot_shadow_a_registered_claim() {
    let s = setup();
    for name in ["sub", "iss", "aud", "jti", "iat", "exp", "role", "tv"] {
        let shadowing = Attestation::new("verification", "s1", "authority", TTL, json!({ name: "x" })).unwrap();
        assert!(s.signer.issue(&shadowing).is_err(), "{name}");
    }
    let fine = Attestation::new("verification", "s1", "authority", TTL, json!({ "challenge": "x" })).unwrap();
    assert!(s.signer.issue(&fine).is_ok());
}

#[test]
fn the_unscoped_migration_window_does_not_exist_for_attestations() {
    let s = setup();
    let window = Verifier::<Attested>::new()
        .with_ed25519("verification", &s.public)
        .unwrap()
        .expect_audience("authority")
        .accept_unscoped_until(SystemTime::now() + Duration::from_secs(3600));
    let mut p = payload(now(), now() + 60);
    p.as_object_mut().unwrap().remove("aud");
    // Through the generic path too (the typed struct would refuse a missing `aud` by itself).
    assert!(window.verify::<Value>(&forge_good(&s, &p)).is_none(), "no aud is never accepted, window or not");
    assert!(window.verify_attestation::<Ext>(&forge_good(&s, &p)).is_err());
    assert!(window.verify_attestation::<Ext>(&forge_good(&s, &payload(now(), now() + 60))).is_ok(), "sanity");
}

#[test]
fn the_wrong_type_header_is_refused() {
    let s = setup();
    let p = payload(now(), now() + 60);
    assert!(verified(&s, &forge(&s.private, "verification", Some("hmmly-attestation+jwt"), &p)), "sanity");
    for typ in [None, Some("JWT"), Some("hmmly-assertion+jwt"), Some("hmmly-attestation+JWT"), Some("")] {
        assert!(!verified(&s, &forge(&s.private, "verification", typ, &p)), "{typ:?}");
    }
}

#[test]
fn tampering_with_the_payload_or_signature_is_refused() {
    let s = setup();
    let token = s.signer.issue(&attestation(TTL)).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let flip = |part: &str| {
        let mut chars: Vec<char> = part.chars().collect();
        let i = chars.len() / 2;
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect::<String>()
    };
    assert!(!verified(&s, &format!("{}.{}.{}", parts[0], flip(parts[1]), parts[2])), "payload");
    assert!(!verified(&s, &format!("{}.{}.{}", parts[0], parts[1], flip(parts[2]))), "signature");
    assert!(!verified(&s, &format!("{}.{}.", parts[0], parts[1])), "unsigned");
    assert!(!verified(&s, "garbage"));
    assert!(!verified(&s, ""));
}

#[test]
fn algorithm_confusion_is_refused() {
    let s = setup();
    let (_, public) = generate_ed25519().unwrap();
    let p = payload(now(), now() + 60);
    for kid in [None, Some("verification".to_owned())] {
        for alg in [Algorithm::HS256, Algorithm::HS384, Algorithm::HS512] {
            let mut header = Header::new(alg);
            header.kid = kid.clone();
            header.typ = Some("hmmly-attestation+jwt".into());
            assert!(
                !verified(&s, &encode(&header, &p, &EncodingKey::from_secret(&public)).unwrap()),
                "{alg:?} {kid:?}"
            );
        }
    }
    let none = format!(
        "{}.{}.",
        "eyJhbGciOiJub25lIiwidHlwIjoiaG1tbHktYXR0ZXN0YXRpb24rand0Iiwia2lkIjoidmVyaWZpY2F0aW9uIn0", "eyJzdWIiOiJzMSJ9"
    );
    assert!(!verified(&s, &none));
}

/// One Ed25519 key registered under the same kid for ALL four kinds, the worst misconfiguration: only the header
/// type and the claims keep the kinds apart. Every token verifies for its own kind and for no other.
#[test]
fn a_token_of_one_kind_never_verifies_as_another() {
    let (private, public) = generate_ed25519().unwrap();
    let kid = "k1";
    let user = Signer::<User>::ed25519(&private, kid).unwrap();
    let service = Signer::<Service>::ed25519(&private, kid).unwrap();
    let assertion = Signer::<Forwarded>::ed25519(&private, kid).unwrap();
    let attested = Signer::<Attested>::ed25519(&private, kid).unwrap();

    let tokens: [(&str, String); 4] = [
        ("user", user.issue(&Claims::new("u1", "user", Some(1), TTL, ())).unwrap()),
        ("service", service.issue(&ServiceClaims::new(kid, TTL)).unwrap()),
        (
            "assertion",
            assertion
                .issue(&Assertion::from_claims(Claims::new("u1", "user", Some(1), TTL, ()), "authority", TTL))
                .unwrap(),
        ),
        ("attestation", attested.issue(&Attestation::new(kid, "s1", "authority", TTL, ()).unwrap()).unwrap()),
    ];
    let accepts = |as_kind: &str, token: &str| match as_kind {
        "user" => Verifier::<User>::new().with_ed25519(kid, &public).unwrap().verify_user::<()>(token).is_ok(),
        "service" => Verifier::<Service>::new().with_ed25519(kid, &public).unwrap().verify_service(token).is_ok(),
        "assertion" => Verifier::<Forwarded>::new()
            .with_ed25519(kid, &public)
            .unwrap()
            .expect_audience("authority")
            .verify_assertion::<()>(token)
            .is_ok(),
        "attestation" => Verifier::<Attested>::new()
            .with_ed25519(kid, &public)
            .unwrap()
            .expect_audience("authority")
            .verify_attestation::<()>(token)
            .is_ok(),
        _ => unreachable!(),
    };
    for (issued_as, token) in &tokens {
        for (verified_as, _) in &tokens {
            assert_eq!(
                accepts(verified_as, token),
                issued_as == verified_as,
                "issued as {issued_as}, verified as {verified_as}"
            );
        }
    }
}

#[test]
fn the_user_role_service_is_reserved_for_service_tokens() {
    let (private, public) = generate_ed25519().unwrap();
    let user = Signer::<User>::ed25519(&private, "k1").unwrap();
    assert!(user.issue(&Claims::new("k1", "service", None, TTL, ())).is_err());
    // Made by hand it still does not verify as a user token.
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("k1".into());
    let p = json!({ "sub": "k1", "role": "service", "iat": now(), "exp": now() + 60 });
    let token = encode(&header, &p, &EncodingKey::from_ed_der(&private)).unwrap();
    let users = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    assert!(users.verify_user::<()>(&token).is_err());
    assert!(
        Verifier::<Service>::new().with_ed25519("k1", &public).unwrap().verify_service(&token).is_ok(),
        "it is a service token"
    );
}

#[test]
fn jtis_are_random_lowercase_hex_of_128_bits() {
    let mut seen = HashSet::new();
    for _ in 0..1000 {
        let jti = new_jti().unwrap();
        assert!(jti.len() == 32 && jti.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{jti}");
        assert!(seen.insert(jti), "a repeated jti");
    }
    // Every one of the 16 bytes varies (a fixed or truncated part would pass the checks above).
    for byte in 0..16 {
        let distinct: HashSet<&str> = seen.iter().map(|jti| &jti[2 * byte..2 * byte + 2]).collect();
        assert!(distinct.len() > 150, "byte {byte} has only {} distinct values", distinct.len());
    }
}

// ── single use ──────────────────────────────────────────────────────────────────────────────────

/// An atomic insert-if-absent store that counts how often it was asked.
#[derive(Default)]
struct Used {
    seen: Mutex<HashSet<String>>,
    calls: AtomicUsize,
}

impl UsedTokens for Used {
    async fn first_use(&self, jti: &str, _expires_at: u64) -> Result<bool, Error> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.seen.lock().unwrap().insert(jti.to_owned()))
    }
}

struct Broken;

impl UsedTokens for Broken {
    async fn first_use(&self, _: &str, _: u64) -> Result<bool, Error> {
        Err(Error::internal("store down"))
    }
}

#[tokio::test]
async fn an_attestation_is_accepted_once() {
    let s = setup();
    let used = Used::default();
    let token = s.signer.issue(&attestation(TTL)).unwrap();
    let first = consume_attestation::<Ext>(&s.verifier, &used, &token).await.unwrap();
    assert_eq!(first.sub, "session-1");
    assert_eq!(consume_attestation::<Ext>(&s.verifier, &used, &token).await, Err(Error::AttestationUsed));
    // Another attestation is independent.
    let other = s.signer.issue(&attestation(TTL)).unwrap();
    assert!(consume_attestation::<Ext>(&s.verifier, &used, &other).await.is_ok());
}

#[tokio::test]
async fn an_invalid_attestation_never_reaches_the_store() {
    let s = setup();
    let used = Used::default();
    let wrong_audience =
        Verifier::<Attested>::new().with_ed25519("verification", &s.public).unwrap().expect_audience("users");
    let token = s.signer.issue(&attestation(TTL)).unwrap();
    assert_eq!(consume_attestation::<Ext>(&wrong_audience, &used, &token).await, Err(Error::AttestationInvalid));
    assert_eq!(consume_attestation::<Ext>(&s.verifier, &used, "garbage").await, Err(Error::AttestationInvalid));
    assert_eq!(used.calls.load(Ordering::SeqCst), 0, "nothing was recorded for a token that did not verify");
    // So a refused attempt does not burn the real one.
    assert!(consume_attestation::<Ext>(&s.verifier, &used, &token).await.is_ok());
}

#[tokio::test]
async fn a_failing_store_never_lets_an_attestation_through() {
    let s = setup();
    let token = s.signer.issue(&attestation(TTL)).unwrap();
    assert_eq!(consume_attestation::<Ext>(&s.verifier, &Broken, &token).await, Err(Error::internal("store down")));
}

#[tokio::test]
async fn parallel_use_of_one_attestation_succeeds_exactly_once() {
    let s = setup();
    let used = Arc::new(Used::default());
    let verifier = Arc::new(s.verifier.clone());
    let token = Arc::new(s.signer.issue(&attestation(TTL)).unwrap());
    let mut set = JoinSet::new();
    for _ in 0..32 {
        let (used, verifier, token) = (used.clone(), verifier.clone(), token.clone());
        set.spawn(async move { consume_attestation::<Ext>(&verifier, &*used, &token).await.is_ok() });
    }
    let mut accepted = 0;
    while let Some(done) = set.join_next().await {
        accepted += usize::from(done.unwrap());
    }
    assert_eq!(accepted, 1);
}

#[test]
fn the_error_codes_and_statuses_are_stable() {
    assert_eq!((Error::AttestationInvalid.code(), Error::AttestationInvalid.status()), ("ATTESTATION_INVALID", 401));
    assert_eq!((Error::AttestationUsed.code(), Error::AttestationUsed.status()), ("ATTESTATION_USED", 401));
}
