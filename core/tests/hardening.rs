//! Ed25519 keys, key sets and rotation, issuer/audience checks, per-service keys and assertions.

use std::time::{Duration, SystemTime};

use hmmly_auth_core::{
    Assertion, AssertionSigner, AssertionVerifier, Claims, Error, MAX_ASSERTION_TTL, Service, ServiceClaims, Signer,
    User, UserKeys, Verifier, Verify, generate_ed25519,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use serde_json::json;

const SECRET: &[u8] = b"legacy-secret-legacy-secret-legacy!";
const TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Ext {
    tier: String,
}

fn ext() -> Ext {
    Ext { tier: "regular".into() }
}

fn claims() -> Claims<Ext> {
    Claims::new("u1", "user", Some(1), TTL, ext())
}

fn pair() -> (Vec<u8>, Vec<u8>) {
    generate_ed25519().unwrap()
}

fn user_signer(kid: &str) -> (Signer<User>, Vec<u8>) {
    let (private, public) = pair();
    (Signer::ed25519(&private, kid).unwrap(), public)
}

fn forge(header: &Header, payload: &serde_json::Value, secret: &[u8]) -> String {
    encode(header, payload, &EncodingKey::from_secret(secret)).unwrap()
}

fn verified(verifier: &Verifier<User>, token: &str) -> bool {
    verifier.verify_user::<Ext>(token).is_ok()
}

#[test]
fn ed25519_tokens_verify_with_the_public_key_only() {
    let (signer, public) = user_signer("k1");
    let verifier = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    let token = signer.issue(&claims()).unwrap();
    let got = verifier.verify_user::<Ext>(&token).unwrap();
    assert_eq!((got.sub.as_str(), got.role.as_str(), got.tv, got.ext), ("u1", "user", Some(1), ext()));
    // The counterpart a signer derives behaves the same.
    assert!(verified(&signer.verifier().unwrap(), &token));
}

#[test]
fn algorithm_confusion_is_refused() {
    let (signer, public) = user_signer("k1");
    let only_ed = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    let payload = json!({ "sub": "u1", "role": "admin", "iat": 1, "exp": 4_102_444_800_u64, "tier": "x" });

    // Classic attack: HS256 token whose "secret" is the public key, with and without the kid.
    for kid in [None, Some("k1".to_owned())] {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = kid;
        assert!(!verified(&only_ed, &forge(&header, &payload, &public)));
    }
    // Other algorithms and unsigned tokens.
    assert!(!verified(&only_ed, &forge(&Header::new(Algorithm::HS512), &payload, SECRET)));
    assert!(!verified(&only_ed, "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1MSJ9."));
    // The genuine token still passes.
    assert!(verified(&only_ed, &signer.issue(&claims()).unwrap()));
}

#[test]
fn debug_output_never_prints_key_material() {
    // (That a `Verifier` cannot issue is a compile-fail doctest on `Verifier`.)
    let (signer, _) = user_signer("k1");
    assert_eq!(format!("{:?} {:?}", signer, signer.verifier().unwrap()), "Signer(..) Verifier(..)");
    assert_eq!(format!("{:?}", UserKeys::hs256(SECRET)), "Keys(..)");
}

#[test]
fn key_ids_select_keys_and_support_rotation() {
    let (old, old_public) = user_signer("k1");
    let (new, new_public) = user_signer("k2");
    let both =
        Verifier::<User>::new().with_ed25519("k1", &old_public).unwrap().with_ed25519("k2", &new_public).unwrap();
    assert!(verified(&both, &old.issue(&claims()).unwrap()));
    assert!(verified(&both, &new.issue(&claims()).unwrap()));

    // After rotation the old key is removed: its tokens stop verifying, the new key's still do.
    let only_new = Verifier::<User>::new().with_ed25519("k2", &new_public).unwrap();
    assert!(!verified(&only_new, &old.issue(&claims()).unwrap()));
    assert!(verified(&only_new, &new.issue(&claims()).unwrap()));

    // A kid the set does not know, and a key id that names the wrong key, are refused.
    let (stranger, _) = user_signer("k9");
    assert!(!verified(&both, &stranger.issue(&claims()).unwrap()));
    let (impostor, _) = user_signer("k1");
    assert!(!verified(&both, &impostor.issue(&claims()).unwrap()));
}

#[test]
fn a_set_must_not_hold_duplicate_ids_or_two_legacy_entries() {
    let (_, public) = pair();
    let set = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    assert!(set.clone().with_ed25519("k1", &public).is_err());
    assert!(Verifier::<User>::new().with_hs256(SECRET).unwrap().with_hs256(SECRET).is_err());
    assert!(Verifier::<User>::new().with_ed25519("k", &public[..16]).is_err());
}

#[test]
fn mixed_algorithm_sets_let_a_migration_run_without_logging_anyone_out() {
    let (signer, public) = user_signer("k1");
    let migrating = Verifier::<User>::new().with_ed25519("k1", &public).unwrap().with_hs256(SECRET).unwrap();

    let old_token = UserKeys::hs256(SECRET).issue(&claims()).unwrap(); // issued before the switch, no kid
    assert!(verified(&migrating, &old_token));
    assert!(verified(&migrating, &signer.issue(&claims()).unwrap()));
    assert!(!verified(&migrating, &UserKeys::hs256(b"another-secret-another-secret-12").issue(&claims()).unwrap()));

    // Later the legacy entry is dropped and old tokens stop verifying.
    let finished = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    assert!(!verified(&finished, &old_token));
    assert!(verified(&finished, &signer.issue(&claims()).unwrap()));
}

#[test]
fn issuer_and_audience_are_stamped_and_enforced() {
    let (private, public) = pair();
    let signer = Signer::<User>::ed25519(&private, "k1").unwrap().issuer("authority").audience("api");
    let token = signer.issue(&claims()).unwrap();
    let base = || Verifier::<User>::new().with_ed25519("k1", &public).unwrap();

    assert!(verified(&base().expect_issuer("authority").expect_audience("api"), &token));
    assert!(!verified(&base().expect_issuer("someone-else"), &token));
    assert!(!verified(&base().expect_audience("other-api"), &token));
    assert!(verified(&base(), &token), "no expectation, no check");

    // A signer without iss/aud produces unscoped tokens, which an enforcing verifier refuses...
    let unscoped = Signer::<User>::ed25519(&private, "k1").unwrap().issue(&claims()).unwrap();
    let strict = base().expect_issuer("authority").expect_audience("api");
    assert!(!verified(&strict, &unscoped));
    // ...except inside the migration window, and never when iss/aud are present but wrong.
    let future = SystemTime::now() + Duration::from_secs(3600);
    let past = SystemTime::now() - Duration::from_secs(3600);
    assert!(verified(&strict.clone().accept_unscoped_until(future), &unscoped));
    assert!(!verified(&strict.clone().accept_unscoped_until(past), &unscoped));
    assert!(!verified(&base().expect_audience("other-api").accept_unscoped_until(future), &token));
}

#[test]
fn extensions_may_not_shadow_iss_or_aud() {
    #[derive(Serialize)]
    struct Bad {
        aud: String,
    }
    let (signer, _) = user_signer("k1");
    let bad = Claims::new("u1", "user", None, TTL, Bad { aud: "elsewhere".into() });
    assert!(matches!(signer.issue(&bad), Err(Error::Internal(_))));
}

/// A per-service signer plus its public key and the raw private key (for forging attempts).
fn service_signer(name: &str) -> (Signer<Service>, Vec<u8>, Vec<u8>) {
    let (private, public) = pair();
    (Signer::<Service>::ed25519(&private, name).unwrap(), public, private)
}

#[test]
fn per_service_keys_bind_the_subject_to_the_key_id() {
    let (gateway, gateway_public, _) = service_signer("gateway");
    let (_, users_public, users_private) = service_signer("users");
    let verifier = Verifier::<Service>::new()
        .with_ed25519("gateway", &gateway_public)
        .unwrap()
        .with_ed25519("users", &users_public)
        .unwrap();

    let own = gateway.issue(&ServiceClaims::new("gateway", TTL)).unwrap();
    assert_eq!(verifier.verify_service(&own).unwrap().sub, "gateway");

    // The signer itself refuses to name another service.
    assert!(gateway.issue(&ServiceClaims::new("users", TTL)).is_err());

    // A compromised `users` service signs `sub: gateway` with ITS OWN key and key id by hand, going around the
    // signer's check. (A user-kind signer refuses the role `service`, so it cannot make this token either.)
    assert!(
        Signer::<User>::ed25519(&users_private, "users")
            .unwrap()
            .issue(&Claims::new("users", "service", None, TTL, ()))
            .is_err()
    );
    let by_hand = |sub: &str| {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("users".into());
        let payload = json!({ "sub": sub, "role": "service", "iat": 1, "exp": 4_102_444_800_u64 });
        encode(&header, &payload, &EncodingKey::from_ed_der(&users_private)).unwrap()
    };
    assert_eq!(verifier.verify_service(&by_hand("gateway")), Err(Error::ServiceTokenInvalid));
    // The same forger naming itself is fine: the binding rejects only impersonation.
    assert_eq!(verifier.verify_service(&by_hand("users")).unwrap().sub, "users");

    // A token relabelled with another service's key id fails on the signature.
    assert!(verifier.verify_service(&relabel(&own, "users")).is_err());
}

fn relabel(token: &str, kid: &str) -> String {
    use base64::Engine;
    let mut parts = token.split('.').map(str::to_owned).collect::<Vec<_>>();
    let mut header: serde_json::Value =
        serde_json::from_slice(&base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&parts[0]).unwrap()).unwrap();
    header["kid"] = kid.into();
    parts[0] = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    parts.join(".")
}

#[test]
fn the_legacy_shared_service_secret_keeps_working_during_migration() {
    let legacy = hmmly_auth_core::ServiceKeys::hs256(SECRET);
    let token = legacy.issue(&ServiceClaims::new("anything", TTL)).unwrap();
    let (_, public, _) = service_signer("gateway");
    let migrating = Verifier::<Service>::new().with_ed25519("gateway", &public).unwrap().with_hs256(SECRET).unwrap();
    assert_eq!(migrating.verify_service(&token).unwrap().sub, "anything");
}

fn assertion_pair() -> (AssertionSigner, Vec<u8>) {
    let (private, public) = pair();
    (AssertionSigner::ed25519(&private, "gw1").unwrap().issuer("gateway"), public)
}

fn assertion_verifier(public: &[u8], audience: &str) -> AssertionVerifier {
    AssertionVerifier::new().with_ed25519("gw1", public).unwrap().expect_issuer("gateway").expect_audience(audience)
}

#[test]
fn assertions_are_short_lived_audience_bound_and_verify_only() {
    let (signer, public) = assertion_pair();
    let assertion = Assertion::from_claims(claims(), "users", Duration::from_secs(3600));
    assert_eq!(assertion.exp - assertion.iat, MAX_ASSERTION_TTL.as_secs(), "ttl is capped");
    let token = signer.issue(&assertion).unwrap();

    let got = assertion_verifier(&public, "users").verify_assertion::<Ext>(&token).unwrap();
    assert_eq!((got.sub.as_str(), got.tv, got.ext.tier.as_str()), ("u1", Some(1), "regular"));
    assert_eq!(got.into_claims().role, "user");

    // Another service's verifier refuses it, and so does one with no audience configured.
    assert_eq!(assertion_verifier(&public, "location").verify_assertion::<Ext>(&token), Err(Error::AssertionInvalid));
    let no_audience = AssertionVerifier::new().with_ed25519("gw1", &public).unwrap();
    assert_eq!(no_audience.verify_assertion::<Ext>(&token), Err(Error::AssertionInvalid));
    // A wrong key, or an expired assertion beyond the short leeway, is refused.
    let (_, other_public) = assertion_pair();
    assert!(assertion_verifier(&other_public, "users").verify_assertion::<Ext>(&token).is_err());
    let mut stale = Assertion::from_claims(claims(), "users", Duration::from_secs(10));
    stale.iat -= 100;
    stale.exp -= 100;
    assert!(assertion_verifier(&public, "users").verify_assertion::<Ext>(&signer.issue(&stale).unwrap()).is_err());
}

#[test]
fn assertions_and_other_tokens_cannot_stand_in_for_each_other() {
    let (private, public) = pair();
    let assertion_signer = AssertionSigner::ed25519(&private, "k1").unwrap().issuer("gateway");
    let user_signer = Signer::<User>::ed25519(&private, "k1").unwrap().issuer("gateway");
    let assertion = assertion_signer.issue(&Assertion::from_claims(claims(), "users", TTL)).unwrap();
    let user_token = user_signer.issue(&claims()).unwrap();

    // Same private key, same kid, same issuer on purpose: only the token type keeps them apart.
    let user_verifier = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    let forwarded = AssertionVerifier::new().with_ed25519("k1", &public).unwrap().expect_audience("users");
    assert!(!verified(&user_verifier, &assertion));
    assert!(forwarded.verify_assertion::<Ext>(&user_token).is_err());
    assert!(Verifier::<Service>::new().with_ed25519("k1", &public).unwrap().verify_service(&assertion).is_err());
}

#[test]
fn the_unscoped_window_never_applies_to_assertions() {
    let (private, public) = pair();
    // An assertion with NO audience cannot be built through the library, so forge one by hand with the
    // real key, key id, issuer and token type.
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("gw1".into());
    header.typ = Some("hmmly-assertion+jwt".into());
    let payload =
        json!({ "sub": "u1", "role": "admin", "iss": "gateway", "iat": 1, "exp": 4_102_444_800_u64, "tier": "x" });
    let forged = encode(&header, &payload, &EncodingKey::from_ed_der(&private)).unwrap();

    let window = SystemTime::now() + Duration::from_secs(3600);
    let verifier = assertion_verifier(&public, "users").accept_unscoped_until(window);
    assert_eq!(verifier.verify_assertion::<Ext>(&forged), Err(Error::AssertionInvalid), "no aud, window open");
    // The type also requires `aud`, so check the verifier's own rule on the raw claims.
    assert!(verifier.verify::<serde_json::Value>(&forged).is_none(), "the window must not excuse a missing aud");

    // Sanity: the same token WITH the right audience is accepted, so the refusal above is about `aud`.
    let mut with_aud = payload.clone();
    with_aud["aud"] = "users".into();
    let accepted = encode(&header, &with_aud, &EncodingKey::from_ed_der(&private)).unwrap();
    assert!(verifier.verify_assertion::<Ext>(&accepted).is_ok());
}

#[test]
fn leeway_defaults_are_short_for_assertions_and_unchanged_for_users() {
    let (private, public) = pair();
    let mut expired = claims();
    expired.iat -= 1000;
    expired.exp = expired.iat + 970; // 30 s in the past
    let user = Signer::<User>::ed25519(&private, "k1").unwrap().issue(&expired).unwrap();
    let default_verifier = Verifier::<User>::new().with_ed25519("k1", &public).unwrap();
    assert!(verified(&default_verifier, &user), "user tokens keep the 60 s leeway of 0.1");
    assert!(!verified(&default_verifier.leeway(Duration::ZERO), &user), "leeway can be tightened");

    let mut stale = Assertion::from_claims(claims(), "users", TTL);
    stale.exp = stale.iat - 30;
    let assertion = AssertionSigner::ed25519(&private, "k1").unwrap().issue(&stale).unwrap();
    let forwarded = AssertionVerifier::new().with_ed25519("k1", &public).unwrap().expect_audience("users");
    assert!(forwarded.verify_assertion::<Ext>(&assertion).is_err(), "assertions get only 5 s");
}
