//! The password policy: bounds, counting and what it deliberately does not do.

use hmmly_auth_opaque::{PasswordPolicy, PolicyViolation};

fn policy(min: usize, max: Option<usize>) -> PasswordPolicy {
    PasswordPolicy::new(min, max).unwrap()
}

#[test]
fn configured_bounds_are_validated() {
    assert!(PasswordPolicy::new(7, None).is_err());
    assert!(PasswordPolicy::new(8, None).is_ok());
    assert!(PasswordPolicy::new(128, None).is_ok());
    assert!(PasswordPolicy::new(129, None).is_err());
    assert!(PasswordPolicy::new(0, None).is_err());
    assert!(PasswordPolicy::new(8, Some(7)).is_err(), "max below min");
    assert!(PasswordPolicy::new(8, Some(8)).is_ok());
    assert!(PasswordPolicy::new(8, Some(1024)).is_ok());
    assert!(PasswordPolicy::new(8, Some(1025)).is_err());
    let p = policy(12, Some(64));
    assert_eq!((p.min(), p.max()), (12, Some(64)));
}

#[test]
fn length_counts_unicode_scalar_values_as_typed() {
    let p = policy(8, None);
    assert_eq!(p.check("😀".repeat(7).as_bytes()), Err(PolicyViolation::TooShort), "an emoji counts once");
    assert_eq!(p.check("😀".repeat(8).as_bytes()), Ok(()));
    // No normalization: "é" typed as one character is 1, typed as e + combining accent is 2.
    assert_eq!(p.check("\u{e9}".repeat(8).as_bytes()), Ok(()));
    assert_eq!(p.check("\u{e9}".repeat(7).as_bytes()), Err(PolicyViolation::TooShort));
    assert_eq!(p.check("e\u{301}".repeat(4).as_bytes()), Ok(()), "8 scalar values, 4 visible characters");
}

#[test]
fn there_is_no_trimming() {
    // Documented behaviour: spaces count. Whether that is wise is the application's decision.
    assert_eq!(policy(8, None).check(b"        "), Ok(()));
}

#[test]
fn the_maximum_applies_when_set() {
    let capped = policy(8, Some(16));
    assert_eq!(capped.check(&[b'a'; 16]), Ok(()));
    assert_eq!(capped.check(&[b'a'; 17]), Err(PolicyViolation::TooLong));
    assert_eq!(policy(8, None).check(&[b'a'; 5000]), Ok(()), "no maximum unless one is set");
}

#[test]
fn text_that_is_not_utf8_is_refused() {
    assert_eq!(
        policy(8, None).check(&[0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7]),
        Err(PolicyViolation::NotText)
    );
}

#[test]
fn violations_have_stable_codes() {
    assert_eq!(PolicyViolation::TooShort.code(), "PASSWORD_TOO_SHORT");
    assert_eq!(PolicyViolation::TooLong.code(), "PASSWORD_TOO_LONG");
    assert_eq!(PolicyViolation::NotText.code(), "PASSWORD_NOT_TEXT");
    assert_eq!(PolicyViolation::Denied.code(), "PASSWORD_DENIED");
}
