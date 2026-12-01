//! Browser OPAQUE client. Exports `init`, `set_password_policy`, `set_password_denylist`, `register_start`,
//! `register_finish`, `register_finish_with_key`, `login_start` and `login_finish`; all messages are base64 strings (see `hmmly_auth_opaque::wire`).
//!
//! State between a `*_start` and its `*_finish` lives in a thread-local [`Client`]: one registration
//! and one login can be in progress at a time, which holds for a single-threaded worker.
//!
//! Registration (which includes a password change) refuses until `set_password_policy` was called, and checks
//! every new password at both steps. The policy is client-side only: a modified client can skip it.

use std::cell::RefCell;

use hmmly_auth_opaque::{
    PasswordPolicy, PolicyViolation,
    client::{Client, ClientError},
};
use js_sys::{Function, Object, Reflect};
use wasm_bindgen::prelude::*;

thread_local! {
    static CLIENT: RefCell<Client> = RefCell::new(Client::new());
    static DENYLIST: RefCell<Option<Function>> = const { RefCell::new(None) };
}

fn run<T>(step: impl FnOnce(&mut Client) -> Result<T, ClientError>) -> Result<T, JsValue> {
    CLIENT.with(|client| step(&mut client.borrow_mut())).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Check a new password against the policy, then against the denylist callback if one was set.
/// A callback that throws counts as a refusal.
fn check_new_password(password: &[u8]) -> Result<(), JsValue> {
    run(|client| client.check_new_password(password))?;
    let denied = DENYLIST.with(|hook| {
        hook.borrow().as_ref().is_some_and(|callback| {
            let text = String::from_utf8_lossy(password);
            callback.call1(&JsValue::NULL, &JsValue::from_str(&text)).map_or(true, |verdict| verdict.is_truthy())
        })
    });
    if denied { Err(JsValue::from_str(PolicyViolation::Denied.code())) } else { Ok(()) }
}

/// Call once after loading the module. Installs the panic hook when built with the `panic-hook` feature; otherwise does nothing.
#[wasm_bindgen]
pub fn init() {
    #[cfg(feature = "panic-hook")]
    console_error_panic_hook::set_once();
}

/// Set the rule new passwords must meet: a minimum length (8 to 128) and an optional maximum, counted in
/// Unicode characters of the password as typed (no trimming, no normalization). Throws
/// `INVALID_PASSWORD_POLICY` for bounds outside those limits. Registration refuses until this was called.
#[wasm_bindgen]
pub fn set_password_policy(min: u32, max: Option<u32>) -> Result<(), JsValue> {
    let to_usize = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
    let policy =
        PasswordPolicy::new(to_usize(min), max.map(to_usize)).map_err(|e| JsValue::from_str(&e.to_string()))?;
    run(|client| {
        client.set_password_policy(policy);
        Ok(())
    })
}

/// Optionally supply a function `(password: string) => boolean` that returns true for passwords that must be
/// refused (for example a list of common passwords). Pass `null` to remove it. It runs in the browser: the
/// library makes no network request.
#[wasm_bindgen]
pub fn set_password_denylist(callback: Option<Function>) {
    DENYLIST.with(|hook| *hook.borrow_mut() = callback);
}

/// Start registration. Returns the base64 request for the server. Throws `NO_PASSWORD_POLICY` until a policy
/// was set, and `PASSWORD_TOO_SHORT`, `PASSWORD_TOO_LONG`, `PASSWORD_NOT_TEXT` or `PASSWORD_DENIED` for a
/// password that does not meet it.
#[wasm_bindgen]
pub fn register_start(password: &[u8]) -> Result<String, JsValue> {
    check_new_password(password)?;
    run(|client| client.register_start(password))
}

/// Finish registration with the server's base64 response. Returns the base64 upload for the server. The password
/// is checked again (it is passed in again here).
#[wasm_bindgen]
pub fn register_finish(password: &[u8], server_response: &str) -> Result<String, JsValue> {
    check_new_password(password)?;
    run(|client| client.register_finish(password, server_response))
}

/// Finish registration like `register_finish`, and also return the export key: `{ upload, exportKey }` (both base64).
/// Use it when something in the browser is protected with the export key; at registration and at a password change the
/// new key is only available from this call. The password is checked again here, like in `register_finish`.
#[wasm_bindgen]
pub fn register_finish_with_key(password: &[u8], server_response: &str) -> Result<JsValue, JsValue> {
    check_new_password(password)?;
    let result = run(|client| client.register_finish_with_key(password, server_response))?;
    object([("upload", result.upload), ("exportKey", result.export_key)])
}

/// A JS object with string fields.
fn object<const N: usize>(fields: [(&str, String); N]) -> Result<JsValue, JsValue> {
    let result = Object::new();
    for (name, value) in fields {
        Reflect::set(&result, &name.into(), &value.into())?;
    }
    Ok(result.into())
}

/// Start login. Returns the base64 request for the server.
#[wasm_bindgen]
pub fn login_start(password: &[u8]) -> Result<String, JsValue> {
    run(|client| client.login_start(password))
}

/// Finish login with the server's base64 response. Returns `{ finalization, exportKey }`
/// (both base64) or throws `"Incorrect password."`.
#[wasm_bindgen]
pub fn login_finish(password: &[u8], server_response: &str) -> Result<JsValue, JsValue> {
    let proof = run(|client| client.login_finish(password, server_response))?;
    object([("finalization", proof.finalization), ("exportKey", proof.export_key)])
}
