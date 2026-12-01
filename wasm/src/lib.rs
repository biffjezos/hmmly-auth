//! Browser OPAQUE client. Exports `init`, `register_start`, `register_finish`, `login_start` and
//! `login_finish`; all messages are base64 strings (see `hmmly_auth_opaque::wire`).
//!
//! State between a `*_start` and its `*_finish` lives in a thread-local [`Client`]: one registration
//! and one login can be in progress at a time, which holds for a single-threaded worker.

use std::cell::RefCell;

use hmmly_auth_opaque::client::{Client, ClientError};
use js_sys::{Object, Reflect};
use wasm_bindgen::prelude::*;

thread_local! {
    static CLIENT: RefCell<Client> = RefCell::new(Client::new());
}

fn run<T>(step: impl FnOnce(&mut Client) -> Result<T, ClientError>) -> Result<T, JsValue> {
    CLIENT.with(|client| step(&mut client.borrow_mut())).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Call once after loading the module. Installs the panic hook when built with the `panic-hook` feature; otherwise does nothing.
#[wasm_bindgen]
pub fn init() {
    #[cfg(feature = "panic-hook")]
    console_error_panic_hook::set_once();
}

/// Start registration. Returns the base64 request for the server.
#[wasm_bindgen]
pub fn register_start(password: &[u8]) -> Result<String, JsValue> {
    run(|client| client.register_start(password))
}

/// Finish registration with the server's base64 response. Returns the base64 upload for the server.
#[wasm_bindgen]
pub fn register_finish(password: &[u8], server_response: &str) -> Result<String, JsValue> {
    run(|client| client.register_finish(password, server_response))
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
    let result = Object::new();
    Reflect::set(&result, &"finalization".into(), &proof.finalization.into())?;
    Reflect::set(&result, &"exportKey".into(), &proof.export_key.into())?;
    Ok(result.into())
}
