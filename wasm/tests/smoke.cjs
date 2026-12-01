// Runs the compiled browser client under Node. Usage: node smoke.cjs <dir with the nodejs-target build>
const assert = require('node:assert/strict');
const path = require('node:path');
const wasm = require(path.resolve(process.argv[2], 'hmmly_auth_wasm.js'));

const bytes = (s) => new TextEncoder().encode(s);
const throwsCode = (fn, code) => assert.throws(fn, (e) => e === code || (e && e.message === code) || String(e) === code, `expected ${code}`);

// The exports deployed code relies on are still there, with the same names.
for (const name of ['init', 'register_start', 'register_finish', 'login_start', 'login_finish',
                    'set_password_policy', 'set_password_denylist', 'register_finish_with_key']) {
  assert.equal(typeof wasm[name], 'function', `missing export ${name}`);
}
wasm.init();

// Login needs no policy; registration refuses until one is set.
assert.match(wasm.login_start(bytes('whatever')), /^[A-Za-z0-9+/]+=*$/);
throwsCode(() => wasm.register_start(bytes('a-long-enough-password')), 'NO_PASSWORD_POLICY');
assert.throws(() => wasm.login_finish(bytes('x'), 'AAAA')); // not a valid server response

// Bounds are validated.
for (const [min, max] of [[7, undefined], [129, undefined], [8, 7], [8, 1025]]) {
  throwsCode(() => wasm.set_password_policy(min, max), 'INVALID_PASSWORD_POLICY: min must be 8..=128, max between min and 1024');
}
wasm.set_password_policy(8, null);

// Length counts characters, not bytes or UTF-16 units; too short and too long are refused.
throwsCode(() => wasm.register_start(bytes('short')), 'PASSWORD_TOO_SHORT');
throwsCode(() => wasm.register_start(bytes('\u{1F600}'.repeat(7))), 'PASSWORD_TOO_SHORT');
assert.ok(wasm.register_start(bytes('\u{1F600}'.repeat(8))));
wasm.set_password_policy(8, 12);
throwsCode(() => wasm.register_start(bytes('a'.repeat(13))), 'PASSWORD_TOO_LONG');
wasm.set_password_policy(8, null);

// The denylist callback: refuses on true, on a throwing callback, and can be removed.
wasm.set_password_denylist((pw) => pw === 'password1234');
throwsCode(() => wasm.register_start(bytes('password1234')), 'PASSWORD_DENIED');
assert.ok(wasm.register_start(bytes('a-different-password')));
wasm.set_password_denylist(() => { throw new Error('boom'); });
throwsCode(() => wasm.register_start(bytes('a-different-password')), 'PASSWORD_DENIED');
wasm.set_password_denylist(null);
assert.ok(wasm.register_start(bytes('a-different-password')));

// The password is checked again at the second step: a weak or denied one cannot be swapped in.
wasm.register_start(bytes('a-long-enough-password'));
throwsCode(() => wasm.register_finish(bytes('weak'), 'AAAA'), 'PASSWORD_TOO_SHORT');
wasm.set_password_denylist((pw) => pw === 'a-long-enough-password');
throwsCode(() => wasm.register_finish(bytes('a-long-enough-password'), 'AAAA'), 'PASSWORD_DENIED');

// The variant that also returns the export key checks the new password at the second step too.
wasm.set_password_denylist(null);
wasm.register_start(bytes('a-long-enough-password'));
throwsCode(() => wasm.register_finish_with_key(bytes('weak'), 'AAAA'), 'PASSWORD_TOO_SHORT');

console.log('wasm smoke test: ok');
