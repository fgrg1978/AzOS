// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Only `termd` reads the passphrase. On secure attention, draw the prompt only after `Login::end` succeeds.
//! [`credential`] uses PBKDF2-HMAC-SHA256 with [`ROUNDS`] rounds and the user name as salt.
//! The kernel checks the signed [login.NAME] row using the board secret.
//! PBKDF2 also stretches guesses in case that secret is exposed.
#![no_std]
#![forbid(unsafe_code)]

pub use azos_idl::{IdlError, MsgDesc, Transport};
use azos_crypto::hkdf::hmac_sha256;
use azos_idl::azos_interface;

pub const LOGIN_ID: u32 = 0x4C4F_474E;
pub const ENDPOINT: &str = "endpoint.login";

/// Longest user name, in bytes: the kernel's `login` op carries it in two words.
pub const NAME_MAX: usize = 16;
pub const NAME_WORDS: usize = NAME_MAX / 8;
pub const CREDENTIAL_BYTES: usize = 32;
pub const CREDENTIAL_WORDS: usize = CREDENTIAL_BYTES / 8;
/// Longest passphrase the prompt takes, in bytes.
pub const PASSPHRASE_MAX: usize = 128;
pub const ROUNDS: u32 = 4096;

pub mod state {
    /// No login gate is active; the console session is the system’s.
    pub const OPEN: u32 = 0;
    /// Users are enrolled, and no user session is active.
    pub const LOCKED: u32 = 1;
    pub const SESSION: u32 = 2;
    /// Nobody can log in yet: [`Login::first`](super::Login::first) is the one thing taken.
    pub const FIRST_USER: u32 = 3;
}

pub mod ended {
    /// The session has fully stopped, or none was active; the terminal can draw the secure prompt.
    pub const OK: u32 = 0;
    /// The shell survived; do not draw the secure prompt because it could read or obscure it.
    pub const RUNNING: u32 = 1;
}

pub mod status {
    pub const STARTED: u32 = 0;
    /// Unknown user, wrong credential, or locked account; a single answer hides account existence.
    pub const REFUSED: u32 = 1;
    /// The board has no root for verification, or the service cannot reach the kernel verifier.
    pub const NOT_READY: u32 = 2;
    /// The credential was admitted but the user's session failed to start.
    pub const NO_SESSION: u32 = 3;
    /// A user session is live already, or nobody is enrolled.
    pub const NOT_NOW: u32 = 4;
}

/// `termd` is the sole client and the login service is the server.
#[azos_interface(id = 0x4C4F_474E, level = 2, words = 8)]
pub trait Login {
    #[idempotent]
    fn state(&self) -> u32;
    /// The wire arguments are a NUL-padded name from [`pack_name`] and words from [`pack_credential`].
    fn login(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS]) -> u32;
    /// Stop the user's shell and everything beneath it. [`ended::OK`] also covers no active session.
    /// [`ended::RUNNING`] leaves the session recorded and blocks another login.
    fn end(&mut self) -> u32;
    /// Make the device's first user with the code on its label ([`parse_code`]) and start its session; the answer is a
    /// [`status`], [`status::NOT_NOW`] in any state but [`state::FIRST_USER`].
    fn first(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], code: u64) -> u32;
}

/// Characters of the device's code, without its dashes.
pub const CODE_CHARS: usize = 12;
/// Crockford's base 32: no I, L, O or U.
const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The shortest passphrase the first user may take.
pub const FIRST_PASSPHRASE_MIN: usize = 8;

/// The device's code as typed: twelve characters, dashes, blanks and case aside, with O read as 0 and I and L as 1.
pub fn parse_code(typed: &[u8]) -> Option<u64> {
    let (mut code, mut n) = (0u64, 0);
    for &b in typed.iter().filter(|b| !matches!(b, b'-' | b' ')) {
        let c = match b.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            c => c,
        };
        let v = CODE_ALPHABET.iter().position(|&a| a == c)?;
        code = code << 5 | v as u64;
        n += 1;
        if n > CODE_CHARS {
            return None;
        }
    }
    (n == CODE_CHARS).then_some(code)
}

/// Pack the name for both this interface and the kernel's login op.
/// Return `None` for embedded NUL or a name longer than [`NAME_MAX`].
pub fn pack_name(name: &[u8]) -> Option<[u64; NAME_WORDS]> {
    if name.len() > NAME_MAX || name.contains(&0) {
        return None;
    }
    let mut b = [0u8; NAME_MAX];
    b[..name.len()].copy_from_slice(name);
    Some(core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))))
}

/// The first NUL, if present, terminates the wire name.
pub fn unpack_name(words: &[u64; NAME_WORDS], out: &mut [u8; NAME_MAX]) -> usize {
    for (c, w) in out.chunks_exact_mut(8).zip(words) {
        c.copy_from_slice(&w.to_le_bytes());
    }
    out.iter().position(|&b| b == 0).unwrap_or(NAME_MAX)
}

/// Credentials use the same word format here and in the kernel's login op.
pub fn pack_credential(c: &[u8; CREDENTIAL_BYTES]) -> [u64; CREDENTIAL_WORDS] {
    core::array::from_fn(|i| u64::from_le_bytes(c[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8])))
}

pub fn unpack_credential(w: &[u64; CREDENTIAL_WORDS]) -> [u8; CREDENTIAL_BYTES] {
    let mut c = [0u8; CREDENTIAL_BYTES];
    for (b, w) in c.chunks_exact_mut(8).zip(w) {
        b.copy_from_slice(&w.to_le_bytes());
    }
    c
}

/// Domain salt prepended to the user name.
const SALT: &[u8] = b"azos console credential v1\0";

/// PBKDF2-HMAC-SHA256 (RFC 8018) for one 32-byte block.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut u = hmac_sha256(password, &[salt, &1u32.to_be_bytes()]);
    let mut t = u;
    for _ in 1..rounds {
        u = hmac_sha256(password, &[&u]);
        for (t, u) in t.iter_mut().zip(u.iter()) {
            *t ^= u;
        }
    }
    t
}

/// The terminal and enrolment tool must derive credentials identically for the same user and passphrase.
pub fn credential(user: &[u8], passphrase: &[u8]) -> [u8; CREDENTIAL_BYTES] {
    let mut salt = [0u8; SALT.len() + NAME_MAX];
    salt[..SALT.len()].copy_from_slice(SALT);
    let n = user.len().min(NAME_MAX);
    salt[SALT.len()..SALT.len() + n].copy_from_slice(&user[..n]);
    pbkdf2_sha256(passphrase, &salt[..SALT.len() + n], ROUNDS)
}
