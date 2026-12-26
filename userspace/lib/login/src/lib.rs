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
/// An ssh-ed25519 public key, as words like the credential.
pub const KEY_BYTES: usize = 32;
pub const KEY_WORDS: usize = KEY_BYTES / 8;
/// A [`status`] and a key.
pub const KEY_REPLY_WORDS: usize = 1 + KEY_WORDS;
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
    /// What an administrator asked for is done.
    pub const DONE: u32 = 5;
    /// The passphrase was right, and the kernel does not take this from that user.
    pub const NOT_ALLOWED: u32 = 6;
    /// The USB device left, or somebody answered already.
    pub const GONE: u32 = 7;
    /// No key a login may use.
    pub const BAD_KEY: u32 = 8;
    /// Written, and the disk did not confirm it: the first user, or the key, does not count until the next boot.
    pub const UNCONFIRMED: u32 = 9;
    /// The write failed, or the TPM did not count it: the key before the change may count again from the next boot.
    pub const NOT_KEPT: u32 = 10;
    /// The system is contained: it takes no new key and no yes about a USB device.
    pub const CONTAINED: u32 = 11;
}

/// Where the kernel can show a code that only the person at the machine may read, by the build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CodePlace {
    /// On the screen, if the machine has one (Kconfig `HMI_TRUSTED_PLANE`).
    pub screen: bool,
    /// Not on the serial line, which leads to another device (Kconfig `UART_CONSOLE_WIRED`).
    pub wired: bool,
}

macro_rules! contained_usb {
    ($keyboard:literal) => {
        concat!("This machine is contained after an attack or a fault, so no yes counts. ", $keyboard, " You can still refuse the device. Nothing changed")
    };
}

macro_rules! disk_code {
    ($place:literal) => {
        concat!("The kernel shows the disk, with the same eight letters and digits as here, and a code ", $place, ". To say yes, type that code on its keyboard with Ctrl and Alt held.")
    };
}

impl CodePlace {
    /// What an administrator is told whose yes about a USB device is taken. With no trusted screen the yes stands in for the code.
    pub const fn allowed_usb(self) -> &'static str {
        if self.screen {
            "Your yes is taken. The device is read once more: if it is still the same it works until it is unplugged. On a machine with a screen a keyboard also types the code shown there"
        } else {
            "Your yes is taken. The device is read once more: if it is still the same it works until it is unplugged"
        }
    }

    /// What the person is told who must say yes to an installation on a disk.
    pub const fn disk_code(self) -> &'static str {
        match (self.screen, self.wired) {
            (true, false) => disk_code!("on the screen or the serial line of this machine"),
            (false, false) => disk_code!("on the serial line of this machine"),
            (true, true) => disk_code!("on the screen of this machine, never on its serial line, which leads to another device"),
            (false, true) => "This machine cannot take a yes: this system shows the kernel's code on no screen, and the serial line leads to another device. Install from a medium built with the trusted plane (HMI_TRUSTED_PLANE).",
        }
    }

    /// What an administrator is told whose yes a contained machine does not take.
    pub const fn contained_usb(self) -> &'static str {
        match (self.screen, self.wired) {
            (true, false) => contained_usb!("It takes only a keyboard: somebody at the machine types on it the code that the screen or the serial line shows. If neither shows one, plug the keyboard in again."),
            (false, false) => contained_usb!("It takes only a keyboard: somebody at the machine types on it the code that the serial line shows. If it shows none, plug the keyboard in again."),
            (true, true) => contained_usb!("It takes only a keyboard: somebody at the machine types on it the code that the screen shows. The serial line leads to another device and never shows it: without a screen no new keyboard works until the operator ends the containment."),
            (false, true) => contained_usb!("It takes no new keyboard either: it has no screen for the code, and its serial line leads to another device. When the operator has ended the containment, plug the device in again and answer again."),
        }
    }
}

/// What [`Login::ssh_key`] does with the key of the user the device made.
pub mod key_act {
    pub const SHOW: u32 = 0;
    pub const REMOVE: u32 = 1;
    /// Take the key of the [`Login::offer_key`] just before.
    pub const SET: u32 = 2;
}

/// `termd` is the sole client and the login service is the server.
#[azos_interface(id = 0x4C4F_474E, level = 3, words = 8)]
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
    /// Let in the USB device `claim` that waits for an administrator, until it is unplugged. The passphrase is for this one
    /// answer and starts no session; the answer is a [`status`], [`status::NOT_NOW`] in any state but [`state::LOCKED`].
    fn allow_usb(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], claim: u64) -> u32;
    /// Keep it out, like [`Login::allow_usb`].
    fn refuse_usb(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], claim: u64) -> u32;
    /// The key for the next [`Login::ssh_key`], whatever that does. One message has no room for both.
    fn offer_key(&mut self, key: [u64; KEY_WORDS]);
    /// Do `act` ([`key_act`]) with the user's SSH key: a [`status`], and the key that logs the user in now, zeros for none.
    /// The passphrase is for this one act and starts no session.
    fn ssh_key(&mut self, user: [u64; NAME_WORDS], credential: [u64; CREDENTIAL_WORDS], act: u32) -> [u64; KEY_REPLY_WORDS];
}

/// The key blob of an `ssh-ed25519` key (RFC 8709 section 4) before the key itself.
const KEY_BLOB_HEAD: &[u8; 19] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
const KEY_BLOB: usize = KEY_BLOB_HEAD.len() + KEY_BYTES;
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The key of a line of `ssh-keygen`'s `.pub` file, `ssh-ed25519 AAAA... comment`. The comment is not looked at.
pub fn parse_key_line(line: &[u8]) -> Option<[u8; KEY_BYTES]> {
    let mut words = line.split(|b| *b == b' ').filter(|w| !w.is_empty());
    if words.next()? != b"ssh-ed25519" {
        return None;
    }
    let text = words.next().filter(|t| t.len() * 3 == KEY_BLOB * 4)?;
    let mut blob = [0u8; KEY_BLOB];
    for (out, four) in blob.chunks_exact_mut(3).zip(text.chunks_exact(4)) {
        let mut v = 0u32;
        for c in four {
            v = v << 6 | BASE64.iter().position(|a| a == c)? as u32;
        }
        out.copy_from_slice(&v.to_be_bytes()[1..]);
    }
    blob.strip_prefix(KEY_BLOB_HEAD)?.try_into().ok()
}

pub const FINGERPRINT_BYTES: usize = 50;

/// `SHA256:...` as `ssh-keygen -l` shows it.
pub fn fingerprint(key: &[u8; KEY_BYTES]) -> [u8; FINGERPRINT_BYTES] {
    let mut h = azos_crypto::sha256::Sha256::new();
    h.update(KEY_BLOB_HEAD);
    h.update(key);
    let hash = h.finalize();
    let mut out = *b"SHA256:...........................................";
    for (at, c) in out[7..].iter_mut().enumerate() {
        let bit = at * 6;
        let two = u16::from_be_bytes([hash[bit / 8], *hash.get(bit / 8 + 1).unwrap_or(&0)]);
        *c = BASE64[usize::from(two >> (10 - bit % 8) & 63)];
    }
    out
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

pub fn pack_key(k: &[u8; KEY_BYTES]) -> [u64; KEY_WORDS] {
    pack_credential(k)
}

pub fn unpack_key(w: &[u64; KEY_WORDS]) -> [u8; KEY_BYTES] {
    unpack_credential(w)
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
