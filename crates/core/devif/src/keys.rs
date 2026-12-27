// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Keys the kernel holds, used by handle. The secret stays in the keystore. A handle is a name in one owner's table (`owner_root`, 0 is the system). Another owner presenting it is refused and recorded.
//! `READ` uses a key and takes its public part, and stays allowed while contained. `WRITE` mints a key and is refused while contained, except a named [`Keys::generate`] (the board determines it). [`Keys::destroy`] needs `WRITE` and is always allowed. `EXEC` lets a key leave, wrapped, or opens a console session. A use outside [`Policy`] is [`outcome::DENIED`] and a `key-use` record. `NO_RESOURCE`: no such handle. `BAD_ARGUMENT`: a malformed policy, name, message or buffer. `BUSY`: the table, or this owner's share, is full. `REFUSED`: the name exists under another policy. `UNSUPPORTED`: an algorithm not served ([`alg`]), or a device key with no key device in the build. `NOT_READY`: the pool is unseeded, the backend has no root, or the device holds no secret for this user's account.

use crate::outcome::Out;
use azos_idl::{azos_interface, Cap, Reader, Wire, Writer};

/// Interface id, ASCII "KEYS".
pub const KEYS_ID: u32 = 0x4B45_5953;

/// Words of a key's name: 16 bytes.
pub const NAME_WORDS: usize = 2;
/// Words of a secret or a data block: 32 bytes.
pub const BLOCK_WORDS: usize = 4;
/// Words of a sealed block: the 32 bytes and a 16-byte tag.
pub const SEALED_WORDS: usize = 6;
/// Most bytes of a message [`Keys::sign`] takes from the buffer.
pub const SIGN_MSG_MAX: usize = 256;
/// Longest signature of an algorithm the keystore serves ([`alg::sig_bytes`]).
pub const SIG_MAX: usize = alg::most(true);
/// Longest public key of an algorithm the keystore serves ([`alg::public_bytes`]).
pub const PUBLIC_MAX: usize = alg::most(false);
/// Words of the answer of [`Keys::public`].
pub const PUBLIC_WORDS: usize = PUBLIC_MAX.div_ceil(8);
/// Least size of the buffer of [`Keys::sign`]: room for the message or the signature.
pub const SIGN_BUF_MIN: usize = if SIGN_MSG_MAX > SIG_MAX { SIGN_MSG_MAX } else { SIG_MAX };

pub const PROOF_BYTES: usize = 128;
/// Bytes of the server KEXINIT cookie [`Keys::kex_cookie`] hands out.
pub const COOKIE_BYTES: usize = 16;
/// Most bytes of the exchange-hash input [`Keys::sign_kex`] takes from the buffer: the client's and the server's KEXINIT at the 35000 bytes of an RFC 4253 section 6.1 packet each, and the other fields, in whole 4 KiB pages.
pub const KEX_INPUT_MAX: usize = 18 * 4096;

/// What a key computes, the `alg` of its [`Policy`]. Each purpose has one: [`alg::ED25519`] signs, [`alg::SIV_CHACHA20_HMAC_SHA256`] seals and wraps, [`alg::HKDF_SHA256`] derives.
/// [`NONE`](alg::NONE) is `BAD_ARGUMENT`; any id not served here, the reserved ones too, is `UNSUPPORTED`, never computed as another.
pub mod alg {
    /// No algorithm named: a policy of the shape before keys named theirs.
    pub const NONE: u16 = 0;
    /// Ed25519 (RFC 8032), the signing ids being those of signed formats.
    pub const ED25519: u16 = 1;
    /// Reserved, not served: ML-DSA-65 (FIPS 204).
    pub const ML_DSA_65: u16 = 2;
    /// Reserved, not served: SLH-DSA-SHA2-128s (FIPS 205).
    pub const SLH_DSA_SHA2_128S: u16 = 3;
    /// SIV of 32-byte blocks: ChaCha20, its nonce from an HMAC-SHA256 tag cut to 16 bytes.
    pub const SIV_CHACHA20_HMAC_SHA256: u16 = 0x8001;
    pub const HKDF_SHA256: u16 = 0x8002;

    /// The algorithms served.
    pub const SERVED: [u16; 3] = [ED25519, SIV_CHACHA20_HMAC_SHA256, HKDF_SHA256];

    /// Bytes of a signature of `alg`; 0 for one that does not sign or is not served.
    pub const fn sig_bytes(alg: u16) -> usize {
        match alg {
            ED25519 => 64,
            _ => 0,
        }
    }

    /// Bytes of a public key of `alg`; 0 for a symmetric one or one not served.
    pub const fn public_bytes(alg: u16) -> usize {
        match alg {
            ED25519 => 32,
            _ => 0,
        }
    }

    pub(super) const fn most(sig: bool) -> usize {
        let mut most = 0;
        let mut i = 0;
        while i < SERVED.len() {
            let n = if sig { sig_bytes(SERVED[i]) } else { public_bytes(SERVED[i]) };
            if n > most {
                most = n;
            }
            i += 1;
        }
        most
    }
}

/// What a key is for. Exactly one.
pub mod purpose {
    /// A signing key: [`super::Keys::sign`] and [`super::Keys::public`].
    pub const SIGN: u8 = 1;
    /// A symmetric key that seals and opens 32-byte blocks.
    pub const SEAL: u8 = 2;
    /// A symmetric key that children are derived from.
    pub const DERIVE: u8 = 4;
    /// A symmetric key that wraps other keys.
    pub const WRAP: u8 = 8;
}

/// Who may use a key.
pub mod envelope {
    /// Any task of the owner.
    pub const OWNER: u8 = 0;
    /// The tasks of the owner that run the image that made the key.
    pub const IMAGE: u8 = 1;
}

/// Where a key's secret comes from.
pub mod backend {
    /// Random, in RAM, until the key is destroyed or the system resets.
    pub const VOLATILE: u8 = 0;
    /// Derived from the board seed (BOOTMETA).
    pub const BOOT: u8 = 1;
    /// Derived from a secret in a TPM NV index.
    pub const TPM_NV: u8 = 2;
    /// Derived from a secret in a file on a sealed volume.
    pub const VOLUME: u8 = 3;
    /// Held by a device that signs with it and never gives it out: not wrappable, not exported, and no software copy takes over when the device fails (what the key protects comes back through the recovery code). A build with no key device answers `UNSUPPORTED`.
    pub const DEVICE: u8 = 4;
}

/// Read-write, kernel-mapped memory object of at least [`SIGN_BUF_MIN`] bytes. It stays in the caller's table. The caller holds `READ` and `WRITE` on it.
pub struct KeyBuf;

/// The policy of a key, as two wire words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// One of [`purpose`].
    pub purpose: u8,
    /// One of [`alg`], the one of the purpose.
    pub alg: u16,
    /// One of [`envelope`].
    pub envelope: u8,
    /// One of [`backend`].
    pub backend: u8,
    /// May leave the keystore, wrapped.
    pub wrappable: bool,
    /// Uses the handle serves. 0 is no limit.
    pub max_uses: u32,
    /// Seconds the handle lives. 0 is no expiry.
    pub ttl_s: u32,
}

/// What a passphrase became, in a call. No other value has it: the words it is taken from are wiped, and its own when it is dropped.
pub struct Credential([u64; BLOCK_WORDS]);

impl Credential {
    pub fn take(words: &mut [u64; BLOCK_WORDS]) -> Self {
        let taken = Self(*words);
        wipe(words);
        taken
    }

    /// For a [`Keys::device_answer`] after a console login, which looks at none.
    pub const fn none() -> Self {
        Self([0; BLOCK_WORDS])
    }

    pub fn words(&self) -> &[u64; BLOCK_WORDS] {
        &self.0
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(words: &mut [u64; BLOCK_WORDS]) {
    *words = [0; BLOCK_WORDS];
    // Nobody reads them again, so without a reader the compiler may leave the zeros out.
    core::hint::black_box(words);
}

impl Wire for Credential {
    const WORDS: usize = BLOCK_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        for &word in &self.0 {
            w.word(word);
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let mut c = Self::none();
        for word in &mut c.0 {
            *word = r.word();
        }
        c
    }
}

impl Wire for Policy {
    const WORDS: usize = 2;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(
            u64::from(self.purpose)
                | u64::from(self.envelope) << 8
                | u64::from(self.backend) << 16
                | u64::from(self.wrappable) << 24
                | u64::from(self.max_uses) << 32,
        );
        w.word(u64::from(self.ttl_s) | u64::from(self.alg) << 32);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let a = r.word();
        let b = r.word();
        // Bits 25..32 of the first word are reserved, and so are bits 48..64 of the second.
        if a >> 25 & 0x7F != 0 || b >> 48 != 0 {
            r.fail();
        }
        Policy {
            purpose: a as u8,
            alg: (b >> 32) as u16,
            envelope: (a >> 8) as u8,
            backend: (a >> 16) as u8,
            wrappable: a >> 24 & 1 != 0,
            max_uses: (a >> 32) as u32,
            ttl_s: b as u32,
        }
    }
}

#[azos_interface(id = 0x4B45_5953, level = 1)]
pub trait Keys {
    /// Make a key of `policy` and return its handle. A zero `name` with `backend::VOLATILE` draws a fresh secret. A non-zero `name` with a deriving backend derives it from that root: the same name, owner, purpose and envelope give the same key at every boot, and opening it again returns the same handle when the owner already has this policy.
    /// A name with the volatile backend, or no name with another, is `BAD_ARGUMENT`. Needs `WRITE`.
    #[op = 1]
    fn generate(&mut self, name: [u64; NAME_WORDS], policy: Policy) -> Out<u32>;

    /// Bring a 32-byte secret of the caller's own in as a volatile key of `policy` (no name, `backend::VOLATILE`). Needs `WRITE`.
    #[op = 2]
    fn import(&mut self, policy: Policy, secret: [u64; BLOCK_WORDS]) -> Out<u32>;

    /// A volatile child of the `purpose::DERIVE` key `parent`, named by `label`. The same parent and label give the same secret. The envelope is the parent's or narrower, and the child does not outlive the parent (`ttl_s` of 0 asks for the parent's remainder).
    /// Needs `WRITE` and a parent that allows `derive`.
    #[op = 3]
    fn derive(&mut self, parent: u32, label: [u64; NAME_WORDS], policy: Policy) -> Out<u32>;

    /// Public key of the `purpose::SIGN` key `key`: its first [`alg::public_bytes`] bytes, little-endian, the rest zeros. Not a use of the secret, so it is not counted against `max_uses`. Needs `READ`.
    #[op = 4]
    fn public(&mut self, key: u32) -> Out<[u64; PUBLIC_WORDS]>;

    /// Sign with the `purpose::SIGN` key `key`. The message is the first `len` bytes (1..=[`SIGN_MSG_MAX`]) of `buf`. The signature, [`alg::sig_bytes`] of the key's algorithm, replaces them. The answer is that length.
    /// A device key is signed by its device or not at all: `NOT_READY` with no device to ask, `FAULT` when it fails or its signature does not verify.
    /// `UNSUPPORTED` for a buffer the kernel cannot touch as one piece. Needs `READ`.
    #[op = 5]
    fn sign(&mut self, key: u32, buf: Cap<KeyBuf>, len: u32) -> Out<u32>;

    /// Seal the 32-byte `data` under the `purpose::SEAL` key `key`. The answer is those bytes encrypted and a 16-byte tag. Deterministic. Needs `READ`.
    #[op = 6]
    fn seal(&mut self, key: u32, data: [u64; BLOCK_WORDS]) -> Out<[u64; SEALED_WORDS]>;

    /// Open a block [`Keys::seal`] made under the same key. `DENIED` is a refused use. A block that does not open is `BAD_ARGUMENT`, and the use is counted. Needs `READ`.
    #[op = 7]
    fn unseal(&mut self, key: u32, sealed: [u64; SEALED_WORDS]) -> Out<[u64; BLOCK_WORDS]>;

    /// Wrap `target`, which must be `wrappable`, under the `purpose::WRAP` key `key`. The answer is the target's secret sealed under `key`, bound to the target's purpose and algorithm. Needs `EXEC`.
    #[op = 8]
    fn wrap(&mut self, key: u32, target: u32) -> Out<[u64; SEALED_WORDS]>;

    /// A wrapped key, brought back. The new volatile key has the purpose it was wrapped with, the owner's envelope, the wrapping key's remaining time, and is not wrappable.
    /// `BAD_ARGUMENT` for a block that does not open under `key`. `REFUSED` for one wrapped before keys named their algorithm: it is not opened. Needs `WRITE`.
    #[op = 9]
    fn unwrap(&mut self, key: u32, sealed: [u64; SEALED_WORDS]) -> Out<u32>;

    /// Wipe the key and free its handle. Only the owner may, and an image-bound key only from that image. Needs `WRITE` of the capability, not of the system: allowed while contained.
    #[op = 10]
    fn destroy(&mut self, key: u32) -> Out<()>;

    /// Log `user` in on the console with `credential`: 32 bytes the caller made of what was typed. The terminal server hashes the line. The typed text never reaches here. The `[login.NAME]` row of the signed topology lists the public part of the Ed25519 key that credential derives on this board (`azos_crypto::keystore::login_public`: the board's root, the user's root and name, the credential). No secret and no hash of one is stored.
    /// The answer is the user's root (`owner_root`, never 0): the principal, 64 opaque bits compared for equality only, stable, not a position and never reused. The calling task holds a one-shot login grant: its next `SYS_SPAWN_EX` with `SPAWN_F_USER` starts that session and spends the grant, which also lapses with time. With no `[login.NAME]` row nobody is enrolled, the console session is the system's, and an empty `user` is admitted with root 0 and recorded. Once any user is enrolled an empty `user` is refused.
    /// `DENIED`: unknown user, an account this device does not hold, or a credential that does not verify (the same answer, the same work), or locked after too many failures. A `login` record (`Rule::Login`, method 4 local console) is written for every call, a refusal durably. `BAD_ARGUMENT`: not a login name. `NOT_READY`: the board holds no root, no signed topology is loaded, or another task of the Domain holds a grant. A table that cannot be read is not one with nobody in it. Needs `EXEC`.
    #[op = 11]
    fn login(&mut self, user: [u64; NAME_WORDS], credential: Credential) -> Out<u64>;

    /// A decision the SSH server took, recorded as the kernel's own `login` record (`Rule::Login`) in the sealed security log, as the console's is. `kind` is [`report_kind::KEY`] (a public-key login: the signature verified against an authorized key, or not), [`report_kind::KEX`] (a key exchange refused) or [`report_kind::REQUEST`] (a request refused).
    /// `admitted` non-zero means admitted, and only a key login can be. `attempt` is the refusals before it on the connection. `reason` is 0 admitted, 1 wrong secret, 2 locked out, 3 the method is not allowed. A key exchange or request refusal is always 3. `user` is the login name, or zero when there is none. A name that is not a login name counts as none.
    /// The record names the `[login.NAME]` row when `user` is listed there (its topology row id), and nothing when it is not. A name a client made up is not recorded as one. An admitted key login also opens the caller's session of that user ([`Keys::login_grant`]). Another kind or reason, or an admitted login of a name the topology does not list, is refused. Grants nothing by itself. Needs `WRITE`.
    #[op = 12]
    fn login_report(&mut self, kind: u32, admitted: u32, attempt: u32, reason: u32, user: [u64; NAME_WORDS]) -> Out<()>;

    /// Arm the calling task's one-shot grant for `user`, the user of the open key session ([`Keys::login_report`] admitted). The next `SYS_SPAWN_EX` with `SPAWN_F_USER` starts an image as that user's session and spends it, as the console login's does. The answer is the user's root. One command, one grant.
    /// `DENIED`: no session is open for that user (never reported admitted, another user's, dropped, or opened by another task). `BAD_ARGUMENT`: not a login name. `NOT_READY`: another task of the Domain holds a grant. Needs `WRITE`.
    #[op = 13]
    fn login_grant(&mut self, user: [u64; NAME_WORDS]) -> Out<u64>;

    /// Drop the caller's unspent Domain grant (a spawn that failed after the credential was admitted must not leave it). A non-zero `end_session` also closes its key session and discards any pending exchange or proof. Always `ok` for a holder of `WRITE` or `EXEC`.
    #[op = 14]
    fn login_drop(&mut self, end_session: u32) -> Out<()>;

    /// Show the kernel the client's public-key login signature (RFC 4252 section 7) in [`PROOF_BYTES`] of `buf`: the ssh-ed25519 key, the SSH session id, the signature. It must verify, by a key the user's `[login.NAME]` row lists or the one [`Keys::ssh_key`] gave it, over the session id of this task's last [`Keys::sign_kex`], not proved yet, or `DENIED`; then the next admitted [`Keys::login_report`] of this task for that user is accepted, once. `BAD_ARGUMENT`: not a login name. `UNSUPPORTED`: a buffer the kernel cannot touch as one piece. Needs `WRITE`.
    #[op = 15]
    fn login_prove(&mut self, buf: Cap<KeyBuf>, user: [u64; NAME_WORDS]) -> Out<()>;

    /// Begin a new exchange, discarding the caller's previous cookie, witness and pending proof. Return a fresh random cookie, [`COOKIE_BYTES`] little-endian, for the server KEXINIT. `NOT_READY`: the pool is unseeded. `BUSY`: every task slot of the exchange state is in use. Needs `WRITE`.
    #[op = 16]
    fn kex_cookie(&mut self) -> Out<[u64; 2]>;

    /// Sign the SSH exchange hash (RFC 4253 section 8) with the `purpose::SIGN` key `key`. `buf` holds the hash's input, the first `len` bytes (1..=[`KEX_INPUT_MAX`]); the kernel hashes it with SHA-256 and signs that. The fourth string, the server KEXINIT, must carry the caller's [`Keys::kex_cookie`], which this call spends; the hash becomes the session id [`Keys::login_prove`] accepts. The signature replaces the input; the answer is its length.
    /// `DENIED`: no cookie, or not in the input. `UNSUPPORTED` for a buffer the kernel cannot touch as one piece (an input over one page needs a contiguous object). Needs `READ`.
    #[op = 17]
    fn sign_kex(&mut self, key: u32, buf: Cap<KeyBuf>, len: u32) -> Out<u32>;

    /// Make `user` the first user of a device whose topology lists none, with `credential` as [`Keys::login`] takes it and `code`, the code on the device's label. The answer is the user's root and the calling task holds the one-shot grant, as after a login.
    /// An empty `user` asks: 0, a first user can be made. `UNSUPPORTED`: the build opens a console with no user (Kconfig `CONSOLE_FIRST_USER` off). `NO_RESOURCE`: there is a user already. `DENIED`: a wrong code, or locked after too many. `NOT_READY`: the board has no root, its record of the first user is not one it sealed, or it could not write the user. `FAULT`: the user is written and the medium did not confirm it; it logs in from the next boot, if that boot reads it back. Needs `EXEC`.
    #[op = 18]
    fn first_user(&mut self, user: [u64; NAME_WORDS], credential: Credential, code: u64) -> Out<u64>;

    /// Give the user [`Keys::first_user`] made the ssh-ed25519 public key `key` in place of the one it has, or none with zeros. It spends the grant [`Keys::login`] armed for that user, whatever the answer, so the credential was just checked. The key is on the medium before the answer, the view `inspect.logins` then lists it, and the user logs in over SSH with it ([`Keys::login_prove`]). What the key before it opened ends. A `login` record is written after the medium's answer for every call that may be served, an admission only for a change that was kept.
    /// `DENIED`: no grant, or another user's. `REFUSED`: a new key under containment. `BAD_ARGUMENT`: not a key, or one of small order. `NO_RESOURCE`: the device made no user, its account is erased, or a `[login.NAME]` row lists the name. `BUSY`: the records are being written, nothing changed. `NOT_READY`: the medium did not confirm it, and no key is listed until a boot reads it back. `FAULT`: a write failed, or the TPM did not count the change, and the key before it, also one that was to be removed, may go on, or count again from the next boot: do it again. `UNSUPPORTED`: Kconfig `CONSOLE_FIRST_USER` off. Needs `EXEC`.
    #[op = 19]
    fn ssh_key(&mut self, key: [u64; BLOCK_WORDS]) -> Out<()>;

    /// An administrator's answer about the USB device `device` that waits for one (Kconfig `USB_APPROVE`): `yes` 1 lets it in until it leaves its port or is reset, 0 refuses it. `device` is the `claim` the inspect tree shows, which another device, or the same one plugged in again, does not have.
    /// It spends the calling task's one-shot grant: one login, one answer, and no session. For a grant of [`Keys::login`] the passphrase was given just before, and `credential` is not looked at. One of [`Keys::login_grant`] came from a key, so `credential` is that user's, as [`Keys::login`] takes it, and wrong ones have their own count, apart from the console's (Kconfig `SSHD_USB_APPROVE`; without it no answer comes over SSH).
    /// `REFUSED`: over SSH, not the user's passphrase, or locked after too many wrong ones over SSH. `DENIED`: no grant, or its user is no administrator (`admin = true` in `[login.NAME]`, or the user the device made while no row lists one). `GONE`: that device left. `NO_RESOURCE`: nobody asks about it, or it was answered. `BAD_ARGUMENT`: another `yes`. `NOT_READY`: a yes under containment, when only the code typed on a keyboard lets it in; the device still waits. `UNSUPPORTED`: the build asks about no device. Needs `EXEC`.
    #[op = 20]
    fn device_answer(&mut self, device: u64, yes: u32, credential: Credential) -> Out<()>;

    /// The passphrase of an administrator who came in over SSH, for one order that needs it beside the key (Kconfig `SSHD_ADMIN_PASSPHRASE`). `order` names it: `azos_crypto::keystore::order_mark` of the image and its words. It takes the calling task's grant of [`Keys::login_grant`] and, when `credential` is that user's, as [`Keys::login`] takes it, arms it again: the next `SPAWN_F_USER` start may then be that order, and no other that needs the passphrase. The tries are those of [`Keys::device_answer`] over SSH.
    /// `REFUSED`: not the user's passphrase, or locked after too many wrong ones over SSH. `DENIED`: no grant of a key login, its session ended meanwhile, or its user is no administrator. `NOT_READY`: another task of the Domain holds a grant. `UNSUPPORTED`: that option or `SSHD_ADMIN_TOOLS` is off. After a refusal the grant is gone. Needs `WRITE`.
    #[op = 24]
    fn login_confirm(&mut self, order: [u64; 2], credential: Credential) -> Out<()>;
}

pub use azos_abi::keys_ops::{op, LOGIN_OPS, SIGNER_OPS, SSH_OPS};

/// `kind` values of [`Keys::login_report`].
pub mod report_kind {
    /// A login decided by public key.
    pub const KEY: u32 = 0;
    /// A key exchange the server refused.
    pub const KEX: u32 = 1;
    /// A request (channel, forwarding, subsystem) the server refused.
    pub const REQUEST: u32 = 2;
}
