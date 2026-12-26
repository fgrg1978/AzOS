// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One session at a time. The service keeps its TID and nothing else: no name, no credential, no root (the kernel's Domain has those).
//! The credential is overwritten once the kernel has judged it, the copy that builds the call's message too, and the stack that call used is scrubbed. `main` wipes the request and scrubs the stack after each dispatch. A host test sees the daemon's own copy only.

use azos_login::{ended, key_act, state, status, unpack_name, Login, CREDENTIAL_WORDS, KEY_REPLY_WORDS, KEY_WORDS, NAME_MAX, NAME_WORDS};

pub mod outcome {
    pub const DENIED: u32 = 1;
    pub const BAD_ARGUMENT: u32 = 2;
    /// The kernel cannot verify: it holds no root. Of a key: the disk did not confirm it.
    pub const NOT_READY: u32 = 3;
    /// Of the first user: written, and the disk did not confirm it.
    pub const FAULT: u32 = 4;
    /// This build opens a console nobody can log in to, or does not have what was asked for.
    pub const UNSUPPORTED: u32 = 5;
    /// Another writer holds the records the first user is written to: the person asks again.
    pub const BUSY: u32 = 6;
    /// The device has a user already. Of a USB device: nobody asks about it. Of a key: the user is not the device's own.
    pub const NO_RESOURCE: u32 = 7;
    /// Of a new key: the system is contained.
    pub const REFUSED: u32 = 8;
    pub const GONE: u32 = 11;
}

/// The monotonic time, ns: `page_ns`, or `call`'s on a machine whose shared page gives no clock (0).
pub fn now_ns(page_ns: u64, call: impl FnOnce() -> u64) -> u64 {
    if page_ns != 0 { page_ns } else { call() }
}

/// How long a stopped shell is waited for. A forced stop takes effect when the shell next runs (its next syscall, or its next timer tick), so the wait is in time, not in yields.
pub struct ReapWait(u64);

impl ReapWait {
    const NS: u64 = 5_000_000_000;

    pub fn from(now_ns: u64) -> Self {
        Self(now_ns.saturating_add(Self::NS))
    }

    pub fn is_over(&self, now_ns: u64) -> bool {
        now_ns >= self.0
    }
}

/// Who the console is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Who {
    /// Nobody can log in and the build opens the console: the session is the system's.
    System,
    /// Nobody can log in yet, and only the first user can be made.
    First,
    /// Whoever logs in.
    Users,
}

pub trait Kernel {
    /// Is anybody enrolled (a `[login.NAME]` row in the signed topology)? A system that cannot say answers `true`: a login wrongly asked for is a console that waits, a login wrongly waived is a console open to anyone.
    fn enrolled(&mut self) -> bool;
    /// The kernel's `login` op of `keys`: `Ok(owner_root)` when the credential verifies and the one-shot grant is armed, else the interface's outcome code.
    fn verify(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS]) -> Result<u64, u32>;
    /// The kernel's `first_user` op of `keys`, with an empty `user` the question whether one can be made: `Ok(owner_root)` (0 for the question), else the outcome code.
    fn make_first(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS], code: u64) -> Result<u64, u32>;
    /// Start the shell for `name` as a session (`SPAWN_F_USER`, spending the grant): the shell's TID, else a negative errno.
    fn start_session(&mut self, name: &[u8]) -> Result<u32, isize>;
    /// Drop the one-shot grant `verify` armed and the shell did not spend (`login_drop`): an admitted credential whose shell did not start must not leave a grant for a later spawn to find.
    fn drop_grant(&mut self);
    /// The kernel's `device_answer` op of `keys`, which spends the grant: else the outcome code.
    fn answer_usb(&mut self, claim: u64, yes: bool) -> Result<(), u32>;
    /// The kernel's `ssh_key` op of `keys`, which spends the grant: zeros remove the key.
    fn set_key(&mut self, key: [u64; KEY_WORDS]) -> Result<(), u32>;
    /// The key that logs in `name`, the user the device made (`first/{user,key}` of the logins view).
    fn key_of(&mut self, name: &[u8]) -> Option<[u64; KEY_WORDS]>;
    /// Stop the shell `tid` and everything beneath it, and reap it. `true` when it is gone; `false` when it survived the forced stop.
    fn stop_session(&mut self, tid: u32) -> bool;
    /// Has the shell `tid` exited? Reaps it when it has.
    fn session_gone(&mut self, tid: u32) -> bool;
    fn say(&mut self, line: &str);
}

pub struct Daemon<K: Kernel> {
    pub k: K,
    who: Who,
    session: Option<u32>,
    offered: Option<[u64; KEY_WORDS]>,
}

impl<K: Kernel> Daemon<K> {
    /// With nobody enrolled the kernel says what the console is for. Where it opens, ask it once more with no name, so the console session is a `login` decision record (`Admit`, root 0). An answer that is none of the three keeps the console shut.
    pub fn new(mut k: K) -> Self {
        let asked = if k.enrolled() { Err(outcome::NO_RESOURCE) } else { k.make_first([0; NAME_WORDS], &[0; CREDENTIAL_WORDS], 0) };
        let who = match asked {
            Ok(_) => Who::First,
            Err(outcome::UNSUPPORTED) => Who::System,
            Err(_) => Who::Users,
        };
        match who {
            Who::Users if asked == Err(outcome::NO_RESOURCE) => k.say("[logind] users are enrolled: the console waits for a secure-attention login\n"),
            Who::Users => k.say("[logind] nobody is enrolled and the device does not vouch for that: the console stays shut\n"),
            Who::First => k.say("[logind] no user yet: the console takes the device's code and its first user, nothing else\n"),
            Who::System => {
                k.say("[logind] nobody is enrolled: the console session is the system's\n");
                let _ = k.verify([0; NAME_WORDS], &[0; CREDENTIAL_WORDS]);
            }
        }
        Self { k, who, session: None, offered: None }
    }

    fn reap(&mut self) {
        if let Some(tid) = self.session {
            if self.k.session_gone(tid) {
                self.session = None;
            }
        }
    }
}

/// Overwrite `words` so that the compiler cannot take the stores for dead.
fn wipe(words: &mut [u64]) {
    if !cfg!(feature = "logind-keep-credential-canary") {
        azos_crypto::ct::secure_zero(words);
    }
}

/// [`wipe`] a credential the kernel has judged, and the frames of the call that asked it, which held copies.
fn forget(credential: &mut [u64; CREDENTIAL_WORDS]) {
    wipe(credential);
    if !cfg!(feature = "logind-keep-credential-canary") {
        azos_crypto::ct::scrub_stack();
    }
}

impl<K: Kernel> Daemon<K> {
    /// [`Login::login`] on a credential the service owns. Overwritten before return, whatever the verdict, so the words do not stay on the stack or in the request buffer.
    pub fn login_from(&mut self, user: [u64; NAME_WORDS], credential: &mut [u64; CREDENTIAL_WORDS]) -> u32 {
        self.reap();
        if self.who != Who::Users || self.session.is_some() {
            wipe(credential);
            return status::NOT_NOW;
        }
        let verdict = self.k.verify(user, credential);
        self.settle(user, credential, verdict)
    }

    /// [`Login::first`] on a credential the service owns, overwritten before return like [`Daemon::login_from`]'s.
    pub fn first_from(&mut self, user: [u64; NAME_WORDS], credential: &mut [u64; CREDENTIAL_WORDS], code: u64) -> u32 {
        if self.who != Who::First || user == [0; NAME_WORDS] {
            wipe(credential);
            return status::NOT_NOW;
        }
        let verdict = self.k.make_first(user, credential, code);
        // Made now, made already by a service that ended before it could say so, or written for the next boot: no other is made.
        if matches!(verdict, Ok(_) | Err(outcome::NO_RESOURCE | outcome::FAULT)) {
            self.who = Who::Users;
        }
        if verdict == Err(outcome::FAULT) {
            forget(credential);
            return status::UNCONFIRMED;
        }
        self.settle(user, credential, verdict)
    }

    /// Forget the credential and act on the kernel's verdict: the grant it armed is spent on the user's shell, or dropped.
    fn settle(&mut self, user: [u64; NAME_WORDS], credential: &mut [u64; CREDENTIAL_WORDS], verdict: Result<u64, u32>) -> u32 {
        forget(credential);
        let mut name = [0u8; NAME_MAX];
        let len = unpack_name(&user, &mut name);
        match verdict {
            Ok(_) => match self.k.start_session(&name[..len]) {
                Ok(tid) => {
                    self.session = Some(tid);
                    status::STARTED
                }
                Err(_) => {
                    if !cfg!(feature = "logind-keep-grant-canary") {
                        self.k.drop_grant();
                    }
                    self.k.say("[logind] the credential was admitted but the shell did not start\n");
                    status::NO_SESSION
                }
            },
            Err(code) => refused(code),
        }
    }

    /// One act an administrator gives the passphrase for, with nobody logged in. No session starts and no grant is left.
    pub fn act_from(&mut self, user: [u64; NAME_WORDS], credential: &mut [u64; CREDENTIAL_WORDS], act: impl FnOnce(&mut K) -> u32) -> u32 {
        self.reap();
        if self.who != Who::Users || self.session.is_some() || user == [0; NAME_WORDS] {
            wipe(credential);
            return status::NOT_NOW;
        }
        let verdict = self.k.verify(user, credential);
        forget(credential);
        match verdict {
            Ok(_) => {
                let said = act(&mut self.k);
                self.k.drop_grant();
                said
            }
            Err(code) => refused(code),
        }
    }

    fn answer(&mut self, user: [u64; NAME_WORDS], credential: &mut [u64; CREDENTIAL_WORDS], claim: u64, yes: bool) -> u32 {
        self.act_from(user, credential, |k| match k.answer_usb(claim, yes) {
            Ok(()) => status::DONE,
            Err(outcome::DENIED) => status::NOT_ALLOWED,
            Err(outcome::GONE | outcome::NO_RESOURCE) => status::GONE,
            Err(outcome::NOT_READY) => status::CONTAINED,
            Err(_) => status::NOT_NOW,
        })
    }
}

/// Of a credential the kernel did not admit.
fn refused(code: u32) -> u32 {
    match code {
        outcome::NOT_READY => status::NOT_READY,
        outcome::BUSY => status::NOT_NOW,
        _ => status::REFUSED,
    }
}

fn key_status(changed: Result<(), u32>) -> u32 {
    match changed {
        Ok(()) => status::DONE,
        Err(outcome::BAD_ARGUMENT) => status::BAD_KEY,
        Err(outcome::NOT_READY) => status::UNCONFIRMED,
        Err(outcome::REFUSED) => status::CONTAINED,
        Err(outcome::BUSY) => status::NOT_NOW,
        Err(outcome::DENIED | outcome::NO_RESOURCE | outcome::UNSUPPORTED) => status::NOT_ALLOWED,
        // Also an answer that never came: what the disk holds is not known.
        Err(_) => status::NOT_KEPT,
    }
}

impl<K: Kernel> Login for Daemon<K> {
    fn state(&self) -> u32 {
        match (self.who, self.session) {
            (Who::System, _) => state::OPEN,
            (Who::First, _) => state::FIRST_USER,
            (Who::Users, None) => state::LOCKED,
            (Who::Users, Some(_)) => state::SESSION,
        }
    }

    fn login(&mut self, user: [u64; NAME_WORDS], mut credential: [u64; CREDENTIAL_WORDS]) -> u32 {
        self.login_from(user, &mut credential)
    }

    fn first(&mut self, user: [u64; NAME_WORDS], mut credential: [u64; CREDENTIAL_WORDS], code: u64) -> u32 {
        self.first_from(user, &mut credential, code)
    }

    fn allow_usb(&mut self, user: [u64; NAME_WORDS], mut credential: [u64; CREDENTIAL_WORDS], claim: u64) -> u32 {
        self.answer(user, &mut credential, claim, true)
    }

    fn refuse_usb(&mut self, user: [u64; NAME_WORDS], mut credential: [u64; CREDENTIAL_WORDS], claim: u64) -> u32 {
        self.answer(user, &mut credential, claim, false)
    }

    fn offer_key(&mut self, key: [u64; KEY_WORDS]) {
        self.offered = Some(key);
    }

    fn ssh_key(&mut self, user: [u64; NAME_WORDS], mut credential: [u64; CREDENTIAL_WORDS], act: u32) -> [u64; KEY_REPLY_WORDS] {
        let offered = self.offered.take();
        let mut name = [0u8; NAME_MAX];
        let len = unpack_name(&user, &mut name);
        let mut held = [0; KEY_WORDS];
        let said = self.act_from(user, &mut credential, |k| {
            let said = match (act, offered) {
                (key_act::SHOW, _) => status::DONE,
                (key_act::REMOVE, _) => key_status(k.set_key([0; KEY_WORDS])),
                // Zeros are the kernel's word for a removal, which nobody asked for here.
                (key_act::SET, Some(key)) if key != [0; KEY_WORDS] => key_status(k.set_key(key)),
                _ => status::BAD_KEY,
            };
            held = k.key_of(&name[..len]).unwrap_or([0; KEY_WORDS]);
            said
        });
        let mut reply = [0; KEY_REPLY_WORDS];
        reply[0] = said.into();
        reply[1..].copy_from_slice(&held);
        reply
    }

    fn end(&mut self) -> u32 {
        self.reap();
        let Some(tid) = self.session else { return ended::OK };
        // The session stays recorded until the shell is known to be gone: a survivor is still the previous user's, and no other user may be logged in (or the secure prompt drawn) beside it.
        if self.k.stop_session(tid) {
            self.session = None;
            ended::OK
        } else {
            ended::RUNNING
        }
    }
}
