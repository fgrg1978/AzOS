// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `LOGIND.ELF` serves `Login` on `endpoint.login`. `keys` is limited to the login ops: verify a credential, and with it create the first user, set that user's SSH key or answer for a USB device; make or use no key. The terminal server is the only caller.
//! On a verified credential the kernel arms a one-shot grant, spent at once via `SPAWN_F_USER`, so the shell's Domain and every Domain beneath it are the user's (`owner_root`). The service keeps the shell's TID for `Login::end` and holds nothing of the credential: the words are passed through and cleared.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod daemon;

use azos_abi::ushell::{Move, SPAWN_F_DIE_WITH_PARENT, SPAWN_F_DOMAIN_CAP, SPAWN_F_USER};
use azos_inspect_lib::{str_in, Inspector, Source};
use azos_libsys as sys;
use azos_login::{LoginIdl, MsgDesc, CREDENTIAL_WORDS, KEY_BYTES, KEY_WORDS, NAME_WORDS};
use daemon::{Daemon, Kernel};

const SHELL: &[u8] = b"/fat/SH.ELF\0";
/// How long a stopped shell is waited for. A forced stop takes effect when the shell next runs (its next syscall, or its next timer tick), so the wait is in time, not in yields.
const REAP_WAIT_NS: u64 = 5_000_000_000;
const REAP_STEP_MS: u64 = 2;

struct Sys {
    keys: azos_abi::cap::HandleWord,
    /// The logins view, mapped at the first look (a region maps once per task).
    logins: Option<Inspector<'static>>,
    /// The open session's shell: its Domain handle, what a forced stop takes, closed when the shell is reaped.
    session: Option<sys::domain::Spawned>,
}

fn say(line: &str) {
    let _ = sys::console_write(sys::STDOUT, line.as_bytes());
}

impl Sys {
    fn logins(&mut self) -> Option<&mut Inspector<'static>> {
        if self.logins.is_none() {
            self.logins = sys::inspect_map(azos_abi::cap::SHM_INSPECT_LOGINS)
                .ok()
                .and_then(|m| Inspector::from_words(m, None).ok());
        }
        self.logins.as_mut()
    }
}

impl Kernel for Sys {
    fn enrolled(&mut self) -> bool {
        // `MemObj inspect.logins`: none listed is nobody enrolled. A view that cannot be read is taken as users enrolled, so the gate stays shut.
        let Some(tree) = self.logins() else {
            say("[logind] the logins view cannot be read: taking it that users are enrolled\n");
            return true;
        };
        let mut any = true;
        let r = tree.with(Source::Public, |r| {
            any = false;
            let Some(dir) = r.lookup("logins")? else { return Ok(()) };
            r.children(dir, &mut |_, _| any = true)
        });
        any || r.is_err()
    }

    fn verify(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS]) -> Result<u64, u32> {
        // Spelled out, not imported: the seccomp tests' scanner reads a `use` of a `sys::dev` item as a libsys function.
        use sys::dev::KeysCall;
        let mut c = sys::dev::KeysClient::new(sys::dev::Ep(self.keys));
        // The call's message is built from this copy, which is overwritten after.
        let mut copy = *credential;
        let r = sys::dev::value(c.login(user, copy));
        azos_crypto::ct::secure_zero(&mut copy);
        r
    }

    fn make_first(&mut self, user: [u64; NAME_WORDS], credential: &[u64; CREDENTIAL_WORDS], code: u64) -> Result<u64, u32> {
        use sys::dev::KeysCall;
        let mut c = sys::dev::KeysClient::new(sys::dev::Ep(self.keys));
        let mut copy = *credential;
        let r = sys::dev::value(c.first_user(user, copy, code));
        azos_crypto::ct::secure_zero(&mut copy);
        r
    }

    fn start_session(&mut self, name: &[u8]) -> Result<u32, isize> {
        let mut argv = [0u8; 4 + azos_login::NAME_MAX];
        argv[..3].copy_from_slice(b"sh\0");
        argv[3..3 + name.len()].copy_from_slice(name);
        let mut storage = [0u8; azos_abi::ushell::SPAWN_REQ_SIZE + core::mem::size_of::<azos_abi::ushell::Move>() + 4 + azos_login::NAME_MAX];
        let req = sys::spawn::encode(&mut storage, SPAWN_F_USER | SPAWN_F_DIE_WITH_PARENT | SPAWN_F_DOMAIN_CAP,
            &[Move::console()], &argv[..4 + name.len()], &[]).ok_or(sys::E_INVAL)?;
        let launch = sys::domain::launch_for(SHELL).map_err(|e| -(e.code() as isize))?;
        match sys::domain::spawn(launch, SHELL, Some(req)) {
            Ok(shell) => {
                let id = shell.id;
                self.session = Some(shell);
                Ok(id)
            }
            Err(e) => Err(-(e.code() as isize)),
        }
    }

    fn drop_grant(&mut self) {
        use sys::dev::KeysCall;
        let mut c = sys::dev::KeysClient::new(sys::dev::Ep(self.keys));
        let _ = sys::dev::value(c.login_drop(0));
    }

    fn answer_usb(&mut self, claim: u64, yes: bool) -> Result<(), u32> {
        use sys::dev::KeysCall;
        let mut c = sys::dev::KeysClient::new(sys::dev::Ep(self.keys));
        sys::dev::value(c.device_answer(claim, yes.into()))
    }

    fn set_key(&mut self, key: [u64; KEY_WORDS]) -> Result<(), u32> {
        use sys::dev::KeysCall;
        let mut c = sys::dev::KeysClient::new(sys::dev::Ep(self.keys));
        sys::dev::value(c.ssh_key(key))
    }

    fn key_of(&mut self, name: &[u8]) -> Option<[u64; KEY_WORDS]> {
        self.logins()?.with(Source::Public, |r| {
            let Some(dir) = r.lookup("first")? else { return Ok(None) };
            let Some(key) = str_in(r, dir, "key")? else { return Ok(None) };
            let is_theirs = str_in(r, dir, "user")?.is_some_and(|u| u.as_bytes() == name);
            Ok(<&[u8; KEY_BYTES]>::try_from(key.as_bytes()).ok().filter(|_| is_theirs).map(azos_login::pack_key))
        })
        .ok()
        .flatten()
    }

    fn stop_session(&mut self, tid: u32) -> bool {
        if let Some(task) = self.session.as_ref().and_then(|s| s.task.as_ref()) {
            let _ = sys::domain::stop(task, sys::domain::Stop::force(sys::StopReason::SUPERVISOR).subtree());
        }
        let deadline = sys::vdso_now_ns().saturating_add(REAP_WAIT_NS);
        loop {
            if self.session_gone(tid) {
                return true;
            }
            if sys::vdso_now_ns() >= deadline {
                break;
            }
            sys::sleep(REAP_STEP_MS);
        }
        say("[logind] the session's shell did not stop: the session stays, no login is taken\n");
        false
    }

    fn session_gone(&mut self, tid: u32) -> bool {
        // Pending: still running. Reaped now, or not ours to reap: gone.
        let gone = match &self.session {
            Some(s) if s.id == tid => match s.task.as_ref() {
                Some(task) => matches!(sys::domain::wait(task.as_ref(), 0), Ok(_) | Err(sys::call_error::WaitError::NotHeld)),
                None => true,
            },
            _ => true,
        };
        if gone {
            self.session = None;
        }
        gone
    }

    fn say(&mut self, line: &str) {
        say(line);
    }
}

/// Overwrite a message's inline words (a credential travels in them).
fn wipe_msg(m: &mut MsgDesc) {
    azos_crypto::ct::secure_zero(&mut m.words);
}

static DAEMON: sys::Lock<Option<Daemon<Sys>>> = sys::Lock::new(None);

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some(keys) = sys::dev::lookup(sys::dev::key::KEYS, 0) else {
        say("[logind] no keys interface: no login can be verified\n");
        sys::exit(1)
    };
    // The one reference, for the life of the program.
    let slot = DAEMON.lock().leak();
    let svc = slot.insert(Daemon::new(Sys { keys, logins: None, session: None }));
    say("[logind] AzOS login service (Login on endpoint.login)\n");

    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // Nothing arrived (a spurious wake): wait again.
            sys::yield_now();
            continue;
        };
        let mut rep = MsgDesc::default();
        let _ = LoginIdl::dispatch(svc, &req, &mut rep);
        let _ = sys::ipc::reply_msg(call, &mut rep);
        // The request held the credential's words, and the dispatch's frame (below this one) the copy it passed by value.
        wipe_msg(&mut req);
        wipe_msg(&mut rep);
        if !cfg!(feature = "logind-keep-credential-canary") {
            azos_crypto::ct::scrub_stack();
        }
    }
}
