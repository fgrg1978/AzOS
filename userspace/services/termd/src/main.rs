// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One client on `endpoint.term`. The keyboard stays the console's while nobody holds the focus.
//! Serial bytes are not arbitrated. No call moves an input event, so waiting on the console also waits for the ring.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod disc;
// Cursor and history-size accessors in the editor exist for the host tests.
#[expect(dead_code, reason = "The editor exposes cursor and history inspection for the host suite")]
mod edit;
mod input;
mod keys;
mod mouse;
mod secure;
mod service;

use azos_abi::cap::{CapPerms, SHM_CONSOLE_SCREEN, SHM_INPUT_EVENTS};
use azos_input_wire::event::{REGION_BYTES, RING_CAP};
use azos_input_wire::screen::Viewer;
use azos_libsys as sys;
use azos_rings::region::SpscRing;
use azos_login::{ended, status, LoginClient, LoginCall};
use azos_term::MsgDesc;
use input::Input;
use service::{Console, Gate, LoginRight, Service};

/// Kernel console for its input owner, and this server's `endpoint.term`, where a job's badged right is minted.
struct Uart {
    term: azos_abi::cap::HandleWord,
}

/// Rights on the badged copy a job's terminal is lent from: the call right, plus `DUP` and `TRANSFER`.
const JOB_SOURCE_RIGHTS: CapPerms = CapPerms::WRITE.union(CapPerms::DELEGATE);

impl Console for Uart {
    fn read(&mut self, buf: &mut [u8], timeout_ns: Option<u64>) -> isize {
        sys::call_error::word_of(sys::console_wait(buf, timeout_ns.unwrap_or(sys::CONSOLE_WAIT_FOREVER)))
    }

    fn write(&mut self, b: &[u8]) {
        let _ = sys::console_write(sys::STDOUT, b);
    }

    fn now_ns(&self) -> u64 {
        sys::vdso_now_ns()
    }

    fn refresh(&mut self) {
        // NUL is a no-op on the serial line and the text grid. The console mirror draws the overlay because of the write.
        let _ = sys::console_write(sys::STDOUT, &[0]);
    }

    fn mint_job(&mut self, job: u32) -> Option<azos_abi::cap::HandleWord> {
        sys::caps::derive_with(self.term, JOB_SOURCE_RIGHTS, job, 0, &[]).ok().map(sys::Cap::into_raw)
    }

    fn revoke_job(&mut self, handle: azos_abi::cap::HandleWord) {
        // Every derived copy goes with it, including the job's copy wherever the shell moved it. The replacement handle is unused, and dropping it closes the cap.
        if let Some(mut h) = sys::Cap::<sys::targets::Endpoint>::from_raw(handle) {
            let _ = sys::caps::revoke(&mut h);
        }
    }
}

/// Map the memory object the row grants under `key`.
fn map_region(key: u32) -> Option<(usize, usize)> {
    sys::map_region(key).ok().map(|(base, len)| (base as usize, len))
}

/// The input consumer, if the row grants the ring. The screen is optional.
fn open_input() -> Option<Input<SpscRing>> {
    let (ring, len) = map_region(SHM_INPUT_EVENTS)?;
    // The drop counter sits past the ring. A shorter region is not this one.
    if len < REGION_BYTES {
        return None;
    }
    // SAFETY: a mapping of the kernel's screen region, held for the life of the program. `Viewer::open` checks it is one.
    let screen = map_region(SHM_CONSOLE_SCREEN).and_then(|(va, len)| unsafe { Viewer::open(va as *mut u8, len) });
    Some(Input::new(SpscRing { base: ring, cap: RING_CAP }, screen))
}

/// Login over the call right on `endpoint.login`. The kernel mints that right only on a gated console (the signed topology enrols a user, or the build takes nobody but a first one).
/// No right means no gate and no question. The shell is the component manager's, and a down login service must not take the console. No answer, or a right the row grants that this server does not hold (`LoginRight::Missing`), leaves the console locked.
struct LoginGate {
    right: LoginRight,
}

struct Ep(azos_abi::cap::HandleWord);

impl azos_login::Transport for Ep {
    fn call(&self, msg: &mut azos_login::MsgDesc) -> Result<(), azos_login::IdlError> {
        azos_idl::Transport::call(&sys::dev::Ep(self.0), msg)
    }
}

/// Retries of the first question while login has not reached accept.
const GATE_TRIES: u32 = 20_000;

impl Gate for LoginGate {
    fn state(&mut self) -> u32 {
        service::gate_state(self.right, |ep| {
            for _ in 0..GATE_TRIES {
                if let Ok(s) = LoginClient::new(Ep(ep)).state() {
                    return Some(s);
                }
                sys::yield_now();
            }
            None
        })
    }

    fn login(&mut self, user: [u64; azos_login::NAME_WORDS], credential: [u64; azos_login::CREDENTIAL_WORDS]) -> u32 {
        let LoginRight::Held(ep) = self.right else { return status::NOT_READY };
        LoginClient::new(Ep(ep)).login(user, credential).unwrap_or(status::NOT_READY)
    }

    fn first(&mut self, user: [u64; azos_login::NAME_WORDS], credential: [u64; azos_login::CREDENTIAL_WORDS], code: u64) -> u32 {
        let LoginRight::Held(ep) = self.right else { return status::NOT_READY };
        LoginClient::new(Ep(ep)).first(user, credential, code).unwrap_or(status::NOT_READY)
    }

    fn end(&mut self) -> bool {
        // Only a clear "none left" finishes the session. Silence, or anything else, means one may still be running.
        let LoginRight::Held(ep) = self.right else { return self.right == LoginRight::NotGranted };
        matches!(LoginClient::new(Ep(ep)).end(), Ok(ended::OK))
    }
}

struct ServiceCell(core::cell::UnsafeCell<Service<Uart, LoginGate>>);
// SAFETY: one thread.
unsafe impl Sync for ServiceCell {}

static SERVICE: ServiceCell =
    ServiceCell(core::cell::UnsafeCell::new(Service::with_gate(Uart { term: 0 }, LoginGate { right: LoginRight::NotGranted })));

/// `Busy`: some other task already owns console input.

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    // SAFETY: the one reference, for the life of the program.
    let svc = unsafe { &mut *SERVICE.0.get() };

    // Claim console input now, not on the first real read. Any wait with a buffer claims it, so a zero timeout claims and returns at once. A byte already typed is kept.
    let mut one = [0u8; 1];
    match sys::console_wait(&mut one, 0) {
        Ok(1..) => {
            svc.d.push(&one);
        }
        Err(e) if sys::Status::from(e) == sys::Status::Busy => {
            let _ = sys::console_write(sys::STDOUT, b"termd: console input belongs to another task\n");
            sys::exit(1);
        }
        _ => {}
    }
    svc.inp = open_input();
    // Match each right by the endpoint it names, not by its rights or its slot.
    svc.gate.right = LoginRight::of(sys::call_error::word_of(sys::caps::lookup_endpoint(b"login", CapPerms::WRITE, CapPerms::READ)));
    svc.con.term = sys::caps::lookup_endpoint(b"term", CapPerms::WRITE.union(CapPerms::DUP), CapPerms::READ).map_or(0, sys::Cap::into_raw);
    svc.sak_serial = azos_limits::LOGIN_SAK_SERIAL_BYTE as u8;
    svc.gate_up();
    let _ = sys::console_write(sys::STDOUT, b"[termd] AzOS terminal server (Terminal on endpoint.term)\n");
    if let Some(inp) = &svc.inp {
        let _ = sys::console_write(
            sys::STDOUT,
            if inp.has_screen() { b"[termd] input ring and screen: keys, mouse\n" } else { b"[termd] input ring: keys (no screen)\n" },
        );
    }

    // With a login gate, nobody is served until a user has logged in.
    svc.locked_loop();
    if svc.locked() {
        sys::exit(1);
    }

    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // Spurious wake. Nothing arrived.
            sys::yield_now();
            continue;
        };
        let mut rep = MsgDesc::default();
        service::serve(svc, &req, &mut rep);
        let _ = sys::ipc::reply_msg(call, &mut rep);
        if let Some(status) = svc.hung_up {
            if svc.guarded() {
                // With a login gate, the shell exiting ends the session. Log the user out and wait for the next one.
                if !svc.session_ended() {
                    sys::exit(1);
                }
                svc.locked_loop();
                if svc.locked() {
                    sys::exit(1);
                }
                continue;
            }
            // The client is done. Exit with its status, which releases console input.
            // 0 hands the console back to the kernel's recovery shell. Anything else is a failed session the supervisor restarts.
            sys::exit(status);
        }
        // The person dismissed the prompt the secure-attention key opened.
        if svc.locked() {
            svc.locked_loop();
            if svc.locked() {
                sys::exit(1);
            }
        }
    }
}
