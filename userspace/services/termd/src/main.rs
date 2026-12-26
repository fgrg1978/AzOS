// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One client on `endpoint.term`. The keyboard stays the console's while nobody holds the focus.
//! Serial bytes are not arbitrated. No call moves an input event, so waiting on the console also waits for the ring.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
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

use azos_abi::cap::CapPerms;
use azos_libsys as sys;
use sys::input_map::EventRing;
use azos_inspect_lib::{Error as TreeError, Inspector, WaitingUsb};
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

/// The input consumer, if the row grants the ring. The screen is optional.
fn open_input() -> Option<Input<EventRing>> {
    Some(Input::new(sys::input_map::open_events()?, sys::input_map::open_screen()))
}

/// Login over the call right on `endpoint.login`. The kernel mints that right only on a gated console (the signed topology enrols a user, or the build takes nobody but a first one).
/// No right means no gate and no question. The shell is the component manager's, and a down login service must not take the console. No answer, or a right the row grants that this server does not hold (`LoginRight::Missing`), leaves the console locked.
struct LoginGate {
    right: LoginRight,
    /// The public inspect tree, granted where a USB device may wait for an administrator, and mapped at the first look.
    tree: Option<Inspector<'static>>,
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
    fn code_place(&self) -> azos_login::CodePlace {
        azos_login::CodePlace { screen: azos_limits::HMI_TRUSTED_PLANE, wired: azos_limits::UART_CONSOLE_WIRED }
    }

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

    fn waiting_usb(&mut self, past: &[u64], ports: &[(u32, u64)]) -> Result<Option<WaitingUsb>, TreeError> {
        if !azos_limits::USB_APPROVE {
            return Ok(None);
        }
        if self.tree.is_none() {
            self.tree = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok().and_then(|m| Inspector::from_words(m, None).ok());
        }
        self.tree.as_mut().ok_or(TreeError::BadRegion)?.waiting_usb(past, ports)
    }

    fn answer_usb(&mut self, user: [u64; azos_login::NAME_WORDS], credential: [u64; azos_login::CREDENTIAL_WORDS], claim: u64, yes: bool) -> u32 {
        let LoginRight::Held(ep) = self.right else { return status::NOT_READY };
        let mut c = LoginClient::new(Ep(ep));
        let said = if yes { c.allow_usb(user, credential, claim) } else { c.refuse_usb(user, credential, claim) };
        said.unwrap_or_else(|e| match e {
            // The call itself is refused then.
            azos_idl::IdlError::Transport(why) if why == -(azos_abi::error::Status::Contained as isize) => status::CONTAINED,
            _ => status::NOT_NOW,
        })
    }

    fn ssh_key(&mut self, user: [u64; azos_login::NAME_WORDS], credential: [u64; azos_login::CREDENTIAL_WORDS], act: u32, key: [u64; azos_login::KEY_WORDS]) -> [u64; azos_login::KEY_REPLY_WORDS] {
        // No answer: whether the change was made is not known.
        let unknown = [status::NOT_KEPT.into(), 0, 0, 0, 0];
        let LoginRight::Held(ep) = self.right else { return unknown };
        let mut c = LoginClient::new(Ep(ep));
        if act == azos_login::key_act::SET && c.offer_key(key).is_err() {
            return unknown;
        }
        c.ssh_key(user, credential, act).unwrap_or(unknown)
    }
}

static SERVICE: sys::Claim<Service<Uart, LoginGate>> =
    sys::Claim::new(Service::with_gate(Uart { term: 0 }, LoginGate { right: LoginRight::NotGranted, tree: None }));

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some(svc) = SERVICE.take() else { sys::exit(70) };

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
    svc.ssh_keys = azos_limits::CONSOLE_FIRST_USER;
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
