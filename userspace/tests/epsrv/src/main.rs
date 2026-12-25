// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Server of `endpoint.demo`. Answers `w0 + 1`, so a constant reply cannot hide a stale slot.
//! One image has one topology row. `READ` serves. Register-form `SYS_IPC_ACCEPT` blocks until this server is called, so an image that is not the server wedges.
//! One accept, then exit. A second accept blocks on a call that never comes.
//!
//! It exits 0 only when the exchange was answered once: a second answer is
//! refused, and a poll finds no call that nobody made.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;
use sys::ipc_msg_abi::MsgDesc;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[epsrv] endpoint.demo server running");

    match sys::ipc::accept() {
        Some(req) => {
            if !req.delivered {
                // The kernel accepted an exchange and did NOT hand over the
                // payload. Distinguished from "wrong words" on purpose — see
                // `ipc::Request::delivered`.
                sys::println(b"[epsrv] FAILED: accept without a delivered payload");
                sys::exit(1);
            }
            // The capability the client MOVED here.
            //
            // The move happened in the client's own trap, before this
            // exchange was ever `Pending`, so this handle is already in this
            // task's table: reading it claims nothing and dropping it would
            // leak authority rather than decline it.
            //
            // **Closing it is a POSITIVE proof.** `close_typed` on a handle
            // this task does not hold answers `CapStale`, so a success here
            // cannot be produced by a capability that never arrived — which
            // "no error was reported" could.
            if req.moved_cap == 0 {
                sys::println(b"[epsrv] FAILED: no capability moved with the request");
                sys::exit(1);
            }
            if sys::call_error::word_of(sys::caps::close(req.moved_cap)) < 0 {
                sys::println(b"[epsrv] FAILED: the moved capability does not resolve here");
                sys::exit(1);
            }
            sys::println(b"[epsrv] closed the moved Cap<Socket>: it resolves in MY table");

            let reply = [req.words[0].wrapping_add(1), 0, 0, 0];
            if sys::ipc::reply(req.handle, reply).is_err() {
                sys::println(b"[epsrv] FAILED: reply refused");
                sys::exit(1);
            }
            if sys::ipc::reply(req.handle, reply).is_ok() {
                sys::println(b"[epsrv] FAILED: one call was answered twice");
                sys::exit(1);
            }
            // The client makes one call and then waits for this exit.
            let mut none = MsgDesc::default();
            if sys::ipc::accept_msg_poll(&mut none) != Ok(None) {
                sys::println(b"[epsrv] FAILED: a poll found a call nobody made");
                sys::exit(1);
            }
            sys::println(b"[epsrv] served 1 exchange");
            sys::exit(0);
        }
        None => {
            // Reachable two ways, and they are worth telling apart when this
            // line shows up: the seccomp profile refused 110 (then this
            // program is not the server the topology thinks it is), or the
            // kernel's bounded spurious-wake retry ran out. Neither is a
            // served exchange, so both are a failure of this image's one job.
            sys::println(b"[epsrv] FAILED: accept returned no request");
            sys::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::println(b"[epsrv] PANIC");
    sys::exit(101);
}
