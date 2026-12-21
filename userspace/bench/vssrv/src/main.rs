// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `endpoint.bench` server for `ipc-roundtrip`. A fork inherits no capability table, so the peer is its own image. `BOUND` is a backstop; `IPC_SENTINEL` stops the loop.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as sys;

#[path = "../../vsbench/src/ipc_proto.rs"]
mod ipc_proto;
#[path = "../../vsbench/src/serve.rs"]
mod serve;

/// Backstop matching `bench_core::N_IPC_TOTAL`. Not shared by `#[path]`: that would pull the harness in. The sentinel is the real stop.
const BOUND: u64 = u64::MAX;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    sys::println(b"[vssrv] endpoint.bench server running");
    serve::serve_loop(BOUND)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::println(b"[vssrv] PANIC");
    sys::exit(101);
}
