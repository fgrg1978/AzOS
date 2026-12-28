// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls the echo server once with its own capability and exits 7. A spawned task has its row's capabilities and nothing else.

use azos_libsys as sys;
use azos_micro::kernel::StartInfo;

pub extern "C" fn main(_region: usize, _info: &'static StartInfo) -> ! {
    // The typed call, the one every ISA builds.
    let Ok(ep) = sys::caps::lookup::<sys::targets::Endpoint>(0) else { sys::exit(1) };
    match sys::fast_ipc_call_ep_status(ep.raw(), [41, 0, 0, 0]) {
        Ok(r) if r[0] == 42 => {
            sys::print(b"[SPAWNEE] echo answered 42\n");
            sys::exit(7)
        }
        _ => {
            sys::print(b"[SPAWNEE] FAIL echo\n");
            sys::exit(2)
        }
    }
}
