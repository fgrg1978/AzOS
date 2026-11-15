// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The endpoint loop of a ring-3 host: accept one call from the endpoint the
//! row grants, hand it to the host's `serve`, answer. Every ring-3 program
//! that hosts a [`DeviceHost`] runs this one loop.

use azos_abi::ipc_msg::MsgDesc;
use azos_libsys as sys;

use crate::host::{DeviceHost, Who};

/// What a ring-3 host is told of its caller: the badge the call came with.
pub struct Badge(pub u32);

impl Who for Badge {
    fn badge(&self) -> u32 {
        self.0
    }
}

/// Serve `host` for ever: each call, `before` it is served and `after` it,
/// answered. A driver a safety decision reads has no ring-3 host, so this does
/// not build for one.
pub fn serve<H: DeviceHost>(host: &H, before: impl Fn(), after: impl Fn()) -> ! {
    const { assert!(!azos_safety_list::safety_read(H::DRIVER), "a driver a safety decision reads has no ring-3 host") };
    loop {
        let mut req = MsgDesc::default();
        let Ok(Some(call)) = sys::ipc::accept_msg(&mut req) else {
            // Nothing arrived (a spurious wake): wait again.
            sys::yield_now();
            continue;
        };
        let mut rep = MsgDesc::default();
        before();
        host.serve(&Badge(req.badge as u32), &req, &mut rep);
        after();
        let _ = sys::ipc::reply_msg(call, &rep);
    }
}
