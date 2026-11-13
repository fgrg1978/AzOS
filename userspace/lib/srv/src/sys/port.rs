// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A server's event port: the calls and timers bound to it, the one wait.

use super::{accept_blocking, accept_poll, reply};
use crate::{Event, Kernel, MsgDesc};
use azos_abi::call_error::{IpcError, PortError};
use azos_abi::cap::{targets, Cap, CapRef};
use azos_libsys as sys;

/// Why [`Port::bind_served`] did not bind every endpoint this task serves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServedError {
    /// The task serves no endpoint.
    NoEndpoint,
    /// The endpoint behind `handle` would not bind (another live port has its
    /// calls, the port is full).
    Refused { handle: u32, error: PortError },
}

/// How long a server backs off after a refused wait, ms.
const PAUSE_MS: u64 = 10;

/// A server's event port, destroyed when dropped.
pub struct Port {
    pub cap: Cap<targets::Port>,
}

impl Port {
    /// A new port of this task's.
    pub fn create() -> Result<Port, PortError> {
        sys::port::create().map(|cap| Port { cap })
    }

    /// Report the calls queued on the endpoint `ep` this task serves.
    pub fn bind_calls(&self, ep: CapRef<'_, targets::Endpoint>, key: u64) -> Result<(), PortError> {
        sys::port::bind(self.cap.as_ref(), sys::port::Source::Calls(ep), key)
    }

    /// Report the calls of every endpoint this task serves: each endpoint
    /// capability it holds with `READ` and no badge. One the kernel refuses
    /// as not this task's to serve (an interface it calls) is skipped; any
    /// other refusal fails the whole bind, so a served endpoint is never left
    /// unbound and silent. How many were bound.
    pub fn bind_served(&self, key: u64) -> Result<u32, ServedError> {
        let read = azos_abi::cap::CapPerms::READ.bits();
        let mut n = 0;
        for i in 0..azos_limits::IPC_ENDPOINTS as u32 {
            let h = sys::cap_lookup(sys::ty::ENDPOINT.raw(), i);
            let Some(ep) = CapRef::<targets::Endpoint>::from_raw(h.max(0) as u32) else { continue };
            if !sys::cap_info(ep.raw()).is_ok_and(|c| c.rights & read != 0 && c.badge == 0) {
                continue;
            }
            match self.bind_calls(ep, key) {
                Ok(()) => n += 1,
                Err(PortError::NotServer) => {}
                Err(error) => return Err(ServedError::Refused { handle: ep.raw(), error }),
            }
        }
        if n == 0 { Err(ServedError::NoEndpoint) } else { Ok(n) }
    }

    /// Arm (or re-arm) the one-shot timer `key` for `deadline_ns`.
    pub fn arm(&self, key: u64, deadline_ns: u64) -> Result<(), PortError> {
        sys::port::bind(self.cap.as_ref(), sys::port::Source::Timer { deadline_ns }, key)
    }
}

impl Kernel for Port {
    fn wait(&mut self, deadline_ns: u64) -> Result<Option<Event>, PortError> {
        sys::port::wait(self.cap.as_ref(), deadline_ns)
    }

    fn accept(&mut self, req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
        accept_poll(req)
    }

    fn accept_blocking(&mut self, req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
        accept_blocking(req)
    }

    fn reply(&mut self, handle: u64, rep: &MsgDesc) -> Result<(), IpcError> {
        reply(handle, rep)
    }

    fn reply_failed(&mut self, _handle: u64, _err: IpcError) {
        sys::println(b"[srv] a reply was refused by the kernel: its caller waits");
    }

    fn pause(&mut self) {
        sys::sleep(PAUSE_MS);
    }
}
