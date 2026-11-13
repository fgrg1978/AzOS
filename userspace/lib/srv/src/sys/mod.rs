// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel side over libsys: a server on a port ([`Port`]) or on its calls
//! alone ([`Calls`]). Each source and each kind of server is a file of its
//! own (`port.rs`, `calls.rs`, `doorbell.rs`), so a server's syscall
//! profile, derived from the files its image lists
//! (`tests/host/seccomp-tests`), names only what it uses.

use super::MsgDesc;
use azos_abi::call_error::IpcError;
use azos_libsys as sys;

mod calls;
mod doorbell;
mod port;

pub use calls::Calls;
pub use port::{Port, ServedError};

/// The poll accept.
fn accept_poll(req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    sys::ipc::accept_msg_poll(req)
}

/// The accept that sleeps; `None` is a wake with nothing.
fn accept_blocking(req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    sys::ipc::accept_msg(req)
}

fn reply(handle: u64, rep: &MsgDesc) -> Result<(), IpcError> {
    sys::ipc::reply_msg(handle, rep)
}
