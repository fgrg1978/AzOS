// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel support for port and calls-only servers over libsys.

use super::MsgDesc;
use azos_abi::call_error::IpcError;
use azos_libsys as sys;

mod calls;
mod doorbell;
mod port;

pub use calls::Calls;
pub use port::{Port, ServedError};

fn accept_poll(req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    sys::ipc::accept_msg_poll(req)
}

/// Returns `None` when woken without a call.
fn accept_blocking(req: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    sys::ipc::accept_msg(req)
}

fn reply(handle: u64, rep: &MsgDesc) -> Result<(), IpcError> {
    sys::ipc::reply_msg(handle, rep)
}
