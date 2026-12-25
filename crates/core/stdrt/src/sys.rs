// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap with six argument words, `invoke` and `trap`, from `azos_rt_core` (the one runtime core `azos_libsys` stands on too), and the one endpoint call std needs.

use azos_abi::error::Status;
pub use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::SYS_IPC_CALL;
pub use azos_rt_core::{invoke, syscall6, trap};
pub use azos_rt_core::{invoke_args, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};

/// A call's answer: its count, or the status it was refused with. A word that names no status is `Io`.
pub fn answer(r: isize) -> Result<usize, Status> {
    if r >= 0 { Ok(r as usize) } else { Err(Status::from_syscall_ret(r as i64).unwrap_or(Status::Io)) }
}

/// v2 endpoint call (`SYS_IPC_CALL`). Request in `*msg`, reply written over it.
pub fn ipc_call(ep: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> Result<(), Status> {
    // SAFETY: a plain call; the kernel writes the reply over `*msg`, which is borrowed for it.
    answer(unsafe { syscall6(SYS_IPC_CALL, ep as u64, msg as *mut MsgDesc as u64, 0, 0, 0, 0) }).map(|_| ())
}
