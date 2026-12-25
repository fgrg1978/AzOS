// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Load a relocatable module into this process: the kernel's verdict on the file, then its relocated text made executable.

use azos_abi::error::Status;
use azos_abi::invoke::{DOMAIN_MODULE_MAP_X, DOMAIN_MODULE_STARTED, DOMAIN_MODULE_VERIFY, DOMAIN_SELF};

use super::{invoke, invoke_args, invoke_values};

/// Longest name [`verify`] takes.
pub use azos_abi::syscall_nr::MODULE_NAME_MAX as NAME_MAX;

fn answer(r: isize) -> Result<u64, Status> {
    let r = r as i64;
    u64::try_from(r).map_err(|_| Status::from_syscall_ret(r).unwrap_or(Status::Invalid))
}

/// Verify the module FILE bytes `file` under the 8.3 `name` (at most [`NAME_MAX`] bytes): a one-shot token for [`map_x`], this
/// process's. One module at a time: a second `verify`, by any thread, replaces a token not yet spent. `Refused` when the kernel does not admit it, `Busy` when other hosts hold every token, `Unsupported` without a module loader.
pub fn verify(file: &[u8], name: &[u8]) -> Result<u64, Status> {
    answer(invoke_args::<DOMAIN_MODULE_VERIFY, _>(DOMAIN_SELF.to_word(), (file, name)).0)
}

/// Turn the caller's relocated module text at `addr` (page-aligned, its own anonymous memory) from
/// read-write to read-execute. Spends `token`, whatever the answer.
///
/// # Safety
/// Nothing writes to the `len` bytes at `addr` afterwards, and no reference to them that writes is live. What runs there keeps
/// this program's rules: the kernel checked the file, not the relocated text.
pub unsafe fn map_x(token: u64, addr: u64, len: u64) -> Result<(), Status> {
    // SAFETY: the caller's contract.
    answer(unsafe { invoke(DOMAIN_SELF.to_word(), DOMAIN_MODULE_MAP_X, [token, addr, len, 0]) }.0).map(|_| ())
}

/// The entry of the native module made executable at `text` returned success: its rollback floor rises. `true` when it was kept,
/// `false` when it was not and the posture lets the module run. `Refused` when the module must be unloaded, `Invalid` when none waits at `text`.
pub fn started(text: u64) -> Result<bool, Status> {
    answer(invoke_values::<DOMAIN_MODULE_STARTED>(DOMAIN_SELF.to_word(), [text, 0, 0, 0]).0).map(|r| r == 0)
}
