// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The shell's lent terminal (fd 0, `azos_stdrt::terminal`), answered only while this job has focus. Input is `std::io::stdin`. The server puts the shell's mode back when focus is lost, so exiting without restoring leaves nothing behind.

use crate::io;
use azos_stdrt::{console, sys, terminal};

fn lent() -> io::Result<azos_stdrt::HandleWord> {
    console::terminal()
        .ok_or(io::const_error!(io::ErrorKind::Unsupported, "this program was lent no terminal of its own"))
}

fn refused() -> io::Error {
    io::const_error!(io::ErrorKind::PermissionDenied, "the terminal refused: the job does not have the focus")
}

pub fn set_raw(raw: bool) -> io::Result<()> {
    let h = lent()?;
    terminal::set_mode(&mut |m| sys::ipc_call(h, m), raw).then_some(()).ok_or_else(refused)
}

pub fn set_echo(on: bool) -> io::Result<()> {
    let h = lent()?;
    terminal::set_echo(&mut |m| sys::ipc_call(h, m), on).then_some(()).ok_or_else(refused)
}

/// The window size, `(columns, rows)`.
pub fn size() -> io::Result<(u16, u16)> {
    let h = lent()?;
    terminal::size(&mut |m| sys::ipc_call(h, m)).ok_or_else(refused)
}
