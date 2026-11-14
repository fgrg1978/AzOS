// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the spawner lent this process, by role: a program asks for `In`,
//! `Out`, `Log`, the console or `Grant(n)` by name, never by a number. The
//! startup block was read once, before `main`; a lookup is at most eight
//! compares and no trap.

use crate::{console_write, fs, pipe, Stream};
use azos_abi::call_error::IoError;
use azos_abi::cap::{targets::File, CapRef};
pub use azos_abi::ushell::{Role, Shape};

/// What a lent role carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    /// The console ([`Role::Console`]): no handle, the row's console.
    Console,
    /// A pipe end, adopted into the token [`crate::pipe`]'s calls take.
    Pipe(u32),
    /// A capability handle in this process's table.
    Handle(u32),
}

/// One lent role: what it carries and the shape of what flows through it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lend {
    pub what: Lent,
    pub shape: Shape,
}

/// What the spawner lent as `role`; `None` when nothing was.
pub fn role(role: Role) -> Option<Lend> {
    let e = crate::startup_role(role)?;
    let what = match e.handle {
        0 => Lent::Console,
        h if pipe::is_token(h) => Lent::Pipe(h),
        h => Lent::Handle(h),
    };
    Some(Lend { what, shape: Shape::from_word(e.shape).unwrap_or_default() })
}

/// Where `role` leads for [`read`] and [`write`] (`crate::stream_of` over
/// the startup block's roles).
#[inline]
pub fn stream(role: Role) -> Stream {
    crate::stream_of(crate::startup_roles(), role)
}

/// Read from what was lent as `role` (`In`, as a rule): a file, or a pipe's
/// read end, waiting for a byte. The bytes read, 0 at the end. `BadHandle`
/// when nothing readable was lent: the console has no read, so a program
/// started on the console has no input.
pub fn read(role: Role, buf: &mut [u8]) -> Result<usize, IoError> {
    match stream(role) {
        Stream::Handle(h) if pipe::is_token(h) => pipe::read(h, buf),
        Stream::Handle(h) => fs::read(file(h)?, buf),
        Stream::Console(_) | Stream::Unlent => Err(IoError::BadHandle),
    }
}

/// Write `buf` to what was lent as `role` (`Out` or `Log`, as a rule): the
/// console, a file, or a pipe's write end, waiting for room. The bytes taken,
/// at most `IO_MAX_BYTES` for the console and a file. `BrokenPipe` when no
/// reader of the pipe is left; `BadHandle` when nothing was lent.
pub fn write(role: Role, buf: &[u8]) -> Result<usize, IoError> {
    match stream(role) {
        Stream::Console(s) => {
            let r = console_write(s, buf);
            if r < 0 { Err(IoError::from_word(r)) } else { Ok(r as usize) }
        }
        Stream::Handle(h) if pipe::is_token(h) => pipe::write(h, buf),
        Stream::Handle(h) => fs::write(file(h)?, buf),
        Stream::Unlent => Err(IoError::BadHandle),
    }
}

/// Write all of `buf` to `role`, call after call: `Ok` once every byte was
/// taken.
pub fn write_all(role: Role, mut buf: &[u8]) -> Result<(), IoError> {
    while !buf.is_empty() {
        match write(role, buf)? {
            0 => return Err(IoError::Refused),
            n => buf = &buf[n..],
        }
    }
    Ok(())
}

/// A lent handle as the file it must be; a handle of another kind is the
/// kernel's `CapKind`, without the call.
fn file(h: u32) -> Result<CapRef<'static, File>, IoError> {
    CapRef::from_raw(h).ok_or(IoError::Cap(azos_abi::cap::CapError::WrongKind))
}
