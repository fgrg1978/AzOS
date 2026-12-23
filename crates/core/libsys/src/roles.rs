// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the spawner lent, by role name, never by a number. The startup block was read once, before `main`; a lookup is bounded by the counted roles and no trap.

use crate::{console_write, fs, pipe, Stream};
use azos_abi::call_error::{IoError, TableError};
use core::sync::atomic::{AtomicU64, Ordering};
use azos_abi::cap::{targets::File, CapRef};
pub use azos_abi::ushell::{Role, Shape};

pub use azos_rt_core::startup::{role, Lend, Lent};

/// The `K` the spawner lent this process as `as_role`; see [`azos_rt_core::startup::cap`].
#[inline]
pub fn cap<K: azos_abi::cap::CapTarget>(as_role: Role) -> Result<CapRef<'static, K>, TableError> {
    azos_rt_core::startup::cap(as_role)
}

/// Where a role leads that is no pipe.
#[inline]
fn stream(role: Role) -> Stream {
    crate::stream_of(crate::startup_roles(), role)
}

/// The pipe end lent as `role`.
#[inline]
fn pipe_of(role: Role) -> Option<pipe::PipeEnd> {
    match azos_rt_core::startup::role(role)?.what {
        Lent::Pipe(end) => Some(end),
        _ => None,
    }
}

/// Bytes [`read`] took of a file lent as each role, from where the spawner stood in it.
static PLACES: [AtomicU64; ROLE_WORDS] = [const { AtomicU64::new(0) }; ROLE_WORDS];
const ROLE_WORDS: usize = azos_abi::ushell::ROLE_GRANT as usize + azos_abi::ushell::ROLE_GRANTS as usize;

/// Read what was lent as `role` (a file, or a pipe's read end), waiting for a byte. One reader at a time. The bytes read, 0 at the end. `BadHandle` when nothing readable was lent: the console has no read, so a program started on the console has no input.
pub fn read(role: Role, buf: &mut [u8]) -> Result<usize, IoError> {
    if let Some(end) = pipe_of(role) {
        return pipe::read(end, buf);
    }
    match stream(role) {
        Stream::Handle(_) => {
            let place = PLACES.get(usize::from(role.word())).ok_or(IoError::BadHandle)?;
            let begins = azos_rt_core::startup::role(role).map_or(0, |l| l.at);
            let done = place.load(Ordering::Relaxed);
            let n = fs::read_at(file(role)?, begins.saturating_add(done), buf)?;
            place.store(done + n as u64, Ordering::Relaxed);
            Ok(n)
        }
        Stream::Console(_) | Stream::Unlent => Err(IoError::BadHandle),
    }
}

/// Write `buf` to what was lent as `role`, waiting for room. A file only grows: the bytes go to its end. The bytes taken, at most `IO_MAX_BYTES` for the console and a file. `BrokenPipe` when no reader of the pipe is left; `BadHandle` when nothing was lent.
pub fn write(role: Role, buf: &[u8]) -> Result<usize, IoError> {
    if let Some(end) = pipe_of(role) {
        return pipe::write(end, buf);
    }
    match stream(role) {
        Stream::Console(s) => console_write(s, buf),
        Stream::Handle(_) => fs::append(file(role)?, buf),
        Stream::Unlent => Err(IoError::BadHandle),
    }
}

/// Write all of `buf` to `role`. `Ok` once every byte was taken.
pub fn write_all(role: Role, mut buf: &[u8]) -> Result<(), IoError> {
    while !buf.is_empty() {
        match write(role, buf)? {
            0 => return Err(IoError::Refused),
            n => buf = &buf[n..],
        }
    }
    Ok(())
}

/// What was lent as `role`, as the file it must be. A handle of another kind is the kernel's `CapKind`, without the call.
fn file(role: Role) -> Result<CapRef<'static, File>, IoError> {
    cap(role).map_err(|e| match e {
        TableError::Cap(c) => IoError::Cap(c),
        _ => IoError::BadHandle,
    })
}
