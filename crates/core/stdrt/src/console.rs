// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `In`, `Out`, and `Log`. A failure is a [`Status`], never an `errno`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::native::{caps, pipe};
use crate::start::{cap, role, start_of, Lent, Role};
use crate::sys::{answer, invoke};
use crate::terminal::{Read, Reader};
use azos_abi::call_error::TableError;
use azos_abi::cap::{targets::Endpoint, ty, HandleWord};
use azos_abi::error::Status;
use azos_abi::invoke as inv;

/// Most bytes one call moves. The kernel clamps a longer buffer.
pub const IO_MAX: usize = 4096;

static CONSOLE: AtomicUsize = AtomicUsize::new(0);

/// Console handle for this task, or why the lookup failed.
fn console() -> Result<HandleWord, TableError> {
    let known = CONSOLE.load(Ordering::Relaxed);
    if known != 0 {
        return Ok(known);
    }
    let h = caps::lookup_kind(ty::CONSOLE.raw(), 0)?;
    CONSOLE.store(h, Ordering::Relaxed);
    Ok(h)
}

/// Bytes written, at most [`IO_MAX`] outside a pipe. A lent file only grows. A pipe waits for room. With no handle for the role,
/// a lent console takes the bytes; otherwise `BadHandle`.
pub fn write(out: Role, buf: &[u8]) -> Result<usize, Status> {
    let len = buf.len().min(IO_MAX) as u64;
    match role(out).or_else(|| role(Role::Console)) {
        None => Err(Status::BadHandle),
        Some(Lent::Pipe(end)) => pipe::write(end, buf).map_err(Status::from),
        Some(Lent::Console) => answer(invoke(console()?, inv::LOG_CONSOLE_WRITE, [buf.as_ptr() as u64, len, 0, 0]).0),
        Some(Lent::Handle(h)) => answer(invoke(h, inv::NODE_WRITE, [buf.as_ptr() as u64, len, azos_abi::fs::FILE_END, 0]).0),
    }
}

/// Bytes read of a file lent as input, from where the spawner stood in it. `std` holds its input lock around [`read`].
static INPUT_READ: AtomicU64 = AtomicU64::new(0);

/// Bytes read. `0` is end of input. The console cannot be read (`BadHandle`, as for a role that was not lent):
/// only the terminal server's profile lists `LOG_CONSOLE_WAIT`.
pub fn read(buf: &mut [u8]) -> Result<usize, Status> {
    let len = buf.len().min(IO_MAX) as u64;
    match role(Role::In) {
        None | Some(Lent::Console) => Err(Status::BadHandle),
        Some(Lent::Pipe(end)) => pipe::read(end, buf).map_err(Status::from),
        Some(Lent::Handle(h)) => {
            if let Some(terminal) = terminal() {
                return read_terminal(terminal, &mut buf[..len as usize]);
            }
            let done = INPUT_READ.load(Ordering::Relaxed);
            let at = start_of(Role::In).saturating_add(done);
            let n = answer(invoke(h, inv::NODE_READ, [buf.as_mut_ptr() as u64, len, at, 0]).0)?;
            INPUT_READ.store(done + n as u64, Ordering::Relaxed);
            Ok(n)
        }
    }
}

/// The terminal the shell lent this program's job: the one role lent as an endpoint.
pub fn terminal() -> Option<HandleWord> {
    cap::<Endpoint>(Role::In).ok().map(|t| t.raw())
}

/// Terminal byte stream. One reader at a time.
struct Stream {
    busy: AtomicBool,
    reader: UnsafeCell<Reader>,
}

// SAFETY: `reader` is reached only by the holder of `busy`.
unsafe impl Sync for Stream {}

static STREAM: Stream = Stream { busy: AtomicBool::new(false), reader: UnsafeCell::new(Reader::new()) };

/// `Io` once the shell took focus back and the terminal server revoked the stream.
fn read_terminal(h: HandleWord, buf: &mut [u8]) -> Result<usize, Status> {
    while STREAM.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: `busy` is held.
    let r = unsafe { &mut *STREAM.reader.get() };
    let n = loop {
        match r.read(&mut |m| crate::sys::ipc_call(h, m), buf, crate::terminal::JOB_WAIT_MS) {
            Read::Bytes(n) => break Ok(n),
            Read::End => break Ok(0),
            Read::Again => continue,
            Read::Gone => break Err(Status::Io),
        }
    };
    STREAM.busy.store(false, Ordering::Release);
    n
}
