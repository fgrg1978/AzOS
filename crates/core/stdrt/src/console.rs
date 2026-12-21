// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `In`, `Out`, and `Log`. Results are native codes (negative), never an `errno`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::start::{cap_lookup, role, Lent, Role};
use crate::sys::invoke;
use crate::terminal::{Read, Reader};
use azos_abi::cap::{ty, CapHandle};
use azos_abi::invoke as inv;

/// Most bytes one call moves. The kernel clamps a longer buffer.
pub const IO_MAX: usize = 4096;

/// A stream whose role was not lent (`BadHandle`).
pub const E_BADF: isize = azos_abi::error::Status::BadHandle.to_syscall_ret() as isize;
/// The shell took focus back and the terminal server revoked the stream (`Io`).
pub const E_IO: isize = azos_abi::error::Status::Io.to_syscall_ret() as isize;
static CONSOLE: AtomicU32 = AtomicU32::new(0);

/// Console handle for this task. `<= 0` if it holds none.
fn console() -> isize {
    let h = CONSOLE.load(Ordering::Relaxed);
    if h != 0 {
        return h as isize;
    }
    let r = cap_lookup(ty::CONSOLE.raw(), 0);
    if r > 0 {
        CONSOLE.store(r as u32, Ordering::Relaxed);
    }
    r
}

/// Bytes written, at most [`IO_MAX`], or a negative code. With no handle for the role,
/// a lent console takes the bytes; otherwise [`E_BADF`].
pub fn write(out: Role, buf: &[u8]) -> isize {
    let len = buf.len().min(IO_MAX) as u64;
    match role(out).or_else(|| role(Role::Console)) {
        None => E_BADF,
        Some(Lent::Console) => {
            let h = console();
            if h <= 0 {
                return h;
            }
            invoke(h as u32, inv::LOG_CONSOLE_WRITE, [buf.as_ptr() as u64, len, 0, 0]).0
        }
        Some(Lent::Handle(h)) => invoke(h, inv::NODE_WRITE, [buf.as_ptr() as u64, len, 0, 0]).0,
    }
}

/// Bytes read, or a negative code. `0` is end of input. The console cannot be read:
/// only the terminal server's profile lists `LOG_CONSOLE_WAIT`.
pub fn read(buf: &mut [u8]) -> isize {
    let len = buf.len().min(IO_MAX) as u64;
    match role(Role::In) {
        None | Some(Lent::Console) => E_BADF,
        Some(Lent::Handle(h)) if is_terminal(h) => read_terminal(h, &mut buf[..len as usize]),
        Some(Lent::Handle(h)) => invoke(h, inv::NODE_READ, [buf.as_mut_ptr() as u64, len, 0, 0]).0,
    }
}

fn is_terminal(h: u32) -> bool {
    CapHandle::from_raw(h).kind() == ty::ENDPOINT.raw()
}

pub fn terminal() -> Option<u32> {
    match role(Role::In) {
        Some(Lent::Handle(h)) if is_terminal(h) => Some(h),
        _ => None,
    }
}

/// Terminal byte stream. One reader at a time.
struct Stream {
    busy: AtomicBool,
    reader: UnsafeCell<Reader>,
}

// SAFETY: `reader` is reached only by the holder of `busy`.
unsafe impl Sync for Stream {}

static STREAM: Stream = Stream { busy: AtomicBool::new(false), reader: UnsafeCell::new(Reader::new()) };

fn read_terminal(h: u32, buf: &mut [u8]) -> isize {
    while STREAM.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: `busy` is held.
    let r = unsafe { &mut *STREAM.reader.get() };
    let n = loop {
        match r.read(&mut |m| crate::sys::ipc_call(h, m), buf, crate::terminal::JOB_WAIT_MS) {
            Read::Bytes(n) => break n as isize,
            Read::End => break 0,
            Read::Again => continue,
            Read::Gone => break E_IO,
        }
    };
    STREAM.busy.store(false, Ordering::Release);
    n
}
