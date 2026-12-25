// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Outcome of a device or service op: a code (not an `errno`; 0 is served) and, on a read, the value.

use azos_idl::{Reader, Wire, Writer};

/// Served.
pub const OK: u32 = 0;
/// Rights do not cover the op, or the system is contained and the op acts.
pub const DENIED: u32 = 1;
/// An argument is outside what the resource accepts.
pub const BAD_ARGUMENT: u32 = 2;
/// The resource cannot answer yet (an unseeded pool, a sensor with no sample, a driver that has not registered).
pub const NOT_READY: u32 = 3;
/// The device or its driver failed the op.
pub const FAULT: u32 = 4;
/// The build, board or driver does not provide the op.
pub const UNSUPPORTED: u32 = 5;
/// The resource is held by something else (a pin a motor owns, a bus in use).
pub const BUSY: u32 = 6;
/// The badge names no resource of this interface.
pub const NO_RESOURCE: u32 = 7;
/// A safety rule refused the op (the e-stop latch, a limit).
pub const REFUSED: u32 = 8;
/// Client side only, never on the wire: the call did not reach a server.
pub const NO_SERVER: u32 = 9;
/// A bounded wait for a resource another holds ran past its bound. The caller may retry. Nothing was started.
pub const TIMEOUT: u32 = 10;
/// The device behind the call has left, or its controller has. It does not come back under this name.
pub const GONE: u32 = 11;

/// Code, and the value of a served read (zero otherwise). One word, then the value's words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Out<T> {
    pub code: u32,
    pub value: T,
}

impl<T> Out<T> {
    pub const fn new(code: u32, value: T) -> Self {
        Out { code, value }
    }
    pub const fn ok(value: T) -> Self {
        Out { code: OK, value }
    }
    pub const fn is_ok(&self) -> bool {
        self.code == OK
    }
}

/// [`NO_SERVER`] when the call did not reach a server, otherwise the server's code.
pub fn served<T>(r: azos_idl::Result<Out<T>>) -> Result<T, u32> {
    match r {
        Ok(Out { code: OK, value }) => Ok(value),
        Ok(Out { code, .. }) => Err(code),
        Err(_) => Err(NO_SERVER),
    }
}

impl<T: Default> Out<T> {
    /// `code`, and no value.
    pub fn err(code: u32) -> Self {
        Out { code, value: T::default() }
    }
}

impl<T: Wire> Wire for Out<T> {
    const WORDS: usize = 1 + T::WORDS;
    const CAPS: usize = T::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        w.word(self.code as u64);
        self.value.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let code = match u32::try_from(r.word()) {
            Ok(c) => c,
            Err(_) => {
                r.fail();
                0
            }
        };
        Out { code, value: T::get(r) }
    }
}
