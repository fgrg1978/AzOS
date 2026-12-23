// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the four family tools share: output, a decimal parser, the refusal
//! line. Calls only what every tool's profile lists (`write`, `exit`).
//! Pulled into each binary with `#[path]`, so each image compiles only its
//! own family's syscall (`tests/host/seccomp-tests` derives each profile
//! from its binary's files).

#![allow(dead_code, reason = "Only the behavior binary uses every helper in the shared command module")]

use azos_libsys as sys;
pub use sys::roles::Role;

pub fn put(to: Role, b: &[u8]) {
    let _ = sys::roles::write_all(to, b);
}

pub fn put_num(to: Role, neg: bool, mut v: u64) {
    let mut d = [0u8; 21];
    let mut i = d.len();
    loop {
        i -= 1;
        d[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        d[i] = b'-';
    }
    put(to, &d[i..]);
}

pub fn parse(a: &[u8]) -> Option<u64> {
    if a.is_empty() || a.len() > 10 {
        return None;
    }
    let mut v = 0u64;
    for &b in a {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u64;
    }
    Some(v)
}

/// `<tool>: <what> refused: <errno>` on stderr; exit code 1.
pub fn refused(tool: &[u8], what: &[u8], code: u32) -> i32 {
    put(Role::Log, tool);
    put(Role::Log, b": ");
    put(Role::Log, what);
    put(Role::Log, b" refused: ");
    put_num(Role::Log, false, code as u64);
    put(Role::Log, b"\n");
    1
}

/// The endpoint capability this image's row grants for the kernel-hosted
/// interface `key` (0 when it grants none: no call resolves 0, and the kernel
/// refuses and records it).
pub fn endpoint(key: u16) -> sys::HandleWord {
    sys::dev::lookup(key, 0).unwrap_or(0)
}

/// An op that answers only the outcome: `Ok` when served, else its code
/// (`NO_SERVER` when the call did not reach the interface).
pub fn served(r: Result<sys::dev::Out<()>, sys::dev::IdlError>) -> Result<(), u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(()),
        Ok(o) => Err(o.code),
        Err(_) => Err(sys::dev::outcome::NO_SERVER),
    }
}

/// An op that answers a value: the value when served, else the outcome code.
pub fn valued<T>(r: Result<sys::dev::Out<T>, sys::dev::IdlError>) -> Result<T, u32> {
    match r {
        Ok(o) if o.is_ok() => Ok(o.value),
        Ok(o) => Err(o.code),
        Err(_) => Err(sys::dev::outcome::NO_SERVER),
    }
}

/// The usage line on stderr; exit code 2.
pub fn usage(line: &[u8]) -> i32 {
    put(Role::Log, b"usage: ");
    put(Role::Log, line);
    put(Role::Log, b"\n");
    2
}
