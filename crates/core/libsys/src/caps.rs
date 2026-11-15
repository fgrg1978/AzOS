// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The capability table, typed: find a handle the caller's row granted,
//! derive a narrower copy, revoke what was derived, ask what a handle is,
//! close one.

use azos_abi::call_error::{is_error_word, TableError};
use azos_abi::cap::{targets::{Endpoint, Launch}, Cap, CapPerms, CapRef, CapTarget};
use azos_abi::invoke::{ENDPOINT_DERIVE, ENDPOINT_DERIVE_CAVEATS_MAX};
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::syscall_nr::{CAP_INFO_ENDPOINT, CAP_INFO_LAUNCH, CAP_INFO_LOOKUP, SYS_CAP_CLOSE, SYS_CAP_DERIVE, SYS_CAP_REVOKE, SYS_CAP_INFO};

use super::{invoke_desc, syscall1, syscall4};
#[cfg(not(target_arch = "riscv32"))]
use super::{cap_info, CapInfo};

/// The handle of the `T` capability on `resource` that the caller holds.
/// It is the table's own slot, not a copy: a second lookup answers the same
/// word, so a program looks a capability up once and keeps the `Cap`.
#[inline(always)]
pub fn lookup<T: CapTarget>(resource: u32) -> Result<Cap<T>, TableError> {
    handle(cap_info_word(0, CAP_INFO_LOOKUP, T::TYPE.raw() as u64, resource as u64))
}

/// The caller's capability on the endpoint called `endpoint.<name>` holding
/// every right of `need` and none of `deny`. `NotFound` when the row grants
/// none, `Cap(Stale)` when it grants one the caller no longer holds.
#[inline(always)]
pub fn lookup_endpoint(name: &[u8], need: CapPerms, deny: CapPerms) -> Result<Cap<Endpoint>, TableError> {
    let masks = need.bits() as u64 | (deny.bits() as u64) << 8;
    handle(cap_info_word(name.as_ptr() as u64, CAP_INFO_ENDPOINT, name.len() as u64, masks))
}

/// The caller's launch grant on `target` (`TOOLBOX.ELF`, or `pkg.` and a
/// package id), which `domain::spawn` takes: a view, never closed.
#[inline(always)]
pub fn launch(target: &[u8]) -> Result<CapRef<'static, Launch>, TableError> {
    handle(cap_info_word(target.as_ptr() as u64, CAP_INFO_LAUNCH, target.len() as u64, 0)).map(Cap::<Launch>::leak)
}

/// `SYS_CAP_INFO`'s lookup queries: they read what the caller holds and
/// change nothing; a name they take is only read.
#[inline(always)]
fn cap_info_word(a0: u64, query: u64, a2: u64, a3: u64) -> isize {
    unsafe { syscall4(SYS_CAP_INFO, a0, query, a2, a3) }
}

/// A copy of the unbadged endpoint capability `ep` carrying `badge`, with
/// `rights`, lapsing at `expiry_ns` (absolute ns on the MONO clock; 0: never).
#[inline(always)]
pub fn derive(ep: &Cap<Endpoint>, rights: CapPerms, badge: u32, expiry_ns: u64) -> Result<Cap<Endpoint>, TableError> {
    handle(unsafe { syscall4(SYS_CAP_DERIVE, ep.raw() as u64, rights.bits() as u64, badge as u64, expiry_ns) })
}

/// [`derive`] with `caveats` (`(kind, argument)`, at most
/// `ENDPOINT_DERIVE_CAVEATS_MAX`; `azos_caps::cap::caveat` names the kinds)
/// after the source's.
#[inline(always)]
pub fn derive_with(
    ep: &Cap<Endpoint>,
    rights: CapPerms,
    badge: u32,
    expiry_ns: u64,
    caveats: &[(u8, u64)],
) -> Result<Cap<Endpoint>, TableError> {
    if caveats.len() > ENDPOINT_DERIVE_CAVEATS_MAX {
        return Err(TableError::Invalid);
    }
    // Seven words, past what the register form takes: rights, count and
    // badge; the deadline; the kinds, a byte each; the arguments.
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 7, ..MsgDesc::default() };
    d.words[0] = rights.bits() as u64 | (caveats.len() as u64) << 8 | (badge as u64) << 32;
    d.words[1] = expiry_ns;
    for (i, &(kind, arg)) in caveats.iter().enumerate() {
        d.words[2] |= (kind as u64) << (8 * i);
        d.words[3 + i] = arg;
    }
    handle(invoke_desc(ep.raw(), ENDPOINT_DERIVE, &mut d))
}

/// Revoke everything derived from `cap`: `cap` becomes the replacement
/// handle the kernel minted (the old word is stale and is not closed).
#[inline(always)]
pub fn revoke<T: CapTarget>(cap: &mut Cap<T>) -> Result<(), TableError> {
    let r = unsafe { syscall1(SYS_CAP_REVOKE, cap.raw() as u64) };
    if r <= 0 {
        return Err(table_error(r));
    }
    let _stale = core::mem::replace(cap, unsafe { Cap::from_raw_unchecked(r as u32) }).into_raw();
    Ok(())
}

/// What `cap` is: its type, rights, badge and expiry. Not on riscv32: its
/// kernel answers no query, and the 64-bit expiry does not fit its reply word.
#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
pub fn info<T: CapTarget>(cap: CapRef<'_, T>) -> Result<CapInfo, TableError> {
    cap_info(cap.raw()).map_err(table_error)
}

/// Close `cap` and learn whether the kernel took it (a drop closes too, and
/// drops the answer).
#[inline(always)]
pub fn close<T: CapTarget>(cap: Cap<T>) -> Result<(), TableError> {
    let r = unsafe { syscall1(SYS_CAP_CLOSE, cap.into_raw() as u64) };
    if r >= 0 {
        Ok(())
    } else {
        Err(table_error(r))
    }
}

#[inline(always)]
fn handle<T: CapTarget>(r: isize) -> Result<Cap<T>, TableError> {
    if r != 0 && !is_error_word(r) {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(table_error(r))
    }
}

#[cold]
#[inline(never)]
fn table_error(w: isize) -> TableError {
    TableError::from_word(w)
}
