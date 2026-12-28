// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(not(target_arch = "riscv32"))]
use core::num::NonZeroUsize;

use azos_abi::call_error::{is_error_word, TableError};
use azos_abi::cap::{
    rights::{Has, Rights},
    targets::{Endpoint, Launch, Swap},
    Cap, CapPerms, CapRef, CapTarget,
};
use azos_abi::error::Status;
use azos_abi::invoke::{ENDPOINT_DERIVE, ENDPOINT_DERIVE_CAVEATS_MAX, ENDPOINT_DERIVE_FILES};
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::cap::HandleWord;
use azos_abi::syscall_nr::{CAP_INFO_ENDPOINT, CAP_INFO_LAUNCH, CAP_INFO_LOOKUP, CAP_INFO_SWAP, CAP_INFO_VICTIM, SYS_CAP_CLOSE, SYS_CAP_DERIVE, SYS_CAP_REVOKE, SYS_CAP_INFO};

use super::{invoke_desc_values, syscall1, syscall4, syscall5, syscall_replies};

word64! {
use azos_abi::cap::DirRights;
use azos_abi::syscall_nr::CAP_INFO_QUERY;
}

/// Something that names an open `T`: a handle, a view of one, or the word a caller not yet typed keeps. The kernel checks the
/// type and the generation of what it is given on every call, so a wrong word is refused there. A handle whose type states fewer
/// rights is no such name: a call takes one only where it says which rights it needs.
pub trait Names<T: CapTarget> {
    fn name(self) -> HandleWord;
}

impl<T: CapTarget> Names<T> for &Cap<T> {
    #[inline(always)]
    fn name(self) -> HandleWord {
        self.raw()
    }
}

impl<T: CapTarget> Names<T> for CapRef<'_, T> {
    #[inline(always)]
    fn name(self) -> HandleWord {
        self.raw()
    }
}

impl<T: CapTarget> Names<T> for HandleWord {
    #[inline(always)]
    fn name(self) -> HandleWord {
        self
    }
}

/// A handle its holder gives up to the call.
pub trait Handle {
    fn give(self) -> HandleWord;
}

impl<T: CapTarget, R: Rights> Handle for Cap<T, R> {
    #[inline(always)]
    fn give(self) -> HandleWord {
        self.into_raw()
    }
}

impl Handle for HandleWord {
    #[inline(always)]
    fn give(self) -> HandleWord {
        self
    }
}

/// The handle a call that mints a `T` answered with, `None` for an answer that is no word.
#[cfg(not(target_arch = "riscv32"))]
#[inline(always)]
pub(crate) fn minted<T: CapTarget>(r: isize) -> Option<Cap<T>> {
    NonZeroUsize::new(r.max(0) as HandleWord).map(Cap::from_nonzero)
}

/// The caller's `T` handle on `resource`, as a view: the table keeps the slot, so nothing closes it.
#[inline(always)]
pub fn find<T: CapTarget>(resource: u32) -> Result<CapRef<'static, T>, TableError> {
    lookup(resource).map(Cap::leak)
}

/// [`find`] for a type known only at run time (`azos_abi::cap::ty`): the word. `Invalid` for a type the ABI does not have.
#[inline(always)]
pub fn lookup_kind(kind: u8, resource: u32) -> Result<HandleWord, TableError> {
    let r = cap_info_word(0, CAP_INFO_LOOKUP, kind as u64, resource as u64);
    if r > 0 { Ok(r as HandleWord) } else { Err(table_error(r)) }
}

/// The caller's `T` handle on `resource`: the table's own slot, not a copy, so a second lookup answers the same word.
#[inline(always)]
pub fn lookup<T: CapTarget>(resource: u32) -> Result<Cap<T>, TableError> {
    handle(cap_info_word(0, CAP_INFO_LOOKUP, T::TYPE.raw() as u64, resource as u64))
}

/// The caller's capability on the endpoint called `endpoint.<name>` holding every right of `need` and none of `deny`.
/// `NotFound` when the row grants none, `Cap(Stale)` when it grants one the caller no longer holds.
#[inline(always)]
pub fn lookup_endpoint(name: &[u8], need: CapPerms, deny: CapPerms) -> Result<Cap<Endpoint>, TableError> {
    let masks = need.bits() as u64 | (deny.bits() as u64) << 8;
    handle(cap_info_word(name.as_ptr() as u64, CAP_INFO_ENDPOINT, name.len() as u64, masks))
}

/// The caller's launch grant on `target` (`TOOLBOX.ELF`, or `pkg.` and a package id): a view `domain::spawn` takes, never closed.
#[inline(always)]
pub fn launch(target: &[u8]) -> Result<CapRef<'static, Launch>, TableError> {
    handle(cap_info_word(target.as_ptr() as u64, CAP_INFO_LAUNCH, target.len() as u64, 0)).map(Cap::<Launch>::leak)
}

word64! {
/// The pressure service's `READ|WRITE` handle on the live Domain of its `index`th row to end, most expendable first: a view, never closed.
/// `Invalid` past the list; `NotFound` for a caller that is not the service, a row it holds no grant for or a row not running (ask again later).
#[inline(always)]
pub fn victim(index: usize) -> Result<CapRef<'static, azos_abi::cap::targets::Domain>, TableError> {
    handle(cap_info_word(0, CAP_INFO_VICTIM, index as u64, 0)).map(Cap::<azos_abi::cap::targets::Domain>::leak)
}
}

/// `trim_wait_ms` of the `[pressure_service]` row, in milliseconds: how long a Domain asked to shrink has before it is ended. `NotFound` for a caller that is not the service.
#[inline(always)]
pub fn victim_wait_ms() -> Result<u32, TableError> {
    let r = cap_info_word(0, CAP_INFO_VICTIM, 0, 1);
    if is_error_word(r) {
        Err(table_error(r))
    } else {
        u32::try_from(r).map_err(|_| TableError::Invalid)
    }
}

/// The caller's swap capability on the `[swap.NAME]` row `row`, the handle `swap::on` and `swap::off` take. `NotFound` when its topology row grants none for that name, `Invalid` for a spelling no row has.
#[inline(always)]
pub fn swap(row: &[u8]) -> Result<Cap<Swap>, TableError> {
    handle(cap_info_word(row.as_ptr() as u64, CAP_INFO_SWAP, row.len() as u64, 0))
}

/// `SYS_CAP_INFO` lookups read what the caller holds and change nothing; a name they take is only read.
#[inline(always)]
fn cap_info_word(a0: u64, query: u64, a2: u64, a3: u64) -> isize {
    unsafe { syscall4(SYS_CAP_INFO, a0, query, a2, a3) }
}

/// A copy of the unbadged endpoint `ep` with `rights` and `badge`, lapsing at `expiry_ns` (absolute ns on the MONO clock; 0: never).
#[inline(always)]
pub fn derive(ep: impl Names<Endpoint>, rights: CapPerms, badge: u32, expiry_ns: u64) -> Result<Cap<Endpoint>, TableError> {
    cap_derive(ep.name(), rights, badge, expiry_ns, 0)
}

/// A copy of `of`; `classes` 0 keeps the op classes of the source.
#[inline(always)]
fn cap_derive<T: CapTarget>(of: HandleWord, rights: CapPerms, badge: u32, expiry_ns: u64, classes: u16) -> Result<Cap<T>, TableError> {
    // SAFETY: a handle word, which the kernel checks, and numbers.
    handle(unsafe { syscall5(SYS_CAP_DERIVE, of as u64, rights.bits() as u64, badge as u64, expiry_ns, classes as u64) })
}

/// A copy of `cap` with `rights` and only the op classes of `classes` (`1 << CLASS_*`), lapsing at `expiry_ns` (0: never). It is never wider than `cap`, and a revoke of `cap` takes it. `Cap(WrongKind)` for a kind that is shared by message alone.
/// Lending a child's Domain without `CLASS_WAIT` lets the holder describe or stop it and not wait on it.
#[inline(always)]
pub fn narrow<T: CapTarget>(cap: CapRef<'_, T>, rights: CapPerms, classes: u16, expiry_ns: u64) -> Result<Cap<T>, TableError> {
    cap_derive(cap.raw(), rights, 0, expiry_ns, classes)
}

/// The types whose handle the kernel copies. Any other reaches another process in a message.
pub trait Copied: CapTarget {}
macro_rules! copied {
    ($($t:ident)*) => { $(impl Copied for azos_abi::cap::targets::$t {})* };
}
copied!(Endpoint Domain Shm File Socket NetListener NetStream NetDatagram);

/// A copy of `cap` with the rights `N` states and no other. `N` within `R`, or it does not build. The source needs `DUP`, and an
/// endpoint has to be its server's own, without a badge (`Cap(MissingPerms)`).
#[inline]
pub fn restrict<T: Copied, R: Has<N>, N: Rights>(cap: CapRef<'_, T, R>) -> Result<Cap<T, N>, TableError> {
    cap_derive(cap.raw(), N::STATED.unwrap_or(CapPerms::ALL), 0, 0, 0).map(Cap::limit)
}

word64! {
/// A copy of `cap` with the same rights, under the rules of [`restrict`].
#[inline]
pub fn duplicate<T: Copied, R: Rights>(cap: CapRef<'_, T, R>) -> Result<Cap<T, R>, TableError> {
    let rights = match R::STATED {
        Some(stated) => stated,
        None => CapPerms::from_bits_truncate(info(cap)?.rights),
    };
    cap_derive(cap.raw(), rights, 0, 0, 0).map(Cap::limit)
}
}

/// [`derive`] with `caveats` (`(kind, argument)`, at most `ENDPOINT_DERIVE_CAVEATS_MAX`; `azos_caps::cap::caveat` names the kinds) after the source's.
#[inline(always)]
pub fn derive_with(
    ep: impl Names<Endpoint>,
    rights: CapPerms,
    badge: u32,
    expiry_ns: u64,
    caveats: &[(u8, u64)],
) -> Result<Cap<Endpoint>, TableError> {
    derive_words(ep.name(), rights, 0, badge, expiry_ns, caveats).map(|(copy, _)| copy)
}

/// [`derive_with`], and the reference of the copy's warrant in the kernel's records: 0 when the kernel names none.
#[inline(always)]
pub fn derive_with_ref(
    ep: impl Names<Endpoint>,
    rights: CapPerms,
    badge: u32,
    expiry_ns: u64,
    caveats: &[(u8, u64)],
) -> Result<(Cap<Endpoint>, u64), TableError> {
    derive_words(ep.name(), rights, 0, badge, expiry_ns, caveats)
}

/// [`derive_with`] for a copy whose server takes open files from a caller: the word of `ENDPOINT_DERIVE_FILES`. Only the
/// server's own unbadged capability may ask (`Cap(MissingPerms)` from any other); every copy of the result keeps it.
#[inline(always)]
pub fn derive_taking_files(
    ep: impl Names<Endpoint>,
    rights: CapPerms,
    badge: u32,
    expiry_ns: u64,
    caveats: &[(u8, u64)],
) -> Result<Cap<Endpoint>, TableError> {
    derive_words(ep.name(), rights, ENDPOINT_DERIVE_FILES, badge, expiry_ns, caveats).map(|(copy, _)| copy)
}

fn derive_words(
    ep: HandleWord,
    rights: CapPerms,
    flags: u64,
    badge: u32,
    expiry_ns: u64,
    caveats: &[(u8, u64)],
) -> Result<(Cap<Endpoint>, u64), TableError> {
    if caveats.len() > ENDPOINT_DERIVE_CAVEATS_MAX {
        return Err(TableError::Invalid);
    }
    // Seven words, past what the register form takes.
    let mut d = MsgDesc { version: MSG_VERSION, n_words: 7, ..MsgDesc::default() };
    d.words[0] = rights.bits() as u64 | (caveats.len() as u64) << 8 | flags | (badge as u64) << 32;
    d.words[1] = expiry_ns;
    for (i, &(kind, arg)) in caveats.iter().enumerate() {
        d.words[2] |= (kind as u64) << (8 * i);
        d.words[3 + i] = arg;
    }
    let copy = handle(invoke_desc_values::<ENDPOINT_DERIVE>(ep, &mut d))?;
    Ok((copy, if d.n_words == 1 { d.words[0] } else { 0 }))
}

/// How far a revoke that stands got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Revoked {
    /// All of it ended: no mapping or share made under the copies is usable on any hart, and no call made through one is under way.
    Done,
    /// The copies are gone, but an unmap, a close or a call is not finished, or what a later kernel names. Revoke again, or wait, before relying on it.
    Pending,
    /// Of a stop: all ended, but one of the Domains had closed something it had lent on, which stays with who holds it (`STOP_LOANS_LEFT`).
    LoansLeft,
}

/// Revoke everything derived from `cap`: `cap` becomes the replacement the kernel minted (the old word is stale and is not closed), whether the answer is [`Revoked::Done`] or [`Revoked::Pending`].
#[inline(always)]
pub fn revoke<T: CapTarget>(cap: &mut Cap<T>) -> Result<Revoked, TableError> {
    // SAFETY: `SYS_CAP_REVOKE` takes a handle word; it reads and writes no memory.
    let (r, [owed, ..]) = unsafe { syscall_replies(SYS_CAP_REVOKE, [cap.raw() as u64, 0, 0, 0, 0, 0]) };
    if r <= 0 {
        return Err(table_error(r));
    }
    let pending = owed != 0;
    if pending && cfg!(feature = "revoke-pending-keeps-stale-canary") {
        return Err(table_error(-(Status::Busy as isize)));
    }
    let fresh = Cap::from_raw(r as HandleWord).ok_or(TableError::Invalid)?;
    let _stale = core::mem::replace(cap, fresh).into_raw();
    Ok(if pending { Revoked::Pending } else { Revoked::Done })
}

word64! {
/// Type, rights, badge and expiry of `cap`. Not on riscv32: its kernel answers no query, and the 64-bit expiry does not fit its reply word.
#[inline(always)]
pub fn info<T: CapTarget>(cap: CapRef<'_, T, impl Rights>) -> Result<CapInfo, TableError> {
    describe(cap.raw())
}

/// [`info`] of a word whose type the caller does not know: the answer's `ty` names it.
pub fn describe(handle: HandleWord) -> Result<CapInfo, TableError> {
    // SAFETY: `SYS_CAP_INFO` reads no memory of ours.
    let (ret, [badge, expiry, endpoint, _]) = unsafe { syscall_replies(SYS_CAP_INFO, [handle as u64, CAP_INFO_QUERY, 0, 0, 0, 0]) };
    if ret < 0 {
        return Err(table_error(ret));
    }
    let rights = ((ret >> 8) as u8) & CapPerms::ALL.bits();
    let dir = DirRights::from_parts(CapPerms::from_bits_truncate(rights), (ret >> 16) as u8);
    Ok(CapInfo { ty: (ret & 0xFF) as u8, rights, dir, badge: badge as u32, expiry_ns: expiry, endpoint })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapInfo {
    /// The raw `CapType` (`azos_abi::cap::ty`).
    pub ty: u8,
    /// The rights (`CapPerms` bits).
    pub rights: u8,
    /// Of a directory, the classes it gives; of any other handle nothing but those rights again.
    pub dir: DirRights,
    /// The badge a derived endpoint copy carries; 0 for none.
    pub badge: u32,
    /// Absolute ns on the MONO clock the capability lapses at; 0 for never.
    pub expiry_ns: u64,
    /// The word an accept names this endpoint by (`ipc_msg::endpoint_word`), for a handle that serves it (`READ`); else 0.
    pub endpoint: u64,
}
}

/// Close `cap` and learn whether the kernel took it (a drop closes too, and drops the answer): `Cap(Stale)` for a second close,
/// `Cap(WrongKind)` for a type that is not closed. A pipe end is no handle: [`super::pipe::close`].
#[inline(always)]
pub fn close(cap: impl Handle) -> Result<(), TableError> {
    let r = unsafe { syscall1(SYS_CAP_CLOSE, cap.give() as u64) };
    if r >= 0 {
        Ok(())
    } else {
        Err(table_error(r))
    }
}

#[inline(always)]
fn handle<T: CapTarget>(r: isize) -> Result<Cap<T>, TableError> {
    if r == 0 || is_error_word(r) {
        return Err(table_error(r));
    }
    Cap::from_raw(r as HandleWord).ok_or(TableError::Invalid)
}

#[cold]
#[inline(never)]
fn table_error(w: isize) -> TableError {
    TableError::from_word(w)
}
