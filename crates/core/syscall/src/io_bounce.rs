// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The page a call moves bytes through between the caller and a file, a socket or the console: one frame from the frame
//! allocator (its per-CPU cache on a hit), on the kernel-memory ledger of the Domain the call is for while it is held, never
//! on the calling task's stack. A ledger or an allocator that refuses is `NoMemory`, before anything is read or consumed.

use azos_abi::error::Status;
use azos_arch::PAGE_SIZE;
use azos_mm::pmm::NewFrames;
use azos_sched::domain::{self, BounceCharge};
use azos_sched::UserError;

pub(crate) const LEN: usize = PAGE_SIZE;

const _: () = assert!(crate::file_ops::IO_BOUNCE <= LEN);
const _: () = assert!(azos_abi::syscall_nr::IO_MAX_BYTES <= LEN);
const _: () = assert!(azos_abi::invoke::LOG_CONSOLE_WRITE_MAX as usize <= LEN);
const _: () = assert!(azos_net::socket::DATAGRAM_PAYLOAD_MAX <= LEN);

pub(crate) struct IoBounce {
    page: NewFrames,
    _charge: BounceCharge,
}

/// Canary `io-bounce-unbilled-canary`: the page is on no ledger.
const BILLED: usize = if cfg!(feature = "io-bounce-unbilled-canary") { 0 } else { LEN };

/// Canary `io-bounce-ownerless-canary`: a ring whose owner has no Domain still gets a page.
const OWNERLESS_SERVED: bool = cfg!(feature = "io-bounce-ownerless-canary");

impl IoBounce {
    /// For the running task's Domain.
    pub(crate) fn for_caller() -> Result<Self, Status> {
        let owner = azos_sched::scheduler::current_domain().unwrap_or(domain::NONE);
        Self::with(BounceCharge::new(owner, BILLED))
    }

    /// For the Domain of the ring's owner; a ring pass may run with a spinlock held. An owner that is gone or has no Domain is
    /// `Denied`: the page would be on no ledger.
    pub(crate) fn for_ring(owner_tid: u32) -> Result<Self, Status> {
        let owner = azos_sched::domain_of_tid(owner_tid);
        if owner == domain::NONE && !OWNERLESS_SERVED {
            return Err(Status::Denied);
        }
        Self::with(BounceCharge::atomic(owner, BILLED))
    }

    fn with(charge: Option<BounceCharge>) -> Result<Self, Status> {
        let charge = charge.ok_or(Status::NoMemory)?;
        let page = NewFrames::one().map_err(|_| Status::NoMemory)?;
        Ok(Self { page, _charge: charge })
    }

    /// The first `len` bytes, zeroed: the frame holds what its last owner left, and only what is handed out is cleared.
    pub(crate) fn zeroed(&mut self, len: usize) -> &mut [u8] {
        let b = &mut self.page.bytes()[..len.min(LEN)];
        b.fill(0);
        b
    }

    /// `len` bytes copied from the caller's address `user`; every byte handed out was written by the copy.
    pub(crate) fn from_user(&mut self, user: u64, len: usize) -> Result<&[u8], UserError> {
        let b = &mut self.page.bytes()[..len.min(LEN)];
        azos_sched::UserSlice::<u8>::new(user, b.len()).read_into(b)?;
        Ok(b)
    }
}

/// A console write of at most this many bytes goes through the caller's stack and takes no frame; a longer one that gets no
/// page takes this many. A Domain at its kernel-memory limit still writes its last line.
pub(crate) const CONSOLE_SHORT: usize = 256;

/// Canary `console-short-bounced-canary`: a short write asks for a page too, and is refused without one.
const SHORT_BOUNCED: bool = cfg!(feature = "console-short-bounced-canary");

/// The first `len` bytes of a console write from `user`, or fewer: in a bounce page kept in `page`, or in `short` when they
/// fit there or no page is left. The error is the call's answer.
pub(crate) fn console_bytes<'a>(
    page: &'a mut Option<IoBounce>,
    short: &'a mut [u8; CONSOLE_SHORT],
    user: u64,
    len: usize,
) -> Result<&'a [u8], i64> {
    if len > CONSOLE_SHORT || SHORT_BOUNCED {
        match IoBounce::for_caller() {
            Ok(p) => return page.insert(p).from_user(user, len).map_err(|e| e.to_syscall_ret()),
            Err(s) if SHORT_BOUNCED => return Err(s.to_syscall_ret()),
            Err(_) => {}
        }
    }
    let b = &mut short[..len.min(CONSOLE_SHORT)];
    azos_sched::UserSlice::<u8>::new(user, b.len()).read_into(b).map_err(|e| e.to_syscall_ret())?;
    Ok(&*b)
}
