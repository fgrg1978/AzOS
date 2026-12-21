// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Endpoint handles of a daemon's row: looked up once, called through a per-query derived copy.

use alloc::vec::Vec;
use azos_abi::cap::CapHandle;
use azos_abi::ipc_msg::MsgDesc;

mod receipt;
pub use receipt::{total, Receipts};

/// The copy one call went through: its absolute expiry, and its slot and generation (the low half of its warrant reference).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Minted {
    pub expiry_ns: u64,
    pub copy: u32,
}

impl Minted {
    pub fn of(handle: u32, expiry_ns: u64) -> Self {
        let h = CapHandle(handle);
        Self { expiry_ns, copy: azos_decision::warrant_ref(0, h.slot(), h.generation()) as u32 }
    }
}

/// The authority of one call through a derived copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Warrant {
    /// What the server sees as the badge of the call (never 0).
    pub badge: u32,
    /// Requested absolute expiry of the copy, in nanoseconds.
    pub expiry_ns: u64,
    /// How long the call may take, counted from the moment it is made.
    pub deadline_ns: u64,
}

impl Warrant {
    /// The warrant of a call made at `now`, `None` once `expiry_ns` is reached. The call may take the time left,
    /// or `op_deadline_ns` when that is shorter (0: the op sets none).
    pub fn at(badge: u32, expiry_ns: u64, op_deadline_ns: u64, now: u64) -> Option<Self> {
        let left = expiry_ns.checked_sub(now).filter(|&l| l != 0)?;
        let deadline_ns = azos_abi::ipc_msg::effect_deadline_ns(op_deadline_ns, Some(left));
        Some(Self { badge, expiry_ns, deadline_ns })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invoked {
    /// `Err` is the kernel's negative code: the copy or the call was refused.
    pub result: Result<(), i64>,
    /// The copy the call went through. `None` when none was made.
    pub minted: Option<Minted>,
}

/// The calls an endpoint row makes: the kernel's, or a model of them.
pub trait Calls {
    /// The handle of pool endpoint `index`; 0 or less when the row holds none.
    fn lookup(&mut self, index: u32) -> isize;
    fn now_ns(&mut self) -> u64;
    /// 0, or the failed call's negative errno.
    fn call(&mut self, handle: u32, msg: &mut MsgDesc) -> isize;
    fn close(&mut self, handle: u32);
}

pub struct Endpoints<C> {
    calls: C,
    /// Pool index -> handle.
    handles: Vec<(u32, u32)>,
}

impl<C: Calls + Default> Default for Endpoints<C> {
    fn default() -> Self {
        Self::new(C::default())
    }
}

impl<C: Calls> Endpoints<C> {
    pub fn new(calls: C) -> Self {
        Self { calls, handles: Vec::new() }
    }

    pub fn handle(&mut self, index: u32) -> Option<u32> {
        if let Some(&(_, h)) = self.handles.iter().find(|(i, _)| *i == index) {
            return Some(h);
        }
        let h = self.calls.lookup(index);
        if h <= 0 {
            return None;
        }
        self.handles.push((index, h as u32));
        Some(h as u32)
    }

    /// Calls `req` on a copy of pool endpoint `index` that `derive` makes from its handle, and closes the copy after the call.
    /// Bounds the call's deadline by the copy's absolute expiry when the copy has one (`expiry_ns != 0`).
    /// A refusal before any call (no handle: -1; the derive's negative result) has no copy.
    pub fn call_derived(&mut self, index: u32, req: &mut MsgDesc, w: &Warrant, derive: impl FnOnce(u32) -> isize) -> Invoked {
        let Some(ep) = self.handle(index) else { return Invoked { result: Err(-1), minted: None } };
        let h = derive(ep);
        if h <= 0 {
            let rc = if h == 0 { azos_abi::error::Status::Refused.to_syscall_ret() } else { h as i64 };
            return Invoked { result: Err(rc), minted: None };
        }
        let deadline = self.calls.now_ns().saturating_add(w.deadline_ns);
        req.deadline = if w.expiry_ns == 0 { deadline } else { deadline.min(w.expiry_ns) };
        let rc = self.calls.call(h as u32, req);
        self.calls.close(h as u32);
        Invoked { result: if rc == 0 { Ok(()) } else { Err(rc as i64) }, minted: Some(Minted::of(h as u32, w.expiry_ns)) }
    }
}

#[cfg(feature = "peer-socket")]
pub use native::{call, Sys};

#[cfg(feature = "peer-socket")]
mod native {
    use super::Calls;
    use azos_abi::ipc_msg::MsgDesc;
    use azos_libsys as sys;

    /// [`sys::ipc::call_word`] as a result: the failed call's negative errno in `Err`.
    pub fn call(ep: u32, msg: &mut MsgDesc) -> Result<(), i64> {
        sys::ipc::call_word(ep, msg).map_err(|e| e.word() as i64)
    }

    /// The kernel's calls.
    #[derive(Default)]
    pub struct Sys;

    impl Calls for Sys {
        fn lookup(&mut self, index: u32) -> isize {
            sys::cap_lookup(sys::ty::ENDPOINT.raw(), index)
        }

        fn now_ns(&mut self) -> u64 {
            sys::vdso_now_ns()
        }

        fn call(&mut self, handle: u32, msg: &mut MsgDesc) -> isize {
            sys::ipc::call_word(handle, msg).map_or_else(|e| e.word(), |()| 0)
        }

        fn close(&mut self, handle: u32) {
            let _ = sys::close_typed(handle);
        }
    }
}
