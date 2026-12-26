// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AzOS interface definition language.
//!
//! An interface is a Rust trait marked `#[azos_interface(id = N, level = L)]`.
//! From one op table the macro builds:
//!
//! * `<Name>Client<T: Transport>` packs the arguments into a [`MsgDesc`], calls
//!   the [`Transport`], and unpacks the reply. A ring-3 service host uses it,
//!   and so does any caller that crosses an endpoint.
//! * `<Name>Idl::dispatch` decodes the op and the arguments, calls the trait
//!   implementation, and encodes the reply.
//! * `<Name>Direct<S: Name>` makes that same call in-process, with no message.
//!   That placement is the kernel host.
//! * `<Name>Call` is the caller's trait. Both stubs implement it, so one caller
//!   works in either placement.
//! * `<Name>Idl::OPS` is the op table, one [`OpInfo`] per method.
//!
//! ```
//! use azos_idl::azos_interface;
//!
//! #[azos_interface(id = 1, level = 1)]
//! pub trait Adder {
//!     #[idempotent]
//!     fn add(&mut self, a: u32, b: u32) -> u32;
//! }
//!
//! struct Impl;
//! impl Adder for Impl {
//!     fn add(&mut self, a: u32, b: u32) -> u32 { a + b }
//! }
//!
//! let mut d = AdderDirect(Impl);
//! assert_eq!(AdderCall::add(&mut d, 2, 3), Ok(5));
//! assert!(AdderIdl::OPS[0].idempotent());
//! ```
//!
//! # Wire form
//!
//! A request is a [`MsgDesc`]. Word 0 is the header (`id << 32 | level << 16 | op`).
//! Arguments follow, in order. A scalar is one word. An array is its elements,
//! in order. A [`Cap<T>`] is one capability entry of mode MOVE and no word.
//! A [`Lent<T>`] is a presence word and, when present, one DUP entry with
//! explicit rights and a deadline. The entry is an attenuated child of the
//! server's own capability and lapses at that deadline. A reply may carry fewer
//! capability entries than the op allows, never more.
//!
//! Word 0 of the reply is the status: 0 means served, anything else is an
//! [`IdlError`] status, small and non-negative. The return value follows, in
//! the same shape as the arguments.
//!
//! A method's op number is its position in the trait, counted from 1. Op 0 is
//! never valid, so a zeroed message is refused. When every method names
//! `#[op = N]` (a `u16` constant expression), those numbers are used instead.
//! An interface the kernel also serves as a `SYS_INVOKE` fast form takes the
//! kernel's op numbers, and the two forms share one table (`azos_devif::fs`).
//! Two methods with one number, or op 0, do not compile:
//!
//! ```compile_fail,E0080
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 13, level = 1)]
//! pub trait Twice { #[op = 0x6001] fn a(&mut self); #[op = 0x6001] fn b(&mut self); }
//! ```
//!
//! ```compile_fail,E0080
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 13, level = 1)]
//! pub trait Zero { #[op = 0] fn a(&mut self); }
//! ```
//!
//! ```
//! use azos_idl::azos_interface;
//! #[azos_interface(id = 13, level = 1)]
//! pub trait Named { #[op = 0x6001] fn a(&mut self); #[op = 0x6102] fn b(&mut self); }
//! assert_eq!(NamedIdl::OPS[1].op, 0x6102);
//! ```
//!
//! # Rules the macro enforces
//!
//! * The op, the arguments, and the return fit the inline words (`words = W`,
//!   default [`INLINE_WORDS_MAX`]) and the capability entries ([`CAPS_MAX`]).
//!   Checked while compiling.
//! * A method carries at most one of `#[idempotent]`, `#[at_most_once]`, and
//!   `#[once_only]`. The choice is stored in [`OpInfo::flags`].
//! * Failure policy is `#[on_failure(degrade | safe_state | restart |
//!   escalate)]`, `#[deadline_ns = N]`, and `#[budget_us = N]`. Each at most
//!   once, and `N` is a positive literal. Stored on [`OpInfo::on_failure`],
//!   [`OpInfo::deadline_ns`], and [`OpInfo::budget_us`]. A `#[once_only]` op
//!   has an irreversible effect, so it must declare `#[on_failure(..)]`.
//! * `#[effect(safe | reversible | irreversible [, physical])]`
//!   ([`OP_EFFECT_SHIFT`]) and `#[unstable]` ([`SERVE_UNSTABLE`],
//!   [`UNSTABLE_OP_BASE`]).
//! * The anti-Unix lint: no integer file descriptor, no `errno`, and no text or
//!   path used as authority. See [`lint`].
//!
//! Each interface has one linear level. A server serves a request at its own
//! level or lower. A newer level is [`IdlError::LevelTooNew`].
#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 3;

pub use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_CAPS_MAX, MSG_VERSION, MSG_WORDS_MAX};
pub use azos_idl_macros::azos_interface;
pub use azos_idl_macros::unstable_layout;

use azos_abi::cap::{CapHandle, HandleWord};
use core::marker::PhantomData;

/// ABI ceiling for inline words. An interface's `words = W` cannot go past it.
pub const INLINE_WORDS_MAX: usize = MSG_WORDS_MAX;
/// ABI ceiling for capability entries.
pub const CAPS_MAX: usize = MSG_CAPS_MAX;

pub mod lint;

/// Why a call produced no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdlError {
    /// The transport failed. The code is the transport's own. On the v2 call
    /// that is the kernel's negative code.
    Transport(isize),
    /// The request names another interface.
    BadInterface,
    /// The request names an op this interface does not have.
    BadOp,
    /// The client was built against a newer level than the server serves.
    LevelTooNew,
    /// The message does not match its op: a bad count, a bool that is not 0 or
    /// 1, or a scalar that does not fit its type.
    Malformed,
    /// The remote session is gone, or the reply never came and the op must not
    /// be sent again. The outcome is unknown. That is not [`IdlError::PeerDied`]
    /// and it is not a refusal. A node's RPC server raises this
    /// (`userspace/services/rpcsrv`). Same situation as Erlang's `noconnection`.
    NoConnection,
    /// The server holding the call died, or the endpoint was destroyed, while
    /// the call was queued or in service. For a remote service this is the far
    /// node's server, not the link. A remote caller is told the kernel's
    /// `PeerDied` / `Revoked` through this status.
    PeerDied,
    /// The deadline had already passed when a node's RPC server read the call,
    /// or it passed while the call waited. Nothing ran.
    DeadlineExpired,
    /// The RPC server refused the call before any server saw it. The interface
    /// is not exported to this peer, the caller is real-time, or a capability
    /// in the message cannot cross.
    Refused,
    /// An `#[unstable]` op this build does not serve. Same value as the native
    /// `Status::Unsupported`.
    Unsupported,
}

/// Status word of a served reply.
pub const STATUS_OK: u64 = 0;
const STATUS_BAD_INTERFACE: u64 = 1;
const STATUS_BAD_OP: u64 = 2;
const STATUS_LEVEL_TOO_NEW: u64 = 3;
const STATUS_MALFORMED: u64 = 4;
const STATUS_NO_CONNECTION: u64 = 5;
const STATUS_PEER_DIED: u64 = 6;
const STATUS_DEADLINE_EXPIRED: u64 = 7;
const STATUS_REFUSED: u64 = 8;
const STATUS_UNSUPPORTED: u64 = 9;

impl IdlError {
    /// Status word this error travels as. Never [`STATUS_OK`].
    pub const fn status(self) -> u64 {
        match self {
            IdlError::Transport(_) | IdlError::Malformed => STATUS_MALFORMED,
            IdlError::BadInterface => STATUS_BAD_INTERFACE,
            IdlError::BadOp => STATUS_BAD_OP,
            IdlError::LevelTooNew => STATUS_LEVEL_TOO_NEW,
            IdlError::NoConnection => STATUS_NO_CONNECTION,
            IdlError::PeerDied => STATUS_PEER_DIED,
            IdlError::DeadlineExpired => STATUS_DEADLINE_EXPIRED,
            IdlError::Refused => STATUS_REFUSED,
            IdlError::Unsupported => STATUS_UNSUPPORTED,
        }
    }

    /// Error a reply status word stands for. [`STATUS_OK`] maps to `None`.
    /// An unknown status is [`IdlError::Malformed`].
    pub const fn from_status(s: u64) -> Option<IdlError> {
        match s {
            STATUS_OK => None,
            STATUS_BAD_INTERFACE => Some(IdlError::BadInterface),
            STATUS_BAD_OP => Some(IdlError::BadOp),
            STATUS_LEVEL_TOO_NEW => Some(IdlError::LevelTooNew),
            STATUS_NO_CONNECTION => Some(IdlError::NoConnection),
            STATUS_PEER_DIED => Some(IdlError::PeerDied),
            STATUS_DEADLINE_EXPIRED => Some(IdlError::DeadlineExpired),
            STATUS_REFUSED => Some(IdlError::Refused),
            STATUS_UNSUPPORTED => Some(IdlError::Unsupported),
            _ => Some(IdlError::Malformed),
        }
    }
}

/// Outcome of a call through a stub.
pub type Result<T = ()> = core::result::Result<T, IdlError>;

/// Write [`IdlError::Refused`] into `reply` and nothing else, so the stub
/// returns that error. For a server that checks the caller's badge before
/// it dispatches.
pub fn refuse(reply: &mut MsgDesc) {
    __private::error_reply(reply, IdlError::Refused);
}

/// Send the request in `*msg`, block until it is answered, and leave the reply
/// in `*msg`. `Err` means the transport itself failed. A refusal from the
/// server comes back as a reply.
///
/// `ipc_call_v2` is one implementation. The register-only fast path is another:
/// an interface with `words = 4` and no capabilities fits it. A loopback is a
/// third.
pub trait Transport {
    fn call(&self, msg: &mut MsgDesc) -> Result;
}

/// Queue path for a `<Name>Ring` stub. One entry carries the request words,
/// header first, with `tag`, and does not trap. `false` means it was not
/// queued: no room, or the slot will not take it. Read the reply once the
/// entry has completed, from wherever the transport left it.
pub trait RingTransport {
    fn queue(&self, words: &[u64], tag: u64) -> bool;
}

/// A capability handle in an interface signature. `T` names what the handle
/// refers to and is never constructed. Across a call this is one MOVE entry:
/// the sender's handle goes stale, and the receiver gets its own.
#[repr(transparent)]
pub struct Cap<T> {
    handle: HandleWord,
    _t: PhantomData<fn() -> T>,
}

impl<T> Cap<T> {
    /// Handle from the raw value a libsys call returned.
    pub const fn from_raw(handle: HandleWord) -> Cap<T> {
        Cap { handle, _t: PhantomData }
    }
    /// Raw handle value.
    pub const fn raw(self) -> HandleWord {
        self.handle
    }
}
impl<T> Clone for Cap<T> {
    fn clone(&self) -> Self { *self }
}
impl<T> Copy for Cap<T> {}
impl<T> PartialEq for Cap<T> {
    fn eq(&self, o: &Self) -> bool { self.handle == o.handle }
}
impl<T> Eq for Cap<T> {}
impl<T> core::fmt::Debug for Cap<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Cap({})", self.handle)
    }
}

/// A capability a server lends in a reply, or nothing. On the wire it is a
/// presence word and, when set, one DUP entry with explicit rights and a
/// deadline. The receiver holds an attenuated child of the server's capability
/// (a link in the warrant tree) that lapses at [`Lent::expiry_ns`]. Zero means
/// it lapses with the server's own. The server keeps its handle.
/// [`Lent::none`] sends no entry, so nothing is lent. Rights are never 0 here:
/// the kernel refuses an entry with 0 rights.
#[repr(C)]
pub struct Lent<T> {
    handle: HandleWord,
    rights: u16,
    present: bool,
    expiry_ns: u64,
    _t: PhantomData<fn() -> T>,
}

impl<T> Lent<T> {
    /// No capability lent.
    pub const fn none() -> Lent<T> {
        Lent { handle: 0, rights: 0, present: false, expiry_ns: 0, _t: PhantomData }
    }
    /// Lend the server's `handle` with `rights` (`CapPerms` bits). Rights of 0
    /// lend nothing: the kernel refuses an entry with no rights, so this fails
    /// closed earlier.
    pub const fn dup(handle: HandleWord, rights: u16) -> Lent<T> {
        Lent::dup_until(handle, rights, 0)
    }
    /// [`Lent::dup`] that lapses at `expiry_ns`. Absolute nanoseconds on the
    /// MONO clock, as `Warrant::expiry_ns`. Zero lapses with the server's own
    /// capability. The kernel keeps the earlier of the two deadlines, so a
    /// lease cannot outlive its parent.
    pub const fn dup_until(handle: HandleWord, rights: u16, expiry_ns: u64) -> Lent<T> {
        if rights == 0 { Lent::none() } else { Lent { handle, rights, present: true, expiry_ns, _t: PhantomData } }
    }
    /// Receiver's handle, if a capability was lent.
    pub const fn get(&self) -> Option<Cap<T>> {
        if self.present { Some(Cap::from_raw(self.handle)) } else { None }
    }
    /// Rights the server lent. Zero when nothing was lent, and zero on the
    /// receiving side.
    pub const fn rights(&self) -> u16 {
        self.rights
    }
    /// Deadline the server lent. Zero when nothing was lent, and zero on the
    /// receiving side.
    pub const fn expiry_ns(&self) -> u64 {
        self.expiry_ns
    }
}
impl<T> Clone for Lent<T> {
    fn clone(&self) -> Self { *self }
}
impl<T> Copy for Lent<T> {}
impl<T> PartialEq for Lent<T> {
    fn eq(&self, o: &Self) -> bool { self.present == o.present && self.handle == o.handle && self.rights == o.rights && self.expiry_ns == o.expiry_ns }
}
impl<T> Eq for Lent<T> {}
impl<T> core::fmt::Debug for Lent<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.get() {
            Some(c) => write!(f, "Lent({:?}, rights {:#x}, until {})", c, self.rights, self.expiry_ns),
            None => write!(f, "Lent(none)"),
        }
    }
}

/// The op may be retried freely (`#[idempotent]`).
pub const OP_IDEMPOTENT: u8 = 1;
/// The transport collapses a retry into one execution (`#[at_most_once]`).
pub const OP_AT_MOST_ONCE: u8 = 2;
/// Never retry. For actuation and other one-shot effects (`#[once_only]`).
pub const OP_ONCE_ONLY: u8 = 4;
pub const OP_DELIVERY_MASK: u8 = 0b111;

/// Shift of the effect word in [`OpInfo::flags`] (bits 3-5). The 2-bit class
/// is `azos_actuation::kind::Class` plus one, so 0 means undeclared and an
/// agent treats that as irreversible. Bit 5 is [`OP_EFFECT_PHYSICAL`]. A
/// `CAPS.TOML` row may raise the class of its grant. It may not lower it.
pub const OP_EFFECT_SHIFT: u32 = 3;
pub const OP_EFFECT_CLASS_MASK: u8 = 0b11 << OP_EFFECT_SHIFT;
pub const EFFECT_UNDECLARED: u8 = 0;
pub const EFFECT_SAFE: u8 = 1;
pub const EFFECT_REVERSIBLE: u8 = 2;
pub const EFFECT_IRREVERSIBLE: u8 = 3;
pub const OP_EFFECT_PHYSICAL: u8 = 1 << 5;

/// When false, an `#[unstable]` op is answered [`IdlError::Unsupported`].
/// The `unstable` cargo feature (Kconfig `IDL_UNSTABLE_OPS`) serves it.
pub const SERVE_UNSTABLE: bool = cfg!(any(feature = "unstable", feature = "unstable-served-canary"));
/// Unstable ops are numbered from here. Stable ops stay below it.
pub const UNSTABLE_OP_BASE: u16 = 0x8000;

/// One method's row in an interface op table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpInfo {
    /// Op number. The method's position in the trait, from 1, or the value of
    /// its `#[op = N]`.
    pub op: u16,
    pub name: &'static str,
    /// At most one delivery flag ([`OP_DELIVERY_MASK`]), plus the effect word.
    pub flags: u8,
    /// Request words, header included.
    pub req_words: u8,
    /// Capability entries the request carries.
    pub req_caps: u8,
    /// Reply words, status included.
    pub rep_words: u8,
    /// Capability entries the reply may carry.
    pub rep_caps: u8,
    /// What the system does if the service running this op fails
    /// (`#[on_failure(..)]`). A `#[once_only]` op always sets it; the IDL lint
    /// rejects the op otherwise. `None` when the method declares nothing.
    pub on_failure: Option<OnFailure>,
    /// Longest the op may take from request to reply, in nanoseconds
    /// (`#[deadline_ns = N]`). Zero when the method declares none.
    pub deadline_ns: u64,
    /// Longest the server may compute for one request, in microseconds of CPU
    /// (`#[budget_us = N]`). Zero when the method declares none.
    pub budget_us: u32,
    /// Set by `#[unstable]`. Outside what the interface level promises.
    pub unstable: bool,
}

/// What the system does when the service running an op fails. Taken from
/// `#[on_failure(..)]` on the method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnFailure {
    /// Keep running with less function (`degrade`). The caller gets a refusal
    /// or a coarser answer. The rest of the system is left alone.
    Degrade,
    /// Drive the effect to a safe state (`safe_state`): a motor stops, a valve
    /// closes. The supervisor then restarts the service or leaves it down.
    SafeState,
    /// Restart the service (`restart`). The caller may ask again.
    Restart,
    /// Hand the failure up (`escalate`), to the supervisor of the service's
    /// parent and on to the safety path.
    Escalate,
}

impl OpInfo {
    pub const fn idempotent(&self) -> bool { self.flags & OP_IDEMPOTENT != 0 }
    pub const fn at_most_once(&self) -> bool { self.flags & OP_AT_MOST_ONCE != 0 }
    pub const fn once_only(&self) -> bool { self.flags & OP_ONCE_ONLY != 0 }
    /// After a lost reply, a transport may resend this op on its own.
    pub const fn retry_safe(&self) -> bool { self.idempotent() }
    /// What a transport that can lose a request or a reply may do with this op.
    /// `None` means the method declared no delivery. Such a transport does not
    /// carry the op: it would have to guess between running it twice and not
    /// running it at all.
    pub const fn delivery(&self) -> Option<Delivery> {
        let delivery = if cfg!(feature = "delivery-unmasked-canary") { self.flags } else { self.flags & OP_DELIVERY_MASK };
        match delivery {
            OP_IDEMPOTENT => Some(Delivery::Idempotent),
            OP_AT_MOST_ONCE => Some(Delivery::AtMostOnce),
            OP_ONCE_ONLY => Some(Delivery::OnceOnly),
            _ => None,
        }
    }
    pub const fn effect_class(&self) -> u8 { (self.flags & OP_EFFECT_CLASS_MASK) >> OP_EFFECT_SHIFT }
    /// An undeclared effect class counts as irreversible for an agent. That
    /// check is not live until the agent path is wired.
    pub const fn agent_effect_class(&self) -> u8 {
        match self.effect_class() {
            EFFECT_UNDECLARED => EFFECT_IRREVERSIBLE,
            c => c,
        }
    }
    pub const fn physical(&self) -> bool { self.flags & OP_EFFECT_PHYSICAL != 0 }
    pub const fn served(&self) -> bool { !self.unstable || SERVE_UNSTABLE }
}

/// How a transport that can lose messages treats one op. Taken from the
/// delivery attribute on the method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Resend freely. Running the op twice matches running it once.
    Idempotent,
    /// Resend under the same identity. The receiver answers a duplicate from
    /// the reply it kept and does not run the op again.
    AtMostOnce,
    /// Send once. If the answer is lost, the outcome is unknown and the op is
    /// not asked again. Typical of actuation.
    OnceOnly,
}

/// Request header word: interface, level, op.
pub const fn header(id: u32, level: u16, op: u16) -> u64 {
    ((id as u64) << 32) | ((level as u64) << 16) | op as u64
}
/// Interface id packed in a header word.
pub const fn header_id(h: u64) -> u32 { (h >> 32) as u32 }
/// Level packed in a header word.
pub const fn header_level(h: u64) -> u16 { (h >> 16) as u16 }
/// Op number packed in a header word.
pub const fn header_op(h: u64) -> u16 { h as u16 }

/// Writes words and capability entries into a [`MsgDesc`].
pub struct Writer<'a> {
    d: &'a mut MsgDesc,
    w: usize,
    c: usize,
}

impl<'a> Writer<'a> {
    pub fn new(d: &'a mut MsgDesc) -> Self { Writer { d, w: 0, c: 0 } }
    pub fn word(&mut self, v: u64) {
        // Generated stubs already prove the counts fit.
        // This check is for a hand-written `Wire`, so a short buffer does not panic.
        if let Some(s) = self.d.words.get_mut(self.w) {
            *s = v;
        }
        self.w += 1;
    }
    pub fn cap(&mut self, handle: HandleWord) {
        if let Some(s) = self.d.caps.get_mut(self.c) {
            *s = CapDesc { handle: CapHandle::from_wire(handle as u64).map_or(handle as u64, CapHandle::to_wire), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
        }
        self.c += 1;
    }
    /// A DUP capability entry. `rights` is non-zero and a subset of the
    /// sender's. `expiry_ns` is the deadline, or 0 to lapse with the sender's
    /// own capability. The receiver gets an attenuated child. The sender keeps
    /// its handle.
    pub fn cap_dup(&mut self, handle: HandleWord, rights: u16, expiry_ns: u64) {
        if let Some(s) = self.d.caps.get_mut(self.c) {
            *s = CapDesc { handle: CapHandle::from_wire(handle as u64).map_or(handle as u64, CapHandle::to_wire), mode: CAP_MODE_DUP, _pad: 0, rights, _pad2: 0, expiry_ns };
        }
        self.c += 1;
    }
    /// Store the word and capability counts on the descriptor.
    pub fn finish(self) {
        self.d.n_words = self.w.min(MSG_WORDS_MAX) as u8;
        self.d.n_caps = self.c.min(MSG_CAPS_MAX) as u8;
    }
}

/// Reads words and capability entries out of a [`MsgDesc`]. A read past the
/// end returns 0 and sticks. [`Reader::finish`] reports it, so the decode
/// stays straight-line.
pub struct Reader<'a> {
    d: &'a MsgDesc,
    w: usize,
    c: usize,
    bad: bool,
}

impl<'a> Reader<'a> {
    pub fn new(d: &'a MsgDesc) -> Self { Reader { d, w: 0, c: 0, bad: false } }
    /// Next word. Past `n_words`, returns 0 and sticks a failure.
    pub fn word(&mut self) -> u64 {
        let v = if self.w < self.d.n_words as usize { self.d.words.get(self.w).copied() } else { None };
        self.w += 1;
        match v {
            Some(v) => v,
            None => { self.bad = true; 0 }
        }
    }
    /// Next capability handle. Past `n_caps`, returns 0 and sticks a failure.
    pub fn cap(&mut self) -> HandleWord {
        let v = if self.c < self.d.n_caps as usize { self.d.caps.get(self.c).and_then(CapDesc::handle_word) } else { None };
        self.c += 1;
        match v {
            Some(v) => v,
            None => { self.bad = true; 0 }
        }
    }
    /// Mark the message malformed, when a value does not fit its type.
    pub fn fail(&mut self) { self.bad = true; }
    /// Require at least `words` words, zero in every word past them, and
    /// exactly `caps` capability entries. The padding is a register transport's,
    /// which always carries the same count. A surplus word that is set asks for
    /// something this op does not have, and a surplus capability would leak.
    pub fn expect(&self, words: usize, caps: usize) -> Result {
        match self.d.words.get(words..self.d.n_words as usize) {
            Some(surplus) if surplus.iter().all(|&w| w == 0) && self.d.n_caps as usize == caps => Ok(()),
            _ => Err(IdlError::Malformed),
        }
    }
    /// A reply needs at least `words` words and at most `caps` capability
    /// entries. Words past `words` are ignored, whatever they hold: a reply may
    /// grow, and what it adds never changes what the first words mean. An op that sometimes skips the capability it usually returns
    /// ([`Lent`]) sends fewer. More are refused, as in [`Reader::expect`]: an
    /// unread capability would leak.
    pub fn expect_reply(&self, words: usize, caps: usize) -> Result {
        if (self.d.n_words as usize) < words || self.d.n_caps as usize > caps {
            return Err(IdlError::Malformed);
        }
        Ok(())
    }
    /// Request header word. An empty message has none.
    pub fn header(&mut self) -> Result<u64> {
        if (self.d.n_words as usize) < 1 {
            return Err(IdlError::Malformed);
        }
        Ok(self.word())
    }
    /// `Ok` when every read fit and no value was rejected.
    pub fn finish(self) -> Result {
        if self.bad { Err(IdlError::Malformed) } else { Ok(()) }
    }
    /// Reply status word. `Ok` when it is [`STATUS_OK`].
    pub fn status(&mut self) -> Result {
        if (self.d.n_words as usize) < 1 {
            return Err(IdlError::Malformed);
        }
        match IdlError::from_status(self.word()) {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }
}

/// How a value crosses a call: word count, capability count, and the read
/// and write. Interface types are `()`, the plain scalars, `bool`, floats,
/// [`Cap<T>`], [`Lent<T>`], and fixed arrays of those.
pub trait Wire: Sized {
    const WORDS: usize;
    const CAPS: usize;
    fn put(&self, w: &mut Writer<'_>);
    fn get(r: &mut Reader<'_>) -> Self;
}

impl Wire for () {
    const WORDS: usize = 0;
    const CAPS: usize = 0;
    fn put(&self, _w: &mut Writer<'_>) {}
    fn get(_r: &mut Reader<'_>) -> Self {}
}

macro_rules! wire_unsigned {
    ($($t:ty),*) => {$(
        impl Wire for $t {
            const WORDS: usize = 1;
            const CAPS: usize = 0;
            fn put(&self, w: &mut Writer<'_>) { w.word(*self as u64) }
            fn get(r: &mut Reader<'_>) -> Self {
                match <$t>::try_from(r.word()) { Ok(v) => v, Err(_) => { r.fail(); 0 } }
            }
        }
    )*};
}
macro_rules! wire_signed {
    ($($t:ty),*) => {$(
        impl Wire for $t {
            const WORDS: usize = 1;
            const CAPS: usize = 0;
            fn put(&self, w: &mut Writer<'_>) { w.word(*self as i64 as u64) }
            fn get(r: &mut Reader<'_>) -> Self {
                match <$t>::try_from(r.word() as i64) { Ok(v) => v, Err(_) => { r.fail(); 0 } }
            }
        }
    )*};
}
wire_unsigned!(u8, u16, u32, u64);
wire_signed!(i8, i16, i32, i64);

impl Wire for bool {
    const WORDS: usize = 1;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) { w.word(*self as u64) }
    fn get(r: &mut Reader<'_>) -> Self {
        match r.word() {
            0 => false,
            1 => true,
            _ => { r.fail(); false }
        }
    }
}

impl Wire for f32 {
    const WORDS: usize = 1;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) { w.word(self.to_bits() as u64) }
    fn get(r: &mut Reader<'_>) -> Self {
        match u32::try_from(r.word()) { Ok(b) => f32::from_bits(b), Err(_) => { r.fail(); 0.0 } }
    }
}
impl Wire for f64 {
    const WORDS: usize = 1;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) { w.word(self.to_bits()) }
    fn get(r: &mut Reader<'_>) -> Self { f64::from_bits(r.word()) }
}

impl<T: Wire, const N: usize> Wire for [T; N] {
    const WORDS: usize = N * T::WORDS;
    const CAPS: usize = N * T::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        for e in self { e.put(w); }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        core::array::from_fn(|_| T::get(r))
    }
}

impl<T> Wire for Cap<T> {
    const WORDS: usize = 0;
    const CAPS: usize = 1;
    fn put(&self, w: &mut Writer<'_>) { w.cap(self.handle) }
    fn get(r: &mut Reader<'_>) -> Self { Cap::from_raw(r.cap()) }
}

impl<T> Wire for Lent<T> {
    const WORDS: usize = 1;
    const CAPS: usize = 1;
    fn put(&self, w: &mut Writer<'_>) {
        match self.get() {
            Some(c) => {
                w.word(1);
                w.cap_dup(c.raw(), self.rights, self.expiry_ns);
            }
            None => w.word(0),
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        match r.word() {
            0 => Lent::none(),
            // The receiver does not learn the rights or the deadline. The handle is its own.
            1 => Lent { handle: r.cap(), rights: 0, present: true, expiry_ns: 0, _t: PhantomData },
            _ => { r.fail(); Lent::none() }
        }
    }
}

/// Helpers for generated code. Not part of the interface surface.
#[doc(hidden)]
pub mod __private {
    pub use core::result::Result::{Err, Ok};

    /// A blank reply descriptor at the current message version.
    pub fn fresh_reply(reply: &mut super::MsgDesc) {
        *reply = super::MsgDesc::default();
        reply.version = super::MSG_VERSION;
    }

    /// An error reply that carries only a status word.
    pub fn error_reply(reply: &mut super::MsgDesc, e: super::IdlError) {
        fresh_reply(reply);
        reply.words[0] = e.status();
        reply.n_words = 1;
    }
}
