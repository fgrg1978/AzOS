// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The message descriptor of the descriptor form of the call.
//!
//! One `repr(C)` layout, the same in a v2 call, its reply, and (later) on
//! the wire to another node: a version, inline words, and capability
//! entries transferred all or nothing. The layout is fixed at the ABI
//! ceilings below; the kernel refuses counts above its Kconfig limits
//! (`IPC_MSG_INLINE_WORDS`, the same on every ISA; `IPC_MSG_MAX_CAPS`). The
//! IDL (`crates/core/idl`) generates its stubs against this struct.
//!
//! The badge is not in what a caller writes: it lives in the endpoint
//! capability the call goes through (the slot's extension word) and the
//! kernel fills [`MsgDesc::badge`] in what the server receives.
//!
//! The descriptor carries the caller's deadline: an absolute time in
//! nanoseconds on the clock `clock_id` names ([`crate::time::ClockId`]; a
//! deadline of 0 = none). On a call the kernel refuses a deadline that has
//! already passed before the message is queued (`Deadline`, one `decision`
//! record) and refuses a clock it does not serve (only `MONO` today). The
//! server reads the same two fields in the descriptor it receives: that is
//! the deadline-inheritance hook (a server working for a caller does not
//! outlive the caller's deadline). The kernel reads the descriptor's header,
//! then as much of the struct as the header declares, never more than its own. The register-only fast path (`fastpath.rs`, at most four words)
//! carries no deadline.
//!
//! The descriptor also carries a provenance label (innovation B4): a set of
//! principal kinds the value in the message has passed through, one bit per
//! kind ([`principal_bit`]), and [`LABEL_REMOTE`] for a node crossing.
//! Labels only grow along a path: the kernel ORs
//! the sender's own principal into the label of every message it sends or
//! replies with ([`send_label`]), a holder that forwards data puts the label
//! it received into what it sends, and only a one-shot `declassify` warrant
//! lowers it. The effect gate holds a physical effect to the most restrictive
//! envelope among the kinds in the label of the request that caused it.

use crate::cap::CapPerms;
use crate::version::{check, Header};

/// The descriptor's major ([`crate::version`]).
pub const MSG_MAJOR: u16 = 1;
/// Minor 1 of the descriptor: `origin` and `label_wide`, zero. One constant per published minor,
/// unique and in sequence.
pub const MSG_MINOR_ORIGIN: u16 = 1;
/// Minor 2 of the descriptor: a capability entry's handle is 64 bits and the fixed fields come
/// before the arrays.
pub const MSG_MINOR_HANDLE64: u16 = 2;
/// Minor 3 of the descriptor: `endpoint`, before the arrays.
pub const MSG_MINOR_ENDPOINT: u16 = 3;
/// Minor 4 of the descriptor: `request`, after the arrays, and `origin` served ([`MSG_FOR`]).
pub const MSG_MINOR_REQUEST: u16 = 4;
/// The descriptor's minor.
pub const MSG_MINOR: u16 = MSG_MINOR_REQUEST;
/// The oldest minor a reader of this ABI takes: a writer of an earlier layout
/// is refused, never read as this one.
pub const MSG_MIN_MINOR: u16 = 3;
/// The bytes of the fields of [`MSG_MIN_MINOR`]: a shorter descriptor is refused. A number, since `MsgDesc` grows with a
/// later minor.
pub const MSG_MIN_SIZE: usize = 320;
const _: () = assert!(MSG_MIN_SIZE <= core::mem::size_of::<MsgDesc>());
/// The most bytes a descriptor of this major may declare, whatever its minor.
pub const MSG_MAX_SIZE: usize = 1024;
/// The header a writer of this ABI fills in [`MsgDesc::version`].
pub const MSG_VERSION: Header = Header::new(MSG_MAJOR, MSG_MINOR, core::mem::size_of::<MsgDesc>());
/// ABI ceiling on inline words (the kernel's Kconfig value is at most this).
pub const MSG_WORDS_MAX: usize = 8;
/// ABI ceiling on capability entries.
pub const MSG_CAPS_MAX: usize = 8;

/// Entry mode: MOVE (the sender's handle goes stale).
pub const CAP_MODE_MOVE: u8 = 1;
/// Entry mode: DUP (the receiver gets a copy, rights possibly lowered; the
/// sender keeps its own).
pub const CAP_MODE_DUP: u8 = 2;
/// Entry mode bit, ORed with MOVE or DUP: the receiver gets the rights the
/// sender holds. [`CapDesc::rights`] is then 0; a rights value is never read
/// as "same".
pub const CAP_MODE_SAME_RIGHTS: u8 = 4;

/// Message flag: a refused transfer leaves the sender's MOVE entries in
/// place. Without it they are consumed (revoked) on a refusal.
pub const MSG_KEEP: u32 = 1 << 0;
/// Reserved message flag: the message hands a service's state over to its
/// successor, `words[`[`HANDOVER_SCHEMA_WORD`]`]` the id of the state's schema.
/// Not in [`MSG_SEND_FLAGS`]: a send that carries it is refused with `Invalid`
/// until the kernel serves it. No layout changes: the descriptor stays at
/// [`MSG_MINOR`].
pub const MSG_HANDOVER: u32 = 1 << 1;
/// The inline word that names the schema of a [`MSG_HANDOVER`] message.
pub const HANDOVER_SCHEMA_WORD: usize = 0;
/// Message flag, on a call: it is made for another. [`MsgDesc::origin`] is then the handle of a call the sender has in service, and the
/// server is told that call's origin and request instead of the sender's. The label of that call goes along. It gives no right: the
/// call is still the sender's, through the sender's capability. In a reply it is `Invalid`.
pub const MSG_FOR: u32 = 1 << 2;
/// The flags a task may set on a send; the others are the kernel's or
/// reserved (here and in [`crate::reserved`]). Canary `msg-handover-known-canary`: [`MSG_HANDOVER`] is one.
pub const MSG_SEND_FLAGS: u32 = MSG_KEEP | MSG_FOR | if cfg!(feature = "msg-handover-known-canary") { MSG_HANDOVER } else { 0 };
/// Message flag (kernel-set on receive): [`MsgDesc::badge`] is meaningful
/// (the call came through ABI v2; a v1 call carries no badge).
pub const MSG_BADGED: u32 = 1 << 31;
/// Message flag (kernel-set on an accept): another call is queued for the
/// accepting server, so its next poll accept finds one.
pub const MSG_MORE: u32 = 1 << 30;
/// The word an accept names an endpoint by, [`MsgDesc::endpoint`] and `a1` of
/// the register form: its resource number in bits 0 to 31 and its generation
/// above, so an endpoint that reuses the number has another word. Compare it
/// whole. A server learns the word of a handle it serves with from
/// `SYS_CAP_INFO` (`CAP_INFO_QUERY`). 0 names no endpoint.
pub const fn endpoint_word(resource: u32, generation: u32) -> u64 {
    resource as u64 | (generation as u64) << 32
}

/// The deadline an effect is held to when the call that causes it carries one:
/// the op's own `#[deadline_ns]` (`op_deadline_ns`, 0 = none declared) or the
/// time `left_ns` of the call's deadline (`None`: the call carries none),
/// whichever is sooner. A call whose deadline has all but passed (`Some(0)`) is
/// held to 1 ns, never to "none": the effect gate reads 0 as undeclared, and an
/// effect that no longer fits must be refused, not issued unchecked.
pub const fn effect_deadline_ns(op_deadline_ns: u64, left_ns: Option<u64>) -> u64 {
    match left_ns {
        None => op_deadline_ns,
        Some(_) if cfg!(feature = "chain-deadline-canary") => op_deadline_ns,
        Some(l) => {
            let l = if l == 0 { 1 } else { l };
            if op_deadline_ns == 0 || l < op_deadline_ns { l } else { op_deadline_ns }
        }
    }
}

/// Message flag (kernel-set on the answer of a call): the call carried a
/// deadline, and the answer was given after the deadline the kernel held the
/// call to (its ceiling, `azos_syscall::ipc_deadline`). The caller decides what
/// a late answer is worth: a control loop drops the sample, a file server
/// ignores the flag. A server cannot set it: a descriptor a task sends with
/// any flag but [`MSG_KEEP`] is refused.
pub const MSG_LATE: u32 = 1 << 29;

/// Label bit: platform code the signed topology vouches for
/// (`PrincipalKind::System`).
pub const LABEL_SYSTEM: u32 = 1 << 0;
/// Label bit: an application service (`PrincipalKind::Service`).
pub const LABEL_SERVICE: u32 = 1 << 1;
/// Label bit: a human user's session (`PrincipalKind::User`).
pub const LABEL_USER: u32 = 1 << 2;
/// Label bit: an AI agent (`PrincipalKind::Agent`).
pub const LABEL_AGENT: u32 = 1 << 3;
/// Label bit: the data crossed a node boundary (RPC or network receive). A taint, not
/// a principal: no `PrincipalKind` has it, so it ranks below every principal
/// bit in [`inherited_principal`] (a child's kind never comes from it alone)
/// and [`principal_bit`] never answers it.
pub const LABEL_REMOTE: u32 = 1 << 4;
/// The bits a kernel knows. A descriptor with any other bit is refused
/// (`Invalid`). Adding a label and extending this mask is an additive minor.
pub const LABEL_KNOWN: u32 = LABEL_SYSTEM | LABEL_SERVICE | LABEL_USER | LABEL_AGENT | LABEL_REMOTE;

/// `label_wide` bits 0..=31: integrity and channel provenance, including the
/// range of the narrow label. No wide-label bit is served yet.
pub const LABEL_WIDE_INTEGRITY_MASK: u64 = 0x0000_0000_ffff_ffff;
/// `label_wide` bits 32..=63: secrecy classes. No producer or policy reader yet.
pub const LABEL_WIDE_SECRECY_MASK: u64 = 0xffff_ffff_0000_0000;

/// The label bit of a principal kind (`PrincipalKind` as a `u8`: System 0,
/// Service 1, User 2, Agent 3); 0 for a kind this ABI does not know.
pub const fn principal_bit(kind: u8) -> u32 {
    if kind < 4 { 1 << kind } else { 0 }
}

/// The principal kind (`PrincipalKind` as a `u8`) a child takes from a parent
/// whose principal bits are `bits`, when the child's own row says nothing: the
/// most restrictive kind the parent is (Agent, then User, then Service), or
/// `None` for a parent that is `System` or has no principal. A task cannot get
/// out of the provenance of its spawner by being spawned.
pub const fn inherited_principal(bits: u32) -> Option<u8> {
    if bits & LABEL_AGENT != 0 {
        Some(3)
    } else if bits & LABEL_USER != 0 {
        Some(2)
    } else if bits & LABEL_SERVICE != 0 {
        Some(1)
    } else {
        None
    }
}

/// The label of a message `sender` (its principal bit, 0 when the task has
/// none) sends carrying `label`: the union. A sender can only add to a label,
/// never take from it.
pub const fn send_label(label: u32, sender: u32) -> u32 {
    label | sender
}

/// One capability entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapDesc {
    /// The sender's opaque handle word; the receiver's sealed word on receive. A word with a bit past a handle's width names no
    /// handle: the entry is refused as a stale one.
    pub handle: u64,
    /// [`CAP_MODE_MOVE`] (the sender needs `TRANSFER` on the capability) or
    /// [`CAP_MODE_DUP`] (`TRANSFER` and `DUP`), optionally with
    /// [`CAP_MODE_SAME_RIGHTS`].
    pub mode: u8,
    /// Reserved, 0.
    pub _pad: u8,
    /// The rights the receiver gets, a nonzero subset of the sender's with
    /// only bits of `CapPerms::ALL`; 0 with [`CAP_MODE_SAME_RIGHTS`] set.
    pub rights: u16,
    /// Reserved, 0.
    pub _pad2: u32,
    /// A deadline for the receiver's copy: absolute nanoseconds on the MONO
    /// clock (the unit of `Warrant::expiry_ns`), 0 = the sender's own (none if
    /// it has none). Never later than the sender's: the kernel takes the
    /// earlier of the two, so a lent capability can only be shortened. A
    /// non-zero value at or before the kernel's clock is refused like a
    /// deadline that has passed (`Deadline`, nothing moves). A MOVE entry
    /// narrows the moved slot's own warrant; a DUP entry derives a new link
    /// whose copy lapses at this time. Receivers read 0.
    pub expiry_ns: u64,
}

/// A capability entry the kernel accepts, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapEntry {
    /// The entry's layout-checked word, before opening it with the sender's mask.
    pub handle: crate::cap::CapHandle,
    /// [`CAP_MODE_DUP`]: a copy, not a move.
    pub dup: bool,
    /// The rights asked for; `None` keeps the sender's ([`CAP_MODE_SAME_RIGHTS`]).
    pub rights: Option<CapPerms>,
    /// The entry's deadline, as written.
    pub expiry_ns: u64,
}

/// Why an entry is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapDescError {
    /// A mode, pad or rights value no entry may carry.
    Invalid,
    /// A handle word with a bit past a handle's width: it names no handle.
    Stale,
}

impl CapDesc {
    /// The entry as the kernel takes it: a mode of [`CAP_MODE_MOVE`] or
    /// [`CAP_MODE_DUP`], optionally with [`CAP_MODE_SAME_RIGHTS`] and no other
    /// bit, both pads zero, rights that [`wanted_rights`] accepts
    /// and a handle word [`handle_word`](Self::handle_word) names, checked in
    /// that order.
    ///
    /// [`wanted_rights`]: Self::wanted_rights
    pub fn decode(&self) -> Result<CapEntry, CapDescError> {
        let dup = match self.mode & !CAP_MODE_SAME_RIGHTS {
            CAP_MODE_MOVE => false,
            CAP_MODE_DUP => true,
            _ => return Err(CapDescError::Invalid),
        };
        if !self.pads_zero() {
            return Err(CapDescError::Invalid);
        }
        let rights = self.wanted_rights().ok_or(CapDescError::Invalid)?;
        let handle = crate::cap::CapHandle::from_wire(self.handle).ok_or(CapDescError::Stale)?;
        Ok(CapEntry { handle, dup, rights, expiry_ns: self.expiry_ns })
    }

    /// The entry's handle as a [`crate::cap::HandleWord`], or `None` when the
    /// word has a bit past a handle's width: it names no handle, and is never
    /// cut down to one that does.
    #[inline]
    pub const fn handle_word(&self) -> Option<crate::cap::HandleWord> {
        match crate::cap::CapHandle::from_wire(self.handle) {
            Some(h) => Some(h.to_word()),
            None => None,
        }
    }

    /// Both reserved fields are zero.
    #[inline]
    pub const fn pads_zero(&self) -> bool {
        self._pad == 0 && self._pad2 == 0
    }

    /// The rights the entry asks for: `Some(None)` keeps the sender's
    /// ([`CAP_MODE_SAME_RIGHTS`] with `rights` 0), `Some(Some(r))` narrows to
    /// `r`, and `None` refuses the entry: 0 without the bit, any value with
    /// it, or a bit outside [`CapPerms::ALL`].
    #[inline]
    pub fn wanted_rights(&self) -> Option<Option<CapPerms>> {
        let same = self.mode & CAP_MODE_SAME_RIGHTS != 0;
        match self.rights {
            0 if same => Some(None),
            r if same || r == 0 || r & !(CapPerms::ALL.bits() as u16) != 0 => None,
            r => Some(Some(CapPerms::from_bits_truncate(r as u8))),
        }
    }
}

/// The descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MsgDesc {
    /// [`MSG_VERSION`] from a writer of this ABI; a reader checks it against
    /// [`MSG_MAJOR`], [`MSG_MIN_MINOR`] and [`MSG_MIN_SIZE`].
    pub version: Header,
    /// Inline words used, `0..=` the kernel's `IPC_MSG_INLINE_WORDS`. The
    /// words past it mean nothing in any version and never travel.
    pub n_words: u8,
    /// Capability entries used, `0..=` the kernel's `IPC_MSG_MAX_CAPS`. The
    /// entries past it mean nothing in any version and never travel.
    pub n_caps: u8,
    /// In a call: the most capabilities the caller takes with the reply, up to
    /// [`MSG_CAPS_MAX`]. A reply that moves more is refused. The caller pays
    /// for the memory objects among them from the reply on. Zero in a reply.
    pub reply_caps: u8,
    /// Zero: a descriptor that sets it is refused.
    pub _pad: u8,
    /// [`MSG_KEEP`] and [`MSG_FOR`] on send; [`MSG_BADGED`], [`MSG_MORE`] and [`MSG_LATE`] on receive.
    /// A send is refused for any other bit, so a new bit is the one way a sender's
    /// input grows.
    pub flags: u32,
    /// Kernel-set on receive: the badge of the caller's endpoint capability.
    pub badge: u64,
    /// The caller's deadline, absolute nanoseconds on `clock_id`; 0 = none.
    /// A call whose deadline has passed is refused with `Deadline` before
    /// it is queued. The server receives the caller's value here.
    pub deadline: u64,
    /// The clock `deadline` is read on (`ClockId` raw value; 0 = `MONO`).
    /// Any other clock is refused as unsupported.
    pub clock_id: u32,
    /// Provenance label ([`LABEL_SYSTEM`] .. [`LABEL_REMOTE`]); bits outside
    /// [`LABEL_KNOWN`] are reserved, 0. A sender writes the label of the data
    /// it forwards (0 for data of its own); the kernel adds the sender's
    /// principal. The receiver reads the union, and so does the caller in the
    /// answer.
    pub label: u32,
    /// The number of the launch the message acts for (`DOMAIN_LABEL`): 64 opaque
    /// bits the kernel writes on an accept, compared for equality only. It says
    /// whose work this is and grants nothing. 0 is "not told": the server's row has
    /// no `sees_origin`, or the caller is the kernel. 0 on a send, or with
    /// [`MSG_FOR`] the handle of the call the message is made for.
    pub origin: u64,
    /// Wide label: integrity/channel in [`LABEL_WIDE_INTEGRITY_MASK`], secrecy
    /// in [`LABEL_WIDE_SECRECY_MASK`]. Both ranges must be zero until individual
    /// bits are named and served. Labels provide defence in depth.
    pub label_wide: u64,
    /// Kernel-set on an accept: the endpoint the call came through
    /// ([`endpoint_word`]), so a server of several endpoints knows which one a
    /// caller holds. 0 in an answer; a send that sets it is refused.
    pub endpoint: u64,
    /// Inline data.
    pub words: [u64; MSG_WORDS_MAX],
    /// Capabilities.
    pub caps: [CapDesc; MSG_CAPS_MAX],
    /// The caller's number for all that is done for one request, 0 none: the
    /// server reads it, a call made with [`MSG_FOR`] carries it on, and the answer
    /// has it. It is of its origin: two launches may use one number. In a reply 0
    /// or the call's own.
    pub request: u64,
}

const _: () = assert!(core::mem::size_of::<CapDesc>() == 24);
const _: () = assert!(core::mem::offset_of!(CapDesc, rights) == 10);
const _: () = assert!(core::mem::offset_of!(CapDesc, _pad2) == 12);
const _: () = assert!(core::mem::offset_of!(CapDesc, expiry_ns) == 16);
const _: () = assert!(core::mem::offset_of!(MsgDesc, n_words) == 8);
const _: () = assert!(core::mem::offset_of!(MsgDesc, reply_caps) == 10);
const _: () = assert!(core::mem::offset_of!(MsgDesc, badge) == 16);
const _: () = assert!(core::mem::offset_of!(MsgDesc, deadline) == 24);
const _: () = assert!(core::mem::offset_of!(MsgDesc, clock_id) == 32);
const _: () = assert!(core::mem::offset_of!(MsgDesc, label) == 36);
const _: () = assert!(core::mem::offset_of!(MsgDesc, origin) == 40);
const _: () = assert!(core::mem::offset_of!(MsgDesc, label_wide) == 48);
const _: () = assert!(core::mem::offset_of!(MsgDesc, endpoint) == 56);
const _: () = assert!(core::mem::offset_of!(MsgDesc, words) == 64);
const _: () = assert!(core::mem::offset_of!(MsgDesc, caps) == 64 + 8 * MSG_WORDS_MAX);
const _: () = assert!(core::mem::offset_of!(MsgDesc, request) == MSG_MIN_SIZE);
const _: () = assert!(core::mem::size_of::<MsgDesc>() == 328);
const _: () = assert!(core::mem::align_of::<MsgDesc>() == 8);

impl MsgDesc {
    /// The header is one this ABI reads ([`version_ok`](Self::version_ok)),
    /// the counts are within the ABI ceilings, and no reserved half-word, pad
    /// of a used capability entry, unnamed label bit or unserved tail is set.
    pub const fn well_formed(&self) -> bool {
        self.version_ok()
            && self._pad == 0
            && (self.reply_caps as usize) <= MSG_CAPS_MAX
            && (self.n_words as usize) <= MSG_WORDS_MAX
            && (self.n_caps as usize) <= MSG_CAPS_MAX
            && self.cap_pads_zero()
            && self.label & !(if cfg!(feature = "label-remote-unknown-canary") { LABEL_KNOWN & !LABEL_REMOTE } else { LABEL_KNOWN }) == 0
            && self.tail_zero()
    }

    /// The reserved fields of the used capability entries are zero.
    const fn cap_pads_zero(&self) -> bool {
        let n = if (self.n_caps as usize) < MSG_CAPS_MAX { self.n_caps as usize } else { MSG_CAPS_MAX };
        let mut i = 0;
        while i < n {
            if !self.caps[i].pads_zero() {
                return false;
            }
            i += 1;
        }
        true
    }

    /// The two words past the label are zero: [`origin`](Self::origin), and
    /// both ranges of [`label_wide`](Self::label_wide), which are unserved. Canary
    /// `msg-tail-ignored-canary`: any value passes.
    #[inline(always)]
    pub const fn tail_zero(&self) -> bool {
        self.origin == 0 && self.wide_zero() || cfg!(feature = "msg-tail-ignored-canary")
    }

    const fn wide_zero(&self) -> bool {
        self.label_wide & LABEL_WIDE_INTEGRITY_MASK == 0 && self.label_wide & LABEL_WIDE_SECRECY_MASK == 0
    }

    /// [`tail_zero`](Self::tail_zero) for a send: `origin` names a call with [`MSG_FOR`] and is zero without it.
    #[inline(always)]
    pub const fn sent_tail(&self) -> bool {
        if self.flags & MSG_FOR == 0 { self.tail_zero() } else { self.origin != 0 && self.wide_zero() }
    }

    /// The bytes the kernel reads of a descriptor whose header is `declared`:
    /// what the header declares, never more than its own struct, so a
    /// shorter one is not read past its end ([`unknown_len`](Self::unknown_len)
    /// is what a longer one has left). Canary `msg-read-whole-canary`:
    /// the whole struct.
    #[inline(always)]
    pub const fn read_len(declared: Header) -> usize {
        let own = core::mem::size_of::<MsgDesc>();
        if (declared.size as usize) < own && !cfg!(feature = "msg-read-whole-canary") {
            declared.size as usize
        } else {
            own
        }
    }

    /// The bytes a descriptor whose header is `declared` has past this ABI's
    /// struct: the fields of a later minor. The kernel takes them only when
    /// they are all zero, so a call never runs without a field its writer set.
    /// `None`: more than [`MSG_MAX_SIZE`] declared.
    #[inline(always)]
    pub const fn unknown_len(declared: Header) -> Option<usize> {
        let size = declared.size as usize;
        if size > MSG_MAX_SIZE {
            return None;
        }
        Some(size.saturating_sub(core::mem::size_of::<MsgDesc>()))
    }

    /// The descriptor `body`, read after `head` (the header read first and
    /// validated), carries `head` as its header whatever the second read saw:
    /// the version the rest of the kernel judges is the one that was read once.
    #[inline(always)]
    pub const fn with_header(mut body: MsgDesc, head: Header) -> MsgDesc {
        if !cfg!(feature = "msg-header-reread-canary") {
            body.version = head;
        }
        body
    }

    /// The bytes the kernel writes back into a descriptor whose header is
    /// `declared`: its own struct, never past the size the caller declared.
    #[inline(always)]
    pub const fn write_back_len(declared: Header) -> usize {
        let own = core::mem::size_of::<MsgDesc>();
        if (declared.size as usize) < own && !cfg!(feature = "msg-write-back-whole-canary") {
            declared.size as usize
        } else {
            own
        }
    }

    /// The header names this major, a minor this ABI takes, at least the bytes
    /// of [`MSG_MIN_SIZE`] and at most [`MSG_MAX_SIZE`]. A later minor's fields: [`unknown_len`](Self::unknown_len).
    #[inline(always)]
    pub const fn version_ok(&self) -> bool {
        check(self.version, MSG_MAJOR, MSG_MIN_MINOR, MSG_MIN_SIZE).is_ok() && self.version.size as usize <= MSG_MAX_SIZE
    }
}
