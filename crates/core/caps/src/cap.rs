// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Typed capability wrapper.
//!
//! `Cap<T>` is a `#[repr(transparent)]` newtype over the wire-format
//! `CapHandle` from [`azos_abi::cap`]. The type parameter `T` is a
//! marker carrying the kind at compile time — so `Cap<Port>` and
//! `Cap<Socket>` are distinct types that the type system refuses to
//! interchange.
//!
//! ## Why typed?
//!
//! Today (W1) the kernel still accepts integer handles end-to-end — see
//! [`super::handle`]. From W3 onwards new syscalls take `Cap<T>` directly:
//!
//! ```ignore
//! // The old, kind-erased shape:
//! pub fn sys_file_write(handle: u32, data_ptr: *const u8, len: usize) -> i64;
//!
//! // The new, kind-typed shape:
//! pub fn sys_file_write(cap: Cap<Port>, data_ptr: *const u8, len: usize) -> Result<usize, Status>;
//! ```
//!
//! A `Cap<Port>` cannot be passed where `Cap<Socket>` is expected;
//! that's a compile error, not a runtime check.
//!
//! ## Forgery resistance
//!
//! On **dereference** (`cap_table::get(&cap)`) the kernel verifies:
//!
//! 1. The slot index is in range.
//! 2. The slot is occupied (`generation > 0`).
//! 3. The handle's generation matches the slot's generation.
//! 4. The handle's kind tag matches `T::TYPE`.
//! 5. The slot's permission bits hold what the use needs.
//!
//! Any failure returns [`Status::CapStale`], [`Status::CapKind`], or
//! [`Status::CapPerms`].
//!
//! ## Generation rollover
//!
//! The slot generation is 16 bits, the handle's and the slot word's. A slot
//! freed at [`CapHandle::MAX_GENERATION`] is parked: no grant takes it until a
//! sweep ([`cap_store::sweep`](crate::cap_store::sweep)) has confirmed that no
//! warrant names one of its generations, then [`CapTable::unpark`] restarts it.
//! So a reference between domains never revives, and a stale handle, which
//! only the domain owning the table can present, is refused for 65,534 grants
//! of its slot and can name that slot's occupant at the 65,535th. Generation
//! `0` means a slot never granted in this cycle and is never issued.
//!
//! ## Object generation
//!
//! The slot generation answers "is this still the capability that was
//! granted". Whether the object it names is still the object it was granted
//! on is answered, for the kinds [`objref::is_packed_kind`] names, by the
//! object generation packed into [`CapSlot::resource`]; see [`objref`].

use azos_abi::cap::caveat::{CAVEATS_PER_DERIVE_MAX, COUNT_BITS, KIND_BITS};
use azos_abi::cap::registry::op_class as class_registry;
use azos_abi::invoke::{is_per_kind_class, op_class, op_kind, CLASS_ESCAPE};
use core::marker::PhantomData;

pub use azos_abi::cap::{slot_word, targets, ty, CapHandle, CapKind, CapPerms, CapTarget, CapType, CAP_NULL};
use wcet_macro::wcet;

#[path = "degrade.rs"]
mod degrade;
#[cfg(not(target_os = "none"))]
pub use degrade::__clear_degrade_edge_hook_for_tests;
pub use degrade::{
    degrade_level, degrade_level_set, degraded_active, degraded_set, set_degrade_edge_hook, DegradeEdgeHook,
    DEGRADE_LEVEL_CAUTIOUS, DEGRADE_LEVEL_CONTAINED, DEGRADE_LEVEL_FULL, DEGRADE_LEVEL_MAX, DEGRADE_LEVEL_SLOW,
};

// ──────────────────────────────────────────────────────────────────────────
// Cap<T> — typed handle
// ──────────────────────────────────────────────────────────────────────────

/// A typed capability handle, the kernel's form: `Copy`, a key into a
/// table, never closed by a drop. Ring 3's is `azos_abi::cap::Cap`; both are
/// `#[repr(transparent)]` over [`CapHandle`] and take the same [`targets`].
#[repr(transparent)]
pub struct Cap<T: CapTarget> {
    raw: CapHandle,
    _phantom: PhantomData<fn() -> T>,
}

// Manual `Clone` / `Copy` so we can stay generic over `T` without
// requiring `T: Clone`.
impl<T: CapTarget> Clone for Cap<T> {
    #[inline]
    fn clone(&self) -> Self {
        *self
    }
}
impl<T: CapTarget> Copy for Cap<T> {}

impl<T: CapTarget> PartialEq for Cap<T> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}
impl<T: CapTarget> Eq for Cap<T> {}

impl<T: CapTarget> Cap<T> {
    /// The null typed cap.
    pub const NULL: Self = Self {
        raw: CAP_NULL,
        _phantom: PhantomData,
    };

    /// Construct from a wire-format `CapHandle`. Does **not** verify the
    /// kind matches `T`; that check happens on dereference via
    /// `cap_table::get`.
    #[inline]
    pub const fn from_raw(raw: CapHandle) -> Self {
        Self { raw, _phantom: PhantomData }
    }

    /// Get the underlying wire-format handle.
    #[inline]
    pub const fn raw(self) -> CapHandle {
        self.raw
    }

    /// Returns `true` iff this is the null cap.
    #[inline]
    pub const fn is_null(self) -> bool {
        self.raw.is_null()
    }
}

impl<T: CapTarget> core::fmt::Debug for Cap<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Cap<{}>({:?})", core::any::type_name::<T>(), self.raw)
    }
}

// ──────────────────────────────────────────────────────────────────────────
// Trace minter
// ──────────────────────────────────────────────────────────────────────────
//
// One authority per irreversible effect. Each of
// these is the one-function-over-`cap_store::grant` shape every typed kind uses
// (compare `motor_cap::motor_grant_cap`). Single-resource, not pair-wide: there is
// one tracer, one time warrant and one AI-inference-session slot to name, so
// each mints and checks at `resource = 0`.

/// Mint a `Cap<Console>` for `tid` (D6), `READ|WRITE`. Resource `0`: one
/// console per kernel.
pub fn console_grant_cap(tid: u32) -> Option<Cap<targets::Console>> {
    crate::cap_store::grant::<targets::Console>(tid, CapPerms::RW, 0)
}

/// Mint a `Cap<Trace>` for `tid`. `resource` is always `0`: one
/// tracer per kernel.
pub fn trace_grant_cap(tid: u32, perms: CapPerms) -> Option<Cap<targets::Trace>> {
    crate::cap_store::grant::<targets::Trace>(tid, perms, 0)
}

// ──────────────────────────────────────────────────────────────────────────
// Per-task cap table — kernel-internal
// ──────────────────────────────────────────────────────────────────────────

/// Maximum cap-table slots per task. The signed topology (`SCHED.TOML`) sets this
/// per partition; the build-time constant is the *upper bound*.
///
/// **Imported, not restated.** This was `= 256`, hardcoded,
/// while `config/limits/Kconfig.limits` declared the same name with per-profile values
/// (32 embedded / 256 edge / 512 fleet) and generated it into
/// `azos_limits`. So building any profile other than edge left the cap
/// table the wrong size — the point of Kconfig-driven limits, silently defeated — and,
/// worse, the assert below could never fire on it: it compared against this
/// local copy rather than the configured value. `crates/core/topology/src/types.rs`
/// was already importing its neighbours `MAX_TASKS`/`MAX_CAPS_TOTAL` this way.
pub use azos_limits::MAX_CAPS_PER_TASK;

/// The slot field in a packed [`CapHandle`] must be able to address every one
/// of those slots.
///
/// `crates/core/abi` is dependency-free, so the configured size is held to the
/// handle's slot field here: past it two capabilities would share a handle.
const _: () = assert!(
    (1usize << azos_abi::cap::CapHandle::SLOT_BITS) >= MAX_CAPS_PER_TASK,
    "MAX_CAPS_PER_TASK outgrew the slot field of CapHandle"
);

/// Whether a slot index of a table of `per_task` slots, in a handle whose slot field has `slot_bits`, fits the
/// `kept` bits available to a warrant reference.
const fn slot_fits_kept(slot_bits: u32, kept: u32, per_task: usize) -> bool {
    slot_bits <= kept && per_task < 1usize << kept
}

// A receipt and a parent link must name the same slot as the handle.
const _: () = assert!(
    azos_decision::WARRANT_SLOT_BITS == u16::BITS
        && slot_fits_kept(azos_abi::cap::CapHandle::SLOT_BITS, azos_decision::WARRANT_SLOT_BITS, MAX_CAPS_PER_TASK),
    "slot field exceeds the warrant reference"
);

/// Slot index `i` as the 16 bits a warrant reference keeps; exact by the assertion above.
#[inline(always)]
fn slot_u16(i: usize) -> u16 {
    u16::try_from(i).expect("slot index fits")
}

/// One slot in a per-task cap table.
///
/// **Occupancy** is tracked by `kind`: `CapType::NULL` means the slot
/// is free for reuse. **Generation** is a monotonic per-slot counter
/// that survives revoke; it is *only* reset when the slot has never
/// been granted. This separation is what makes a stale cap impossible
/// to confuse with a freshly granted cap on the same slot.
#[derive(Clone, Copy)]
pub struct CapSlot {
    /// Kind of the resource this slot points to. `CapType::NULL` ⇒ slot
    /// is empty.
    pub ty: CapType,
    /// Permissions granted on this slot.
    pub perms: CapPerms,
    /// Monotonic generation counter, always non-zero on a granted slot.
    /// Survives revoke so that a re-grant gets a fresh generation and the
    /// previous holder's `Cap` is detectably stale.
    ///
    /// Restarts only through [`CapTable::unpark`]: see the module doc.
    pub generation: u16,
    /// Resource-specific value; the resource subsystem owns interpreting it.
    /// For the kinds [`objref::is_packed_kind`] names (Port, Shm,
    /// IoRing, Endpoint, Domain, Socket) it is a packed `(pool index, object generation)`. For every
    /// other kind it is the bare id (motor, pin, sensor type, ...).
    pub resource: u32,
}

impl CapSlot {
    /// Construct a fresh, never-granted slot.
    pub const EMPTY: Self = Self {
        ty: CapType::NULL,
        perms: CapPerms::NONE,
        generation: 0,
        resource: 0,
    };

    /// Returns `true` iff the slot currently holds a granted cap.
    #[inline]
    pub const fn is_occupied(&self) -> bool {
        self.ty.raw() != CapType::NULL.raw()
    }
}

/// One slot as stored: a [`CapSlot`] packed into one 64-bit word, so a
/// lock-free reader (`cap_store`'s QSBR reads, Kconfig RCU_QSBR) sees a
/// slot whole or not at all, never the old kind with the new resource.
/// Bits 0..8 kind, 8..16 permissions, 16..32 generation, 32..64 resource.
/// Writers still serialise on the table's lock; every access is one atomic
/// load or store, a plain one on every ISA.
struct CapSlotCell(core::sync::atomic::AtomicU64);

impl CapSlotCell {
    /// The encoding of [`CapSlot::EMPTY`] is 0 (kind Null is 0): the tables
    /// start in `.bss` and a wipe stores 0.
    const EMPTY: Self = CapSlotCell(core::sync::atomic::AtomicU64::new(0));

    #[inline(always)]
    const fn encode(s: CapSlot) -> u64 {
        slot_word::encode(s.ty, s.perms, s.generation, s.resource)
    }

    /// The slot as stored: its permissions are the ones it was granted with,
    /// before the weak mask. A [`CapSlot`] is for bookkeeping (naming the
    /// handle, telling a holder what was revoked, which end of a pipe a drop
    /// releases); what a use is allowed is [`w_perms`](Self::w_perms).
    #[inline(always)]
    fn decode(w: u64) -> CapSlot {
        CapSlot {
            ty: slot_word::ty(w),
            perms: slot_word::perms_raw(w),
            generation: slot_word::generation(w),
            resource: slot_word::resource(w),
        }
    }

    #[inline(always)]
    fn word(&self) -> u64 {
        self.0.load(core::sync::atomic::Ordering::Relaxed)
    }

    // The fields of a word, without decoding the kind (a scan's hot loop).
    #[inline(always)]
    const fn w_occupied(w: u64) -> bool {
        slot_word::occupied(w)
    }
    // REQ-003
    #[inline(always)]
    const fn w_ty_is(w: u64, k: CapType) -> bool {
        slot_word::ty_is(w, k)
    }
    // REQ-004
    #[inline(always)]
    const fn w_perms(w: u64) -> CapPerms {
        slot_word::perms(w)
    }
    #[inline(always)]
    const fn w_generation(w: u64) -> u16 {
        slot_word::generation(w)
    }
    #[inline(always)]
    const fn w_resource(w: u64) -> u32 {
        slot_word::resource(w)
    }

    #[inline(always)]
    fn load(&self) -> CapSlot {
        Self::decode(self.word())
    }

    /// A reserved word ([`CapTable::reserve_at`]): free at the top generation,
    /// so no grant takes it, with the reserved generation and this mark in its
    /// resource. A parked slot's resource is 0.
    const RESERVED_MARK: u32 = 1 << 16;

    const fn reserved(gen: u16) -> u64 {
        Self::encode(CapSlot { generation: CapHandle::MAX_GENERATION, resource: Self::RESERVED_MARK | gen as u32, ..CapSlot::EMPTY })
    }

    #[inline(always)]
    const fn w_reserved(w: u64) -> bool {
        !Self::w_occupied(w) && Self::w_generation(w) == CapHandle::MAX_GENERATION && Self::w_resource(w) & Self::RESERVED_MARK != 0
    }

    /// A test seeds a slot with it; the kernel's stores go through
    /// `grant_warranted`, which publishes the warrant first.
    #[cfg(test)]
    fn store(&self, s: CapSlot) {
        self.0.store(Self::encode(s), core::sync::atomic::Ordering::Relaxed);
    }

    /// Free the slot, keeping its generation (bumped on the next grant).
    #[inline(always)]
    fn clear(&self) {
        let w = self.word();
        self.0.store(slot_word::cleared(w), core::sync::atomic::Ordering::Relaxed);
    }
}

const _: () = assert!(CapSlotCell::encode(CapSlot::EMPTY) == 0, "an empty slot must encode as 0");

impl CapSlotCell {
    /// Hot-word bit 14, above the six permission bits: the slot's warrant
    /// carries a deadline or a caveat ([`Caveats`]). A reader that loads only
    /// this word sees the flag and goes to the warrant for the condition; the
    /// word a lock-free resolve cache compares ([`CapTable::word_grants`])
    /// never grants while it is set, so an expiring or caveated capability
    /// (whose answer depends on the clock, a count or the op) is never
    /// answered from a cache. Cleared with the slot (`clear` keeps only the
    /// generation).
    const EXPIRES: u64 = slot_word::EXPIRES;

    #[inline(always)]
    const fn w_expires(w: u64) -> bool {
        slot_word::expires(w)
    }

    /// Hot-word bit 15: the slot's warrant is weak ([`Warrant::WEAK`]);
    /// [`w_perms`](Self::w_perms) then reads `READ` and `MAP` alone. Set where the hot
    /// word is published ([`hot_flags`]), cleared with the slot.
    const WEAK: u64 = slot_word::WEAK;

    #[inline(always)]
    const fn w_weak(w: u64) -> bool {
        slot_word::weak(w)
    }

    /// The permissions as stored, before the weak mask.
    #[inline(always)]
    const fn w_perms_raw(w: u64) -> CapPerms {
        slot_word::perms_raw(w)
    }
}

// ── The second word of a slot (owner Q9) ───────────────────────
//
// A slot is 128 bits, CHERI-representable: the hot word above (kind 8 |
// permissions 8 | generation 16 | resource 32, unchanged) and this extension
// word. The hot word is the only one a v1 path reads; the extension word is
// read only by the paths that need what it holds (the badge on a v2 call),
// so the v1 fast call loads exactly what it loaded before.
//
//   ext bits  0..32  badge: the per-client identity a server sees on a call
//                     through this capability (0: unbadged)
//   ext bits 32..48  device generation (`azos_common::devgen`): the generation of
//                    the device the badge names when the kernel granted it; 0 for
//                    a capability to no device that has one
//   ext bits 48..56  rights width: `CapExt::STICKY`, `CapExt::FILES`; the rest are reserved (0).
//                    A mint with a bit outside `CapExt::KNOWN` is refused.
//   ext bits 56..64  unused (0)
//
// The parent link and the expiry are the slot's WARRANT (`Warrant`), a third
// record beside these two words: a parent is a slot of any domain, which 16
// bits of a table-local index could not name.
//
// The rights byte of the hot word has no spare bit: "rights width" is the
// byte here, read together with it once a right needs it.
//
// Kconfig CAP_SLOT_EXT: off, the extension array has no element, every slot
// reads as `CapExt::NONE` and minting a badged capability is refused.

/// Kconfig `CAP_SLOT_EXT`: slots carry the extension word.
pub const SLOT_EXT: bool = azos_limits::CAP_SLOT_EXT;

/// Canary: [`CapTable::install_at`], the fork copy, leaves
/// the slot's extension word as the table's previous owner left it, so a
/// fork child can read a stranger's badge.
static CANARY_INSTALL_KEEPS_EXT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm (`true`) or disarm the `install_at` extension-word canary.
pub fn canary_install_keeps_ext(on: bool) {
    CANARY_INSTALL_KEEPS_EXT.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// The extension word of a slot, decoded (see the layout above).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CapExt {
    /// Per-client identity a server sees on a call through the capability.
    pub badge: u32,
    /// The generation of the device the badge names (`azos_common::devgen`)
    /// when the capability was granted: a call through it is refused once the
    /// device's generation has moved on. 0: none.
    pub gen: u16,
    /// Bit [`CapExt::STICKY`]: the badge is the kernel's and every copy keeps
    /// it. Bit [`CapExt::FILES`]: the server takes open files. The other bits are
    /// reserved (eight more permission bits).
    pub rights_hi: u8,
}

impl CapExt {
    /// No badge, nothing reserved in use.
    pub const NONE: Self = CapExt { badge: 0, gen: 0, rights_hi: 0 };
    /// `rights_hi` bit: the badge is sticky. A holder with `DUP` may derive a
    /// copy of the badged capability, and the copy's badge is the one it asks
    /// for with the source's bits added, sticky too: no copy is less marked
    /// than the kernel's grant (`endpoint.decisions`' export-only right,
    /// `azos_devif::decisions`).
    pub const STICKY: u8 = 1;
    /// `rights_hi` bit: the server of the endpoint takes open files from a caller that holds the capability
    /// ([`cap_store::endpoint_takes_files`](crate::cap_store::endpoint_takes_files)). Stamped by the server when it
    /// mints the copy ([`Stamp`]) or by a topology grant (`files = true`), never by a holder's own derive; every copy
    /// of the capability keeps it, as it keeps a sticky badge.
    pub const FILES: u8 = 2;

    /// Whether the capability's server takes open files.
    #[inline(always)]
    pub const fn takes_files(self) -> bool {
        self.rights_hi & Self::FILES != 0
    }
    /// The `rights_hi` bits with a meaning. A bit outside is never held, so one
    /// that gains a meaning later is set on no capability minted before it.
    pub const KNOWN: u8 = Self::STICKY | Self::FILES;

    /// The word as stored.
    #[inline(always)]
    pub const fn encode(self) -> u64 {
        (self.badge as u64) | ((self.gen as u64) << 32) | ((self.rights_hi as u64) << 48)
    }

    /// The word decoded.
    #[inline(always)]
    pub const fn decode(w: u64) -> Self {
        CapExt { badge: w as u32, gen: (w >> 32) as u16, rights_hi: (w >> 48) as u8 }
    }
}

const _: () = assert!(CapExt::NONE.encode() == 0, "a fresh extension word must encode as 0");
const _: () = assert!(CapExt { badge: u32::MAX, gen: u16::MAX, rights_hi: u8::MAX }.encode() >> 56 == 0, "bits 56..64 are unused");
/// Two words: the slot fits the 128 bits of a CHERI capability (Q9).
const _: () = assert!(
    core::mem::size_of::<CapSlotCell>() + core::mem::size_of::<u64>() == 16,
    "a capability slot is 128 bits"
);

// ── The warrant of a slot ────────────────────────────
//
// Every capability slot records where it came from: its PARENT, the slot of
// any domain it was derived from (a dup transfer, a badged mint), by domain
// key, slot and generation; its DEPTH below the root it descends from; an
// optional EXPIRY (a monotonic deadline). A slot minted from nothing (a boot
// grant, a kernel object's capability, a fork copy) is a root: parent 0.
//
// The parent is a reference, not a pointer, and it is checked, not trusted:
// a parent is alive iff its domain still owns its table and the slot still
// holds the generation the reference names. A slot's generation restarts only
// after a sweep has cleared every reference to it ([`CapTable::unpark`]), and a
// domain key's does not repeat within 65,535 reuses (`azos_sched::domain`), so
// a reference to a revoked, wiped or reused slot is dead for good, and a
// descendant of a REVOKED one is revoked by the sweep (`cap_store`); a slot
// that was DELETED (closed, or wiped by an exit) keeps its descendants, hung
// under its own parent (below, "Delete is not revoke").
//
// Rights only narrow down a chain ([`derive_warrant`]); so does an expiry
// (the earlier of the parent's and the one asked); a quota is a CAVEAT
// ([`caveat::QUOTA`]) and only ever adds one, so a copy is never given more.
//
// A use does not wait for the sweep: while a revocation is in flight
// (`revocation_in_flight`) a resolve walks the chain of the slot it trusts and
// refuses it, `Revoked`, when an ancestor is gone (`CapTable::chain_alive`).
//
// Three words a slot, in a parallel array of the table (the 128-bit slot
// itself is full):
//   parent  domain key 32 | slot 16 | generation 16   (0: a root)
//   expiry  nanoseconds on the monotonic clock (0: never)
//   meta    caveat block 48..56 | depth 56..60 |
//           "may have children" 61 | weak 62 | stamped 63
//
// CAVEATS (macaroon-style attenuation, `Caveats`): up to [`CAVEATS_MAX`]
// conditions `{kind, arg}` ride the warrant. A derive or a move COPIES the
// source's list and may only APPEND to it, so a copy is never more than its
// source; every caveat must hold for a use (a second expiry is a minimum, a
// second op mask an intersection). The words live in a small per-table pool of
// blocks, not in a fourth array of the slot table (a block is 80 B and a slot
// that carries no caveat owns none): the warrant's meta word names its block.
// A slot whose warrant carries a deadline OR a caveat has the hot word's
// gate flag ([`CapSlotCell::EXPIRES`]) set, the same single test a deadline
// has always cost, and answers from the full resolve only.
//
// WEAK (`Warrant::flags`): a weak warrant, and every
// warrant derived from it, resolves with its rights masked to READ. A derive
// and a move carry the bit; nothing in a [`DeriveSpec`] can clear it, so a
// weak chain is read-only for good. The hot word mirrors it (bit 13) so the
// mask is one flag test in the word `get` already loaded. A task admitted
// from a topology row with `shadow = true` has a table marked weak
// ([`CapTable::mark_weak`]): every slot granted into it is weak, and each use
// the mask refuses is recorded as `Rule::ShadowRefusal`.
//
// "May have children" is a hint set when a slot is derived from and cleared
// with the slot: it tells a clear that a sweep is worth running, nothing
// more. Every word is written under the table lock, before the hot word that
// publishes the grant.

/// Kconfig `WARRANT_DEPTH_MAX`: the longest derivation chain below a root.
pub const WARRANT_DEPTH_MAX: usize = azos_limits::WARRANT_DEPTH_MAX as usize;
const _: () = assert!(WARRANT_DEPTH_MAX >= 1 && WARRANT_DEPTH_MAX <= 15, "the depth is 4 bits of the meta word");

/// Caveat kinds: the numbers are `azos_abi::cap::caveat`'s, the one table. A kind not listed in
/// [`known`](caveat::known) is refused wherever a warrant is built or stored. `EXPIRY`, `QUOTA` and
/// `OP_MASK` are evaluated by the resolve, and so is `RECEIPT` (against the recorder's receipt index,
/// [`set_receipt_probe`]), `DECLASSIFY` (spent by [`CapTable::take_declassify`]) and `WINDOW` (against
/// the reservation it stands on, [`set_window_probe`]); `NODE` and
/// `CONFIRM` are carried and derived faithfully but resolve nothing until an evaluator exists (fail
/// closed). A `QUOTA` counts in the unit [`quota`] describes: every use that passes the other caveats
/// takes one, atomically, at the gate, and at 0 the use is `Revoked` with a `Rule::CapQuota` record; a
/// stop (a `Safe` effect) and an `#[idempotent]` op take none, and a copy starts with what its source
/// has left. An `OP_MASK` is discharged only by [`CapTable::get_op`] (a resolve that names no op
/// refuses it), and on a kernel-hosted endpoint its bits are the IDL ops of the interface. A
/// `DECLASSIFY` is spent once, never copied ([`derive_warrant`]) and never added by a derive
/// ([`narrow_warrant`]).
pub mod caveat {
    pub use azos_abi::cap::caveat::{
        known, CEILING, CONFIRM, DECLASSIFY, EXPIRY, METHOD_MASK, NET, NODE, OP_MASK, PLAN, QUOTA, RANGE, RECEIPT, WINDOW,
    };

    /// Does the resolve evaluate `kind` (the others are reserved)?
    #[inline]
    pub const fn evaluated(kind: u8) -> bool {
        matches!(kind, EXPIRY | QUOTA | OP_MASK | RECEIPT | DECLASSIFY | WINDOW) || (cfg!(feature = "confirm-evaluated-canary") && kind == CONFIRM)
    }

    /// The argument of a [`RECEIPT`] caveat: `device` bits 0..16, receipt
    /// `kind` 16..24, `max_age_ms` 24..56 (about 49 days); bits 56..64 are 0.
    /// The device and the kind are the recorder's own coordinates
    /// (`azos_actuation::logger::receipt_ages`): a device is
    /// `effect kind << 8 | subject`, a receipt kind the effect's class.
    pub mod receipt {
        /// The longest age a caveat names, in milliseconds.
        pub const MAX_AGE_MS: u64 = u32::MAX as u64;

        /// The argument for `device`, `kind` and `max_age_ms`.
        pub const fn arg(device: u16, kind: u8, max_age_ms: u32) -> u64 {
            device as u64 | (kind as u64) << 16 | (max_age_ms as u64) << 24
        }

        /// The device an argument names.
        pub const fn device(arg: u64) -> u16 {
            arg as u16
        }

        /// The receipt kind an argument names.
        pub const fn kind(arg: u64) -> u8 {
            (arg >> 16) as u8
        }

        /// The longest age (ms) an argument allows.
        pub const fn max_age_ms(arg: u64) -> u64 {
            (arg >> 24) & MAX_AGE_MS
        }

        /// Is `arg` well formed (the high byte is 0)?
        pub const fn well_formed(arg: u64) -> bool {
            arg >> 56 == 0
        }

        /// Why a use was refused (the cause in the first number of its
        /// `Rule::ReceiptCaveat` record, see [`record_word`]): the device has
        /// left no receipt of the kind,
        pub const MISSING: u8 = azos_decision::receipt::MISSING;
        /// the newest is older than the caveat allows,
        pub const OLD: u8 = azos_decision::receipt::OLD;
        /// or a later receipt of the contrary kind contradicts it.
        pub const CONTRADICTED: u8 = azos_decision::receipt::CONTRADICTED;

        /// The first number of a refusal's record, laid out and decoded by
        /// `azos_decision::receipt` (the printers read it: `why` names the
        /// device, the receipt kind and the cause). The second is the age (ms)
        /// of the newest receipt of the kind (0 when there is none), the third
        /// the limit (ms).
        pub const fn record_word(arg: u64, cause: u8) -> u64 {
            const _: () = assert!(super::RECEIPT == azos_decision::receipt::CAVEAT);
            azos_decision::receipt::word(device(arg), kind(arg), cause)
        }
    }
}

/// The most caveats a warrant carries.
pub use azos_abi::cap::caveat::CAVEATS_MAX;

const _: () = assert!(CAVEATS_MAX <= u8::BITS as usize, "one quota charge bit per caveat");

/// One condition on the use of a capability: a [`caveat`] kind and its argument.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caveat {
    pub kind: u8,
    pub arg: u64,
}

impl Caveat {
    /// An unused entry of a list.
    const NONE: Self = Caveat { kind: 0, arg: 0 };

    pub const fn new(kind: u8, arg: u64) -> Self {
        Caveat { kind, arg }
    }
}

/// A warrant's caveats: an append-only list of at most [`CAVEATS_MAX`]. Every
/// entry must hold for a use. The only way to make a list longer than another
/// is [`with`](Self::with) / [`append`](Self::append), and nothing removes or
/// replaces an entry, so a list derived from another keeps all of it. Unused
/// entries are always zero (the list compares and stores as a value).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Caveats {
    n: u8,
    list: [Caveat; CAVEATS_MAX],
}

impl Caveats {
    /// No caveat.
    pub const NONE: Self = Caveats { n: 0, list: [Caveat::NONE; CAVEATS_MAX] };

    #[inline(always)]
    pub const fn len(&self) -> usize {
        self.n as usize
    }

    #[inline(always)]
    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The caveats in the order they were added.
    #[inline]
    pub fn as_slice(&self) -> &[Caveat] {
        &self.list[..self.n as usize]
    }

    pub(crate) fn op_mask(&self) -> Option<u64> {
        self.as_slice().iter().filter(|c| c.kind == caveat::OP_MASK).map(|c| c.arg).reduce(|a, b| a & b)
    }

    /// The list with `c` added. A kind this kernel does not know is
    /// `MissingPerms` (a request for a condition it cannot honour is refused,
    /// not ignored); a full list is `NoSpace`.
    pub fn with(mut self, c: Caveat) -> Result<Self, CapError> {
        if !caveat::known(c.kind) {
            return Err(CapError::MissingPerms);
        }
        if self.len() >= CAVEATS_MAX {
            return Err(CapError::NoSpace);
        }
        self.list[self.len()] = c;
        self.n += 1;
        Ok(self)
    }

    /// This list followed by `more`.
    pub fn append(self, more: &Caveats) -> Result<Self, CapError> {
        more.as_slice().iter().try_fold(self, |acc, c| acc.with(*c))
    }
}

/// The warrant of one slot, decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Warrant {
    /// `domain_key << 32 | slot << 16 | generation` of the slot this one was
    /// derived from; 0 for a root.
    pub parent: u64,
    /// Links between this slot and its root.
    pub depth: u8,
    /// Monotonic deadline in nanoseconds; 0 never.
    pub expiry_ns: u64,
    /// `Warrant::WEAK` and room for more; inherited by every derive.
    pub flags: u8,
    /// Conditions on a use; copied by every derive, which may only add.
    pub caveats: Caveats,
}

impl Warrant {
    /// Would `added` name a per-kind class (10..=15) for a capability that has no mask,
    /// and so holds none of them? With a mask, a second one only intersects.
    pub(crate) fn opens_class(&self, added: &Caveats, serves: bool) -> bool {
        use azos_abi::invoke::{CLASSES, CLASS_PER_KIND, CLASS_SERVE};
        let mut opt_in = (1u64 << CLASSES) - (1u64 << CLASS_PER_KIND);
        if serves && self.parent == 0 {
            opt_in &= !(1u64 << CLASS_SERVE);
        }
        self.caveats.op_mask().is_none() && added.op_mask().is_some_and(|mask| mask & opt_in != 0)
    }

    /// A root: no parent, no deadline, no caveat, strong.
    pub const ROOT: Self =
        Warrant { parent: 0, depth: 0, expiry_ns: 0, flags: 0, caveats: Caveats::NONE };
    /// The slot and everything derived from it resolves read-only.
    pub const WEAK: u8 = 1;
    /// The slot's badge was stamped by the kernel when the topology was
    /// seeded (`cap_store::grant_badged`, `grant_op_masked`), and every copy
    /// derived or moved from it keeps the mark: its server may read the row's
    /// authority into the badge, so it is never handed to a child
    /// (`SYS_SPAWN_EX`). A badge a server mints comes from an unbadged source
    /// and never carries it.
    pub const STAMPED: u8 = 2;

    /// A root that is weak.
    pub const WEAK_ROOT: Self = Warrant { flags: Self::WEAK, ..Self::ROOT };

    /// Is the warrant weak?
    #[inline(always)]
    pub const fn is_weak(&self) -> bool {
        self.flags & Self::WEAK != 0
    }
}

const META_DEPTH_SHIFT: u32 = 56;
/// The meta word's caveat block: 0 none, else the block's index + 1.
const META_BLOCK_SHIFT: u32 = 48;
const META_KIDS: u64 = 1 << 61;
/// Shared-mapping leases hang under this slot: a revoke owes the sweep, a delete re-parents them itself.
const META_LEASE: u64 = 1 << 60;
const META_WEAK: u64 = 1 << 62;
const META_STAMPED: u64 = 1 << 63;

/// Canary (weak caps): the hot word is published without its weak bit, so a
/// weak slot resolves with the rights it was granted. Read only where a weak
/// warrant is published, never on a resolve.
static CANARY_WEAK_DROPS_MASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm (`true`) or disarm the weak-mask canary.
pub fn canary_weak_drops_mask(on: bool) {
    CANARY_WEAK_DROPS_MASK.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// The flag bits of the hot word a slot with warrant `w` is published with.
#[inline(always)]
fn hot_flags(w: &Warrant) -> u64 {
    let expires = if w.expiry_ns != 0 || !w.caveats.is_empty() { CapSlotCell::EXPIRES } else { 0 };
    let weak = w.is_weak() && !CANARY_WEAK_DROPS_MASK.load(core::sync::atomic::Ordering::Relaxed);
    expires | if weak { CapSlotCell::WEAK } else { 0 }
}

/// One slot's warrant as stored (three atomic words; its caveats, if any, in a
/// [`CaveatBlock`] of the table).
struct WarrantCell {
    parent: core::sync::atomic::AtomicU64,
    expiry: core::sync::atomic::AtomicU64,
    meta: core::sync::atomic::AtomicU64,
}

impl WarrantCell {
    const EMPTY: Self = WarrantCell {
        parent: core::sync::atomic::AtomicU64::new(0),
        expiry: core::sync::atomic::AtomicU64::new(0),
        meta: core::sync::atomic::AtomicU64::new(0),
    };

    /// Store `w`; `block` is the index + 1 of its caveat block, 0 for none.
    #[inline(always)]
    fn store(&self, w: &Warrant, block: u8) {
        use core::sync::atomic::Ordering::Relaxed;
        self.parent.store(w.parent, Relaxed);
        self.expiry.store(w.expiry_ns, Relaxed);
        let meta = (block as u64) << META_BLOCK_SHIFT
            | (w.depth as u64) << META_DEPTH_SHIFT
            | if w.is_weak() { META_WEAK } else { 0 }
            | if w.flags & Warrant::STAMPED != 0 { META_STAMPED } else { 0 };
        self.meta.store(meta, Relaxed);
    }

    /// The caveat block's index + 1 in a meta word `m`; 0 none.
    #[inline(always)]
    const fn block_of(m: u64) -> usize {
        ((m >> META_BLOCK_SHIFT) & 0xff) as usize
    }

    /// The warrant without its caveats (the table fills those in).
    #[inline(always)]
    fn load(&self) -> Warrant {
        use core::sync::atomic::Ordering::Relaxed;
        let m = self.meta.load(Relaxed);
        Warrant {
            parent: self.parent.load(Relaxed),
            depth: ((m >> META_DEPTH_SHIFT) & 0xf) as u8,
            expiry_ns: self.expiry.load(Relaxed),
            flags: if m & META_WEAK != 0 { Warrant::WEAK } else { 0 }
                | if m & META_STAMPED != 0 { Warrant::STAMPED } else { 0 },
            caveats: Caveats::NONE,
        }
    }
}

const _: () = assert!(1u64 << (azos_abi::cap::CapHandle::SLOT_BITS + u16::BITS) <= CaveatBlock::TAKER, "a slot's tag stays below the takers");

/// One slot's caveats as stored. `owner` names the slot (`index << 16 |
/// generation`, never 0 for a granted slot; 0 in a free block) below
/// [`TAKER`](Self::TAKER) and counts from there up who takes from `arg` with no
/// lock ([`CapTable::hold`]): a freed block is filled again when both are 0. `meta` holds
/// the count (bits 0..`COUNT_BITS`) and the kinds (`KIND_BITS` each, from bit `COUNT_BITS`); `arg` the
/// arguments, of which a QUOTA caveat's is the live use count.
///
/// A lock-free resolve reads a block after the hot word that sent it there; a
/// block freed and re-granted to another slot in between names that slot as
/// its owner, so the reader refuses rather than evaluate (or charge) someone
/// else's caveats.
struct CaveatBlock {
    owner: core::sync::atomic::AtomicU64,
    meta: core::sync::atomic::AtomicU64,
    arg: [core::sync::atomic::AtomicU64; CAVEATS_MAX],
}

impl CaveatBlock {
    const EMPTY: Self = CaveatBlock {
        owner: core::sync::atomic::AtomicU64::new(0),
        meta: core::sync::atomic::AtomicU64::new(0),
        arg: [const { core::sync::atomic::AtomicU64::new(0) }; CAVEATS_MAX],
    };

    /// The owner tag of slot `i` holding generation `gen`.
    #[inline(always)]
    fn tag(i: usize, gen: u16) -> u64 {
        (i as u64) << u16::BITS | u64::from(gen)
    }

    /// One taker in `owner`.
    const TAKER: u64 = 1 << 48;

    /// Is the block the slot's tagged `tag`? What it holds is read after this.
    #[inline(always)]
    fn is_of(&self, tag: u64) -> bool {
        self.owner.load(core::sync::atomic::Ordering::Acquire) % Self::TAKER == tag
    }

    /// May a grant fill the block? A taker counted while the block was its slot's is seen here: both are one word, and the
    /// wipe came after it. Canary `caveat-block-reused-canary`: under a taker too.
    fn vacant(&self) -> bool {
        let o = self.owner.load(core::sync::atomic::Ordering::Acquire);
        if cfg!(feature = "caveat-block-reused-canary") { o % Self::TAKER == 0 } else { o == 0 }
    }

    /// Write `c` for the slot tagged `tag`; the owner last, so a reader that
    /// finds the tag finds the words.
    fn fill(&self, tag: u64, c: &Caveats) {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let mut meta = c.len() as u64;
        for (j, e) in c.as_slice().iter().enumerate() {
            meta |= (e.kind as u64) << (COUNT_BITS + KIND_BITS * j as u32);
        }
        for (j, a) in self.arg.iter().enumerate() {
            a.store(c.list[j].arg, Relaxed);
        }
        self.meta.store(meta, Relaxed);
        self.owner.fetch_or(tag, Release);
    }

    /// Free the block: every word zero, but for the takers still in it.
    fn wipe(&self) {
        use core::sync::atomic::Ordering::Relaxed;
        self.owner.fetch_and(!(Self::TAKER - 1), Relaxed);
        self.meta.store(0, Relaxed);
        for a in self.arg.iter() {
            a.store(0, Relaxed);
        }
    }

    /// The count and the kind of entry `j` (from the meta word `m`).
    #[inline(always)]
    const fn count(m: u64) -> usize {
        let n = (m & ((1 << COUNT_BITS) - 1)) as usize;
        if n < CAVEATS_MAX { n } else { CAVEATS_MAX }
    }

    #[inline(always)]
    const fn kind(m: u64, j: usize) -> u8 {
        ((m >> (COUNT_BITS + KIND_BITS * j as u32)) & ((1 << KIND_BITS) - 1)) as u8
    }
}

/// A block nobody fills again until this is dropped.
struct Held<'a>(&'a CaveatBlock);

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.owner.fetch_sub(CaveatBlock::TAKER, core::sync::atomic::Ordering::Release);
    }
}

/// What a derive asks for. Rights can only be kept or lowered; a deadline can
/// only be kept or tightened, and a quota is a caveat, which only adds; the weak bit is not asked for and not
/// cleared: the copy has the source's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DeriveSpec {
    /// `None` keeps the source's rights, `Some(r)` lowers to exactly `r`.
    pub rights: Option<CapPerms>,
    /// A deadline for the copy; 0 inherits the source's (if any).
    pub expiry_ns: u64,
    /// Caveats added after the source's, which the copy keeps whole.
    pub caveats: Caveats,
}

impl DeriveSpec {
    /// Keep rights and deadline as the source has them, add no caveat.
    pub const SAME: Self = DeriveSpec { rights: None, expiry_ns: 0, caveats: Caveats::NONE };
}

/// What a badged copy is stamped with besides its badge, rights and caveats: a rule of the issuer's, never a derive's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stamp {
    /// Label bits of a one-shot [`caveat::DECLASSIFY`] warrant; 0 none.
    pub declassify: u32,
    /// The copy's server takes open files ([`CapExt::FILES`]).
    pub files: bool,
}

impl Stamp {
    /// No warrant, no files.
    pub const NONE: Self = Stamp { declassify: 0, files: false };
}

// REQ-016
/// The rights and warrant of a copy of the slot `src_ref` names, which holds
/// `src_perms` under `src`.
///
/// **Attenuation only.** The copy's rights are the source's or a subset (a
/// request for a bit the source lacks is `MissingPerms`, not masked: a caller
/// asking for authority it cannot give is a bug, and masking it would hide the
/// bug behind a working call); its deadline is the earlier of the source's and
/// the one asked; its caveats are the
/// source's followed by the ones asked (`MissingPerms` for a kind unknown to
/// the kernel, `NoSpace` past [`CAVEATS_MAX`]). A chain already
/// [`WARRANT_DEPTH_MAX`] deep takes no more links (`NoSpace`). A source that
/// carries a [`caveat::DECLASSIFY`] has no copy, and no request names one
/// (`MissingPerms`).
pub fn derive_warrant(
    src_ref: u64,
    src_perms: CapPerms,
    src: &Warrant,
    spec: &DeriveSpec,
) -> Result<(CapPerms, Warrant), CapError> {
    if src.depth as usize >= WARRANT_DEPTH_MAX {
        return Err(CapError::NoSpace);
    }
    // A declassification warrant is spent by its holder, never copied: a copy
    // would carry a second use of one human decision.
    if src.caveats.as_slice().iter().any(|c| c.kind == caveat::DECLASSIFY) {
        return Err(CapError::MissingPerms);
    }
    let (perms, narrowed) = narrow_warrant(src_perms, src, spec)?;
    Ok((perms, Warrant { parent: src_ref, depth: src.depth + 1, ..narrowed }))
}

/// [`derive_warrant`]'s attenuation without the new link: the rights, deadline
/// and caveats of a capability that keeps `src`'s place in the tree (a
/// MOVE that lowers what it carries). The warrant it returns has `src`'s
/// parent and depth.
pub fn narrow_warrant(src_perms: CapPerms, src: &Warrant, spec: &DeriveSpec) -> Result<(CapPerms, Warrant), CapError> {
    // Every other caveat only restricts, which is why anyone holding a
    // capability may add one. A declassification warrant GRANTS: asked of a
    // derive (`SYS_CAP_DERIVE`, `ENDPOINT_DERIVE`, a transfer's spec) it would
    // let any holder write itself the right to wash a label. It is made by
    // `mint_badged_issued`, never derived.
    if spec.caveats.len() > CAVEATS_PER_DERIVE_MAX {
        return Err(CapError::NoSpace);
    }
    if spec.caveats.as_slice().iter().any(|c| c.kind == caveat::DECLASSIFY) {
        return Err(CapError::MissingPerms);
    }
    // Attenuation only: the source's list is kept whole and the request is
    // appended (a list is built by `with`/`append` alone, which refuse a kind
    // the kernel does not know).
    let caveats = src.caveats.append(&spec.caveats)?;
    let perms = match spec.rights {
        None => src_perms,
        Some(r) if src_perms.contains(r) => r,
        Some(_) => return Err(CapError::MissingPerms),
    };
    let expiry_ns = match (src.expiry_ns, spec.expiry_ns) {
        (0, e) | (e, 0) => e,
        (a, b) => a.min(b),
    };
    Ok((perms, Warrant { parent: src.parent, depth: src.depth, expiry_ns, flags: src.flags, caveats }))
}

azos_common::ro_hook! {
    /// The monotonic clock a deadline is read against, in nanoseconds: the kernel
    /// registers `azos_time::now()` converted (boot), a host test its
    /// own. Unset, it reads as the end of time, so a warrant WITH a deadline is
    /// expired (fail closed) and one without is unaffected.
    static CLOCK: fn() -> u64;
}

/// Register the clock ([`CLOCK`]). Boot, once (host suites per test).
pub fn set_clock(f: fn() -> u64) {
    CLOCK.set(f);
}

/// The clock in milliseconds, what a window quota is read against.
#[inline]
fn now_ms() -> u64 {
    now_ns() / 1_000_000
}

#[inline]
pub(crate) fn clock_ns() -> u64 {
    now_ns()
}

#[inline]
fn now_ns() -> u64 {
    match CLOCK.get() {
        Some(f) => f(),
        None => u64::MAX,
    }
}

/// What the recorder's receipt index knows of one device and one receipt
/// kind: the age in milliseconds of the newest receipt of that kind and of
/// the newest of its contrary kind, [`NO_RECEIPT`] for a kind it holds none
/// of. O(1): a load per kind (`azos_actuation::logger::receipt_ages`).
pub type ReceiptProbe = fn(device: u16, kind: u8) -> (u64, u64);

/// The age a [`ReceiptProbe`] answers for a receipt that does not exist.
pub const NO_RECEIPT: u64 = u64::MAX;

azos_common::ro_hook! {
    static RECEIPTS: ReceiptProbe;
}

/// Register the receipt index ([`ReceiptProbe`]). Boot, once, with the clock
/// (host suites per test). Unset, a `RECEIPT` caveat finds no receipt: the use
/// is refused (fail closed).
pub fn set_receipt_probe(f: ReceiptProbe) {
    RECEIPTS.set(f);
}

/// Has the reservation of the task with this TID budget left? `None` when the
/// task or its reservation is gone (`azos_sched::rt::window_open`).
pub type WindowProbe = fn(tid: u32) -> Option<bool>;

azos_common::ro_hook! {
    static WINDOWS: WindowProbe;
}

/// Register the [`WindowProbe`]. Boot, once (host suites per test). Unset, no
/// task has a reservation: a `WINDOW` caveat refuses every use.
pub fn set_window_probe(f: WindowProbe) {
    WINDOWS.set(f);
}

/// The caveat of a copy that is good only while the reservation of task `tid`
/// has budget: `None` for a task without one.
pub fn window_caveat(tid: u32) -> Option<Caveat> {
    WINDOWS.get().and_then(|f| f(tid)).map(|_| Caveat::new(caveat::WINDOW, tid.into()))
}

/// Is the `WINDOW` caveat `arg` open? `Spent` while its reservation has no
/// budget (the holder keeps the capability and may try again), `MissingPerms`
/// for one that no longer stands on a reservation.
fn window_held(arg: u64) -> Result<(), CapError> {
    let tid = u32::try_from(arg).ok();
    match tid.and_then(|t| WINDOWS.get().and_then(|f| f(t))) {
        Some(true) => Ok(()),
        Some(false) => Err(CapError::Spent),
        None => Err(CapError::MissingPerms),
    }
}

/// Does the index hold what the `RECEIPT` caveat `arg` asks for? `Ok`, or the
/// cause ([`caveat::receipt`]) with the age (ms) of the newest receipt of the
/// kind and the limit.
fn receipt_held(arg: u64) -> Result<(), (u8, u64, u64)> {
    use caveat::receipt as r;
    let limit = r::max_age_ms(arg);
    let Some(f) = RECEIPTS.get().filter(|_| r::well_formed(arg)) else {
        return Err((r::MISSING, 0, limit));
    };
    let (age, contrary) = f(r::device(arg), r::kind(arg));
    if age == NO_RECEIPT {
        return Err((r::MISSING, 0, limit));
    }
    if age > limit {
        return Err((r::OLD, age, limit));
    }
    // A contrary receipt that is not older than the newest of the kind is
    // later or at the same instant (the clock's resolution cannot order
    // them): fail closed.
    if contrary != NO_RECEIPT && contrary <= age {
        return Err((r::CONTRADICTED, age, limit));
    }
    Ok(())
}

/// The argument of a [`caveat::QUOTA`] caveat.
///
/// * **Count** (bit 63 clear): the uses left, up to 2^63 - 1.
/// * **Window** (bit 63 set): `left` 0..16, `limit` 16..32, `shift` 32..38,
///   `window` 38..63. The budget is `limit` effects per window of `2^shift`
///   milliseconds; `window` is the index of the window `left` belongs to
///   (`now_ms >> shift`, 25 bits). A take in a later window refills `left` to
///   `limit` first. One word, so a take is one compare-and-swap and concurrent
///   users never spend more than the budget; the index wraps after 2^25
///   windows, and a wrapped match only fails closed (the old `left` stays).
pub mod quota {
    /// Set in a window quota's argument.
    pub const WINDOWED: u64 = 1 << 63;
    const WINDOW_BITS: u32 = 25;

    /// The argument of a count of `n` uses; `None` for a count that needs bit 63,
    /// which would read as a window.
    pub const fn count(n: u64) -> Option<u64> {
        if n & WINDOWED != 0 { None } else { Some(n) }
    }

    /// The refusal of a use of a spent quota: a count is spent for good
    /// (`Revoked`, the capability is dead, `-ECAPSTALE`); a window's budget
    /// comes back with the next window (`Spent`, `Status::Quota`).
    #[inline(always)]
    pub const fn spent_error(arg: u64) -> super::CapError {
        if is_window(arg) { super::CapError::Spent } else { super::CapError::Revoked }
    }

    /// The argument of a budget of `limit` effects per window of `2^shift`
    /// milliseconds (`shift` 0..=63 is the largest the field holds, 0..=40 is
    /// useful), full from the first take.
    pub const fn window(limit: u16, shift: u8) -> u64 {
        WINDOWED | (limit as u64) << 16 | ((shift & 0x3f) as u64) << 32 | limit as u64
    }

    /// Is `arg` a window quota?
    #[inline(always)]
    pub const fn is_window(arg: u64) -> bool {
        arg & WINDOWED != 0
    }

    /// The window's budget; 0 for a count.
    #[inline(always)]
    pub const fn limit(arg: u64) -> u64 {
        if is_window(arg) { (arg >> 16) & 0xffff } else { 0 }
    }

    /// `arg` as of `now_ms`: a window quota whose window has passed is full.
    #[inline(always)]
    const fn fresh(arg: u64, now_ms: u64) -> u64 {
        // Canary `quota-window-no-refill-canary`: a window never refills.
        if !is_window(arg) || cfg!(feature = "quota-window-no-refill-canary") {
            return arg;
        }
        let shift = ((arg >> 32) & 0x3f) as u32;
        // Canary `quota-window-index-unmasked-canary`: the index is not cut to
        // its 25 bits, so it never equals the stored one past 2^25 windows and
        // every take refills.
        let idx = if cfg!(feature = "quota-window-index-unmasked-canary") {
            now_ms >> shift
        } else {
            (now_ms >> shift) & ((1 << WINDOW_BITS) - 1)
        };
        if (arg >> 38) & ((1 << WINDOW_BITS) - 1) == idx {
            arg
        } else {
            let limit = (arg >> 16) & 0xffff;
            WINDOWED | idx << 38 | ((shift as u64) << 32) | limit << 16 | limit
        }
    }

    /// What is left of `arg` as of `now_ms`.
    #[inline(always)]
    pub const fn left(arg: u64, now_ms: u64) -> u64 {
        let a = fresh(arg, now_ms);
        if is_window(a) { a & 0xffff } else { a }
    }

    /// `arg` with one use given back: a count goes up by one (`None` at its
    /// largest), a window's budget by one up to its limit (`None` when full).
    #[inline(always)]
    pub const fn give_back(arg: u64) -> Option<u64> {
        if is_window(arg) {
            if (arg & 0xffff) < ((arg >> 16) & 0xffff) { Some(arg + 1) } else { None }
        } else if arg < !WINDOWED {
            Some(arg + 1)
        } else {
            None
        }
    }

    /// `arg` after one take as of `now_ms`, or `None` when nothing is left.
    #[inline(always)]
    pub const fn take(arg: u64, now_ms: u64) -> Option<u64> {
        let a = fresh(arg, now_ms);
        let n = if is_window(a) { a & 0xffff } else { a };
        if n == 0 {
            None
        } else {
            Some(a - 1)
        }
    }
}

/// A closure that answers `b`, for the eager canary.
#[inline(always)]
fn alloc_free_bool(b: bool) -> impl FnOnce() -> bool {
    move || b
}

/// What `khost::admit` reads of a capability ([`CapTable::hosted_view`]).
#[derive(Clone, Copy, Debug)]
pub struct HostedView {
    /// The rights, as a use resolves them.
    pub rights: CapPerms,
    /// The extension word.
    pub ext: CapExt,
    /// The op mask: all ones when the warrant has none.
    pub ops: u64,
    /// The warrant has a deadline or a caveat (the slot word's gate flag).
    pub gated: bool,
    /// The slot holds an `Endpoint`: the view is no other kind's.
    pub endpoint: bool,
}

impl HostedView {
    /// Whether the mask lets method `op` through. 0 is an access no method names: no mask grants it.
    #[inline(always)]
    pub const fn admits(&self, op: u16) -> bool {
        self.ops == u64::MAX || (op != 0 && op < 64 && self.ops >> op & 1 != 0)
    }
}

/// What a check of a slot's warrant is for.
#[derive(Clone, Copy)]
enum Probe {
    /// Is the capability held (a presence test, a scan): charges nothing.
    Held,
    /// A use, performing `op` if the caller names it.
    Use(Option<u16>),
    /// A step of an admitted operation. Check its caveats without spending another use.
    Continue(u16),
    /// A call to an endpoint the kernel hosts: a use whose op is the IDL op
    /// of the request, which is decoded after this resolve. Every caveat is
    /// evaluated as for a use except `OP_MASK`, which the call discharges once
    /// it has the op (`azos_syscall::khost::admit`, from
    /// [`CapTable::hosted_op_mask`]).
    Hosted,
    /// The first resolve of a call to an endpoint ([`CapTable::get_call`]):
    /// a use like `Use(None)`, except that a `QUOTA` is neither checked nor
    /// charged. The call's destination decides who charges it: the kernel's
    /// hosted interface knows the op ([`CapTable::charge_hosted`]), a task
    /// serving the endpoint does not care ([`CapTable::charge_call`]).
    Call,
    /// A use performing `op` that stops at a slot with a warrant gate without
    /// evaluating it ([`CapTable::get_op_ungated`]): nothing is charged.
    Ungated(u16),
    /// A use performing `op` whose caller holds the address it names to the
    /// scopes of the capability ([`CapTable::get_op_scoped`]).
    Scoped(u16),
}

impl Probe {
    /// Is this a use (a deadline, a count and a receipt apply), as opposed to
    /// a presence test?
    #[inline(always)]
    const fn is_use(self) -> bool {
        !matches!(self, Probe::Held)
    }

    /// The use a [`Scoped`](Self::Scoped) one is for every caveat but `NET`.
    #[inline(always)]
    const fn plain(self) -> Self {
        match self {
            Probe::Scoped(op) => Probe::Use(Some(op)),
            p => p,
        }
    }
}

/// Canary (macaroons): the caveat walk is skipped, so an op mask, a quota and
/// a caveat deadline hold nothing. Read only inside the cold gate, never on a
/// resolve of a slot without caveats.
static CANARY_SKIP_CAVEATS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Cause 1 of a `Rule::CapQuota` record: a use was refused, the quota spent.
pub const QUOTA_SPENT: u64 = 1;
/// Cause 2: a use was refused, a window's budget spent.
pub const QUOTA_WINDOW: u64 = 2;
/// Cause 3: a stop went through a spent quota.
pub const QUOTA_OVERRUN: u64 = 3;

/// Canary (quota): a refusal by a spent quota writes no record. Host suites.
static CANARY_QUOTA_SILENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm (`true`) or disarm the silent-quota canary.
pub fn canary_quota_silent(on: bool) {
    CANARY_QUOTA_SILENT.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Arm (`true`) or disarm the caveat-walk canary.
pub fn canary_skip_caveats(on: bool) {
    CANARY_SKIP_CAVEATS.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// A slot that other slots were derived from was cleared (or a table holding
/// one was wiped): `cap_store` has descendants to find. Set under the table
/// lock, taken by the sweep.
static SWEEP_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Slots parked so far, in every table: a sweep restarts only what was parked
/// before it began.
static PARKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Kernel-wide fault injection. Host tests arm it only for their own test thread.
#[cfg(not(test))]
static CANARY_GEN_RETIRE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
std::thread_local! {
    static CANARY_GEN_RETIRE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// Arm (`true`) or disarm the `cap-gen-retire` canary.
pub fn canary_gen_retire(on: bool) {
    #[cfg(not(test))]
    CANARY_GEN_RETIRE.store(on, core::sync::atomic::Ordering::Relaxed);
    #[cfg(test)]
    CANARY_GEN_RETIRE.set(on);
}

pub(crate) fn gen_retire_armed() -> bool {
    #[cfg(not(test))]
    { CANARY_GEN_RETIRE.load(core::sync::atomic::Ordering::Relaxed) }
    #[cfg(test)]
    { CANARY_GEN_RETIRE.get() }
}

/// Canary `cap-full-silent`: [`CapTable::note_no_slot`] records nothing.
static CANARY_FULL_SILENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm (`true`) or disarm the `cap-full-silent` canary.
pub fn canary_full_silent(on: bool) {
    CANARY_FULL_SILENT.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// A slot was parked: count it, then owe the sweep that restarts it. Under the
/// table lock, like every other debt of the sweep.
#[inline(never)]
fn note_parked() {
    PARKS.fetch_add(1, core::sync::atomic::Ordering::Release);
    PARK_OWED.store(true, core::sync::atomic::Ordering::Release);
    sweep_owed();
}

/// A slot was parked and its owner has not made the sweep that restarts it.
static PARK_OWED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Take the duty of the sweep a park owes: the owner wants its slot back, which
/// a table with one free slot needs for its next grant.
pub(crate) fn park_owed_take() -> bool {
    PARK_OWED.load(core::sync::atomic::Ordering::Relaxed) && PARK_OWED.swap(false, core::sync::atomic::Ordering::AcqRel)
}

/// The parks a sweep starting now covers.
#[inline]
pub fn parks_mark() -> u64 {
    PARKS.load(core::sync::atomic::Ordering::Acquire)
}

/// Is a sweep owed? One load, for `cap_store`'s post-lock path.
#[inline(always)]
pub fn sweep_pending() -> bool {
    SWEEP_PENDING.load(core::sync::atomic::Ordering::Acquire)
}

/// Take the duty of a sweep: `true` for the one caller that finds it owed.
#[inline]
pub fn sweep_take() -> bool {
    SWEEP_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel)
}

/// Owe a sweep again (a sweep that ran out of passes).
#[inline]
pub fn sweep_owed() {
    SWEEP_PENDING.store(true, core::sync::atomic::Ordering::Release);
}

/// The lazy-revocation window (closed here).
///
/// Revoking a slot something was derived from revokes its subtree, but the
/// subtree is found and freed by `cap_store`'s sweep, after the clear and with
/// no lock held. Between the two a descendant still holds a live slot word.
/// These two counters tell a reader that window is open: `cleared` counts
/// the revocations whose clear is complete (incremented right after it, under
/// the table lock, before the sweep is owed), `swept` is the highest count a
/// sweep that ran to its confirming pass started from. They differ exactly
/// while some revocation's subtree may not be fully freed. One cache line,
/// read-mostly: a resolve pays two loads and a compare while they are equal.
/// `swept` first: aarch64's acquire load takes no offset.
#[repr(C, align(16))]
struct Revocations {
    swept: core::sync::atomic::AtomicU64,
    cleared: core::sync::atomic::AtomicU64,
}

static REVOCATIONS: Revocations = Revocations {
    swept: core::sync::atomic::AtomicU64::new(0),
    cleared: core::sync::atomic::AtomicU64::new(0),
};

/// A revocation of a slot with descendants just completed (its clear is
/// stored): the window is open until a sweep that started after this confirms.
/// Called under the table lock, before the sweep is owed.
#[inline(always)]
fn revocation_cleared() {
    REVOCATIONS.cleared.fetch_add(1, core::sync::atomic::Ordering::Release);
}

/// The revocations a sweep that starts now covers: read by the sweep right
/// after it took its duty, every clear counted in it already stored.
#[inline]
pub fn sweep_epoch() -> u64 {
    REVOCATIONS.cleared.load(core::sync::atomic::Ordering::Acquire)
}

/// The highest epoch a sweep has confirmed.
#[inline]
pub fn swept_epoch() -> u64 {
    REVOCATIONS.swept.load(core::sync::atomic::Ordering::Acquire)
}

/// A sweep that started at `epoch` ran to a pass that freed nothing: every
/// revocation counted in `epoch` has had its subtree freed. Sweeps may
/// overlap, so the mark only moves up.
#[inline]
pub fn sweep_confirmed(epoch: u64) {
    REVOCATIONS.swept.fetch_max(epoch, core::sync::atomic::Ordering::Release);
}

/// Is a revocation's subtree possibly not yet freed? The test a resolve makes
/// before it trusts a derived slot ([`CapTable::get_uncontained`]) and a
/// resolve cache before it trusts a word ([`CapTable::word_grants`]): two
/// loads and a compare, no write to a shared line. A reader asks BEFORE it
/// loads the slot word: `swept` is read with Acquire (it pairs with
/// [`sweep_confirmed`]), so a word loaded after a "no" is never one the
/// confirmed sweep had freed. `cleared` is Relaxed because a reader that must
/// see a revocation (it learned of it through a lock, a syscall or a message)
/// has already crossed the barrier that orders it.
///
/// Canary `revoke-chain-canary`: never open, so no use is refused before the
/// sweep frees the slot.
#[inline(always)]
pub fn revocation_in_flight() -> bool {
    if cfg!(feature = "revoke-chain-canary") {
        return false;
    }
    let swept = REVOCATIONS.swept.load(core::sync::atomic::Ordering::Acquire);
    REVOCATIONS.cleared.load(core::sync::atomic::Ordering::Relaxed) != swept
}

/// The hook the host tests run another hart's work through; see the file.
#[cfg(test)]
#[path = "between_loads.rs"]
pub(crate) mod between_loads;

#[path = "cap_rows.rs"]
pub(crate) mod rows;
pub(crate) use rows::{
    forward_commit, forward_commit_domain, forward_full_record, forward_lookup, forward_mark, forward_push, forward_refused,
    forward_retire, forwards_standing,
};

/// How a slot is freed. The warrant tree below it is what differs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Free {
    /// A close, an exit, an undo: the slot goes, its children are re-parented.
    Delete,
    /// An explicit revoke: the slot goes and its subtree with it.
    Revoke,
    /// A MOVE out of the slot: the caller re-homes the children under the
    /// capability's new slot (`cap_store::take_out`).
    Move,
    /// The sweep's own free of a slot whose ancestor was revoked: the passes it
    /// goes on to make find the slot's children.
    Swept,
}

/// What the sweep does with a slot whose parent reference is `parent`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fate {
    /// The parent is alive.
    Keep,
    /// The parent was deleted: re-parent to this reference (0: a root).
    Reparent(u64),
    /// The parent was revoked: free the slot.
    Free,
}

/// Layout of [`CapSlot::resource`] for the kinds that carry an object
/// generation. Declared here rather than at the crate root so
/// every host crate that `#[path]`-mounts this file compiles it as well.
#[path = "objref.rs"]
pub mod objref;
#[path = "cap_lease.rs"]
mod cap_lease;
#[path = "cap_chunk.rs"]
pub mod chunk;

/// Kconfig CAP_LOOKUP_CACHE: direct-mapped lookup-cache entries per table.
const LOOKUP_CACHE: usize = azos_limits::CAP_LOOKUP_CACHE as usize;
const _: () = assert!(
    LOOKUP_CACHE == 0 || LOOKUP_CACHE.is_power_of_two(),
    "CAP_LOOKUP_CACHE must be 0 or a power of two"
);

/// The cache entry for a lookup of (`kind`, `resource`).
#[inline(always)]
const fn cache_index(kind: u8, resource: u32) -> usize {
    ((resource ^ ((kind as u32) << 24)).wrapping_mul(0x9E37_79B1) >> 16) as usize & LOOKUP_CACHE.saturating_sub(1)
}

/// For each raw kind byte (a handle's kind field is 6 bits), the mask of a
/// resource's index half: the pool index for the packed kinds
/// ([`objref::layout`]), every bit otherwise. One load where a `match` on
/// the kind was a jump table, on the lookup path.
const IDX_MASK: [u32; 64] = {
    let mut t = [u32::MAX; 64];
    let mut i = 0;
    while i < 64 {
        if let Some(k) = CapType::from_raw(i as u8) {
            if objref::is_packed_kind(k) {
                t[i] = objref::resource_index(k, u32::MAX);
            }
        }
        i += 1;
    }
    t
};

const _: () = {
    // Every kind fits the 6-bit index of `IDX_MASK` (and a handle's field).
    let mut i = 64;
    while i < 256 {
        assert!(CapType::from_raw(i as u8).is_none(), "a CapKind past 63 outgrew IDX_MASK");
        i += 1;
    }
};

#[path = "senders.rs"]
pub mod senders;
#[path = "serving.rs"]
pub mod serving;

/// Per-task cap table.
///
/// Every method takes `&self`: the slots are atomic words, so a reader that
/// holds no lock sees each slot whole (`cap_store`'s QSBR
/// reads). Writers serialise on the lock `cap_store` keeps beside each
/// table; a `CapTable` on its own (a host test, a Kani proof) is a plain
/// single-owner value.
pub struct CapTable {
    /// The first `CAP_CHUNK_SLOTS` slots, each with its extension word
    /// ([`CapExt`]), its warrant ([`Warrant`]) and the blocks of their caveats.
    first: chunk::Chunk,
    /// The chunks after it, linked when a grant needed them ([`chunk`]).
    far: chunk::Directory,
    /// How many of `far` are linked, from the first on. Writers only.
    far_made: core::sync::atomic::AtomicU32,
    /// Kconfig CAP_LOOKUP_CACHE: for a (kind, resource) key's entry, the
    /// handle the last [`lookup`](Self::lookup) of it returned (0: none;
    /// no handle is 0, its kind is never Null). Only a hint: every hit is
    /// checked against the slot it names, generation included.
    cache: [core::sync::atomic::AtomicUsize; LOOKUP_CACHE],
    /// One past the highest slot ever granted since the table was last
    /// wiped: every occupied slot is below it, so a search stops there
    /// instead of at MAX_CAPS_PER_TASK. Raised (release) after the slot's
    /// store; a reader loads it (acquire) before the slots.
    used: core::sync::atomic::AtomicU32,
    /// One past the last ordinary grant. Only a committed grant advances the cursor.
    free_from: core::sync::atomic::AtomicU32,
    /// Free slots at the top generation, waiting for [`Self::unpark`].
    parked: core::sync::atomic::AtomicU16,
    /// Grants refused for want of a slot: [`Self::note_no_slot`] records at powers of two.
    no_slot: core::sync::atomic::AtomicU32,
    /// Slots restarted over this owner's life, for the record.
    restarts: core::sync::atomic::AtomicU32,
    /// Send capabilities this table holds ([`senders`]): a wipe walks the
    /// table for them only when this is not 0. Writers only.
    senders: core::sync::atomic::AtomicU16,
    /// Occupied slots with a parent. The subtree sweep skips a table with none.
    derived: core::sync::atomic::AtomicU16,
    /// Occupied slots something was derived from ("may have children").
    kids: core::sync::atomic::AtomicU16,
    /// Slots the sweep revoked here that their holder has not yet been told
    /// of: each failed use of a dead handle takes one and answers `Revoked`.
    notices: core::sync::atomic::AtomicU16,
    /// The TID of the shadow task this table was marked weak for
    /// ([`Self::mark_weak`]); 0: a strong table. Every slot granted here is
    /// weak. The subject of a shadow-refusal record.
    weak_tid: core::sync::atomic::AtomicU32,
    /// Uses the weak mask refused here since the table was marked: a record is
    /// written when it is a power of two, so a loop refused a million times
    /// leaves twenty records and the count.
    shadow_refused: core::sync::atomic::AtomicU32,
    /// The key of the domain that owns this table ([`Self::set_owner`]); 0
    /// on a table of no domain. The subject of a `RECEIPT` refusal's record.
    owner: core::sync::atomic::AtomicU32,
    /// Uses a `RECEIPT` caveat refused here since the table was claimed: a
    /// record is written when it is a power of two.
    receipt_refused: core::sync::atomic::AtomicU32,
    /// Uses of a capability carrying an `OP_MASK` that named no op
    /// ([`CapTable::get`]) and were refused here since the table was claimed:
    /// a record is written when it is a power of two.
    opless_refused: core::sync::atomic::AtomicU32,
    /// Uses a `QUOTA` caveat refused here, and stops that went through a spent
    /// one: a record is written when it is a power of two.
    quota_events: core::sync::atomic::AtomicU32,
}

impl CapTable {
    /// Build a fresh empty cap table.
    pub const fn empty() -> Self {
        Self {
            first: chunk::Chunk::EMPTY,
            far: chunk::NO_FAR,
            far_made: core::sync::atomic::AtomicU32::new(0),
            cache: [const { core::sync::atomic::AtomicUsize::new(0) }; LOOKUP_CACHE],
            used: core::sync::atomic::AtomicU32::new(0),
            free_from: core::sync::atomic::AtomicU32::new(0),
            parked: core::sync::atomic::AtomicU16::new(0),
            no_slot: core::sync::atomic::AtomicU32::new(0),
            restarts: core::sync::atomic::AtomicU32::new(0),
            senders: core::sync::atomic::AtomicU16::new(0),
            derived: core::sync::atomic::AtomicU16::new(0),
            kids: core::sync::atomic::AtomicU16::new(0),
            notices: core::sync::atomic::AtomicU16::new(0),
            weak_tid: core::sync::atomic::AtomicU32::new(0),
            shadow_refused: core::sync::atomic::AtomicU32::new(0),
            owner: core::sync::atomic::AtomicU32::new(0),
            receipt_refused: core::sync::atomic::AtomicU32::new(0),
            opless_refused: core::sync::atomic::AtomicU32::new(0),
            quota_events: core::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Name `key` as the domain that owns this table, once it is wiped for it
    /// ([`crate::cap_store`] claim). The caller holds the table's lock.
    pub fn set_owner(&self, key: u32) {
        self.owner.store(key, core::sync::atomic::Ordering::Relaxed);
    }

    /// Mark this table as the observe-only (`shadow = true`) task `tid`'s:
    /// everything granted into it from now on is weak ([`Warrant::WEAK`]).
    /// Refused (`false`) for TID 0 and for a table that already holds a
    /// capability: the mark comes before the row is seeded, and a strong slot
    /// made weak afterwards would be counted in ([`senders`]) with rights the
    /// clear no longer sees. Cleared with the
    /// table ([`Self::clear_all`]). The caller holds the table's lock.
    pub fn mark_weak(&self, tid: u32) -> bool {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        if tid == 0 || self.live().any(|(_, c)| CapSlotCell::w_occupied(c.word())) {
            return false;
        }
        self.shadow_refused.store(0, Relaxed);
        self.weak_tid.store(tid, Release);
        true
    }

    /// `warrant`, weak if this table is.
    #[inline(always)]
    fn admit_warrant(&self, warrant: Warrant) -> Warrant {
        // A parent deleted a moment ago, whose children the sweep has not
        // hung under its own parent yet, is named by that parent: a copy of a
        // warrant (a move, a fork copy) installed here after the sweep passed
        // this table would otherwise point at a link the sweep has retired.
        let warrant = if warrant.parent != 0 && forwards_standing() {
            Warrant { parent: crate::cap_store::warrant_settle(warrant.parent), ..warrant }
        } else {
            warrant
        };
        if self.weak_tid.load(core::sync::atomic::Ordering::Relaxed) != 0 {
            Warrant { flags: warrant.flags | Warrant::WEAK, ..warrant }
        } else {
            warrant
        }
    }

    /// A use of a weak slot was refused for its permissions. When the stored
    /// rights held what was asked, the weak mask is what refused it: that is
    /// a shadow refusal (`Rule::ShadowRefusal`, a `Refuse`: a receipt on the
    /// durable path of every build, which a `Deny` is not), counted per table
    /// and recorded when the count is a power of two. Out of line: the refusal
    /// path only.
    #[cold]
    #[inline(never)]
    fn shadow_refusal(&self, raw: CapHandle, w: u64, need: CapPerms) {
        if !CapSlotCell::w_perms_raw(w).contains(need) {
            return;
        }
        let n = self.shadow_refused.fetch_add(1, core::sync::atomic::Ordering::Relaxed).wrapping_add(1);
        if n.is_power_of_two() {
            // would_be: the rights asked 0..8, the type 8..16, the slot 16..32,
            // the refusals so far 32..64.
            let would_be = need.bits() as u64
                | (w & 0xff) << 8
                | (raw.slot() as u64) << 16
                | (n as u64) << 32;
            azos_decision::record(
                azos_decision::Rule::ShadowRefusal,
                azos_decision::Verdict::Refuse,
                self.weak_tid.load(core::sync::atomic::Ordering::Relaxed),
                [azos_decision::Rule::CapDenial as u64, azos_decision::Verdict::Deny as u64, would_be],
            );
        }
    }

    /// A use was refused by a `RECEIPT` caveat: counted per table and recorded
    /// (`Rule::ReceiptCaveat`, a `Refuse`: a receipt on the durable path of
    /// every build, naming the receipt the device did not leave) when the count
    /// is a power of two, so a loop refused a million times leaves twenty
    /// records and the count. Out of line: the refusal path only.
    #[cold]
    #[inline(never)]
    fn receipt_refusal(&self, arg: u64, cause: u8, age_ms: u64, limit_ms: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.receipt_refused.fetch_add(1, Relaxed).wrapping_add(1);
        if n.is_power_of_two() {
            azos_decision::record(
                azos_decision::Rule::ReceiptCaveat,
                azos_decision::Verdict::Refuse,
                self.owner.load(Relaxed),
                [caveat::receipt::record_word(arg, cause), age_ms, limit_ms],
            );
        }
    }

    /// A use that named no op ([`get`](Self::get)) was refused because the
    /// capability carries an `OP_MASK` (`mask`): counted per table and
    /// recorded (`Rule::CapDenial`, a `Refuse`: a receipt on the durable path
    /// of every build) when the count is a power of two. The numbers are those
    /// of a typed denial (the type's code, the cause; the third is the
    /// printers' "dropped" count and stays 0), and the verdict is what tells it
    /// from one: a `Refuse` names a call site that does not carry its op, a
    /// `Deny` a holder that reached past its authority (a per-kind class its
    /// warrant does not name). Out of line: the refusal path only.
    #[cold]
    #[inline(never)]
    fn opless_refusal(&self, ty: CapType, verdict: azos_decision::Verdict) {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.opless_refused.fetch_add(1, Relaxed).wrapping_add(1);
        if n.is_power_of_two() {
            azos_decision::record(
                azos_decision::Rule::CapDenial,
                verdict,
                self.owner.load(Relaxed),
                [ty.denial_code() as u64, CapError::MissingPerms.code() as u64, 0],
            );
        }
    }

    /// A slot holding word `w` was just written (`d = 1`) or cleared
    /// (`d = -1`): count a send capability in or out ([`senders`]). Reads the
    /// permissions a use resolves with, on both sides: a weak slot that
    /// cannot send is no sender, counted neither in nor out, and the word is
    /// the same one at both ends.
    #[inline(always)]
    fn note_sender(&self, w: u64, d: i32) {
        if CapSlotCell::w_ty_is(w, ty::ENDPOINT)
            && senders::counted(ty::ENDPOINT, CapSlotCell::w_perms(w))
        {
            let n = self.senders.load(core::sync::atomic::Ordering::Relaxed);
            self.senders.store(n.wrapping_add(d as u16), core::sync::atomic::Ordering::Relaxed);
            senders::delta(CapSlotCell::w_resource(w), d);
        }
    }

    /// A slot holding word `w` was just written (`d = 1`) or cleared
    /// (`d = -1`): a handle to a minted tree is counted in or out
    /// (`file_cap::tree_delta`). Nothing without Kconfig `FS_SUBDIR_CAPS`.
    #[inline(always)]
    fn note_minted(w: u64, d: i32) {
        let r = CapSlotCell::w_resource(w);
        if crate::file_cap::MINT_SLOTS != 0
            && CapSlotCell::w_ty_is(w, ty::FILE)
            && crate::file_cap::is_minted_resource(r)
        {
            crate::file_cap::tree_delta(r, d);
        }
    }

    /// Free slot `i` as `mode` says, preserving its generation and the allocation cursor.
    #[inline(always)]
    fn clear_at(&self, i: usize, cell: &CapSlotCell, mode: Free) {
        let w = cell.word();
        // A delete's row goes into the table while the slot is still alive.
        if mode == Free::Delete
            && self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & META_LEASE != 0
            && !cfg!(feature = "file-lease-reparent-eager-canary")
        {
            self.reparent_leases(i, w);
        }
        let handed = mode == Free::Delete && self.hand_on(i, w);
        cell.clear();
        self.note_sender(w, -1);
        serving::gone(w);
        Self::note_minted(w, -1);
        self.release_warrant(i, w, mode, handed);
        if CapSlotCell::w_generation(w) == CapHandle::MAX_GENERATION {
            self.parked.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            note_parked();
        }
    }

    /// The reference to slot `i` holding the hot word `w`, by the domain that
    /// owns this table; `None` for a table of no domain.
    #[inline(always)]
    fn slot_ref(&self, i: usize, w: u64) -> Option<u64> {
        let key = self.owner.load(core::sync::atomic::Ordering::Relaxed);
        (key != 0).then(|| azos_decision::warrant_ref(key, slot_u16(i), CapSlotCell::w_generation(w)))
    }

    /// Slot `i` (hot word `w`) is about to be deleted: when something was
    /// derived from it, its children are handed on to its own parent by a
    /// pending row ([`forward_push`]). `false` when there is no row to
    /// commit: nothing derived from the slot, a table of no domain, a full
    /// row table (or the `delete-revokes-canary`).
    #[inline(always)]
    fn hand_on(&self, i: usize, w: u64) -> bool {
        match self.try_hand_on(i, w) {
            Err(Some((from, parent))) => {
                forward_full_record(self.owner.load(core::sync::atomic::Ordering::Relaxed), from, parent);
                false
            }
            Err(None) => false,
            Ok(()) => true,
        }
    }

    /// [`hand_on`](Self::hand_on) without the record: `Err(Some((slot ref,
    /// parent)))` when the row table was full, `Err(None)` for the other
    /// reasons nothing is recorded.
    fn try_hand_on(&self, i: usize, w: u64) -> Result<(), Option<(u64, u64)>> {
        let wc = &self.warrant(i);
        if wc.meta.load(core::sync::atomic::Ordering::Relaxed) & META_KIDS == 0 || cfg!(feature = "delete-revokes-canary") {
            return Err(None);
        }
        let Some(from) = self.slot_ref(i, w) else { return Err(None) };
        let parent = wc.parent.load(core::sync::atomic::Ordering::Relaxed);
        if forward_push(from, parent) { Ok(()) } else { Err(Some((from, parent))) }
    }

    /// Slot `i`, whose hot word was `w`, was just freed: its warrant goes (a
    /// slot something was derived from commits the row that hands its children
    /// on (`handed`), or revokes them, as `mode` says; one with a parent
    /// leaves the table's count).
    #[inline(always)]
    fn release_warrant(&self, i: usize, w: u64, mode: Free, handed: bool) {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        let wc = &self.warrant(i);
        let m = wc.meta.load(Relaxed);
        // The word is cleared and reaches a lock-free reader before any wipe
        // does (`stable_after`). A slot with no warrant has nothing to wipe.
        if m | wc.expiry.load(Relaxed) | wc.parent.load(Relaxed) != 0 { core::sync::atomic::fence(Release) }
        if m & (META_KIDS | META_LEASE) != 0 {
            if m & META_KIDS != 0 {
                self.kids.store(self.kids.load(Relaxed).wrapping_sub(1), Relaxed);
            }
            // The slot word is already cleared (`clear_at`): hand the children
            // on, or open the window first, then owe the sweep, so a sweep
            // that takes the duty counts this revocation.
            match mode {
                Free::Delete if m & META_KIDS == 0 => {}
                Free::Delete => match self.slot_ref(i, w) {
                    Some(from) if handed => forward_commit(from),
                    _ => forward_refused(),
                },
                Free::Revoke => {
                    revocation_cleared();
                    SWEEP_PENDING.store(true, Release);
                }
                Free::Move | Free::Swept => {}
            }
        }
        if wc.parent.load(Relaxed) != 0 {
            self.derived.store(self.derived.load(Relaxed).wrapping_sub(1), Release);
            wc.parent.store(0, Relaxed);
        }
        // The slot's caveats go with it: a block left behind would be
        // someone's, or its words the next occupant's.
        if let Some(b) = self.block(i, WarrantCell::block_of(m)) {
            b.wipe();
        }
        wc.expiry.store(0, Relaxed);
        wc.meta.store(0, Relaxed);
    }

    /// Slot `i` was just written occupied: raise the bound past it.
    #[inline(always)]
    fn note_used(&self, i: usize) {
        let n = u32::try_from(i + 1).expect("slot bound fits");
        if self.used.load(core::sync::atomic::Ordering::Relaxed) < n {
            self.used.store(n, core::sync::atomic::Ordering::Release);
        }
    }

    /// Forget the lookup cache's entry for (`kind`, `resource`): a slot
    /// lower than the one it names may now hold the key.
    #[inline(always)]
    fn uncache(&self, kind: CapType, resource: u32) {
        if LOOKUP_CACHE != 0 {
            let r = resource & IDX_MASK[(kind.raw() & 63) as usize];
            self.cache[cache_index(kind.raw(), r)].store(0, core::sync::atomic::Ordering::Relaxed);
        }
    }

    fn uncache_all(&self) {
        for e in self.cache.iter() {
            e.store(0, core::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Wipe every slot, generations included (a table handed to a new
    /// owner, `cap_store`'s claim and exit reset). The warrant cells are left
    /// as they were: nothing reads the warrant of a free slot, and every
    /// writer of a hot word (`grant_warranted`, `install_at`) stores the
    /// slot's warrant first. The caveat pool is wiped: a block is free iff its
    /// owner is 0.
    pub fn clear_all(&self) {
        // The send capabilities go too ([`senders`]): counted out before the
        // wipe, which keeps nothing to count from. Canary
        // `ipc-no-senders-wipe`: skipped.
        if self.senders.load(core::sync::atomic::Ordering::Relaxed) != 0 && !senders::canary_armed() {
            for (_, cell) in self.live() {
                self.note_sender(cell.word(), -1);
            }
        }
        self.senders.store(0, core::sync::atomic::Ordering::Relaxed);
        // So do the handles to minted trees, each its tree's reference.
        // Canary `minted-exit-kept-canary`: they are not counted out.
        if crate::file_cap::MINT_SLOTS != 0 && !cfg!(feature = "minted-exit-kept-canary") {
            for (_, cell) in self.live() {
                let w = cell.word();
                if CapSlotCell::w_occupied(w) {
                    Self::note_minted(w, -1);
                }
            }
        }
        // What was derived from a slot here stays (delete is not revoke): each
        // slot with children hands them on to its own parent, by a pending row
        // pushed while the slot is alive and committed once the wipe is
        // stored. `refused`: a slot that found no row to spare (or no domain):
        // its children are revoked.
        let key = self.owner.load(core::sync::atomic::Ordering::Relaxed);
        let (mut handed, mut refused) = (false, false);
        let (mut first_full, mut full_rows) = (None, 0u64);
        if self.kids.load(core::sync::atomic::Ordering::Relaxed) != 0 {
            for (i, cell) in self.live() {
                let w = cell.word();
                if CapSlotCell::w_occupied(w)
                    && self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & META_KIDS != 0
                {
                    match self.try_hand_on(i, w) {
                        Ok(()) => handed = true,
                        Err(full) => {
                            refused = true;
                            if let Some((from, _)) = full {
                                first_full.get_or_insert(from);
                                // Canary `forward-full-per-slot-canary`: one record a slot.
                                if cfg!(feature = "forward-full-per-slot-canary") {
                                    forward_full_record(key, from, 0);
                                }
                                full_rows += 1;
                            }
                        }
                    }
                }
            }
        }
        // One record for the whole wipe, not one per slot: the slot refs of
        // the first, and in the parent word how many were revoked.
        if let Some(from) = first_full {
            forward_full_record(key, from, full_rows);
        }
        self.kids.store(0, core::sync::atomic::Ordering::Relaxed);
        self.derived.store(0, core::sync::atomic::Ordering::Release);
        self.notices.store(0, core::sync::atomic::Ordering::Relaxed);
        self.weak_tid.store(0, core::sync::atomic::Ordering::Relaxed);
        self.shadow_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.receipt_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.opless_refused.store(0, core::sync::atomic::Ordering::Relaxed);
        self.quota_events.store(0, core::sync::atomic::Ordering::Relaxed);
        self.owner.store(0, core::sync::atomic::Ordering::Relaxed);
        self.zero_slots();
        self.drop_far(key);
        self.uncache_all();
        self.used.store(0, core::sync::atomic::Ordering::Release);
        self.free_from.store(0, core::sync::atomic::Ordering::Relaxed);
        self.parked.store(0, core::sync::atomic::Ordering::Relaxed);
        self.no_slot.store(0, core::sync::atomic::Ordering::Relaxed);
        self.restarts.store(0, core::sync::atomic::Ordering::Relaxed);
        // The wipe is stored: the rows take effect, and a slot with no row
        // revokes. The sweep is owed either way.
        if handed {
            forward_commit_domain(key);
        }
        if refused {
            forward_refused();
        }
    }

    /// Grant a fresh cap, returning a typed handle.
    ///
    /// Returns `None` if every slot is occupied (`TableFull`).
    pub fn grant<T: CapTarget>(&self, perms: CapPerms, resource: u32) -> Option<Cap<T>> {
        // Single allocation path shared with `grant_raw` on purpose: the
        // generation invariant (never 0, always bumped on reuse) is what makes
        // a stale handle detectable, and two copies of that arithmetic is how
        // it silently drifts. `T::TYPE` is never `Null`, so `grant_raw`'s
        // Null-kind refusal below can never fire on this path.
        self.grant_raw(T::TYPE, perms, resource).map(Cap::from_raw)
    }

    /// Kind-erased `grant`.
    ///
    /// **WHY kind-erased.** This used to also serve the ring-3 delegation
    /// path (`SYS_CAP_GRANT`, removed — boot-only caps,
    /// capability IPC), which read a runtime `CapKind` out of a grantor's slot and
    /// had no `T` to be generic over. That caller is gone, but `grant<T>`
    /// above still shares this allocation path on purpose: the generation
    /// invariant (never 0, always bumped on reuse) is what makes a stale
    /// handle detectable, and two copies of that arithmetic is how it
    /// silently drifts.
    ///
    /// Refuses `CapType::NULL`: occupancy is encoded *as* `kind != Null`
    /// ([`CapSlot::is_occupied`]), so writing a Null-kind slot would produce
    /// an entry that reads as free while its generation has already moved
    /// on — a torn slot. `T::TYPE` is never `Null`, so this can only fire on
    /// a caller passing runtime kind bits directly, which today is only the
    /// test in this module exercising the refusal itself.
    pub fn grant_raw(
        &self,
        kind: CapType,
        perms: CapPerms,
        resource: u32,
    ) -> Option<CapHandle> {
        self.grant_warranted(kind, perms, resource, CapExt::NONE, Warrant::ROOT)
    }

    /// [`grant_raw`](Self::grant_raw) with the slot's extension word
    /// (Kconfig CAP_SLOT_EXT; ignored when it is off) and its warrant.
    ///
    /// The warrant and the extension word are stored before the hot word that
    /// publishes the grant, behind a release fence, and the hot word with
    /// release: a lock-free [`ext_of`](Self::ext_of) or
    /// [`warrant_of`](Self::warrant_of) that sees the new generation sees
    /// them, and one that read older words sees the hot word change under it
    /// and retries nothing (it answers `None`). A warrant with a deadline sets
    /// the hot word's expiry flag.
    pub fn grant_warranted(
        &self,
        kind: CapType,
        perms: CapPerms,
        resource: u32,
        ext: CapExt,
        warrant: Warrant,
    ) -> Option<CapHandle> {
        if kind == CapType::NULL || kind.is_reserved() {
            return None;
        }
        if ext.rights_hi & !CapExt::KNOWN != 0 {
            return None;
        }
        let at = self.allocate(!warrant.caveats.is_empty())?;
        let handle = CapHandle::pack_checked(kind, u32::from(at.generation), at.slot)?;
        self.publish_grant(handle, CapSlot { ty: kind, perms, generation: at.generation, resource }, ext, warrant, at.block);
        Some(handle)
    }

    /// Fill the place found for a grant ([`Self::place`]).
    pub(crate) fn publish_grant(&self, handle: CapHandle, s: CapSlot, ext: CapExt, warrant: Warrant, block: u8) {
        let slot = handle.slot();
        let slot_idx = slot as usize;
        let warrant = self.admit_warrant(warrant);
        let flag = hot_flags(&warrant);
        if let Some(b) = self.block(slot_idx, block.into()) {
            b.fill(CaveatBlock::tag(slot_idx, s.generation), &warrant.caveats);
        }
        self.warrant(slot_idx).store(&warrant, block);
        if warrant.parent != 0 {
            let d = self.derived.load(core::sync::atomic::Ordering::Relaxed);
            self.derived.store(d.wrapping_add(1), core::sync::atomic::Ordering::Release);
        }
        if let Some(e) = self.ext(slot_idx) {
            e.store(ext.encode(), core::sync::atomic::Ordering::Relaxed);
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        let Some(cell) = self.cell(slot_idx) else { return };
        cell.0.store(CapSlotCell::encode(s) | flag, core::sync::atomic::Ordering::Release);
        self.note_sender(cell.word(), 1);
        Self::note_minted(cell.word(), 1);
        self.note_used(slot_idx);
        self.free_from.store(slot + 1, core::sync::atomic::Ordering::Relaxed);
        self.uncache(s.ty, s.resource);
    }

    /// Find the handle for a capability this table already holds.
    ///
    /// # Why this exists: 21 typed syscalls had no possible caller
    ///
    /// A capability minted at boot lands in the task's `CapTable` and the task
    /// has no way to learn the handle. `SYS_CAP_GRANT` was removed (owner
    /// decision, boot-only caps) and nothing replaced it with a
    /// *read* path, so of the thirty typed syscalls (528-557) only three
    /// return a handle they mint (`PORT_CREATE`, `SHM_CREATE`,
    /// `IORING_CREATE`) and six more are reachable through those. The other
    /// **twenty-one — every hardware family plus Port — had never been
    /// callable from ring 3**, with a green gate over all of them. That is the
    /// same class as a field promising a protection nothing applies, inverted:
    /// a protection applied that nothing can use.
    ///
    /// # This is a lookup, NOT a grant
    ///
    /// The distinction is the whole reason this is compatible with removing
    /// `SYS_CAP_GRANT`. It mints nothing, delegates nothing, and creates no
    /// authority: it answers "which handle names the GPIO(5) I already hold?"
    /// and, for a capability the table does not hold, `None`.
    ///
    /// **The security property, and the canary for it: a lookup that returns a
    /// handle for a capability you do not hold IS a mint.** Test it by asking
    /// for a resource index the table was never granted.
    ///
    /// # Deliberately NOT filtered by permissions or by degraded mode
    ///
    /// It returns whatever the holder holds, and `get` is what enforces the
    /// perms at use. Containment likewise belongs at
    /// use, not here: `get` returns `Contained` for a write while degraded
    /// mode is armed, and refusing to even name the capability would tell a
    /// task its authority was revoked when it was only suspended.
    ///
    /// # First match wins
    ///
    /// Nothing stops a table holding two slots with the same kind and
    /// resource — `grant_raw` does not dedupe. The lowest slot index is
    /// returned. Both name the same object, so the choice is arbitrary rather
    /// than wrong, but it is stated because the answer must not look unique
    /// when it is not.
    ///
    /// # Packed kinds: the query is the pool index
    ///
    /// For a kind [`objref::is_packed_kind`] names, `resource` is compared with
    /// the index half of the stored value. Ring 3 and the untyped releases know
    /// an object by its index; the generation is the kernel's. A handle whose
    /// object has since been freed or reused is still returned, and resolution
    /// answers `Stale` for it: the lookup mints nothing and decides nothing.
    pub fn lookup(&self, kind: CapType, resource: u32) -> Option<CapHandle> {
        if kind == CapType::NULL {
            // Occupancy is encoded AS `kind != Null`, so a Null query would
            // match every free slot. Refused for the same reason `grant_raw`
            // refuses to write one.
            return None;
        }
        // One word per slot: the kind byte and the resource's index half
        // compared in place (the packed-kind mask decided once, not per slot).
        let k = kind.raw();
        let mask = IDX_MASK[(k & 63) as usize];
        let hit = |w: u64| w as u8 == k && ((w >> 32) as u32) & mask == resource;
        let pack = |w: u64, i: usize| {
            let slot = CapSlotCell::decode(w);
            CapHandle::pack_checked(slot.ty, u32::from(slot.generation), u32::try_from(i).expect("slot index fits")).expect("handle fields fit")
        };
        // Kconfig CAP_LOOKUP_CACHE: the slot the last lookup of this key
        // found, checked against the slot itself.
        let ci = if LOOKUP_CACHE != 0 { cache_index(k, resource) } else { 0 };
        if LOOKUP_CACHE != 0 {
            let e = self.cache[ci].load(core::sync::atomic::Ordering::Relaxed);
            if e != 0 {
                let h = CapHandle::from_word(e as azos_abi::cap::HandleWord).unwrap_or(azos_abi::cap::CAP_NULL);
                if let Some(cell) = self.cell(h.slot() as usize) {
                    let w = cell.word();
                    if hit(w) && u32::from(CapSlotCell::w_generation(w)) == h.generation() {
                        return Some(h);
                    }
                }
            }
        }
        for (base, cells) in self.runs() {
            for (k, cell) in cells.iter().enumerate() {
                let w = cell.word();
                if hit(w) {
                    let h = pack(w, base + k);
                    if LOOKUP_CACHE != 0 {
                        self.cache[ci].store(h.to_word(), core::sync::atomic::Ordering::Relaxed);
                    }
                    return Some(h);
                }
            }
        }
        None
    }

    /// The lowest-slot capability of `kind` whose stored resource word, badge
    /// and rights satisfy `pred(resource, badge, perms)` (the badge is the extension
    /// word's, 0 for an unbadged slot or without Kconfig CAP_SLOT_EXT). For a
    /// query the resource word alone cannot answer: an endpoint capability
    /// names the endpoint by pool reference, and the kernel-hosted interface
    /// it belongs to and the resource its badge stands for are what a task
    /// asks by. Same rules as [`lookup`](Self::lookup): nothing is checked or
    /// minted, a freed object's handle is still returned.
    pub fn lookup_where(&self, kind: CapType, pred: impl FnMut(u32, u32, CapPerms) -> bool) -> Option<CapHandle> {
        self.handles_where(kind, pred).next()
    }

    /// The first capability [`Self::lookup_where`] would find that has not expired and was not revoked.
    pub fn usable_where(&self, kind: CapType, pred: impl FnMut(u32, u32, CapPerms) -> bool) -> Option<CapHandle> {
        self.handles_where(kind, pred).find(|&h| !self.is_void(h))
    }

    /// Every capability [`lookup_where`](Self::lookup_where) would match,
    /// lowest slot first: for a caller that resolves each in turn, because a
    /// match on the stored words says nothing of the caveats a use discharges
    /// (a path several held trees cover, one of which carries an op mask).
    pub fn handles_where<'a>(
        &'a self,
        kind: CapType,
        mut pred: impl FnMut(u32, u32, CapPerms) -> bool + 'a,
    ) -> impl Iterator<Item = CapHandle> + 'a {
        let k = kind.raw();
        self.live().filter_map(move |(i, cell)| {
            let w = cell.word();
            if w as u8 != k || k == CapType::NULL.raw() {
                return None;
            }
            let slot = CapSlotCell::decode(w);
            let h = CapHandle::pack_checked(slot.ty, u32::from(slot.generation), u32::try_from(i).expect("slot index fits")).expect("handle fields fit");
            let badge = self.ext_of(h).map_or(0, |e| e.badge);
            // The predicate decides authority (a send needs WRITE): it sees
            // what a use resolves with.
            pred((w >> 32) as u32, badge, CapSlotCell::w_perms(w)).then_some(h)
        })
    }

    /// Look up a typed cap and verify kind + generation + permissions, then
    /// apply degraded-mode containment.
    ///
    /// Returns the resource ID if the cap is valid; otherwise an error.
    ///
    /// **A use that names no op.** A capability whose warrant carries an
    /// [`caveat::OP_MASK`] is refused (`MissingPerms`): nothing says which op
    /// is being performed, so the mask cannot be discharged. The refusal
    /// leaves a receipt (`Rule::CapDenial`, a `Refuse`, per table at powers of
    /// two) that names the call site as one that does not carry its op.
    /// [`get_op`](Self::get_op) is the resolve for a use that does.
    #[wcet(20_us)]
    pub fn get<T: CapTarget>(
        &self,
        cap: Cap<T>,
        need: CapPerms,
    ) -> Result<u32, CapError> {
        // Degraded-mode containment. Applied AFTER the forgery checks
        // (a stale/wrong-kind/under-permissioned cap still fails first, so the
        // Kani forgery proofs are unchanged) and BEFORE the warrant's caveats
        // charge a count (see `resolve`). Denies write/actuation through any
        // user-task cap; READ stays live. Skipped entirely when not degraded.
        self.resolve(cap, need, Probe::Use(None), true)
    }

    /// [`get`](Self::get) without its containment step: the same forgery,
    /// kind and permission checks in the same order, and nothing else.
    ///
    /// **Who may call it.** Operations containment is not meant to stop, by
    /// design:
    ///
    /// * releasing an object the caller holds — `io_ring_destroy_cap`, and
    ///   `port_destroy_cap`, which names its op and so resolves through
    ///   [`get_op_uncontained`](Self::get_op_uncontained). Destroying stays
    ///   live the way closing a socket does, and still needs `WRITE`;
    /// * commanding a wheel — `motor_speed_cap_id`. The motor layer applies
    ///   the halt rule itself (`motor_set_reporting`: brake and coast
    ///   admitted, a direction change refused), so a stop is not refused one
    ///   level up while a drive is refused at the same place for both families.
    ///
    /// Every other `WRITE` resolves through `get` or `get_op`.
    ///
    /// `get` is this function plus containment, so the two cannot drift, and
    /// the Kani forgery proofs on `get` exercise every check here.
    #[inline]
    pub fn get_uncontained<T: CapTarget>(
        &self,
        cap: Cap<T>,
        need: CapPerms,
    ) -> Result<u32, CapError> {
        self.resolve(cap, need, Probe::Use(None), false)
    }

    /// [`get`](Self::get) for a use that names the op it performs (the
    /// `SYS_INVOKE` op word, or for a numbered syscall the class-only op of
    /// its class): the caveats of the slot's warrant are all discharged, an
    /// [`caveat::OP_MASK`] against `op`'s class included. `get` cannot answer
    /// for an op, so it refuses a capability that carries an op mask (and
    /// leaves a receipt, see [`get`](Self::get)).
    ///
    /// **Who calls it.** Every resolve of the syscall layer
    /// (`azos_syscall`): the typed handlers pass the op they are, the numbered
    /// syscalls the class-only op (`azos_syscall::invoke::class_op`) of the
    /// class they belong to. Releasing a handle is the `CTL` class ("makes or
    /// ends an object"), so a mask without it keeps the handle until the task
    /// exits.
    #[inline]
    pub fn get_op<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms, op: u16) -> Result<u32, CapError> {
        self.resolve(cap, need, Probe::Use(Some(op)), true)
    }

    /// [`get_op`](Self::get_op) for a slot with no warrant gate, from one load
    /// of its word: `None` when the slot has one (a deadline or a caveat, a
    /// `QUOTA` to charge), which only a resolve under the table's lock may
    /// evaluate.
    #[inline]
    pub fn get_op_ungated<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms, op: u16) -> Option<Result<u32, CapError>> {
        match self.resolve_word(cap, need, Probe::Ungated(op), true) {
            Ok(w) => (!CapSlotCell::w_expires(w)).then_some(Ok(CapSlotCell::w_resource(w))),
            Err(e) => Some(Err(e)),
        }
    }

    /// [`get_op`](Self::get_op) for an op of the network that names an address
    /// or a port or makes an object, and what of its warrant the caller must
    /// hold the address to and the object keeps. Every other resolve refuses an
    /// op that names an address on a capability with a scope. Under the table's
    /// lock. `contain` as in [`get`](Self::get).
    pub fn get_op_scoped<T: CapTarget>(
        &self, cap: Cap<T>, need: CapPerms, op: u16, contain: bool,
    ) -> Result<(u32, crate::cap_store::net_scope::Under), CapError> {
        let w = self.resolve_word(cap, need, Probe::Scoped(op), contain)?;
        let warrant = if CapSlotCell::w_expires(w) { self.warrant_of(cap.raw()).ok_or(CapError::Stale)? } else { Warrant::ROOT };
        Ok((CapSlotCell::w_resource(w), crate::cap_store::net_scope::Under::of(&warrant)))
    }

    /// [`get_op`](Self::get_op) without its containment step, as
    /// [`get_uncontained`](Self::get_uncontained) is to [`get`](Self::get).
    #[inline]
    pub fn get_op_uncontained<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms, op: u16) -> Result<u32, CapError> {
        self.resolve(cap, need, Probe::Use(Some(op)), false)
    }

    /// The first resolve of a call to an endpoint: [`get`](Self::get), except
    /// that a `QUOTA` is not charged. The second value is `true` when the
    /// capability's warrant carries caveats, so that a quota may be pending:
    /// the caller that finds the destination is a task charges it
    /// ([`charge_call`](Self::charge_call)); a hosted interface charges it in
    /// `khost::admit`, where the op is known.
    #[inline]
    pub fn get_call<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms) -> Result<(u32, bool), CapError> {
        let w = self.resolve_word(cap, need, Probe::Call, true)?;
        Ok((CapSlotCell::w_resource(w), CapSlotCell::w_expires(w)))
    }

    /// [`get_uncontained`](Self::get_uncontained) for a call to an endpoint the
    /// kernel hosts: the same checks, except that an [`caveat::OP_MASK`] is
    /// not refused. A call names its op in the request, which is decoded after
    /// the capability resolves, so the mask is held against it there
    /// ([`hosted_op_mask`](Self::hosted_op_mask)); the caller of this function
    /// owes that check, and every other caveat (deadline, quota, receipt) is
    /// already evaluated here.
    #[inline]
    pub fn get_hosted_uncontained<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms) -> Result<u32, CapError> {
        self.resolve(cap, need, Probe::Hosted, false)
    }

    /// Everything `khost::admit` reads of the endpoint capability `handle`
    /// names, from one load of its slot word: the rights, the extension word,
    /// the op mask ([`hosted_op_mask`](Self::hosted_op_mask)) and whether the
    /// warrant has a gate. `Stale` for a handle that is not live, `Revoked`
    /// for one whose delegation chain is revoked, as [`resolve`](Self::resolve)
    /// refuses it; a gated warrant is held to the checks of
    /// [`get_hosted_uncontained`](Self::get_hosted_uncontained) at this load.
    #[inline(always)]
    pub fn hosted_view(&self, handle: CapHandle) -> Result<HostedView, CapError> {
        use core::sync::atomic::{fence, Ordering};
        let i = handle.slot() as usize;
        let cell = self.cell(i).ok_or(CapError::Stale)?;
        let revoking = revocation_in_flight();
        let w = cell.word();
        if !CapSlotCell::w_occupied(w) || u32::from(CapSlotCell::w_generation(w)) != handle.generation() {
            return Err(CapError::Stale);
        }
        if revoking && !self.chain_alive(i, w) {
            return Err(CapError::Revoked);
        }
        let gated = CapSlotCell::w_expires(w);
        if gated {
            self.gate(i, w, Probe::Hosted)?;
        }
        let ext = match self.ext(i) {
            None => CapExt::NONE,
            Some(e) => {
                let x = e.load(Ordering::Relaxed);
                fence(Ordering::Acquire);
                if cell.word() != w {
                    return Err(CapError::Stale);
                }
                CapExt::decode(x)
            }
        };
        let ops = if gated { self.hosted_op_mask(handle) } else { u64::MAX };
        Ok(HostedView { rights: CapSlotCell::w_perms(w), ext, ops, gated, endpoint: CapSlotCell::w_ty_is(w, ty::ENDPOINT) })
    }

    /// The IDL ops (bit n = op n of the interface, counted from 1) a call
    /// through the endpoint capability `handle` may name: every `OP_MASK`
    /// caveat of its warrant, intersected. All ones for a capability with
    /// none (one load of the slot word, which is all the call pays; the
    /// bits are IDL ops, not op classes, so an endpoint's op 10 is open
    /// without a mask and per-kind classes go through `get_op`). None for
    /// a handle that is not live and for a caveat block the slot does not own
    /// (fail closed).
    #[inline]
    pub fn hosted_op_mask(&self, handle: CapHandle) -> u64 {
        let Some(w) = self.peek_word(handle) else { return 0 };
        if !CapSlotCell::w_expires(w) {
            return u64::MAX;
        }
        let Some(wr) = self.warrant_of(handle) else { return 0 };
        wr.caveats.op_mask().unwrap_or(u64::MAX)
    }

    /// Whether a call of method `op` of a kernel-hosted interface would be admitted through `handle` with `need`:
    /// the possession check that asks what the use would ask. Charges no quota.
    pub fn hosted_admits(&self, handle: CapHandle, need: CapPerms, op: u16) -> bool {
        !self.is_void(handle)
            && self.hosted_view(handle).is_ok_and(|v| v.endpoint && v.rights.contains(need) && v.admits(op))
    }

    // REQ-002 REQ-003 REQ-004 REQ-017
    /// The checks of [`get_uncontained`](Self::get_uncontained), for the use
    /// `probe` describes; `contain` adds the degraded-mode denial of a
    /// `WRITE` (the step `get` has over `get_uncontained`).
    #[inline(always)]
    fn resolve<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms, probe: Probe, contain: bool) -> Result<u32, CapError> {
        self.resolve_word(cap, need, probe, contain).map(CapSlotCell::w_resource)
    }

    /// [`resolve`](Self::resolve), answering the slot word the checks passed.
    #[inline(always)]
    fn resolve_word<T: CapTarget>(&self, cap: Cap<T>, need: CapPerms, probe: Probe, contain: bool) -> Result<u64, CapError> {
        if cap.is_null() {
            return Err(CapError::Stale);
        }
        let raw = cap.raw();
        let slot_idx = raw.slot() as usize;
        // The slot field is 9 bits, wider than the table on edge/embedded:
        // the index is masked so a mispredicted check cannot read the next
        // task's table (Spectre v1, [`Self::cell`]).
        let Some(cell) = self.cell(slot_idx) else {
            return Err(CapError::Stale);
        };
        // Before the word (`revocation_in_flight`).
        let revoking = revocation_in_flight();
        #[cfg(test)]
        between_loads::run();
        // One load: the checks below see one version of the slot.
        let w = cell.word();
        match slot_word::check(w, u16::try_from(raw.generation()).expect("slot generation fits"), Some(T::TYPE), need) {
            Ok(()) => {}
            Err(slot_word::Refusal::Stale) => return Err(self.stale()),
            Err(slot_word::Refusal::WrongKind) => return Err(CapError::WrongKind),
            Err(slot_word::Refusal::MissingPerms) => {
                if CapSlotCell::w_weak(w) {
                    self.shadow_refusal(raw, w, need);
                }
                return Err(CapError::MissingPerms);
            }
        }
        // A capability derived from one that was revoked fails the same way
        // before the sweep frees it. Two loads while no revocation is in
        // flight; the walk of the parent chain only while one is.
        if revoking && !self.chain_alive(slot_idx, w) {
            return Err(CapError::Revoked);
        }
        // Containment comes before the warrant: a use refused for it must not
        // have taken a count.
        if contain && need.contains(CapPerms::WRITE) && degraded_active() {
            return Err(CapError::Contained);
        }
        // A warrant past its deadline, or whose caveats this use does not
        // discharge, fails last: a use that took a count (QUOTA) is one every
        // other check passed. One test of the word for the slot with neither.
        self.use_gate(slot_idx, w, probe)?;
        Ok(w)
    }

    // REQ-002
    /// Is every ancestor of the occupant `w` of slot `i` still alive? Walks the
    /// parent chain: each link is a reference (domain key, slot, generation)
    /// that [`crate::cap_store::warrant_step`] resolves to the ancestor's own
    /// parent, `None` once an ancestor's slot was freed, re-granted or its
    /// domain replaced. A root has no chain.
    ///
    /// **Bound.** A chain has at most [`WARRANT_DEPTH_MAX`] links below its
    /// root (a derive past it is refused), so the walk takes at most that many
    /// steps (8 by default, 4 on embedded), each three loads (the table's
    /// owner, the ancestor's slot word twice, its parent word) and the
    /// domain-key lookup. A walk that has not reached the root after the
    /// bound is a corrupt chain and fails closed. Reads only: the slot is
    /// freed, and its holder told, by the sweep.
    #[cold]
    #[inline(never)]
    fn chain_alive(&self, i: usize, w: u64) -> bool {
        use core::sync::atomic::Ordering;
        // After the caller's Relaxed load of `w`: a stale 0 would pass as a root.
        core::sync::atomic::fence(Ordering::Acquire);
        let mut p = self.warrant(i).parent.load(Ordering::Relaxed);
        // The parent word belongs to the occupant `w` names: the slot did not
        // change between the two reads (generations never repeat). A root's 0
        // is checked the same way: a wiped word reads 0.
        core::sync::atomic::fence(Ordering::Acquire);
        if self.word(i) != w {
            return false;
        }
        if p == 0 {
            return true;
        }
        for _ in 0..WARRANT_DEPTH_MAX {
            match crate::cap_store::warrant_step(p) {
                Some(0) => return true,
                Some(next) => p = next,
                None => return false,
            }
        }
        false
    }

    /// The parent reference of the occupant of slot `slot` if it holds
    /// generation `generation`, else `None`: one link of the chain walk
    /// ([`Self::chain_alive`]), for a reference whose domain still owns this
    /// table. 0 is a root.
    #[inline]
    pub fn parent_of(&self, slot: u16, generation: u16) -> Option<u64> {
        use core::sync::atomic::Ordering;
        let cell = self.cell(slot as usize)?;
        let w1 = cell.word();
        if !CapSlotCell::w_occupied(w1) || CapSlotCell::w_generation(w1) != generation {
            return None;
        }
        #[cfg(test)]
        between_loads::run_step();
        let p = self.warrant(slot as usize).parent.load(Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::Acquire);
        (cell.word() == w1).then_some(p)
    }

    /// The warrant depth of the occupant of slot `slot` if it holds
    /// generation `generation`, else `None`: what a child re-parented under it
    /// ([`Self::sweep_dead`]) is one deeper than. Lock-free, like
    /// [`Self::parent_of`].
    #[inline]
    pub fn depth_of(&self, slot: u16, generation: u16) -> Option<u8> {
        use core::sync::atomic::Ordering;
        let cell = self.cell(slot as usize)?;
        let w1 = cell.word();
        if !CapSlotCell::w_occupied(w1) || CapSlotCell::w_generation(w1) != generation {
            return None;
        }
        let m = self.warrant(slot as usize).meta.load(Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::Acquire);
        (cell.word() == w1).then_some(((m >> META_DEPTH_SHIFT) & 0xf) as u8)
    }

    /// The refusal for a handle that names no live slot: `Revoked` if the
    /// sweep revoked a slot of this table that nobody has been told of yet
    /// (one notice taken), else `Stale`. Out of line: the refusal path only.
    #[cold]
    #[inline(never)]
    fn stale(&self) -> CapError {
        use core::sync::atomic::Ordering::Relaxed;
        match self.notices.fetch_update(Relaxed, Relaxed, |n| n.checked_sub(1)) {
            Ok(_) => CapError::Revoked,
            Err(_) => CapError::Stale,
        }
    }

    /// Record that the sweep revoked a slot of this table (under its lock):
    /// the holder is told by the next refusal of a dead handle, whichever it is.
    #[inline]
    pub fn post_notice(&self) {
        let _ = self.notices.fetch_update(
            core::sync::atomic::Ordering::Relaxed,
            core::sync::atomic::Ordering::Relaxed,
            |n| Some(n.saturating_add(1)),
        );
    }

    /// The slot word `w` of slot `i` is neither past its deadline nor
    /// exhausted (one test of the word for a slot with neither a deadline nor a
    /// caveat), nor derived from a revoked capability (`revoking`: the
    /// caller's [`revocation_in_flight`], asked before it loaded `w`). For the
    /// presence tests: a capability whose warrant ended or whose ancestor was
    /// revoked is not held. Presence charges nothing and names no op.
    #[inline(always)]
    fn usable(&self, i: usize, w: u64, revoking: bool) -> bool {
        self.usable_as(i, w, revoking, Probe::Held)
    }

    /// The chain is asked before the gate, so a use is not charged on a revoked capability.
    #[inline(always)]
    fn usable_as(&self, i: usize, w: u64, revoking: bool, probe: Probe) -> bool {
        (!revoking || self.chain_alive(i, w)) && self.use_gate(i, w, probe).is_ok()
    }

    #[inline(always)]
    fn use_gate(&self, i: usize, w: u64, probe: Probe) -> Result<(), CapError> {
        if let Probe::Use(Some(op)) | Probe::Continue(op) | Probe::Ungated(op) = probe.plain() {
            let class = op_class(op);
            if is_per_kind_class(class) {
                let kind = slot_word::ty(w).kind() as u8;
                if op_kind(op) != kind || class_registry::name_of(kind, class).is_none() {
                    return Err(CapError::MissingPerms);
                }
            }
        }
        if CapSlotCell::w_expires(w) {
            if matches!(probe, Probe::Ungated(_)) {
                return Ok(());
            }
            self.gate(i, w, probe)?;
        } else if Self::per_kind_use(probe) {
            self.opless_refusal(slot_word::ty(w), azos_decision::Verdict::Deny);
            return Err(CapError::MissingPerms);
        }
        Ok(())
    }

    /// Classes 10..=15, the escape class included, need an explicit mask.
    #[inline(always)]
    fn per_kind_use(probe: Probe) -> bool {
        matches!(probe.plain(), Probe::Use(Some(op)) | Probe::Continue(op) | Probe::Ungated(op) if is_per_kind_class(op_class(op))
            && (op_class(op) != CLASS_ESCAPE || !cfg!(feature = "escape-class-open-canary")))
    }

    /// Does the warrant of slot `i`, whose hot word `w` carries the gate flag,
    /// allow `probe`? Its deadline first, then every caveat: all must hold. A
    /// use also needs the kinds the resolve cannot evaluate (NODE,
    /// DECLASSIFY) to be absent, an OP_MASK to be discharged by an op
    /// ([`get_op`](Self::get_op)), a RECEIPT to hold against the receipt
    /// index ([`set_receipt_probe`]; a refusal is recorded), and takes one
    /// count from each QUOTA, the last thing it does; presence
    /// ([`Probe::Held`]) skips those four. A DECLASSIFY already spent is
    /// `Revoked` for both; an unspent one is not touched here
    /// ([`take_declassify`](Self::take_declassify) spends it).
    ///
    /// Errors: `Revoked` for a deadline reached, a quota spent or a caveat
    /// block that is not the slot's (the slot was freed under a lock-free
    /// reader); `Spent` while the reservation of a WINDOW has no budget;
    /// `MissingPerms` for a use the caveats do not allow.
    #[cold]
    #[inline(never)]
    fn gate(&self, i: usize, w: u64, probe: Probe) -> Result<(), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        // `w` was loaded Relaxed: without this fence the side loads below may
        // run before it and read what a free of the previous occupant wiped.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let e = self.warrant(i).expiry.load(Relaxed);
        if e != 0 && now_ns() >= e {
            return Err(CapError::Revoked);
        }
        let Some(blk) = self.owned_block(i, w)? else {
            if Self::per_kind_use(probe) {
                self.opless_refusal(CapSlotCell::decode(w).ty, azos_decision::Verdict::Deny);
                return Err(CapError::MissingPerms);
            }
            return self.stable_after(i, w);
        };
        #[cfg(test)]
        between_loads::run_late();
        if CANARY_SKIP_CAVEATS.load(Relaxed) {
            return Ok(());
        }
        let m = blk.meta.load(Relaxed);
        let mut charge = 0u8;
        let mut masked = false;
        let scoped = matches!(probe, Probe::Scoped(_));
        let probe = probe.plain();
        for j in 0..CaveatBlock::count(m) {
            let arg = blk.arg[j].load(Relaxed);
            match (CaveatBlock::kind(m, j), probe) {
                (caveat::EXPIRY, _) if now_ns() >= arg => return Err(CapError::Revoked),
                // A call's quota is decided where its op is known (`Probe::Call`,
                // `Probe::Hosted`): not here.
                (caveat::QUOTA, Probe::Call | Probe::Hosted) => {}
                (caveat::QUOTA, p) if p.is_use() => {
                    if quota::left(arg, now_ms()) == 0 {
                        self.quota_event(j, arg, QUOTA_SPENT);
                        return Err(quota::spent_error(arg));
                    }
                    if !matches!(p, Probe::Continue(_)) { charge |= 1 << j; }
                }
                (caveat::QUOTA, _) if quota::left(arg, now_ms()) == 0 => return Err(CapError::Revoked),
                (caveat::DECLASSIFY, _) if arg == 0 => return Err(CapError::Revoked),
                (caveat::OP_MASK, Probe::Use(Some(op)) | Probe::Continue(op)) if arg >> op_class(op) & 1 == 0 => {
                    return Err(CapError::MissingPerms);
                }
                (caveat::OP_MASK, Probe::Use(None) | Probe::Call) => {
                    self.opless_refusal(CapSlotCell::decode(w).ty, azos_decision::Verdict::Refuse);
                    return Err(CapError::MissingPerms);
                }
                (caveat::OP_MASK, Probe::Use(Some(_)) | Probe::Continue(_)) => masked = true,
                // The call has no op yet: `khost::admit` holds it to the mask.
                (caveat::OP_MASK, Probe::Hosted) => {}
                (caveat::RECEIPT, p) if p.is_use() => {
                    if let Err((cause, age, limit)) = receipt_held(arg) {
                        self.receipt_refusal(arg, cause, age, limit);
                        return Err(CapError::MissingPerms);
                    }
                }
                (caveat::WINDOW, p) if p.is_use() => window_held(arg)?,
                // The caller holds the address to it, or the op names none.
                (caveat::NET, _) if scoped => {}
                (caveat::NET, Probe::Use(Some(op)) | Probe::Continue(op))
                    if op_kind(op) == azos_abi::cap::CapKind::Net as u8 && !azos_abi::invoke::net_op_names_address(op) => {}
                (k, p) if p.is_use() && !caveat::evaluated(k) => return Err(CapError::MissingPerms),
                _ => {}
            }
        }
        if !masked && Self::per_kind_use(probe) {
            self.opless_refusal(CapSlotCell::decode(w).ty, azos_decision::Verdict::Deny);
            return Err(CapError::MissingPerms);
        }
        self.take_quotas(i, w, blk, charge, |_, c| c.fetch_update(Relaxed, Relaxed, |a| quota::take(a, now_ms())).map(|_| ()))
    }

    /// The occupant `w` of slot `i` still holds the slot, so what was read of
    /// its warrant and caveat block since `w` was loaded is its own: a free
    /// clears the word before it wipes either (`release_warrant`), and a live
    /// occupant's word never changes. A reader that raced a free and read
    /// wiped words finds the word changed here (`Stale`, or `Revoked` when a
    /// notice is owed). Called after the last side-table load, before `Ok`
    /// and before a charge.
    #[inline(always)]
    fn stable_after(&self, i: usize, w: u64) -> Result<(), CapError> {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        (cfg!(feature = "caveat-read-no-recheck-canary") || self.word(i) == w).then_some(()).ok_or_else(|| self.stale())
    }

    /// Keep `blk` the block of the occupant `w` of slot `i` while the caller takes from it, unless the slot changed
    /// already. A free may still wipe it (a take then finds 0), but no grant fills it, so what is taken is never
    /// another capability's: an op mask with one taken from it would allow other ops.
    fn hold<'a>(&self, i: usize, w: u64, blk: &'a CaveatBlock) -> Result<Held<'a>, CapError> {
        self.stable_after(i, w)?;
        let owner = blk.owner.fetch_add(CaveatBlock::TAKER, core::sync::atomic::Ordering::Acquire) % CaveatBlock::TAKER;
        let held = Held(blk);
        if owner != CaveatBlock::tag(i, CapSlotCell::w_generation(w)) && !cfg!(feature = "caveat-read-no-recheck-canary") {
            return Err(self.stale());
        }
        #[cfg(test)]
        between_loads::run_held();
        Ok(held)
    }

    /// Takes one use from each `QUOTA` caveat of `mask` for the occupant `w`
    /// of slot `i`, all or none: a spent one gives back the uses already taken.
    fn take_quotas(
        &self,
        i: usize,
        w: u64,
        blk: &CaveatBlock,
        mask: u8,
        take: impl Fn(usize, &core::sync::atomic::AtomicU64) -> Result<(), u64>,
    ) -> Result<(), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        if mask == 0 {
            return self.stable_after(i, w);
        }
        let _held = self.hold(i, w, blk)?;
        for j in 0..CAVEATS_MAX {
            if mask >> j & 1 == 0 {
                continue;
            }
            if let Err(a) = take(j, &blk.arg[j]) {
                for k in (0..j).filter(|k| mask >> k & 1 != 0) {
                    let _ = blk.arg[k].fetch_update(Relaxed, Relaxed, quota::give_back);
                }
                self.quota_event(j, a, QUOTA_SPENT);
                return Err(quota::spent_error(a));
            }
        }
        Ok(())
    }

    /// The caveat block of the occupant `w` of slot `i`: `None` without
    /// caveats, `Revoked` for a block that is no longer the slot's.
    fn owned_block(&self, i: usize, w: u64) -> Result<Option<&CaveatBlock>, CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        let Some(blk) = self.block(i, WarrantCell::block_of(self.warrant(i).meta.load(Relaxed))) else {
            return Ok(None);
        };
        if !blk.is_of(CaveatBlock::tag(i, CapSlotCell::w_generation(w))) {
            return Err(CapError::Revoked);
        }
        Ok(Some(blk))
    }

    /// The block of the occupant `w` of slot `i` if it carries caveats and is
    /// the slot's own, for the charges that happen after the resolve.
    fn caveat_block(&self, i: usize, w: u64) -> Option<&CaveatBlock> {
        self.owned_block(i, w).ok().flatten()
    }

    /// Take one use from every `QUOTA` caveat of the live slot `handle` names
    /// (a call whose op is known to cost one). `Ok` for a handle whose warrant
    /// has no quota; `Revoked` and a `Rule::CapQuota` record naming the caveat
    /// for a spent one (the others were looked at first: a refused use takes
    /// nothing from the quotas beside it); `Stale` for a handle that is not
    /// live, `Revoked` for one whose caveats were freed under it. **Receipt before effect, not after:** the count is of attempts
    /// that passed the quota, not of effects that landed.
    pub fn charge_use(&self, handle: CapHandle) -> Result<(), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        let i = handle.slot() as usize;
        let w = self.peek_word(handle).ok_or(CapError::Stale)?;
        if !CapSlotCell::w_expires(w) || CANARY_SKIP_CAVEATS.load(Relaxed) {
            return Ok(());
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
        let Some(blk) = self.owned_block(i, w)? else { return self.stable_after(i, w) };
        let m = blk.meta.load(Relaxed);
        let now = now_ms();
        let mut seen = [0u64; CAVEATS_MAX];
        let mut mask = 0u8;
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::QUOTA {
                let a = blk.arg[j].load(Relaxed);
                seen[j] = a;
                mask |= 1 << j;
                if quota::left(a, now) == 0 {
                    self.quota_event(j, a, QUOTA_SPENT);
                    return Err(quota::spent_error(a));
                }
            }
        }
        // Another hart's use lands here, for the host tests.
        #[cfg(test)]
        between_loads::run();
        self.take_quotas(i, w, blk, mask, |j, c| {
            // Canary `quota-racy-canary`: the take is a load and a store, so
            // two users that both saw the last count both pass.
            if cfg!(feature = "quota-racy-canary") {
                let a = seen[j];
                quota::take(a, now_ms()).map(|n| c.store(n, Relaxed)).ok_or(a)
            } else {
                c.fetch_update(Relaxed, Relaxed, |a| quota::take(a, now_ms())).map(|_| ())
            }
        })
    }

    /// Give back one use to every `QUOTA` caveat of the live slot `handle`
    /// names: a count goes up by one, a window's budget by one up to its limit
    /// (a compare-and-swap, so it never carries into the other fields). For a
    /// call [`charge_call`](Self::charge_call) was taken for and that was then
    /// not made.
    pub fn refund_use(&self, handle: CapHandle) {
        use core::sync::atomic::Ordering::Relaxed;
        let i = handle.slot() as usize;
        let Some(w) = self.peek_word(handle).filter(|&w| CapSlotCell::w_expires(w)) else { return };
        let Some(blk) = self.caveat_block(i, w) else { return };
        let m = blk.meta.load(Relaxed);
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::QUOTA {
                let _ = blk.arg[j].fetch_update(Relaxed, Relaxed, quota::give_back);
            }
        }
    }

    /// Can the `QUOTA` caveats of the live slot `handle` be handed to a copy
    /// ([`split_quota_for_copy`](Self::split_quota_for_copy))? A window quota
    /// is a rate, which a copy cannot share: `MissingPerms`. A count that is
    /// spent: `Revoked`. Looks only; the take may still lose a race.
    pub fn quota_copy_check(&self, handle: CapHandle) -> Result<(), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        let i = handle.slot() as usize;
        let w = self.peek_word(handle).ok_or(CapError::Stale)?;
        if !CapSlotCell::w_expires(w) {
            return Ok(());
        }
        let Some(blk) = self.caveat_block(i, w) else { return Ok(()) };
        let m = blk.meta.load(Relaxed);
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::QUOTA {
                let a = blk.arg[j].load(Relaxed);
                if quota::is_window(a) {
                    return Err(CapError::MissingPerms);
                }
                if a == 0 {
                    self.quota_event(j, a, QUOTA_SPENT);
                    return Err(CapError::Revoked);
                }
            }
        }
        Ok(())
    }

    /// The caveats `copy` (a derive's, which starts with the source's list
    /// by value) must carry for a copy of the live slot `handle`: each count
    /// `QUOTA` the source holds is TAKEN from it, atomically (a swap to 0), and
    /// is the copy's whole budget, so N copies never make N times the quota.
    /// `MissingPerms` for a window quota, `Revoked` (nothing taken) for a count
    /// that is already spent. The amounts taken come back for
    /// [`refund_quota_copy`](Self::refund_quota_copy) when the copy is not
    /// installed. Canary `quota-copy-no-debit-canary`: the copy gets the
    /// source's count and the source keeps it.
    pub fn split_quota_for_copy(
        &self,
        handle: CapHandle,
        mut copy: Caveats,
    ) -> Result<(Caveats, [u64; CAVEATS_MAX]), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        let mut taken = [0u64; CAVEATS_MAX];
        if cfg!(feature = "quota-copy-no-debit-canary") {
            return Ok((copy, taken));
        }
        self.quota_copy_check(handle)?;
        let i = handle.slot() as usize;
        let Some(cell) = self.cell(i) else { return Err(CapError::Stale) };
        let w = cell.word();
        let Some(blk) = self.caveat_block(i, w) else { return Ok((copy, taken)) };
        let m = blk.meta.load(Relaxed);
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) != caveat::QUOTA {
                continue;
            }
            let got = blk.arg[j].swap(0, Relaxed);
            if got == 0 || quota::is_window(got) {
                // Lost a race with a use or a window (nothing but the gate
                // writes a quota): give back what this call took and refuse.
                if got != 0 {
                    blk.arg[j].store(got, Relaxed);
                }
                self.refund_quota_copy(handle, &taken);
                return Err(if got == 0 { CapError::Revoked } else { CapError::MissingPerms });
            }
            taken[j] = got;
            if let Some(c) = copy.list.get_mut(j) {
                if c.kind == caveat::QUOTA {
                    c.arg = got;
                }
            }
        }
        Ok((copy, taken))
    }

    /// Give back to the live slot `handle` what [`split_quota_for_copy`](Self::split_quota_for_copy)
    /// took, for a copy that was not installed.
    pub fn refund_quota_copy(&self, handle: CapHandle, taken: &[u64; CAVEATS_MAX]) {
        use core::sync::atomic::Ordering::Relaxed;
        let i = handle.slot() as usize;
        let Some(w) = self.peek_word(handle) else { return };
        let Some(blk) = self.caveat_block(i, w) else { return };
        for (j, &t) in taken.iter().enumerate() {
            if t != 0 {
                blk.arg[j].fetch_add(t, Relaxed);
            }
        }
    }

    /// [`charge_use`](Self::charge_use) for a call to an endpoint a task
    /// serves, after [`get_call`](Self::get_call) reported a pending quota.
    #[inline]
    pub fn charge_call(&self, handle: CapHandle) -> Result<(), CapError> {
        self.charge_use(handle)
    }

    /// The charge of a call to an interface the kernel hosts, decided where
    /// the op is known (`azos_syscall::khost::admit`). An op the IDL declares
    /// `#[idempotent]` (`idempotent`) takes nothing and is never refused by a
    /// quota: it changes nothing a quota would be spent on. An interface whose
    /// effects are charged one by one ([`charge_effect`](Self::charge_effect))
    /// takes nothing here either (`per_effect`). Every other op takes one use.
    #[inline(always)]
    pub fn charge_hosted(
        &self,
        handle: CapHandle,
        idempotent: impl FnOnce() -> bool,
        per_effect: impl FnOnce() -> bool,
    ) -> Result<(), CapError> {
        // A capability with no warrant gate has no quota: one test of the slot
        // word, and the two questions below are never asked.
        // Canary `quota-hosted-eager-canary`: both are asked first, as when they
        // were looked up for every call.
        let (idempotent, per_effect) = if cfg!(feature = "quota-hosted-eager-canary") {
            let (i, p) = (idempotent(), per_effect());
            (alloc_free_bool(i), alloc_free_bool(p))
        } else {
            return if !CapSlotCell::w_expires(self.slot_word(handle)) {
                Ok(())
            } else {
                self.charge_hosted_gated(handle, idempotent, per_effect)
            };
        };
        if !CapSlotCell::w_expires(self.slot_word(handle)) {
            return Ok(());
        }
        self.charge_hosted_gated(handle, idempotent, per_effect)
    }

    /// [`charge_hosted`](Self::charge_hosted) for a capability the caller has
    /// seen carries the gate flag ([`HostedView::gated`]).
    #[inline(always)]
    pub fn charge_hosted_gated(
        &self,
        handle: CapHandle,
        idempotent: impl FnOnce() -> bool,
        per_effect: impl FnOnce() -> bool,
    ) -> Result<(), CapError> {
        // Canary `quota-idempotent-charged-canary`: a query is charged like any op.
        if (idempotent() && !cfg!(feature = "quota-idempotent-charged-canary")) || per_effect() {
            return Ok(());
        }
        self.charge_use(handle)
    }

    /// Charge one effect of an actuator to the `QUOTA` caveats of the live
    /// slot `handle` names. A reversible effect (`safe` false) takes one from
    /// each, and is refused (`Revoked`, a `Rule::CapQuota` record naming the
    /// caveat) when one is spent. A `Safe` effect, one that moves the device
    /// toward its safe state, takes nothing and is NEVER refused: when a
    /// quota is already spent it goes through and the overrun is recorded
    /// (verdict `Admit`).
    pub fn charge_effect(&self, handle: CapHandle, safe: bool) -> Result<(), CapError> {
        use core::sync::atomic::Ordering::Relaxed;
        // Canary `quota-stop-refused-canary`: a stop is charged like any effect.
        if !safe || cfg!(feature = "quota-stop-refused-canary") {
            return self.charge_use(handle);
        }
        let i = handle.slot() as usize;
        let Some(w) = self.peek_word(handle).filter(|&w| CapSlotCell::w_expires(w)) else { return Ok(()) };
        let Some(blk) = self.caveat_block(i, w) else { return Ok(()) };
        let m = blk.meta.load(Relaxed);
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::QUOTA {
                let a = blk.arg[j].load(Relaxed);
                if quota::left(a, now_ms()) == 0 {
                    self.quota_event(j, a, QUOTA_OVERRUN);
                }
            }
        }
        Ok(())
    }

    /// A `QUOTA` caveat refused a use (`cause` [`QUOTA_SPENT`]) or a stop went
    /// through a spent one ([`QUOTA_OVERRUN`]): counted per table and recorded
    /// when the count is a power of two (`Rule::CapQuota`, a `Refuse` or, for
    /// an overrun, an `Admit`: a receipt on the durable path), naming the
    /// caveat's index, kind and what it had left. Out of line: the refusal path
    /// only.
    #[cold]
    #[inline(never)]
    fn quota_event(&self, j: usize, arg: u64, cause: u64) {
        use core::sync::atomic::Ordering::Relaxed;
        if CANARY_QUOTA_SILENT.load(Relaxed) {
            return;
        }
        let cause = if cause == QUOTA_SPENT && quota::is_window(arg) { QUOTA_WINDOW } else { cause };
        let n = self.quota_events.fetch_add(1, Relaxed).wrapping_add(1);
        if n.is_power_of_two() {
            azos_decision::record(
                azos_decision::Rule::CapQuota,
                if cause == QUOTA_OVERRUN { azos_decision::Verdict::Admit } else { azos_decision::Verdict::Refuse },
                self.owner.load(Relaxed),
                [
                    caveat::QUOTA as u64 | (j as u64) << 8 | cause << 16,
                    quota::left(arg, now_ms()),
                    quota::limit(arg),
                ],
            );
        }
    }

    /// The caveats of the occupant (generation `gen`) of slot `i`, whose
    /// warrant meta word is `m`; `None` if its block is not the slot's.
    fn caveats_of(&self, i: usize, gen: u16, m: u64) -> Option<Caveats> {
        use core::sync::atomic::Ordering::Relaxed;
        let Some(blk) = self.block(i, WarrantCell::block_of(m)) else {
            return Some(Caveats::NONE);
        };
        if !blk.is_of(CaveatBlock::tag(i, gen)) {
            return None;
        }
        let bm = blk.meta.load(Relaxed);
        (0..CaveatBlock::count(bm)).try_fold(Caveats::NONE, |c, j| {
            c.with(Caveat::new(CaveatBlock::kind(bm, j), blk.arg[j].load(Relaxed))).ok()
        })
    }

    /// Give `c`, the caveats of slot `i`, a block owned by `tag`: its index +
    /// 1, 0 for an empty list, `None` when the slot's chunk has none left. The
    /// caller holds the table's lock.
    fn take_caveats(&self, i: usize, tag: u64, c: &Caveats) -> Option<u8> {
        if c.is_empty() {
            return Some(0);
        }
        let block = self.vacant_block(i)?;
        self.block(i, block.into())?.fill(tag, c);
        Some(block)
    }

    /// Is the capability `handle` names void: past its deadline, or derived
    /// from a capability that was revoked and not yet swept? `false` for a
    /// stale handle and for a slot with neither.
    pub fn is_void(&self, handle: CapHandle) -> bool {
        let i = handle.slot() as usize;
        match self.cell(i) {
            Some(cell) => {
                let revoking = revocation_in_flight();
                let w = cell.word();
                CapSlotCell::w_occupied(w)
                    && u32::from(CapSlotCell::w_generation(w)) == handle.generation()
                    && !self.usable(i, w, revoking)
            }
            None => false,
        }
    }

    /// The stored word of the slot `raw` names, loaded as
    /// [`get_uncontained`] loads it (the same masked index), or 0 (an empty
    /// slot) for an index past the table. For the endpoint resolve cache
    /// (`azos_ipc::endpoint::resolve_cache`), which compares it with the word a
    /// full resolution accepted.
    ///
    /// [`get_uncontained`]: Self::get_uncontained
    #[inline(always)]
    pub fn slot_word(&self, raw: CapHandle) -> u64 {
        match self.cell(raw.slot() as usize) {
            Some(cell) => cell.word(),
            None => 0,
        }
    }

    /// The resource field of a stored slot word (no check: see
    /// [`word_grants`](Self::word_grants)).
    #[inline(always)]
    pub const fn word_resource(w: u64) -> u32 {
        CapSlotCell::w_resource(w)
    }

    /// The resource a stored slot word `w` grants through `raw` to a `kind`
    /// capability with `need`: [`get_uncontained`]'s checks (not null,
    /// occupied, `raw`'s generation, the kind, the permissions) on a word
    /// already loaded, `None` where it would refuse. No containment, as in
    /// `get_uncontained`. A word carrying the gate flag grants nothing here:
    /// its deadline and caveats are in the warrant, which a word alone cannot
    /// answer for, so a cache keyed on the word never holds an expiring or
    /// caveated capability. Nor
    /// does a word grant while a revocation is in flight
    /// ([`revocation_in_flight`]): whether the slot descends from the revoked
    /// capability is in the warrant too, so the full resolve decides until the
    /// sweep has confirmed.
    ///
    /// [`get_uncontained`]: Self::get_uncontained
    #[inline]
    pub fn word_grants(w: u64, raw: CapHandle, kind: CapType, need: CapPerms) -> Option<u32> {
        (!raw.is_null()
            && !CapSlotCell::w_expires(w)
            && !revocation_in_flight()
            && CapSlotCell::w_occupied(w)
            && u32::from(CapSlotCell::w_generation(w)) == raw.generation()
            && CapSlotCell::w_ty_is(w, kind)
            && CapSlotCell::w_perms(w).contains(need))
        .then_some(CapSlotCell::w_resource(w))
    }

    /// Delete a cap: its slot goes and subsequent dereferences return `Stale`;
    /// what was derived from it stays, hung under the slot's own parent
    /// (module doc, "Delete is not revoke"). A close, an exit, an undo.
    ///
    /// **Preserves** the slot's generation counter so that a future
    /// `grant` on the same slot yields a *different* generation —
    /// without that, a freshly minted cap could collide with a stale
    /// one on the same slot. Only `kind` / `perms` / `resource` are
    /// cleared; the next `grant` bumps `generation` further.
    ///
    /// Idempotent: deleting an already-empty slot is a no-op.
    pub fn delete<T: CapTarget>(&self, cap: Cap<T>) {
        self.free_typed(cap, Free::Delete);
    }

    // REQ-002
    /// Revoke a cap: [`delete`](Self::delete), and everything derived from it
    /// goes too (in any table, found by `cap_store`'s sweep). The explicit
    /// revoke.
    pub fn revoke<T: CapTarget>(&self, cap: Cap<T>) {
        self.free_typed(cap, Free::Revoke);
    }

    fn free_typed<T: CapTarget>(&self, cap: Cap<T>, mode: Free) {
        if cap.is_null() {
            return;
        }
        let raw = cap.raw();
        let slot_idx = raw.slot() as usize;
        let Some(cell) = self.cell(slot_idx) else {
            return;
        };
        let w = cell.word();
        if CapSlotCell::w_occupied(w) && u32::from(CapSlotCell::w_generation(w)) == raw.generation() {
            // generation deliberately preserved; bumped on next grant.
            self.clear_at(slot_idx, cell, mode);
        }
    }

    /// Read a slot through a kind-erased handle, without removing it.
    ///
    /// Returns `(kind, perms, resource)` for a handle this table currently
    /// holds, or `None` for one it does not — an unoccupied slot, an
    /// out-of-range slot index, or a generation that no longer matches, which
    /// is the stale-handle case [`CapSlot::generation`] exists to catch.
    ///
    /// **Kind-erased on purpose.** A capability MOVE
    /// carries whatever kind the sender held; the mover has no `T` to be
    /// generic over, exactly as the removed `SYS_CAP_GRANT` had none. It reads
    /// and does not remove, so a move can check the receiver can take the
    /// capability **before** the sender loses it.
    ///
    /// The permissions are the ones a use resolves with (the weak mask
    /// applied): this is the authority view, for a check such as `DUP`. What a
    /// release or a regrant must know, which end of a pipe a slot is, is
    /// [`peek_stored`](Self::peek_stored).
    #[inline]
    pub fn peek_raw(&self, handle: CapHandle) -> Option<(CapType, CapPerms, u32)> {
        let w = self.peek_word(handle)?;
        Some((slot_word::ty(w), CapSlotCell::w_perms(w), CapSlotCell::w_resource(w)))
    }

    /// [`peek_raw`](Self::peek_raw) with the permissions as granted, before
    /// the weak mask: the bookkeeping view. A shadow task's write end of a
    /// pipe is a write end whatever it may do with it, and dropping it as a
    /// read end would leave the pipe's writer count up for good.
    pub fn peek_stored(&self, handle: CapHandle) -> Option<(CapType, CapPerms, u32)> {
        let w = self.peek_word(handle)?;
        Some((slot_word::ty(w), CapSlotCell::w_perms_raw(w), CapSlotCell::w_resource(w)))
    }

    /// Recheck the operation that admitted a multi-step transfer, including
    /// its receipt and deadline. A step does not spend another quota use.
    pub fn continues_op<T: CapTarget>(&self, cap: Cap<T>, resource: u32, need: CapPerms, op: u16) -> bool {
        self.resolve(cap, need, Probe::Continue(op), true) == Ok(resource)
    }

    /// `handle` renamed to the generation its slot holds now (canary
    /// `cap-close-no-gen-canary`).
    #[cfg(feature = "cap-close-no-gen-canary")]
    pub(crate) fn at_current_generation(&self, handle: CapHandle) -> CapHandle {
        match (self.cell(handle.slot() as usize), CapType::from_raw(handle.kind())) {
            (Some(c), Some(kind)) => CapHandle::pack_checked(kind, u32::from(CapSlotCell::w_generation(c.word())), handle.slot()).expect("handle fields fit"),
            _ => handle,
        }
    }

    /// The word of the occupied slot `handle` names, if its generation is current.
    #[inline(always)]
    fn peek_word(&self, handle: CapHandle) -> Option<u64> {
        let w = self.cell(handle.slot() as usize)?.word();
        (CapSlotCell::w_occupied(w) && u32::from(CapSlotCell::w_generation(w)) == handle.generation()).then_some(w)
    }

    /// Kind-erased [`delete`](Self::delete), for the same reason
    /// [`peek_raw`](Self::peek_raw) is.
    ///
    /// Returns whether a slot was actually cleared, so a mover can assert that
    /// the entry it peeked is the entry it removed rather than assuming it.
    pub fn delete_raw(&self, handle: CapHandle) -> bool {
        self.free_raw(handle, Free::Delete)
    }

    /// Kind-erased [`revoke`](Self::revoke): the slot and its subtree.
    pub fn revoke_raw(&self, handle: CapHandle) -> bool {
        self.free_raw(handle, Free::Revoke)
    }

    /// The slot of a capability that is MOVED out: freed like a delete, but its
    /// children are the caller's to re-home under the capability's new slot
    /// ([`Self::has_children`] before, `cap_store`'s `take_out` after).
    pub(crate) fn move_source(&self, handle: CapHandle) -> Result<MoveSource<'_>, CapError> {
        let word = self.peek_word(handle).ok_or(CapError::Stale)?;
        let block = self.owned_block(handle.slot() as usize, word)?;
        Ok(MoveSource { table: self, handle, block })
    }

    /// Does anything hang under the capability `handle` names? The hint a
    /// derive sets ([`Self::note_child`]); false for a stale handle.
    pub(crate) fn has_children(&self, handle: CapHandle) -> bool {
        let i = handle.slot() as usize;
        self.peek_word(handle).is_some() && self.warrant(i).meta.load(core::sync::atomic::Ordering::Relaxed) & META_KIDS != 0
    }

    fn free_raw(&self, handle: CapHandle, mode: Free) -> bool {
        let slot_idx = handle.slot() as usize;
        let Some(cell) = self.cell(slot_idx) else {
            return false;
        };
        let w = cell.word();
        if CapSlotCell::w_occupied(w) && u32::from(CapSlotCell::w_generation(w)) == handle.generation() {
            self.clear_at(slot_idx, cell, mode);
            // Generation preserved, bumped on the next grant — same rule as
            // the typed `delete`, and what makes the sender's handle stale
            // the instant the move lands.
            return true;
        }
        false
    }

    /// Delete every occupied slot for which `pred(kind, resource)` is true;
    /// how many. A Linux `execve` into another topology row drops
    /// the old row's authority (everything but the handles its inherited
    /// descriptors stand on) before the new row's is seeded.
    pub fn delete_where(&self, mut pred: impl FnMut(CapType, u32) -> bool) -> usize {
        let mut n = 0;
        for (i, cell) in self.live() {
            if !CapSlotCell::w_occupied(cell.word()) {
                continue;
            }
            let slot = cell.load();
            if slot.is_occupied() && pred(slot.ty, slot.resource) {
                self.clear_at(i, cell, Free::Delete);
                n += 1;
            }
        }
        n
    }

    /// Install a capability at exactly `handle`: its slot, its generation,
    /// and the kind packed in it, with `perms`, naming `resource`.
    ///
    /// **Why a fork needs the exact handle (NATFORK).** A native
    /// program names a file or pipe by the raw handle, and keeps those names
    /// in its own memory (libsys's small-fd table). A forked child gets a
    /// copy-on-write copy of that memory, so a descriptor it inherits is only
    /// usable if the child's table answers to the very same value.
    ///
    /// `warrant` is the copied slot's ([`Self::warrant_of`]): see the comment at
    /// the store below.
    ///
    /// Refused (`false`) for a null kind, a generation of 0, a slot outside
    /// the table, an occupied slot, a resource whose index a wrap sweep is walking,
    /// or a slot whose own counter already
    /// reached the handle's generation. A fork's child table was wiped when its
    /// slot was claimed, so every counter in it starts at 0.
    pub fn install_at(&self, handle: CapHandle, perms: CapPerms, resource: u32, warrant: &Warrant) -> bool {
        let Some((kind, gen, cell)) = self.place_for(handle) else { return false };
        // An index a wrap sweep is walking: a copy installed now would outlive the sweep.
        if objref::being_swept(kind, resource) && !cfg!(feature = "install-at-swept-canary") {
            return false;
        }
        // The slot's extension word is written too, NONE: the
        // fork copy (the only caller) never carries a badge, and a wiped
        // table keeps the previous owner's extension words, so without this
        // store the child's capability would read a stranger's badge.
        // Same order as `grant_warranted`: extension word, then the hot word
        // that publishes it. Canary [`canary_install_keeps_ext`]: skip the
        // store (one load on the fork copy, never on a syscall's check).
        // The fork copy carries the warrant of the slot it copies, verbatim
        // (same parent, same depth, same deadline and quota): a SIBLING of the
        // original, not a child. A fork is a duplicate of a descriptor, not a
        // delegation, so it must not outlive the original's own end (the
        // original may be closed at once) nor fail on the depth bound; but it
        // must stay under every ancestor, so revoking one still reaches it and
        // it cannot shed a deadline by forking.
        let s = CapSlot { ty: kind, perms, generation: gen, resource };
        let warrant = self.admit_warrant(*warrant);
        let flag = hot_flags(&warrant);
        let Some(block) = self.take_caveats(handle.slot() as usize, CaveatBlock::tag(handle.slot() as usize, gen), &warrant.caveats) else {
            return false;
        };
        self.warrant(handle.slot() as usize).store(&warrant, block);
        if warrant.parent != 0 {
            let d = self.derived.load(core::sync::atomic::Ordering::Relaxed);
            self.derived.store(d.wrapping_add(1), core::sync::atomic::Ordering::Release);
        }
        if let Some(e) = self.ext(handle.slot() as usize) {
            if !CANARY_INSTALL_KEEPS_EXT.load(core::sync::atomic::Ordering::Relaxed) {
                e.store(CapExt::NONE.encode(), core::sync::atomic::Ordering::Relaxed);
            }
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        cell.0.store(CapSlotCell::encode(s) | flag, core::sync::atomic::Ordering::Release);
        self.note_sender(cell.word(), 1);
        Self::note_minted(cell.word(), 1);
        self.note_used(handle.slot() as usize);
        self.uncache(kind, resource);
        true
    }

    /// The kind, generation and cell `handle` would take: refused for a null
    /// or reserved kind, a generation of 0, a slot outside the table, an
    /// occupied slot, or a slot whose own counter reached the handle's
    /// generation (a reserved slot's counter is the top one).
    fn place_for(&self, handle: CapHandle) -> Option<(CapType, u16, &CapSlotCell)> {
        let kind = CapType::from_raw(handle.kind())?;
        let gen = u16::try_from(handle.generation()).expect("slot generation fits");
        if kind == CapType::NULL || kind.is_reserved() || gen == 0 {
            return None;
        }
        let i = handle.slot() as usize;
        if !self.reach(i) {
            return None;
        }
        let cell = self.cell(i)?;
        let w = cell.word();
        if CapSlotCell::w_occupied(w) || CapSlotCell::w_generation(w) >= gen {
            return None;
        }
        Some((kind, gen, cell))
    }

    /// Hold the slot of `handle` for a fork's child until its row is seeded:
    /// the slot is free, never granted, resolves nothing and counts as no
    /// sender, and keeps `handle`'s generation for [`Self::fill_reserved`] or
    /// [`Self::release_reserved_all`]. Refused as [`Self::install_at`] refuses,
    /// a sweep aside. Canary `fork-reserve-live-canary`: a live root copy
    /// stands in the slot.
    pub fn reserve_at(&self, handle: CapHandle, perms: CapPerms, resource: u32) -> bool {
        if cfg!(feature = "fork-reserve-live-canary") {
            return self.install_at(handle, perms, resource, &Warrant::ROOT);
        }
        let Some((_, gen, cell)) = self.place_for(handle) else { return false };
        cell.0.store(CapSlotCell::reserved(gen), core::sync::atomic::Ordering::Release);
        self.note_used(handle.slot() as usize);
        true
    }

    /// Install `handle` in the slot reserved for exactly its generation, as
    /// [`Self::install_at`] does. A refused install releases the reservation
    /// with that generation. The caller holds the table lock throughout.
    pub fn fill_reserved(&self, handle: CapHandle, perms: CapPerms, resource: u32, warrant: &Warrant) -> bool {
        let Ok(gen) = u16::try_from(handle.generation()) else { return false };
        let Some(cell) = self.cell(handle.slot() as usize) else { return false };
        let w = cell.word();
        if w != CapSlotCell::reserved(gen) {
            return false;
        }
        cell.0.store(0, core::sync::atomic::Ordering::Relaxed);
        if self.install_at(handle, perms, resource, warrant) {
            return true;
        }
        self.release_reserved(cell, w);
        false
    }

    /// Free every slot still reserved ([`Self::reserve_at`]) with the
    /// generation it was reserved for: the next grant there takes the one
    /// after, and one at the top generation is parked.
    pub fn release_reserved_all(&self) {
        for (_, cell) in self.live() {
            let w = cell.word();
            if CapSlotCell::w_reserved(w) {
                self.release_reserved(cell, w);
            }
        }
    }

    fn release_reserved(&self, cell: &CapSlotCell, w: u64) {
        let gen = CapSlotCell::w_resource(w) as u16;
        cell.0.store(CapSlotCell::encode(CapSlot { generation: gen, ..CapSlot::EMPTY }), core::sync::atomic::Ordering::Release);
        if gen == CapHandle::MAX_GENERATION {
            self.parked.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            note_parked();
        }
    }

    /// Copy out the occupied slots at index `from` and above whose kind
    /// `want` accepts, as `(handle, rights, resource)`, into `out`. Returns how many
    /// were written and the index to resume from (the table's length when
    /// the scan is done). Bounded by `out`, so a caller walks a table in
    /// chunks without holding its lock across what it does with each one.
    pub fn scan(
        &self,
        from: usize,
        out: &mut [(CapHandle, CapPerms, u32)],
        mut want: impl FnMut(CapType) -> bool,
    ) -> (usize, usize) {
        let mut n = 0usize;
        let mut i = from;
        let end = self.live_len();
        let revoking = revocation_in_flight();
        while i < end && n < out.len() {
            let w = self.word(i);
            let s = if CapSlotCell::w_occupied(w) { CapSlotCell::decode(w) } else { CapSlot::EMPTY };
            if s.is_occupied() && want(s.ty) && self.usable(i, w, revoking) {
                out[n] = (CapHandle::pack_checked(s.ty, u32::from(s.generation), u32::try_from(i).expect("slot index fits")).expect("handle fields fit"), s.perms, s.resource);
                n += 1;
            }
            i += 1;
        }
        // Past the last slot ever granted: done, as at the table's end.
        if i >= end {
            i = MAX_CAPS_PER_TASK;
        }
        (n, i)
    }

    /// Free slot `idx` whatever it holds, keeping its generation (so every
    /// handle on it is stale from now on); a reservation is released as
    /// [`Self::release_reserved_all`] releases it. A free slot or one out of
    /// range is left as it is.
    pub fn clear_slot(&self, idx: usize) {
        if let Some(cell) = self.cell(idx) {
            let w = cell.word();
            if CapSlotCell::w_reserved(w) {
                self.release_reserved(cell, w);
            } else if CapSlotCell::w_occupied(w) {
                self.clear_at(idx, cell, Free::Delete);
            }
        }
    }

    /// Can this table take one more capability?
    ///
    /// A move must answer this on the RECEIVER **before** the sender's entry
    /// is removed: the move is a single step, so there is
    /// no half-moved state to roll back from, and the only way to keep that
    /// promise is to refuse before touching the sender.
    /// Under the table's lock: the chunk the slot is in may be made now.
    pub fn has_free_slot(&self) -> bool {
        self.allocate(false).is_some()
    }

    /// [`has_free_slot`](Self::has_free_slot) for a capability with `caveats`,
    /// which also takes a block of the slot's chunk.
    pub(crate) fn has_room(&self, caveats: &Caveats) -> bool {
        self.allocate(!caveats.is_empty()).is_some()
    }

    /// The extension word of the capability `handle` names, or
    /// `None` when the handle is stale. Lock-free: the hot word is read
    /// before and after the extension word, and a slot's generation never
    /// repeats, so equal hot words mean the extension word belongs to them.
    /// [`CapExt::NONE`] for every live handle when Kconfig CAP_SLOT_EXT is
    /// off.
    #[inline]
    pub fn ext_of(&self, handle: CapHandle) -> Option<CapExt> {
        use core::sync::atomic::Ordering;
        let i = handle.slot() as usize;
        let cell = self.cell(i)?;
        let w1 = cell.0.load(Ordering::Acquire);
        if !CapSlotCell::w_occupied(w1) || u32::from(CapSlotCell::w_generation(w1)) != handle.generation() {
            return None;
        }
        let Some(e) = self.ext(i) else { return Some(CapExt::NONE) };
        let x = e.load(Ordering::Relaxed);
        core::sync::atomic::fence(Ordering::Acquire);
        if cell.0.load(Ordering::Relaxed) != w1 {
            return None;
        }
        Some(CapExt::decode(x))
    }

    /// Stamp the device generation `gen` into the extension word of the live
    /// slot `handle` names, as the kernel does for a device capability it has
    /// just granted (`azos_common::devgen`). The caller holds the table's lock
    /// and has not yet given the handle to its holder. `false` for a handle
    /// that is not live, and for a build without CAP_SLOT_EXT, which has no
    /// word to stamp (a capability to a device then carries no generation).
    pub fn stamp_device_gen(&self, handle: CapHandle, gen: u16) -> bool {
        use core::sync::atomic::Ordering;
        let i = handle.slot() as usize;
        let Some(cell) = self.cell(i) else { return false };
        let w = cell.word();
        if !CapSlotCell::w_occupied(w) || u32::from(CapSlotCell::w_generation(w)) != handle.generation() {
            return false;
        }
        let Some(e) = self.ext(i) else { return false };
        let ext = CapExt { gen, ..CapExt::decode(e.load(Ordering::Relaxed)) };
        e.store(ext.encode(), Ordering::Release);
        true
    }

    /// Spend the declassification warrant of the capability `handle` names.
    ///
    /// `Some(bits)`: it carried [`caveat::DECLASSIFY`] caveats, every one of
    /// them unspent; each is now spent (set to 0 with one atomic swap, so two
    /// racing callers cannot both win) and `bits` are the label bits they all
    /// allow taking off the message this table's task is sending, whose label
    /// is `from` (`from & !bits` is the label it goes out with). Recorded as
    /// `Rule::Declassify`, verdict Admit, subject the table's domain (as the
    /// rule's table row says), numbers `[from, to, handle]`.
    /// `None`: no such warrant, it was spent already, it expired, its chain is
    /// revoked, or the message has none of the bits it names (then it is not
    /// spent); the message keeps its label. One load and a flag test for a
    /// slot with no caveat.
    pub fn take_declassify(&self, handle: CapHandle, from: u32) -> Option<u32> {
        use core::sync::atomic::Ordering::{AcqRel, Relaxed};
        let i = handle.slot() as usize;
        let cell = self.cell(i)?;
        let revoking = revocation_in_flight();
        let w = cell.word();
        if !CapSlotCell::w_occupied(w)
            || u32::from(CapSlotCell::w_generation(w)) != handle.generation()
            || !CapSlotCell::w_expires(w)
            || !self.usable(i, w, revoking)
        {
            return None;
        }
        let wc = self.warrant(i);
        let blk = self.block(i, WarrantCell::block_of(wc.meta.load(Relaxed)))?;
        if !blk.is_of(CaveatBlock::tag(i, CapSlotCell::w_generation(w))) {
            return None;
        }
        let m = blk.meta.load(Relaxed);
        let mut allowed = azos_abi::ipc_msg::LABEL_KNOWN;
        let mut any = false;
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::DECLASSIFY {
                // Spent before, or a message that has none of the bits to
                // lose: nothing is taken, and an unneeded warrant stays whole.
                let arg = blk.arg[j].load(Relaxed) as u32;
                if arg == 0 {
                    return None;
                }
                allowed &= arg;
                any = true;
            }
        }
        if !any || from & allowed == 0 {
            return None;
        }
        let _held = self.hold(i, w, blk).ok()?;
        // Spend them. A swap that finds 0 lost a race for the same warrant:
        // the other caller has it.
        for j in 0..CaveatBlock::count(m) {
            if CaveatBlock::kind(m, j) == caveat::DECLASSIFY && blk.arg[j].swap(0, AcqRel) == 0 {
                return None;
            }
        }
        azos_decision::record(
            azos_decision::Rule::Declassify,
            azos_decision::Verdict::Admit,
            self.owner.load(Relaxed),
            [from as u64, (from & !allowed) as u64, handle.to_word() as u64],
        );
        Some(allowed)
    }

    /// Mint, in this table, a badged copy of the unbadged endpoint
    /// capability `handle`: the copy carries `badge`, the
    /// rights `rights` (a subset of the source's, never more), and the source
    /// as its warrant parent ([`derive_warrant`]; `owner_key` is this table's
    /// domain key, which the parent reference names). A server mints one per
    /// client and moves it to the client; every call through it shows the
    /// server `badge`, and revoking the source revokes every copy.
    ///
    /// Refused: a stale handle (`Stale`); a source past its deadline
    /// (`Revoked`); a source that is not an endpoint (`WrongKind`); a source
    /// without `DUP`, a badge of 0, a source that is already badged (a badge is
    /// set once, never changed), rights the source lacks, or Kconfig
    /// CAP_SLOT_EXT off (`MissingPerms`); a chain at its depth limit or no free
    /// slot (`NoSpace`). Caller holds the table's lock.
    pub fn mint_badged(
        &self,
        owner_key: u32,
        handle: CapHandle,
        badge: u32,
        rights: CapPerms,
    ) -> Result<CapHandle, CapError> {
        self.mint_badged_until(owner_key, handle, badge, rights, 0)
    }

    /// [`mint_badged`](Self::mint_badged) with a deadline for the copy:
    /// `expiry_ns` absolute on the MONO clock, 0 none; the earlier of it and
    /// the source's own is kept ([`derive_warrant`]).
    pub fn mint_badged_until(
        &self,
        owner_key: u32,
        handle: CapHandle,
        badge: u32,
        rights: CapPerms,
        expiry_ns: u64,
    ) -> Result<CapHandle, CapError> {
        self.mint_badged_caveated(owner_key, handle, badge, rights, expiry_ns, &Caveats::NONE)
    }

    /// [`mint_badged_until`](Self::mint_badged_until) with caveats for the
    /// copy, appended after the source's ([`derive_warrant`]): the copy is
    /// never less restricted than its source. This is the derive a verified
    /// remote token becomes a local capability through
    /// (`azos_rpc::session::Remint`). A kind the kernel does not know and a
    /// list past [`CAVEATS_MAX`] are refused as the derive refuses them
    /// (`MissingPerms`, `NoSpace`); so is a table with no free caveat block
    /// (`NoSpace`).
    pub fn mint_badged_caveated(
        &self,
        owner_key: u32,
        handle: CapHandle,
        badge: u32,
        rights: CapPerms,
        expiry_ns: u64,
        caveats: &Caveats,
    ) -> Result<CapHandle, CapError> {
        self.mint_badged_issued(owner_key, handle, badge, rights, expiry_ns, caveats, Stamp::NONE)
    }

    /// [`mint_badged_caveated`](Self::mint_badged_caveated) that also stamps
    /// the copy with a [`caveat::DECLASSIFY`] warrant for the label bits
    /// `declassify` (0: none). It is the only way one is made: a derive
    /// refuses to ask for one ([`narrow_warrant`]) and a copy of one
    /// ([`derive_warrant`]); WHO may issue is the caller's rule
    /// (`azos_ipc::endpoint::mint_badged_issued`: a task whose principal is a
    /// user), and this function holds the rest: the bits are kinds the
    /// kernel knows (`MissingPerms` otherwise), and the warrant is the last
    /// caveat of the copy (`NoSpace` when the list is full). `files` stamps
    /// [`CapExt::FILES`]: only the unbadged source (the server's own) may add
    /// it, every other copy keeps what its source has (`MissingPerms`).
    #[allow(clippy::too_many_arguments, reason = "each one is a separate word of the mint call")]
    pub fn mint_badged_issued(
        &self,
        owner_key: u32,
        handle: CapHandle,
        badge: u32,
        rights: CapPerms,
        expiry_ns: u64,
        caveats: &Caveats,
        stamp: Stamp,
    ) -> Result<CapHandle, CapError> {
        let Stamp { declassify, files } = stamp;
        if declassify != 0 && caveats.len() >= CAVEATS_PER_DERIVE_MAX {
            return Err(CapError::NoSpace);
        }
        if declassify & !azos_abi::ipc_msg::LABEL_KNOWN != 0 {
            return Err(CapError::MissingPerms);
        }
        let (kind, perms, resource) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        if !matches!(kind, ty::ENDPOINT) {
            return Err(CapError::WrongKind);
        }
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        let src = self.ext_of(handle).ok_or(CapError::Stale)?;
        let sticky = src.rights_hi & CapExt::STICKY != 0;
        if !SLOT_EXT || badge == 0 || (src.badge != 0 && !sticky) || !perms.contains(CapPerms::DUP) {
            return Err(CapError::MissingPerms);
        }
        // A copy keeps the server's word; only a source that has no badge (the server's own) may add it.
        if files && !src.takes_files() && src.badge != 0 && !cfg!(feature = "files-right-widened-canary") {
            return Err(CapError::MissingPerms);
        }
        let taking = if files || src.takes_files() { CapExt::FILES } else { 0 };
        let ext = if sticky {
            let kept = if cfg!(feature = "sticky-badge-dropped-canary") { 0 } else { src.badge };
            CapExt { badge: badge | kept, rights_hi: CapExt::STICKY | taking, ..CapExt::NONE }
        } else {
            CapExt { badge, rights_hi: taking, ..CapExt::NONE }
        };
        let sw = self.warrant_of(handle).ok_or(CapError::Stale)?;
        let src_ref = azos_decision::warrant_ref(owner_key, u16::try_from(handle.slot()).expect("receipt slot fits"), u16::try_from(handle.generation()).expect("receipt generation fits"));
        if sw.opens_class(caveats, perms.contains(CapPerms::READ)) {
            return Err(CapError::MissingPerms);
        }
        let spec = DeriveSpec { rights: Some(rights), expiry_ns, caveats: *caveats, ..DeriveSpec::SAME };
        let (granted, mut w) = derive_warrant(src_ref, perms, &sw, &spec)?;
        if declassify != 0 {
            w.caveats = w.caveats.with(Caveat::new(caveat::DECLASSIFY, declassify as u64))?;
        }
        // A quota is shared out, not copied: the copy takes the source's count.
        let (caveats, taken) = self.split_quota_for_copy(handle, w.caveats)?;
        w.caveats = caveats;
        let Some(h) = self.grant_warranted(kind, granted, resource, ext, w) else {
            self.refund_quota_copy(handle, &taken);
            return Err(CapError::NoSpace);
        };
        self.note_child(handle);
        Ok(h)
    }

    /// Mint, in this table, a narrower copy of `handle`: `rights` a subset of the
    /// source's, the earlier deadline, and `caveats` after the source's, which is the
    /// copy's warrant parent ([`derive_warrant`]). The source needs `DUP`
    /// (`MissingPerms`), and a mask in `caveats` may not name a class of 10..=15 for a
    /// source without one. Only a kind whose close ends nothing but the slot
    /// (`WrongKind`): with any other, closing the copy would end the object the source
    /// still names. Caller holds the table's lock.
    pub fn derive_copy(
        &self,
        owner_key: u32,
        handle: CapHandle,
        rights: CapPerms,
        expiry_ns: u64,
        caveats: &Caveats,
    ) -> Result<CapHandle, CapError> {
        let (kind, perms, resource) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        if kind != ty::DOMAIN {
            return Err(CapError::WrongKind);
        }
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        let sw = self.warrant_of(handle).ok_or(CapError::Stale)?;
        if !perms.contains(CapPerms::DUP) || sw.opens_class(caveats, false) {
            return Err(CapError::MissingPerms);
        }
        let src_ref = azos_decision::warrant_ref(owner_key, u16::try_from(handle.slot()).expect("receipt slot fits"), u16::try_from(handle.generation()).expect("receipt generation fits"));
        let spec = DeriveSpec { rights: Some(rights), expiry_ns, caveats: *caveats };
        let (granted, mut w) = derive_warrant(src_ref, perms, &sw, &spec)?;
        let (kept, taken) = self.split_quota_for_copy(handle, w.caveats)?;
        w.caveats = kept;
        let Some(h) = self.grant_warranted(kind, granted, resource, CapExt::NONE, w) else {
            self.refund_quota_copy(handle, &taken);
            return Err(CapError::NoSpace);
        };
        self.note_child(handle);
        Ok(h)
    }

    /// Mint, in this table, the capability for a subtree of the tree `handle`
    /// names: `resource` is the new tree (`azos_caps::file_cap::mint_tree`),
    /// `rights` a subset of the source's (`MissingPerms` otherwise, never
    /// masked), and the source its warrant parent ([`derive_warrant`]: its
    /// caveats and deadline are the copy's, its revocation reaches it).
    /// Neither `DUP` nor `TRANSFER` can be asked for. A quota is shared out
    /// as a copy's is (`MissingPerms` for a rate). Refused: a stale handle
    /// (`Stale`), one past its deadline (`Revoked`), one that is not a tree
    /// (`WrongKind`), a chain at its depth limit, no free slot, or a table that
    /// names its share of minted trees (`file_cap::MINT_SHARE`; `NoSpace`).
    /// Caller holds the table's lock.
    pub fn mint_subtree(
        &self,
        owner_key: u32,
        handle: CapHandle,
        resource: u32,
        rights: CapPerms,
    ) -> Result<CapHandle, CapError> {
        let (kind, perms, src_resource) = self.peek_raw(handle).ok_or(CapError::Stale)?;
        if kind != ty::FILE || !crate::file_cap::is_tree_resource(src_resource) {
            return Err(CapError::WrongKind);
        }
        if self.is_void(handle) {
            return Err(CapError::Revoked);
        }
        if rights.bits() & !CapPerms::RW.bits() != 0 {
            return Err(CapError::MissingPerms);
        }
        if self.minted_beside(resource) >= crate::file_cap::MINT_SHARE && !cfg!(feature = "mint-share-ignored-canary") {
            return Err(CapError::NoSpace);
        }
        let sw = self.warrant_of(handle).ok_or(CapError::Stale)?;
        let src_ref = azos_decision::warrant_ref(owner_key, u16::try_from(handle.slot()).expect("receipt slot fits"), u16::try_from(handle.generation()).expect("receipt generation fits"));
        let spec = DeriveSpec { rights: Some(rights), ..DeriveSpec::SAME };
        let (granted, mut w) = derive_warrant(src_ref, perms, &sw, &spec)?;
        // Canary `subtree-root-warrant-canary`: the minted handle is a root of
        // its own, shedding the parent's caveats, deadline and revocation.
        if cfg!(feature = "subtree-root-warrant-canary") {
            w = Warrant::ROOT;
        }
        let (caveats, taken) = self.split_quota_for_copy(handle, w.caveats)?;
        w.caveats = caveats;
        let Some(h) = self.grant_warranted(kind, granted, resource, CapExt::NONE, w) else {
            self.refund_quota_copy(handle, &taken);
            return Err(CapError::NoSpace);
        };
        self.note_child(handle);
        Ok(h)
    }

    /// Mint the ACK handle as a child of the line seed. Bind needs READ even
    /// when the seed has no DUP. The child keeps its delegation limits.
    pub fn mint_irq_binding(
        &self, seed: CapHandle, resource: u32,
    ) -> Result<CapHandle, CapError> {
        let (kind, perms, held) = self.peek_raw(seed).ok_or(CapError::Stale)?;
        let line = resource & ((1 << objref::IRQ_LINE_BITS) - 1);
        if kind != ty::IRQ || objref::sweep_slot(kind, resource).is_none() || held != line
            || self.is_void(seed) || objref::being_swept(kind, resource)
        {
            return Err(CapError::Stale);
        }
        if !perms.contains(CapPerms::READ) {
            return Err(CapError::MissingPerms);
        }
        let owner = self.owner.load(core::sync::atomic::Ordering::Relaxed);
        let parent = azos_decision::warrant_ref(owner, u16::try_from(seed.slot()).expect("receipt slot fits"), u16::try_from(seed.generation()).expect("receipt generation fits"));
        let src = self.warrant_of(seed).ok_or(CapError::Stale)?;
        let ext = self.ext_of(seed).ok_or(CapError::Stale)?;
        let (rights, mut warrant) = derive_warrant(parent, perms, &src, &DeriveSpec::SAME)?;
        let (caveats, taken) = self.split_quota_for_copy(seed, warrant.caveats)?;
        warrant.caveats = caveats;
        let Some(cap) = self.grant_warranted(kind, rights, resource, ext, warrant) else {
            self.refund_quota_copy(seed, &taken);
            return Err(CapError::NoSpace);
        };
        self.note_child(seed);
        Ok(cap)
    }

    /// The warrant of the capability `handle` names, or `None` when the handle
    /// is stale. Lock-free, as [`ext_of`](Self::ext_of) is: the hot word is
    /// read before and after the warrant, and a slot's generation never
    /// repeats, so equal hot words mean the warrant belongs to them.
    pub fn warrant_of(&self, handle: CapHandle) -> Option<Warrant> {
        use core::sync::atomic::Ordering;
        let i = handle.slot() as usize;
        let cell = self.cell(i)?;
        let w1 = cell.0.load(Ordering::Acquire);
        if !CapSlotCell::w_occupied(w1) || u32::from(CapSlotCell::w_generation(w1)) != handle.generation() {
            return None;
        }
        let mut r = self.warrant(i).load();
        let caveats = self.caveats_of(i, CapSlotCell::w_generation(w1), self.warrant(i).meta.load(Ordering::Relaxed));
        core::sync::atomic::fence(Ordering::Acquire);
        if cell.0.load(Ordering::Relaxed) != w1 {
            return None;
        }
        r.caveats = caveats?;
        Some(r)
    }

    /// Is `handle` a plain root: no badge, no caveat, no deadline or quota,
    /// not derived from another slot? Weakness (a shadow table's) does not
    /// count. A copy that rebuilds a capability from its kind, rights and
    /// resource alone (`azos_syscall::foreign_fork`) stands for it only when this holds;
    /// otherwise the copy would shed the badge or the caveats.
    pub fn is_plain_root(&self, handle: CapHandle) -> bool {
        let (Some(w), Some(e)) = (self.warrant_of(handle), self.ext_of(handle)) else { return false };
        e == CapExt::NONE && Warrant { flags: w.flags & !Warrant::WEAK, ..w } == Warrant::ROOT
    }

    /// Note that a copy was derived from the capability `handle` names: the
    /// slot is marked "may have children", so clearing it owes a sweep. The
    /// caller holds this table's lock (the copy was made under it and the
    /// copy's table's).
    pub fn note_child(&self, handle: CapHandle) {
        use core::sync::atomic::Ordering::Relaxed;
        let i = handle.slot() as usize;
        let Some(cell) = self.cell(i) else { return };
        let w = cell.word();
        if CapSlotCell::w_occupied(w) && u32::from(CapSlotCell::w_generation(w)) == handle.generation() {
            let old = self.warrant(i).meta.fetch_or(META_KIDS, Relaxed);
            if old & META_KIDS == 0 {
                self.kids.store(self.kids.load(Relaxed).wrapping_add(1), Relaxed);
            }
        }
    }

    /// Slots here that were derived from another: the subtree sweep skips a
    /// table where this is 0.
    #[inline]
    pub fn derived(&self) -> usize {
        self.derived.load(core::sync::atomic::Ordering::Acquire) as usize
    }

    /// One pass of the subtree sweep over chunk `n` of this table, the caller
    /// holding its lock; `None` past the last chunk with a slot ever granted. For every slot with a parent, `fate` says what became of it: a
    /// slot whose parent was revoked is freed, holder told
    /// ([`Self::post_notice`]) and `each(handle, kind, perms, resource,
    /// parent)` called for it; one whose parent was deleted is hung under the
    /// reference `fate` names ([`Fate::Reparent`]: rights, deadline, quota
    /// and caveats are its own warrant's and stay). Returns (slots examined,
    /// slots freed, slots re-parented). A slot freed here that something was
    /// derived from needs another pass to free those, which the caller's loop
    /// makes; it owes no new sweep ([`Self::clear_at`] in `Swept` mode).
    pub fn sweep_dead(
        &self,
        n: usize,
        fate: impl Fn(u64) -> Fate,
        mut each: impl FnMut(CapHandle, CapType, CapPerms, u32, u64),
    ) -> Option<(usize, usize, usize)> {
        use core::sync::atomic::Ordering::Relaxed;
        let (base, cells) = self.run_of(n)?;
        let (mut cleared, mut moved) = (0, 0);
        for (k, cell) in cells.iter().enumerate() {
            let i = base + k;
            let w = cell.word();
            if !CapSlotCell::w_occupied(w) {
                continue;
            }
            let parent = self.warrant(i).parent.load(Relaxed);
            if parent == 0 {
                continue;
            }
            match fate(parent) {
                Fate::Keep => {}
                Fate::Reparent(to) => {
                    self.reparent_slot(i, to);
                    moved += 1;
                }
                Fate::Free => {
                    let s = CapSlotCell::decode(w);
                    self.clear_at(i, cell, Free::Swept);
                    if s.ty != ty::FILE_MAP {
                        self.post_notice();
                    }
                    each(CapHandle::pack_checked(s.ty, u32::from(s.generation), u32::try_from(i).expect("slot index fits")).expect("handle fields fit"), s.ty, s.perms, s.resource, parent);
                    cleared += 1;
                }
            }
        }
        Some((cells.len(), cleared, moved))
    }

    /// Count occupied slots — for diagnostics and quota enforcement.
    pub fn occupied(&self) -> usize {
        self.live().filter(|(_, s)| CapSlotCell::w_occupied(s.word())).count()
    }

    /// Distinct minted trees this table names besides `resource`.
    fn minted_beside(&self, resource: u32) -> u32 {
        self.live()
            .map(|(_, s)| s.word())
            .filter(|&w| CapSlotCell::w_ty_is(w, ty::FILE) && CapSlotCell::w_resource(w) != resource)
            .fold(0u64, |seen, w| seen | crate::file_cap::minted_bit(CapSlotCell::w_resource(w)))
            .count_ones()
    }

    /// Does this table hold **any** occupied cap of `kind` whose permissions
    /// are a superset of `need`?
    ///
    /// A *presence* test over the caller's own table, not a dereference, and
    /// deliberately weaker than `get`: it proves the caller was granted
    /// authority over a kind, not over one specific resource within it. Where
    /// a call can take a capability handle it should, and a kernel-hosted
    /// interface asks about its own endpoints
    /// (`endpoint::table_holds_host_right`).
    ///
    /// O(`MAX_CAPS_PER_TASK`) with no locking of its own (the caller holds
    /// the table lock) — one linear pass, no interrupt toggling.
    pub fn holds_kind_with(&self, kind: CapType, need: CapPerms) -> bool {
        // A null "kind" would match empty slots; refuse it explicitly rather
        // than let a caller accidentally assert that every task is authorized.
        if kind == CapType::NULL {
            return false;
        }
        // `kind` is not Null here, so a kind match is an occupied slot.
        let revoking = revocation_in_flight();
        self.live().any(|(i, c)| {
            let w = c.word();
            CapSlotCell::w_ty_is(w, kind) && CapSlotCell::w_perms(w).contains(need) && self.usable(i, w, revoking)
        }) || self.refused_by_mask(need, |w| CapSlotCell::w_ty_is(w, kind))
    }

    /// A presence query ([`holds_kind_with`](Self::holds_kind_with) and its
    /// kin) found nothing: when this is a shadow task's table and a slot that
    /// matches `hit` holds what was asked but is weak, the mask is what said
    /// no, and that is a shadow refusal like `get`'s ([`Self::shadow_refusal`]).
    /// Always `false`, so a query ends `|| self.refused_by_mask(..)`. Costs the
    /// weak-table load on a miss in a strong table, a scan only in a weak one.
    #[inline(always)]
    fn refused_by_mask(&self, need: CapPerms, hit: impl FnMut(u64) -> bool) -> bool {
        if self.weak_tid.load(core::sync::atomic::Ordering::Relaxed) != 0 {
            self.record_mask_refusal(need, hit);
        }
        false
    }

    #[cold]
    #[inline(never)]
    fn record_mask_refusal(&self, need: CapPerms, mut hit: impl FnMut(u64) -> bool) {
        let revoking = revocation_in_flight();
        for (i, cell) in self.live() {
            let w = cell.word();
            if CapSlotCell::w_weak(w)
                && CapSlotCell::w_occupied(w)
                && hit(w)
                && !CapSlotCell::w_perms(w).contains(need)
                && CapSlotCell::w_perms_raw(w).contains(need)
                && self.usable(i, w, revoking)
            {
                let h = CapHandle::pack_checked(slot_word::ty(w), u32::from(CapSlotCell::w_generation(w)), u32::try_from(i).expect("slot index fits")).expect("handle fields fit");
                self.shadow_refusal(h, w, need);
                return;
            }
        }
    }

    /// Does this table hold an occupied cap of `kind` **for this specific
    /// `resource`** whose permissions are a superset of `need`?
    ///
    /// The stronger question than [`holds_kind_with`] (per-resource
    /// granularity): "does the caller hold write on resource 0
    /// *and* on resource 1 specifically", because a task holding only
    /// resource 0 must not pass by having the presence check degrade into
    /// "some cap of the kind exists". Filtering on `resource` is what makes
    /// that distinction possible.
    ///
    /// **Containment is checked here too, unlike `holds_kind_with`.** A write
    /// check is for an actuation path, so the degraded-mode denial
    /// has to apply here exactly as it does inside `get()` -- otherwise a
    /// task could drive through containment via the "other leg" check while
    /// `get()`'s own containment correctly denies the leg it dereferences
    /// directly.
    ///
    /// O(`MAX_CAPS_PER_TASK`), same shape as `holds_kind_with`.
    ///
    /// **Refuses the packed kinds** ([`objref::is_packed_kind`]: Port,
    /// Shm, IoRing, Endpoint, Domain, Socket). Their capabilities store a packed `(index, generation)`
    /// that a bare id cannot match, and answering on the index half would call
    /// a capability to a freed object "held". No caller asks about those kinds:
    /// the callers are File.
    pub fn holds_kind_resource_with(&self, kind: CapType, resource: u32, need: CapPerms) -> bool {
        if need.contains(CapPerms::WRITE) && degraded_active() {
            return false;
        }
        self.holds_kind_resource_uncontained(kind, resource, need)
    }

    /// [`holds_kind_resource_with`](Self::holds_kind_resource_with) without its
    /// containment step: the same kind, resource and permission test, and the
    /// same refusal of `Null` and of the packed kinds.
    ///
    /// **Who may call it.** A presence check that containment does not decide.
    /// Today that is `io_ring`'s per-opcode check (`ring_cap_ok`), which was
    /// written against the handle table and never consulted containment. A
    /// ring's submit is contained where the submit is authorized: the typed
    /// call resolves its `Cap<IoRing>` through `get`.
    pub fn holds_kind_resource_uncontained(&self, kind: CapType, resource: u32, need: CapPerms) -> bool {
        self.kind_where(kind, need, Probe::Held, |r| r == resource)
    }

    /// [`holds_kind_resource_uncontained`](Self::holds_kind_resource_uncontained) as a use, for a
    /// call that names a resource, not a handle: every caveat is discharged as by
    /// [`get_op`](Self::get_op) (`op: None`: as by [`get`](Self::get)), and only the first
    /// capability that passes is charged.
    // `inline`: a kernel where nothing calls it carries no copy of it.
    #[inline]
    pub fn use_kind_resource_uncontained(&self, kind: CapType, resource: u32, need: CapPerms, op: Option<u16>) -> bool {
        self.kind_where(kind, need, Probe::Use(op), |r| r == resource)
    }

    fn kind_where(&self, kind: CapType, need: CapPerms, probe: Probe, mut pred: impl FnMut(u32) -> bool) -> bool {
        if kind == CapType::NULL || objref::is_packed_kind(kind) {
            return false;
        }
        let revoking = revocation_in_flight();
        self.live().any(|(i, c)| {
            let w = c.word();
            CapSlotCell::w_ty_is(w, kind)
                && CapSlotCell::w_perms(w).contains(need)
                && pred(CapSlotCell::w_resource(w))
                && self.usable_as(i, w, revoking, probe)
        }) || self.refused_by_mask(need, |w| CapSlotCell::w_ty_is(w, kind) && pred(CapSlotCell::w_resource(w)))
    }

    /// Does this table hold an occupied cap of (unpacked) `kind` with
    /// permissions a superset of `need` whose resource satisfies `pred`?
    ///
    /// For a kind whose resource is a RANGE rather than one object — a
    /// directory-tree `File` capability admits every path under its tree — so
    /// the caller asks "does any capability I hold cover this", not "do I hold
    /// resource r". Same refusals and the
    /// same lack of a containment step as
    /// [`holds_kind_resource_uncontained`](Self::holds_kind_resource_uncontained).
    pub fn holds_kind_where(&self, kind: CapType, need: CapPerms, pred: impl FnMut(u32) -> bool) -> bool {
        self.kind_where(kind, need, Probe::Held, pred)
    }

    /// Does this table hold an occupied cap of packed `kind` whose stored
    /// reference is exactly `r` — index AND generation — with permissions a
    /// superset of `need`?
    ///
    /// **Only for the packed kinds** ([`objref::is_packed_kind`]); every other
    /// kind answers `false` (those have
    /// [`holds_kind_resource_uncontained`](Self::holds_kind_resource_uncontained)).
    /// The caller obtains `r` from the object's own pool (`memobj_ref` for a
    /// region), so a capability to a freed or reissued object, whose generation
    /// differs, is not held.
    ///
    /// **Why not [`lookup`](Self::lookup) and a dereference.** `lookup`
    /// compares the index half only and returns the first matching slot, so a
    /// table holding a stale and a live capability to one index would answer
    /// from whichever sits lower. This scans every slot for the exact value.
    ///
    /// No containment step: the caller decides whether containment applies.
    /// O(`MAX_CAPS_PER_TASK`); the caller holds the table lock and must not
    /// hold the object's pool lock (lock order: table, then pool).
    pub fn holds_packed_ref(&self, kind: CapType, r: u32, need: CapPerms) -> bool {
        if !objref::is_packed_kind(kind) {
            return false;
        }
        self.holds_ref(kind, r, need)
    }

    /// [`holds_packed_ref`](Self::holds_packed_ref) for any kind that is not
    /// Null: does a usable capability of `kind` to resource `r` with `need`
    /// remain in this table?
    pub fn holds_ref(&self, kind: CapType, r: u32, need: CapPerms) -> bool {
        // A kind that is not Null matches an occupied slot only.
        let revoking = revocation_in_flight();
        self.live().any(|(i, c)| {
            let w = c.word();
            CapSlotCell::w_ty_is(w, kind)
                && CapSlotCell::w_resource(w) == r
                && CapSlotCell::w_perms(w).contains(need)
                && self.usable(i, w, revoking)
        }) || self.refused_by_mask(need, |w| CapSlotCell::w_ty_is(w, kind) && CapSlotCell::w_resource(w) == r)
    }

    /// The rights this table still grants over resource `r` of a packed
    /// `kind`: the union of every usable capability naming it. `MAP` needs one
    /// capability with `READ` too, and `WRITE` beside `MAP` one with all three:
    /// a mapping is made through one capability. `NONE` when it holds none.
    pub fn held_rights(&self, kind: CapType, r: u32) -> CapPerms {
        if !objref::is_packed_kind(kind) {
            return CapPerms::NONE;
        }
        const VIEW: CapPerms = CapPerms::READ.union(CapPerms::MAP);
        let revoking = revocation_in_flight();
        let (mut held, mut views, mut writes) = (CapPerms::NONE, false, false);
        for (i, c) in self.live() {
            let w = c.word();
            if CapSlotCell::w_ty_is(w, kind) && CapSlotCell::w_resource(w) == r && self.usable(i, w, revoking) {
                let p = CapSlotCell::w_perms(w);
                held = held.union(p);
                views |= p.contains(VIEW);
                writes |= p.contains(VIEW.union(CapPerms::WRITE));
            }
        }
        let gone = if !views { CapPerms::MAP } else if !writes { CapPerms::WRITE } else { CapPerms::NONE };
        CapPerms::from_bits_truncate(held.bits() & !gone.bits())
    }

    /// Revoke every capability of `kind` in this table whose packed resource
    /// names pool index `idx`, and return how many. For a wired IRQ, `idx`
    /// is the line. An unpacked resource has no slot to revoke.
    ///
    /// For the per-slot generation wrap sweep (`objref::sweep_index`): scoped to one
    /// pool slot's index rather than every
    /// object of `kind`, so a live capability on another index of the same
    /// kind is untouched. Same slot rule as [`revoke`](Self::revoke): kind,
    /// perms and resource are cleared and the cap-table slot's own generation
    /// is kept.
    pub fn revoke_kind_at_index(&self, kind: CapType, idx: u32) -> usize {
        if objref::layout(kind).is_none() && kind != ty::IRQ {
            return 0;
        }
        let mut revoked = 0;
        for (i, cell) in self.live() {
            let w = cell.word();
            if CapSlotCell::w_ty_is(w, kind) && objref::sweep_slot(kind, CapSlotCell::w_resource(w)) == Some(idx) {
                self.clear_at(i, cell, Free::Revoke);
                revoked += 1;
            }
        }
        revoked
    }

    // REQ-001
    // Pick the next free slot, or `None` if the table has none that can be
    // granted now, or none with a block left for `caveats`. A parked slot is skipped: its generation can only
    // restart, and a warrant may still name it.
    fn allocate(&self, caveats: bool) -> Option<chunk::Place> {
        let at = self.place(caveats, &[]);
        if at.is_none() && (!caveats || self.place(false, &[]).is_none()) {
            self.note_no_slot();
        }
        at
    }

    /// A grant found no slot: it is refused with a record of why, live slots
    /// and parked ones (those come back with the sweep the park owed). At
    /// powers of two: a task looping on a full table does not flood the ring.
    pub(crate) fn note_no_slot(&self) {
        use core::sync::atomic::Ordering::Relaxed;
        let n = self.no_slot.fetch_add(1, Relaxed).wrapping_add(1);
        if n.is_power_of_two() && !CANARY_FULL_SILENT.load(Relaxed) {
            azos_decision::record(
                azos_decision::Rule::CapTableFull,
                azos_decision::Verdict::Refuse,
                self.owner.load(Relaxed),
                [self.occupied() as u64, self.parked.load(Relaxed) as u64, n as u64],
            );
        }
    }

    /// Free slots waiting for [`Self::unpark`].
    #[inline]
    pub fn parked(&self) -> usize {
        self.parked.load(core::sync::atomic::Ordering::Relaxed) as usize
    }

    /// Restart every parked slot at generation 0. The caller (`cap_store::sweep`)
    /// holds the table lock and has a confirming pass that started after these
    /// parks: nothing names a generation of these slots any more. Each restart
    /// is recorded, since from here that slot's old handles can recur.
    /// Canary `cap-gen-retire`: nothing restarts, a slot is lost for the owner's
    /// life.
    pub fn unpark(&self) -> usize {
        use core::sync::atomic::Ordering::{Relaxed, Release};
        if self.parked.load(Relaxed) == 0 || gen_retire_armed() {
            return 0;
        }
        let mut n = 0;
        for (i, cell) in self.live() {
            let w = cell.word();
            if CapSlotCell::w_occupied(w) || CapSlotCell::w_generation(w) != CapHandle::MAX_GENERATION || CapSlotCell::w_reserved(w) {
                continue;
            }
            cell.0.store(0, Release);
            n += 1;
            let total = self.restarts.fetch_add(1, Relaxed).wrapping_add(1);
            azos_decision::record(
                azos_decision::Rule::CapSlotRestart,
                azos_decision::Verdict::Admit,
                self.owner.load(Relaxed),
                [i as u64, total as u64, 0],
            );
        }
        self.parked.store(0, Relaxed);
        n
    }
}

/// A live source under the move's table lock, checked before the object hook commits.
#[derive(Clone, Copy)]
pub(crate) struct MoveSource<'a> {
    table: &'a CapTable,
    pub handle: CapHandle,
    block: Option<&'a CaveatBlock>,
}

impl MoveSource<'_> {
    /// The source's caveats as they are now, into `caveats`, which starts with them. A `QUOTA` is taken whole: a use that
    /// comes after it finds the source spent, not a count the destination has too.
    /// Canary `quota-move-copies-canary`: it is copied.
    pub fn refresh(&self, caveats: &mut Caveats) {
        use core::sync::atomic::Ordering::Relaxed;
        if let Some(block) = self.block {
            let meta = block.meta.load(Relaxed);
            for (j, entry) in caveats.list[..CaveatBlock::count(meta)].iter_mut().enumerate() {
                let taken = CaveatBlock::kind(meta, j) == caveat::QUOTA && !cfg!(feature = "quota-move-copies-canary");
                entry.arg = if taken { block.arg[j].swap(0, Relaxed) } else { block.arg[j].load(Relaxed) };
            }
        }
    }

    /// Undo [`refresh`](Self::refresh) for a move that was not made.
    pub fn restore(&self, caveats: &Caveats) {
        if let Some(block) = self.block {
            for (entry, arg) in caveats.as_slice().iter().zip(&block.arg).filter(|(e, _)| e.kind == caveat::QUOTA) {
                arg.store(entry.arg, core::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    pub fn remove(self) {
        let i = self.handle.slot() as usize;
        if let Some(cell) = self.table.cell(i) {
            self.table.clear_at(i, cell, Free::Move);
        }
    }
}

pub use azos_abi::cap::CapError;

// ──────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────

// ──────────────────────────────────────────────────────────────────────────
// Kani harnesses
// ──────────────────────────────────────────────────────────────────────────
//
// These compile only under `cargo kani --features kani` and prove the
// forgery-resistance properties of `CapTable::get`.
#[cfg(kani)]
mod kani_proofs {
    // Every proof is bounded: the deepest loop on a refusal path is the
    // warrant chain walk (WARRANT_DEPTH_MAX <= 15 passes, plus one), and
    // unbounded unwinding of the caveat and record loops kept a proof running
    // for hours. A bound that is too small fails the unwinding assertion
    // instead of passing.
    use super::targets::Port;
    use super::*;

    // REQ-003
    /// A handle whose slot is empty must always fail with `Stale`.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cap_forge_impossible_empty_slot() {
        let t = CapTable::empty();
        let raw_bits: u32 = kani::any();
        let forged: Cap<Port> = Cap::from_raw(CapHandle::from_word(raw_bits as azos_abi::cap::HandleWord).unwrap_or(azos_abi::cap::CAP_NULL));
        // No slot is occupied ⇒ every dereference must fail Stale.
        match t.get(forged, CapPerms::READ) {
            Err(CapError::Stale) => (),
            Err(CapError::WrongKind) => (),  // also acceptable
            _ => panic!("forged cap into empty table must not succeed"),
        }
    }

    // REQ-002
    /// After grant + revoke, the cap is never re-validated.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cap_revoked_stale() {
        let t = CapTable::empty();
        let resource: u32 = kani::any();
        let perms_bits: u8 = kani::any();
        kani::assume(perms_bits <= CapPerms::ALL.bits());
        let perms = CapPerms::from_bits_truncate(perms_bits);
        let cap: Cap<Port> = match t.grant(perms, resource) {
            Some(c) => c,
            None => return, // table was full (impossible from empty, but Kani must accept)
        };
        t.revoke(cap);
        let need = CapPerms::READ;
        let got = t.get(cap, need);
        // Either Stale (slot now empty) or some other rejection — never Ok.
        match got {
            Err(_) => (),
            Ok(_) => panic!("revoked cap returned Ok"),
        }
    }

    // REQ-017
    /// In degraded mode, a write through any (otherwise valid) cap is
    /// contained — never `Ok`. Read access is unaffected.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cap_contained_when_degraded() {
        let t = CapTable::empty();
        let resource: u32 = kani::any();
        // A cap that DOES carry WRITE, so the perms check passes and the
        // containment check is what rejects it.
        let cap: Cap<Port> = match t.grant(CapPerms::RW, resource) {
            Some(c) => c,
            None => return,
        };
        degraded_set(true);
        let w = t.get(cap, CapPerms::WRITE);
        let r = t.get(cap, CapPerms::READ);
        degraded_set(false);
        // Write is contained; read still resolves.
        assert!(matches!(w, Err(CapError::Contained)));
        assert!(matches!(r, Ok(_)));
    }

    // REQ-016
    /// D3/L4: whatever is asked, a derive never widens. The copy's rights are
    /// a subset of the source's; its deadline is no later where the source has
    /// one, and its caveats start with the source's; it is exactly one
    /// link deeper and never past `WARRANT_DEPTH_MAX`.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cap_derive_never_widens() {
        let src_perms = CapPerms::from_bits_truncate(kani::any());
        let src = Warrant {
            parent: kani::any(),
            depth: kani::any(),
            expiry_ns: kani::any(),
            flags: kani::any(),
            caveats: Caveats::NONE,
        };
        kani::assume(src.depth as usize <= WARRANT_DEPTH_MAX);
        let spec = DeriveSpec {
            rights: if kani::any() { Some(CapPerms::from_bits_truncate(kani::any())) } else { None },
            expiry_ns: kani::any(),
            caveats: Caveats::NONE,
        };
        if let Ok((p, w)) = derive_warrant(kani::any(), src_perms, &src, &spec) {
            assert!(src_perms.contains(p));
            if src.expiry_ns != 0 {
                assert!(w.expiry_ns != 0 && w.expiry_ns <= src.expiry_ns);
            }
            assert!(w.depth == src.depth + 1 && (w.depth as usize) <= WARRANT_DEPTH_MAX);
            // A weak chain stays weak: no request clears the bit.
            assert!(!src.is_weak() || w.is_weak());
            // Caveats only grow: the source's list is a prefix of the copy's.
            assert!(w.caveats.as_slice().starts_with(src.caveats.as_slice()));
        }
    }

    // REQ-004
    /// Granted cap with insufficient perms is rejected.
    #[kani::proof]
    #[kani::unwind(17)]
    fn cap_perms_required() {
        let t = CapTable::empty();
        let cap: Cap<Port> = match t.grant(CapPerms::READ, 0) {
            Some(c) => c,
            None => return,
        };
        match t.get(cap, CapPerms::WRITE) {
            Err(CapError::MissingPerms) => (),
            other => panic!("expected MissingPerms, got {:?}", other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::targets::{Port, Socket};
    use super::*;
    use core::sync::atomic::Ordering;

    /// The owner tag of a caveat block names one slot and one generation for every slot a handle can
    /// carry, so a block is never read for another slot.
    #[test]
    fn caveat_tag_names_one_slot() {
        let gens = [0u16, 1, 0x1234, u16::MAX];
        for g in gens {
            for i in 0..1usize << CapHandle::SLOT_BITS {
                let tag = CaveatBlock::tag(i, g);
                assert_eq!((tag >> 16, tag & 0xffff), (i as u64, u64::from(g)));
            }
        }
    }

    #[test]
    fn wide_caveat_owners() {
        let gen = 1;
        for i in [1usize << 16, (1 << 16) + 1] {
            let block = CaveatBlock::EMPTY;
            block.fill(CaveatBlock::tag(i, gen), &Caveats::NONE.with(Caveat::new(caveat::QUOTA, i as u64)).unwrap());
            assert!(block.is_of(CaveatBlock::tag(i, gen)));
            assert!(!block.is_of(CaveatBlock::tag(i & 0xffff, gen)));
            assert!(!block.is_of(CaveatBlock::tag(i ^ 1, gen)));
        }
    }

    /// The provenance format limits the slot field until wide warrant references exist.
    #[test]
    fn wide_slot_field_is_refused() {
        assert!(slot_fits_kept(CapHandle::SLOT_BITS, azos_decision::WARRANT_SLOT_BITS, MAX_CAPS_PER_TASK));
        assert!(slot_fits_kept(16, 16, 512));
        assert!(!slot_fits_kept(17, 16, 512), "a 17-bit slot field");
        assert!(!slot_fits_kept(24, 16, 512), "the 64-bit word's slot field");
        assert!(!slot_fits_kept(10, 16, 1 << 16), "a table of 2^16 slots");
    }

    /// `cap_store` makes a table from zeroed memory and writes nothing else:
    /// every field of the empty table reads zero.
    #[test]
    fn empty_table_is_all_zero() {
        use core::sync::atomic::Ordering::Relaxed;
        let t = CapTable::empty();
        assert!(t.first.slots.iter().all(|c| c.0.load(Relaxed) == 0));
        assert!(t.far.iter().all(|p| p.load(Relaxed).is_null()) && t.far_made.load(Relaxed) == 0);
        assert!(t.cache.iter().all(|c| c.load(Relaxed) == 0));
        assert!(t.first.ext.iter().all(|c| c.load(Relaxed) == 0));
        assert!(t.first.warrant.iter().all(|w| w.parent.load(Relaxed) == 0 && w.expiry.load(Relaxed) == 0 && w.meta.load(Relaxed) == 0));
        assert!(t.first.caveats.iter().all(|c| c.owner.load(Relaxed) == 0 && c.meta.load(Relaxed) == 0 && c.arg.iter().all(|a| a.load(Relaxed) == 0)));
        let small = [t.used.load(Relaxed) as u64, t.free_from.load(Relaxed) as u64, t.parked.load(Relaxed) as u64,
            t.no_slot.load(Relaxed) as u64, t.restarts.load(Relaxed) as u64, t.senders.load(Relaxed) as u64,
            t.derived.load(Relaxed) as u64, t.kids.load(Relaxed) as u64, t.notices.load(Relaxed) as u64,
            t.weak_tid.load(Relaxed) as u64, t.shadow_refused.load(Relaxed) as u64, t.owner.load(Relaxed) as u64,
            t.receipt_refused.load(Relaxed) as u64, t.opless_refused.load(Relaxed) as u64];
        assert!(small.iter().all(|&x| x == 0));
    }

    /// Serialises every test that touches the process-global degrade level,
    /// and every test that asserts a WRITE answer (containment refuses WRITE).
    static DEGRADE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn degrade_guard() -> std::sync::MutexGuard<'static, ()> {
        DEGRADE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn grant_and_get_roundtrip() {
        let t = CapTable::empty();
        let c: Cap<Port> = t.grant(CapPerms::RW, 42).unwrap();
        let resource = t.get(c, CapPerms::READ).unwrap();
        assert_eq!(resource, 42);
    }

    // REQ-003
    #[test]
    fn wrong_kind_fails() {
        let t = CapTable::empty();
        let c: Cap<Port> = t.grant(CapPerms::RW, 7).unwrap();
        // Forge a Cap<Socket> with the same raw handle bits — not a real
        // attack vector since Cap<T> is private to the kernel, but
        // verifies the runtime check.
        let forged = Cap::<Socket>::from_raw(c.raw());
        let kind_ok = matches!(t.get(forged, CapPerms::READ), Err(CapError::WrongKind));
        assert!(kind_ok);
    }

    // REQ-002
    #[test]
    fn revoked_cap_is_stale() {
        let t = CapTable::empty();
        let c: Cap<Port> = t.grant(CapPerms::RW, 1).unwrap();
        t.revoke(c);
        assert_eq!(t.get(c, CapPerms::READ), Err(CapError::Stale));
    }

    // REQ-004
    #[test]
    fn missing_perms_rejected() {
        let t = CapTable::empty();
        let c: Cap<Port> = t.grant(CapPerms::READ, 9).unwrap();
        assert_eq!(t.get(c, CapPerms::WRITE), Err(CapError::MissingPerms));
    }

    fn fill_remaining(t: &CapTable) {
        for _ in 0..t.free_slots() {
            t.grant::<Port>(CapPerms::READ, 0).unwrap();
        }
    }

    #[test]
    fn generation_bump_after_reuse() {
        let t = CapTable::empty();
        let c1: Cap<Port> = t.grant(CapPerms::RW, 1).unwrap();
        let g1 = c1.raw().generation();
        fill_remaining(&t);
        t.revoke(c1);
        let c2: Cap<Port> = t.grant(CapPerms::RW, 2).unwrap();
        let g2 = c2.raw().generation();
        // Same slot reused with a new generation.
        assert_eq!(c1.raw().slot(), c2.raw().slot());
        assert_ne!(g1, g2);
        // The original cap is now stale.
        assert_eq!(t.get(c1, CapPerms::READ), Err(CapError::Stale));
    }

    // REQ-001
    /// A slot's generations are all distinct through a cycle, the slot is
    /// parked at the top so no grant takes it, and only `unpark` restarts it.
    #[test]
    fn a_slot_at_the_top_is_parked_and_restarts_only_through_unpark() {
        let t = CapTable::empty();
        let first = t.grant::<Port>(CapPerms::RW, 1).unwrap();
        let slot = first.raw().slot();
        assert_eq!(first.raw().generation(), 1);
        fill_remaining(&t);
        t.revoke(first);
        let mut expect = 2u32;
        let last = loop {
            let c: Cap<Port> = t.grant(CapPerms::RW, 1).unwrap();
            assert_eq!(c.raw().slot(), slot, "only one slot is free");
            assert_eq!(c.raw().generation() as u32, expect, "a generation only rises within a cycle");
            t.revoke(c);
            if expect == CapHandle::MAX_GENERATION as u32 {
                break c;
            }
            expect += 1;
        };
        assert_eq!(t.parked(), 1);
        assert!(t.grant::<Port>(CapPerms::RW, 2).is_none(), "the sweep is still owed");
        assert_eq!(t.get(last, CapPerms::READ), Err(CapError::Stale));
        assert_eq!(t.unpark(), 1);
        assert_eq!(t.parked(), 0);
        let restarted: Cap<Port> = t.grant(CapPerms::RW, 3).unwrap();
        assert_eq!((restarted.raw().slot(), restarted.raw().generation()), (slot, 1));
        assert_eq!(t.get(last, CapPerms::READ), Err(CapError::Stale), "the top generation is not back");
        assert_eq!(
            t.get(first, CapPerms::READ),
            Ok(3),
            "the documented recurrence: after a whole cycle the first handle names the occupant",
        );
    }

    /// A slot's caveat block is checked against the occupant a reader's hot
    /// word names: a word loaded before the slot was freed and re-granted finds
    /// the block another occupant owns and refuses (`Revoked`), instead of
    /// evaluating, or charging, someone else's caveats. **Canary.** Drop the
    /// owner comparison in `gate`: the stale word is answered `Ok`.
    #[test]
    fn a_stale_word_does_not_read_the_next_occupants_caveats() {
        let t = CapTable::empty();
        let w = Warrant { caveats: Caveats::NONE.with(Caveat::new(caveat::QUOTA, 5)).unwrap(), ..Warrant::ROOT };
        let h = t.grant_warranted(ty::PORT, CapPerms::READ, 1, CapExt::NONE, w).unwrap();
        fill_remaining(&t);
        let old_word = t.slot_word(h);
        assert!(t.gate(h.slot() as usize, old_word, Probe::Use(None)).is_ok());
        assert!(t.revoke_raw(h));
        let h2 = t.grant_warranted(ty::PORT, CapPerms::READ, 2, CapExt::NONE, w).unwrap();
        assert_eq!(h2.slot(), h.slot());
        assert_eq!(t.gate(h.slot() as usize, old_word, Probe::Use(None)), Err(CapError::Revoked));
        assert!(t.gate(h2.slot() as usize, t.slot_word(h2), Probe::Use(None)).is_ok());
        assert_eq!(t.warrant_of(h2).unwrap().caveats.as_slice()[0].arg, 4, "the stale use took nothing from it");
    }

    /// A use refused for containment takes no count from a QUOTA caveat, on
    /// every resolve that contains (`get`, `get_op`); the uncontained resolves
    /// still charge. **Canary.** Move the containment test in `resolve` after
    /// the `gate` call: the two refused uses are charged, the count falls to 0 and the last
    /// assertion goes red.
    #[test]
    fn a_use_refused_for_containment_takes_no_count() {
        let _serial = degrade_guard();
        let t = CapTable::empty();
        let w = Warrant { caveats: Caveats::NONE.with(Caveat::new(caveat::QUOTA, 4)).unwrap(), ..Warrant::ROOT };
        let h = t.grant_warranted(ty::PORT, CapPerms::RW, 1, CapExt::NONE, w).unwrap();
        let c: Cap<Port> = Cap::from_raw(h);
        let left = || t.warrant_of(h).unwrap().caveats.as_slice()[0].arg;
        degraded_set(true);
        let (a, b) = (t.get(c, CapPerms::WRITE), t.get_op(c, CapPerms::WRITE, 0));
        let read = t.get(c, CapPerms::READ);
        let free = t.get_op_uncontained(c, CapPerms::WRITE, 0);
        degraded_set(false);
        assert_eq!(a, Err(CapError::Contained));
        assert_eq!(b, Err(CapError::Contained));
        assert_eq!(read, Ok(1), "READ stays live");
        assert_eq!(free, Ok(1), "the uncontained resolve is not stopped");
        assert_eq!(left(), 2, "only the READ and the uncontained use took a count");
    }

    // REQ-001
    #[test]
    fn spent_slot_is_passed_over() {
        let t = CapTable::empty();
        let first = |t: &CapTable| t.place(false, &[]).map(|p| (p.slot, p.generation));
        assert_eq!(first(&t), Some((0, 1)), "a fresh slot starts at 1");
        t.first.slots[0].store(CapSlot { generation: CapHandle::MAX_GENERATION, ..CapSlot::EMPTY });
        assert_eq!(first(&t), Some((1, 1)), "a restart is `unpark`'s, after its sweep");
    }

    /// With every free slot parked a grant is refused and writes nothing.
    #[test]
    fn a_table_of_parked_slots_refuses_and_writes_nothing() {
        let t = CapTable::empty();
        assert!(t.reach(MAX_CAPS_PER_TASK - 1));
        for i in 0..MAX_CAPS_PER_TASK {
            let slot = t.cell(i).unwrap();
            slot.store(CapSlot { generation: CapHandle::MAX_GENERATION, ..slot.load() });
        }
        assert!(t.grant::<Port>(CapPerms::RW, 1).is_none());
        assert_eq!(t.occupied(), 0);
        assert_eq!(t.free_slots(), 0);
    }

    #[test]
    fn degraded_mode_contains_writes() {
        let _serial = degrade_guard();
        // Degraded mode denies WRITE through a valid cap but leaves
        // READ live; clearing it restores writes; and a cap lacking WRITE still
        // reports MissingPerms (forgery/perms checks run first). Single test so
        // it is the only one asserting the get()-side containment behaviour.
        // The global flag itself is shared with the graded-level tests, so
        // every one of them takes `DEGRADE_LOCK` — see its doc.
        let t = CapTable::empty();
        let rw: Cap<Port> = t.grant(CapPerms::RW, 77).unwrap();
        let ro: Cap<Port> = t.grant(CapPerms::READ, 5).unwrap();

        // Normal: write resolves.
        assert_eq!(t.get(rw, CapPerms::WRITE), Ok(77));

        degraded_set(true);
        assert_eq!(t.get(rw, CapPerms::WRITE), Err(CapError::Contained));
        assert_eq!(t.get(rw, CapPerms::READ), Ok(77)); // reads stay live
        // perms check runs before containment → MissingPerms, not Contained.
        assert_eq!(t.get(ro, CapPerms::WRITE), Err(CapError::MissingPerms));
        degraded_set(false);

        // Cleared: write resolves again.
        assert_eq!(t.get(rw, CapPerms::WRITE), Ok(77));
    }

    /// `get_uncontained` is `get` minus containment and nothing else: every
    /// forgery, kind and permission refusal is the same in both states, and a
    /// write through a held capability resolves while degraded — where `get`
    /// answers `Contained` for the same handle.
    ///
    /// **Canaries.** Put the containment step into `get_uncontained`: the
    /// degraded `Ok(77)` reads `Contained`. Drop its permission check: the
    /// `MissingPerms` lines read `Ok(5)`.
    #[test]
    fn get_uncontained_is_get_without_containment() {
        let _serial = degrade_guard();
        let t = CapTable::empty();
        let rw: Cap<Port> = t.grant(CapPerms::RW, 77).unwrap();
        let ro: Cap<Port> = t.grant(CapPerms::READ, 5).unwrap();
        let gone: Cap<Port> = t.grant(CapPerms::RW, 9).unwrap();
        t.revoke(gone);
        let confused = Cap::<Socket>::from_raw(rw.raw());

        for degraded in [false, true] {
            degraded_set(degraded);
            assert_eq!(t.get_uncontained(rw, CapPerms::WRITE), Ok(77), "degraded={degraded}");
            assert_eq!(t.get_uncontained(ro, CapPerms::READ), Ok(5), "degraded={degraded}");
            assert_eq!(t.get_uncontained(ro, CapPerms::WRITE), Err(CapError::MissingPerms), "degraded={degraded}");
            assert_eq!(t.get_uncontained(gone, CapPerms::WRITE), Err(CapError::Stale), "degraded={degraded}");
            assert_eq!(t.get_uncontained(confused, CapPerms::READ), Err(CapError::WrongKind), "degraded={degraded}");
            assert_eq!(t.get_uncontained::<Port>(Cap::NULL, CapPerms::READ), Err(CapError::Stale), "degraded={degraded}");
        }
        // Still degraded: the same handle through `get` is contained.
        assert_eq!(t.get(rw, CapPerms::WRITE), Err(CapError::Contained));
        degraded_set(false);
    }

    // ── Graded degrade level tests ────────────────────────────────────────

    #[test]
    fn degrade_level_roundtrip() {
        let _serial = degrade_guard();
        // Reset to FULL after each variant so tests are independent of run order.
        degrade_level_set(DEGRADE_LEVEL_FULL);
        assert_eq!(degrade_level(), DEGRADE_LEVEL_FULL);

        degrade_level_set(DEGRADE_LEVEL_CAUTIOUS);
        assert_eq!(degrade_level(), DEGRADE_LEVEL_CAUTIOUS);

        degrade_level_set(DEGRADE_LEVEL_SLOW);
        assert_eq!(degrade_level(), DEGRADE_LEVEL_SLOW);

        degrade_level_set(DEGRADE_LEVEL_CONTAINED);
        assert_eq!(degrade_level(), DEGRADE_LEVEL_CONTAINED);

        // Restore global state for other tests.
        degrade_level_set(DEGRADE_LEVEL_FULL);
    }

    #[test]
    fn degrade_level_oob_clamps_to_contained() {
        let _serial = degrade_guard();
        // Out-of-range index (e.g. 99) must clamp to CONTAINED — fail-closed,
        // never panic.
        degrade_level_set(99);
        assert_eq!(degrade_level(), DEGRADE_LEVEL_CONTAINED);

        // Restore.
        degrade_level_set(DEGRADE_LEVEL_FULL);
    }

    #[test]
    fn degraded_set_true_maps_to_contained() {
        let _serial = degrade_guard();
        degraded_set(true);
        assert!(degraded_active());
        assert_eq!(degrade_level(), DEGRADE_LEVEL_CONTAINED);
        degraded_set(false);
    }

    /// The edge hook runs once per crossing of containment, entering and leaving, and for no other change.
    /// **Canary (by hand).** The hook called after every update: the middle rows are red.
    #[test]
    fn edge_hook_runs_at_edges() {
        static EDGES: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
        let _serial = degrade_guard();
        degrade_level_set(DEGRADE_LEVEL_FULL);
        EDGES.store(0, Ordering::SeqCst);
        set_degrade_edge_hook(|| {
            EDGES.fetch_add(1, Ordering::SeqCst);
        });
        degrade_level_set(DEGRADE_LEVEL_SLOW);
        degrade_level_set(DEGRADE_LEVEL_SLOW);
        assert_eq!(EDGES.load(Ordering::SeqCst), 0, "a level below containment is no edge");
        degrade_level_set(DEGRADE_LEVEL_CONTAINED);
        degrade_level_set(DEGRADE_LEVEL_CONTAINED);
        assert_eq!(EDGES.load(Ordering::SeqCst), 1, "entering, once");
        degraded_set(false);
        assert_eq!(EDGES.load(Ordering::SeqCst), 2, "leaving");
        degraded_set(false);
        assert_eq!(EDGES.load(Ordering::SeqCst), 2, "a clear outside containment is no edge");
        __clear_degrade_edge_hook_for_tests();
        degrade_level_set(DEGRADE_LEVEL_FULL);
    }

    /// Leaving containment restores the level it was entered from; a clear
    /// outside containment changes nothing.
    fn clears_back_to_the_earlier_level() -> bool {
        [DEGRADE_LEVEL_FULL, DEGRADE_LEVEL_CAUTIOUS, DEGRADE_LEVEL_SLOW].iter().all(|&level| {
            degrade_level_set(level);
            degraded_set(true);
            degraded_set(true);
            let contained = degraded_active();
            degraded_set(false);
            let back = degrade_level() == level;
            degraded_set(false);
            contained && back && degrade_level() == level
        })
    }

    /// **Canary.** `CANARY_CLEAR_TO_FULL` makes the clear jump to FULL: the
    /// check goes red, so it discriminates.
    #[test]
    fn degraded_set_false_restores_the_level_before_containment() {
        let _serial = degrade_guard();
        assert!(clears_back_to_the_earlier_level());
        degrade::CANARY_CLEAR_TO_FULL.store(true, Ordering::Relaxed);
        let caught = !clears_back_to_the_earlier_level();
        degrade::CANARY_CLEAR_TO_FULL.store(false, Ordering::Relaxed);
        assert!(caught, "the canary did not turn the check red");
        assert!(!a_racing_clear_reaches_full(), "an entry racing a clear restored FULL where SLOW was right");
        degrade_level_set(DEGRADE_LEVEL_FULL);
    }

    /// A whole contain-and-clear cycle lands inside an entry from SLOW whose
    /// stored origin is still FULL: the entry retries on the new word, so the
    /// clear after it lands on SLOW, not on the stale origin.
    fn a_racing_clear_reaches_full() -> bool {
        degrade_level_set(DEGRADE_LEVEL_FULL);
        degraded_set(true);
        degraded_set(false);
        degrade_level_set(DEGRADE_LEVEL_SLOW);
        between_loads::set(|| {
            degraded_set(true);
            degraded_set(false);
        });
        degraded_set(true);
        let ran = between_loads::ran();
        degraded_set(false);
        !ran || degrade_level() != DEGRADE_LEVEL_SLOW
    }

    #[test]
    fn cautious_and_slow_do_not_trip_cap_denial() {
        let _serial = degrade_guard();
        // CAUTIOUS and SLOW restrict speed only; cap-denial stays off.
        degrade_level_set(DEGRADE_LEVEL_CAUTIOUS);
        assert!(!degraded_active(), "CAUTIOUS must not arm cap-denial");

        degrade_level_set(DEGRADE_LEVEL_SLOW);
        assert!(!degraded_active(), "SLOW must not arm cap-denial");

        // Restore.
        degrade_level_set(DEGRADE_LEVEL_FULL);
    }

    #[test]
    fn null_cap_is_stale() {
        let t = CapTable::empty();
        assert_eq!(
            t.get::<Port>(Cap::NULL, CapPerms::READ),
            Err(CapError::Stale)
        );
    }

    /// A type the ABI sets aside is never held: not by a grant, not by an
    /// install at a handle's slot. Canary `reserved-domain-class-live-canary`.
    #[test]
    fn a_reserved_type_is_never_granted() {
        use azos_abi::cap::{reserved_class, CapKind};
        let t = CapTable::empty();
        for reserved in [CapType::new(CapKind::Domain, reserved_class::DOMAIN_SPARE), CapType::new(CapKind::MemObj, reserved_class::SEALED)] {
            assert!(t.grant_raw(reserved, CapPerms::RW, 1).is_none());
            assert_eq!(t.occupied(), 0);
            let h = CapHandle::pack_checked(reserved, 1, 0).expect("handle fields fit");
            assert!(!t.install_at(h, CapPerms::RW, 1, &Warrant::ROOT));
            assert_eq!(t.occupied(), 0);
        }
        assert!(t.grant_raw(ty::DOMAIN, CapPerms::RW, 1).is_some(), "the classes in use are granted");
    }

    #[test]
    fn grant_raw_refuses_null_kind() {
        // Occupancy is `kind != Null`, so a Null-kind grant would burn a
        // generation on a slot that still reads as free.
        let t = CapTable::empty();
        assert!(t.grant_raw(CapType::NULL, CapPerms::RW, 1).is_none());
        assert_eq!(t.occupied(), 0);

        // A real kind still round-trips through the same allocation path
        // `grant<T>` uses, generation included: wrap the raw handle back into
        // a typed `Cap` and dereference it through `get`, same as any other
        // caller would.
        let h = t.grant_raw(ty::SOCKET, CapPerms::READ, 7).unwrap();
        assert_ne!(h.generation(), 0);
        let cap: Cap<super::targets::Socket> = Cap::from_raw(h);
        assert_eq!(t.get(cap, CapPerms::READ), Ok(7));
    }

    #[test]
    fn holds_kind_resource_with_is_resource_specific() {
        let _serial = degrade_guard();
        let t = CapTable::empty();
        let _m0: Cap<crate::cap::targets::File> = t.grant(CapPerms::RW, 0).unwrap();
        // Only resource 0 is held — resource 1 must not be reported present,
        // even though the kind matches and READ/WRITE would pass on 0.
        assert!(t.holds_kind_resource_with(ty::FILE, 0, CapPerms::WRITE));
        assert!(!t.holds_kind_resource_with(ty::FILE, 1, CapPerms::WRITE));
        // Wrong kind at the same resource id must not match either.
        assert!(!t.holds_kind_resource_with(ty::IRQ, 0, CapPerms::WRITE));
    }

    #[test]
    fn holds_kind_resource_with_denies_write_when_degraded() {
        let _serial = degrade_guard();
        let t = CapTable::empty();
        let _m1: Cap<crate::cap::targets::File> = t.grant(CapPerms::RW, 1).unwrap();
        assert!(t.holds_kind_resource_with(ty::FILE, 1, CapPerms::WRITE));
        degraded_set(true);
        assert!(!t.holds_kind_resource_with(ty::FILE, 1, CapPerms::WRITE));
        // READ is unaffected by containment, same as `get`.
        assert!(t.holds_kind_resource_with(ty::FILE, 1, CapPerms::READ));
        degraded_set(false);
    }

    #[test]
    fn full_table_returns_none() {
        let t = CapTable::empty();
        for i in 0..MAX_CAPS_PER_TASK {
            let _: Cap<Port> = t.grant(CapPerms::RW, i as u32).unwrap();
        }
        let extra: Option<Cap<Port>> = t.grant(CapPerms::RW, 0);
        assert!(extra.is_none());
        assert_eq!(t.occupied(), MAX_CAPS_PER_TASK);
    }

    // ── Packed resources ──────────────────────────────────────────────────

    /// Packed kinds are looked up by pool index; every other kind still
    /// matches its whole resource, and `get` returns the stored value as is.
    ///
    /// **Canary.** Compare `slot.resource` instead of its index half in
    /// `lookup`: the Shm lookup by index reads `None`.
    #[test]
    fn lookup_matches_the_index_half_of_a_packed_resource_only() {
        use super::targets::{File, Shm};
        let t = CapTable::empty();
        let packed = objref::SHM.pack(3, 0x00AB_CDEF);
        let shm: Cap<Shm> = t.grant(CapPerms::RW, packed).unwrap();
        let motor: Cap<File> = t.grant(CapPerms::RW, objref::SHM.pack(3, 1)).unwrap();
        assert_eq!(t.lookup(ty::SHM, 3), Some(shm.raw()));
        assert_eq!(t.lookup(ty::SHM, packed), None, "the query is an index");
        assert_eq!(t.lookup(ty::SHM, 4), None);
        assert_eq!(t.lookup(ty::IORING, 3), None, "another kind");
        assert_eq!(t.lookup(ty::FILE, 3), None, "a bare kind matches its whole resource");
        assert_eq!(t.lookup(ty::FILE, objref::SHM.pack(3, 1)), Some(motor.raw()));
        assert_eq!(t.get(shm, CapPerms::READ), Ok(packed));

        // Port, with its own layout.
        use super::targets::Port;
        let p: Cap<Port> = t.grant(CapPerms::RW, objref::PORT.pack(2, 9)).unwrap();
        assert_eq!(t.lookup(ty::PORT, 2), Some(p.raw()));
        assert_eq!(t.lookup(ty::PORT, objref::PORT.pack(2, 9)), None, "the query is an index");
        assert_eq!(t.lookup(ty::PORT, 9), None);
    }

    /// Both presence checks refuse `Null` and the packed kinds; only the
    /// contained one refuses a WRITE while degraded.
    ///
    /// **Canaries.** Drop `is_packed_kind` from the refusal: the Shm lines read
    /// true. Put the containment step into the uncontained variant: its
    /// degraded WRITE reads false.
    #[test]
    fn presence_checks_refuse_packed_kinds_and_only_one_is_contained() {
        use super::targets::{IoRing, File, Port, Shm};
        let _serial = degrade_guard();
        let t = CapTable::empty();
        let _s: Cap<Shm> = t.grant(CapPerms::RW, 5).unwrap();
        let _r: Cap<IoRing> = t.grant(CapPerms::RW, 5).unwrap();
        let _p: Cap<Port> = t.grant(CapPerms::RW, 5).unwrap();
        let _m: Cap<File> = t.grant(CapPerms::RW, 5).unwrap();
        for need in [CapPerms::NONE, CapPerms::READ, CapPerms::WRITE] {
            for kind in [ty::SHM, ty::IORING, ty::PORT] {
                assert!(!t.holds_kind_resource_uncontained(kind, 5, need), "{kind:?}");
                assert!(!t.holds_kind_resource_with(kind, 5, need), "{kind:?}");
            }
            assert!(!t.holds_kind_resource_uncontained(CapType::NULL, 5, need));
        }
        degraded_set(true);
        assert!(t.holds_kind_resource_uncontained(ty::FILE, 5, CapPerms::WRITE));
        assert!(!t.holds_kind_resource_with(ty::FILE, 5, CapPerms::WRITE));
        degraded_set(false);
        assert!(t.holds_kind_resource_with(ty::FILE, 5, CapPerms::WRITE));
        assert!(!t.holds_kind_resource_uncontained(ty::FILE, 6, CapPerms::NONE));
    }

    /// `holds_packed_ref` answers for the exact `(index, generation)` of one
    /// packed kind: another generation at the same index, another kind storing
    /// the same value, missing permissions and every non-packed kind are not
    /// held, and a stale capability in a lower slot does not hide a live one
    /// above it.
    ///
    /// **Canaries.** Compare the index halves instead of the whole value: the
    /// other-generation line reads `true`. Drop `s.kind == kind`: the Port line
    /// does. Drop the permission test: the WRITE line does.
    #[test]
    fn holds_packed_ref_matches_the_whole_reference_of_one_packed_kind() {
        use super::targets::{Port, Shm, File};
        let t = CapTable::empty();
        let _stale: Cap<Shm> = t.grant(CapPerms::RW, objref::SHM.pack(3, 1)).unwrap();
        let _live: Cap<Shm> = t.grant(CapPerms::READ, objref::SHM.pack(3, 2)).unwrap();
        let _port: Cap<Port> = t.grant(CapPerms::RW, objref::SHM.pack(4, 1)).unwrap();
        let _motor: Cap<File> = t.grant(CapPerms::RW, 5).unwrap();

        assert!(t.holds_packed_ref(ty::SHM, objref::SHM.pack(3, 2), CapPerms::READ), "the live cap above a stale one");
        assert!(t.holds_packed_ref(ty::SHM, objref::SHM.pack(3, 1), CapPerms::RW));
        assert!(!t.holds_packed_ref(ty::SHM, objref::SHM.pack(3, 2), CapPerms::WRITE), "a READ-only cap");
        assert!(!t.holds_packed_ref(ty::SHM, objref::SHM.pack(3, 3), CapPerms::READ), "another generation");
        assert!(!t.holds_packed_ref(ty::SHM, objref::SHM.pack(4, 1), CapPerms::READ), "a Port cap with that value");
        assert!(!t.holds_packed_ref(ty::FILE, 5, CapPerms::READ), "not a packed kind");
        assert!(!t.holds_packed_ref(CapType::NULL, 0, CapPerms::NONE));
    }

    /// `revoke_kind_at_index` takes every capability of one kind at one packed
    /// index and nothing else — not another index of the same kind, not
    /// another kind at the same index, not a non-packed kind — and a revoked
    /// handle stays stale after its slot is granted again.
    ///
    /// **Canary.** Drop the index compare from `revoke_kind_at_index`: the
    /// Shm-at-index-4 line reads `Stale` too.
    #[test]
    fn revoke_kind_at_index_takes_one_index_of_one_kind_and_keeps_slot_generations() {
        use super::targets::{IoRing, File, Shm};
        let t = CapTable::empty();
        let a: Cap<Shm> = t.grant(CapPerms::RW, objref::SHM.pack(3, 7)).unwrap();
        let elsewhere: Cap<Shm> = t.grant(CapPerms::READ, objref::SHM.pack(4, 1)).unwrap();
        let r: Cap<IoRing> = t.grant(CapPerms::RW, objref::IO_RING.pack(3, 7)).unwrap();
        let m: Cap<File> = t.grant(CapPerms::RW, 3).unwrap();
        fill_remaining(&t);
        assert_eq!(t.revoke_kind_at_index(ty::SHM, 3), 1);
        assert_eq!(t.get(a, CapPerms::READ), Err(CapError::Stale), "the swept index");
        assert_eq!(t.get(elsewhere, CapPerms::READ), Ok(objref::SHM.pack(4, 1)), "another index, same kind");
        assert_eq!(t.get(r, CapPerms::READ), Ok(objref::IO_RING.pack(3, 7)), "another kind, same index");
        assert_eq!(t.get(m, CapPerms::READ), Ok(3), "not a packed kind");
        assert_eq!(t.revoke_kind_at_index(ty::SHM, 3), 0, "a second pass");
        assert_eq!(t.revoke_kind_at_index(CapType::NULL, 3), 0);
        let again: Cap<Shm> = t.grant(CapPerms::RW, objref::SHM.pack(3, 7)).unwrap();
        assert_eq!(again.raw().slot(), a.raw().slot(), "precondition: the slot was reused");
        assert_eq!(t.get(a, CapPerms::READ), Err(CapError::Stale), "the old handle stays stale");
    }

    /// A fork child's table answers to the parent's exact
    /// handles, and only through `install_at`'s rules.
    #[test]
    fn install_at_reproduces_a_handle_and_never_lowers_a_generation() {
        let parent = CapTable::empty();
        let _pad: Cap<Port> = parent.grant(CapPerms::RW, 1).unwrap();
        let h: Cap<Socket> = parent.grant(CapPerms::READ, 9).unwrap();
        let child = CapTable::empty();
        assert!(child.install_at(h.raw(), CapPerms::READ, 42, &Warrant::ROOT));
        assert_eq!(child.get(h, CapPerms::READ), Ok(42), "same handle, the child's own resource");
        assert!(!child.install_at(h.raw(), CapPerms::READ, 43, &Warrant::ROOT), "an occupied slot is refused");
        child.revoke(h);
        assert!(!child.install_at(h.raw(), CapPerms::READ, 44, &Warrant::ROOT), "the slot's counter reached the generation: refused");
        assert!(!child.install_at(azos_abi::cap::CAP_NULL, CapPerms::READ, 1, &Warrant::ROOT), "null");
        let wide = CapHandle::pack_checked(ty::SOCKET, 1, MAX_CAPS_PER_TASK as u32).expect("handle fields fit");
        assert!(!child.install_at(wide, CapPerms::READ, 1, &Warrant::ROOT), "a slot outside the table");
        // scan in chunks of one finds both parent entries, in slot order.
        let mut out = [(azos_abi::cap::CAP_NULL, CapPerms::NONE, 0u32); 1];
        let (n, next) = parent.scan(0, &mut out, |_| true);
        assert_eq!((n, out[0].1, out[0].2), (1, CapPerms::RW, 1));
        let (n, _) = parent.scan(next, &mut out, |k| k == ty::SOCKET);
        assert_eq!((n, out[0].0, out[0].1, out[0].2), (1, h.raw(), CapPerms::READ, 9));
        // clear_slot frees the slot and keeps its generation.
        child.clear_slot(h.raw().slot() as usize);
        assert_eq!(child.get(h, CapPerms::READ), Err(CapError::Stale));
        let again: Cap<Socket> = child.grant(CapPerms::READ, 1).unwrap();
        assert!(again.raw().generation() > h.raw().generation() || again.raw().slot() != h.raw().slot());
    }

    // ── `degrade_level_cap_pct` mapping tests ───────────────────────────────
    //
    // These 6 tests have moved to crates/domains/robot/degrade-policy/src/lib.rs where
    // they live next to the mapping function (level_cap_pct) and run via
    // `cargo test` from that crate's directory. The cap-tests host runner
    // no longer needs to cover them. This file no longer
    // re-exports the function (the robot domain calls the leaf directly).

    #[test]
    fn allocation_rotates() {
        let t = CapTable::empty();
        let _a: Cap<Port> = t.grant(CapPerms::RW, 1).unwrap();
        let b: Cap<Port> = t.grant(CapPerms::RW, 2).unwrap();
        let c: Cap<Port> = t.grant(CapPerms::RW, 3).unwrap();
        assert_eq!((b.raw().slot(), c.raw().slot()), (1, 2));
        t.revoke(b);
        let d: Cap<Port> = t.grant(CapPerms::RW, 4).unwrap();
        assert_eq!(d.raw().slot(), 3);
        let e: Cap<Port> = t.grant(CapPerms::RW, 5).unwrap();
        assert_eq!(e.raw().slot(), 4);
        assert_eq!(t.lookup(ty::PORT, 3).map(|h| h.slot()), Some(2));
        assert_eq!(t.lookup(ty::PORT, 5).map(|h| h.slot()), Some(4));
        assert_eq!(t.lookup(ty::PORT, 2), None, "revoked");
        assert_eq!(t.occupied(), 4);
        t.clear_all();
        assert_eq!(t.occupied(), 0);
        assert_eq!(t.lookup(ty::PORT, 3), None, "wiped, and not from the cache");
        let f: Cap<Port> = t.grant(CapPerms::RW, 6).unwrap();
        assert_eq!(f.raw().slot(), 0);
    }
}
