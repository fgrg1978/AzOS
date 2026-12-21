// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each entry is gated, in order, by the submitter's seccomp profile, the owner's pledge bit, the capability, and containment on a write.
//! A refused entry completes with [`CQE_F_REFUSED`]. No entry runs unless the CQ has room for its completion. The queues share one 4 KiB page.

use crate::cap::ty;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use azos_sync::SpinLock;

use crate::cap::objref;
use crate::cap::{CapError, CapPerms, CapType};
use crate::port_link::{LinkSet, PortLink};

/// How a `Cap<IoRing>` packs `(index, generation)`: 8 + 24 bits
/// (`objref::IO_RING`).
const LAYOUT: objref::Layout = objref::IO_RING;

/// Number of entries in each queue.
pub const RING_SQ_SIZE: usize = 32;
pub const RING_CQ_SIZE: usize = 32;

/// Maximum data per slot in the data buffer.
pub const RING_DATA_SLOT_SIZE: usize = 64;

/// Total data buffer size.
pub const RING_DATA_BUF_SIZE: usize = 2048;

/// Maximum number of io_rings system-wide. Kconfig `MAX_IO_RINGS`
/// (default 16; at most 256, the assertion below).
pub const MAX_IO_RINGS: usize = azos_limits::MAX_IO_RINGS;

/// A `Cap<IoRing>` stores a packed `(index, generation)` with
/// `LAYOUT.idx_bits()` of index, so every ring index must fit them.
const _: () = assert!(MAX_IO_RINGS <= 1 << LAYOUT.idx_bits());

// ---------------------------------------------------------------------------
// Ring opcodes
// ---------------------------------------------------------------------------

pub const OP_NOP: u16 = 0;
pub const OP_NET_SEND: u16 = 8;
/// `NODE_RECV` on a ring: `param0` a `Cap<Socket>` handle of the ring's owner
/// (`READ`), `param1`/`param2` the window the bytes land in (a `data_buf`
/// window, or a registered buffer with [`SQE_F_FIXED`]). Never waits.
pub const OP_NET_RECV: u16 = 9;
/// Register a buffer: pin a range of a `MemObj` the ring's owner already maps
/// and name it by slot, so that entries with [`SQE_F_FIXED`] reach it without
/// a user range validated or copied per operation. `param0` a `Cap<Shm>` handle
/// of the owner (`READ | WRITE | MAP`), `param1` the byte offset of the range
/// in the object, `param2` its length, `reg` the slot to fill (below
/// [`RING_MAX_REGBUFS`], free). Completes with `0`. Takes no `MemObj` table
/// slot: the object is the one the owner holds.
pub const OP_BUF_REGISTER: u16 = 10;
/// Give back the buffer in slot `reg` ([`OP_BUF_REGISTER`]); `Invalid` for a
/// slot that holds none. Completes with `0`.
pub const OP_BUF_UNREGISTER: u16 = 11;
/// `NODE_READ` on a ring: `param0` a `Cap<File>` handle of the
/// ring's owner (`READ`), `param1`/`param2` the `data_buf` window to read into.
pub const OP_FILE_READ: u16 = 12;
/// `NODE_WRITE` on a ring: `param0` a `Cap<File>` handle (`WRITE`,
/// refused while contained), `param1`/`param2` the `data_buf` window to write.
pub const OP_FILE_WRITE: u16 = 13;
/// An IDL call on a kernel-hosted endpoint (`azos_abi::io_ring::OP_CALL`):
/// `param0` the endpoint handle, `param1` the offset of its message window in
/// `data_buf`, `param2` the request's words. [`dispatch_sqe`] bounds the
/// window and copies the words once; [`IoRingOps::idl_call`] answers.
pub const OP_CALL: u16 = 14;
/// Words of an [`OP_CALL`] message.
pub const CALL_WORDS: usize = azos_abi::io_ring::CALL_WORDS;
/// Bytes of an [`OP_CALL`] message window.
pub const CALL_WINDOW: usize = azos_abi::io_ring::CALL_WINDOW;
/// A completion at a deadline (`SYS_SLEEP_UNTIL`'s twin): `param0 | param1 <<
/// 32` is the deadline in nanoseconds on the time counter. Completes with `1`
/// in the pass that sees it when the deadline had already passed, otherwise
/// the entry is PARKED and completes with `0` in the first pass at or after
/// the deadline. Without an SQ poller a pass is a submit, so a parked timer
/// completes on the owner's next `SYS_RING_ENTER` after its deadline
/// (a submit with an empty SQ only reaps).
pub const OP_TIMER: u16 = 16;
/// A completion when a futex word of a shm region changes: `param0` a `Cap<Shm>` handle of
/// the owner (`READ`), `param1` the byte offset of a 4-aligned `u32` in the
/// region, `param2` the expected value. Completes with `1` when the word
/// already differs, else parks and completes with `0` in the first pass that
/// sees it differ; a capability revoked while parked completes the entry as a
/// refusal. Checked against `SYS_FUTEX_WAIT`'s row, as the call is.
pub const OP_NOTIFY_WAIT: u16 = 17;

/// Start an SQ poller for this ring: a kernel task that consumes the SQ
/// without a syscall (Linux's `IORING_SETUP_SQPOLL`, asked for in-band).
/// Allowed only when the owner's topology row declares `sqpoll_idle_ms`
/// (off by default); refused with `Refused` otherwise. Completes with 0 once
/// the poller exists; the entries queued behind it are the poller's. Every
/// entry the poller runs is authorized exactly as a submitted one: the
/// owner's seccomp profile, the owner's capabilities, containment, and the
/// op table's own rules (the motor layer's halt rule among them).
pub const OP_SQPOLL_START: u16 = 18;

/// Make every write queued before this entry durable (twin of
/// `NODE_FSYNC`: `param0` is a `Cap<File>`, any permission). Never waits
/// in the submit: the entry asks the filesystem's flusher for a flush
/// ([`IoRingOps::file_fsync`] answers a ticket) and parks; it completes with
/// [`CQE_F_DURABLE`] once that flush is done ([`IoRingOps::fsync_done`]), from
/// the flush path ([`io_ring_flush_posted`]) or the ring's next pass,
/// whichever claims the ring first. A real-time submitter only enqueues.
pub const OP_FSYNC: u16 = 19;

/// Read sectors of a partition into the data buffer: `param0` is the `block`
/// endpoint's badge (partition `n` is badge `n + 1`), `param1` the buffer
/// offset, `param2` the length in bytes (a multiple of 512), and the entry's
/// `addr` (low half) and `reg` (high half) the first sector, relative to the
/// partition. Needs `READ`, and `ImageProfile::ifaces` listing `block`.
pub const OP_BLOCK_READ: u16 = 20;
/// Write sectors of a partition from the data buffer, as [`OP_BLOCK_READ`].
/// Needs `WRITE`, and is refused while contained.
pub const OP_BLOCK_WRITE: u16 = 21;
/// `NODE_CONNECT` on a ring: `param0` a `Cap<Socket>` handle of the ring's
/// owner (`WRITE`), `param1`/`param2` the `data_buf` window of an
/// `azos_abi::net::ConnectReq`, copied out once. The handshake is started
/// without waiting and the entry parks until it ends or its deadline passes.
pub const OP_NET_CONNECT: u16 = 22;
/// `NODE_ACCEPT` on a ring: `param0` a listening `Cap<Socket>` of the ring's
/// owner (`READ`). Completes at once when a connection is waiting, else
/// parks until one is; the new handle rides in the completion with
/// [`CQE_F_HANDLE`].
pub const OP_NET_ACCEPT: u16 = 23;

/// [`SqEntry::flags`] bit: the next entry runs only after this one completed
/// in its pass with a non-negative result. A failed or refused linked entry
/// completes the next one with `Canceled` and [`CQE_F_REFUSED`] without
/// running it (and so on down the chain). A linked entry that PARKS (an
/// `OP_FSYNC`, a timer) is a barrier: the pass stops consuming the SQ until
/// it completes; if it then fails, the next entry is canceled. The chain is
/// the run of LINK entries in SQ order; writes before an `OP_FSYNC` are in
/// its flush by SQ order alone, the link adds "do not run the fsync if the
/// write failed" and, the other way, "nothing after the fsync before it".
pub const SQE_F_LINK: u16 = 1 << 0;

/// [`SqEntry::flags`] bit: the entry's buffer is a registered one
/// ([`OP_BUF_REGISTER`]): `reg` is its slot, `param1` the byte offset inside it
/// and `param2` the length, in place of a window of `data_buf`. The data-moving
/// opcodes take it ([`OP_NET_SEND`], [`OP_NET_RECV`], [`OP_FILE_READ`],
/// [`OP_FILE_WRITE`]); any other opcode refuses it with `Invalid`
/// ([`IO_ERR_INVALID_PARAM`]), the block opcodes included (their `reg` is half
/// of a sector number).
pub const SQE_F_FIXED: u16 = 1 << 1;

/// [`IoRing::sq_flags`] bit: an SQ poller runs this ring.
pub const SQ_F_SQPOLL: u32 = 1 << 0;
/// [`IoRing::sq_flags`] bit: the poller has parked; ring 3 must call
/// `SYS_RING_ENTER` once after publishing `sq_tail` to wake it. Read
/// it only after a full fence following the `sq_tail` store: the poller sets
/// it, fences, and re-reads `sq_tail` before parking, so one side always sees
/// the other.
pub const SQ_F_NEED_WAKEUP: u32 = 1 << 1;

/// Most entries (timers, waits and fsyncs) one ring holds parked at once
/// (Kconfig `IORING_MAX_PARKED`, default 8). Each parked
/// entry holds one reserved completion slot, so a parked entry can always
/// complete; the reservation counts against the CQ's back-pressure.
pub const RING_MAX_PARKED: usize = azos_limits::IORING_MAX_PARKED;
const _: () = assert!(RING_MAX_PARKED >= 1 && RING_MAX_PARKED <= RING_CQ_SIZE);

/// Registered buffers one ring holds (Kconfig `IORING_MAX_REGBUFS`, default 4).
/// A slot is named by an SQE's `reg`.
pub const RING_MAX_REGBUFS: usize = azos_limits::IORING_MAX_REGBUFS;
const _: () = assert!(RING_MAX_REGBUFS >= 1 && RING_MAX_REGBUFS <= u16::MAX as usize);
/// A parked block window is `(offset, length)` in two `u16`s.
const _: () = assert!(RING_DATA_BUF_SIZE <= u16::MAX as usize);

// ---------------------------------------------------------------------------
// Shared structures (mapped in both kernel and userspace)
// ---------------------------------------------------------------------------

/// The entries and the page, `#[repr(C)]` in the io_ring ABI surface: one
/// definition for the kernel and ring 3.
pub use azos_abi::io_ring::{CqEntry, IoRing, SqEntry};

/// [`CqEntry::flags`] bit: the kernel refused the entry, and `result` is a
/// negative errno (`azos_abi::error::Status`). Clear when the operation ran:
/// `result` is then the operation's own answer, negative driver codes included,
/// so a refusal can never be mistaken for one.
///
/// The refusals, in the order they are checked: `Unsupported` for an opcode this
/// kernel does not execute (and an [`OP_CALL`] on a task-hosted endpoint);
/// `Refused` for the submitter's seccomp profile; `Denied` for its Domain's
/// pledge mask; `Invalid` for an argument rejected before the capability check
/// reads it; `CapPerms` for a capability the ring's owner does not hold (or
/// an op its mask omits); `Again` for a write refused by containment; and the
/// typed call's own code where an op-table entry refuses as that call does. An
/// [`OP_CALL`] that reached its interface is never refused here: the
/// interface's own answer (a denial, a halt rule's refusal) is its reply.
pub const CQE_F_REFUSED: u32 = 1 << 0;

/// [`CqEntry::flags`] bit: the operation was ACCEPTED ONTO A QUEUE and is not
/// yet durable or on the wire: an `OP_FILE_WRITE` is in the FAT32 write-back
/// cache (`FS_WRITEBACK`) or written through without a device flush, an
/// `OP_NET_SEND` is on the NIC's TX queue. An `OP_FSYNC` makes the writes
/// durable. Set only with a positive result (bytes queued).
pub const CQE_F_QUEUED: u32 = 1 << 1;

/// [`CqEntry::flags`] bit: an `OP_FSYNC` completed at a flush point: every
/// write queued before it was written back and the device flushed. Set only
/// with result 0; a failed flush completes with `Io` and no flag.
pub const CQE_F_DURABLE: u32 = 1 << 2;

/// [`CqEntry::flags`] bit: `result` holds, all 32 bits of it, the handle an
/// [`OP_NET_ACCEPT`] minted into the owner's table. A handle's top bits are its
/// capability type, so the word may read negative: it is not a failure, and a
/// linked entry after it runs.
pub const CQE_F_HANDLE: u32 = 1 << 3;

// The kernel's names for the page's constants are the ABI's.
const _: () = {
    assert!(RING_GEOMETRY.fits());
    // Opcodes, flags and sizes ring 3 compiles against (`azos_abi::io_ring`).
    assert!(OP_NOP == azos_abi::io_ring::OP_NOP);
    assert!(OP_NET_SEND == azos_abi::io_ring::OP_NET_SEND);
    assert!(OP_NET_RECV == azos_abi::io_ring::OP_NET_RECV);
    assert!(OP_BUF_REGISTER == azos_abi::io_ring::OP_BUF_REGISTER);
    assert!(OP_BUF_UNREGISTER == azos_abi::io_ring::OP_BUF_UNREGISTER);
    assert!(SQE_F_FIXED == azos_abi::io_ring::SQE_F_FIXED);
    assert!(OP_FILE_READ == azos_abi::io_ring::OP_FILE_READ);
    assert!(OP_FILE_WRITE == azos_abi::io_ring::OP_FILE_WRITE);
    assert!(OP_CALL == azos_abi::io_ring::OP_CALL);
    assert!(CALL_WINDOW <= RING_DATA_BUF_SIZE && CALL_WINDOW % 8 == 0);
    assert!(OP_TIMER == azos_abi::io_ring::OP_TIMER);
    assert!(OP_NOTIFY_WAIT == azos_abi::io_ring::OP_NOTIFY_WAIT);
    assert!(OP_SQPOLL_START == azos_abi::io_ring::OP_SQPOLL_START);
    assert!(OP_FSYNC == azos_abi::io_ring::OP_FSYNC);
    assert!(OP_BLOCK_READ == azos_abi::io_ring::OP_BLOCK_READ);
    assert!(OP_BLOCK_WRITE == azos_abi::io_ring::OP_BLOCK_WRITE);
    assert!(OP_NET_CONNECT == azos_abi::io_ring::OP_NET_CONNECT);
    assert!(OP_NET_ACCEPT == azos_abi::io_ring::OP_NET_ACCEPT);
    assert!(CQE_F_HANDLE == azos_abi::io_ring::CQE_F_HANDLE);
    assert!(SQE_F_LINK == azos_abi::io_ring::SQE_F_LINK);
    assert!(CQE_F_QUEUED == azos_abi::io_ring::CQE_F_QUEUED);
    assert!(CQE_F_DURABLE == azos_abi::io_ring::CQE_F_DURABLE);
    assert!(SQ_F_SQPOLL == azos_abi::io_ring::SQ_F_SQPOLL);
    assert!(SQ_F_NEED_WAKEUP == azos_abi::io_ring::SQ_F_NEED_WAKEUP);
    assert!(CQE_F_REFUSED == azos_abi::io_ring::CQE_F_REFUSED);
    assert!(RING_SQ_SIZE == azos_abi::io_ring::SQ_SIZE as usize);
    assert!(RING_CQ_SIZE == azos_abi::io_ring::CQ_SIZE as usize);
    assert!(RING_DATA_BUF_SIZE == azos_abi::io_ring::DATA_SIZE);
    assert!(core::mem::size_of::<IoRing>() <= azos_arch::PAGE_SIZE);
};

/// What the kernel writes at `azos_abi::io_ring::GEOMETRY`: the layout of
/// [`IoRing`] in the one page `SYS_RING_SETUP` maps. Never read back: the
/// page is ring 3's to write.
const RING_GEOMETRY: azos_abi::io_ring::Geometry =
    azos_abi::io_ring::Geometry::of_constants(azos_arch::PAGE_SIZE as u32);

// ---------------------------------------------------------------------------
// Kernel-side ring management
// ---------------------------------------------------------------------------

/// Kernel state for one io_ring instance.
pub struct IoRingState {
    /// Physical address of the shared page (0 = unused slot).
    pub phys_addr: usize,
    /// Owning task TID (as `usize`). Read by [`io_ring_owner`] and by the
    /// per-opcode capability check in [`dispatch_sqe`].
    pub owner_task: usize,
    /// Ring ID (index in global array).
    pub ring_id: u32,
    /// Whether this ring is active.
    pub active: bool,
    /// `true` iff the ring was created by a kernel task (`user_pt == 0`).
    ///
    /// **WHY it is captured at create time (W3-F3):** a pass that runs in
    /// kernel context — as the deleted M05 worker drained every ring — sees
    /// "the current task" as privileged, so a capability check written
    /// against it would be unconditionally satisfied there and enforce
    /// nothing. Recording the creator's privilege — and its TID — makes the
    /// check a property of the ring, whoever runs the pass.
    pub owner_privileged: bool,
    /// `true` while a submit pass is dereferencing `phys_addr` outside the
    /// table lock.
    ///
    /// **WHY (W3-F3):** `dispatch_sqe` calls into drivers (I2C transfers,
    /// motor writes); holding an IRQ-saving spinlock across that would pin
    /// interrupts off for milliseconds and is a control-loop jitter source in
    /// its own right. So the submit path copies `phys_addr` out and drops the
    /// lock — which reopens `io_ring_destroy` freeing the page under it. This
    /// flag closes that window: destroy refuses while a pass is in flight.
    pub in_flight: bool,
    /// `true` when the owning task died while a submit pass held an in-flight
    /// claim: the slot is already `active = false` (so no *new* claim can
    /// start) but its page is still being dereferenced and must not be freed
    /// until [`release_ring`] closes the claim.
    ///
    /// **WHY (IPC-3):** the task-exit hook must not spin waiting for the
    /// submit pass, and it must not free the page under it either — that is
    /// precisely the use-after-free `in_flight` was introduced to prevent.
    /// Deferring the free to the claim's own exit point is the only place
    /// where "the pass is definitely finished" is known, and `release_ring`
    /// already holds the table lock there.
    ///
    /// **Verified true, not just asserted.** Every
    /// transition of `active`/`in_flight`/`orphaned` runs under
    /// `IO_RINGS.lock_irqsave()`, and there are exactly four call sites:
    /// `claim_ring`'s `if !state.active || state.in_flight { return None; }`
    /// refuses to hand out `phys_addr` a second time; `io_ring_destroy` and
    /// `io_ring_release_all` both re-check `state.in_flight` under the same
    /// lock before touching `phys_addr`, and the latter *defers* — setting
    /// `orphaned` instead of freeing — exactly when it finds the flag set;
    /// `release_ring` is the only place that clears `in_flight` and the only
    /// place that acts on `orphaned`, and it does both under the lock too.
    /// `io_ring_create` reads `orphaned` under the same lock and takes a slot
    /// only when it is neither `active` nor `orphaned`, so an orphan's slot
    /// and page are not handed to a new ring before `release_ring` has run.
    /// Because all four are mutually exclusive on the same lock, "no *new*
    /// claim can start" and "the page is freed at most once, by whichever
    /// call observes the pass ending" both hold by construction, not by
    /// convention. `io_ring_submit` is the only kernel caller of
    /// `claim_ring`, and it pairs it with `release_ring` on every exit path
    /// (the `#[test] a_ring_orphaned_mid_pass_accepts_no_new_claim` test in io_ring/tests.rs
    /// exercises the deferred-free arm directly).
    pub orphaned: bool,
    /// Generation of the ring in this slot: stamped by
    /// `io_ring_create`, 0 once the slot is reusable.
    ///
    /// A `Cap<IoRing>` stores `(slot, generation)` and resolves only while the
    /// slot is active and carries that generation, so a capability to a
    /// destroyed ring never reaches the next ring at its index, in any task's
    /// table. Cleared with the slot by `IoRingState::empty()` in
    /// `io_ring_destroy`, `io_ring_release_all` and, for an orphan, in
    /// `release_ring` when its pass ends: an orphaned slot keeps its generation
    /// while it is not reusable, and resolves nothing because it is not active.
    pub generation: u32,
    /// The user virtual address the page is mapped at in its owner's address
    /// space, 0 when it is mapped nowhere (a kernel-created ring, or a ring 3
    /// ring before `SYS_RING_SETUP` recorded its mapping).
    ///
    /// **A mapped ring is freed only after it is unmapped.** Freeing the page
    /// while a user PTE still names it hands ring 3 a frame the allocator gives
    /// to someone else, so [`destroy_locked`] refuses a mapped ring and only
    /// [`io_ring_destroy_mapped_ref`] takes one, calling its unmap before the
    /// free. The exit path ([`io_ring_release_all`]) frees without unmapping:
    /// the dead task's address space never runs again, and its end
    /// (`process::destroy_user_address_space`) clears the leaf of the page's
    /// record (a physical range) without freeing the frame, so it is not freed
    /// twice.
    pub user_va: usize,
    /// TID of this ring's SQ poller, 0 when it has none. Set once, by the pass
    /// that ran the ring's [`OP_SQPOLL_START`]; the ring keeps its poller until
    /// it is destroyed, and every destroy wakes it so it can see the ring gone
    /// and exit.
    pub poller_tid: u32,
    /// The poller's idle time before it parks, from the owner's topology row.
    pub sqpoll_idle_ms: u32,
    /// The page was charged to `owner_task`'s budget at create.
    pub charged: bool,
    /// The Domain the page and the entry were charged to at create (valid with
    /// `charged`): what is given back, whatever has become of the owner's task
    /// slot by then (a ring caught in flight is freed after the owner exited).
    pub charge_key: u32,
    /// The event port this ring is bound to as a source (`PORT_BIND`,
    /// type 1), or `PortLink::NONE`. A pass that wrote at least one completion
    /// reads it when its claim is released and signals that port after the
    /// table lock is dropped ([`release_ring_with`]).
    pub link: PortLink,
    /// [`io_ring_flush_posted`] found the ring in flight: the pass holding
    /// the claim may have reaped before the flush ended, so the claim's
    /// release reaps once more ([`release_ring_with`]).
    pub reap_again: bool,
    /// [`io_ring_worker_pass`] found the ring in flight: the claim's release
    /// wakes the worker again.
    pub kick_on_release: bool,
}

impl IoRingState {
    pub const fn empty() -> Self {
        Self {
            phys_addr: 0,
            owner_task: usize::MAX,
            ring_id: 0,
            active: false,
            owner_privileged: false,
            in_flight: false,
            orphaned: false,
            generation: 0,
            user_va: 0,
            poller_tid: 0,
            sqpoll_idle_ms: 0,
            charged: false,
            charge_key: 0,
            link: PortLink::NONE,
            reap_again: false,
            kick_on_release: false,
        }
    }
}

/// Global array of io_ring instances.
///
/// Protected by a single `SpinLock` covering the whole table, the same shape
/// as `memobj.rs`'s
/// `MEMOBJS` and `irq_bind.rs`'s `IRQ_BINDINGS`.
///
/// **WHY (W3-F3):** this was the one table in the crate still declared
/// `static mut`, with every accessor touching it in a bare `unsafe` block and
/// no synchronization at all, while `SYS_IO_SETUP` / `SYS_IO_SUBMIT` /
/// `SYS_IO_WAIT` reach it from ring 3 on any hart. Two harts could both
/// observe `!IO_RINGS[i].active` and both claim slot `i` — one page leaked
/// and two tasks sharing a ring id — and `io_ring_destroy` racing
/// `io_ring_submit` freed the page while the other hart was still writing
/// completions into it. `lock_irqsave()` throughout, matching its five
/// siblings, so an IRQ-context caller can be added later without silently
/// reintroducing a same-hart deadlock.
const EMPTY_RING: IoRingState = IoRingState::empty();

/// The ring table plus its per-slot generation sources,
/// under the same lock. `Deref`/
/// `DerefMut` to the ring array so every existing `rings[i]` / `rings.iter()`
/// accessor below is unchanged; only `create_core` reads `next_gen`.
struct IoRingTable {
    rings: [IoRingState; MAX_IO_RINGS],
    /// Entry `i` is the generation index `i`'s *next* create will stamp.
    /// Starts at 1 (`0` doubles as the mid-sweep marker), never reset by an
    /// ordinary release — only by that slot's own targeted wrap sweep. See
    /// `objref`'s module doc ("Per-slot generations...").
    next_gen: [u32; MAX_IO_RINGS],
}

impl core::ops::Deref for IoRingTable {
    type Target = [IoRingState; MAX_IO_RINGS];
    fn deref(&self) -> &Self::Target {
        &self.rings
    }
}

impl core::ops::DerefMut for IoRingTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rings
    }
}

static IO_RINGS: SpinLock<IoRingTable> = SpinLock::new(IoRingTable {
    rings: [EMPTY_RING; MAX_IO_RINGS],
    next_gen: [1u32; MAX_IO_RINGS],
});

/// What a parked entry waits for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ParkedOn {
    Free,
    /// [`OP_TIMER`]: the deadline in nanoseconds.
    Timer(u64),
    /// [`OP_NOTIFY_WAIT`]: `(Cap<Shm> handle, offset, expected)`.
    Word(u32, u32, u32),
    /// [`OP_FSYNC`]: the flush ticket [`IoRingOps::file_fsync`] answered.
    Flush(u64),
    /// [`OP_BLOCK_READ`] / [`OP_BLOCK_WRITE`] queued on the block request
    /// layer: the token [`IoRingOps::block_start`] answered, the data-buffer
    /// offset and byte length of the window, and whether it is a write.
    Block(u32, u16, u16, bool),
    /// [`OP_NET_ACCEPT`]: the listener's `Cap<Socket>` handle, resolved again
    /// on every look.
    Accept(u32),
    /// [`OP_NET_CONNECT`] with its handshake running: the socket's handle and
    /// the deadline in nanoseconds (`u64::MAX`: the stack's own budget); the
    /// attempt its start answered is [`Parked::attempt`].
    Connect(u32, u64),
}

/// One parked entry: what it waits for and the tag its completion carries.
#[derive(Clone, Copy)]
struct Parked {
    on: ParkedOn,
    user_data: u64,
    /// The connect attempt a [`ParkedOn::Connect`] looks at; 0 otherwise.
    /// Kept out of [`ParkedOn`] so the slot stays 32 bytes.
    attempt: u32,
    /// The entry carried [`SQE_F_LINK`]: it is the ring's barrier.
    link: bool,
}

/// The entries one ring holds parked, kernel-side (never on the shared page,
/// which ring 3 can rewrite).
#[derive(Clone, Copy)]
struct ParkedSet {
    e: [Parked; RING_MAX_PARKED],
    /// Occupied entries; each holds one reserved completion slot.
    n: u32,
    /// A linked entry is parked: the SQ is not consumed until it completes.
    barrier: bool,
    /// A failed linked entry cancels its successor, even across passes.
    cancel_next: bool,
}

impl ParkedSet {
    const EMPTY: Self = Self {
        e: [Parked { on: ParkedOn::Free, user_data: 0, attempt: 0, link: false }; RING_MAX_PARKED],
        n: 0,
        barrier: false,
        cancel_next: false,
    };
}

/// Per-slot parked sets.
///
/// **Guarded by the in-flight claim, not by a lock**, exactly as the ring page
/// is: set `i` is read and written only by the pass holding slot `i`'s claim
/// (`claim_locked` hands out at most one), and reset by `create_core` under
/// the table lock while slot `i` is neither active nor orphaned, so no pass
/// can hold it. A set left behind by a destroyed ring is never read before
/// that reset.
struct ParkedTable(core::cell::UnsafeCell<[ParkedSet; MAX_IO_RINGS]>);
// SAFETY: see the type's doc — every access is serialised by the claim
// protocol or the table lock.
unsafe impl Sync for ParkedTable {}
static PARKED: ParkedTable = ParkedTable(core::cell::UnsafeCell::new([ParkedSet::EMPTY; MAX_IO_RINGS]));

/// Slot `i` may hold a parked [`OP_FSYNC`]: set by the pass that parks one,
/// cleared by [`io_ring_flush_posted`] before it claims the ring. A hint only
/// (a stale `true` costs one claim); the parked set is the truth.
static FLUSH_PARKED: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// Slot `i` may hold a parked block entry: set by the pass that parks one,
/// kept by the worker while the entry stays parked, cleared when it posts the
/// last one. A hint only, as [`FLUSH_PARKED`] is; the parked set is the truth.
static BLOCK_PARKED: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];

/// Slot `i` was handed off: a pass that may not block stopped at a file entry
/// and the worker owes the ring a pass ([`io_ring_worker_pass`]).
static HANDOFF: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];
/// The `sq_tail` the handing-off pass saw: the worker runs up to it and no
/// further, so it executes only what ring 3 SUBMITTED (running published but
/// unsubmitted entries is the SQ poller's privilege, which topology gates).
static HANDOFF_TAIL: [AtomicU32; MAX_IO_RINGS] = [const { AtomicU32::new(0) }; MAX_IO_RINGS];

/// Slot `i`'s parked set.
///
/// # Safety
/// The caller holds slot `i`'s in-flight claim, or the table lock with slot
/// `i` neither active nor orphaned.
#[allow(clippy::mut_from_ref, reason = "the in-flight claim makes the slot exclusive (see Safety)")]
unsafe fn parked_of(i: usize) -> &'static mut ParkedSet {
    &mut (*PARKED.0.get())[i]
}

/// One registered buffer ([`OP_BUF_REGISTER`]).
#[derive(Clone, Copy)]
struct RegBuf {
    /// The pinned object's packed reference; 0 for a free slot.
    r: u32,
    /// Length of the registered range in bytes.
    len: u32,
    /// Kernel address of byte 0 of the range: the pin keeps the frames, and
    /// the run was physically contiguous when it was registered.
    kva: usize,
}

/// The buffers one ring has registered, kernel-side (never on the shared page).
#[derive(Clone, Copy)]
struct RegBufSet {
    e: [RegBuf; RING_MAX_REGBUFS],
}

impl RegBufSet {
    const EMPTY: Self = Self { e: [RegBuf { r: 0, len: 0, kva: 0 }; RING_MAX_REGBUFS] };
}

/// Per-slot registered buffers. **Guarded exactly as [`PARKED`] is**: slot `i`
/// is read and written only by the pass holding its in-flight claim, and
/// emptied (its pins handed to a [`Drain`]) by whoever vacates the slot under
/// the table lock, when no pass holds the claim or the pass whose claim is
/// ending ([`release_ring_with`]) does.
struct RegBufTable(core::cell::UnsafeCell<[RegBufSet; MAX_IO_RINGS]>);
// SAFETY: see the type's doc.
unsafe impl Sync for RegBufTable {}
static REGBUFS: RegBufTable = RegBufTable(core::cell::UnsafeCell::new([RegBufSet::EMPTY; MAX_IO_RINGS]));

/// Slot `i`'s registered buffers.
///
/// # Safety
/// As [`parked_of`].
#[allow(clippy::mut_from_ref, reason = "the in-flight claim makes the slot exclusive (see Safety)")]
unsafe fn regbufs_of(i: usize) -> &'static mut RegBufSet {
    &mut (*REGBUFS.0.get())[i]
}

/// What a vacated slot leaves for after the table lock is dropped: the worker
/// has block requests to drain, and the objects its registered buffers pinned
/// to give back. The pins cannot be given back under the table lock: that
/// takes the object table's lock, whose holders may be waiting on an interrupt
/// (a revoke that unmaps on every hart) this hart, with interrupts off, would
/// never take.
struct Drain {
    blocks: bool,
    pins: [u32; RING_MAX_REGBUFS],
}

impl Drain {
    const NONE: Self = Self { blocks: false, pins: [0; RING_MAX_REGBUFS] };

    /// Give the pins back and wake the worker if it has requests to drain.
    /// No table lock held.
    fn finish(self) {
        // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
        let ops = unsafe { OPS };
        if let Some(ops) = ops {
            for r in self.pins {
                if r != 0 {
                    (ops.buf_unpin)(r);
                }
            }
            if self.blocks {
                kick_worker(ops);
            }
        }
    }
}

/// Slot `i` is being vacated: its parked block entries will never be asked for
/// their answer, so the requests they name go to the worker to drain
/// ([`IoRingOps::block_orphan`]) and the set is emptied; its registered buffers
/// are emptied too, their pins left in the result for [`Drain::finish`].
///
/// A request that is queued or in the device keeps a slot of the block request
/// layer until somebody collects it; a ring that dies with one would hold it
/// for good.
///
/// # Safety
/// The table lock is held and no pass holds slot `i`'s claim, or the caller is
/// the pass whose claim is ending ([`release_ring_with`]).
unsafe fn vacate_resources(i: usize) -> Drain {
    BLOCK_PARKED[i].store(false, Ordering::SeqCst);
    let mut out = Drain::NONE;
    let regs = regbufs_of(i);
    // Canary `ioring-regbuf-leak-canary`: the pins are forgotten with the slot.
    if !cfg!(feature = "ioring-regbuf-leak-canary") {
        for (pin, b) in out.pins.iter_mut().zip(regs.e.iter()) {
            *pin = b.r;
        }
    }
    *regs = RegBufSet::EMPTY;
    let parked = parked_of(i);
    if parked.n == 0 {
        return out;
    }
    if let Some(ops) = OPS {
        for p in parked.e.iter() {
            if let ParkedOn::Block(token, ..) = p.on {
                (ops.block_orphan)(token);
                out.blocks = true;
            }
        }
    }
    *parked = ParkedSet::EMPTY;
    out
}

/// Most io-rings ONE task may hold at once.
///
/// **The obligation the minting rule creates.** The capability design states it
/// plainly: a task may be handed a capability over an object it just created,
/// and *minting without a per-task quota is exhaustion*. `MAX_IO_RINGS` bounds
/// the pool for the WHOLE MACHINE, so before this a single ring-3 program
/// calling `io_ring_create` in a loop took every slot and denied io-rings to
/// everyone — the kernel's own users included.
///
/// Half the pool, mirroring `MAX_SOCKETS_PER_TASK` and `FDS_PER_TASK`:
/// enough for a program doing ordinary work, never enough for one task to lock
/// the machine out.
pub const MAX_IO_RINGS_PER_TASK: usize = MAX_IO_RINGS / 2;

/// Allocate a new io_ring. Returns (ring_id, phys_addr) or None.
///
/// A slot that [`io_ring_release_all`] left `orphaned` is not free. A task that
/// dies with N rings in flight keeps those N slots out of the `MAX_IO_RINGS`
/// pool until their submit passes end, when [`release_ring`] frees each slot
/// and its page. Such slots count against no task's `MAX_IO_RINGS_PER_TASK`.
pub fn io_ring_create(owner_task: usize) -> Option<(u32, usize)> {
    create_core(owner_task).map(|(r, phys)| (LAYOUT.idx(r), phys))
}

/// [`io_ring_create`], answering the packed `(index, generation)` reference of
/// the new ring (the value a `Cap<IoRing>` stores) and its page.
pub fn io_ring_create_ref(owner_task: usize) -> Option<(u32, usize)> {
    create_core(owner_task)
}

/// The create body: `(packed reference, phys)`.
///
/// **Per-slot generation, swept only at its own index.**
/// Each slot's generation is its own
/// (`IoRingTable::next_gen`); when slot `i`'s reaches `LAYOUT.gen_max()`, this
/// marks it mid-sweep (`next_gen[i] = 0`, which the free-slot scan already
/// treats as unavailable), releases the table lock, runs
/// `objref::sweep_index(ty::IORING, i)` — which revokes only the stale
/// `Cap<IoRing>`s left over at index `i`, nothing live — resets `next_gen[i]`
/// to `1`, and retries; a create during the brief sweep window that lands on
/// a DIFFERENT free slot is unaffected. Must not be called with a cap-table
/// lock held.
fn create_core(owner_task: usize) -> Option<(u32, usize)> {
    // The ring's page counts against its creator's budget when
    // the creator is the calling process; freeing it gives the charge back
    // (`uncharge_owner`).
    let charged = azos_sched::current_proc_tid() as usize == owner_task;
    let mut charge_key = 0;
    if charged {
        match charge_ring(owner_task) {
            Some(k) => charge_key = k,
            None => return None,
        }
    }
    // Allocate a physical page for the shared ring
    let page = match azos_mm::pmm::alloc_page_zone(azos_mm::zone::Zone::Ring) {
        Ok(p) => p,
        Err(_) => {
            if charged { give_back_ring(charge_key); }
            return None;
        }
    };
    let phys = page.as_usize();

    // Snapshot the creator's privilege *before* taking the table lock —
    // `current_user_pt()` reads scheduler state and we want the critical
    // section to stay short and free of foreign locks.
    let privileged = azos_sched::current_user_pt() == 0;

    // Two passes at most: the second runs only after this call's own
    // per-slot wrap sweep finishes.
    'pass: for _ in 0..2 {
        let mut rings = IO_RINGS.lock_irqsave();
        // Counted under the SAME lock that allocates. Checking the quota and then
        // taking the lock would let two of a task's own threads both pass the
        // check and both allocate, which is the bug one level down. Same rule and
        // same reasoning as `socket_create`'s quota.
        //
        // A refusal leaves the loop instead of returning from it, so the page
        // allocated above goes back below, with the no-free-slot case.
        let held = rings.iter().filter(|r| r.active && r.owner_task == owner_task).count();
        if held >= MAX_IO_RINGS_PER_TASK {
            break 'pass;
        }
        for i in 0..MAX_IO_RINGS {
            // Free means neither active nor orphaned, and not this call's own
            // slot mid-sweep (`next_gen[i] != 0`). An orphaned slot's
            // owner died while a submit pass held it: that pass is still
            // writing into its page, and `release_ring` frees the page and
            // clears `in_flight` for whatever the slot holds when the pass
            // ends. Taking the slot here would lose the orphan's page and
            // let that pass clear the new ring's `in_flight`, reopening
            // `io_ring_destroy` on a ring still in flight. A task that dies
            // with rings in flight therefore keeps those slots out of the
            // pool until their passes end.
            if !rings[i].active && !rings[i].orphaned && rings.next_gen[i] != 0 {
                // The generation is taken once a free slot is known, so a full
                // table or a quota refusal consumes none.
                let gen = match objref::take_slot_gen(rings.next_gen[i], LAYOUT) {
                    objref::SlotGen::Gen(g) => g,
                    objref::SlotGen::Wrap => {
                        rings.next_gen[i] = 0;
                        drop(rings);
                        objref::sweep_index(ty::IORING, i as u32);
                        rings = IO_RINGS.lock_irqsave();
                        rings.next_gen[i] = 1;
                        continue 'pass;
                    }
                };
                rings.next_gen[i] = gen + 1;
                rings[i] = IoRingState {
                    phys_addr: phys,
                    owner_task,
                    ring_id: i as u32,
                    active: true,
                    owner_privileged: privileged,
                    in_flight: false,
                    orphaned: false,
                    generation: gen,
                    user_va: 0,
                    poller_tid: 0,
                    charged,
                    charge_key,
                    sqpoll_idle_ms: 0,
                    link: PortLink::NONE,
                    reap_again: false,
                    kick_on_release: false,
                };
                // A new ring starts with nothing parked. Slot `i` was neither
                // active nor orphaned under this lock, so no pass holds it.
                // SAFETY: that is `parked_of`'s second condition.
                unsafe { *parked_of(i) = ParkedSet::EMPTY; }
                // Zero-init the ring (alloc_page already zeroes, but be explicit).
                // SAFETY: `phys` is a freshly allocated PMM page, exclusively
                // owned by this slot, which we hold the table lock over.
                unsafe {
                    // `phys` is PHYSICAL; the kernel writes the ring through its own
                    // view of that page — identity on riscv64, upper half on aarch64.
                    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
                    (*ring).sq_head.store(0, Ordering::Relaxed);
                    (*ring).sq_tail.store(0, Ordering::Relaxed);
                    (*ring).cq_head.store(0, Ordering::Relaxed);
                    (*ring).cq_tail.store(0, Ordering::Relaxed);
                    (*ring).sq_flags.store(0, Ordering::Relaxed);
                    (*ring).geometry = RING_GEOMETRY;
                    (*ring).header.store(azos_abi::io_ring::IO_RING_VERSION.to_word(), Ordering::Release);
                }
                return Some((LAYOUT.pack(i as u32, gen), phys));
            }
        }
        break 'pass;
    }
    // Quota reached, no free slot, or refused during a sweep: the page goes back.
    let _ = azos_mm::pmm::free_page(page);
    if charged { give_back_ring(charge_key); }
    None
}

/// Pages of rings charged to a task of the Domain `key`: one for each active
/// ring whose creator paid for it. A ring outlives an exec (it is released at
/// exit), so the exec's budget reset keeps these.
pub fn io_ring_charged_pages(key: u32) -> u32 {
    let mut owners = [0u32; MAX_IO_RINGS];
    let mut n = 0;
    {
        let rings = IO_RINGS.lock_irqsave();
        for st in rings.rings.iter().filter(|st| st.active && st.charged) {
            owners[n] = st.owner_task as u32;
            n += 1;
        }
    }
    // The task table is read with the ring table unlocked.
    owners[..n]
        .iter()
        .filter(|&&t| azos_sched::idx_for_tid(t).map(azos_sched::task_domain) == Some(key))
        .count() as u32
}

/// A ring's page was freed; give the charge back to its creator
/// if it was charged. Any task's context: the discharge is posted to the
/// creator (`mm_discharge_tid`), which folds it in at its next charge.
fn uncharge_owner(state: &IoRingState) {
    if state.charged {
        azos_sched::mm_discharge_domain(state.charge_key, 1);
        crate::cap_store::kmem_discharge(state.charge_key, crate::cap_store::KMEM_IO_RING, RING_KMEM_BYTES);
    }
}

/// Kernel memory a ring keeps for its creator's Domain: its table entry.
const RING_KMEM_BYTES: u64 = core::mem::size_of::<IoRingState>() as u64;

/// Charge a new ring to the calling process's Domain: its page to the frame
/// budget and its entry to the kernel-memory ledger, all or nothing. The key of
/// the Domain it was charged to, stored in the ring to give back to it.
fn charge_ring(owner_task: usize) -> Option<u32> {
    if !azos_sched::mm_charge(1) {
        return None;
    }
    let key = crate::cap_store::domain_key_of(owner_task as u32);
    if !crate::cap_store::kmem_charge(key, crate::cap_store::KMEM_IO_RING, RING_KMEM_BYTES) {
        azos_sched::mm_discharge(1);
        return None;
    }
    Some(key)
}

/// What [`charge_ring`] took, for a ring that was never published.
fn give_back_ring(key: u32) {
    azos_sched::mm_discharge_domain(key, 1);
    crate::cap_store::kmem_discharge(key, crate::cap_store::KMEM_IO_RING, RING_KMEM_BYTES);
}

/// Table slot of a ring id that has passed `ring_id < MAX_IO_RINGS`, masked
/// against Spectre v1 (`azos_limits::nospec`): the ids reach here from ring 3
/// (the raw `SYS_RING_*` ids and the index half of a packed reference), and the
/// plain branch alone can be speculated past.
#[inline(always)]
fn ring_slot(ring_id: u32) -> usize {
    azos_limits::nospec::array_index_nospec(ring_id as usize, MAX_IO_RINGS)
}

/// TID of the task that created `ring_id`, or `None` if the slot is inactive.
///
/// **WHY this is public (W3-F3):** `owner_task` was written by
/// `io_ring_create` and read nowhere, so the field advertised an ownership
/// model no code applied. The legacy `SYS_IO_SUBMIT` / `SYS_IO_WAIT` arms (retired
/// with the move to generation-stamped handles) took a raw userspace ring id
/// bounded only by `MAX_IO_RINGS` (16), so without an owner check any task could drive
/// or observe any other task's ring.
pub fn io_ring_owner(ring_id: u32) -> Option<usize> {
    if ring_id as usize >= MAX_IO_RINGS { return None; }
    let rings = IO_RINGS.lock_irqsave();
    let state = &rings[ring_slot(ring_id)];
    if state.active { Some(state.owner_task) } else { None }
}

/// The packed reference of live ring `ring_id`, or `None` if its slot is not
/// active: for a caller holding a validated index that needs the value a
/// `Cap<IoRing>` stores.
pub fn io_ring_ref(ring_id: u32) -> Option<u32> {
    if ring_id as usize >= MAX_IO_RINGS { return None; }
    let rings = IO_RINGS.lock_irqsave();
    let state = &rings[ring_slot(ring_id)];
    if state.active { Some(LAYOUT.pack(ring_id, state.generation)) } else { None }
}

/// Resolve a packed reference to its slot, with the table lock held by the
/// caller.
///
/// `Stale` unless the slot is active and carries the reference's generation: a
/// vacated slot (generation 0), a slot reused by another ring, a bare index
/// (generation 0) and an orphaned slot (not active) all answer `Stale`.
fn live_index(rings: &[IoRingState; MAX_IO_RINGS], r: u32) -> Result<usize, IoRingCapError> {
    let i = LAYOUT.idx(r) as usize;
    let g = LAYOUT.gen(r);
    if g == 0 || i >= MAX_IO_RINGS {
        return Err(IoRingCapError::Cap(CapError::Stale));
    }
    // The index is the reference's, i.e. ring 3's: masked after the check.
    let i = azos_limits::nospec::array_index_nospec(i, MAX_IO_RINGS);
    if !rings[i].active || rings[i].generation != g {
        return Err(IoRingCapError::Cap(CapError::Stale));
    }
    Ok(i)
}

/// Destroy an io_ring and free its page.
///
/// Returns `false` if the ring is not active, or if a submit pass is
/// currently in flight on it — freeing the page under a live pass is exactly
/// the use-after-free `in_flight` exists to prevent. Callers that get `false`
/// on a busy ring may retry; the pass is bounded by `RING_SQ_SIZE`.
pub fn io_ring_destroy(ring_id: u32) -> bool {
    if ring_id as usize >= MAX_IO_RINGS { return false; }
    let mut poller = 0;
    let mut drain = Drain::NONE;
    let (done, gone) = {
        let mut rings = IO_RINGS.lock_irqsave();
        let state = &mut rings[ring_slot(ring_id)];
        let gone = (state.link, LAYOUT.pack(ring_id, state.generation));
        (destroy_locked(state, &mut poller, &mut drain), gone)
    };
    sqpoll_wake(poller);
    drain.finish();
    if done {
        post_gone(gone, CODE_REVOKED);
    }
    done
}

/// `Revoked` / `PeerDied`, the codes of a gone ring's port event.
const CODE_REVOKED: u16 = azos_abi::error::Status::Revoked as u16;
const CODE_PEER_DIED: u16 = azos_abi::error::Status::PeerDied as u16;

/// Ring `r` (its packed reference), bound to a port through `link`, is gone:
/// the port's source reports `PORT_EVENT_SOURCE_GONE` with `code`.
/// No lock of this module held.
fn post_gone((link, r): (PortLink, u32), code: u16) {
    if !link.is_none() {
        let _ = crate::port::port_source_gone(link, crate::port::PortSourceKind::Ring(r), code);
    }
}

/// [`io_ring_destroy`] through a packed reference: `Stale` if the ring at its
/// index is not the one it names, `Closed` while a submit pass is in flight on
/// it (retry).
pub fn io_ring_destroy_ref(r: u32) -> Result<(), IoRingCapError> {
    let mut poller = 0;
    let mut drain = Drain::NONE;
    let (done, link) = {
        let mut rings = IO_RINGS.lock_irqsave();
        let i = live_index(&rings, r)?;
        let link = rings[i].link;
        (destroy_locked(&mut rings[i], &mut poller, &mut drain), link)
    };
    sqpoll_wake(poller);
    drain.finish();
    if done {
        post_gone((link, r), CODE_REVOKED);
        Ok(())
    } else {
        Err(IoRingCapError::Closed)
    }
}

/// Record that live ring `r`'s page is mapped at `va` in `tid`'s address space.
///
/// `Stale` for a reference to another ring; `Closed` when `tid` does not own
/// the ring or a mapping is already recorded (one mapping per ring, by its
/// owner). Called by `SYS_RING_SETUP` once the PTE is installed.
pub fn io_ring_record_user_va(r: u32, tid: u32, va: usize) -> Result<(), IoRingCapError> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    let state = &mut rings[i];
    if va == 0 || state.owner_task != tid as usize || state.user_va != 0 {
        return Err(IoRingCapError::Closed);
    }
    state.user_va = va;
    Ok(())
}

/// The user address recorded for live ring `r`, 0 when none.
pub fn io_ring_user_va(r: u32) -> Result<usize, IoRingCapError> {
    let rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    Ok(rings[i].user_va)
}

/// Destroy live ring `r` on behalf of `tid`, unmapping its page first when it
/// is mapped: `unmap(va)` runs after the slot is vacated and before the page
/// is freed, with no lock of this module held.
///
/// `Stale` for a reference to another ring; `Closed` while a submit pass is in
/// flight (retry), or when the page is mapped and `tid` is not the owner — the
/// PTE is in the owner's address space, which `unmap` cannot reach from
/// another task, and freeing the page under it is the use-after-free
/// [`IoRingState::user_va`] exists to prevent.
///
/// The slot is emptied under the lock before `unmap` runs, so no new claim can
/// start on it and the page belongs to this call alone until it is freed.
pub fn io_ring_destroy_mapped_ref(
    r: u32,
    tid: u32,
    unmap: fn(va: usize, phys: usize),
) -> Result<(), IoRingCapError> {
    let (phys, va, poller, link, drain) = {
        let mut rings = IO_RINGS.lock_irqsave();
        let i = live_index(&rings, r)?;
        let state = &mut rings[i];
        if state.in_flight || (state.user_va != 0 && state.owner_task != tid as usize) {
            return Err(IoRingCapError::Closed);
        }
        let taken = (state.phys_addr, state.user_va, state.poller_tid, state.link);
        uncharge_owner(state);
        // SAFETY: live, not in flight, under the table lock.
        let drain = unsafe { vacate_resources(i) };
        *state = IoRingState::empty();
        (taken.0, taken.1, taken.2, taken.3, drain)
    };
    drain.finish();
    if va != 0 {
        unmap(va, phys);
    }
    let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(phys));
    sqpoll_wake(poller);
    post_gone((link, r), CODE_REVOKED);
    Ok(())
}

/// The destroy body, table lock held. `empty()` clears the generation.
///
/// Refuses a ring whose page is mapped in user space (`user_va != 0`): see
/// [`IoRingState::user_va`]. [`io_ring_destroy_mapped_ref`] is the one destroy
/// that takes such a ring.
fn destroy_locked(state: &mut IoRingState, poller: &mut u32, drain: &mut Drain) -> bool {
    if !state.active || state.in_flight || state.user_va != 0 { return false; }
    let _ = azos_mm::pmm::free_page(
        azos_mm::addr::PhysAddr::new(state.phys_addr)
    );
    uncharge_owner(state);
    *poller = state.poller_tid;
    // SAFETY: the slot is active and not in flight, under the table lock.
    *drain = unsafe { vacate_resources(state.ring_id as usize) };
    *state = IoRingState::empty();
    true
}

/// Claim a ring for a submit pass: validates it, marks `in_flight`, and
/// returns `(phys_addr, owner_tid, owner_privileged)`.
///
/// Returns `None` when the ring is inactive or already in flight. The caller
/// **must** pair this with [`release_ring`] on every exit path.
fn claim_ring(ring_id: u32) -> Option<(usize, u32, bool)> {
    if ring_id as usize >= MAX_IO_RINGS { return None; }
    let mut rings = IO_RINGS.lock_irqsave();
    claim_locked(&mut rings[ring_slot(ring_id)])
}

/// [`claim_ring`] through a packed reference: the generation is compared inside
/// the lock the claim takes. Answers the slot index with the claim; `Stale` for
/// a reference to another ring, `SubmitError(IO_ERR_INVALID_PARAM)` (what
/// `io_ring_submit` answers) for a ring already in flight.
fn claim_ring_ref(r: u32) -> Result<RefClaim, IoRingCapError> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    let st = &mut rings[i];
    // In the same hold as the claim, so a submit costs one lock round trip.
    if st.poller_tid != 0 {
        return Ok(RefClaim::Polled { poller: st.poller_tid, owner: st.owner_task });
    }
    claim_locked(st)
        .map(|claim| RefClaim::Claimed(i as u32, claim))
        .ok_or(IoRingCapError::SubmitError(IO_ERR_INVALID_PARAM))
}

/// What [`claim_ring_ref`] found.
enum RefClaim {
    /// `(slot, (phys, owner TID, owner privileged))`, claim taken.
    Claimed(u32, (usize, u32, bool)),
    /// An SQ poller runs the ring; nothing was claimed.
    Polled { poller: u32, owner: usize },
}

/// The claim body, table lock held.
fn claim_locked(state: &mut IoRingState) -> Option<(usize, u32, bool)> {
    if !state.active || state.in_flight { return None; }
    state.in_flight = true;
    Some((
        state.phys_addr,
        // `owner_task` is a TID stored widened to usize; narrow it back for
        // the handle table, saturating rather than truncating so a sentinel
        // `usize::MAX` can never alias a real TID.
        state.owner_task.min(u32::MAX as usize) as u32,
        state.owner_privileged,
    ))
}

/// Release a claim taken by [`claim_ring`].
///
/// Also completes a **deferred destroy**: if the owning task died mid-pass,
/// [`io_ring_release_all`] left the slot `active = false, orphaned = true`
/// with its page intact, because freeing it there would have pulled the page
/// out from under the very pass this call is ending. This is the exactly-once
/// exit point of every claim, so it is the one place where the page is
/// provably no longer referenced.
///
/// Hot-path cost: one bool read inside a lock this function already takes —
/// no extra acquisition, no extra branch on the submit fast path beyond a
/// predictable not-taken test.
fn release_ring(ring_id: u32) {
    release_ring_with(ring_id, None, false);
}

/// [`release_ring`], recording the SQ poller the pass started, if it did.
///
/// A poller started by a pass whose ring was orphaned meanwhile (its owner
/// died mid-pass) is woken instead: its first pass finds the ring gone and it
/// exits.
///
/// `completed`: the pass wrote at least one completion. The ring's port link
/// is read in this same hold and that port is signalled after it
/// (`port::port_signal_ring`); a link the port no longer answers to is
/// cleared. A ring with no link pays one branch.
fn release_ring_with(ring_id: u32, started: Option<(u32, u32)>, completed: bool) {
    if ring_id as usize >= MAX_IO_RINGS { return; }
    let mut orphan_poller = 0;
    let mut signal: Option<(PortLink, u32)> = None;
    let reap_again;
    let kick;
    // Only an orphaned ring has anything to drain: the hot path of every pass's
    // release carries a tag, not the pin list.
    let mut drain: Option<Drain> = None;
    {
        let mut rings = IO_RINGS.lock_irqsave();
        let state = &mut rings[ring_id as usize];
        state.in_flight = false;
        reap_again = core::mem::take(&mut state.reap_again) && !state.orphaned;
        kick = core::mem::take(&mut state.kick_on_release) && !state.orphaned;
        if state.orphaned {
            let phys = state.phys_addr;
            uncharge_owner(state);
            // SAFETY: the pass whose claim this is has ended, under the lock.
            drain = Some(unsafe { vacate_resources(ring_id as usize) });
            // The slot becomes reusable here, so this is where its generation is
            // cleared (`empty()`), not at the owner's exit.
            *state = IoRingState::empty();
            let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(phys));
            orphan_poller = started.map_or(0, |(t, _)| t);
        } else {
            if let Some((tid, idle_ms)) = started {
                state.poller_tid = tid;
                state.sqpoll_idle_ms = idle_ms;
            }
            if completed && !state.link.is_none() {
                signal = Some((state.link, LAYOUT.pack(ring_id, state.generation)));
            }
        }
    }
    sqpoll_wake(orphan_poller);
    if let Some(d) = drain {
        d.finish();
    }
    if let Some((link, r)) = signal {
        if !crate::port::port_signal_ring(link, r) {
            io_ring_clear_link(r, link);
        }
    }
    if reap_again {
        // A flush ended while this claim was held (`io_ring_flush_posted`).
        post_parked(ring_id as usize);
    }
    if kick {
        // The worker found this ring in flight: it owes it a pass still.
        // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
        if let Some(ops) = unsafe { OPS } {
            kick_worker(ops);
        }
    }
}

fn kick_worker(ops: &IoRingOps) {
    if let Some(k) = ops.handoff_kick {
        k();
    }
}

/// The io_ring worker's pass (a kernel task outside the RT band, Kconfig
/// `IORING_WORKER`). Two jobs.
///
/// **Handed-off rings.** For every ring a pass handed off, claim it and run
/// the same pass (the owner's seccomp profile, capabilities, containment and
/// SQ order) from the entry the hand-off stopped at up to the `sq_tail` it saw,
/// with the block layer allowed: the file entries of every submitter under
/// Kconfig `IORING_ASYNC`, an RT task's block and fsync entries, a block entry
/// the request layer could not take. Completions go through the CQ and the
/// ring's port as any pass's do. A ring a pass holds is marked, and that
/// claim's release wakes the worker again.
///
/// **Queued block requests** (`IORING_ASYNC`). Nobody else drives them: a
/// submit only queues. The worker starts what is queued, sleeps until the
/// oldest request is over ([`IoRingOps::block_service`]), and posts the
/// completions of the rings that parked one, from here, so a completion does
/// not wait for the ring's next submit. Hand-offs that arrive meanwhile run
/// between two requests.
///
/// Answers the rings it ran or posted.
pub fn io_ring_worker_pass() -> u32 {
    // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
    let Some(ops) = (unsafe { OPS }) else { return 0 };
    let mut ran = 0;
    loop {
        ran += handoff_sweep(ops);
        let more = (ops.block_service)();
        ran += block_sweep();
        if !more {
            return ran;
        }
    }
}

/// The hand-off half of [`io_ring_worker_pass`].
fn handoff_sweep(ops: &IoRingOps) -> u32 {
    let mut ran = 0;
    for i in 0..MAX_IO_RINGS {
        if !HANDOFF[i].swap(false, Ordering::SeqCst) {
            continue;
        }
        let claim = {
            let mut rings = IO_RINGS.lock_irqsave();
            let st = &mut rings[i];
            if st.active && st.in_flight {
                HANDOFF[i].store(true, Ordering::SeqCst);
                st.kick_on_release = true;
            }
            claim_locked(st)
        };
        let Some((phys, owner_tid, owner_priv)) = claim else { continue };
        let upto = HANDOFF_TAIL[i].load(Ordering::SeqCst);
        // SAFETY: the claim was taken just above and is released below.
        let out = unsafe { run_pass(i as u32, None, phys, owner_tid, owner_priv, ops, false, true, Some(upto)) };
        release_ring_with(i as u32, None, out.n > 0);
        ran += 1;
    }
    ran
}

/// The completion half of [`io_ring_worker_pass`]: post the parked block
/// entries whose request is over.
fn block_sweep() -> u32 {
    let mut ran = 0;
    for i in 0..MAX_IO_RINGS {
        if BLOCK_PARKED[i].swap(false, Ordering::SeqCst) {
            post_parked(i);
            ran += 1;
        }
    }
    ran
}

/// The filesystem's flusher finished a flush: post every parked [`OP_FSYNC`]
/// it made durable, from here, so the completion does not wait for the ring's
/// next submit. Called by the kernel's `fs-wb` task (never RT) with no lock
/// held. A ring a pass holds is marked, and that claim's release posts.
pub fn io_ring_flush_posted() {
    for i in 0..MAX_IO_RINGS {
        if FLUSH_PARKED[i].swap(false, Ordering::SeqCst) {
            post_parked(i);
        }
    }
}

/// Claim slot `i` and complete its parked entries that are ready (a flush
/// that ended, a block request that is over); when a pass holds the claim,
/// leave the reap to that claim's release.
fn post_parked(i: usize) {
    // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
    let Some(ops) = (unsafe { OPS }) else { return };
    let claim = {
        let mut rings = IO_RINGS.lock_irqsave();
        let st = &mut rings[i];
        if st.active && st.in_flight {
            st.reap_again = true;
        }
        claim_locked(st)
    };
    let Some((phys, owner_tid, _)) = claim else { return };
    // SAFETY: the claim keeps the page alive and makes this the only user of
    // slot `i`'s parked set until the release below.
    let done = unsafe {
        let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
        let parked = parked_of(i);
        let n = reap_parked(ring, parked, ops, owner_tid);
        if parked.e.iter().any(|p| matches!(p.on, ParkedOn::Flush(_))) {
            FLUSH_PARKED[i].store(true, Ordering::Release);
        }
        if parked.e.iter().any(|p| matches!(p.on, ParkedOn::Block(..))) {
            BLOCK_PARKED[i].store(true, Ordering::Release);
        }
        n
    };
    release_ring_with(i as u32, None, done > 0);
}

/// Store `link` as the port ring `r` reports completions to
/// (`PORT_BIND`): the rule of `channel::channel_set_link`. Stored
/// when the ring has no link, its link names the same port, or its link
/// equals `replace` (one the binder found dead); `Busy(current)` otherwise.
/// `Stored { ready }`: the CQ held an unread completion (`cq_tail != cq_head`
/// on the page) in the same table hold.
pub fn io_ring_set_link(r: u32, link: PortLink, replace: PortLink) -> Result<LinkSet, IoRingCapError> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    let st = &mut rings[i];
    let cur = st.link;
    if cur.is_none() || cur.port == link.port || cur == replace {
        st.link = link;
        // SAFETY: an active slot's page stays allocated while the table lock
        // is held (every free runs under it); the two words are atomics.
        let ready = unsafe {
            let ring = azos_mm::addr::phys_to_virt(st.phys_addr) as *const IoRing;
            (*ring).cq_tail.load(Ordering::Acquire) != (*ring).cq_head.load(Ordering::Acquire)
        };
        return Ok(LinkSet::Stored { ready });
    }
    Ok(LinkSet::Busy(cur))
}

/// Clear ring `r`'s port link if it is still `link`. Nothing for a stale `r`.
pub fn io_ring_clear_link(r: u32, link: PortLink) {
    let mut rings = IO_RINGS.lock_irqsave();
    if let Ok(i) = live_index(&rings, r) {
        if rings[i].link == link {
            rings[i].link = PortLink::NONE;
        }
    }
}

/// Destroy every io_ring owned by `tid` — task-exit hook (IPC-3).
///
/// **WHY this exists (IPC-3):** `IO_RINGS` is a fixed 16-entry BSS table and
/// each live entry pins one 4 KiB PMM page. Nothing reclaimed either:
/// `task_release_all` called only `handle_revoke_all`, `cap_store::reset` and
/// `memobj_release_all`, so a task that died holding a ring leaked both the slot
/// and its page permanently. Sixteen deaths and `SYS_IO_SETUP` fails forever.
/// It also bounds an inheritance hazard, as `port_release_all` does:
/// `io_ring_owner(id)` holds a TID, and a
/// TID is reissued only after `NEXT_TID` wraps at 2^32 (TIDs are monotone, see
/// `cap_store.rs`'s module doc), so a ring left active — its `owner_privileged`
/// bit included — would be inherited by the task that draws that TID after the
/// wrap.
///
/// **The submit-pass race, and why this does not reintroduce it.**
/// `io_ring_submit` copies `phys_addr` out and drops the table lock before
/// calling `dispatch_sqe` (it must: it calls into I2C/motor drivers, and
/// holding an IRQ-saving spinlock across that is a control-loop jitter
/// source). `in_flight` is what stops `io_ring_destroy` freeing the page
/// inside that window. A task-exit hook has neither option available to
/// `io_ring_destroy`'s callers: it cannot return `false` and ask to be
/// retried, and it must not block waiting for the pass — the caller
/// is `scheduler::task_exit`, mid-teardown, on its way to `do_schedule`.
///
/// So the free is **deferred, never waited on**: an in-flight ring is marked
/// `active = false, orphaned = true` and its page left mapped. `claim_ring`
/// requires `active`, so no *new* pass can start; the one pass already
/// running keeps dereferencing a page that is still live and valid, and
/// [`release_ring`] frees it when that pass ends. The window is unobservable
/// from every other accessor — `io_ring_owner` and `io_ring_destroy` both
/// test `active` before touching `phys_addr`, and
/// `io_ring_create` does not count the slot as free until that pass ends.
///
/// Cost: exit path only, one table hold per slot.
pub fn io_ring_release_all(tid: u32) {
    // SQ pollers of the dying task's rings, woken once the lock is dropped so
    // each sees its ring gone and exits (a parked one would otherwise sleep
    // forever on a ring that no longer exists).
    let mut pollers = [0u32; MAX_IO_RINGS];
    // First, each bound ring's port hears that it is gone, one
    // ring a hold so nothing is buffered per ring (an orphaned ring too, at
    // its owner's exit rather than when its last pass ends). A pass still in
    // flight that completes later finds its port source gone and signals
    // nothing.
    let mut from = 0usize;
    while from < MAX_IO_RINGS {
        let mut gone = None;
        {
            let rings = IO_RINGS.lock_irqsave();
            while from < MAX_IO_RINGS && gone.is_none() {
                let st = &rings[from];
                if st.active && st.owner_task == tid as usize && !st.link.is_none() {
                    gone = Some((st.link, LAYOUT.pack(from as u32, st.generation)));
                }
                from += 1;
            }
        }
        if let Some(g) = gone {
            post_gone(g, CODE_PEER_DIED);
        }
    }
    // One hold per slot: the pins a vacated ring leaves are given back after its
    // hold ends ([`Drain::finish`]), and a list of them for every slot at once
    // would not fit a kernel stack at `MAX_IO_RINGS` 256.
    for i in 0..MAX_IO_RINGS {
        let drain = {
            let mut rings = IO_RINGS.lock_irqsave();
            let state = &mut rings[i];
            // `owner_task` is a TID widened to `usize` at both create sites
            // (`io_ring_create_cap`). Compare in
            // `usize` so the `usize::MAX` sentinel cannot alias a real TID.
            if !state.active || state.owner_task != tid as usize {
                continue;
            }
            pollers[i] = state.poller_tid;
            if state.in_flight {
                // Deferred: hand the free to `release_ring`. Clearing `active`
                // first is what makes this safe — `claim_ring` will refuse from
                // here on, so exactly one pass remains and it owns the free.
                state.active = false;
                state.orphaned = true;
                // The charge goes back now, from the key stored at create: the
                // page's free waits for the pass, the Domain's room does not
                // (and the owner's slot may be reused before the pass ends).
                // Canary `io-ring-exit-keeps-charge-canary`.
                if !cfg!(feature = "io-ring-exit-keeps-charge-canary") {
                    uncharge_owner(state);
                    state.charged = false;
                }
                None
            } else {
                let phys = state.phys_addr;
                // The creator's Domain gets the page and the entry back: it can
                // outlive the owner task (a thread's exec takes the process over).
                // Canary `io-ring-exit-keeps-charge-canary`: the exit keeps them.
                if !cfg!(feature = "io-ring-exit-keeps-charge-canary") {
                    uncharge_owner(state);
                }
                // SAFETY: active, not in flight, under the table lock.
                let drain = unsafe { vacate_resources(i) };
                *state = IoRingState::empty();
                let _ = azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(phys));
                Some(drain)
            }
        };
        if let Some(d) = drain {
            d.finish();
        }
    }
    for p in pollers {
        sqpoll_wake(p);
    }
    sqpoll_revoke_permit(tid);
}

// ---------------------------------------------------------------------------
// IO Ring dispatch table — avoids circular dependencies (F00.1)
// ---------------------------------------------------------------------------

/// Codes for IO ring operations. The `IO_ERR_*` values that complete an entry
/// are negative statuses and always travel with [`CQE_F_REFUSED`]; `IO_ERR_NO_OPS`
/// and `IO_ERR_CQ_FULL` are answers of the submit itself, never a completion.
pub const IO_OK: i32 = 0;
pub const IO_ERR_INVALID_OP: i32 = if cfg!(feature = "ioring-unknown-op-invalid-canary") {
    azos_abi::error::Status::Invalid.to_syscall_ret() as i32
} else {
    azos_abi::error::Status::Unsupported.to_syscall_ret() as i32
};
pub const IO_ERR_INVALID_PARAM: i32 = azos_abi::error::Status::Invalid.to_syscall_ret() as i32;
/// No op table is registered yet: the ring can run nothing.
pub const IO_ERR_NO_OPS: i32 = azos_abi::error::Status::Unsupported.to_syscall_ret() as i32;
/// The submit executed nothing because the completion queue was full.
pub const IO_ERR_CQ_FULL: i32 = azos_abi::error::Status::Busy.to_syscall_ret() as i32;
/// The submitter's seccomp profile does not list the opcode's syscall.
pub const IO_ERR_SECCOMP: i32 = azos_abi::error::Status::Refused.to_syscall_ret() as i32;
/// An entry the owner's Domain pledge mask refuses: what the trap answers for
/// the typed call the entry stands for.
pub const IO_ERR_PLEDGE: i32 = azos_abi::error::Status::Denied.to_syscall_ret() as i32;
/// A write refused by containment: the typed calls' `Contained` code.
pub const IO_ERR_CONTAINED: i32 = azos_abi::error::Status::Again.to_syscall_ret() as i32;

/// What an op-table entry answers: `Ok` with the operation's own result, or
/// `Err` with a negative errno when the entry refused before acting (the
/// completion then carries [`CQE_F_REFUSED`]).
pub type OpResult = Result<i32, i32>;

/// Dispatch table for IO ring operations.
///
/// **Registered by the kernel at boot** (`azos_syscall::ioring_ops`), whose
/// entries call what the typed syscalls call. Until a table is registered,
/// [`io_ring_submit`] answers [`IO_ERR_NO_OPS`].
pub struct IoRingOps {
    /// The submitter's seccomp verdict for syscall `nr`, the number the opcode
    /// stands for ([`opcode_gate`]): `true` for an allowed or audited call (the
    /// audit recorded), `false` for a denied one. `owner_tid` is the ring's
    /// owner; the kernel's entry refuses when the task submitting is not it,
    /// so the profile consulted is the one of the task whose capabilities
    /// authorize the entry.
    ///
    /// Linux seccomp sees `io_uring_enter` once and none of the operations in
    /// the ring; this is asked once per entry.
    pub syscall_allowed: fn(owner_tid: u32, nr: u64) -> bool,
    /// The submitter's seccomp verdict for the kernel-hosted interface with
    /// host key `key` (`ImageProfile::ifaces`), asked for the opcodes that
    /// stand for an interface op ([`opcode_gate`]) in place of a syscall:
    /// `true` for an allowed or audited interface, `false` for an unlisted one.
    pub iface_allowed: fn(owner_tid: u32, key: u16) -> bool,
    /// The submitter's seccomp verdict for the class of the `invoke` op
    /// `op` (`azos_abi::invoke`), asked for the opcodes that stand for an op
    /// of a handle ([`opcode_gate`]): `true` for a listed or audited class,
    /// `false` for an unlisted one.
    pub op_allowed: fn(owner_tid: u32, op: u16) -> bool,
    /// The owner's Domain pledge mask (`azos_sched::domain::admit`) for the call
    /// an entry stands for: `nr` the syscall number of it, `bit` its bit of the
    /// mask ([`OpGate::pledge`]). `false`: the mask refuses it and the receipt is
    /// written. The ring is one `SYS_RING_ENTER` to the trap's prologue, which
    /// judged only that; each entry would otherwise be the same operation done
    /// outside the mask. Asked after the seccomp question, per entry, with the
    /// owner's Domain (not the task submitting: the SQ poller is a kernel task).
    pub pledge_allowed: fn(owner_tid: u32, nr: u64, bit: u8) -> bool,
    /// Is degraded-mode containment armed? A write entry of a ring-3 ring is refused
    /// with [`IO_ERR_CONTAINED`] while it answers `true`, as the typed call's
    /// `CapTable::get` refuses it. A hook rather than a direct
    /// `cap::degraded_active` call so the host suite, whose capability tests
    /// toggle the degrade level on their own lock, has a deterministic answer.
    pub write_contained: fn() -> bool,
    /// `NODE_SEND` below the trap: resolve the `Cap<Socket>` handle `cap`
    /// in `owner_tid`'s table (`WRITE`, with containment) as the typed call
    /// does, record a refusal as it does, and queue at most `len` bytes on the
    /// socket WITHOUT waiting (no ARP or window wait): `Ok(bytes queued)`,
    /// `Ok(0)` for a closed window, `Err` for a refusal.
    pub net_send:      fn(owner_tid: u32, cap: u32, data: *const u8, len: usize) -> OpResult,
    /// `NODE_RECV` below the trap: resolve the `Cap<Socket>` handle `cap` in
    /// `owner_tid`'s table (`READ`) as the typed call does, record a refusal as
    /// it does, check the socket's owner stamp as `socket_access_ok` does, and
    /// take at most `len` bytes off the socket straight into `buf` WITHOUT
    /// waiting: `Ok(bytes)`, `Ok(0)` for nothing queued, `Ok(-1)` for a socket
    /// that cannot receive, `Ok(Eof)` once a stream has ended, `Err` for a
    /// refusal. `buf` is a window `dispatch_sqe` bounded, in the ring's data
    /// buffer or in a registered buffer (kernel memory either way, so there is
    /// no user copy to validate or to lose the bytes to).
    pub net_recv:      fn(owner_tid: u32, cap: u32, buf: *mut u8, len: usize) -> OpResult,
    /// Record a device-capability refusal of the ring's owner (`kind`, reason
    /// `MissingPerms`) the way a typed call records its own refusals
    /// (`handlers::note_typed_denial`), charged to `owner_tid`'s bound. Called
    /// once per refused entry, before it completes with [`IO_ERR_PERM`].
    ///
    /// Until this hook a refused ring entry was recorded nowhere, the hole the
    /// typed recorder was built to close for the syscalls.
    pub note_denial:   fn(owner_tid: u32, kind: CapType),
    /// `NODE_READ` / `NODE_WRITE` below the trap: resolve
    /// the `Cap<File>` handle `cap` in `owner_tid`'s table as the typed call
    /// does (`READ`, or `WRITE` with containment), record a refusal as it does,
    /// and move at most `len` bytes between the descriptor and `buf`. `Err` for
    /// a refusal, `Ok` with the byte count or the typed call's own code.
    pub file_io:       fn(owner_tid: u32, cap: u32, write: bool, buf: *mut u8, len: usize) -> OpResult,
    /// Sectors of partition `badge - 1` (`OP_BLOCK_READ` / `OP_BLOCK_WRITE`),
    /// the capability and containment already checked: resolve `sector`
    /// (relative to the partition, `len / 512` of them) to the device, refuse
    /// and record a run outside the partition, and move `len` bytes between
    /// the device and `buf`. `Ok(len)` for the run done, `Err` for a refusal.
    pub block_io:      fn(badge: u32, write: bool, sector: u64, buf: *mut u8, len: usize) -> OpResult,
    /// [`OP_BLOCK_READ`] / [`OP_BLOCK_WRITE`] as a QUEUED request (Kconfig
    /// `IORING_ASYNC`), the capability, containment and window already
    /// checked: resolve the run as `block_io` does (a run outside the
    /// partition is refused and recorded: [`BlockStart::Refused`]) and put it
    /// on the block request layer WITHOUT starting the device and without
    /// sleeping. The kernel owns the request's bounce buffer (a write's `len`
    /// bytes are copied out of `buf` now), so the ring page is never lent to
    /// the device and a ring destroyed meanwhile cannot hand it a freed frame.
    /// [`BlockStart::Unqueueable`] when the layer cannot take it now (no
    /// queue on this board, the queue is full, a run longer than one device
    /// command): the entry then takes `block_io`'s synchronous path.
    /// [`BlockStart::Dirty`] for a READ whose range the filesystem's
    /// write-back cache holds unwritten: queueing it would start a read of
    /// stale sectors, and writing them first waits for the device, so a pass
    /// that is not the worker's hands the entry over and the worker's
    /// `block_io` writes them back, then reads.
    pub block_start:   fn(owner_tid: u32, badge: u32, write: bool, sector: u64, buf: *const u8, len: usize) -> BlockStart,
    /// May a block entry of the ring owned by `owner_tid` reach the block layer at all? A real-time owner's is refused and recorded, whoever runs the pass: the worker and the poller are fair, so queueing or handing off its entry would put the owner's block I/O behind a fair task. `Err` is the entry's errno, asked before the entry is queued or handed off.
    pub block_gate:    fn(owner_tid: u32, write: bool, sector: u64) -> Result<(), i32>,
    /// Has the request `token` ended? `None` while it is queued or in the
    /// device. Otherwise the request is collected (its slot freed), a read's
    /// `len` bytes are copied to `out`, and the entry's result is answered:
    /// `len`, or a negative errno when the device failed it. Never waits.
    pub block_poll:    fn(token: u32, out: *mut u8, len: usize) -> Option<i32>,
    /// The ring that parked `token` is gone: nobody will ask for its answer.
    /// Takes no lock a caller may not hold and frees nothing (the table lock
    /// of the ring table is held, interrupts off): the worker drains it
    /// ([`IoRingOps::block_service`]).
    pub block_orphan:  fn(token: u32),
    /// The io_ring worker's turn at the queued block requests, a task that may
    /// sleep: start what is queued, sleep until the oldest request is over and
    /// collect it. Frees what orphaned requests held. Answers whether any
    /// request is still queued or in the device. With nothing queued it is a
    /// load and returns `false`.
    pub block_service: fn() -> bool,
    /// Has the time counter reached `deadline_ns`, rounded up to a tick as
    /// `SYS_SLEEP_UNTIL` rounds it? [`OP_TIMER`]'s clock.
    pub deadline_reached: fn(deadline_ns: u64) -> bool,
    /// Read the `u32` at byte `offset` of the region the `Cap<Shm>` handle
    /// `shm_cap` names in `owner_tid`'s table (`READ`): `Ok(value)`, or `Err`
    /// with the typed call's errno for a refused handle or an offset outside
    /// the region or not 4-aligned. Re-resolved on every look, so a revoked
    /// capability ends a parked wait.
    pub notify_word:   fn(owner_tid: u32, shm_cap: u32, offset: u32) -> Result<u32, i32>,
    /// [`OP_FSYNC`] below the trap: resolve the `Cap<File>` handle `cap` in
    /// `owner_tid`'s table as `NODE_FSYNC` does (any permission), and
    /// ASK the filesystem's flusher for a flush of every write queued so far.
    /// Never waits on the device. `Ok(ticket)` to wait for with
    /// [`IoRingOps::fsync_done`], `Err` for a refusal.
    pub file_fsync:    fn(owner_tid: u32, cap: u32) -> OpResult64,
    /// Has the flush `ticket` names completed? `None` while it runs, `Some(0)`
    /// once durable, `Some(-errno)` when it failed.
    pub fsync_done:    fn(ticket: u64) -> Option<i32>,
    /// May the running task enter the block layer? `false` for a real-time
    /// task (RT only enqueues). Asked once per submit or poller
    /// pass; with Kconfig `IORING_ASYNC` the file entries of a task that may
    /// block still go to the worker ([`IoRingOps::file_inline`]) and its block
    /// entries are queued, so this decides only the entries the queue cannot
    /// take.
    pub may_block:     fn() -> bool,
    /// May the running task, which [`IoRingOps::may_block`] allows, run a FILE
    /// entry (`OP_FILE_READ` / `OP_FILE_WRITE`) in its own pass? `false` sends
    /// every submitter's file entries to the worker (Kconfig `IORING_ASYNC`: the
    /// file seam is synchronous, so the worker is its queue). Asked only for a
    /// file entry, by a pass that is not the worker's.
    pub file_inline:   fn() -> bool,
    /// Wake the io_ring worker, which runs a handed-off ring's pass
    /// ([`io_ring_worker_pass`]); `None` when the kernel has no worker
    /// (Kconfig `IORING_WORKER` off): a pass that may not block then refuses
    /// its file entries with `Again` instead of running them.
    pub handoff_kick:  Option<fn()>,
    /// [`OP_BUF_REGISTER`]: resolve the `Cap<Shm>` handle `shm_cap` in
    /// `owner_tid`'s table (`READ | WRITE | MAP`) as a map does and record a
    /// refusal as it does; require that the owner maps the object, that it is
    /// an anonymous or contiguous read-write object the kernel can reach, not
    /// purged, with no frame a clone shares, and that `[offset, offset + len)`
    /// lies in one physically contiguous run of it; then pin the object (a
    /// kernel reference, not a `MemObj` slot) and answer its packed reference
    /// and the kernel address of byte `offset`. `Err` is the entry's refusal.
    pub buf_pin:       fn(owner_tid: u32, shm_cap: u32, offset: u32, len: u32) -> Result<PinnedBuf, i32>,
    /// Give back the pin [`IoRingOps::buf_pin`] took on `r`. Takes the object
    /// table's lock: never called with the ring table's lock held.
    pub buf_unpin:     fn(r: u32),
    /// May the kernel reach the registered buffer pinned on `r` for
    /// `owner_tid`'s entry right now? The pin outlives what it was granted
    /// for: the owner can release the object or MOVE it to another task, and
    /// the frames then belong to someone else, so every use asks that the
    /// owner still MAPS the object (a read would otherwise disclose the
    /// receiver's memory to the owner's socket) and the object is not purged.
    /// `sink`: the kernel WRITES through it (an entry that fills the buffer:
    /// [`OP_NET_RECV`], [`OP_FILE_READ`]), so the object must also still be
    /// read-write and no clone may share a frame of it (a write would show in
    /// the clone).
    pub buf_usable:    fn(owner_tid: u32, r: u32, sink: bool) -> bool,
    /// [`OP_CALL`] below the ring: the IDL request `req[..n]` (header first) on
    /// the endpoint handle `ep` of `owner_tid`'s table, decided as
    /// `SYS_IPC_CALL` decides a call on an endpoint the kernel hosts and in its
    /// order: the handle resolved (a refusal recorded), the capability's op
    /// mask, the owner's profile listing the interface, then the interface's
    /// own dispatch, which checks the op's class. `Ok` with the reply in `rep`
    /// (status first, zeros past it); `Err` with the negative errno of a
    /// refusal made before the interface ran, and, when the refusal has a
    /// receipt (an expired `deadline`: the pass's, 0 = none), `rep` holding the
    /// words of [`azos_abi::io_ring::CALL_REFUSED_WORDS`] for the entry's window.
    pub idl_call:      fn(owner_tid: u32, ep: u32, req: &[u64; CALL_WORDS], n: usize, deadline: u64, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32>,
    /// `NODE_ACCEPT` below the trap: resolve the listener `cap` in `owner_tid`'s
    /// table (`READ`) and check its owner stamp as the typed call does, then
    /// take one waiting connection, stamp it the owner's and mint its
    /// `Cap<Socket>` into the owner's table: `Some(Ok(handle))`, `None` when no
    /// connection is waiting (the entry parks), `Some(Err)` for a refusal
    /// (containment, a full table). Never waits.
    pub net_accept:    fn(owner_tid: u32, cap: u32) -> Option<OpResult>,
    /// `NODE_CONNECT` below the trap: resolve `cap` (`WRITE`, containment) and
    /// its owner stamp, and START a connect to `req`'s peer without waiting:
    /// `Ok(0)` done (a datagram socket), `Ok(a)` with `a > 0` a handshake
    /// running that `a` names (the entry parks), `Ok` with a negative status
    /// for the stack's refusal (the egress gate), `Err` for a refusal before
    /// anything was started.
    pub net_connect:   fn(owner_tid: u32, cap: u32, req: &azos_abi::net::ConnectReq) -> OpResult,
    /// A look at the connect `attempt` names: `None` while its handshake runs
    /// and `deadline_ns` (`u64::MAX`: none of its own) has not passed; else
    /// `Some(Ok(0))` connected, `Some(Ok(TimedOut))` past the deadline (that
    /// attempt given up), `Some(Ok(-1))` refused, reset or no longer the
    /// socket's connect, `Some(Err)` for a handle that no longer resolves.
    /// The look and the deadline act on that attempt only.
    pub net_connect_poll: fn(owner_tid: u32, cap: u32, deadline_ns: u64, attempt: u32) -> Option<OpResult>,
}

/// What [`IoRingOps::buf_pin`] answers: the pinned object's packed reference
/// (non-zero) and the kernel (direct-map) address of the registered range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedBuf {
    pub r: u32,
    pub kva: usize,
}

/// What [`IoRingOps::block_start`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockStart {
    /// Queued; the token [`IoRingOps::block_poll`] and
    /// [`IoRingOps::block_orphan`] take.
    Queued(u32),
    /// Refused before anything was queued: the negative errno the entry
    /// completes with, [`CQE_F_REFUSED`].
    Refused(i32),
    /// The request layer cannot take it now.
    Unqueueable,
    /// A read of sectors a write-back cache still holds: the worker's.
    Dirty,
}

/// What [`IoRingOps::file_fsync`] answers: a flush ticket, or a refusal.
pub type OpResult64 = Result<u64, i32>;

/// Global dispatch table, `None` until [`io_ring_register_ops`] runs.
///
/// Written by `io_ring_register_ops` once at boot, before any task runs (and
/// by host tests under the crate-wide serial lock); every later access copies
/// the pointer-sized `Option<&'static _>` out, so no read races a write.
static mut OPS: Option<&'static IoRingOps> = None;

/// Register the IO ring dispatch table. The kernel calls it once at boot,
/// before any task runs; until then [`io_ring_submit`] returns
/// [`IO_ERR_NO_OPS`].
pub fn io_ring_register_ops(ops: &'static IoRingOps) {
    // SAFETY: boot-time registration, before any task runs; no reader exists yet.
    unsafe { OPS = Some(ops); }
}

/// Process all pending SQ entries for a ring. Returns number of completions,
/// or a negative error code: [`IO_ERR_INVALID_PARAM`] for an out-of-range
/// ring id, then [`IO_ERR_NO_OPS`] for every in-range id, active or not, while
/// no table is registered (see [`io_ring_register_ops`]). Only with a table
/// registered does an inactive ring get [`IO_ERR_INVALID_PARAM`], and a ring
/// whose CQ is full with an entry pending [`IO_ERR_CQ_FULL`].
///
/// This runs inline in the submitting syscall (`SYS_RING_ENTER`) — no separate kernel thread.
/// Processes all entries from sq_head to sq_tail in batch.
pub fn io_ring_submit(ring_id: u32) -> i32 {
    if ring_id as usize >= MAX_IO_RINGS {
        return IO_ERR_INVALID_PARAM;
    }

    // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
    let ops = unsafe { match OPS {
        Some(o) => o,
        None => return IO_ERR_NO_OPS,
    }};

    // Take an exclusive in-flight claim, then drop the table lock before
    // dispatching: `dispatch_sqe` calls into drivers and must not run with
    // interrupts disabled. `release_ring` below closes the claim.
    let (phys, owner_tid, owner_privileged) = match claim_ring(ring_id) {
        Some(v) => v,
        None => return IO_ERR_INVALID_PARAM,
    };
    submit_claimed(ring_id, None, phys, owner_tid, owner_privileged, ops)
}

/// [`io_ring_submit`] through a packed reference; the generation is compared
/// inside the lock the claim takes. `CqFull` when the pass executed nothing
/// because the completion queue had no room.
///
/// With no op table registered nothing executes and no claim is taken, so the
/// compare takes the table lock once on its own: a stale reference answers
/// `Stale` and a live one `SubmitError(IO_ERR_NO_OPS)`. That one extra hold on
/// a path that executes nothing is accepted (
/// Q4): answering `IO_ERR_NO_OPS` for any capability would let
/// a stale one read as live.
///
/// # `caller_tid`
///
/// Every device-capability check inside a submit pass is resolved on the
/// ring's **owner** — `state.owner_task`, stamped once by [`create_core`] and
/// never touched again ([`ring_dev_ok`] for the block entries, and the
/// op-table entries, which resolve each handle in the owner's table). That was sound under decision 3 ("a capability may never be handed
/// to another task"): the only task that could ever present a live
/// `Cap<IoRing>` for this ring **was** its owner, so "the owner's table" and
/// "the caller's table" were the same table by construction.
///
/// Decision 38 amended that: a
/// capability MOVE can hand a live `Cap<IoRing>` to a task that never created
/// the ring and holds no device capability of its own. `cap_store::move_cap`
/// is kind-erased — nothing about it is specific to `Cap<Socket>`, the kind
/// the gap-2 ring-3 exercise happened to use — and `SYS_IPC_CALL`
/// (582) is the one live syscall that reaches it. Without this check, a task
/// that received a moved `Cap<IoRing>` this way could submit device calls and
/// block entries that would be authorized against the
/// **original owner's** table: a confused deputy that runs hardware
/// operations under a different task's authority than the one that actually
/// called this syscall, entirely without that task presenting any device
/// capability of its own.
///
/// `caller_tid` is the task that resolved `r` through its own capability
/// table (`sys_ioring_submit_typed` already computes it) — the only party a
/// syscall can honestly attribute the call to. Refusing before
/// [`submit_claimed`] runs preserves the kernel-context batch path
/// ([`io_ring_submit`], which has no ring-3 caller and is why `ring_dev_ok`
/// is keyed on the owner in the first place, not on `current_task_tid()`: see
/// its doc) — this only closes the one entry point where a real caller
/// exists and can be compared against the owner it will be authorized as.
pub fn io_ring_submit_ref(caller_tid: u32, r: u32) -> Result<u32, IoRingCapError> {
    // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
    let registered = unsafe { OPS };
    let Some(ops) = registered else {
        let rings = IO_RINGS.lock_irqsave();
        live_index(&rings, r)?;
        return Err(IoRingCapError::SubmitError(IO_ERR_NO_OPS));
    };
    // A ring an SQ poller runs is not claimed here: the poller holds the
    // claim whenever it is mid-pass, and taking it inline would race that
    // pass. The submit is the wake-up ring 3 sends when the poller has
    // parked (`SQ_F_NEED_WAKEUP`), and answers 0 completions.
    let (ring_id, (phys, owner_tid, owner_privileged)) = match claim_ring_ref(r)? {
        RefClaim::Claimed(i, c) => (i, c),
        RefClaim::Polled { poller, owner } => {
            if owner != caller_tid as usize {
                return Err(IoRingCapError::Cap(crate::cap::CapError::MissingPerms));
            }
            sqpoll_wake(poller);
            return Ok(0);
        }
    };
    if caller_tid != owner_tid {
        // Release the in-flight claim before refusing: `claim_ring_ref`
        // already marked it, and every other exit from this function either
        // runs `submit_claimed` (which releases) or returns before claiming.
        release_ring(ring_id);
        // `MissingPerms`, not a new variant: "the right object, insufficient
        // rights" is exactly this shape (`cap.rs`'s `CapError::code` doc) —
        // the caller holds a real, live capability to a real ring, and what
        // it lacks is the authority the ring's device checks are keyed on.
        // Reusing it means this refusal is recorded through the same
        // `note_typed_denial(ty::IORING, ...)` choke point every other
        // IoRing denial already goes through, with no new match arm needed
        // at the call site.
        return Err(IoRingCapError::Cap(crate::cap::CapError::MissingPerms));
    }
    let n = submit_claimed(ring_id, Some(r), phys, owner_tid, owner_privileged, ops);
    if n >= 0 {
        Ok(n as u32)
    } else if n == IO_ERR_CQ_FULL {
        Err(IoRingCapError::CqFull)
    } else if n == IO_ERR_INVALID_PARAM {
        Err(IoRingCapError::ReservedTail)
    } else {
        Err(IoRingCapError::SubmitError(n))
    }
}

/// One submit pass over a ring claimed by [`claim_ring`] or `claim_ring_ref`,
/// ending with [`release_ring_with`]. Returns the number of completions, or
/// [`IO_ERR_CQ_FULL`] when an entry was pending and none could run.
///
/// `r` is the ring's packed reference, which an [`OP_SQPOLL_START`] hands to
/// the poller it spawns; `None` on the untyped kernel path, which cannot start
/// one.
fn submit_claimed(
    ring_id: u32,
    r: Option<u32>,
    phys: usize,
    owner_tid: u32,
    owner_privileged: bool,
    ops: &IoRingOps,
) -> i32 {
    // SAFETY: the claim was taken by the caller and is released just below.
    let may_block = (ops.may_block)();
    let out = unsafe { run_pass(ring_id, r, phys, owner_tid, owner_privileged, ops, false, may_block, None) };
    release_ring_with(ring_id, out.started, out.n > 0);
    if out.handoff || out.blocks {
        kick_worker(ops);
    }
    out.n
}

/// What a pass did, for its caller.
struct PassOut {
    /// Completions written, [`IO_ERR_CQ_FULL`], or [`IO_ERR_INVALID_PARAM`] for a page whose reserved tail is set.
    n: i32,
    /// `(poller TID, idle ms)` when this pass started an SQ poller.
    started: Option<(u32, u32)>,
    /// Earliest deadline of a parked timer, `u64::MAX` for none.
    next_deadline_ns: u64,
    /// Is a notify wait parked (which only a later look can complete)?
    words: bool,
    /// The pass stopped at a file entry it may not run: kick the worker.
    handoff: bool,
    /// The pass queued a block request ([`ParkedOn::Block`]): kick the worker,
    /// which starts it and posts its completion.
    blocks: bool,
}

/// The body of a pass over a claimed ring. Does not release the claim.
///
/// # Safety
/// The caller holds slot `ring_id`'s in-flight claim and `phys` is its page.
/// The one read of SQ entry `idx` a pass makes (OVSwrap review F4): a volatile
/// copy of the 32-byte entry out of the ring page, which ring 3 maps RW and may
/// rewrite during the pass. Everything after works on this copy — the opcode,
/// the handle, the offsets `window_ok` bounds — so the value checked is the
/// value used.
///
/// `#[inline(never)]` and volatile on purpose. A plain `(*ring).sq_entries[i]`
/// copy is an ordinary load the compiler may split, sink or re-materialise
/// next to each use, which would be a re-read of ring memory after the check;
/// the code argued against that from how the copy escapes, which is not a
/// guarantee. A volatile read is one access the compiler may not repeat, and a
/// function of its own makes "the entry is copied exactly once per entry" a
/// property the gate checks in the disassembly (`ioring_sqe_once_row`: this
/// symbol exists, loads its 32 bytes, and has exactly one call site).
///
/// # Safety
/// `ring` points to a live ring page and `idx < RING_SQ_SIZE`.
///
/// Read as four `u64` words, not as the struct: a volatile read of the struct
/// is one load (and one store) per field and per padding hole, ten of each,
/// measured at ~12 instructions per entry on the vsbench ring lanes; the four
/// words carry the same 32 bytes in four loads. `SqEntry` is `repr(C)`, 32
/// bytes, 8-aligned, every field an integer, so any 32 bytes are a valid one.
#[inline(never)]
unsafe fn sqe_snapshot(ring: *const IoRing, idx: usize) -> SqEntry {
    const _: () = assert!(core::mem::size_of::<SqEntry>() == 32 && core::mem::align_of::<SqEntry>() == 8);
    let words = core::ptr::read_volatile(
        core::ptr::addr_of!((*ring).sq_entries[idx]) as *const [u64; 4]);
    core::mem::transmute::<[u64; 4], SqEntry>(words)
}

/// One pass over ring `ring_id`'s SQ: run its pending entries (up to `upto`
/// for the worker's pass) and answer what it did.
///
/// # Safety
///
/// The caller holds `ring_id`'s in-flight claim and releases it after the
/// pass; `phys` is that slot's page, which the claim keeps allocated.
//
// Not `inline(always)`: tried, and it cut ~33 instructions from each submit
// but added ~20 to every entry of the loop (vsbench, both ISAs), so a batch of
// two or more paid more.
#[allow(clippy::too_many_arguments, reason = "one parameter per input of a ring pass")]
unsafe fn run_pass(
    ring_id: u32,
    r: Option<u32>,
    phys: usize,
    owner_tid: u32,
    owner_privileged: bool,
    ops: &IoRingOps,
    via_poller: bool,
    may_block: bool,
    upto: Option<u32>,
) -> PassOut {
    let mut started: Option<(u32, u32)> = None;
    let mut handoff = false;
    let mut blocks = false;
    // Only the io_ring worker's pass is bounded by `upto`: it is the pass the
    // others hand off to, so it runs every entry itself.
    let worker = upto.is_some();
    // SAFETY: the in-flight claim keeps `io_ring_destroy` from freeing the
    // page for the duration of this block.
    let completions = {
        // `phys` is PHYSICAL; the kernel writes the ring through its own
        // view of that page — identity on riscv64, upper half on aarch64.
        let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
        // The deadline of the pass, read once: ring 3 rewriting it during the
        // pass cannot change what the entries were checked against.
        let pass_deadline = if cfg!(feature = "ring-deadline-canary") { 0 } else { (*ring).deadline.load(Ordering::Acquire) };
        // The reserved tail is zero until a version gives it a meaning: a page
        // that sets it is refused whole, before anything runs or is consumed.
        if !(*ring).tail.is_zero() {
            return PassOut {
                n: IO_ERR_INVALID_PARAM,
                started: None,
                next_deadline_ns: u64::MAX,
                words: false,
                handoff: false,
                blocks: false,
            };
        }
        if via_poller {
            // The poller is awake and polling: ring 3 need not wake it.
            (*ring).sq_flags.fetch_and(!SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        }

        let mut head = (*ring).sq_head.load(Ordering::Acquire);
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        let mut completions: i32 = 0;

        // W2-C4: `sq_tail` lives on the page mapped into userspace and is not
        // validated on write — a producer bug (or hostile userspace) can set it
        // arbitrarily far from `sq_head`. `head != tail` alone is unbounded:
        // with wrapping u32 arithmetic this can take up to 2^32 iterations to
        // converge, hanging this hart (this runs inline in SYS_IO_SUBMIT) and
        // re-dispatching real actuator ops (motor/gpio/i2c) every iteration
        // until the watchdog resets the board. Bound the work done per call to
        // the ring's actual physical capacity — a well-behaved producer never
        // lets more than RING_SQ_SIZE entries be outstanding at once.
        let mut pending = tail.wrapping_sub(head).min(RING_SQ_SIZE as u32);
        if let Some(t) = upto {
            // The worker runs what the handing-off pass saw submitted, no more.
            pending = pending.min(t.wrapping_sub(head));
        }
        let mut cq_full = false;

        // SAFETY: this pass holds slot `ring_id`'s in-flight claim.
        let parked = parked_of(ring_id as usize);
        // SAFETY: the same claim.
        let bufs = regbufs_of(ring_id as usize);
        // Parked entries first: they were submitted before anything now in
        // the SQ, and each already holds its completion slot.
        if parked.n != 0 {
            completions += reap_parked(ring, parked, ops, owner_tid);
        }

        // The CQ slots new entries may use: those the parked entries hold are
        // not theirs. Kept in a local, and moved with every park below.
        let mut room = RING_CQ_SIZE as u32 - parked.n;
        // A parked linked entry is a barrier: nothing behind it runs yet.
        let pending = if parked.barrier { 0 } else { pending };
        let mut flush_parked = false;
        for _ in 0..pending {
            // **Back-pressure: an entry runs only if its completion can be
            // recorded.** The CQ is written at `cq_tail % RING_CQ_SIZE`, and
            // nothing here used to read `cq_head`: a second submit before the
            // consumer drained overwrote completions it had not read, while the
            // actuator entries behind them still executed. So the pass stops
            // at a full CQ and `sq_head` stays on the first entry not run; the
            // next submit, after a drain, runs it. Nothing is buffered on the
            // kernel side. A `cq_head` ahead of `cq_tail` (a consumer bug, or a
            // hostile one on its own ring) wraps to a huge count and reads as
            // full: the pass fails closed. Every parked entry holds one slot,
            // so "full" is reached `parked.n` completions early.
            let cq_head = (*ring).cq_head.load(Ordering::Acquire);
            let cq_tail = (*ring).cq_tail.load(Ordering::Acquire);
            if cq_tail.wrapping_sub(cq_head) >= room {
                cq_full = true;
                break;
            }

            let sq_idx = (head as usize) % RING_SQ_SIZE;
            let sqe = sqe_snapshot(ring, sq_idx);
            // Owner rule: a pass that may not do this entry's work (an RT
            // task's; every task's file entry under Kconfig `IORING_ASYNC`)
            // hands the rest of the pass, from this entry on, to the worker.
            // A canceled entry runs nothing, so it never needs the worker.
            macro_rules! hand_off {
                () => {{
                    if ops.handoff_kick.is_some() {
                        HANDOFF_TAIL[ring_id as usize].store(tail, Ordering::SeqCst);
                        HANDOFF[ring_id as usize].store(true, Ordering::SeqCst);
                        handoff = true;
                        break;
                    }
                    // No worker: refused, never run inline.
                    push_cqe(ring, cq_tail, sqe.user_data, IO_ERR_WOULD_BLOCK, CQE_F_REFUSED);
                    completions += 1;
                    head = head.wrapping_add(1);
                    parked.cancel_next = sqe.flags & SQE_F_LINK != 0;
                    continue;
                }};
            }
            if !parked.cancel_next && needs_worker(ops, sqe.opcode, may_block, worker) {
                hand_off!();
            }
            let linked = sqe.flags & SQE_F_LINK != 0;
            if parked.cancel_next {
                // Not run: the entry it is linked to failed. The chain goes
                // on while the canceled entries are linked too.
                push_cqe(ring, cq_tail, sqe.user_data, IO_ERR_CANCELED, CQE_F_REFUSED);
                completions += 1;
                head = head.wrapping_add(1);
                parked.cancel_next = linked;
                continue;
            }

            let r_entry = match dispatch_entry(
                &sqe, &mut (*ring).data_buf, bufs, ops, owner_tid, owner_privileged,
                may_block, worker, parked.n < RING_MAX_PARKED as u32, pass_deadline,
            ) {
                Step::Done(res) => res,
                // A block entry the request layer could not take, from a pass
                // that may not wait for the device.
                Step::Handoff => hand_off!(),
                // Rare paths, out of line so they do not weigh on the loop.
                Step::Durable(res) => {
                    push_cqe(ring, cq_tail, sqe.user_data, res, if res == 0 { CQE_F_DURABLE } else { 0 });
                    completions += 1;
                    head = head.wrapping_add(1);
                    parked.cancel_next = linked && res != 0;
                    continue;
                }
                Step::Park(on, attempt) => {
                    if park_entry(parked, on, attempt, sqe.user_data, linked) {
                        if matches!(on, ParkedOn::Flush(_)) {
                            FLUSH_PARKED[ring_id as usize].store(true, Ordering::SeqCst);
                            flush_parked = true;
                        }
                        if matches!(on, ParkedOn::Block(..)) {
                            BLOCK_PARKED[ring_id as usize].store(true, Ordering::SeqCst);
                            blocks = true;
                        }
                        room -= 1;
                        head = head.wrapping_add(1);
                        if linked {
                            // The barrier: the rest waits for its completion.
                            break;
                        }
                        continue;
                    }
                    // Every parked slot is taken: refused, and completed now
                    // with the slot the check above guaranteed.
                    Err(IO_ERR_PARKED_FULL)
                }
                Step::StartSqpoll => {
                    let res = if via_poller || started.is_some() {
                        // Already polled: nothing to start.
                        Ok(0)
                    } else {
                        start_sqpoll(ring, r, owner_tid, owner_privileged).map(|p| {
                            started = Some(p);
                            0
                        })
                    };
                    if res.is_ok() {
                        // Once a poller runs the ring, the entries behind this
                        // one are the poller's to run.
                        push_cqe(ring, cq_tail, sqe.user_data, 0, 0);
                        completions += 1;
                        head = head.wrapping_add(1);
                        break;
                    }
                    res
                }
            };
            let (result, flags) = match r_entry {
                // A write or a send that succeeded is QUEUED, not durable.
                Ok(v) if v > 0 && (sqe.opcode == OP_FILE_WRITE || sqe.opcode == OP_NET_SEND) => {
                    (v, CQE_F_QUEUED)
                }
                Ok(v) if sqe.opcode == OP_NET_ACCEPT => accepted(v),
                Ok(v) => (v, 0),
                Err(errno) => (errno, CQE_F_REFUSED),
            };
            push_cqe(ring, cq_tail, sqe.user_data, result, flags);
            completions += 1;
            head = head.wrapping_add(1);
            if linked {
                parked.cancel_next = failed(result, flags);
            }
        }

        if flush_parked {
            // A flush that ended between the entry's look and its hint above
            // found no hint to post by: look once more, after the hint.
            completions += reap_parked(ring, parked, ops, owner_tid);
        }

        // Advance SQ head
        (*ring).sq_head.store(head, Ordering::Release);
        if completions == 0 && cq_full { IO_ERR_CQ_FULL } else { completions }
    };

    // What is left parked, for a poller deciding how long it may sleep. A
    // submit has no use for it, and does not pay for the scan.
    // SAFETY: still under the claim.
    let parked = parked_of(ring_id as usize);
    let mut next_deadline_ns = u64::MAX;
    let mut words = false;
    if via_poller && parked.n != 0 {
        for p in parked.e.iter() {
            match p.on {
                ParkedOn::Timer(d) => next_deadline_ns = next_deadline_ns.min(d),
                // Nothing posts a socket's readiness to the ring: only a later
                // look completes these, as a notify wait.
                ParkedOn::Word(..) | ParkedOn::Accept(_) => words = true,
                ParkedOn::Connect(_, d) => {
                    words = true;
                    next_deadline_ns = next_deadline_ns.min(d);
                }
                // Posted by the flush path (`io_ring_flush_posted`) and the
                // worker (`io_ring_worker_pass`).
                ParkedOn::Flush(_) | ParkedOn::Block(..) | ParkedOn::Free => {}
            }
        }
    }
    PassOut { n: completions, started, next_deadline_ns, words, handoff, blocks }
}

/// Park an entry in a free slot of `parked`; `false` when every slot is taken.
#[inline(never)]
fn park_entry(parked: &mut ParkedSet, on: ParkedOn, attempt: u32, user_data: u64, link: bool) -> bool {
    match parked.e.iter_mut().find(|p| p.on == ParkedOn::Free) {
        Some(slot) => {
            *slot = Parked { on, user_data, attempt, link };
            parked.n += 1;
            parked.barrier |= link;
            true
        }
        None => false,
    }
}

/// A parking entry ([`OP_TIMER`], [`OP_NOTIFY_WAIT`]) refused because the ring
/// already holds [`RING_MAX_PARKED`] parked entries: `Busy`, with
/// [`CQE_F_REFUSED`]. Drain a parked entry (let it complete) and resubmit.
pub const IO_ERR_PARKED_FULL: i32 = azos_abi::error::Status::Busy.to_syscall_ret() as i32;

/// An entry not run because the [`SQE_F_LINK`] entry before it failed, was
/// refused, or (a parked barrier) completed with a failure: `Canceled`, with
/// [`CQE_F_REFUSED`].
pub const IO_ERR_CANCELED: i32 = azos_abi::error::Status::Canceled.to_syscall_ret() as i32;

/// A file or fsync entry from a task that may not block (a real-time task)
/// on a kernel with no io_ring worker to hand it to (Kconfig `IORING_WORKER`
/// off): `Again`, with [`CQE_F_REFUSED`]. Never run inline.
pub const IO_ERR_WOULD_BLOCK: i32 = azos_abi::error::Status::Again.to_syscall_ret() as i32;

/// Write one completion at `cq_tail` — the value the caller's room check just
/// read, which only this pass moves — and publish it.
///
/// # Safety
/// `ring` is the claimed ring's page, and the caller checked there is room.
unsafe fn push_cqe(ring: *mut IoRing, cq_tail: u32, user_data: u64, result: i32, flags: u32) {
    let cq_idx = (cq_tail as usize) % RING_CQ_SIZE;
    (*ring).cq_entries[cq_idx] = CqEntry { user_data, result, flags };
    (*ring).cq_tail.store(cq_tail.wrapping_add(1), Ordering::Release);
}

/// Complete every parked entry whose condition now holds; answers how many.
///
/// Each completes into the slot it reserved when it parked, so room is there
/// unless the consumer moved `cq_head` backwards on its own ring; then the
/// pass stops, as the SQ loop does, and the entries stay parked.
///
/// # Safety
/// `ring` is the claimed ring's page and `parked` its parked set.
#[inline(never)]
unsafe fn reap_parked(ring: *mut IoRing, parked: &mut ParkedSet, ops: &IoRingOps, owner_tid: u32) -> i32 {
    let mut done = 0;
    for p in parked.e.iter_mut() {
        if p.on == ParkedOn::Free {
            continue;
        }
        // Room first: a block entry's poll collects its request, so it may
        // only be asked when the completion can be written.
        let cq_head = (*ring).cq_head.load(Ordering::Acquire);
        let cq_tail = (*ring).cq_tail.load(Ordering::Acquire);
        if cq_tail.wrapping_sub(cq_head) >= RING_CQ_SIZE as u32 {
            break;
        }
        let r = match p.on {
            ParkedOn::Free => continue,
            ParkedOn::Timer(deadline) => {
                if !(ops.deadline_reached)(deadline) {
                    continue;
                }
                Ok(0)
            }
            ParkedOn::Word(cap, offset, expected) => match (ops.notify_word)(owner_tid, cap, offset) {
                Ok(v) if v == expected => continue,
                Ok(_) => Ok(0),
                Err(e) => Err(e),
            },
            ParkedOn::Flush(ticket) => match (ops.fsync_done)(ticket) {
                None => continue,
                Some(r) => Ok(r),
            },
            // The window was bounded when the entry parked; a read's bytes
            // land in it now, in the ring page this claim keeps alive.
            ParkedOn::Block(token, offset, len, _) => {
                let window = (*ring).data_buf.as_mut_ptr().add(offset as usize);
                match (ops.block_poll)(token, window, len as usize) {
                    None => continue,
                    Some(r) => Ok(r),
                }
            }
            ParkedOn::Accept(cap) => match (ops.net_accept)(owner_tid, cap) {
                None => continue,
                Some(r) => r,
            },
            ParkedOn::Connect(cap, deadline) => match (ops.net_connect_poll)(owner_tid, cap, deadline, p.attempt) {
                None => continue,
                Some(r) => r,
            },
        };
        let (result, flags) = match r {
            Ok(0) if matches!(p.on, ParkedOn::Flush(_)) => (0, CQE_F_DURABLE),
            // A block write the device completed is on the device, not yet
            // durable: `OP_FSYNC` is the flush point.
            Ok(v) if v > 0 && matches!(p.on, ParkedOn::Block(_, _, _, true)) => (v, CQE_F_QUEUED),
            Ok(v) if matches!(p.on, ParkedOn::Accept(_)) => accepted(v),
            Ok(v) => (v, 0),
            Err(e) => (e, CQE_F_REFUSED),
        };
        push_cqe(ring, cq_tail, p.user_data, result, flags);
        if p.link {
            // The barrier is down; a failure cancels what it guarded.
            parked.barrier = false;
            parked.cancel_next = failed(result, flags);
        }
        *p = Parked { on: ParkedOn::Free, user_data: 0, attempt: 0, link: false };
        parked.n -= 1;
        done += 1;
    }
    done
}

/// What one SQ entry does in a pass: completes now, or parks.
enum Step {
    Done(OpResult),
    /// An [`OP_FSYNC`] whose flush was already done: completes now, durable.
    Durable(i32),
    /// Parks; the `u32` is [`Parked::attempt`].
    Park(ParkedOn, u32),
    /// A block entry this pass may not wait for the device on, and the request
    /// layer could not take (or, a read, [`BlockStart::Dirty`]): the worker
    /// runs it ([`io_ring_worker_pass`]).
    Handoff,
    /// [`OP_SQPOLL_START`], admitted by seccomp; the pass decides the rest.
    StartSqpoll,
}

/// [`OP_NET_CONNECT`]: the request copied out of its window once, then the
/// connect started. A started handshake needs a parked slot to finish in, so
/// with none free the entry is refused before anything is started.
#[inline(never)]
fn dispatch_connect(
    sqe: &SqEntry,
    data_buf: &[u8; RING_DATA_BUF_SIZE],
    ops: &IoRingOps,
    owner_tid: u32,
    parked_free: bool,
) -> Step {
    use azos_abi::net::{ConnectReq, CONNECT_REQ_LEN};
    if let Err(e) = admit(ops, owner_tid, OpGate::Op(azos_abi::invoke::NODE_CONNECT)) {
        return Step::Done(Err(e));
    }
    let (offset, len) = (sqe.param1 as usize, sqe.param2 as usize);
    if len != CONNECT_REQ_LEN || !window_ok(offset, len) {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    let at = window_start(offset);
    let mut raw = [0u8; CONNECT_REQ_LEN];
    raw.copy_from_slice(&data_buf[at..at + CONNECT_REQ_LEN]);
    let Ok(req) = ConnectReq::from_bytes(&raw) else {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    };
    if !parked_free {
        return Step::Done(Err(IO_ERR_PARKED_FULL));
    }
    match (ops.net_connect)(owner_tid, sqe.param0, &req) {
        Ok(a) if a > 0 => Step::Park(ParkedOn::Connect(sqe.param0, req.deadline()), a as u32),
        r => Step::Done(r),
    }
}

/// The completion word and flags of an entry that ran: a handle an
/// [`OP_NET_ACCEPT`] minted rides with [`CQE_F_HANDLE`].
#[inline(always)]
fn accepted(handle: i32) -> (i32, u32) {
    if cfg!(feature = "accept-cqe-no-handle-canary") { (0, 0) } else { (handle, CQE_F_HANDLE) }
}

/// Did a completion fail, for the entry linked after it: a negative word that
/// is not a handle, or a refusal.
#[inline(always)]
const fn failed(result: i32, flags: u32) -> bool {
    (result < 0 && flags & CQE_F_HANDLE == 0) || flags & CQE_F_REFUSED != 0
}

/// Must the worker run entry `opcode`, not this pass? `may_block`: the pass is
/// a task that may wait for the device (not a real-time one). `worker`: this
/// pass is the worker's own, which runs everything.
///
/// A file entry goes to the worker under Kconfig `IORING_ASYNC` whoever
/// submits it ([`IoRingOps::file_inline`]: no file system work in a submit, the
/// file seam is synchronous so the worker is its queue), else only from a task
/// that may not block. An fsync only asks the flusher but still is file system
/// work: a real-time task leaves it to the worker. A block entry is queued by any
/// task when `IORING_ASYNC` is on (a copy and a queue slot), and decided entry
/// by entry ([`Step::Handoff`]) when the request layer cannot take it or, for a
/// read, the write-back cache must first write its range out
/// ([`BlockStart::Dirty`]); without `IORING_ASYNC` a task that may not block
/// leaves it to the worker.
#[inline(always)]
fn needs_worker(ops: &IoRingOps, opcode: u16, may_block: bool, worker: bool) -> bool {
    match opcode {
        OP_FILE_READ | OP_FILE_WRITE => !may_block || (!worker && !(ops.file_inline)()),
        OP_FSYNC => !may_block,
        OP_BLOCK_READ | OP_BLOCK_WRITE => !may_block && !azos_limits::IORING_ASYNC,
        _ => false,
    }
}

/// [`dispatch_sqe`], plus the two opcodes that may complete later.
///
/// `OP_TIMER` and `OP_NOTIFY_WAIT` ask the same seccomp question first, as
/// every other entry does; a wait resolves its capability on every look (in
/// [`IoRingOps::notify_word`]), a timer names no object. Whatever is decided
/// when an entry parks — the profile, the argument — is decided then, as a
/// blocking syscall decides at entry.
#[inline(always)]
fn dispatch_entry(
    sqe: &SqEntry,
    data_buf: &mut [u8; RING_DATA_BUF_SIZE],
    bufs: &mut RegBufSet,
    ops: &IoRingOps,
    owner_tid: u32,
    owner_priv: bool,
    may_block: bool,
    worker: bool,
    parked_free: bool,
    deadline: u64,
) -> Step {
    if !sqe_shape_ok(sqe) {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    // Every opcode below `OP_TIMER` completes now: one compare, not a chain,
    // on the path every ring entry takes.
    if sqe.opcode < OP_TIMER {
        return Step::Done(dispatch_sqe(sqe, data_buf, bufs, ops, owner_tid, deadline));
    }
    match sqe.opcode {
        OP_TIMER => {
            if let Err(e) = admit(ops, owner_tid, OpGate::Syscall(azos_abi::syscall_nr::SYS_SLEEP_UNTIL)) {
                return Step::Done(Err(e));
            }
            let deadline = sqe.param0 as u64 | (sqe.param1 as u64) << 32;
            if (ops.deadline_reached)(deadline) {
                Step::Done(Ok(1))
            } else {
                Step::Park(ParkedOn::Timer(deadline), 0)
            }
        }
        OP_NOTIFY_WAIT => {
            if let Err(e) = admit(ops, owner_tid, OpGate::Syscall(azos_abi::syscall_nr::SYS_FUTEX_WAIT)) {
                return Step::Done(Err(e));
            }
            match (ops.notify_word)(owner_tid, sqe.param0, sqe.param1) {
                Err(e) => Step::Done(Err(e)),
                Ok(v) if v != sqe.param2 => Step::Done(Ok(1)),
                Ok(_) => Step::Park(ParkedOn::Word(sqe.param0, sqe.param1, sqe.param2), 0),
            }
        }
        OP_SQPOLL_START => {
            if let Err(e) = admit(ops, owner_tid, OpGate::Syscall(azos_abi::syscall_nr::SYS_RING_ENTER)) {
                return Step::Done(Err(e));
            }
            Step::StartSqpoll
        }
        OP_BLOCK_READ | OP_BLOCK_WRITE => dispatch_block(sqe, data_buf, ops, owner_tid, owner_priv, may_block, worker, parked_free),
        OP_NET_ACCEPT => {
            if let Err(e) = admit(ops, owner_tid, OpGate::Op(azos_abi::invoke::NODE_ACCEPT)) {
                return Step::Done(Err(e));
            }
            match (ops.net_accept)(owner_tid, sqe.param0) {
                Some(r) => Step::Done(r),
                None => Step::Park(ParkedOn::Accept(sqe.param0), 0),
            }
        }
        OP_NET_CONNECT => dispatch_connect(sqe, data_buf, ops, owner_tid, parked_free),
        OP_FSYNC => {
            if let Err(e) = admit(ops, owner_tid, OpGate::Op(azos_abi::invoke::NODE_FSYNC)) {
                return Step::Done(Err(e));
            }
            let ticket = match (ops.file_fsync)(owner_tid, sqe.param0) {
                Ok(t) => t,
                Err(e) => return Step::Done(Err(e)),
            };
            // The canary restores the synchronous answer: the entry completes
            // in the submit, durable or not.
            if cfg!(feature = "ioring-sync-fsync-canary") {
                return Step::Durable(0);
            }
            match (ops.fsync_done)(ticket) {
                Some(r) => Step::Durable(r),
                None => Step::Park(ParkedOn::Flush(ticket), 0),
            }
        }
        _ => Step::Done(dispatch_sqe(sqe, data_buf, bufs, ops, owner_tid, deadline)),
    }
}

/// Is the entry's shape one this ABI names, before anything else about it is
/// read: no flag bit outside `SQE_F_KNOWN`, a registered buffer
/// ([`SQE_F_FIXED`]) only on an opcode that moves bytes, and zero in every
/// field the opcode does not read (`azos_abi::io_ring::sqe_fields`), so a
/// later version can give each of them a meaning. A table read and six
/// compares on the path every entry takes. Canaries
/// `ioring-sqe-flags-unchecked-canary` (any flag bit passes) and
/// `ioring-sqe-params-unchecked-canary` (any field passes).
#[inline(always)]
fn sqe_shape_ok(sqe: &SqEntry) -> bool {
    use azos_abi::io_ring::{sqe_fields, SQE_ADDR, SQE_F_KNOWN, SQE_P0, SQE_P1, SQE_P2, SQE_P3, SQE_REG};
    let fixed = sqe.flags & SQE_F_FIXED != 0;
    if fixed && !takes_fixed(sqe.opcode) {
        return false;
    }
    if sqe.flags & !SQE_F_KNOWN != 0 && !cfg!(feature = "ioring-sqe-flags-unchecked-canary") {
        return false;
    }
    let set = if sqe.param0 != 0 { SQE_P0 } else { 0 }
        | if sqe.param1 != 0 { SQE_P1 } else { 0 }
        | if sqe.param2 != 0 { SQE_P2 } else { 0 }
        | if sqe.addr != 0 { SQE_ADDR } else { 0 }
        | if sqe.reg != 0 { SQE_REG } else { 0 }
        | if sqe.param3 != 0 { SQE_P3 } else { 0 };
    set & !sqe_fields(sqe.opcode, fixed) == 0 || cfg!(feature = "ioring-sqe-params-unchecked-canary")
}

/// Does opcode `op` take [`SQE_F_FIXED`]: the ones that move bytes between a
/// kernel object and a window of ring 3 memory, and whose `reg` is free.
#[inline(always)]
const fn takes_fixed(op: u16) -> bool {
    matches!(op, OP_NET_SEND | OP_NET_RECV | OP_FILE_READ | OP_FILE_WRITE)
}

/// Permission denied for a ring op whose owner lacks the capability:
/// `CapPerms`, what a typed call answers for a capability without the
/// permission it needs.
///
/// A completion carrying it also carries [`CQE_F_REFUSED`]. The flag, not the
/// value, is what tells a refusal from a driver's own negative return: this
/// was `-4`, which a reader could not tell apart from a driver that returned
/// `-4`.
pub const IO_ERR_PERM: i32 = azos_abi::error::Status::CapPerms.to_syscall_ret() as i32;

/// The syscall number an opcode stands for, whose seccomp verdict decides
/// whether the entry may run; `None` for an opcode this kernel does not
/// execute (`OP_NOP` is answered before the question is asked).
///
/// Each is the typed call whose function the kernel's op-table entry calls:
/// `SYS_IPC_CALL` for [`OP_CALL`] (the interface is asked once the handle
/// names it), the ops of a handle for the socket, file and buffer entries.
pub const fn opcode_gate(opcode: u16) -> Option<OpGate> {
    use azos_abi::invoke as inv;
    use azos_abi::syscall_nr as nr;
    use azos_devif::key;
    match opcode {
        OP_NET_SEND => Some(OpGate::Op(inv::NODE_SEND)),
        OP_NET_RECV => Some(OpGate::Op(inv::NODE_RECV)),
        // A pinned reference to an object the task holds: the op `MEMOBJ_ACQUIRE`.
        OP_BUF_REGISTER | OP_BUF_UNREGISTER => Some(OpGate::Op(inv::MEMOBJ_ACQUIRE)),
        OP_FILE_READ => Some(OpGate::Op(inv::NODE_READ)),
        OP_FILE_WRITE => Some(OpGate::Op(inv::NODE_WRITE)),
        // The trap's question for a call: the interface is asked after the
        // handle names it ([`IoRingOps::idl_call`]).
        OP_CALL => Some(OpGate::Syscall(nr::SYS_IPC_CALL)),
        OP_TIMER => Some(OpGate::Syscall(nr::SYS_SLEEP_UNTIL)),
        OP_SQPOLL_START => Some(OpGate::Syscall(nr::SYS_RING_ENTER)),
        OP_FSYNC => Some(OpGate::Op(inv::NODE_FSYNC)),
        OP_BLOCK_READ | OP_BLOCK_WRITE => Some(OpGate::Iface(key::BLOCK)),
        OP_NOTIFY_WAIT => Some(OpGate::Syscall(nr::SYS_FUTEX_WAIT)),
        OP_NET_CONNECT => Some(OpGate::Op(inv::NODE_CONNECT)),
        OP_NET_ACCEPT => Some(OpGate::Op(inv::NODE_ACCEPT)),
        _ => None,
    }
}

/// What the submitter's seccomp profile is asked about an opcode: the typed
/// syscall it stands for, or the kernel-hosted interface (host key) whose op
/// it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpGate {
    /// The syscall number the opcode stands for.
    Syscall(u64),
    /// The host key of the interface the opcode drives.
    Iface(u16),
    /// The `invoke` op the opcode stands for: the owner's profile must list
    /// its class on its kind.
    Op(u16),
}

impl OpGate {
    /// The call this gate stands for as the pledge mask judges it: the syscall
    /// number and its bit of the mask (`azos_abi::invoke::pledge_bit`). An op of
    /// a handle is a `SYS_INVOKE` judged by its class; an interface op is an
    /// IPC call (the audit record of [`IoRingOps::iface_allowed`] says the same),
    /// judged by its case; a syscall by its case.
    pub const fn pledge(self) -> (u64, u8) {
        use azos_abi::invoke::pledge_bit;
        use azos_abi::syscall_nr::{SYS_INVOKE, SYS_IPC_CALL};
        match self {
            OpGate::Syscall(nr) => (nr, pledge_bit(nr, 0, false)),
            OpGate::Iface(_) => (SYS_IPC_CALL, pledge_bit(SYS_IPC_CALL, 0, false)),
            OpGate::Op(op) => (SYS_INVOKE, pledge_bit(SYS_INVOKE, op as u64, false)),
        }
    }
}

/// Both filters of what a task may call, asked of one entry: the owner's
/// seccomp profile ([`IO_ERR_SECCOMP`]), then its Domain's pledge mask
/// ([`IO_ERR_PLEDGE`]). The refusal answers before anything else of the entry
/// is read.
fn admit(ops: &IoRingOps, owner_tid: u32, gate: OpGate) -> Result<(), i32> {
    let allowed = match gate {
        OpGate::Syscall(nr) => (ops.syscall_allowed)(owner_tid, nr),
        OpGate::Iface(key) => (ops.iface_allowed)(owner_tid, key),
        OpGate::Op(op) => (ops.op_allowed)(owner_tid, op),
    };
    if !allowed {
        return Err(IO_ERR_SECCOMP);
    }
    let (nr, bit) = gate.pledge();
    if !(ops.pledge_allowed)(owner_tid, nr, bit) {
        return Err(IO_ERR_PLEDGE);
    }
    Ok(())
}

/// Does the ring's owner hold an endpoint of the kernel-hosted interface `key`
/// carrying `badge` with the op class the entry needs? The badge is the
/// resource (a partition of the `block` interface), the rights
/// the op class: `READ` for a read (a WRITE-only grant must not read through the
/// ring), `WRITE` for an act. No containment step here (a write is refused after
/// the capability, so a task that does not hold the device learns nothing from
/// the degrade level).
fn ring_dev_ok(owner_tid: u32, owner_privileged: bool, key: u16, badge: u32, need_write: bool) -> bool {
    if owner_privileged {
        return true;
    }
    let need = if need_write { CapPerms::WRITE } else { CapPerms::READ };
    crate::cap_store::with_table(owner_tid, |t| {
        crate::endpoint::table_holds_host_badge_right_uncontained(t, key, badge, need)
    })
    .unwrap_or(false)
}

/// Bounds a `data_buf` window. `checked_add` rather than `offset + len`:
/// the kernel builds with `overflow-checks = true` and `panic = "abort"`,
/// so on a 32-bit target a wrapping sum here would be a board reset driven
/// from ring 3. On RV64 the sum cannot overflow, but the check is free and
/// the property should not depend on the pointer width.
#[inline(always)]
const fn window_ok(offset: usize, len: usize) -> bool {
    matches!(offset.checked_add(len), Some(end) if end <= RING_DATA_BUF_SIZE)
}

/// The start of a window [`window_ok`] passed, masked against Spectre v1
/// (`azos_limits::nospec`): `offset` is ring 3's word, and `offset == size`
/// is a legal empty window, so the mask's bound is one past the buffer.
#[inline(always)]
fn window_start(offset: usize) -> usize {
    azos_limits::nospec::array_index_nospec(offset, RING_DATA_BUF_SIZE + 1)
}

/// The registered-buffer slot an SQE's `reg` names, masked against Spectre v1
/// (`reg` is ring 3's word).
#[inline(always)]
fn reg_slot(reg: u16) -> Result<usize, i32> {
    let slot = reg as usize;
    if slot >= RING_MAX_REGBUFS {
        return Err(IO_ERR_INVALID_PARAM);
    }
    Ok(azos_limits::nospec::array_index_nospec(slot, RING_MAX_REGBUFS))
}

/// A use of a registered buffer the kernel may no longer make (the owner no
/// longer maps the object, or a clone shares a frame a write would reach):
/// `Busy`.
pub const IO_ERR_BUF_GONE: i32 = azos_abi::error::Status::Busy.to_syscall_ret() as i32;

/// The memory an entry's `param1`/`param2` name, as a kernel pointer to the
/// first byte and bounded to `param2` bytes: a window of `data_buf`, or, with
/// [`SQE_F_FIXED`], a range of the registered buffer in slot `reg`. The entry
/// never sees an unbounded pointer: the offset and length are checked here,
/// once, with `checked_add`, and the offset is masked against Spectre v1.
/// `sink`: the kernel writes into it. A registered buffer must still be one the
/// kernel may reach for `owner_tid` ([`IoRingOps::buf_usable`]).
///
/// A registered buffer costs one slot read and the sink test: no user range is
/// validated, no page of ring 3 walked and no bytes bounced, which is what the
/// registration paid for once.
#[inline(always)]
fn sqe_window(
    owner_tid: u32,
    sqe: &SqEntry,
    data_buf: &mut [u8; RING_DATA_BUF_SIZE],
    bufs: &RegBufSet,
    ops: &IoRingOps,
    sink: bool,
) -> Result<*mut u8, i32> {
    let offset = sqe.param1 as usize;
    let len = sqe.param2 as usize;
    if sqe.flags & SQE_F_FIXED == 0 {
        if !window_ok(offset, len) {
            return Err(IO_ERR_INVALID_PARAM);
        }
        return Ok(data_buf[window_start(offset)..].as_mut_ptr());
    }
    fixed_window(owner_tid, sqe.reg, offset, len, bufs, ops, sink)
}

/// [`sqe_window`] for a registered buffer.
#[inline(never)]
fn fixed_window(owner_tid: u32, reg: u16, offset: usize, len: usize, bufs: &RegBufSet, ops: &IoRingOps, sink: bool) -> Result<*mut u8, i32> {
    let b = bufs.e[reg_slot(reg)?];
    if b.r == 0 {
        return Err(IO_ERR_INVALID_PARAM);
    }
    match offset.checked_add(len) {
        Some(end) if end <= b.len as usize => {}
        _ => return Err(IO_ERR_INVALID_PARAM),
    }
    if !(ops.buf_usable)(owner_tid, b.r, sink) {
        return Err(IO_ERR_BUF_GONE);
    }
    // `offset == len` of the buffer is a legal empty window: the mask's bound
    // is one past the buffer.
    let at = azos_limits::nospec::array_index_nospec(offset, b.len as usize + 1);
    Ok((b.kva + at) as *mut u8)
}

/// `OP_BLOCK_READ` / `OP_BLOCK_WRITE`: the checks of every device entry, in the
/// order of [`dispatch_sqe`] (seccomp and pledge, the capability, containment
/// for a write, the window), then the run.
///
/// A partition is named by the `block` endpoint's badge, as a pin or a wheel
/// is. The capability and containment come first; then the run must be whole
/// sectors inside the data window. The first sector is the entry's `addr` (low
/// half) and `reg` (high half), relative to the partition: the op-table entry
/// adds the partition's start and refuses a run past its end.
///
/// A real-time owner's run is refused before anything else ([`IoRingOps::block_gate`]).
/// The run is then QUEUED ([`IoRingOps::block_start`], Kconfig `IORING_ASYNC`)
/// and the entry PARKS: no device work and no sleep in this pass, the worker
/// starts the request and posts the completion. Only an entry the request
/// layer cannot take (and a ring with no free parked slot) takes the
/// synchronous [`IoRingOps::block_io`], in a pass that may wait for the device,
/// else [`Step::Handoff`] to one. A hand-off decided here asks the seccomp
/// question a second time in the worker, so an audited profile records it
/// twice; it is the rare path.
fn dispatch_block(
    sqe: &SqEntry,
    data_buf: &mut [u8; RING_DATA_BUF_SIZE],
    ops: &IoRingOps,
    owner_tid: u32,
    owner_priv: bool,
    may_block: bool,
    worker: bool,
    parked_free: bool,
) -> Step {
    let write = sqe.opcode == OP_BLOCK_WRITE;
    if let Err(e) = admit(ops, owner_tid, OpGate::Iface(azos_devif::key::BLOCK)) {
        return Step::Done(Err(e));
    }
    let badge = sqe.param0;
    if !ring_dev_ok(owner_tid, owner_priv, azos_devif::key::BLOCK, badge, write) {
        (ops.note_denial)(owner_tid, ty::ENDPOINT);
        return Step::Done(Err(IO_ERR_PERM));
    }
    if write && !owner_priv && (ops.write_contained)() {
        return Step::Done(Err(IO_ERR_CONTAINED));
    }
    let offset = sqe.param1 as usize;
    let len = sqe.param2 as usize;
    if len == 0 || len % azos_devif::block::SECTOR_BYTES != 0 || !window_ok(offset, len) {
        return Step::Done(Err(IO_ERR_INVALID_PARAM));
    }
    let sector = sqe.addr as u64 | ((sqe.reg as u64) << 16);
    if !cfg!(feature = "ioring-block-gate-skipped-canary") {
        if let Err(e) = (ops.block_gate)(owner_tid, write, sector) {
            return Step::Done(Err(e));
        }
    }
    let ptr = data_buf[window_start(offset)..].as_mut_ptr();
    if azos_limits::IORING_ASYNC && parked_free {
        match (ops.block_start)(owner_tid, badge, write, sector, ptr, len) {
            // The window is at most the data buffer, which a `u16` holds.
            BlockStart::Queued(token) => return Step::Park(ParkedOn::Block(token, offset as u16, len as u16, write), 0),
            BlockStart::Refused(e) => return Step::Done(Err(e)),
            BlockStart::Unqueueable => {}
            // The write-back it needs waits for the device: not in a submit.
            BlockStart::Dirty if !worker => return Step::Handoff,
            BlockStart::Dirty => {}
        }
    }
    if !may_block {
        return Step::Handoff;
    }
    Step::Done((ops.block_io)(badge, write, sector, ptr, len))
}

/// Dispatch a single SQ entry that completes now.
///
/// **The order of the checks.** An opcode this kernel does not execute is
/// refused first; then the owner's seccomp profile and its Domain's pledge mask
/// for the call the opcode stands for ([`opcode_gate`]); then the entry's
/// windows; then the op-table entry, which resolves the entry's handle in the
/// owner's table and calls what the typed call calls. A device is reached only
/// through [`OP_CALL`], whose op-table entry is the call's own resolve, mask
/// and interface dispatch. A refusal at any step completes the entry with a
/// negative errno and [`CQE_F_REFUSED`].
fn dispatch_sqe(
    sqe: &SqEntry,
    data_buf: &mut [u8; RING_DATA_BUF_SIZE],
    bufs: &mut RegBufSet,
    ops: &IoRingOps,
    owner_tid: u32,
    deadline: u64,
) -> OpResult {
    let p0 = sqe.param0;
    let p1 = sqe.param1;
    let p2 = sqe.param2;

    let gate = match sqe.opcode {
        OP_NOP => return Ok(IO_OK),
        op => match opcode_gate(op) {
            Some(g) => g,
            None => return Err(IO_ERR_INVALID_OP),
        },
    };
    // Seccomp per operation, before anything about the entry is read further:
    // a profile that does not list the typed call (or the interface) refuses
    // its ring twin the same way, capability or not.
    // The Domain's pledge mask next, for the same call: a Domain that gave up
    // the net class does not send through its ring either.
    admit(ops, owner_tid, gate)?;

    match sqe.opcode {
        // `param0` is a `Cap<Socket>` handle in the owner's table, as the
        // typed socket calls take it; the op-table entry resolves it (WRITE,
        // containment) and records a refusal as `NODE_SEND` does, then
        // queues the bytes without waiting. A send that queued completes
        // `CQE_F_QUEUED`. The window is bounded first, in the data buffer or
        // (`SQE_F_FIXED`) in a registered buffer.
        OP_NET_SEND => {
            let data_ptr = sqe_window(owner_tid, sqe, data_buf, bufs, ops, false)?;
            (ops.net_send)(owner_tid, p0, data_ptr, p2 as usize)
        }

        // The receive twin: `READ` on the same kind of handle, the bytes taken
        // off the socket straight into the window (it is the sink, so a
        // registered buffer must still be one the kernel may write).
        OP_NET_RECV => {
            let buf_ptr = sqe_window(owner_tid, sqe, data_buf, bufs, ops, true)?;
            (ops.net_recv)(owner_tid, p0, buf_ptr, p2 as usize)
        }

        OP_BUF_REGISTER => {
            let slot = reg_slot(sqe.reg)?;
            if bufs.e[slot].r != 0 {
                return Err(IO_ERR_INVALID_PARAM);
            }
            let pin = (ops.buf_pin)(owner_tid, p0, p1, p2)?;
            bufs.e[slot] = RegBuf { r: pin.r, len: p2, kva: pin.kva };
            Ok(IO_OK)
        }

        OP_BUF_UNREGISTER => {
            let slot = reg_slot(sqe.reg)?;
            let b = core::mem::replace(&mut bufs.e[slot], RegBuf { r: 0, len: 0, kva: 0 });
            if b.r == 0 {
                return Err(IO_ERR_INVALID_PARAM);
            }
            (ops.buf_unpin)(b.r);
            Ok(IO_OK)
        }

        // A file and a channel are named by a capability HANDLE in the owner's
        // table, not by a resource number, so the op-table entry resolves it
        // (and records a refusal) exactly as the typed call does; containment
        // of a file write is `CapTable::get`'s, as in `NODE_WRITE`.
        // The window is bounded first: the entry must never see an unbounded
        // pointer, whatever its handle turns out to be.
        OP_FILE_READ | OP_FILE_WRITE => {
            let write = sqe.opcode == OP_FILE_WRITE;
            let ptr = sqe_window(owner_tid, sqe, data_buf, bufs, ops, !write)?;
            (ops.file_io)(owner_tid, p0, write, ptr, p2 as usize)
        }

        // The request is copied out of the window once, so ring 3 rewriting it
        // during the pass cannot change what was checked; the reply is
        // written back whole, zeros past its last word.
        OP_CALL => {
            let (offset, n) = (p1 as usize, p2 as usize);
            if n == 0 || n > CALL_WORDS || offset % 8 != 0 || !window_ok(offset, CALL_WINDOW) {
                return Err(IO_ERR_INVALID_PARAM);
            }
            let at = window_start(offset);
            let win = &mut data_buf[at..at + CALL_WINDOW];
            let mut req = [0u64; CALL_WORDS];
            for (w, b) in req.iter_mut().zip(win.chunks_exact(8)).take(n) {
                *w = u64::from_ne_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            }
            let mut rep = [0u64; CALL_WORDS];
            let answered = (ops.idl_call)(owner_tid, p0, &req, n, deadline, &mut rep);
            // The reply goes back whole, zeros past its last word; a refusal
            // that has a receipt leaves it in the window, the one that has none
            // leaves the window as ring 3 wrote it.
            if answered.is_ok() || rep[0] != 0 {
                for (b, w) in win.chunks_exact_mut(8).zip(rep.iter()) {
                    b.copy_from_slice(&w.to_ne_bytes());
                }
            }
            answered?;
            Ok(rep[0].min(i32::MAX as u64) as i32)
        }

        // `OP_TIMER`, `OP_NOTIFY_WAIT` and the block opcodes complete
        // asynchronously or by the worker and are decided by `dispatch_entry`
        // (`dispatch_block`); reached here directly they refuse like any
        // opcode this function does not execute.

        // Any other opcode, the unassigned 22 and up included, executes
        // nothing and says so: a completion of `IO_OK` for work not done is
        // indistinguishable, for the client, from the work done.
        _ => Err(IO_ERR_INVALID_OP),
    }
}

// ──────────────────────────────────────────────────────────────────────────
// SQ polling (SQPOLL)
// ──────────────────────────────────────────────────────────────────────────
//
// A kernel task per ring runs passes over the ring's SQ without a syscall.
// Off unless the signed topology gives the owner's row an idle time
// (`TaskSpec::sqpoll_idle_ms`), which the kernel records here with
// `io_ring_permit_sqpoll` when it seeds the task; the owner then asks for a
// poller in-band with `OP_SQPOLL_START`.
//
// **Zero syscalls is not zero checks.** A poller pass is the same `run_pass`
// a submit runs: every entry asks the owner's seccomp profile (read from the
// owner's slot, `IoRingOps::syscall_allowed`), the owner's capabilities
// (resolved in the owner's table since W3-F3), containment, and reaches
// the same op-table entry, so the motor layer's halt rule applies per entry.
// A refusal is recorded against the owner, as the typed call records it.
//
// The poller is spawned and woken through `SqpollHooks`, which the kernel
// registers (`azos_syscall::ioring_sqpoll`): this crate does not create
// tasks.

/// Most tasks the topology may permit an SQ poller.
pub const MAX_SQPOLL_PERMITS: usize = 8;

/// `(tid, idle_ms)` of every task permitted an SQ poller; `tid == 0` is free.
static SQPOLL_PERMITS: SpinLock<[(u32, u32); MAX_SQPOLL_PERMITS]> =
    SpinLock::new([(0, 0); MAX_SQPOLL_PERMITS]);

/// Permit task `tid` to start SQ pollers that park after `idle_ms` of an
/// empty queue; `idle_ms == 0` withdraws the permit. The kernel calls it from
/// the task's topology row (`sqpoll_idle_ms`). `false` when the table is full
/// or `tid` is 0. Withdrawn by [`io_ring_release_all`] when the task exits.
pub fn io_ring_permit_sqpoll(tid: u32, idle_ms: u32) -> bool {
    if tid == 0 {
        return false;
    }
    let mut t = SQPOLL_PERMITS.lock_irqsave();
    if let Some(e) = t.iter_mut().find(|e| e.0 == tid) {
        *e = if idle_ms == 0 { (0, 0) } else { (tid, idle_ms) };
        return true;
    }
    if idle_ms == 0 {
        return true;
    }
    match t.iter_mut().find(|e| e.0 == 0) {
        Some(e) => {
            *e = (tid, idle_ms);
            true
        }
        None => false,
    }
}

/// The idle time task `tid` is permitted, 0 for none.
fn sqpoll_permit(tid: u32) -> u32 {
    if tid == 0 {
        return 0;
    }
    SQPOLL_PERMITS.lock_irqsave().iter().find(|e| e.0 == tid).map_or(0, |e| e.1)
}

fn sqpoll_revoke_permit(tid: u32) {
    let _ = io_ring_permit_sqpoll(tid, 0);
}

/// How the kernel starts and wakes an SQ poller.
pub struct SqpollHooks {
    /// Create the poller task for the ring whose packed reference is `r`, at
    /// no higher a priority than `owner_tid`'s; its TID, or `None` if no task
    /// could be created.
    pub spawn: fn(r: u32, owner_tid: u32) -> Option<u32>,
    /// Wake poller `poller_tid` from its park, or make its next park return
    /// at once. Callable with no lock of this module held.
    pub wake: fn(poller_tid: u32),
}

/// The SQ poller hooks. Written by `io_ring_register_sqpoll` once at boot,
/// before any task runs (and by host tests under the crate-wide serial lock);
/// every later access copies the `Option<&'static _>` out.
static mut SQPOLL: Option<&'static SqpollHooks> = None;

/// Register the SQ poller hooks. The kernel calls it once at boot; until
/// then `OP_SQPOLL_START` answers `Unsupported`.
pub fn io_ring_register_sqpoll(h: &'static SqpollHooks) {
    // SAFETY: boot-time registration, before any task runs; no reader exists yet.
    unsafe { SQPOLL = Some(h); }
}

fn sqpoll_wake(poller_tid: u32) {
    if poller_tid == 0 {
        return;
    }
    // SAFETY: a copy-out read of `SQPOLL`, which is not written while tasks run.
    if let Some(h) = unsafe { SQPOLL } {
        (h.wake)(poller_tid);
    }
}

/// `Refused`: the owner's topology row does not permit an SQ poller.
pub const IO_ERR_SQPOLL_DENIED: i32 = azos_abi::error::Status::Refused.to_syscall_ret() as i32;
/// `NoMemory`: no poller task could be created.
pub const IO_ERR_SQPOLL_NO_TASK: i32 = azos_abi::error::Status::NoMemory.to_syscall_ret() as i32;

/// [`OP_SQPOLL_START`] in a submit pass: `(poller TID, idle ms)` once the
/// poller exists and the page says so.
///
/// # Safety
/// `ring` is the claimed ring's page.
#[inline(never)]
unsafe fn start_sqpoll(
    ring: *mut IoRing,
    r: Option<u32>,
    owner_tid: u32,
    owner_priv: bool,
) -> Result<(u32, u32), i32> {
    let (Some(r), Some(h)) = (r, SQPOLL) else { return Err(IO_ERR_INVALID_OP) };
    // A kernel-created ring has no topology row; neither does a stranger.
    let idle_ms = if owner_priv { 0 } else { sqpoll_permit(owner_tid) };
    if idle_ms == 0 {
        return Err(IO_ERR_SQPOLL_DENIED);
    }
    let tid = (h.spawn)(r, owner_tid).ok_or(IO_ERR_SQPOLL_NO_TASK)?;
    (*ring).sq_flags.fetch_or(SQ_F_SQPOLL, Ordering::SeqCst);
    Ok((tid, idle_ms))
}

/// What one poller pass found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SqpollPass {
    /// The ring is destroyed (or its owner died): the poller exits.
    Gone,
    /// Another pass holds the ring, or the pass that started this poller has
    /// not yet recorded it: try again.
    Busy,
    /// A pass ran.
    Done {
        /// Completions written (0 also for a pass that met a full CQ).
        ran: u32,
        /// The ring's idle time before its poller parks.
        idle_ms: u32,
        /// Earliest parked timer deadline, `u64::MAX` for none.
        next_deadline_ns: u64,
        /// A notify wait is parked, which only a later look completes.
        words: bool,
    },
}

/// Claim live ring `r` for its poller: `(slot, claim, idle_ms)`.
fn poller_claim(r: u32) -> Result<(u32, (usize, u32, bool), u32), SqpollPass> {
    let mut rings = IO_RINGS.lock_irqsave();
    let Ok(i) = live_index(&rings, r) else { return Err(SqpollPass::Gone) };
    let st = &mut rings[i];
    if st.poller_tid == 0 {
        return Err(SqpollPass::Busy);
    }
    let idle_ms = st.sqpoll_idle_ms;
    match claim_locked(st) {
        Some(c) => Ok((i as u32, c, idle_ms)),
        None => Err(SqpollPass::Busy),
    }
}

/// One pass of ring `r`'s SQ poller: the submit pass, run from the poller.
pub fn io_ring_sqpoll_pass(r: u32) -> SqpollPass {
    // SAFETY: a copy-out read of `OPS`, which is not written while tasks run.
    let Some(ops) = (unsafe { OPS }) else { return SqpollPass::Gone };
    let (i, (phys, owner_tid, owner_priv), idle_ms) = match poller_claim(r) {
        Ok(c) => c,
        Err(e) => return e,
    };
    // SAFETY: `poller_claim` took the claim; released just below.
    let may_block = (ops.may_block)();
    let out = unsafe { run_pass(i, Some(r), phys, owner_tid, owner_priv, ops, true, may_block, None) };
    release_ring_with(i, None, out.n > 0);
    if out.handoff || out.blocks {
        kick_worker(ops);
    }
    SqpollPass::Done {
        ran: out.n.max(0) as u32,
        idle_ms,
        next_deadline_ns: out.next_deadline_ns,
        words: out.words,
    }
}

/// What a poller about to park found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SqpollPark {
    Gone,
    Busy,
    /// An entry arrived after all: do not park.
    NotIdle,
    /// [`SQ_F_NEED_WAKEUP`] is set and the SQ was empty after it was: park.
    /// A submit from here on wakes the poller, or stamps the wake so its park
    /// returns at once.
    Parked,
}

/// The poller's half of the park handshake: set [`SQ_F_NEED_WAKEUP`], fence,
/// and re-read `sq_tail`. Ring 3's half is the mirror image (publish
/// `sq_tail`, fence, read the flag); with both fences one side always sees the
/// other's store, so an entry published during the park is either seen here
/// or answered by ring 3's wake-up submit.
pub fn io_ring_sqpoll_prepare_park(r: u32) -> SqpollPark {
    let (i, (phys, _, _), _) = match poller_claim(r) {
        Ok(c) => c,
        Err(SqpollPass::Gone) => return SqpollPark::Gone,
        Err(_) => return SqpollPark::Busy,
    };
    // SAFETY: the claim keeps the page alive until `release_ring` below.
    let pending = unsafe {
        let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
        (*ring).sq_flags.fetch_or(SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        core::sync::atomic::fence(Ordering::SeqCst);
        let pending = (*ring).sq_tail.load(Ordering::SeqCst) != (*ring).sq_head.load(Ordering::Relaxed);
        if pending {
            (*ring).sq_flags.fetch_and(!SQ_F_NEED_WAKEUP, Ordering::SeqCst);
        }
        pending
    };
    release_ring(i);
    if pending { SqpollPark::NotIdle } else { SqpollPark::Parked }
}

// ──────────────────────────────────────────────────────────────────────────
// Cap<IoRing> typed wrappers
// ──────────────────────────────────────────────────────────────────────────
//
// Same mechanical pattern as the Port and Shm batches: the typed
// entry validates the cap against the caller's `CapTable`, then
// delegates to the existing integer-handle logic. `io_ring_create_cap`
// follows the Shm "creates + grants atomically" shape — on
// cap-table exhaustion the ring is rolled back so callers never
// observe a half-created state.

/// Errors returned by the typed `io_ring_*_cap` functions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IoRingCapError {
    /// Capability dereference failed (stale / wrong kind / missing perms).
    Cap(crate::cap::CapError),
    /// Out of memory or no free ring slot.
    NoMem,
    /// Ring doesn't exist or has been destroyed.
    Closed,
    /// Cap-table slot table is full — the ring was rolled back.
    Full,
    /// Underlying `io_ring_submit` returned a negative status; see
    /// [`IO_ERR_INVALID_PARAM`] / [`IO_ERR_NO_OPS`].
    SubmitError(i32),
    /// The submit executed nothing: an entry was pending and the completion
    /// queue had no room for its completion. Drain the CQ and submit again.
    CqFull,
    /// The page's reserved tail ([`azos_abi::io_ring::RingTail`]) is set: the
    /// submit consumed nothing.
    ReservedTail,
}

impl From<crate::cap::CapError> for IoRingCapError {
    fn from(e: crate::cap::CapError) -> Self {
        Self::Cap(e)
    }
}

/// Typed `io_ring_create`: allocates a ring and mints a `Cap<IoRing>`
/// into `tid`'s cap-table. Returns the cap and the physical address
/// of the ring page. On cap-table exhaustion the ring is rolled back.
pub fn io_ring_create_cap(
    tid: u32,
) -> Result<(crate::cap::Cap<crate::cap::targets::IoRing>, u64), IoRingCapError> {
    io_ring_create_cap_ref(tid).map(|(cap, _, phys)| (cap, phys))
}

/// [`io_ring_create_cap`], also answering the packed reference the capability
/// stores, which [`io_ring_record_user_va`] and
/// [`io_ring_destroy_mapped_ref`] take.
pub fn io_ring_create_cap_ref(
    tid: u32,
) -> Result<(crate::cap::Cap<crate::cap::targets::IoRing>, u32, u64), IoRingCapError> {
    let (r, phys_addr) = create_core(tid as usize).ok_or(IoRingCapError::NoMem)?;
    // The capability stores the packed `(index, generation)`. `RW_DELEGATE`
    // the creator may copy and gift its own
    // ring.
    match objref::grant_packed::<crate::cap::targets::IoRing>(tid, crate::cap::CapPerms::RW_DELEGATE, r) {
        Some(cap) => Ok((cap, r, phys_addr as u64)),
        None => {
            // Roll back the ring so cap-table exhaustion is not a leak. The
            // ring was created microseconds ago and has never been
            // submitted, so the `in_flight` refusal cannot fire here.
            let _ = io_ring_destroy_ref(r);
            Err(IoRingCapError::Full)
        }
    }
}

// **There is no typed submit that takes a `&CapTable`.** `io_ring_submit_cap`
// resolved the capability and ran the pass with the caller's table borrowed,
// which means inside `cap_store::with_table`; with an op table registered,
// each entry's capability check (`ring_dev_ok`) takes that same table's lock,
// so the pass deadlocked on its first entry. `SYS_RING_ENTER` resolves
// the reference in a hold of its own — WRITE, without the containment step,
// which is applied per write entry in `dispatch_sqe` —
// and calls [`io_ring_submit_ref`] after the hold.

/// Typed `io_ring_destroy`: validates the cap (requires `WRITE`), frees the
/// ring + its backing page, **and revokes the cap**.
///
/// **WHY the revoke is here (W3-F5):** ring ids are allocated first-free-slot
/// and destroying a ring does not touch the cap-table slot's generation —
/// the only thing `CapTable::get` validates. A cap left live after its ring
/// is gone therefore keeps resolving to the same id, and the next
/// `io_ring_create` hands that id to whoever asks next: task A destroys ring
/// 0, task B creates and receives ring 0, and A's stale cap now submits into
/// B's ring. The previous doc told callers to revoke separately; no caller
/// did.
///
/// Returns `Closed` if the ring could not be destroyed because a submit pass
/// is in flight — the cap is left intact so the caller can retry.
///
/// **Not contained.** Destroying is a release, so it resolves through
/// `CapTable::get_uncontained`: it still needs `WRITE`, and it stays live
/// while degraded-mode containment is armed, the way closing a socket does.
/// Submitting — which executes the ring's queued writes —
/// stays contained. There is no untyped destroy.
pub fn io_ring_destroy_cap(
    table: &crate::cap::CapTable,
    cap: crate::cap::Cap<crate::cap::targets::IoRing>,
) -> Result<(), IoRingCapError> {
    let r = table.get_uncontained(cap, crate::cap::CapPerms::WRITE)?;
    io_ring_destroy_ref(r)?;
    table.delete(cap);
    Ok(())
}

/// Wipe the ring table **without** returning pages to the allocator. Host-test
/// hygiene only — the suite shares one static `IO_RINGS`, and going through
/// `free_page` here would corrupt the free-counting the orphan test relies on
/// (the test allocator is reset separately). Never built into the kernel: a
/// reachable "destroy every ring on the board" entry point is precisely what
/// a ring's capability exists to prevent.
#[cfg(test)]
pub fn __io_ring_reset_for_tests() {
    let mut rings = IO_RINGS.lock_irqsave();
    for i in 0..MAX_IO_RINGS {
        rings[i] = IoRingState::empty();
        rings.next_gen[i] = 1;
        // SAFETY: the table lock is held and every slot was just emptied.
        unsafe {
            *parked_of(i) = ParkedSet::EMPTY;
            *regbufs_of(i) = RegBufSet::EMPTY;
        }
    }
}

/// How many entries slot `i` holds parked (host tests).
#[cfg(test)]
pub fn __io_ring_parked_for_tests(i: usize) -> u32 {
    let _rings = IO_RINGS.lock_irqsave();
    // SAFETY: host tests read this between passes, never during one.
    unsafe { parked_of(i).n }
}

/// Fast-forward slot `i`'s own generation source, so a host test reaches its
/// wrap without `LAYOUT.gen_max()` create/destroy cycles at that index.
#[cfg(test)]
pub fn __io_ring_set_next_gen_for_tests(i: usize, next_gen: u32) {
    IO_RINGS.lock_irqsave().next_gen[i] = next_gen;
}

/// The generation stamped in slot `ring_id` (host tests).
#[cfg(test)]
pub fn __io_ring_generation_for_tests(ring_id: u32) -> u32 {
    IO_RINGS.lock_irqsave()[ring_id as usize].generation
}

/// Unregister the op table, as the kernel runs. Host tests only: every test
/// that submits registers `TEST_OPS` itself, under the crate-wide serial lock.
#[cfg(test)]
pub fn __io_ring_unregister_ops_for_tests() {
    // SAFETY: host tests only, under the crate-wide serial lock; no pass is running.
    unsafe { OPS = None; }
}

/// Unregister the SQ poller hooks and forget every permit (host tests).
#[cfg(test)]
pub fn __io_ring_sqpoll_reset_for_tests() {
    // SAFETY: host tests only, under the crate-wide serial lock; no pass is running.
    unsafe { SQPOLL = None; }
    *SQPOLL_PERMITS.lock_irqsave() = [(0, 0); MAX_SQPOLL_PERMITS];
}

/// `(poller_tid, sqpoll_idle_ms)` of a slot (host tests).
#[cfg(test)]
pub fn __io_ring_poller_for_tests(ring_id: u32) -> (u32, u32) {
    let rings = IO_RINGS.lock_irqsave();
    (rings[ring_id as usize].poller_tid, rings[ring_id as usize].sqpoll_idle_ms)
}

/// `(active, in_flight, orphaned, phys_addr)` for a slot (host tests).
#[cfg(test)]
pub fn __io_ring_slot_for_tests(ring_id: u32) -> (bool, bool, bool, usize) {
    if ring_id as usize >= MAX_IO_RINGS { return (false, false, false, 0); }
    let rings = IO_RINGS.lock_irqsave();
    let s = &rings[ring_id as usize];
    (s.active, s.in_flight, s.orphaned, s.phys_addr)
}

#[cfg(test)]
#[path = "io_ring/tests.rs"]
mod tests;
