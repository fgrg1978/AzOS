// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each entry is gated, in order, by the submitter's seccomp profile, the owner's pledge bit, the capability, and containment on a write.
//! A refused entry completes with [`CQE_F_REFUSED`]. No entry runs unless the CQ has room for its completion. The default queues share one 4 KiB page; sized rings extend it by a contiguous run.

use crate::cap::ty;
use azos_abi::io_ring::{CQE_F_MORE, TIMER_CLOCK_MASK, TIMER_F_CANCEL_ON_STEP};
use azos_abi::time::ClockId;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use azos_sync::SpinLock;

use crate::cap::objref;
use crate::cap::{CapError, CapPerms, CapType};
use crate::port_link::{LinkSet, PortLink};

#[path = "io_ring/ops.rs"]
mod ops;
#[path = "io_ring/state.rs"]
mod state;
#[path = "io_ring/claim.rs"]
mod claim;
#[path = "io_ring/parked.rs"]
mod parked;
#[path = "io_ring/view.rs"]
mod view;
#[path = "io_ring/window.rs"]
mod window;
#[path = "io_ring/regbuf.rs"]
mod regbuf;
#[path = "io_ring/worker.rs"]
mod worker;
#[path = "io_ring/admit.rs"]
mod admit;
#[path = "io_ring/restrict.rs"]
mod restrict;
#[path = "io_ring/left.rs"]
mod left;
pub(crate) use left::{let_go, shed, unread};
#[path = "io_ring/rt_writer.rs"]
mod rt_writer;
pub use rt_writer::realtime_left;
#[path = "io_ring/dispatch.rs"]
mod dispatch;
#[path = "io_ring/pass.rs"]
mod pass;
#[path = "io_ring/sqpoll.rs"]
mod sqpoll;
#[path = "io_ring/cap.rs"]
mod cap;

pub use ops::*;
pub use state::*;
use claim::*;
pub use parked::*;
pub use view::*;
pub use window::*;
use regbuf::*;
pub use worker::*;
pub use admit::*;
pub use restrict::*;
use dispatch::*;
pub use pass::*;
pub use sqpoll::*;
pub use cap::*;

/// How a `Cap<IoRing>` packs `(index, generation)`: 8 + 24 bits
/// (`objref::IO_RING`).
const LAYOUT: objref::Layout = objref::IO_RING;

/// Entries in each queue of a ring set up without asking for a size.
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
/// [`ParkedOn::Clocked`]'s spec bit for cancel on a step.
const TIMER_CANCEL_BIT: u16 = 1 << 8;
/// Bytes of an [`OP_CALL`] message window.
pub const CALL_WINDOW: usize = azos_abi::io_ring::CALL_WINDOW;
/// A completion at a deadline (`SYS_SLEEP_UNTIL`'s twin): `param0 | param1 <<
/// 32` is the deadline in nanoseconds on the time counter. Completes with `1`
/// in the pass that sees it when the deadline had already passed, otherwise
/// the entry is PARKED and completes with `0` in the first pass at or after
/// the deadline. Without an SQ poller a pass is a submit, so a parked timer
/// completes on the owner's next `SYS_RING_ENTER` after its deadline
/// (a submit with an empty SQ only reaps). `param2` and `param3` name a clock,
/// a cancel on a step of the wall clock and an interval; see
/// `azos_abi::io_ring::OP_TIMER`.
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
/// `addr`, `reg` and `param3` (low to high) the 64-bit first sector, relative
/// to the partition. Needs `READ`, and `ImageProfile::ifaces` listing `block`.
/// With [`SQE_F_FIXED`] the window is in the registered buffer of slot `reg`
/// and the first sector is `addr` and `param3` (48 bits).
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
/// Withdraw the parked entries tagged by `param0` (low) and `param1` (high):
/// see `azos_abi::io_ring::OP_CANCEL`.
pub const OP_CANCEL: u16 = 24;
/// Reap a child when it ends: `param0` its `Cap<Domain>` (`READ`). Parks until then, and the io_ring worker posts it
/// ([`io_ring_child_ended`]); see `azos_abi::io_ring::OP_DOMAIN_WAIT`.
pub const OP_DOMAIN_WAIT: u16 = 25;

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
/// [`OP_FILE_WRITE`], [`OP_BLOCK_READ`], [`OP_BLOCK_WRITE`]); any other opcode
/// refuses it with `Invalid` ([`IO_ERR_INVALID_PARAM`]).
pub const SQE_F_FIXED: u16 = 1 << 1;

/// [`SqEntry::flags`] bit: `param0` is an index in the ring's list of handles ([`io_ring_restrict_ref`]), not a handle.
pub const SQE_F_SLOT: u16 = 1 << 2;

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
/// With `IORING_ASYNC` a block entry has one slot more, its own.
pub const RING_MAX_PARKED: usize = azos_limits::IORING_MAX_PARKED;
/// One ring parks no more than its own CQ holds: each parked entry keeps a slot of it (`run_pass`).
const _: () = assert!(RING_MAX_PARKED >= 1);

/// Registered buffers one ring holds (Kconfig `IORING_MAX_REGBUFS`, default 4).
/// A slot is named by an SQE's `reg`.
pub const RING_MAX_REGBUFS: usize = if azos_limits::IORING_REGBUFS { azos_limits::IORING_MAX_REGBUFS } else { 1 };
const _: () = assert!(RING_MAX_REGBUFS >= 1 && RING_MAX_REGBUFS <= u16::MAX as usize);
/// A parked block window is `(offset, length)` in two `u16`s.
const _: () = assert!(RING_DATA_BUF_SIZE <= u16::MAX as usize);

// ---------------------------------------------------------------------------
// Shared structures (mapped in both kernel and userspace)
// ---------------------------------------------------------------------------

/// The entries and the page, `#[repr(C)]` in the io_ring ABI surface: one
/// definition for the kernel and ring 3.
pub use azos_abi::io_ring::{CqEntry, Geometry, IoRing, SqEntry};

/// [`CqEntry::flags`] bit: the kernel refused the entry, and `result` is a
/// negative errno (`azos_abi::error::Status`). Clear when the operation ran:
/// `result` is then the operation's own answer, negative driver codes included,
/// so a refusal can never be mistaken for one.
///
/// The refusals, in the order they are checked: `Refused` for an opcode the ring gave up; `Unsupported` for an opcode this
/// kernel does not execute (and an [`OP_CALL`] on a task-hosted endpoint);
/// `Refused` for the submitter's seccomp profile; `Denied` for its Domain's
/// pledge mask; `Refused` for a capability named outside the ring's list; `Invalid` for an argument rejected before the capability check
/// reads it; `CapPerms` for a capability the ring's owner does not hold (or
/// an op its mask omits); `Contained` for a write refused by containment; and the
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

/// [`CqEntry::flags`] bit: the entry's slot of `cq_handles` holds the handle word an
/// [`OP_NET_ACCEPT`] minted into the owner's table.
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
    assert!(OP_CANCEL == azos_abi::io_ring::OP_CANCEL);
    assert!(OP_DOMAIN_WAIT == azos_abi::io_ring::OP_DOMAIN_WAIT);
    assert!(SQE_F_SLOT == azos_abi::io_ring::SQE_F_SLOT);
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
/// An entry outside what its ring was restricted to ([`io_ring_restrict_ref`]): `Refused`, with [`CQE_F_REFUSED`].
pub const IO_ERR_RESTRICTED: i32 = azos_abi::error::Status::Refused.to_syscall_ret() as i32;
/// An entry the owner's Domain pledge mask refuses: what the trap answers for
/// the typed call the entry stands for.
pub const IO_ERR_PLEDGE: i32 = azos_abi::error::Status::Denied.to_syscall_ret() as i32;
/// A write refused by containment: the typed calls' `Contained` code.
pub const IO_ERR_CONTAINED: i32 = azos_abi::error::Status::Contained.to_syscall_ret() as i32;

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

/// Permission denied for a ring op whose owner lacks the capability:
/// `CapPerms`, what a typed call answers for a capability without the
/// permission it needs.
///
/// A completion carrying it also carries [`CQE_F_REFUSED`]. The flag, not the
/// value, is what tells a refusal from a driver's own negative return: this
/// was `-4`, which a reader could not tell apart from a driver that returned
/// `-4`.
pub const IO_ERR_PERM: i32 = azos_abi::error::Status::CapPerms.to_syscall_ret() as i32;

/// A use of a registered buffer the kernel may no longer make (the owner no
/// longer maps the object, or a clone shares a frame a write would reach):
/// `Busy`.
pub const IO_ERR_BUF_GONE: i32 = azos_abi::error::Status::Busy.to_syscall_ret() as i32;

/// The deadline of the pass had passed when the entry was reached: `Deadline`, with
/// [`CQE_F_REFUSED`]. Nothing was started.
pub const IO_ERR_DEADLINE: i32 = azos_abi::error::Status::Deadline.to_syscall_ret() as i32;

/// `Refused`: the owner's topology row does not permit an SQ poller.
pub const IO_ERR_SQPOLL_DENIED: i32 = azos_abi::error::Status::Refused.to_syscall_ret() as i32;
/// `NoMemory`: no poller task could be created.
pub const IO_ERR_SQPOLL_NO_TASK: i32 = azos_abi::error::Status::NoMemory.to_syscall_ret() as i32;

#[cfg(test)]
#[path = "io_ring/tests.rs"]
mod tests;
