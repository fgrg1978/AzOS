// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_INVOKE`: one call for every operation on an object a task holds a
//! handle to (D6).
//!
//! ```text
//!   SYS_INVOKE(handle, op, w0, w1, w2, w3)
//!     a0 = the handle (a CapHandle, or a self handle below)
//!     a1 = the op word: bits 0..16 the op, bit 16 INVOKE_REGS
//!     a2..a5 = four words        (INVOKE_REGS: the register form)
//!     a2 = a MsgDesc             (without it: the descriptor form)
//!   result a0: >= 0 the op's value, < 0 an Status
//!   replies    a1..a4          (register form) / MsgDesc.words (descriptor form)
//! ```
//!
//! The op is read in the namespace of the handle's **type** (kind and class):
//! op 1 of a console is not op 1 of a tracer. A handle is the only address:
//! there is no path, no task id and no integer descriptor in the call. The
//! kernel resolves the handle in the caller's own table, checks the right the
//! op needs, then runs the op; an op the handle's kind does not have in this
//! kernel is `Unsupported` (a newer minor's op, or none), an op word of
//! another kind `Invalid`, a handle of a type that has no ops `CapKind`.
//!
//! **Self handle.** A task acts on its own domain without holding a slot for
//! it: [`DOMAIN_SELF`] names the calling domain, always valid, never stored,
//! never transferable (its generation is 0, which no slot has).
//!
//! **Register form.** The op's words travel in `a2..a5` and its replies come
//! back in `a1..a4`; the kernel touches no user memory for the call itself.
//! This is the form of every op whose words are scalars (a handle, a length, a
//! deadline); a pointer is a scalar. **Descriptor form.** `a2` points at a
//! [`MsgDesc`](crate::ipc_msg::MsgDesc): the words are `words[..n_words]`
//! (up to [`MSG_WORDS_MAX`](crate::ipc_msg::MSG_WORDS_MAX)), the replies are
//! written back into `words` and `n_words`. An op that needs more than four
//! words is descriptor-only.

use crate::cap::{CapHandle, CapKind, CapType, HandleWord};

/// The op word's op field.
pub const INVOKE_OP_MASK: u64 = 0xFFFF;
/// Op-word flag: the register form (words in `a2..a5`, replies in `a1..a4`).
pub const INVOKE_REGS: u64 = 1 << 16;
/// Every flag the call knows; any other bit of the op word is `Invalid`.
pub const INVOKE_FLAGS_KNOWN: u64 = INVOKE_REGS;
/// Words of the register form.
pub const INVOKE_REG_WORDS: usize = 4;

// ── The op number ───────────────────────────────────────────────────────────
//
// An op is a 16-bit number that names what it acts on and what it may change:
//
//   bits 12..16  the kind of the handle it is invoked on (`CapKind`)
//   bits  8..12  its class, the unit an image profile grants
//   bits  0..8   its index within the class
//
// So an op read out of a source file says which kind it belongs to (the call
// refuses a handle of another kind) and which class a profile must list for it,
// with no table to keep in step: `azos_caps::seccomp` grants classes, and
// `tests/host/seccomp-tests` derives the classes a program's wrappers need from
// the op names they use.

/// Class: observes (`stat`, `readdir`, an info query, a tracer read).
pub const CLASS_READ: u8 = 0;
/// Class: moves data or changes what the object holds (a console write, a file
/// write, a socket send).
pub const CLASS_WRITE: u8 = 1;
/// Class: blocks for an event (a console wait, a child's exit), or asks a port
/// to report one. This class is the authority to wait: there is no `CapPerms`
/// bit for it. The op needs `READ`, and a capability whose `OP_MASK` leaves the
/// class out can be read but not waited on.
pub const CLASS_WAIT: u8 = 2;
/// Class: makes or ends an object, or steers its life (`create_port`, `map`).
pub const CLASS_CTL: u8 = 3;
/// Class: acts on others or on the system (`subreaper`, a filter, a mask).
pub const CLASS_ADMIN: u8 = 4;
/// Class (`Node`): opens a file beneath a directory the caller holds, making
/// it when asked (`openat`), or makes a directory there (`mkdirat`); there is no
/// open by absolute path. A new entry needs the directory's `CREATE`. No op of
/// the class removes or renames an entry.
pub const CLASS_FS_OPEN: u8 = 5;
/// Class (`Node`): removes, renames or changes an entry that is there, beneath
/// a directory the caller holds (`unlinkat`, `renameat`, `truncateat`); needs the
/// directory's right for the change (`cap::DirRights`).
pub const CLASS_FS_MUTATE: u8 = 6;
/// Class (`Domain`): loads code (verify a signed module, map it executable).
pub const CLASS_MODULE: u8 = 7;
/// Class: the network (`socket`, `connect`, `send`, `recv`, multicast).
pub const CLASS_NET: u8 = 8;
/// Class (`Domain`): serves a device from ring 3 (an interrupt line, a driver
/// slot).
pub const CLASS_DRIVER: u8 = 9;
/// Classes a kind's mask can hold (the nibble of an op).
pub const CLASSES: u8 = 16;
/// First class whose assignment is scoped to a kind (10..=15); 0..=9 mean
/// the same on every kind. Classes 10..=15 require an explicit `OP_MASK`.
pub const CLASS_PER_KIND: u8 = 10;
/// Escape to a wider op space on a kind that defines it.
pub const CLASS_ESCAPE: u8 = 15;

/// Is `class` scoped to a kind, including its escape class?
#[inline]
pub const fn is_per_kind_class(class: u8) -> bool {
    class >= CLASS_PER_KIND
}
/// Kinds an op can name (`CapKind` raw values below this).
pub const OP_KINDS: usize = 16;

/// The op of `kind`, `class` and index `n`.
pub const fn op(kind: CapKind, class: u8, n: u8) -> u16 {
    assert!(class < CLASSES);
    ((kind as u16) << 12) | ((class as u16) << 8) | n as u16
}

/// The raw `CapKind` an op belongs to.
#[inline]
pub const fn op_kind(op: u16) -> u8 {
    (op >> 12) as u8
}

/// The class of an op.
#[inline]
pub const fn op_class(op: u16) -> u8 {
    ((op >> 8) & 0xF) as u8
}

/// The op of an op word.
#[inline]
pub const fn op_of(word: u64) -> u16 {
    (word & INVOKE_OP_MASK) as u16
}

/// The calling domain: `invoke` on it acts on the caller's own domain (its
/// ports, endpoints, service names, filter, children). Kind `Domain`,
/// class 1, generation 0.
pub const DOMAIN_SELF: CapHandle =
    CapHandle::pack_checked(CapType::new(CapKind::Domain, 1), 0, 0).expect("handle fields fit");

/// Is `h` the self handle of the calling domain?
#[inline]
pub const fn is_domain_self(h: HandleWord) -> bool {
    h == DOMAIN_SELF.to_word()
}

// ── Log: the console (class CONSOLE) and the tracer (class TRACE) ───────────

/// Put `w1` bytes at the user address `w0` on the console; `WRITE`. Returns
/// the bytes taken: the count clamped to [`LOG_CONSOLE_WRITE_MAX`], not what
/// the UART emitted after LF-to-CRLF.
pub const LOG_CONSOLE_WRITE: u16 = op(CapKind::Log, CLASS_WRITE, 1);
/// The most bytes one console write takes.
pub const LOG_CONSOLE_WRITE_MAX: u64 = 4096;
/// Wait for console input or a child's exit notice; `READ`. Words: `w0` the
/// buffer, `w1` its length, `w2` the timeout in ns
/// ([`LOG_CONSOLE_WAIT_FOREVER`]), `w3` must be 0. Returns the bytes read (0 on
/// timeout, or when the input event ring has events for the terminal server,
/// the one reader that announces it sleeps there too), `Interrupted` for a stop request or an exit notice, `Busy` when
/// another task reads the console.
pub const LOG_CONSOLE_WAIT: u16 = op(CapKind::Log, CLASS_WAIT, 2);
/// The console wait's timeout meaning no deadline.
pub const LOG_CONSOLE_WAIT_FOREVER: u64 = crate::ushell::CONSOLE_WAIT_FOREVER;

/// The classes compiled into the tracer, as a mask (`1 << TRACE_CLASS_*`).
/// Needs `READ`. `Unsupported` when the tracer is compiled out (Kconfig `KTRACE`).
pub const LOG_TRACE_INFO: u16 = op(CapKind::Log, CLASS_READ, 3);
/// The runtime class mask now. Needs `READ`.
pub const LOG_TRACE_GET_MASK: u16 = op(CapKind::Log, CLASS_READ, 4);
/// Bytes of the trace region (what [`LOG_TRACE_MAP`] maps). Needs `READ`.
pub const LOG_TRACE_REGION_BYTES: u16 = op(CapKind::Log, CLASS_READ, 5);
/// Map the trace region (every CPU's ring) into the caller, read-write (the
/// reader stores its tails), and return its base address. Needs `READ` and
/// `WRITE`. `Busy` when the caller already maps it.
pub const LOG_TRACE_MAP: u16 = op(CapKind::Log, CLASS_CTL, 6);
/// Set the runtime class mask to `w0` (bits of classes not compiled in are
/// ignored) and return the previous one. Needs `WRITE`. `0` stops recording.
pub const LOG_TRACE_SET_MASK: u16 = op(CapKind::Log, CLASS_ADMIN, 7);

// ── Domain: the caller's own (`DOMAIN_SELF`) ────────────────────────────────

/// Make an event port in the caller's table; returns its handle. `w0` its
/// mobility class, `w1` its flags (`PORT_CREATE_F_*`), `w2` and `w3` 0; anything
/// else is `Invalid`.
pub const DOMAIN_CREATE_PORT: u16 = op(CapKind::Domain, CLASS_CTL, 4);
/// Make an endpoint in the caller's table (the caller serves it); returns its
/// handle. May sleep, a real-time caller too: when every free slot of the pool is
/// in its grace period, until one is back or for about `RCU_STALL_TIMEOUT_MS`,
/// then `TableFull`. Create endpoints before real-time work starts.
pub const DOMAIN_CREATE_ENDPOINT: u16 = op(CapKind::Domain, CLASS_CTL, 5);
/// The caller's child-subreaper mark: `w0` is `ADOPT_ORPHANS_GET`, `ADOPT_ORPHANS_SET`
/// or `ADOPT_ORPHANS_CLEAR`. Returns the mark. Of the foreign family: `Unsupported` to a thread that
/// registered no foreign entry, since a native program waits for what it started by its handle and adopts nothing.
pub const DOMAIN_ADOPT_ORPHANS: u16 = op(CapKind::Domain, CLASS_ADMIN, 7);
/// Confine the caller to a role profile, one way: `w0` the profile id
/// ([`PROFILE_UNRESTRICTED`], [`PROFILE_MINIMAL`]). 0, or a negative code (already
/// confined, unknown profile).
pub const DOMAIN_SET_FILTER: u16 = op(CapKind::Domain, CLASS_ADMIN, 8);
/// [`DOMAIN_SET_FILTER`] profile: no filter.
pub const PROFILE_UNRESTRICTED: u64 = 0;
/// [`DOMAIN_SET_FILTER`] profile: the calls every program makes, and the console. 1 was another profile and stays unused.
pub const PROFILE_MINIMAL: u64 = 2;

/// Narrow what the caller's Domain may ask of the kernel, one way: `w0` the
/// mask the Domain keeps (the `PLEDGE_*` bits below). The Domain's mask can
/// only lose bits: a request that holds a bit the Domain no longer has is
/// refused, so nothing a program narrows is ever widened again, by it or by a
/// thread of it. Every Domain a member of this one creates (spawn, fork)
/// starts with the mask its creator has when it is created; `exec` keeps it. A
/// call outside the mask is not run: the prologue of the trap layer answers
/// `Denied` and leaves a `pledge` decision record (see
/// `azos_sched::domain::enter`). Returns the mask now in force, `Invalid` for a
/// bit that names nothing, `Denied` for a request that would widen. `exit` and
/// `thread_exit` are in every mask ([`PLEDGE_ALWAYS`]).
pub const DOMAIN_PLEDGE: u16 = op(CapKind::Domain, CLASS_ADMIN, 9);

// ── The pledge mask ─────────────────────────────────────────────────────────
//
// A mask has one bit per thing the prologue judges a call by:
//
//   bits 0..=CASES   the foundational case of a native call
//                    (`syscall_nr::syscall_case`; bit 0: a number with no
//                    case, and every call of a Linux task)
//   bits 8..24       the op class of a `SYS_INVOKE` (`CLASS_*`): invoke is one
//                    syscall of case authority, but its ops are the data path
//                    of a socket or a file as much as they are authority, and
//                    the class is the unit this ABI already grants by
//   bit 24           [`PLEDGE_ALWAYS`]
//
// `SYS_INVOKE` is judged by its op's class bit alone (its case bit says
// nothing of the op); every other call by its case bit.

/// Bit of a mask for the calls of foundational case `c` (0: no case).
pub const fn pledge_case(c: u8) -> u32 {
    1 << c
}

/// Bit of a mask for the ops of class `c` on `SYS_INVOKE`, shared by every kind.
pub const fn pledge_class(c: u8) -> u32 {
    1 << (PLEDGE_CLASS_SHIFT + c as u32)
}

const PLEDGE_CLASS_SHIFT: u32 = 8;

/// The bit that no mask loses: `exit` and `thread_exit`, which a Domain must
/// always be able to end itself with.
pub const PLEDGE_ALWAYS: u32 = 1 << 24;

/// Every case, every class and [`PLEDGE_ALWAYS`]: the mask of a Domain nobody
/// narrowed.
pub const PLEDGE_ALL: u32 =
    ((1u32 << (crate::syscall_nr::CASES + 1)) - 1) | (((1u32 << CLASSES) - 1) << PLEDGE_CLASS_SHIFT) | PLEDGE_ALWAYS;

/// The bit number of the mask that judges one call: `num` the syscall number,
/// `opw` its second argument (the op word of `SYS_INVOKE`), `foreign` whether the
/// task runs a foreign personality, whose numbers are not the native table's.
#[inline(always)]
pub const fn pledge_bit(num: u64, opw: u64, foreign: bool) -> u8 {
    use crate::syscall_nr::{syscall_case, SYS_EXIT, SYS_INVOKE, SYS_THREAD_EXIT};
    if foreign {
        0
    } else if num == SYS_EXIT || num == SYS_THREAD_EXIT {
        PLEDGE_ALWAYS.trailing_zeros() as u8
    } else if num == SYS_INVOKE {
        PLEDGE_CLASS_SHIFT as u8 + op_class(op_of(opw))
    } else {
        syscall_case(num)
    }
}

// ── Port: an event port (`ty::PORT`) ────────────────────────────────────────

/// Dequeue one event without blocking: `w0` a user buffer of `PORT_WAIT_EVENT_BYTES`
/// (`PortEvent`, key `u64`, source type, code, source id). Needs `READ`.
/// Returns the bytes written, or `Again` when the queue is empty. The blocking form is
/// `SYS_PORT_WAIT`.
pub const PORT_POLL: u16 = op(CapKind::Port, CLASS_READ, 1);
/// Bind an event source to the port (a `PORT_SRC_*`, or-ed with
/// `PORT_BIND_F_REMOVE` to remove): `w0` the source type, `w1` the source's
/// capability (a timer: its deadline), `w2` the event key, `w3` the word's
/// byte offset for a doorbell (`PORT_SRC_DOORBELL`), the CPU for an
/// interrupt line (`PORT_SRC_IRQ`), 0 for every other source. Needs `WRITE`.
/// A remove names the binding by its key (`w2`), an interrupt line by its
/// handle (`w1`); any other word but `w0` is 0, or the remove is `Invalid`.
///
/// **An interrupt line** (`PORT_SRC_IRQ`, `w1` a `ty::IRQ` handle with
/// `READ`): the line is routed to the CPU `w3` names ([`DEVICE_IRQ_CPU_ANY`]:
/// the CPU of the caller's reservation, else the caller's pin, else the CPU
/// it binds from), and each interrupt masks the line and queues one
/// `PORT_EVENT_IRQ` event (`source_id` the line) on the port, waking its
/// waiter; [`DEVICE_IRQ_ACK`] unmasks it. With Kconfig `IRQ_THREADED` the
/// caller is the line's handler and must run on a hard reservation: the line
/// goes to the reservation's CPU, and a handler that runs out of budget has
/// its lines masked until it is replenished (a decision record,
/// `Rule::IrqBudget`). The primary result is a full syscall word holding
/// the new wired binding's IRQ handle. Only this binding and its delegates
/// may ACK. A bind or remove takes the original line seed. Errors include
/// `CapStale` / `CapKind` / `CapPerms` (the line or the port),
/// `Busy` (another task binds the line, or its earlier capabilities are being revoked), `Refused` (`IRQ_THREADED` and no
/// hard reservation), `Invalid` (a CPU the reservation does not run on, or
/// one that is not online), `TableFull` (the binding table is full),
/// `NoDevice` (the interrupt controller cannot deliver the line, or the line has no descriptor; nothing stays
/// bound). With
/// `PORT_BIND_F_REMOVE` the caller's binding of the line is removed (0, or
/// `NotFound` when it binds none).
///
/// The 0 is reserved: a later kernel answers a handle of the binding, which
/// [`DEVICE_IRQ_ACK`] then takes and the line's handle no longer. A program
/// acknowledges through the answer when it is not 0, through the line's handle
/// when it is, and removes with the line's in both.
///
/// **A PCI function's message** (`PORT_SRC_MSI`, `w1` the function's `ty::MMIO`
/// handle with `WRITE`): `w3` is the MSI-X vector in the high half and the CPU
/// in the low one (all ones: the kernel chooses). The kernel writes the message
/// in the function's table and tells ring 3 none of it. The result is the
/// binding's handle ([`DEVICE_IRQ_ACK`]), as for a line; a message has no mask,
/// so one the driver has not acknowledged does not hold back the next. A reset
/// of the function by the kernel ends the binding (`PORT_EVENT_SOURCE_GONE`,
/// code `Revoked`), and so does a function that left the bus (`NoDevice`).
/// `Unsupported` where the platform does not hold a function to the messages
/// the kernel routed for it, `NoDevice` when the caller's process has not
/// mapped the function's registers or the platform has no vector left,
/// `Invalid` for a vector its table does not have, `Quota` for one past what
/// the function's topology row grants (`irq.vectors`, one vector without it),
/// `Busy` when another task binds it. A remove takes `w1` and the high half of `w3`.
///
/// No message is bound by an interrupt line's handle: `Unsupported` for the
/// resource bit topologies once named such a slot by, and nothing is bound.
pub const PORT_BIND: u16 = op(CapKind::Port, CLASS_CTL, 2);
/// Free the port and revoke the handle. Needs `WRITE`.
pub const PORT_DESTROY: u16 = op(CapKind::Port, CLASS_CTL, 3);

// ── MemObj: a memory object (`ty::SHM`) ─────────────────────────────────────

/// Take a reference on the region and read its geometry: `w0` a user buffer
/// of [`MEMOBJ_INFO_BYTES`] (`page_count u32`, `perms u8`, 3 bytes of padding). Needs
/// `READ`. Returns 8. `Quota` as `SYS_MO_MAP` answers it. The reference is given back, with the caller's others,
/// by the release of the handle.
pub const MEMOBJ_ACQUIRE: u16 = op(CapKind::MemObj, CLASS_CTL, 1);
/// Bytes of what [`MEMOBJ_ACQUIRE`] writes.
pub const MEMOBJ_INFO_BYTES: usize = 8;
/// The POSIX pipe's end counts (`azos_bytepipe`, a byte ring in a region): the
/// caller gives up the ends `w0` names ([`SHM_END_READ`] and/or
/// [`SHM_END_WRITE`]) it holds on this region. The kernel, not the program,
/// keeps who holds which end of a pipe region (a creation holds both, a spawn
/// move list and a fork hand them over, a process's death gives back what it
/// still holds), so the counts the peers read are true whatever kills a holder.
/// The last writer's end wakes the readers, the last reader's the writers.
/// Needs `READ`. 0, `Invalid` for a `w0` of no end or an end the caller does
/// not hold on this region (a region that is no pipe holds none).
pub const MEMOBJ_END_DROP: u16 = op(CapKind::MemObj, CLASS_CTL, 4);
/// Bring every page of the object that is out back into memory, after taking
/// the caller's reference on it as [`MEMOBJ_ACQUIRE`] does (given back the same
/// way). For a process that pins memory (a real-time thread, a `mem =
/// "locked"` Domain) that reference keeps every storm off the object from then
/// on, so its `SYS_MO_MAP` that follows finds nothing out. A setup-phase call: it
/// may wait on the compressed pool and on the swap device, and is made before a
/// real-time loop, never in it (a real-time process's map of an object with a
/// page out is refused, `Busy`, and this is its way out). Needs `READ` and
/// `MAP`, what the map it precedes needs. `Invalid`, with no reference taken and
/// nothing brought back, for a caller whose process does not pin memory (the
/// next storm would take the pages again, at the owner's charge). 0;
/// `NoMemory` or `Busy` when a page cannot come back (a `pin-restore` record of
/// site 5; the reference is given back). A kernel without the op answers
/// `Invalid`, as for every op it does not know.
pub const MEMOBJ_RESTORE: u16 = op(CapKind::MemObj, CLASS_CTL, 5);
/// Describe the region before choosing to use it: no reference is taken and nothing is charged. Reply words: `w0` its pages,
/// `w1` bit 0 set for a read-write region, `w2` the pages a map or a [`MEMOBJ_ACQUIRE`] adds to what the caller borrows
/// ([`MEMORY_BORROWED`]), 0 when it pays for the region already or holds it. Needs `READ`.
pub const MEMOBJ_DESCRIBE: u16 = op(CapKind::MemObj, CLASS_READ, 6);
/// [`MEMOBJ_END_DROP`]'s read end.
pub const SHM_END_READ: u64 = 1;
/// [`MEMOBJ_END_DROP`]'s write end.
pub const SHM_END_WRITE: u64 = 2;

// ── Domain: the system and the network, as the caller sees them ────────────
//
// No op of the domain takes a path: a name is resolved beneath a directory
// the caller holds (the `*at` ops of a `Node`, below).

/// Task facts into the buffer `w0` of `w1` bytes (at least `TASKINFO_BYTES`,
/// else `Invalid`). Returns the bytes written.
pub const DOMAIN_TASKINFO: u16 = op(CapKind::Domain, CLASS_READ, 17);
/// The interface's IPv4 address, as `u32::from_be_bytes`.
pub const DOMAIN_NET_GETIP: u16 = op(CapKind::Domain, CLASS_READ, 18);
/// Create a socket: `w0` its kind (`net::SocketKind`), `w1` a `net::SockAddr`
/// to bind it to or 0, `w2` that address's length (`net::SOCKADDR_LEN`, or 0);
/// returns a `ty::SOCKET` handle with `READ|WRITE|DUP|TRANSFER`. A malformed
/// kind or address is `Invalid`; a shared port or UDP over IPv6 `Unsupported`;
/// a raw socket `Denied`; `-1` when no socket could be made or the address
/// could not be taken.
pub const DOMAIN_SOCKET: u16 = op(CapKind::Domain, CLASS_NET, 28);

// ── Domain: the caller's own process, as the kernel serves it ───────────────

/// Nanoseconds since boot on the monotonic clock (`ClockId::MONO`), the vDSO clock's own scale, for a
/// caller that may not read the counter. `a0` is 0 and the value is the first reply word; on a
/// 32-bit ISA it is the first two, low half first ([`split_words`]).
pub const DOMAIN_UPTIME: u16 = op(CapKind::Domain, CLASS_READ, 30);

/// `v` as the two words a `bits`-bit machine carries it in, low first: `(v, 0)` on 64 bits.
pub const fn split_words(v: u64, bits: u32) -> (u64, u64) {
    if bits >= 64 {
        return (v, 0);
    }
    let (lo, hi) = (v & ((1 << bits) - 1), v >> bits);
    if cfg!(feature = "pair-high-first-canary") {
        (hi, lo)
    } else {
        (lo, hi)
    }
}

/// The value back from the two words of a `bits`-bit machine.
pub const fn join_words(lo: u64, hi: u64, bits: u32) -> u64 {
    if bits >= 64 {
        lo
    } else {
        (hi << bits) | lo
    }
}
/// Reap a finished child of the process. On a child's `Cap<Domain>`
/// (`ty::DOMAIN`, `READ`): that child, and only it, also after its Domain has
/// ended. On [`DOMAIN_SELF`]: whichever child ended first, an adopted orphan
/// included. `w0` how long to wait in nanoseconds (0: do not block;
/// [`WAIT_FOREVER`]: no limit); `w1` 0 or, on a child's handle,
/// [`WAIT_SUBTREE`]; `w2..w3` 0, else `Invalid`. Returns the
/// child's task id (a name that opens nothing) with its
/// exit note in the first reply word (`exit_note::ExitNote`'s word);
/// `TimedOut` when it (or every child) has not finished in time (with `w0` 0:
/// has not finished); `NotChild` when the handle's Domain holds no child of
/// the caller or it was reaped (and, waiting for any, when no child is left);
/// `Interrupted` when the waiter is asked to stop; a refused handle's
/// capability error. A waiting caller sleeps until a child's exit wakes it.
pub const DOMAIN_WAIT: u16 = op(CapKind::Domain, CLASS_WAIT, 31);
/// [`DOMAIN_WAIT`]'s `w0` and [`crate::syscall_nr::SYS_FUTEX_WAIT`]'s `a2`: wait with no time limit.
pub const WAIT_FOREVER: u64 = u64::MAX;
/// [`DOMAIN_WAIT`]'s `w1` on a child's handle: wait until the child and every Domain ever started beneath it have ended, those that
/// outlived the one that started them too, then reap the child. Until then its exit note stays, so a wait that times out takes nothing.
/// `TooDeep`, and nothing taken, when a Domain lives that has more ended ones above it than the kernel remembers, and the child may be
/// one of them: a wait without this flag still reaps it. `CapStale` when the handle goes while the caller waits.
pub const WAIT_SUBTREE: u64 = 1;
/// Map the caller's per-task vDSO page read-only and return its address.
pub const DOMAIN_VDSO_MAP: u16 = op(CapKind::Domain, CLASS_CTL, 33);
/// Verify a signed module: `w0` the buffer, `w1` its length, `w2` the name,
/// `w3` the name's length. Returns an opaque token for [`DOMAIN_MODULE_MAP_X`],
/// good once, for any thread of the process that asked: it is bound to that
/// Domain and address space. A process has one at a time, and a second verify
/// replaces an unused token. `Busy` when as many other hosts as Kconfig
/// `MODULE_TOKENS` hold one. Both ops serve [`DOMAIN_SELF`] only.
pub const DOMAIN_MODULE_VERIFY: u16 = op(CapKind::Domain, CLASS_MODULE, 34);
/// Map the verified module `w0` executable at `w1` for `w2` bytes.
pub const DOMAIN_MODULE_MAP_X: u16 = op(CapKind::Domain, CLASS_MODULE, 35);
/// The entry of the native module made executable at `w0` returned success:
/// its name's rollback floor rises to its epoch. 0 when kept; 1 when the
/// store could not keep it and the posture lets the module run; `Refused`
/// when it could not and the posture stops the module (the host unloads it);
/// `Invalid` when no module of the caller waits at `w0`, or on a second call.
pub const DOMAIN_MODULE_STARTED: u16 = op(CapKind::Domain, CLASS_MODULE, 36);
/// Op numbers of retired ops: never given to another op, so a binary built
/// against one gets the dispatcher's `Invalid`, not some other operation
/// (the driver-server ops `DOMAIN_DRIVER_REGISTER`, `_UNREGISTER`, `_FETCH`,
/// `_REPLY`, `_REPLY_FETCH` and `_REPLY_WAIT`; the absolute-path ops of the
/// domain `DOMAIN_STAT`, `_READDIR`, `_STATFS` (`READ` 13-15) and
/// `DOMAIN_MKDIR`, `_UNLINK`, `_RMDIR`, `_RENAME`, `_TRUNCATE` (`FS_MUTATE`
/// 20-24), whose names are now beneath a directory: the `NODE_*AT` ops;
/// `NODE_MKDIRAT` in the class of the ops that remove and rename; the
/// line's `DEVICE_IRQ_BIND` (`DRIVER` 1), now the port's `PORT_SRC_IRQ`; the
/// `CTL` numbers of `DOMAIN_SUP_GIVE_UP` and `DOMAIN_CHILD_CAP` (51, 54), which
/// act on another task and are `ADMIN` ops; the domain's register map (`DRIVER`
/// 48), which took a bus index and is now the device's [`DEVICE_MMIO_MAP`]; the
/// `Device` numbers the detach (`DRIVER` 5) and the kick (`NET` 4) of a NIC
/// queue had; the domain's free-page count and exit-path counters (`READ` 16
/// and 1), which told every Domain about the whole machine and are now in the
/// introspection regions a topology row grants).
pub const RETIRED_OPS: [u16; 23] = [
    op(CapKind::Domain, CLASS_READ, 1),
    op(CapKind::Domain, CLASS_READ, 16),
    op(CapKind::Domain, CLASS_DRIVER, 39),
    op(CapKind::Domain, CLASS_DRIVER, 40),
    op(CapKind::Domain, CLASS_DRIVER, 44),
    op(CapKind::Domain, CLASS_DRIVER, 45),
    op(CapKind::Domain, CLASS_DRIVER, 46),
    op(CapKind::Domain, CLASS_DRIVER, 47),
    op(CapKind::Domain, CLASS_READ, 13),
    op(CapKind::Domain, CLASS_READ, 14),
    op(CapKind::Domain, CLASS_READ, 15),
    op(CapKind::Domain, CLASS_FS_MUTATE, 20),
    op(CapKind::Domain, CLASS_FS_MUTATE, 21),
    op(CapKind::Domain, CLASS_FS_MUTATE, 22),
    op(CapKind::Domain, CLASS_FS_MUTATE, 23),
    op(CapKind::Domain, CLASS_FS_MUTATE, 24),
    op(CapKind::Device, CLASS_DRIVER, 1),
    op(CapKind::Domain, CLASS_CTL, 51),
    op(CapKind::Domain, CLASS_CTL, 54),
    op(CapKind::Domain, CLASS_DRIVER, 48),
    op(CapKind::Device, CLASS_DRIVER, 5),
    op(CapKind::Device, CLASS_NET, 4),
    op(CapKind::Node, CLASS_FS_MUTATE, 20),
];
/// The debug class, set aside and refused by every kernel for now: a holder
/// stops a Domain's tasks, reads their registers and reads their memory. Like
/// `reserved_kind::VM` the names are constants no handler serves and no
/// profile lists. It is `Domain`'s class number 10, the first past
/// `CLASS_DRIVER`.
///
/// What a later kernel serving them must keep:
/// - the class needs a granted handle (a `Cap<Domain>`, with the
///   permission each op names), never a mode bit, a Kconfig default or a
///   uid: no mode of the image or the task opens it;
/// - it is a confidentiality effect: registers and memory are read out of
///   another task, so every use, attach included, writes `Rule::ThreadControl`
///   to the decision log, and a refusal is written too;
/// - the target is the Domain the held `Cap<Domain>` names, whether or not the
///   caller made it. Who holds one is the topology's decision.
///
/// Until then `SYS_INVOKE` answers `Unsupported` for every op of the class,
/// whatever the image's profile lists.
pub mod reserved_op {
    use super::{op, CapKind};

    /// Class: debugs the Domain the handle names.
    pub const CLASS_DEBUG: u8 = 10;
    /// Attach to the Domain the handle names.
    pub const DEBUG_ATTACH: u16 = op(CapKind::Domain, CLASS_DEBUG, 1);
    /// Stop its tasks.
    pub const DEBUG_STOP: u16 = op(CapKind::Domain, CLASS_DEBUG, 2);
    /// Let a stopped task run again.
    pub const DEBUG_RESUME: u16 = op(CapKind::Domain, CLASS_DEBUG, 3);
    /// Read a stopped task's registers.
    pub const DEBUG_READ_REGS: u16 = op(CapKind::Domain, CLASS_DEBUG, 4);
    /// Read a range of its memory.
    pub const DEBUG_READ_MEM: u16 = op(CapKind::Domain, CLASS_DEBUG, 5);
    /// End the attachment.
    pub const DEBUG_DETACH: u16 = op(CapKind::Domain, CLASS_DEBUG, 6);
    /// The reserved ops, in number order.
    pub const DEBUG_OPS: [u16; 6] = [DEBUG_ATTACH, DEBUG_STOP, DEBUG_RESUME, DEBUG_READ_REGS, DEBUG_READ_MEM, DEBUG_DETACH];

    /// Whether `o` is in the debug class of `Domain`.
    pub const fn is_debug(o: u16) -> bool {
        super::op_kind(o) == CapKind::Domain as u8 && super::op_class(o) == CLASS_DEBUG
    }

    /// Read who serves the endpoint, the one named op of [`CLASS_SERVE`](super::CLASS_SERVE) no kernel serves.
    pub const ENDPOINT_SERVE_INFO: u16 = op(CapKind::Endpoint, super::CLASS_SERVE, 3);

    /// Is `o` an op of the debug class of `Domain`, or one of the serve class of `Endpoint`
    /// other than [`ENDPOINT_JOIN`](super::ENDPOINT_JOIN) and [`ENDPOINT_LEAVE`](super::ENDPOINT_LEAVE)?
    /// It answers `Unsupported`, whatever its number and the image's profile.
    pub const fn is_reserved(o: u16) -> bool {
        is_debug(o)
            || (super::op_kind(o) == CapKind::Endpoint as u8
                && super::op_class(o) == super::CLASS_SERVE
                && o != super::ENDPOINT_JOIN
                && o != super::ENDPOINT_LEAVE)
    }

    const _: () = {
        use super::*;
        let used = [CLASS_READ, CLASS_WRITE, CLASS_WAIT, CLASS_CTL, CLASS_ADMIN, CLASS_FS_OPEN, CLASS_FS_MUTATE, CLASS_MODULE, CLASS_NET, CLASS_DRIVER];
        let mut i = 0;
        while i < used.len() {
            assert!(used[i] != CLASS_DEBUG, "the debug class is another class's number");
            i += 1;
        }
        assert!(CLASS_DEBUG < CLASSES);
        let mut i = 0;
        while i < DEBUG_OPS.len() {
            assert!(is_debug(DEBUG_OPS[i]));
            assert!((DEBUG_OPS[i] & 0xFF) as usize == i + 1, "the numbers are 1.. in order");
            i += 1;
        }
    };
}
/// The component manager will not restart the row whose task ran in the
/// Domain `w0` names (a `Cap<Domain>` with `WRITE` to a child it spawned that
/// died with its named endpoints held, valid after the child ended): the
/// kernel releases them and records the give-up. 0, `NotFound` when that
/// Domain's task is not a held child of the caller, or the handle's
/// capability error.
pub const DOMAIN_SUP_GIVE_UP: u16 = op(CapKind::Domain, CLASS_ADMIN, 51);
/// Change the protection of the caller's own pages: `w0` the page-aligned
/// address, `w1` the length, `w2` the protection ([`crate::mem::Prot`]).
/// Adding write to an executable page is refused with `Denied` (W^X holds
/// across the call). `Prot::NONE` frees the pages. It is the memory authority
/// `SYS_MO_MAP` already grants, over the same range. `Invalid` for a
/// misaligned or empty range or a bit `Prot` does not name, `NoMemory` for a
/// page the caller does not own.
pub const DOMAIN_MPROTECT: u16 = op(CapKind::Domain, CLASS_CTL, 49);
/// Name the 32-bit word the calling thread's end clears and futex-wakes
/// (`w0`, 4-aligned; 0 names none): what `SYS_THREAD_CREATE`'s `ctid` does for
/// a thread at its creation, for the thread that is already running (the main
/// thread of a program). `Invalid` for an unaligned address. Of the foreign family: `Unsupported` to a thread that
/// registered no foreign entry, since a native thread's end is waited for by its handle.
pub const DOMAIN_CLEAR_THREAD_ON_EXIT: u16 = op(CapKind::Domain, CLASS_CTL, 50);
/// Set the calling thread's thread pointer to `w0`: what `SYS_THREAD_CREATE`'s
/// `tls` does for a new thread, for the one that is already running (the main
/// thread of a program, which finds its TLS only once it runs). x86_64, where
/// it is the FS base and ring 3 cannot write it: `Invalid` for a value past
/// [`crate::USER_VA_BITS`]. `Unsupported` on riscv64 and aarch64, whose ring 3
/// writes `tp` and `TPIDR_EL0` itself.
pub const DOMAIN_SET_THREAD_POINTER: u16 = op(CapKind::Domain, CLASS_CTL, 56);

// ── Domain: a child the caller holds (`ty::DOMAIN`) ─────────────────────────

/// Describe the child Domain: four reply words. `w0` the live members (low 32
/// bits) and the levels below its root (bits 32..40); `w1` the frame pages used
/// (low 32) and the page limit, 0 for none (bits 32..64); `w2` the
/// `DOMAIN_INFO_F_*` flags (low 32) and the resource partition (bits 32..48);
/// `w3` the user root's warrant id (0: the system's). Needs `READ`.
/// `CapStale` once the Domain has ended.
///
/// On [`DOMAIN_SELF`], in every build, the caller's own: the live members, the
/// pages used and the limit. The other fields are 0. A Domain above it may be
/// at its own limit first, so a refusal can come before this one is reached.
pub const DOMAIN_INFO: u16 = op(CapKind::Domain, CLASS_READ, 52);
/// [`DOMAIN_INFO`]'s `w2` flag: the row declared the Domain a security boundary.
pub const DOMAIN_INFO_F_SECURITY_BOUNDARY: u64 = 1;

/// Narrow what the child Domain may do, one way (a child's limits only ever
/// lose): `w0` the `DOMAIN_NARROW_*` bits to forbid, `w1` the largest MemObj
/// it may create in 4 KiB pages (0: leave it), `w2` the frame page limit it is
/// held to (0: leave it). The creation limits bind the Domain and every Domain
/// beneath it, and survive an exec of the child; the page limit holds the
/// Domain and each Domain created beneath it afterwards (each on its own, not
/// their sum), and an exec's row cannot raise it again. `Denied` for a
/// ceiling or a limit above the one in force (nothing is changed), `Invalid`
/// for a bit that names nothing or a word past 32 bits, `CapStale` once the
/// Domain has ended. Needs `WRITE`. Returns 0.
pub const DOMAIN_NARROW: u16 = op(CapKind::Domain, CLASS_CTL, 53);
/// [`DOMAIN_NARROW`]'s `w0`: the child may no longer create endpoints.
pub const DOMAIN_NARROW_NO_ENDPOINTS: u64 = 1;
/// [`DOMAIN_NARROW`]'s `w0`: the child may no longer create ports.
pub const DOMAIN_NARROW_NO_PORTS: u64 = 2;

/// Mint a handle (`ty::DOMAIN`, `READ | WRITE`) to the Domain of the task `w0`,
/// a child of the caller (its parent now: the task that forked it, or the
/// subreaper that adopted it) that no `SPAWN_F_DOMAIN_CAP` spawn gave a handle
/// for, or a child of the caller that ended and is not reaped (the handle then
/// serves [`DOMAIN_WAIT`]). Returns the handle. The relationship gives a live
/// Domain's handle once: `SYS_STOP` and the Domain ops then take the handle,
/// which can be closed, revoked and lent narrower like any other, and a second
/// ask is `Denied`, whether the first handle is still held or not (by this
/// caller or by a parent the child had before it was adopted). Only a caller
/// hosting a foreign program has the op (a Linux task, or a thread that
/// registered a foreign entry): any other caller is `Invalid` before `w0` is
/// read. A task that is neither a live child in another Domain nor an ended
/// one waiting to be reaped is `NoTask`, so a task cannot probe TIDs;
/// `TableFull` when the table is full. On the caller's own Domain handle
/// (`DOMAIN_SELF`).
pub const DOMAIN_CHILD_CAP: u16 = op(CapKind::Domain, CLASS_ADMIN, 54);

/// Reserved: one step of handing a service's state to its successor. `w0` is
/// the request ([`HANDOVER_QUIESCE`], [`HANDOVER_COMMIT`] or
/// [`HANDOVER_ROLLBACK`]), `w1` its argument, the other words 0
/// ([`HandoverReq::decode`]). The kernel answers `Unsupported` until it serves
/// the op, and changes nothing.
pub const DOMAIN_HANDOVER: u16 = op(CapKind::Domain, CLASS_ADMIN, 55);
/// [`DOMAIN_HANDOVER`] request: park at the next safe point; `w1` the
/// absolute deadline in nanoseconds on `MONO`, which is not 0.
pub const HANDOVER_QUIESCE: u64 = 1;
/// [`DOMAIN_HANDOVER`] request: the state is sealed; `w1` the id of its schema,
/// which is not 0.
pub const HANDOVER_COMMIT: u64 = 2;
/// [`DOMAIN_HANDOVER`] request: give the service back to the instance that
/// held it; `w1` is 0.
pub const HANDOVER_ROLLBACK: u64 = 3;

/// The number that names a Domain in a log or a file name, in the first reply word: on a child's handle (`READ`), alive
/// or ended, for as long as the handle is held; on `DOMAIN_SELF`, the caller's (the word its per-task page carries,
/// `vdso::VTP_DOMAIN_LABEL`). Never 0 and never given to another Domain, nor after a
/// restart while the device keeps count of its boots: the launch id, which records and `MsgDesc::origin` carry too. It confers
/// nothing: no call takes it.
pub const DOMAIN_LABEL: u16 = op(CapKind::Domain, CLASS_READ, 57);
/// Ask the Domain the handle names to give memory back and keep running; needs `WRITE`. Words: `w0` the
/// pages wanted (at least 1; clamped to what the Domain holds charged), `w1` the wait it has in
/// milliseconds (1..=[`TRIM_WAIT_MS_MAX`]); `w2` and `w3` are 0. The kernel posts one
/// `PORT_EVENT_TRIM` to the port the Domain bound with `PORT_SRC_PRESSURE` on `DOMAIN_SELF` and
/// answers 0, or `NotFound` when the Domain has no such port (nothing is posted), `Invalid` for a
/// word outside its range, `CapStale` for a Domain that ended. Every request is recorded
/// (`trim-request`). The Domain answers nothing: the request is read back from its pressure events.
pub const DOMAIN_TRIM: u16 = op(CapKind::Domain, CLASS_ADMIN, 58);
/// What a Domain's memory is made of: `w0` a buffer for a [`DomainMemory`], `w1` its length in bytes, at least 8. Writes as
/// much of the block as fits and returns the bytes written. On [`DOMAIN_SELF`], in every build, the caller's own; on a
/// child's handle (`READ`), that Domain's.
pub const DOMAIN_MEMORY: u16 = op(CapKind::Domain, CLASS_READ, 59);
/// Words of a [`DomainMemory`]: memory the Domain was promised, in frames or not yet touched. Its limit is the row's ceiling, and
/// no first touch is refused for it. A page the kernel compressed or swapped out is not counted.
pub const MEMORY_COMMITTED: usize = 0;
/// Its pages that are in frames now.
pub const MEMORY_RESIDENT: usize = 1;
/// Those that cannot leave them.
pub const MEMORY_PINNED: usize = 2;
/// What the kernel keeps for it: tables, handles, ports, object headers.
pub const MEMORY_KERNEL: usize = 3;
/// Memory other Domains made that it chose to use, their ends included. Only its own maps add to it, and at the limit a map
/// is refused with `Quota`.
pub const MEMORY_BORROWED: usize = 4;
/// How many words above a [`DomainMemory`] has a place for. No limit of anything: it grows when a word is named, at the end.
pub const MEMORY_WORDS: usize = 5;

/// One word of a [`DomainMemory`], in bytes. `limit` 0: none.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryUse {
    /// What counts now.
    pub used: u64,
    /// The most it may count.
    pub limit: u64,
}

/// What [`DOMAIN_MEMORY`] writes. A word the kernel does not tell has its bit of `told` clear and reads all ones, never 0.
/// The caller says how long its block is and the op how much of it was written, so a kernel and a program that name a different
/// number of words agree on the first ones: start from [`NONE`](Self::NONE), and what was not written is not told.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainMemory {
    /// Bit `i`: `uses[i]` is told.
    pub told: u64,
    /// By [`MEMORY_COMMITTED`] and its fellows.
    pub uses: [MemoryUse; MEMORY_WORDS],
}

/// Bytes of a [`DomainMemory`].
pub const DOMAIN_MEMORY_BYTES: usize = core::mem::size_of::<DomainMemory>();
const _: () = assert!(DOMAIN_MEMORY_BYTES == 8 + 16 * MEMORY_WORDS);
const _: () = assert!(MEMORY_WORDS <= u64::BITS as usize, "a word with no bit in `told`");

impl DomainMemory {
    /// Nothing told.
    pub const NONE: Self = Self { told: 0, uses: [MemoryUse { used: u64::MAX, limit: u64::MAX }; MEMORY_WORDS] };

    /// Tell word `i`.
    #[must_use]
    pub const fn with(mut self, i: usize, used: u64, limit: u64) -> Self {
        self.told |= 1 << i;
        self.uses[i] = MemoryUse { used, limit };
        self
    }

    /// Word `i`, when it was told.
    #[must_use]
    pub const fn get(&self, i: usize) -> Option<MemoryUse> {
        if i < MEMORY_WORDS && self.told & (1 << i) != 0 { Some(self.uses[i]) } else { None }
    }
}
/// The longest wait a [`DOMAIN_TRIM`] names, in milliseconds.
pub const TRIM_WAIT_MS_MAX: u64 = 60_000;

/// The words of a [`DOMAIN_HANDOVER`], decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandoverReq {
    /// [`HANDOVER_QUIESCE`] with its deadline.
    Quiesce {
        /// Absolute nanoseconds on `MONO`.
        deadline_ns: u64,
    },
    /// [`HANDOVER_COMMIT`] with the schema id.
    Commit {
        /// The id of the sealed state's schema.
        schema_id: u64,
    },
    /// [`HANDOVER_ROLLBACK`].
    Rollback,
}

impl HandoverReq {
    /// Decode the op's words; `None` for a request this ABI does not name, an
    /// argument a request does not take or must have, or a word past `w1`.
    /// Canary `handover-unused-word-canary`: a word past `w1` decodes.
    pub fn decode(w: &[u64; crate::ipc_msg::MSG_WORDS_MAX]) -> Option<Self> {
        if w[2..].iter().any(|&a| a != 0) && !cfg!(feature = "handover-unused-word-canary") {
            return None;
        }
        match (w[0], w[1]) {
            (HANDOVER_QUIESCE, d) if d != 0 => Some(Self::Quiesce { deadline_ns: d }),
            (HANDOVER_COMMIT, id) if id != 0 => Some(Self::Commit { schema_id: id }),
            (HANDOVER_ROLLBACK, 0) => Some(Self::Rollback),
            _ => None,
        }
    }
}

// ── Node: a file or a socket the caller holds ─────────────────────────────

/// Read into the user buffer `w0` of `w1` bytes from the file at the place
/// `w2` ([`crate::fs::Place`]; `Invalid` for a word that names none and for
/// the end). Needs `READ`.
/// Returns the bytes read: at most Kconfig `IO_CALL_MAX_KIB` KiB, and a short
/// count is normal (for a nonempty request, 0 means EOF). The capped range is
/// checked before anything is consumed (`Fault`); a stop or a device error after
/// the first step answers the bytes already delivered, and the cursor, if the
/// call used it, is just past them: the call that starts at a bad place answers
/// its error, never 0.
pub const NODE_READ: u16 = op(CapKind::Node, CLASS_READ, 1);
/// Write the user buffer `w0` of `w1` bytes to the file at the place `w2`
/// ([`crate::fs::Place`]; `Invalid` for a word that names none, and for an
/// offset on a handle opened `APPEND`). Needs `WRITE`; refused with `Contained` while containment is armed. Returns the bytes
/// written: at most Kconfig `IO_CALL_MAX_KIB` KiB, a short count is normal.
/// At the end or the cursor the call holds the description throughout, so the
/// bytes of two such writers on one description never interleave; containment, the capability
/// and a stop are asked again before each 4 KiB step, and one that fails after
/// the first answers the bytes already written.
pub const NODE_WRITE: u16 = op(CapKind::Node, CLASS_WRITE, 2);
/// Flush the file to its device. Any permission.
pub const NODE_FSYNC: u16 = op(CapKind::Node, CLASS_WRITE, 3);
/// Bind a socket to the local `net::SockAddr` at `w0`, `w1` its length. Needs
/// `WRITE`. As every socket op: whoever holds the capability may use the socket,
/// and `CapStale` when it closed, before the call or during it.
pub const NODE_BIND: u16 = op(CapKind::Node, CLASS_NET, 4);
/// Connect a socket to the `net::SockAddr` at `w0` (`w1` its length), the
/// handshake finished by `w2` (absolute nanoseconds on the time counter;
/// `u64::MAX` for the stack's own budget): `TimedOut` when it is not,
/// `Deadline` for a deadline already past. Needs `WRITE`.
pub const NODE_CONNECT: u16 = op(CapKind::Node, CLASS_NET, 5);
/// Send the buffer `w0` of `w1` bytes on a connected socket. Needs `WRITE`. Does
/// not block: a stream answers the bytes taken (0: no room now), a datagram
/// `Again` when the NIC has no room for it now.
pub const NODE_SEND: u16 = op(CapKind::Node, CLASS_NET, 6);
/// Receive into the buffer `w0` of `w1` bytes. Needs `READ`. Does not block
/// (0: nothing yet). A TCP socket whose connection has ended with nothing left to
/// read answers `Eof`; a buffer the caller does not own answers `Fault`; any other refusal is a bare `-1` or a capability errno.
pub const NODE_RECV: u16 = op(CapKind::Node, CLASS_NET, 7);
/// Send the buffer `w0` of `w1` bytes to the `net::SockAddr` at `w2` (0: the
/// connected peer). Needs `WRITE`. Answers as [`NODE_SEND`].
pub const NODE_SENDTO: u16 = op(CapKind::Node, CLASS_NET, 8);
/// Receive into the buffer `w0` of `w1` bytes, the sender's `net::SockAddr`
/// into `w2` (0: none). Needs `READ`. Does not block.
pub const NODE_RECVFROM: u16 = op(CapKind::Node, CLASS_NET, 9);
/// Join IPv4 multicast group `w0` (network byte order) on a UDP socket.
/// Needs `WRITE`.
pub const NODE_MCAST_JOIN: u16 = op(CapKind::Node, CLASS_NET, 10);
/// Leave multicast group `w0`. Needs a live handle, no permission.
pub const NODE_MCAST_LEAVE: u16 = op(CapKind::Node, CLASS_NET, 11);
/// Listen on the TCP socket, on the local port a [`NODE_BIND`] gave it. Needs
/// `WRITE`; refused with `Contained` while containment is armed. 0, or -1 (not a
/// TCP socket, no port bound, the port taken, no connection slot).
pub const NODE_LISTEN: u16 = op(CapKind::Node, CLASS_NET, 14);
/// Take one established connection from a listening socket: the new socket, as
/// a `Cap<Socket>` (`READ | WRITE`, giftable) in the caller's own table, owned
/// by the caller. Does not block: `Again` when no connection is waiting,
/// `Contained` while containment is armed, `TableFull` when the capability table is full or
/// the caller can hold no more sockets (the connection then still waits).
/// Needs `READ` on the listener.
pub const NODE_ACCEPT: u16 = op(CapKind::Node, CLASS_NET, 15);
/// Open the NUL-terminated name `w0` beneath the directory the handle names
/// (a `Cap<Dir>`: a `ty::FILE` tree handle) with `w1` the flags
/// ([`crate::fs::OpenFlags`]; no access bit, or a bit it does not name, is
/// `-EINVAL`): returns a `ty::FILE` handle with the rights `READ` and `WRITE`
/// ask for. The name is relative and cannot leave the directory: an
/// absolute name, or a `..` that would climb above it, is `Invalid`, and one
/// whose join is longer than a path may be is `NameTooLong`. The directory
/// has to give the classes the flags ask (`OpenFlags::needs`), itself, or, for a
/// directory the task's row granted, with another tree of the task that covers
/// the name (`CapPerms` when none does). A minted or lent directory
/// ([`NODE_SUBDIR`]) is judged by its own classes alone. With `CREATE` and no
/// class to change what is there, the name has to be free (`Exists`). The file
/// can be handed on when the directory has `DirRights::LEND`. Returns `CapKind`
/// for a handle that is not a directory, `NotFound` for no such file (or no
/// directory to make it in), `IsDir` for a directory, `ReadOnly`, `Denied`,
/// `Invalid` for an escape or a name the filesystem cannot hold, `TableFull`
/// with no file left to open for the caller, or what the device answered.
pub const NODE_OPENAT: u16 = op(CapKind::Node, CLASS_FS_OPEN, 12);
/// Mint a `Cap<Dir>` for the directory `w0` (a NUL-terminated name beneath
/// the directory the handle names, as [`NODE_OPENAT`]'s) with the rights `w1`
/// (`DirRights` bits, at least one; a class the handle
/// lacks is `CapPerms`, unless the task's row granted the handle and another tree
/// of the task that covers the name has it; a bit that names no class `Invalid`): returns the new
/// handle. The new directory is a strict subdirectory: the name must lie
/// beneath the handle's own and name an existing directory (`.`, `a/..` and
/// a name that climbs out are `Invalid`). The handle is a child of the one its
/// rights came from in the warrant tree, so its caveats, deadline and revocation
/// are the parent's. One with `DirRights::LEND` can be lent to a
/// child at spawn (`Role::Dir`); none is ever sent in a message. A handle that
/// changes anything at or beneath the package installer's subtree
/// is `CapPerms` (`FS_PKG_DIR_RESERVED`). `NotFound` for no such directory,
/// `NotDir` for a name that is a file, `NameTooLong` for a name whose join does not fit a tree's path,
/// `TableFull` when the handle table or the table of minted directories is
/// full, `Unsupported` without Kconfig `FS_SUBDIR_CAPS`.
pub const NODE_SUBDIR: u16 = op(CapKind::Node, CLASS_FS_OPEN, 24);
/// Map the file the handle names into the caller: `w0` the length, `w1` the
/// byte offset into the file (a multiple of the page), `w2` the protection
/// ([`crate::mem::Prot`], not `NONE`), `w3` the flags (exactly one of
/// `MapFlags::SHARED` and `MapFlags::PRIVATE`). Returns the address. Needs `READ`, and
/// `WRITE` for a shared writable mapping. The pages are the file's page cache:
/// a shared mapping maps the cache's own frames (every mapper sees every store,
/// and the pages go back to the file at `munmap` and at [`NODE_FSYNC`]); a
/// private one holds a copy of each page it touches. `NoDevice` for a file the
/// cache cannot serve, `Busy` when the caller already maps a window the call
/// needs, `Quota` for a private mapping the Domain's page budget has no room
/// for, `TableFull` with no memory object left for a window, `Again` when the
/// file changed its name meanwhile, `Invalid` for bad arguments.
pub const NODE_MMAP: u16 = op(CapKind::Node, CLASS_CTL, 13);
/// Reposition the file the handle names: `w0` the offset (an `i64`), `w1` the
/// whence (0 from the start, 1 from the current offset, 2 from the end). Any
/// permission, as `NODE_FSYNC`. The offset belongs to the open description,
/// which every duplicate of the handle shares. Returns the new offset, or
/// `Invalid` for a bad whence or a negative result.
pub const NODE_SEEK: u16 = op(CapKind::Node, CLASS_READ, 16);
// ── Node: names beneath a directory the caller holds (a `Cap<Dir>`) ─────────
//
// Every name is NUL-terminated and relative to the directory the handle
// names, and stays beneath it (`RESOLVE_BENEATH`): an absolute name, or a
// `..` that climbs above the directory, is `Invalid` and reaches no
// filesystem; `.` names the directory itself, but not as the entry an op
// creates, removes, renames or truncates (a last component `.` or `..` is
// `Invalid` there). A name longer than the copy is `NameTooLong`. There
// is no op by absolute path: a POSIX layer resolves its paths against the directories it holds
// (its root, its working directory) in ring 3. Any class of a directory
// (`cap::DirRights`) names beneath it; each op asks its own: a record `LIST` or
// `READ`, a listing and the free space `LIST`, a new name `CREATE`, one taken away
// `DELETE`, a size or a time by name `MODIFY`. The directory gives them, or, for one
// the task's row granted, another tree of the task that covers the entry
// (the file itself for a truncate), and its caveats have to admit the op (an op
// mask, a quota). A refusal is `CapPerms` for an op that looks and `Denied` for one that
// changes, before the filesystem is asked; the capability refusal when
// the covering trees' caveats refuse it, `Contained`
// while containment is armed. `Unsupported` with no filesystem installed. The
// same op numbers are the `Dir` interface's (`azos_devif::fs`).

/// The record of the name `w0` into the buffer `w1`, at least
/// [`STAT_BYTES`](crate::syscall_nr::STAT_BYTES) (64) long. 0, `NotFound`.
pub const NODE_STATAT: u16 = op(CapKind::Node, CLASS_READ, 17);
/// Entries of the directory named `w0`, from the cookie `w1` on (0: the first),
/// into the buffer `w2` of `w3` bytes (at least [`DIR_BUF_MIN`](crate::fs::DIR_BUF_MIN),
/// `Invalid` below it), as whole records ([`crate::fs::DirItem`]). Returns how
/// many, 0 past the last; the bytes they take and whether the directory ended
/// with them (0 or 1) are the first two reply words. A record's `next` is the
/// cookie that continues after it. A cookie stays good while other entries are
/// made and removed: an entry there throughout is listed once.
pub const NODE_READDIR: u16 = op(CapKind::Node, CLASS_READ, 18);
/// Capacity and free space of the filesystem the name `w0` is on, into the
/// buffer `w1` of `w2` bytes (at least
/// [`STATFS_BYTES`](crate::syscall_nr::STATFS_BYTES)). The bytes written.
pub const NODE_STATFS: u16 = op(CapKind::Node, CLASS_READ, 19);
/// Make the directory `w0`. 0, `Exists`.
pub const NODE_MKDIRAT: u16 = op(CapKind::Node, CLASS_FS_OPEN, 20);
/// Remove the entry `w0`; with [`UNLINK_DIR`] in `w1`, the empty directory
/// (`NotEmpty` otherwise). Any other flag is `Invalid`.
pub const NODE_UNLINKAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 21);
/// `w1` of [`NODE_UNLINKAT`]: the entry is a directory (`rmdir`).
pub const UNLINK_DIR: u64 = 1;
/// Rename the entry `w0` to `w1`, both beneath the directory, within one
/// mounted filesystem (`CrossDevice` across two), as `w2` says
/// ([`crate::fs::RenameMode`]; `Invalid` for a word that names none): replace a
/// file that is there, refuse with `Exists`, or swap the two entries, which both
/// have to exist. Each is one step no reader sees half of; a filesystem that
/// cannot do it so answers `Unsupported` and changes nothing. The old name needs
/// `DELETE` and the new one `CREATE`, both names both classes to swap, and `READ` too
/// when the entry changes directory. A file that is there is replaced with
/// `DELETE` on it; without that class the answer is `Exists`.
pub const NODE_RENAMEAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 22);
/// Set the size of the file `w0` to `w1` bytes.
pub const NODE_TRUNCATEAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 23);
/// Set the times of the file `w0`: `w1` the last use, `w2` the last change, in
/// nanoseconds since the Unix epoch, [`TIME_KEEP`] to leave one as it is. The
/// filesystem keeps them as finely as it can; one it does not keep is not an
/// error.
pub const NODE_SETTIMESAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 25);
/// A time of [`NODE_SETTIMESAT`] that stays as it is.
pub const TIME_KEEP: u64 = u64::MAX;
/// Reserved, `Unsupported` until a filesystem that makes links serves it: make
/// the symbolic link `w0` whose text is `w1`. The text is only stored; a use of
/// it is resolved with the user's directory as the root of every step, as every
/// link is.
pub const NODE_SYMLINKAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 26);
/// Reserved, `Unsupported` until served: the text of the symbolic link `w0`
/// into the buffer `w1` of `w2` bytes. Returns its length.
pub const NODE_READLINKAT: u16 = op(CapKind::Node, CLASS_READ, 27);
/// Reserved, `Unsupported` until served: give the file `w0` the second name
/// `w1`, both beneath the directory and on one filesystem.
pub const NODE_LINKAT: u16 = op(CapKind::Node, CLASS_FS_MUTATE, 28);
/// The record of the open file into the buffer `w0`, at least
/// [`STAT_BYTES`](crate::syscall_nr::STAT_BYTES) long, whatever name it has
/// now; its rights are the handle's. Any permission. Answers
/// [`FILE_ADDS`](crate::fs::FILE_ADDS) for a handle opened `APPEND`, else 0.
pub const NODE_STAT: u16 = op(CapKind::Node, CLASS_READ, 29);
/// Set the size of the open file to `w0` bytes. Needs `WRITE`; `Invalid`
/// through a handle opened `APPEND`, which only adds.
pub const NODE_TRUNCATE: u16 = op(CapKind::Node, CLASS_WRITE, 30);
/// Swap on the area of the `[swap.NAME]` row a `ty::SWAP` handle names, on the
/// volume that row names (`Cap<Swap>`, needs `WRITE`). Returns the number of
/// slots the area holds. No word: the row is the capability's own, so a caller
/// cannot ask for another. `Busy` while another call runs or an area is
/// attached, `NotFound` for a row the topology no longer has, `Refused` when
/// the volume gives no fixed extents, `Unsupported` when the kernel is built
/// without swap on extents.
pub const NODE_SWAP_ON: u16 = op(CapKind::Node, CLASS_ADMIN, 32);
/// Give the area of the row a `ty::SWAP` handle names back (`WRITE`): new
/// writes stop and the pages on the medium are read in. `Invalid` when that row
/// has no area attached, `Again` while a page still lives on it (nothing
/// changed; ask again). Returns 0.
pub const NODE_SWAP_OFF: u16 = op(CapKind::Node, CLASS_ADMIN, 33);
/// The `ty::FILE` resource of the directory on `/`, the task's root
/// `Cap<Dir>`: what `SYS_CAP_INFO` looks up to find it. The kernel interns the
/// tree on `/` first, so the value never depends on the order the topology
/// names the others in (`azos_caps::file_cap::ROOT_TREE_RESOURCE` asserts it).
pub const ROOT_DIR_RESOURCE: u32 = 0x4000_0000;

// ── Device: an interrupt line, a device or a port range the caller holds ────

/// `w3` of [`PORT_BIND`] with an interrupt line (`PORT_SRC_IRQ`): let the
/// kernel choose the CPU.
pub const DEVICE_IRQ_CPU_ANY: u64 = u64::MAX;

/// Acknowledge the line after its device was quietened: unmask it. Needs
/// `READ` on the line. Returns 0 when the line is live again, 1 when the
/// handler's budget is spent and the line stays masked until the
/// reservation is replenished. A wired seed or a previous binding returns
/// `CapStale`. An idle live binding causes no controller write.
pub const DEVICE_IRQ_ACK: u16 = op(CapKind::Device, CLASS_DRIVER, 2);
/// Let the device the handle names (`ty::MMIO`, a device of the hardware bus
/// no kernel driver owns) reach a memory object: `w0` a `Cap<Shm>` with
/// `READ|WRITE` of a read-write object ring 3 created physically contiguous
/// (`SHM_KIND_CONTIG`), `w1` the direction the data moves ([`DMA_TO_DEVICE`],
/// [`DMA_FROM_DEVICE`], [`DMA_BIDIRECTIONAL`]). Needs `WRITE` on the device.
/// The object enters the device's DMA domain (behind an IOMMU, its pages and
/// no other; with none, checked against RAM) and the kernel keeps it until
/// the binding ends. The binding is the caller's process's: any thread of it
/// that holds the device ends it with [`DEVICE_DMA_UNMAP`], and the process's
/// exit ends it, which first stops a device no IOMMU confines. A kernel may
/// end it already at the exit of the thread that made it.
/// The register form replies `a1` the bus address the device is to be given,
/// `a2` the length in bytes and `a3` 1 when the device is cache-coherent with
/// the CPU (0: the driver cleans and invalidates around each transfer); the
/// CPU mapping is the object's own (`SYS_MO_MAP`). Returns 0, or
/// `CapStale` / `CapKind` / `CapPerms` (the device or the object),
/// `Invalid` (another direction, or an object that is not such a Contig
/// object), `NoDevice` (a device a kernel driver owns, one with no domain ring
/// 3 may map into, or one no IOMMU confines on a build without Kconfig
/// `DMA_RING3_WITHOUT_IOMMU`), `Busy` (the object is bound already, or an
/// earlier binding of the device is kept because the device could not be
/// shown stopped), `TableFull` (no free binding, or the caller holds a quarter
/// of Kconfig `DMA_MAP_ENTRIES` already), `Io` (the domain refused).
pub const DEVICE_DMA_MAP: u16 = op(CapKind::Device, CLASS_DRIVER, 3);
/// End the binding [`DEVICE_DMA_MAP`] made of the object `w0` (a `Cap<Shm>`)
/// for the device the handle names: a device no IOMMU confines is stopped by
/// the kernel first (a virtio-mmio transport reset), then the object leaves
/// the device's domain (an IOMMU's cached translations dropped), then the
/// kernel's reference goes. Needs `WRITE` on the device. Returns 0, `NotFound`
/// (the caller's process has no such binding), `Io` (the device could not be shown
/// stopped or the unmap failed: the object's frames are kept from the
/// allocator, and the device gets no ring-3 memory again this boot), or the
/// capability errors.
pub const DEVICE_DMA_UNMAP: u16 = op(CapKind::Device, CLASS_DRIVER, 4);
/// [`DEVICE_DMA_MAP`]'s `w1`: the device reads the object.
pub const DMA_TO_DEVICE: u64 = 0;
/// [`DEVICE_DMA_MAP`]'s `w1`: the device writes the object.
pub const DMA_FROM_DEVICE: u64 = 1;
/// [`DEVICE_DMA_MAP`]'s `w1`: both.
pub const DMA_BIDIRECTIONAL: u64 = 2;
/// Map registers of the device the handle names (`ty::MMIO`) into the
/// caller's space: `w0` the access (`CapPerms` bits: `READ`, or
/// `READ|WRITE`), which the capability must carry; `w1` the window, a BAR's
/// number on a PCI function (a 64-bit BAR's is its first) and an entry of the
/// node's `reg` on a platform device; `w2` the first byte of the window to
/// map, 0 or one that starts a page; `w3` how many bytes, or 0 for all there
/// are. The register form replies `a1` the user address of the first register
/// asked for and `a2` how many bytes are mapped from it. With `w3` 0 that can
/// be less than the rest of the window: a map ends at the kernel's limit
/// (Kconfig `MMIO_MAP_MAX_MB`) and before a page that holds an MSI-X table or
/// its pending bits, which no program is shown; the registers after such a
/// page are asked for by `w2`. The mapping is device memory, never executable,
/// and the device is booked for the caller's process first: no kernel driver
/// takes it afterwards. On a PCI function window [`DEVICE_WINDOW_CONFIG`] is
/// what its driver may read of its configuration space.
///
/// Returns 0, or `CapStale` / `CapKind` / `CapPerms` (the device), `Invalid`
/// (another access word, a part that starts inside a page or does not lie in
/// the window), `NoDevice` (a kernel driver owns the device or may still take
/// it, its probe failed, another process holds it, it has no such window, or
/// a page asked for is not ring 3's), `Unsupported` (`w3` over the kernel's
/// limit), `NoMemory` (no room in the caller's space).
pub const DEVICE_MMIO_MAP: u16 = op(CapKind::Device, CLASS_DRIVER, 7);
/// [`DEVICE_MMIO_MAP`]'s `w1` on a PCI function (a BAR is 0 to 5): the first
/// 256 bytes of its configuration space, the header and the capabilities, as
/// the kernel read them once it had placed the BARs. `w0` is `READ`, `w2` and
/// `w3` are 0; `a2` is 256. It is a copy in ordinary memory: a write has no way
/// in, no other function is in it, and the message of an MSI capability, the
/// address and data the function interrupts with, reads as 0. `NoDevice` for a
/// function whose capability list does not end. On a platform device the number
/// is an entry of `reg` like any other.
pub const DEVICE_WINDOW_CONFIG: u64 = 7;
/// Bytes window [`DEVICE_WINDOW_CONFIG`] shows.
pub const DEVICE_CONFIG_BYTES: u64 = 256;
/// Open the I/O ports of the range the handle names (`ty::IOPORT`) to the
/// calling thread: from the return on, `in` and `out` on them run in ring 3,
/// and on any other port they fault (#GP, the task's fault). Register form,
/// every word 0; needs `READ|WRITE`. Per thread, as Linux's `ioperm`: a thread
/// the caller creates later, a forked child and the next task in the slot
/// start with no port open. Returns 0, or `CapStale` / `CapKind` /
/// `CapPerms` (the handle), `Invalid` (a word not 0), `TableFull` (the
/// thread already holds Kconfig `X86_IOPORT_RANGES` ranges), `NoDevice` (the
/// ISA has no port space: riscv64, aarch64, or Kconfig
/// `X86_IOPORT_BITMAP_PORTS` 0; answered before the handle is looked at).
pub const DEVICE_IOPORT_ENABLE: u16 = op(CapKind::Device, CLASS_DRIVER, 6);

// ── Net: the network authority (`ty::NET`) and the role objects it makes ───
//
// A role is fixed by the op that makes the object. No op turns one into another, and each op takes one class of the kind.

/// The class that dials ([`crate::registry::op_class::net`], as the two below).
pub const CLASS_CONNECT: u8 = crate::registry::op_class::net::CONNECT;
/// The class that opens a TCP port.
pub const CLASS_LISTEN: u8 = crate::registry::op_class::net::LISTEN;
/// The class that opens a UDP port.
pub const CLASS_DGRAM: u8 = crate::registry::op_class::net::DGRAM;

/// Dial `w0` (a `SockAddr`, `w1` its length) and answer a [`ty::NET_STREAM`](crate::cap::ty::NET_STREAM) once connected.
/// `w2` is the deadline in absolute nanoseconds, `u64::MAX` for the stack's own budget. Needs `WRITE` and the `CONNECT`
/// class. `Refused` when the peer or the route refuses, `TimedOut` at the deadline; nothing is left behind.
pub const NET_CONNECT: u16 = op(CapKind::Net, CLASS_CONNECT, 1);
/// Bind `w0` (`w1` its length, a port that is not 0) and listen with backlog `w2` (0: the default); answers a
/// [`ty::NET_LISTENER`](crate::cap::ty::NET_LISTENER). Needs `WRITE` and the `LISTEN` class. `Refused`: the port is taken.
pub const NET_LISTEN: u16 = op(CapKind::Net, CLASS_LISTEN, 2);
/// A UDP port at `w0` (`w1` its length); port 0 of the unspecified address takes one when it first sends. Answers a
/// [`ty::NET_DATAGRAM`](crate::cap::ty::NET_DATAGRAM). Needs `WRITE` and the `DGRAM` class.
pub const NET_DGRAM: u16 = op(CapKind::Net, CLASS_DGRAM, 3);
/// The node's IPv4 address, as a big-endian word. Needs `READ` on the authority: an address identifies the node.
pub const NET_GETIP: u16 = op(CapKind::Net, CLASS_READ, 4);
/// Take one established connection of a listener (`READ`) as a new stream. `Again`: none waits. The reply word is a tag of the
/// network of the peer (its IPv4 address, or the first 64 bits of its IPv6 one), for a server that shares its places among those who
/// dial: equal for one network, for one program, until the next boot. It does not tell the address, and another program gets another
/// tag. 0: the peer is gone already, or the random pool has no seed yet.
pub const NET_ACCEPT: u16 = op(CapKind::Net, CLASS_NET, 5);
/// Send `w1` bytes at `w0` on a stream (`WRITE`), as [`NODE_SEND`] does.
pub const NET_SEND: u16 = op(CapKind::Net, CLASS_NET, 6);
/// Receive up to `w1` bytes at `w0` from a stream (`READ`), as [`NODE_RECV`] does; `Eof` at its end.
pub const NET_RECV: u16 = op(CapKind::Net, CLASS_NET, 7);
/// Send one datagram of `w1` bytes at `w0` to the `SockAddr` at `w2` (`WRITE`), whole or not at all.
pub const NET_SENDTO: u16 = op(CapKind::Net, CLASS_NET, 8);
/// Receive one datagram into `w0` (`w1` bytes), its sender at `w2` (0: not told). `READ`.
pub const NET_RECVFROM: u16 = op(CapKind::Net, CLASS_NET, 9);
/// Join the IPv4 group `w0` with a datagram object (`WRITE`).
pub const NET_MCAST_JOIN: u16 = op(CapKind::Net, CLASS_NET, 10);
/// Leave the group `w0`. A live handle is enough.
pub const NET_MCAST_LEAVE: u16 = op(CapKind::Net, CLASS_NET, 11);

/// The one type op `op` of [`CapKind::Net`] is served on, `None` for an op the kind does not have.
pub const fn net_op_type(op: u16) -> Option<crate::cap::CapType> {
    use crate::cap::ty;
    match op {
        NET_CONNECT | NET_LISTEN | NET_DGRAM | NET_GETIP => Some(ty::NET),
        NET_ACCEPT => Some(ty::NET_LISTENER),
        NET_SEND | NET_RECV => Some(ty::NET_STREAM),
        NET_SENDTO | NET_RECVFROM | NET_MCAST_JOIN | NET_MCAST_LEAVE => Some(ty::NET_DATAGRAM),
        _ => None,
    }
}

/// Does op `op` of [`CapKind::Net`] name an address or a port, which a network scope (`caveat::NET`) then judges? An accept names
/// the peer that dialled.
pub const fn net_op_names_address(op: u16) -> bool {
    matches!(op, NET_CONNECT | NET_LISTEN | NET_DGRAM | NET_ACCEPT | NET_SENDTO | NET_MCAST_JOIN)
}

// ── Queue: a NIC queue the caller holds (`ty::NIC_QUEUE`) ──────────────────

/// Take the NIC queue the handle names from the kernel's stack and run it on
/// a pair of rings the caller made (`crate::nic_queue`): `w0` the `Cap<Shm>`
/// of the receive ring (`WRITE`: the kernel fills it), `w1` the one of the
/// transmit ring (`READ`: the kernel drains it). Each region is zero-filled,
/// read-write and physically contiguous (`SHM_KIND_CONTIG`); the kernel lays
/// out an `azos_rings::region::SpscBytes` ring of `nic_queue::SLOT_PAYLOAD`
/// byte slots in each and writes the geometry into its header, so the caller
/// builds both views from the mapping. Needs `READ` and `WRITE` on the queue.
///
/// From the attach on, the stack does not see the queue: what arrives on it is
/// pushed on the receive ring (`nic_queue::DESC_RX`, with its stamp), nothing
/// the stack sends leaves by it, and the caller's frames leave by
/// [`QUEUE_NICQ_KICK`]. The attachment is the caller's process's: any
/// thread of it that holds the queue kicks and detaches. It ends with
/// [`QUEUE_NICQ_DETACH`], either region going away, or the capability it was
/// made with leaving the process (revoked, closed, moved or the exit): no frame
/// is received or sent from then on. `CapStale` for a queue of a NIC that has
/// been replaced (`nic_queue::at_generation`).
///
/// The register form replies `a1` the interface's MAC (`nic_queue::mac_word`),
/// `a2` the slot geometry of both rings (`nic_queue::geometry_word`: the
/// longest frame, then the slot stride) and `a3` the stamps
/// descriptors may carry (`nic_queue::STAMP_SW`, and `STAMP_HW` on a NIC that
/// stamps itself) and the flags granted (`nic_queue::grant_word`). `w2` asks
/// for flags (`nic_queue::ATTACH_FLAGS`); an unknown one is `Invalid`.
///
/// Returns 0, or `CapStale` / `CapKind` / `CapPerms` (the queue or a
/// region), `Invalid` (a region too small for two slots, read-only, shared
/// with a clone or not contiguous), `NoDevice` (no NIC on the interface, or no
/// such queue on it), `Busy` (the queue is attached already), `Refused` (the
/// queue carries the node's own stack or the path the e-stop and the link
/// arrive by: refused and recorded, `Rule::NicQueue`), `Unsupported` (Kconfig `NET_NIC_QUEUES` off).
pub const QUEUE_NICQ_ATTACH: u16 = op(CapKind::Queue, CLASS_DRIVER, 3);
/// Send what the caller pushed on the transmit ring of its attached queue,
/// now (the AF_XDP `sendto` kick): every slot is checked (a transmit
/// descriptor with nothing unknown set, a frame of at least an Ethernet header,
/// at most a slot, whose source is the interface's MAC) and handed to the NIC,
/// and a slot that asked for it (`nic_queue::TX_STAMP`) gets a `DESC_TX_DONE`
/// on the receive ring with its departure stamp. A slot leaves the ring once
/// the NIC took its frame or the kernel refused it: a NIC with no room ends the
/// kick, and the slots it did not take stay for the next one, or for the poller
/// when it drains the ring (`nic_queue::ATTACH_NEED_WAKEUP`). Needs `WRITE`.
/// Returns the frames the NIC took, `NotFound` when the
/// caller's process has no attachment on the queue, `Busy` when another thread of it,
/// or the poller, is draining the ring.
pub const QUEUE_NICQ_KICK: u16 = op(CapKind::Queue, CLASS_NET, 4);
/// Give the queue back to the stack and let go of both rings. Needs `WRITE`.
/// 0, or `NotFound` when the caller's process has no attachment on the queue.
pub const QUEUE_NICQ_DETACH: u16 = op(CapKind::Queue, CLASS_DRIVER, 5);
/// The class that joins the multicast groups of a queue ([`crate::registry::op_class::queue`]).
pub const CLASS_FILTER_STEER: u8 = crate::registry::op_class::queue::FILTER_STEER;
/// Name a multicast group the attached queue receives: `w0` its address
/// (`nic_queue::mac_word`), `w1` 1 to join and 0 to leave. A queue receives
/// every group until the first join and only the groups joined from then on, the
/// NIC's filter permitting (`NetQueue::set_rx_filter`: a hash may let others
/// through). Its own address and broadcast always come. The groups go with the
/// attachment. Needs `WRITE`, and the class the topology's row opens.
/// Returns 0, `Invalid` (not a multicast address, or broadcast), `NotFound` (no
/// attachment of the caller's process, or no such group to leave), `TableFull`
/// (Kconfig `NET_NICQ_GROUPS` joined).
pub const QUEUE_NICQ_FILTER: u16 = op(CapKind::Queue, CLASS_FILTER_STEER, 7);

/// Narrow what an io_ring may submit, for good: nothing gives back what a call
/// took. Needs `WRITE`, from the process that created the ring (`CapPerms` for
/// another holder). `w0` is the mask of allowed opcodes (bit `i` allows opcode
/// `i`), met with the ring's own; a restricted ring allows no opcode of 64 or
/// more. `w1` is [`RING_RESTRICT_F_SLOTS`] or 0. With it, `w2` is the address of
/// `w3` handle words, the only capabilities an entry may name from then on, by
/// their index (`io_ring::SQE_F_SLOT`); 0 of them name none. The other words are
/// 0 ([`RingRestrict::decode`]).
///
/// An entry outside the restriction completes `Refused` with
/// `io_ring::CQE_F_REFUSED` whoever runs the pass, one queued before the call
/// included. The list holds words, not capabilities: a listed handle that is
/// closed or revoked stops resolving.
///
/// Returns 0, or with nothing changed: `Invalid` (a word the layout does not
/// use, more handles than Kconfig `IORING_MAX_SLOTS`), `Fault` (the list),
/// `CapStale` (a word that is no handle), `Refused` (the ring has its list),
/// `Busy` (a pass is running, or an entry is parked: withdraw it with
/// `io_ring::OP_CANCEL`; or, asked for a list, a buffer is registered: give it
/// back with `io_ring::OP_BUF_UNREGISTER`).
pub const QUEUE_RING_RESTRICT: u16 = op(CapKind::Queue, CLASS_CTL, 6);
/// [`QUEUE_RING_RESTRICT`] `w1` bit 0: entries name a capability only by its
/// index in the list `w2`, `w3` give (`SQE_F_SLOT`).
pub const RING_RESTRICT_F_SLOTS: u64 = 1;

/// The words of a [`QUEUE_RING_RESTRICT`], decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RingRestrict {
    /// Allowed opcodes, bit `i` for opcode `i`.
    pub allowed: u64,
    /// Capabilities only by index in the list.
    pub slots: bool,
    /// Address of the list's handle words, 0 without `slots`.
    pub list: u64,
    /// Handle words in the list, 0 without `slots`.
    pub count: u64,
}

impl RingRestrict {
    /// Decode the op's words; `None` for a bit of `w1` or a word that the
    /// layout does not use (the list's two without [`RING_RESTRICT_F_SLOTS`]).
    pub fn decode(w: &[u64; crate::ipc_msg::MSG_WORDS_MAX]) -> Option<Self> {
        let slots = w[1] & RING_RESTRICT_F_SLOTS != 0;
        let used = if slots { 4 } else { 2 };
        if (w[1] & !RING_RESTRICT_F_SLOTS != 0 || w[used..].iter().any(|&a| a != 0)) && !cfg!(feature = "ring-restrict-unused-bit-canary") {
            return None;
        }
        Some(RingRestrict { allowed: w[0], slots, list: w[2], count: w[3] })
    }
}

// ── Endpoint: an endpoint the caller holds ──────────────────────────────────

/// `w0` bit of [`ENDPOINT_DERIVE`]: the server of the endpoint takes open files from a caller that holds the copy.
/// Only the endpoint's own unbadged capability may ask (`MissingPerms` from any other that does not already carry
/// it); a copy of a capability that carries it keeps it. `TRANSFER` says nothing of files.
pub const ENDPOINT_DERIVE_FILES: u64 = 1 << 16;

/// The most caveats [`ENDPOINT_DERIVE`] adds to the inherited chain.
pub const ENDPOINT_DERIVE_CAVEATS_MAX: usize = crate::cap::caveat::CAVEATS_PER_DERIVE_MAX;
const _: () = assert!(3 + ENDPOINT_DERIVE_CAVEATS_MAX <= crate::ipc_msg::MSG_WORDS_MAX);

/// Derive a narrowed, badged copy of the unbadged endpoint capability, with
/// caveats: the copy goes into the caller's table as a child of the source in
/// the warrant tree (revoking the source revokes it) and the call returns its
/// handle. The first reply word is the copy's full 64-bit warrant reference.
/// Needs `DUP` on the source. A kernel-hosted endpoint refuses (only
/// the kernel stamps its badges).
///
/// Descriptor form, seven words: `w0` the rights of the copy (bits 0..8, a
/// subset of the source's), the number of caveats (bits 8..16, at most
/// [`ENDPOINT_DERIVE_CAVEATS_MAX`]), [`ENDPOINT_DERIVE_FILES`] (bit 16) and the
/// badge (bits 32..64, non-zero);
/// `w1` an expiry (absolute ns on the MONO clock, 0 none; the earlier of it
/// and the source's is kept); `w2` the kinds of the caveats, one per byte
/// (`azos_caps::cap::caveat`); `w3..w6` their arguments. A word or a byte
/// past the caveats that is not 0 is `Invalid`, a kind the kernel does not
/// know `CapPerms`. The caveats follow the source's, so the copy is never
/// less restricted than the capability it came from; a kind the resolve does
/// not evaluate (`NODE`) is carried and refuses every use. `DECLASSIFY`
/// (`arg`: the label bits, `ipc_msg::LABEL_*`, at least one and no unknown
/// kind, else `Invalid`; at most one per call) is the exception to "every
/// caveat restricts": it grants, so only a task whose principal is a user may
/// ask for one (`CapPerms` for any other, and with Kconfig `IPC_LABELS`
/// off). The copy is a human's one-shot warrant to let a message that passed
/// through an agent go out with those bits off its label; it is handed to
/// whoever is to use it by MOVE (a copy of one is refused), and the call that
/// presents it spends it.
/// This is the call the RPC server's re-mint (`azos_rpc::session::Remint`)
/// needs to put a verified remote token's caveats (`QUOTA`, `RECEIPT`) on the
/// local capability it lends: `SYS_CAP_DERIVE` can badge and date a copy, not
/// narrow it further. The server issues it for every warrant it derives (its
/// warrant cache is keyed by interface and caveat set; the image profile of
/// `RPCSRV.ELF` lists the op), and refuses a token whose `OP_MASK` or
/// `DECLASSIFY` it could never discharge before it derives.
pub const ENDPOINT_DERIVE: u16 = op(CapKind::Endpoint, CLASS_CTL, 1);

/// Class of `Endpoint`: be one of the tasks that serve it. A capability has it
/// only through an `OP_MASK` that names it, which a grant gives and a derive can
/// keep or drop, never add, except that the root capability of an endpoint with
/// `READ` may name it in a derive; any other capability sends or serves alone.
pub const CLASS_SERVE: u8 = 11;
/// Become one of the tasks that serve the endpoint. Needs `READ` and [`CLASS_SERVE`]
/// in the handle's mask. No word. Returns how many tasks serve it, or `Refused` (no
/// task serves it), `Denied` (the caller is in another Domain than its owner),
/// `Exists` (it serves it already, as the owner does), `Busy` (a live update of the
/// server is open), `Quota` (Kconfig `IPC_GROUP_MAX`).
pub const ENDPOINT_JOIN: u16 = op(CapKind::Endpoint, CLASS_SERVE, 1);
/// Stop being one. As [`ENDPOINT_JOIN`]; `NotFound` for a task that is not one,
/// `Refused` for the owner, `Busy` while it has a call in service.
pub const ENDPOINT_LEAVE: u16 = op(CapKind::Endpoint, CLASS_SERVE, 2);

/// The words of an [`ENDPOINT_DERIVE`], decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EndpointDerive {
    /// The copy's rights (`CapPerms` bits).
    pub rights: u8,
    /// The copy's badge.
    pub badge: u32,
    /// The copy's server takes open files ([`ENDPOINT_DERIVE_FILES`]).
    pub files: bool,
    /// The copy's deadline (absolute ns, 0 none).
    pub expiry_ns: u64,
    /// How many of `kinds` and `args` are caveats.
    pub n: usize,
    /// Caveat kinds, `n` of them; the rest 0.
    pub kinds: [u8; ENDPOINT_DERIVE_CAVEATS_MAX],
    /// Caveat arguments, `n` of them; the rest 0.
    pub args: [u64; ENDPOINT_DERIVE_CAVEATS_MAX],
}

impl EndpointDerive {
    /// Decode the op's words. `None` for a count past
    /// [`ENDPOINT_DERIVE_CAVEATS_MAX`] or a bit the layout does not use (an
    /// unused bit of `w0`, a kind byte or an argument past the count, a word
    /// past the seventh): a caller that set one means something else.
    pub fn decode(w: &[u64; crate::ipc_msg::MSG_WORDS_MAX]) -> Option<Self> {
        const WORDS: usize = 3 + ENDPOINT_DERIVE_CAVEATS_MAX;
        let n = (w[0] >> 8 & 0xFF) as usize;
        if n > ENDPOINT_DERIVE_CAVEATS_MAX || w[0] >> 17 & 0x7FFF != 0 || w[2] >> (8 * n) != 0 {
            return None;
        }
        if w[3 + n..].iter().any(|&a| a != 0) || w[WORDS..].iter().any(|&a| a != 0) {
            return None;
        }
        let mut d = EndpointDerive {
            rights: w[0] as u8,
            badge: (w[0] >> 32) as u32,
            files: w[0] & ENDPOINT_DERIVE_FILES != 0,
            expiry_ns: w[1],
            n,
            kinds: [0; 4],
            args: [0; 4],
        };
        for i in 0..n {
            d.kinds[i] = (w[2] >> (8 * i)) as u8;
            d.args[i] = w[3 + i];
        }
        Some(d)
    }
}

/// What one word of an op is to the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Word {
    /// A handle, a number or flags. A mapping the op makes is at an address the kernel chooses.
    Value,
    /// The address of bytes the op reads, as many as the [`Len`](Word::Len) or [`Handles`](Word::Handles) after it says.
    Reads,
    /// The address of bytes the op writes, at most as many as the [`Len`](Word::Len) after it says.
    Writes,
    /// How many bytes the address before it names.
    Len,
    /// How many 8-byte handle words the address before it names.
    Handles,
    /// The address of a name, read up to its NUL.
    Name,
    /// The address of one record of that many bytes, which the op reads.
    Given(usize),
    /// The address of one record of that many bytes, which the op writes.
    Answer(usize),
    /// Memory the op acts on beyond the call, or whose meaning it changes: an address it keeps or remaps, a region it opens to a
    /// device.
    Place,
}

/// What each word op `op` names is, from `w0` (a word it reserves counts and is judged by the op). `None` for an op with no arm
/// here, which is refused by its number, `Unsupported`, and so is a served one somebody forgot when a word is set. The one list
/// of its kind: the kernel counts the words by it and a program's safe calls build only with the memory it says.
pub const fn op_shape(op: u16) -> Option<&'static [Word]> {
    use Word::*;
    use crate::ipc_msg::MSG_WORDS_MAX;
    use crate::net::SOCKADDR_LEN;
    use crate::syscall_nr::{PORT_WAIT_EVENT_BYTES, STAT_BYTES};
    Some(match op {
        LOG_TRACE_INFO | LOG_TRACE_GET_MASK | LOG_TRACE_REGION_BYTES | LOG_TRACE_MAP
        | DOMAIN_NET_GETIP | DOMAIN_UPTIME | DOMAIN_VDSO_MAP | DOMAIN_INFO | DOMAIN_LABEL | PORT_DESTROY | MEMOBJ_RESTORE
        | MEMOBJ_DESCRIBE
        | NODE_FSYNC | NODE_ACCEPT | NODE_SWAP_ON | NODE_SWAP_OFF | DEVICE_IRQ_ACK | QUEUE_NICQ_KICK | QUEUE_NICQ_DETACH
        | ENDPOINT_JOIN | ENDPOINT_LEAVE | NET_GETIP | NET_ACCEPT => &[],
        LOG_TRACE_SET_MASK | DOMAIN_ADOPT_ORPHANS | DOMAIN_SET_FILTER | DOMAIN_PLEDGE | DOMAIN_MODULE_STARTED | DOMAIN_SUP_GIVE_UP
        | DOMAIN_CHILD_CAP | MEMOBJ_END_DROP | NODE_MCAST_JOIN | NODE_MCAST_LEAVE | NODE_LISTEN | NODE_TRUNCATE
        | DEVICE_DMA_UNMAP | NET_MCAST_JOIN | NET_MCAST_LEAVE => &[Value],
        NODE_SEEK | QUEUE_NICQ_FILTER | DOMAIN_TRIM => &[Value, Value],
        DOMAIN_NARROW => &[Value, Value, Value],
        DOMAIN_CREATE_PORT | DOMAIN_CREATE_ENDPOINT | DOMAIN_WAIT | PORT_BIND | NODE_MMAP | DEVICE_IOPORT_ENABLE
        | DEVICE_MMIO_MAP => &[Value, Value, Value, Value],
        LOG_CONSOLE_WRITE | NODE_BIND | NODE_SEND | NET_DGRAM | NET_SEND => &[Reads, Len],
        NODE_WRITE | NODE_CONNECT | NET_CONNECT | NET_LISTEN => &[Reads, Len, Value],
        NODE_RECV | NET_RECV | DOMAIN_MEMORY => &[Writes, Len],
        DOMAIN_TASKINFO | NODE_READ => &[Writes, Len, Value],
        LOG_CONSOLE_WAIT => &[Writes, Len, Value, Value],
        NODE_SENDTO | NET_SENDTO => &[Reads, Len, Given(SOCKADDR_LEN)],
        NODE_RECVFROM | NET_RECVFROM => &[Writes, Len, Answer(SOCKADDR_LEN)],
        DOMAIN_SOCKET => &[Value, Reads, Len],
        DOMAIN_MODULE_VERIFY => &[Reads, Len, Reads, Len],
        PORT_POLL => &[Answer(PORT_WAIT_EVENT_BYTES)],
        MEMOBJ_ACQUIRE => &[Answer(MEMOBJ_INFO_BYTES)],
        NODE_STAT => &[Answer(STAT_BYTES)],
        NODE_STATAT => &[Name, Answer(STAT_BYTES)],
        NODE_STATFS => &[Name, Writes, Len],
        NODE_READDIR => &[Name, Value, Writes, Len],
        NODE_MKDIRAT => &[Name],
        NODE_OPENAT | NODE_SUBDIR | NODE_UNLINKAT | NODE_TRUNCATEAT => &[Name, Value],
        NODE_SETTIMESAT => &[Name, Value, Value],
        NODE_RENAMEAT => &[Name, Name, Value],
        DOMAIN_CLEAR_THREAD_ON_EXIT | DOMAIN_SET_THREAD_POINTER => &[Place],
        DOMAIN_MPROTECT => &[Place, Len, Value],
        DOMAIN_MODULE_MAP_X => &[Value, Place, Len],
        DEVICE_DMA_MAP => &[Place, Value],
        QUEUE_NICQ_ATTACH => &[Place, Place, Value],
        // Judged by their own decoders, or by their number alone.
        QUEUE_RING_RESTRICT => &[Value, Value, Reads, Handles, Value, Value, Value, Value],
        ENDPOINT_DERIVE | DOMAIN_HANDOVER => &[Value; MSG_WORDS_MAX],
        _ => return None,
    })
}

/// How many words op `op` names ([`op_shape`]); [`OP_UNLISTED`] for an op it does not list.
pub const fn op_words(op: u16) -> usize {
    match op_shape(op) {
        Some(shape) => shape.len(),
        None => OP_UNLISTED,
    }
}

/// What [`op_words`] says of an op it does not list: more words than any call has.
pub const OP_UNLISTED: usize = usize::MAX;

/// Is every word past the ones `op` names zero? The kernel answers `Invalid`
/// otherwise. Canary `unused-words-ignored-canary`: always.
pub const fn unused_words_zero(op: u16, w: &[u64; crate::ipc_msg::MSG_WORDS_MAX]) -> bool {
    let mut set = 0u64;
    let mut i = op_words(op);
    while i < w.len() {
        set |= w[i];
        i += 1;
    }
    set == 0 || cfg!(feature = "unused-words-ignored-canary")
}

const _: () = {
    use crate::registry::op_class::{device, net, queue};
    assert!(
        device::ESCAPE == CLASS_ESCAPE && queue::ESCAPE == CLASS_ESCAPE && net::ESCAPE == CLASS_ESCAPE,
        "the registry names the escape class by its number, since host suites read it without this file"
    );
};
