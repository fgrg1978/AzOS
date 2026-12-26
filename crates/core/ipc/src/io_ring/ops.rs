// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the ring asks of the kernel: one hook per effect, registered once at boot.

use super::*;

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
    /// does, record a refusal as it does, and queue the bytes of `data` on the
    /// socket WITHOUT waiting (no ARP or window wait): `Ok(bytes queued)`,
    /// `Ok(0)` for a closed window, `Err` for a refusal. `label` answers the provenance of the bytes, what the
    /// owner had read when it published the entry or since. It is asked once they are copied out of `data`.
    pub net_send:      fn(owner_tid: u32, cap: u64, data: SharedWindow<'_>, label: &dyn Fn() -> u32) -> OpResult,
    /// `NODE_RECV` below the trap: resolve the `Cap<Socket>` handle `cap` in
    /// `owner_tid`'s table (`READ`) as the typed call does, record a refusal as
    /// it does, and take at most `buf.len()` bytes off the socket into `buf` WITHOUT
    /// waiting: `Ok(bytes)`, `Ok(0)` for nothing queued, `Ok(-1)` for a socket
    /// that cannot receive, `Ok(Eof)` once a stream has ended, `Err` for a
    /// refusal. `arrived` is told the label of the bytes before any of them is in `buf`.
    pub net_recv:      fn(owner_tid: u32, cap: u64, buf: SharedWindow<'_>, arrived: &dyn Fn(u32)) -> OpResult,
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
    /// and move at most `buf.len()` bytes between the descriptor and `buf`. `Err` for
    /// a refusal, `Ok` with the byte count or the typed call's own code.
    pub file_io:       fn(owner_tid: u32, cap: u64, place: azos_abi::fs::Place, write: bool, buf: SharedWindow<'_>) -> OpResult,
    /// Sectors of partition `badge - 1` (`OP_BLOCK_READ` / `OP_BLOCK_WRITE`),
    /// the capability and containment already checked: resolve `sector`
    /// (relative to the partition, `buf.len() / 512` of them) to the device, refuse
    /// and record a run outside the partition, and move the bytes between
    /// the device and `buf`. `Ok(buf.len())` for the run done, `Err` for a refusal.
    pub block_io:      fn(badge: u32, write: bool, sector: u64, buf: SharedWindow<'_>) -> OpResult,
    /// [`OP_BLOCK_READ`] / [`OP_BLOCK_WRITE`] as a QUEUED request (Kconfig
    /// `IORING_ASYNC`), the capability, containment and window already
    /// checked: resolve the run as `block_io` does (a run outside the
    /// partition is refused and recorded: [`BlockStart::Refused`]) and put it
    /// on the block request layer WITHOUT starting the device and without
    /// sleeping. The kernel owns the request's bounce buffer (a write's
    /// bytes are copied out of `buf` now), so the ring page is never lent to
    /// the device and a ring destroyed meanwhile cannot hand it a freed frame.
    /// `deadline` is the pass's own (absolute, monotonic, 0 for none), not yet reached: what
    /// ring 3 asks for. The time the device orders by is the kernel's to decide.
    /// [`BlockStart::Full`] when the layer has no slot for it now: the entry
    /// waits for one. [`BlockStart::Unqueueable`] when the layer never takes it
    /// (no queue on this board, a run longer than one device command): the
    /// worker's pass then runs `block_io`.
    /// [`BlockStart::Dirty`] for a READ whose range the filesystem's
    /// write-back cache holds unwritten: queueing it would start a read of
    /// stale sectors, and writing them first waits for the device, so a pass
    /// that is not the worker's hands the entry over and the worker's
    /// `block_io` writes them back, then reads.
    pub block_start:   fn(owner_tid: u32, badge: u32, write: bool, sector: u64, buf: SharedWindow<'_>, deadline: u64) -> BlockStart,
    /// May a block entry of the ring owned by `owner_tid` reach the block layer at all? A real-time owner's is refused and recorded, whoever runs the pass: the worker and the poller are fair, so queueing or handing off its entry would put the owner's block I/O behind a fair task. `Err` is the entry's errno, asked before the entry is queued or handed off.
    pub block_gate:    fn(owner_tid: u32, write: bool, sector: u64) -> Result<(), i32>,
    /// Has the request `token` ended? `None` while it is queued or in the
    /// device. Otherwise the request is collected (its slot freed), a read's
    /// bytes are copied to `out`, and the entry's result is answered:
    /// the length, or a negative errno when the device failed it. Never waits.
    pub block_poll:    fn(token: u32, out: SharedWindow<'_>) -> Option<i32>,
    /// The ring that parked `token` is gone: nobody will ask for its answer.
    /// Takes no lock a caller may not hold and frees nothing (the table lock
    /// of the ring table is held, interrupts off): the worker drains it
    /// ([`IoRingOps::block_service`]).
    pub block_orphan:  fn(token: u32),
    /// The io_ring worker's turn at the queued block requests, a task that may
    /// sleep: start what is queued, sleep until the oldest request is over and
    /// collect it. Frees what orphaned requests held. `held`: an entry waits for
    /// a slot, so with no request to wait for (the slots are other submitters')
    /// it sleeps until one is given back, or a moment. Answers whether to look again: a request is
    /// still queued or in the device, or `held` after a sleep. With nothing
    /// queued and nothing held it is a load and returns `false`.
    pub block_service: fn(held: bool) -> bool,
    /// Has the time counter reached `deadline_ns`, rounded up to a tick as
    /// `SYS_SLEEP_UNTIL` rounds it? [`OP_TIMER`]'s clock.
    pub deadline_reached: fn(deadline_ns: u64) -> bool,
    /// The clock offsets and the monotonic time in nanoseconds, read together: what an [`OP_TIMER`] on `REAL` or `BOOT` converts its deadline with.
    pub clock_now: fn() -> (azos_abi::time::ClockOffsets, u64),
    /// Read the `u32` at byte `offset` of the region the `Cap<Shm>` handle
    /// `shm_cap` names in `owner_tid`'s table (`READ`): `Ok(value)`, or `Err`
    /// with the typed call's errno for a refused handle or an offset outside
    /// the region or not 4-aligned. Re-resolved on every look, so a revoked
    /// capability ends a parked wait.
    pub notify_word:   fn(owner_tid: u32, shm_cap: u64, offset: u32) -> Result<u32, i32>,
    /// [`OP_FSYNC`] below the trap: resolve the `Cap<File>` handle `cap` in
    /// `owner_tid`'s table as `NODE_FSYNC` does (any permission), and
    /// ASK the filesystem's flusher for a flush of every write queued so far.
    /// Never waits on the device. `Ok(ticket)` to wait for with
    /// [`IoRingOps::fsync_done`], `Err` for a refusal.
    pub file_fsync:    fn(owner_tid: u32, cap: u64) -> OpResult64,
    /// Has the flush `ticket` names completed? `None` while it runs, `Some(0)`
    /// once durable, `Some(-errno)` when it failed.
    pub fsync_done:    fn(ticket: u64) -> Option<i32>,
    /// May the running task enter the block layer? `false` for a real-time
    /// task (RT only enqueues). Asked once per submit or poller
    /// pass; with Kconfig `IORING_ASYNC` the file entries of a task that may
    /// block still go to the worker ([`IoRingOps::file_inline`]) and its block
    /// entries are queued or go there too, so this decides nothing for them.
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
    /// its file entries with `Contained` instead of running them.
    pub handoff_kick:  Option<fn()>,
    /// [`OP_BUF_REGISTER`]: resolve the `Cap<Shm>` handle `shm_cap` in
    /// `owner_tid`'s table (`READ | WRITE | MAP`) as a map does and record a
    /// refusal as it does; require that the owner maps the object, that it is
    /// an anonymous or contiguous read-write object the kernel can reach, not
    /// purged, with no frame a clone shares, and that `[offset, offset + len)`
    /// lies in one physically contiguous run of it; then pin the object (a
    /// kernel reference, and one of the owner's Domain, which goes on paying
    /// for the object or borrowing it while the pin lives, whatever it
    /// unmaps; not a `MemObj` slot) and answer its packed reference
    /// and the kernel address of byte `offset`. `Err` is the entry's refusal.
    pub buf_pin:       fn(owner_tid: u32, shm_cap: u64, offset: u32, len: u32) -> Result<PinnedBuf, i32>,
    /// Give back the pin [`IoRingOps::buf_pin`] took on `r` for the Domain `holder`. Takes the object
    /// table's lock: never called with the ring table's lock held.
    pub buf_unpin:     fn(r: u32, holder: u32),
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
    /// `label` is the label of the data the entry works on: the interface and its effects are judged on it.
    pub idl_call:      fn(owner_tid: u32, ep: u64, req: &[u64; CALL_WORDS], n: usize, deadline: u64, label: u32, rep: &mut [u64; CALL_WORDS]) -> Result<(), i32>,
    /// `NODE_ACCEPT` below the trap: resolve the listener `cap` in `owner_tid`'s
    /// table (`READ`) as the typed call does, then take one waiting connection, stamp it the owner's and mint its
    /// `Cap<Socket>` into the owner's table: `Some(Ok(handle))`, `None` when no
    /// connection is waiting (the entry parks), `Some(Err)` for a refusal
    /// (containment, a full table). Never waits.
    pub net_accept:    fn(owner_tid: u32, cap: u64) -> Option<Result<u64, i32>>,
    /// `NODE_CONNECT` below the trap: resolve `cap` (`WRITE`, containment) and
    /// its owner stamp, and START a connect to `req`'s peer without waiting:
    /// `Ok(0)` done (a datagram socket), `Ok(a)` with `a > 0` a handshake
    /// running that `a` names (the entry parks), `Ok` with a negative status
    /// for the stack's refusal (the egress gate), `Err` for a refusal before
    /// anything was started. `label` as in [`Self::idl_call`], for the egress gate.
    pub net_connect:   fn(owner_tid: u32, cap: u64, req: &azos_abi::net::ConnectReq, label: u32) -> OpResult,
    /// A look at the connect `attempt` names: `None` while its handshake runs
    /// and `deadline_ns` (`u64::MAX`: none of its own) has not passed; else
    /// `Some(Ok(0))` connected, `Some(Ok(TimedOut))` past the deadline (that
    /// attempt given up), `Some(Ok(-1))` refused, reset or no longer the
    /// socket's connect, `Some(Err)` for a handle that no longer resolves.
    /// The look and the deadline act on that attempt only.
    pub net_connect_poll: fn(owner_tid: u32, cap: u64, deadline_ns: u64, attempt: u32) -> Option<OpResult>,
    /// `DOMAIN_WAIT` on a child's handle below the trap, without waiting: resolve `domain` (`READ`) in `owner_tid`'s
    /// table as the typed call does, a refusal recorded as it does, and take that child's exit notice: `Some(Ok(note))`
    /// once per child, `None` while it runs, `Some(Err)` for a refused handle or a Domain with no child of the owner.
    pub child_note:    fn(owner_tid: u32, domain: u64) -> Option<OpResult>,
}

/// What [`IoRingOps::buf_pin`] answers: the pinned object's packed reference
/// (non-zero), the key of the Domain it counts for and the kernel (direct-map) address of the registered range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedBuf {
    pub r: u32,
    pub holder: u32,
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
    /// Every slot of the request layer it could take is held: one frees as a request ends.
    Full,
    /// The request layer never takes this run.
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

/// The table registered at boot. The one read of [`OPS`].
#[inline(always)]
pub(super) fn ops_table() -> Option<&'static IoRingOps> {
    // SAFETY: a copy-out read of a word that is not written while tasks run.
    unsafe { OPS }
}

/// Register the IO ring dispatch table. The kernel calls it once at boot,
/// before any task runs; until then [`io_ring_submit`] returns
/// [`IO_ERR_NO_OPS`].
pub fn io_ring_register_ops(ops: &'static IoRingOps) {
    // SAFETY: boot-time registration, before any task runs; no reader exists yet.
    unsafe { OPS = Some(ops); }
}

/// Unregister the op table, as the kernel runs. Host tests only: every test
/// that submits registers `TEST_OPS` itself, under the crate-wide serial lock.
#[cfg(test)]
pub fn __io_ring_unregister_ops_for_tests() {
    // SAFETY: host tests only, under the crate-wide serial lock; no pass is running.
    unsafe { OPS = None; }
}
