// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring table: create, destroy, charge, port link and owner exit.

use super::*;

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
    /// flag keeps the backing pages live until the pass releases its claim.
    pub in_flight: bool,
    /// Closed to new claims, by its owner or the owner's exit. [`finish_orphan`] gives the page and the slot back once
    /// the owner's unmap and the pass that holds the claim are both over, whichever ends last. Every change of
    /// `active`, `in_flight` and `orphaned` is made under the table lock.
    pub orphaned: bool,
    /// Generation of the ring in this slot: stamped by
    /// `io_ring_create`, 0 once the slot is reusable.
    ///
    /// A `Cap<IoRing>` stores `(slot, generation)` and resolves only while the
    /// slot is active and carries that generation, so a capability to a
    /// destroyed ring never reaches the next ring at its index, in any task's
    /// table. Cleared with the slot by `IoRingState::empty()` in
    /// `io_ring_destroy`, `io_ring_release_all` and, for an orphan, in
    /// `Claim::release` when its pass ends: an orphaned slot keeps its generation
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
    /// The Domain the ring was made for, and with `charged` the page and the
    /// entry charged to: what is given back, whatever has become of the owner's task
    /// slot by then (a ring caught in flight is freed after the owner exited).
    pub charge_key: u32,
    /// Pages of the run at `phys_addr`: what a free gives back and the owner was charged.
    pub pages: u32,
    /// The event port this ring is bound to as a source (`PORT_BIND`,
    /// type 1), or `PortLink::NONE`. A pass that wrote at least one completion
    /// reads it when its claim is released and signals that port after the
    /// table lock is dropped ([`Claim::release`]).
    pub link: PortLink,
    /// [`io_ring_flush_posted`] found the ring in flight: the pass holding
    /// the claim may have reaped before the flush ended, so the claim's
    /// release reaps once more ([`Claim::release`]).
    pub reap_again: bool,
    /// [`io_ring_worker_pass`] or a submit found the ring in flight: the claim's release
    /// wakes the worker if the pass left it entries to run.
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
            pages: 0,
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
pub(super) struct IoRingTable {
    pub(super) rings: [IoRingState; MAX_IO_RINGS],
    /// Entry `i` is the generation index `i`'s *next* create will stamp.
    /// Starts at 1 (`0` doubles as the mid-sweep marker), never reset by an
    /// ordinary release — only by that slot's own targeted wrap sweep. See
    /// `objref`'s module doc ("Per-slot generations...").
    next_gen: [u32; MAX_IO_RINGS],
    /// Bumped when the slot wraps. With the generation it names one incarnation, which a rollback needs after a wrap.
    pub(super) epoch: [u32; MAX_IO_RINGS],
    /// `(from, to)` while a [`RingsJoin`] lives: a ring made in the Domain `from` is charged to `to`.
    joined: (u32, u32),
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

pub(super) static IO_RINGS: SpinLock<IoRingTable> = SpinLock::new(IoRingTable {
    rings: [EMPTY_RING; MAX_IO_RINGS],
    next_gen: [1u32; MAX_IO_RINGS],
    epoch: [0u32; MAX_IO_RINGS],
    joined: (0, 0),
});

/// What a vacated slot leaves for after the table lock is dropped: its pages,
/// which a large ring has many of, the worker's block requests to drain, and
/// the objects its registered buffers pinned to give back. The pins cannot be given back under the table lock: that
/// takes the object table's lock, whose holders may be waiting on an interrupt
/// (a revoke that unmaps on every hart) this hart, with interrupts off, would
/// never take.
#[must_use = "the ring's pages are freed by `finish`"]
pub(super) struct Drain {
    /// Where the ring's pages are and how many; 0 for none.
    pages: (usize, u32),
    blocks: bool,
    /// The object and the Domain of each ([`PinnedBuf`]).
    pins: [(u32, u32); RING_MAX_REGBUFS],
}

impl Drain {
    pub(super) const NONE: Self = Self { pages: (0, 0), blocks: false, pins: [(0, 0); RING_MAX_REGBUFS] };

    /// Free the pages, give the pins back and wake the worker if it has requests
    /// to drain. No table lock held.
    pub(super) fn finish(self) {
        if self.pages.1 != 0 {
            free_ring(self.pages.0, self.pages.1);
        }
        if let Some(ops) = ops_table() {
            for (r, holder) in self.pins {
                if r != 0 {
                    (ops.buf_unpin)(r, holder);
                }
            }
            if self.blocks {
                kick_worker(ops);
            }
        }
    }
}

/// Slot `i` is being vacated: the worker's hand-off and flush flags end with it, and its parked block entries will never be asked for
/// their answer, so the requests they name go to the worker to drain
/// ([`IoRingOps::block_orphan`]) and the set is emptied; its registered buffers
/// are emptied too, their pins and the ring's pages left in the result for [`Drain::finish`].
///
/// A request that is queued or in the device keeps a slot of the block request
/// layer until somebody collects it; a ring that dies with one would hold it
/// for good.
///
/// `state` is a live or orphaned slot no pass holds (its claim's own release clears `in_flight` first).
pub(super) fn vacate_resources(state: &mut IoRingState) -> Drain {
    debug_assert!(!state.in_flight, "ring {} vacated under a pass", state.ring_id);
    let i = state.ring_id as usize;
    BLOCK_PARKED[i].store(false, Ordering::SeqCst);
    left::set_owner_slot(i, None);
    rt_writer::clear(i);
    if !cfg!(feature = "ioring-vacate-keeps-handoff-canary") {
        #[cfg(test)]
        VACATE_GAP.run(true);
        HANDOFF[i].store(false, Ordering::SeqCst);
        HANDOFF_TAIL[i].store(0, Ordering::SeqCst);
        WAITED[i].store(0, Ordering::Relaxed);
        FLUSH_PARKED[i].store(false, Ordering::SeqCst);
        set_child_waiter(i, 0);
        CHILD_ENDED[i].store(false, Ordering::SeqCst);
    }
    let mut out = Drain::NONE;
    let pages = (state.phys_addr, state.pages);
    let Some((parked, regs)) = idle_sets(state) else { return out };
    out.pages = pages;
    // Canary `ioring-regbuf-leak-canary`: the pins are forgotten with the slot.
    if !cfg!(feature = "ioring-regbuf-leak-canary") {
        for (pin, b) in out.pins.iter_mut().zip(regs.e.iter()) {
            *pin = (b.r, b.holder);
        }
    }
    *regs = RegBufSet::EMPTY;
    if parked.n == 0 {
        return out;
    }
    if let Some(ops) = ops_table() {
        for p in parked.e.iter() {
            if let ParkedOn::Block { token, .. } = p.on {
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

/// Places of the ring table only a program that owns no ring may take, and the kernel (Kconfig `IORING_RESERVED_SLOTS`).
pub const IO_RINGS_RESERVED: usize = azos_limits::IORING_RESERVED_SLOTS;

/// Allocate a new io_ring. Returns (ring_id, phys_addr) or None.
///
/// A slot that [`io_ring_release_all`] left `orphaned` is not free. A task that
/// dies with N rings in flight keeps those N slots out of the `MAX_IO_RINGS`
/// pool until their submit passes end, when [`Claim::release`] frees each slot
/// and its page. A ring its owner closed under a pass counts against the owner until then.
pub fn io_ring_create(owner_task: usize) -> Option<(u32, usize)> {
    create_core(owner_task, &RING_GEOMETRY).ok().map(|(r, phys, _)| (LAYOUT.idx(r), phys))
}

/// [`io_ring_create`], answering the packed `(index, generation)` reference of
/// the new ring (the value a `Cap<IoRing>` stores) and its page.
pub fn io_ring_create_ref(owner_task: usize) -> Option<(u32, usize)> {
    create_core(owner_task, &RING_GEOMETRY).ok().map(|(r, phys, _)| (r, phys))
}

#[cfg(test)]
pub(super) static FREE_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

/// Give a ring's run back. No slot names it.
fn free_ring(phys: usize, pages: u32) {
    #[cfg(test)]
    FREE_GAP.run(true);
    let at = azos_mm::addr::PhysAddr::new(phys);
    match pages {
        1 => azos_mm::pmm::free_page(at),
        n => azos_mm::pmm::free_run(at, n as usize),
    }
}

/// The create body: `(packed reference, phys, wrap epoch)`. `Full` when the table has no place for the owner, `NoMem` when the
/// pages or their charge are refused.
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
pub(super) fn create_core(owner_task: usize, geo: &Geometry) -> Result<(u32, usize, u32), IoRingCapError> {
    let pages = ring_pages(geo) as u32;
    // The ring's pages count against its creator's budget when
    // the creator is the calling process; freeing it gives the charge back
    // (`uncharge_owner`).
    let charged = azos_sched::current_proc_tid() as usize == owner_task;
    // One run, so the kernel reaches the arrays through one address.
    let page = match azos_mm::pmm::alloc_run_zone(azos_mm::zone::Zone::Ring, pages as usize) {
        Ok(p) => p,
        Err(_) => return Err(IoRingCapError::NoMem),
    };
    let phys = page.as_usize();
    let mut refused = IoRingCapError::Full;

    // Snapshot the creator's privilege *before* taking the table lock —
    // `current_user_pt()` reads scheduler state and we want the critical
    // section to stay short and free of foreign locks.
    let privileged = azos_sched::current_user_pt() == 0;
    let owner_slot = u32::try_from(owner_task).ok().and_then(azos_sched::idx_for_tid);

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
        let held = rings.iter().filter(|r| (r.active || r.orphaned) && r.owner_task == owner_task).count();
        if held >= MAX_IO_RINGS_PER_TASK {
            break 'pass;
        }
        let key = bill_key(&rings, owner_task);
        let taken = |r: &IoRingState| r.active || r.orphaned;
        let free = rings.iter().zip(&rings.next_gen).filter(|(r, gen)| !taken(r) && **gen != 0).count();
        let made_for = rings.iter().filter(|r| taken(r)).map(|r| (r.owner_task, r.charge_key));
        if !crate::port::may_take(owner_task, key, free, IO_RINGS_RESERVED, made_for) {
            break 'pass;
        }
        for i in 0..MAX_IO_RINGS {
            // Free means neither active nor orphaned, and not this call's own
            // slot mid-sweep (`next_gen[i] != 0`). An orphaned slot's
            // owner died while a submit pass held it: that pass is still
            // writing into its page, and `Claim::release` frees the page and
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
                        rings.epoch[i] = rings.epoch[i].wrapping_add(1);
                        rings.next_gen[i] = 1;
                        continue 'pass;
                    }
                };
                // In the hold that publishes it: [`io_ring_rekey`] finds the ring charged and in the table, or neither.
                if charged && !charge_rings(key, 1, pages) {
                    refused = IoRingCapError::NoMem;
                    break 'pass;
                }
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
                    charge_key: key,
                    pages,
                    sqpoll_idle_ms: 0,
                    link: PortLink::NONE,
                    reap_again: false,
                    kick_on_release: false,
                };
                // A new ring starts with nothing parked. Slot `i` was neither
                // active nor orphaned under this lock, so no pass holds it.
                if let Some((parked, _)) = idle_sets(&mut rings[i]) {
                    *parked = ParkedSet::EMPTY;
                }
                unrestricted(i);
                left::set_owner_slot(i, owner_slot);
                // Zero-init the ring (alloc_page already zeroes, but be explicit).
                // SAFETY: `phys` is a freshly allocated PMM page, exclusively
                // owned by this slot, which we hold the table lock over.
                unsafe {
                    // `phys` is PHYSICAL; the kernel writes the ring through its own
                    // view of that page — identity on riscv64, upper half on aarch64.
                    let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
                    SQ_HEAD[i].store(0, Ordering::Relaxed);
                    set_entries(i, geo);
                    (*ring).sq_head.store(0, Ordering::Relaxed);
                    (*ring).sq_tail.store(0, Ordering::Relaxed);
                    (*ring).cq_head.store(0, Ordering::Relaxed);
                    (*ring).cq_tail.store(0, Ordering::Relaxed);
                    (*ring).sq_flags.store(0, Ordering::Relaxed);
                    (*ring).geometry = *geo;
                    (*ring).header.store(azos_abi::io_ring::IO_RING_VERSION.to_word(), Ordering::Release);
                }
                return Ok((LAYOUT.pack(i as u32, gen), phys, rings.epoch[i]));
            }
        }
        break 'pass;
    }
    // Quota reached, no free slot, or refused during a sweep: the page goes back.
    free_ring(phys, pages);
    Err(refused)
}

/// Include every ring still charged to the Domain in the exec budget reset.
/// Hold the table through the store so a worker finishing a close cannot
/// discharge between the count and the reset.
pub fn io_ring_with_charged_pages(key: u32, sink: &mut dyn FnMut(u32)) {
    let rings = IO_RINGS.lock_irqsave();
    sink(rings.iter().filter(|r| r.charged && r.charge_key == key).map(|r| r.pages).sum());
}

/// A ring's page was freed; give the charge back to its creator
/// if it was charged. Any task's context: the discharge is posted to the
/// creator (`mm_discharge_tid`), which folds it in at its next charge.
pub(super) fn uncharge_owner(state: &IoRingState) {
    if state.charged {
        give_back_rings(state.charge_key, 1, state.pages);
    }
}

/// Kernel memory a ring keeps for its creator's Domain: its table entry.
pub(super) const RING_KMEM_BYTES: u64 = core::mem::size_of::<IoRingState>() as u64;

/// The Domain a new ring is charged to: its owner's, or the one that is joining. Stored in the ring to give back to it.
fn bill_key(rings: &IoRingTable, owner_task: usize) -> u32 {
    // By Domain, as it goes back: a ring outlives an exec's address space, so its pages are in no space's bill.
    let own = crate::cap_store::domain_key_of(owner_task as u32);
    if own == rings.joined.0 { rings.joined.1 } else { own }
}

/// Charge `count` rings of `pages` pages in all: the pages to the frame budget and the entries to the kernel-memory ledger, all or
/// nothing. The table lock may be held.
fn charge_rings(key: u32, count: u32, pages: u32) -> bool {
    if !azos_sched::mm_charge_domain(key, pages) {
        return false;
    }
    let charged = crate::cap_store::kmem_charge_atomic(key, crate::cap_store::KMEM_IO_RING, RING_KMEM_BYTES * u64::from(count));
    if !charged {
        azos_sched::mm_discharge_domain(key, pages);
    }
    charged
}

fn give_back_rings(key: u32, count: u32, pages: u32) {
    azos_sched::mm_discharge_domain(key, pages);
    crate::cap_store::kmem_discharge(key, crate::cap_store::KMEM_IO_RING, RING_KMEM_BYTES * u64::from(count));
}

/// The process `tid`, the last one of the Domain `from`, is about to join the Domain `to`: its rings are charged to `to` from here
/// on, those it makes while the answer lives too, and closing one gives back there. `None`, and nothing changed: `to` has no room
/// for them. A join that is given up needs no way back when the process ends, which closes them.
#[cfg(feature = "driver-swap")]
pub fn io_ring_rekey(tid: u32, from: u32, to: u32) -> Option<RingsJoin> {
    let mut rings = IO_RINGS.lock_irqsave();
    let moves = |r: &IoRingState| r.charged && r.owner_task == tid as usize && r.charge_key == from;
    let (count, pages) = rings.iter().filter(|r| moves(r)).fold((0, 0), |(n, p), r| (n + 1, p + r.pages));
    if count != 0 && !charge_rings(to, count, pages) {
        return None;
    }
    for r in rings.iter_mut().filter(|r| moves(r)) {
        r.charge_key = to;
    }
    if count != 0 {
        give_back_rings(from, count, pages);
    }
    rings.joined = (from, to);
    Some(RingsJoin(()))
}

/// [`io_ring_rekey`]: dropped once the process is in its new Domain.
#[cfg(feature = "driver-swap")]
#[must_use = "a ring made before the join would be charged to the Domain that ends"]
pub struct RingsJoin(());

#[cfg(feature = "driver-swap")]
impl Drop for RingsJoin {
    fn drop(&mut self) {
        IO_RINGS.lock_irqsave().joined = (0, 0);
    }
}

/// Table slot of a ring id that has passed `ring_id < MAX_IO_RINGS`, masked
/// against Spectre v1 (`azos_limits::nospec`): the ids reach here from ring 3
/// (the raw `SYS_RING_*` ids and the index half of a packed reference), and the
/// plain branch alone can be speculated past.
#[inline(always)]
pub(super) fn ring_slot(ring_id: u32) -> usize {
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
pub(super) fn live_index(rings: &[IoRingState; MAX_IO_RINGS], r: u32) -> Result<usize, IoRingCapError> {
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
/// on a busy ring may retry; the pass is bounded by the submission queue.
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

/// Close live ring `r` on behalf of `tid`: no pass can start on it, and its page leaves the owner's address space
/// (`unmap`, no lock of this module held). A pass in flight keeps the page and frees it as it ends.
///
/// `Stale` for a reference to another ring; `Closed` when the page is mapped and `tid` is not the owner: the PTE is in
/// the owner's address space, which `unmap` cannot reach from another task ([`IoRingState::user_va`]).
pub fn io_ring_destroy_mapped_ref(
    r: u32,
    tid: u32,
    unmap: fn(va: usize, phys: usize, pages: usize),
) -> Result<(), IoRingCapError> {
    close_mapped(r, None, tid, unmap)
}

/// Undo the create of ring `r`, which no capability names. Only the incarnation `epoch` names: a ring that reused the
/// generation after a wrap is another's.
/// Canary `create-rollback-epochless-canary`: the generation alone is compared.
pub fn io_ring_destroy_mapped_created(
    r: u32,
    epoch: u32,
    tid: u32,
    unmap: fn(va: usize, phys: usize, pages: usize),
) -> Result<(), IoRingCapError> {
    close_mapped(r, Some(epoch), tid, unmap)
}

fn close_mapped(
    r: u32,
    epoch: Option<u32>,
    tid: u32,
    unmap: fn(va: usize, phys: usize, pages: usize),
) -> Result<(), IoRingCapError> {
    let mut rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    if epoch.is_some_and(|e| e != rings.epoch[i]) && !cfg!(feature = "create-rollback-epochless-canary") {
        return Err(IoRingCapError::Cap(CapError::Stale));
    }
    let state = &mut rings[i];
    if state.user_va != 0 && state.owner_task != tid as usize {
        return Err(IoRingCapError::Closed);
    }
    left::close(state);
    state.active = false;
    state.orphaned = true;
    let (poller, link) = (state.poller_tid, state.link);
    let (va, phys, pages) = (state.user_va, state.phys_addr, state.pages);
    if va != 0 {
        drop(rings);
        unmap(va, phys, pages as usize);
        rings = IO_RINGS.lock_irqsave();
        // Still this ring: a slot with an address recorded is not given back.
        rings[i].user_va = 0;
    }
    let drain = finish_orphan(&mut rings[i]);
    drop(rings);
    if let Some(d) = drain {
        d.finish();
    }
    sqpoll_wake(poller);
    post_gone((link, r), CODE_REVOKED);
    Ok(())
}

/// Give a closed ring's charge and slot back, table lock held; its pages are the result's to free. `None` while its owner's unmap or a pass still
/// has the page: the one that ends last calls again and finds both gone.
pub(super) fn finish_orphan(state: &mut IoRingState) -> Option<Drain> {
    if state.in_flight || state.user_va != 0 {
        return None;
    }
    uncharge_owner(state);
    let drain = vacate_resources(state);
    *state = IoRingState::empty();
    Some(drain)
}

/// The destroy body, table lock held. `empty()` clears the generation.
///
/// Refuses a ring whose page is mapped in user space (`user_va != 0`): see
/// [`IoRingState::user_va`]. [`io_ring_destroy_mapped_ref`] is the one destroy
/// that takes such a ring.
fn destroy_locked(state: &mut IoRingState, poller: &mut u32, drain: &mut Drain) -> bool {
    if !state.active || state.in_flight || state.user_va != 0 { return false; }
    left::close(state);
    uncharge_owner(state);
    *poller = state.poller_tid;
    *drain = vacate_resources(state);
    *state = IoRingState::empty();
    true
}
#[cfg(test)]
pub(super) static VACATE_GAP: crate::port_link::TestHook = crate::port_link::TestHook::new();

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
        // SAFETY: a ring's page is freed only after its slot was emptied under
        // the table lock, held here; the two words are atomics.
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
/// [`Claim::release`] frees it when that pass ends. The window is unobservable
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
            if state.owner_task != tid as usize || !(state.active || state.orphaned) {
                continue;
            }
            // The charge goes back now, of a ring still being closed too: the Domain can outlive the owner (a thread's
            // exec takes the process over), and the owner's slot may be reused before a pass ends.
            // Canary `io-ring-exit-keeps-charge-canary`.
            if !cfg!(feature = "io-ring-exit-keeps-charge-canary") {
                uncharge_owner(state);
            }
            state.charged = false;
            if !state.active {
                continue;
            }
            left::owner_ended(i);
            pollers[i] = state.poller_tid;
            state.active = false;
            state.orphaned = true;
            // The dead address space needs no unmap.
            state.user_va = 0;
            finish_orphan(state)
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

/// Wipe the ring table **without** returning pages to the allocator. Host-test
/// hygiene only — the suite shares one static `IO_RINGS`, and going through
/// `free_page` here would corrupt the free-counting the orphan test relies on
/// (the test allocator is reset separately). Never built into the kernel: a
/// reachable "destroy every ring on the board" entry point is precisely what
/// a ring's capability exists to prevent.
#[cfg(test)]
pub fn __io_ring_reset_for_tests() {
    WORKER.store(0, Ordering::Relaxed);
    for lent in LENT.iter() { lent.store(false, Ordering::SeqCst); }
    let mut rings = IO_RINGS.lock_irqsave();
    for i in 0..MAX_IO_RINGS {
        rings[i] = IoRingState::empty();
        rings.next_gen[i] = 1;
        rings.epoch[i] = 0;
        left::set_owner_slot(i, None);
        rt_writer::clear(i);
        unrestricted(i);
        let (parked, regs) = sets_for_tests(i);
        *parked = ParkedSet::EMPTY;
        *regs = RegBufSet::EMPTY;
    }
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

/// `(active, in_flight, orphaned, phys_addr)` for a slot (host tests).
#[cfg(test)]
pub fn __io_ring_slot_for_tests(ring_id: u32) -> (bool, bool, bool, usize) {
    if ring_id as usize >= MAX_IO_RINGS { return (false, false, false, 0); }
    let rings = IO_RINGS.lock_irqsave();
    let s = &rings[ring_id as usize];
    (s.active, s.in_flight, s.orphaned, s.phys_addr)
}
