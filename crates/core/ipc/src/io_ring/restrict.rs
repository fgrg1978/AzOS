// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one ring may still submit: the opcodes its mask leaves and, once it has a list, only the capabilities on it.
//! A ring starts with neither and nothing gives back what a restriction took.

use super::*;

/// Handles one ring's list holds (Kconfig `IORING_MAX_SLOTS`).
pub const RING_MAX_SLOTS: usize = azos_limits::IORING_MAX_SLOTS;

// Kernel-side: the ring page is ring 3's to write. Written under the table lock with no pass on the ring, read by the
// pass that holds its claim; the claim is taken and ended under that lock, which orders the two.
static ALLOWED: [AtomicU64; MAX_IO_RINGS] = [const { AtomicU64::new(u64::MAX) }; MAX_IO_RINGS];
static SLOTS_ONLY: [AtomicBool; MAX_IO_RINGS] = [const { AtomicBool::new(false) }; MAX_IO_RINGS];
/// Handle words, 0 for none. A word is no capability: each use resolves it in the owner's table.
static SLOTS: [[AtomicU64; RING_MAX_SLOTS]; MAX_IO_RINGS] =
    [const { [const { AtomicU64::new(0) }; RING_MAX_SLOTS] }; MAX_IO_RINGS];

/// The restriction of a claimed ring, read once per pass: it cannot change while the claim is held.
#[derive(Clone, Copy)]
pub(super) struct Limits {
    ring: usize,
    allowed: u64,
    slots_only: bool,
}

impl Limits {
    pub(super) fn of(ring: usize) -> Self {
        Self { ring, allowed: ALLOWED[ring].load(Ordering::Relaxed), slots_only: SLOTS_ONLY[ring].load(Ordering::Relaxed) }
    }

    /// May the ring run `opcode`?
    #[inline(always)]
    pub(super) fn allows(&self, opcode: u16) -> bool {
        self.allowed == u64::MAX || (opcode < 64 && self.allowed >> opcode & 1 != 0)
    }

    /// Must `sqe` go through [`Self::named`]?
    #[inline(always)]
    pub(super) fn by_list(&self, sqe: &SqEntry) -> bool {
        self.slots_only || sqe.flags & SQE_F_SLOT != 0
    }

    /// `sqe` with the index of an [`SQE_F_SLOT`] entry replaced by what the list holds there: the handle word, or a
    /// block endpoint's badge. A capability named any other way is refused once the ring has its list.
    #[inline(never)]
    pub(super) fn named(&self, sqe: &SqEntry, ops: &IoRingOps, owner_tid: u32) -> Result<SqEntry, i32> {
        if !azos_abi::io_ring::names_cap(sqe.opcode) {
            return Ok(*sqe);
        }
        if sqe.flags & SQE_F_SLOT == 0 {
            (ops.note_denial)(owner_tid, ty::IORING);
            return Err(IO_ERR_RESTRICTED);
        }
        if matches!(sqe.opcode, OP_BLOCK_READ | OP_BLOCK_WRITE) {
            let word = self.slot(sqe.param0 as u64)?;
            let need = if sqe.opcode == OP_BLOCK_WRITE { CapPerms::WRITE } else { CapPerms::READ };
            let Some(badge) = block_badge(owner_tid, word, need) else {
                (ops.note_denial)(owner_tid, ty::ENDPOINT);
                return Err(IO_ERR_PERM);
            };
            return Ok(SqEntry { param0: badge, ..*sqe });
        }
        // The whole handle field is the index, so a set `param3` is past any list.
        let (param0, param3) = SqEntry::handle_halves(self.slot(sqe.handle())?);
        Ok(SqEntry { param0, param3, ..*sqe })
    }

    fn slot(&self, index: u64) -> Result<u64, i32> {
        let i = usize::try_from(index).ok().filter(|&i| i < RING_MAX_SLOTS).ok_or(IO_ERR_INVALID_PARAM)?;
        let i = azos_limits::nospec::array_index_nospec(i, RING_MAX_SLOTS);
        match SLOTS[self.ring][i].load(Ordering::Relaxed) {
            0 => Err(IO_ERR_INVALID_PARAM),
            word => Ok(word),
        }
    }
}

/// The partition badge of the `block` endpoint `word` names in the owner's table with `need`.
fn block_badge(owner_tid: u32, word: u64, need: CapPerms) -> Option<u32> {
    let handle = crate::cap_store::open_handle(owner_tid, word)?;
    crate::cap_store::with_table(owner_tid, |t| {
        crate::endpoint::host_badge_of_uncontained(t, handle, azos_devif::key::BLOCK, need)
    })
    .flatten()
}

/// Narrow ring `r` for good: its opcodes to those also in `allowed` and, with `list`, its capabilities to those handle
/// words, named by index. All or nothing.
///
/// `Busy` while a pass runs or an entry is parked: a parked entry keeps the handle it was armed with, so the answer 0
/// means that nothing outside the restriction runs from here on. A list is `Busy` too while a buffer is registered,
/// which entries reach by its own index whatever object it is of.
pub fn io_ring_restrict_ref(caller_tid: u32, r: u32, allowed: u64, list: Option<&[u64]>) -> Result<(), IoRingCapError> {
    debug_assert!(list.is_none_or(|l| l.len() <= RING_MAX_SLOTS));
    let rings = IO_RINGS.lock_irqsave();
    let i = live_index(&rings, r)?;
    if rings[i].owner_task != caller_tid as usize {
        return Err(IoRingCapError::Cap(CapError::MissingPerms));
    }
    // SAFETY: no pass holds the claim of slot `i`, and none can take it while the table lock is held.
    if rings[i].in_flight || unsafe { parked_of(i) }.n != 0 {
        return Err(IoRingCapError::Busy);
    }
    // SAFETY: as above.
    if list.is_some() && unsafe { regbufs_of(i) }.e.iter().any(|b| b.r != 0) {
        return Err(IoRingCapError::Busy);
    }
    if let Some(words) = list {
        if SLOTS_ONLY[i].load(Ordering::Relaxed) {
            return Err(IoRingCapError::Restricted);
        }
        for (slot, word) in SLOTS[i].iter().zip(words) {
            slot.store(*word, Ordering::Relaxed);
        }
        SLOTS_ONLY[i].store(true, Ordering::Relaxed);
    }
    ALLOWED[i].fetch_and(allowed, Ordering::Relaxed);
    Ok(())
}

/// Slot `i` holds a new ring, which nothing restricts yet. The table lock is held.
pub(super) fn unrestricted(i: usize) {
    ALLOWED[i].store(u64::MAX, Ordering::Relaxed);
    SLOTS_ONLY[i].store(false, Ordering::Relaxed);
    for slot in &SLOTS[i] {
        slot.store(0, Ordering::Relaxed);
    }
}
