// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Bring back every private page of `r` that the pool or swap holds. The caller stops reclaim first, so none leaves behind the
/// walk. `Err`: the first page that stays out, with those before it back.
pub fn restore_private(r: SpaceRef) -> KResult<()> {
    if !zpool::ENABLED {
        return Ok(());
    }
    let mut at = 0;
    while let Some(va) = next_out(r, at) {
        let answer = resolve_fault(r, va);
        // The slot decides: a page that another thread unmapped or touched is not out.
        if next_out(r, va) == Some(va) {
            return Err(answer.err().unwrap_or(KernelError::CapacityFull));
        }
        at = va + PAGE_SIZE;
    }
    Ok(())
}

/// Reserve `[lo, hi)`, the stack below its top page, and remember it for [`take_stack_whole`]. Before the space runs.
pub fn reserve_stack(r: SpaceRef, lo: usize, hi: usize) -> Result<(), MapError> {
    reserve(r, lo, hi, true)?;
    r.set_lazy_stack(lo, hi);
    Ok(())
}

/// Every page of `[lo, hi)` a reservation still holds back, taken now. A page already there, or no longer reserved, is left as it is.
pub fn take_range(r: SpaceRef, lo: usize, hi: usize) -> KResult<()> {
    azos_sync::lockdep::might_sleep("stack pages taken");
    for va in (lo & !(PAGE_SIZE - 1)..hi).step_by(PAGE_SIZE) {
        match resolve_fault(r, va) {
            Ok(()) | Err(KernelError::AlreadyMapped | KernelError::NotMapped) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The reserved part of the program's stack, taken whole before the program runs in a real-time class: no touch of it faults after.
pub fn take_stack_whole(r: SpaceRef) -> KResult<()> {
    let (lo, hi) = r.lazy_stack();
    if lo >= hi {
        return Ok(());
    }
    take_range(r, lo, hi)?;
    r.set_lazy_stack(0, 0);
    Ok(())
}

/// The first private page of `r` at or after `at` that is out or on its way out.
fn next_out(r: SpaceRef, mut at: usize) -> Option<usize> {
    loop {
        // One chunk of slots per hold: interrupts are off under the space's lock.
        let sp = r.lock().filter(|sp| sp.recorded)?;
        let maps = sp.set.as_slice();
        let m = maps.get(maps.partition_point(|m| m.end <= at))?;
        let from = m.start.max(at);
        at = m.end;
        let Some((m, o)) = sp.anon_at(from) else { continue };
        at = at.min(from + anon_obj::PER_CHUNK * PAGE_SIZE);
        let first = m.page_index(from);
        let out = (first..m.page_index(at)).find(|&i| matches!(slot::decode(o.look(i).0), Some(slot::Slot::Marker(..))));
        if let Some(i) = out {
            return Some(from + (i - first) * PAGE_SIZE);
        }
    }
}
