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
