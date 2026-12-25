// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an unmap costs on this machine's unit: one flush each (strict), and one for a batch (Kconfig `IOMMU_LAZY_INVALIDATION`).

use azos_dma::{Direction, DmaAddr, DomainOps};
use azos_iommu::domain::IoDomain;
use azos_iommu::{Invalidation, PAGE};

use super::{fleet, MEM, POOL};

const PAGES: usize = 16;
const ROUNDS: usize = 8;

azos_ktest::ktest_late! {
    fn iommu_unmap_batch_costs_less() {
        let Some(rid) = POOL.iter().find_map(|s| s.with(|d| d.enabled().then(|| d.dev())).flatten()) else {
            return azos_ktest::skip!("no function translates on this machine");
        };
        let u = fleet().and_then(|f| f.of(rid)).ok_or("a function translates behind no unit")?;
        if u.unit().holds_mappings() {
            return azos_ktest::skip!("the unit is told each page: another table for a live function would change its own");
        }
        // Best of the rounds, in ns an unmap. The flushes are the function's own; the table is this test's, and no unit walks it.
        let cost = |how: Invalidation| -> Result<u64, &'static str> {
            let mut d = IoDomain::<PAGES>::new(rid, u.flavour, u.fmt, u.unit(), &MEM, u.coherent)
                .map_err(|_| "no page for the table")?
                .with_invalidation(how);
            let mut best = u64::MAX;
            for _ in 0..ROUNDS {
                let mut bus = [DmaAddr(0); PAGES];
                for (i, b) in bus.iter_mut().enumerate() {
                    *b = d.map((i as u64 + 1) * PAGE, PAGE as usize, Direction::ToDevice).map_err(|_| "a page did not map")?;
                }
                let start = azos_time::now();
                for b in bus {
                    d.unmap(b, PAGE as usize).map_err(|_| "a page did not unmap")?;
                }
                d.settle().map_err(|_| "the owed flush was refused")?;
                best = best.min(azos_time::now() - start);
            }
            Ok((best as u128 * 1_000_000_000 / azos_time::TIMER_FREQ as u128) as u64 / PAGES as u64)
        };
        let strict = cost(Invalidation::Strict)?;
        let batch = cost(Invalidation::Lazy { batch: PAGES as u8, flush_ms: 1 })?;
        crate::kprintln!("[KTEST] iommu {}: unmap {} ns with a flush each, {} ns with one in {}", u.flavour.name(), strict, batch, PAGES);
        if batch >= strict { Err("a batch saves nothing on this unit") } else { Ok(()) }
    }
}
