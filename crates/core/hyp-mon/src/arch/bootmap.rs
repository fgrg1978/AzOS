// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The host's first stage-2: identity over what EL1 may reach, nothing over the monitor.

use super::stage2::{S2Attrs, Stage2, TableMem, S2_PAGE};

/// Near the monitor the map stops at [`SPLIT_BLOCK`]. `guard_pages` then breaks a 2 MiB block. A gigabyte block may still have DMA in flight.
const SPLIT_WINDOW: u64 = 2 << 30;
const SPLIT_BLOCK: u64 = 2 << 20;

/// Map `[0, top)` but for `hole`, then read the tables back. `false`: the pool ran out, or the tables do not say what was asked.
pub fn map_host<M: TableMem>(s2: &mut Stage2<'_, M>, hole: [u64; 2], top: u64) -> bool {
    let win_lo = hole[0] & !(SPLIT_WINDOW / 2 - 1);
    let win_hi = (win_lo + SPLIT_WINDOW).min(top);
    let runs = [
        (0, win_lo, u64::MAX),
        (win_lo, hole[0], SPLIT_BLOCK),
        (hole[1], win_hi, SPLIT_BLOCK),
        (win_hi, top, u64::MAX),
    ];
    for (lo, hi, block) in runs {
        if lo < hi && s2.map_run_max(lo, lo, hi - lo, S2Attrs::RAM, block).is_err() {
            return false;
        }
    }
    // Canary `hyp-hole-mapped-canary`: the monitor's memory is EL1's too.
    if cfg!(feature = "hyp-hole-mapped-canary") {
        let _ = s2.map_run(hole[0], hole[0], hole[1] - hole[0], S2Attrs::RAM);
    }
    holds(s2, hole, &runs)
}

/// Every page of the hole is unmapped. Each run is itself at both ends.
fn holds<M: TableMem>(s2: &Stage2<'_, M>, hole: [u64; 2], runs: &[(u64, u64, u64)]) -> bool {
    let mut q = hole[0];
    while q < hole[1] {
        if s2.translate(q).is_some() {
            return false;
        }
        q += S2_PAGE;
    }
    let own = |ipa: u64| s2.translate(ipa) == Some((ipa, S2Attrs::RAM));
    for &(lo, hi, _) in runs {
        if lo < hi && !(own(lo) && own(hi - S2_PAGE)) {
            return false;
        }
    }
    true
}
