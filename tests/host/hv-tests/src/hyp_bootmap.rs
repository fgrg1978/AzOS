// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The monitor's first host stage-2: what it says it mapped is what the tables hold.

#[path = "../../../../crates/core/hyp-mon/src/arch/bootmap.rs"]
mod bootmap;

use crate::glue::arm::stage2;
use bootmap::map_host;
use stage2::{S2Attrs, Stage2, TableMem, VtcrConfig, S2_PAGE};

const POOL: u64 = 0x1_0000_0000;
const TOP: u64 = 1 << 40;
/// A monitor image that starts and ends off a 2 MiB boundary.
const HOLE: [u64; 2] = [0x4123_4000, 0x4123_4000 + 0x12_0000];

struct Tables {
    words: Vec<u64>,
    next: u64,
    cap: u64,
    /// The store that is lost, counted from 0.
    lost: Option<u64>,
    stores: u64,
}

impl Tables {
    fn new(cap: u64) -> Tables {
        Tables { words: vec![0; (cap * 512) as usize], next: 0, cap, lost: None, stores: 0 }
    }
}

impl TableMem for Tables {
    fn alloc_tables(&mut self, tables: u64) -> Option<u64> {
        let at = self.next.div_ceil(tables) * tables;
        if at + tables > self.cap {
            return None;
        }
        self.next = at + tables;
        Some(POOL + at * S2_PAGE)
    }
    fn read(&self, pa: u64) -> u64 {
        self.words[((pa - POOL) / 8) as usize]
    }
    fn write(&mut self, pa: u64, d: u64) {
        if self.lost != Some(self.stores) {
            self.words[((pa - POOL) / 8) as usize] = d;
        }
        self.stores += 1;
    }
}

fn accepted(mem: &mut Tables) -> bool {
    let mut s2 = Stage2::new(VtcrConfig::new(40, 2).unwrap(), mem).unwrap();
    map_host(&mut s2, HOLE, TOP)
}

/// **Canary** `hyp-hole-mapped-canary`: the monitor's pages translate, and the map is refused.
#[test]
fn monitor_hole_translates_to_nothing() {
    let mut mem = Tables::new(64);
    let mut s2 = Stage2::new(VtcrConfig::new(40, 2).unwrap(), &mut mem).unwrap();
    assert!(map_host(&mut s2, HOLE, TOP));
    for q in (HOLE[0]..HOLE[1]).step_by(S2_PAGE as usize) {
        assert_eq!(s2.translate(q), None, "{q:#x}");
    }
    for ipa in [0, HOLE[0] - 1, HOLE[1], 0x4000_0000, 0x8000_0000, 0xC000_0000, TOP - 1] {
        assert_eq!(s2.translate(ipa), Some((ipa, S2Attrs::RAM)), "{ipa:#x}");
    }
}

/// A map short of one table is refused, however few it is short of.
#[test]
fn exhausted_pool_refuses_boot_map() {
    let mut mem = Tables::new(64);
    assert!(accepted(&mut mem));
    for cap in 2..mem.next {
        assert!(!accepted(&mut Tables::new(cap)), "{cap} of {} tables", mem.next);
    }
}

/// The tables are read back: the last block, whose store was lost, is missed.
#[test]
fn lost_store_refuses_boot_map() {
    let mut mem = Tables::new(64);
    assert!(accepted(&mut mem));
    let mut short = Tables { lost: Some(mem.stores - 1), ..Tables::new(64) };
    assert!(!accepted(&mut short));
}
