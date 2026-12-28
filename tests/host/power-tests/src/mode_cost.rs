// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one second of an interactive load costs in each energy mode, in the model's own power: the kernel's governor and the
//! power service's profile choose every clock. The gate row `energy: cost of each mode` holds the printed figures to its limits.

use azos_energy::governor::{combine, schedutil_opp, unstated_floor};
use azos_energy::model::{EnergyMode, EnergyModel, ModelSource, Opp, PerfDomain};
use azos_energy::Seams;

use crate::policy::{cap_index, profile, Preset};

const SLOT_MS: u64 = 4;
/// One second.
const SLOTS: u64 = 250;
const TOP: usize = 3;

fn domain() -> PerfDomain {
    let mut d = PerfDomain::new(1);
    for (freq_khz, capacity, power_mw) in [(250_000, 128, 20), (500_000, 256, 60), (1_000_000, 512, 200), (2_000_000, 1024, 900)] {
        d.push_opp(Opp { freq_khz, capacity, power_mw }).unwrap();
    }
    d
}

/// Microjoules and the most work ever left waiting. `clock` gives the next clock from the busy share and the clock now.
/// The load: a tenth of the fastest clock, and nine tenths of it for 40 ms in every 200.
fn second(d: &PerfDomain, clock: impl Fn(u32, usize) -> usize) -> (u64, u64) {
    let (mut cur, mut busy, mut waiting, mut most, mut uj) = (TOP, 0u64, 0u64, 0u64, 0u64);
    for slot in 0..SLOTS {
        cur = clock(busy as u32, cur);
        let opp = d.opps()[cur];
        waiting += if slot % 50 < 10 { 920 } else { 102 };
        let done = waiting.min(opp.capacity as u64);
        busy = done * 1024 / opp.capacity as u64;
        uj += opp.power_mw as u64 * busy * SLOT_MS / 1024;
        waiting -= done;
        most = most.max(waiting);
    }
    assert_eq!(waiting, 0, "every mode does the whole work");
    (uj, most)
}

/// **Mutants** `endurance-mode-lost`, `wcet-unstated-none-lost`, `endurance-cap-lost`: red.
// covers: CONFIG_ENERGY_MODE_ENDURANCE test
#[test]
fn modes_cost_what_they_say() {
    let d = domain();
    let mut model = EnergyModel::NONE;
    model.push_domain(d).unwrap();
    model.source = ModelSource::Topology;
    let of = |balanced, endurance, no_floor| {
        let mode = EnergyMode::from_kconfig(balanced, endurance);
        let governor = Seams::select(&model, mode).governor;
        let p = profile(Preset::from_name(mode.as_str().as_bytes()).unwrap());
        let (cap, headroom) = (cap_index(d.opps().len() as u32, p.cap_pct) as usize, p.headroom_pct);
        let cost = second(&d, |busy, cur| {
            if governor == azos_energy::Governor::Fixed {
                return cur;
            }
            combine(schedutil_opp(&d, busy, cur, headroom), Some(0), unstated_floor(&d, no_floor)).opp.min(cap)
        });
        let mode = if endurance { "ENDURANCE" } else if balanced { "BALANCED" } else { "PERFORMANCE" };
        let floor = if no_floor { "NONE" } else { "TOP" };
        println!("\nenergy-cost CONFIG_ENERGY_MODE_{mode}+CONFIG_ENERGY_WCET_UNSTATED_{floor} {} uJ, {} waiting", cost.0, cost.1);
        cost
    };
    let (performance, balanced) = (of(false, false, true), of(true, false, true));
    let (endurance, floored) = (of(false, true, true), of(true, false, false));
    assert!(endurance.0 < balanced.0 && balanced.0 < performance.0, "each mode saves over the one before it");
    assert_eq!(floored, performance, "an unstated bound at the fastest clock leaves nothing to save");
    assert!(performance.1 == 0 && balanced.1 <= 2048, "and what it costs is a wait of two windows at most");
}
