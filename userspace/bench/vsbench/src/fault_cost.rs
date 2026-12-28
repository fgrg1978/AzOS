// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[derive(Default)]
pub(crate) struct Ticks {
    pub map: u64,
    pub fault: u64,
    pub unmap: u64,
}

pub(crate) fn measure<const SPLIT: bool>(
    rounds: u64, now: impl Fn() -> u64, map: impl Fn() -> Result<u64, i64>,
    touch: impl Fn(u64), unmap: impl Fn(u64) -> Result<(), i64>,
) -> Result<Ticks, i64> {
    let mut ticks = Ticks::default();
    for _ in 0..rounds {
        let start = if SPLIT { now() } else { 0 };
        let base = map()?;
        let mapped = now();
        touch(base);
        let touched = now();
        unmap(base)?;
        if SPLIT {
            let unmapped = now();
            ticks.map += mapped.wrapping_sub(start);
            ticks.unmap += unmapped.wrapping_sub(touched);
        }
        ticks.fault += touched.wrapping_sub(mapped);
    }
    Ok(ticks)
}
