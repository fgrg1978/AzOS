// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(any(test, feature = "hyp-monitor"))]
pub fn dma_coverage<B, T>(tree: Option<B>, parsed: bool, walk: impl FnOnce(B) -> Option<T>) -> Option<T> {
    if !parsed && !cfg!(all(test, feature = "boot-dma-parsed-canary")) { return None; }
    walk(tree?)
}

#[cfg(any(test, feature = "hyp-monitor"))]
pub fn refuse_dma(masters: Option<u32>, confidential: bool, accepted: bool) -> bool {
    confidential && !accepted && masters != Some(0)
}

#[cfg(any(test, feature = "hyp-pt-probe", feature = "hyp-cost-probe"))]
pub fn temporary_mapping<T, E>(
    installed: Result<(), E>, inspect: impl FnOnce() -> T, remove: impl FnOnce(),
) -> Result<T, E> {
    if let Err(e) = installed {
        if cfg!(all(test, feature = "boot-map-cleanup-canary")) { remove(); }
        return Err(e);
    }
    let result = inspect();
    remove();
    Ok(result)
}

#[cfg(any(test, feature = "hyp-pin-probe"))]
pub fn ttbr0_round_trip(read: impl Fn() -> u64, write: impl Fn(u64)) -> bool {
    let saved = read();
    // Change the ASID while keeping every translation used by the probe valid.
    let alternate = saved ^ (1 << 48);
    write(alternate);
    let changed = read() == alternate;
    write(saved);
    let restored = read() == saved;
    changed && (restored || cfg!(all(test, feature = "boot-ttbr0-restore-canary")))
}

#[cfg(any(test, feature = "boot-selftests"))]
pub fn simd_result(ticks: u64, target: u64, lanes: [u64; 2], pattern: u64) -> Result<(), &'static str> {
    if ticks < target && !cfg!(all(test, feature = "boot-simd-ticks-canary")) {
        Err("local timer timed out")
    } else if lanes != [pattern; 2] {
        Err("register mismatch")
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn unknown_dma_requires_override() {
        for (ptr, parsed, walked, expected) in [
            (0, false, Some(0), None),
            (0, true, Some(0), None),
            (0x1000, false, Some(0), None),
            (0x1000, true, None, None),
            (0x1000, true, Some(1), Some(1)),
        ] {
            let masters = dma_coverage((ptr != 0).then_some(ptr), parsed, |address| {
                assert!(parsed && address != 0, "walked an unvalidated device tree");
                assert_eq!(address, ptr);
                walked
            });
            assert_eq!(masters, expected);
            assert!(refuse_dma(masters, true, false));
            assert!(!refuse_dma(masters, true, true));
            assert!(!refuse_dma(masters, false, false));
        }
        assert!(!refuse_dma(Some(0), true, false));
    }

    #[test]
    fn mapping_cleanup_requires_ownership() {
        let leaf = Cell::new(Some(0x4000));
        for verify in [false, true] {
            let check = || { assert!(!verify, "cannot inspect a conflicting leaf"); };
            let remove = || leaf.set(None);
            assert_eq!(temporary_mapping(Err(()), check, remove), Err(()));
            assert_eq!(leaf.get(), Some(0x4000));
        }
        assert_eq!(temporary_mapping(Ok::<_, ()>(()), || false, || leaf.set(None)), Ok(false));
        assert_eq!(leaf.get(), None);
    }

    #[test]
    fn ttbr0_requires_both_writes() {
        let saved = 0x4000;
        for ignore in [None, Some(0), Some(1)] {
            let reg = Cell::new(saved);
            let writes = Cell::new(0);
            let ok = ttbr0_round_trip(|| reg.get(), |v| {
                let i = writes.replace(writes.get() + 1);
                if ignore != Some(i) { reg.set(v); }
            });
            assert_eq!(ok, ignore.is_none());
            assert_eq!(writes.get(), 2);
            if ignore != Some(1) { assert_eq!(reg.get(), saved); }
        }
    }

    #[test]
    fn simd_requires_local_ticks() {
        assert_eq!(simd_result(0, 5, [7, 7], 7), Err("local timer timed out"));
        assert_eq!(simd_result(5, 5, [7, 0], 7), Err("register mismatch"));
        assert!(simd_result(5, 5, [7, 7], 7).is_ok());
    }
}
