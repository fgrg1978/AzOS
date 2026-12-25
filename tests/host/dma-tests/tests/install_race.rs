// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Two installers of one device cannot both be told that theirs is its domain.

use azos_dma::registry::{self, InstallError, MmioView};
use azos_dma::IdentityDomain;
use std::sync::atomic::{AtomicUsize, Ordering};

static DOMAINS: [IdentityDomain; 4] = [const { IdentityDomain::new(true) }; 4];

/// Four threads reach round `i` together, or one could be done before the next starts. None may panic between two rounds: the others wait for it.
fn meet(arrived: &AtomicUsize, i: usize) {
    arrived.fetch_add(1, Ordering::AcqRel);
    while arrived.load(Ordering::Acquire) < 4 * (i + 1) {
        std::hint::spin_loop();
    }
}

/// Every thread offers every id. The table holds each id once, or it would be full before the last one.
///
/// **Canary** `dma-install-twice`: the installer does not look at the slots it passes. `dma-install-scan-first`: it looks at all of them, then
/// takes a free one.
#[test]
fn racing_installs_keep_one_each() {
    let wins: [AtomicUsize; registry::MAX_BOUND] = [const { AtomicUsize::new(0) }; registry::MAX_BOUND];
    let (arrived, full) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for d in &DOMAINS {
            let (wins, arrived, full) = (&wins, &arrived, &full);
            s.spawn(move || {
                for (id, won) in wins.iter().enumerate() {
                    meet(arrived, id);
                    match registry::install_for(id as u32, d) {
                        Ok(()) => {
                            won.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(InstallError::Taken) => {}
                        Err(InstallError::Full) => {
                            full.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    assert!(wins.iter().all(|w| w.load(Ordering::Relaxed) == 1));
    assert_eq!(full.load(Ordering::Relaxed), 0, "a second entry took the room of another");
}

#[test]
fn racing_ranges_keep_one_each() {
    let wins: [AtomicUsize; registry::MAX_MMIO] = [const { AtomicUsize::new(0) }; registry::MAX_MMIO];
    let (arrived, full) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for (i, won) in wins.iter().enumerate() {
                    meet(&arrived, i);
                    let base = 0x1000 * i as u64;
                    match registry::declare_mmio(base, base + 0xfff, MmioView::coherent(false)) {
                        Ok(()) => {
                            won.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(InstallError::Taken) => {}
                        Err(InstallError::Full) => {
                            full.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            });
        }
    });
    assert!(wins.iter().all(|w| w.load(Ordering::Relaxed) == 1));
    assert_eq!(full.load(Ordering::Relaxed), 0, "a second entry took the room of another");
}
