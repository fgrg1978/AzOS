// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-side helpers for the kernel entropy pool: the IRQ-saving lock, the persisted seed, and a refused ring-3 read.

pub const POOL_SEED_BYTES: usize = azos_crypto::entropy::SEED_BYTES;

use core::sync::atomic::{AtomicU64, Ordering};
use azos_crypto::rng::{Env, PoolState, Slot};
use azos_sync::SpinLock;

fn with_pool(op: &mut dyn FnMut(&mut PoolState)) {
    static POOL: SpinLock<PoolState> = SpinLock::new(PoolState::new());
    op(&mut POOL.lock_irqsave());
}

pub(super) fn install_pool() {
    azos_crypto::rng::install_pool(with_pool);
}

static TICK_MS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn update_tick(ms: u64) {
    // Several CPUs may deliver the same tick or a delayed older sample.
    if ms > TICK_MS.load(Ordering::Relaxed) {
        TICK_MS.fetch_max(ms, Ordering::Relaxed);
    }
}

static SLOTS: [Slot; azos_limits::NR_CPUS] = [const { Slot::new() }; azos_limits::NR_CPUS];
static ENVIRONMENT: Env = Env {
    cpu: azos_sched::smp::current_cpu_id,
    tick_ms: &TICK_MS,
    publish: azos_mm::vdso::vdso_set_rng,
    slots: &SLOTS,
};

pub(super) fn install_environment() {
    azos_crypto::rng::install(&ENVIRONMENT);
}

#[cfg(feature = "ktest")]
static INITIAL_GENERATION: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "ktest")]
static INITIALLY_READY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(feature = "ktest")]
pub(super) fn observe_initial_publication() {
    let generation = azos_crypto::rng::generation();
    let ready = azos_crypto::rng::seeded();
    if azos_mm::vdso::rng_state() == Some((generation, ready)) {
        INITIALLY_READY.store(ready, Ordering::Relaxed);
        INITIAL_GENERATION.store(generation, Ordering::Relaxed);
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest! {
    fn rng_reseeds_reach_the_vdso() {
        let initial = INITIAL_GENERATION.load(Ordering::Relaxed);
        if initial == 0 { return Err("pre-page generation missing from the vDSO"); }
        let generation = azos_crypto::rng::generation();
        let ready = azos_crypto::rng::seeded();
        if azos_mm::vdso::rng_state() != Some((generation, ready)) {
            return Err("vDSO and generator disagree after entropy source discovery");
        }
        if ready && !INITIALLY_READY.load(Ordering::Relaxed) {
            if generation <= initial { return Err("first seed did not advance the generation"); }
            crate::kprintln!("[KTEST] RNG vDSO ready after generation {} advanced to {}", initial, generation);
        }
        Ok(())
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn online_cpus_have_drawn_from_their_rng_slots() {
        let online = azos_percpu::online();
        if !online.iter().all(|cpu| SLOTS[cpu].is_live()) {
            return Err("CPU draw missed its slot");
        }
        if TICK_MS.load(Ordering::Relaxed) == 0 { return Err("RNG tick clock did not advance"); }
        crate::kprintln!("[KTEST] RNG slots live on {} online CPUs", online.weight());
        Ok(())
    }
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn entropy_pool_masks_irqs_and_restores_the_caller() {
        use azos_arch::{Interrupts, ARCH};
        if !ARCH.interrupts_enabled() {
            return Err("expected task context with IRQs enabled");
        }
        let check = || {
            let depth = azos_sync::preempt::depth();
            let mut held = false;
            with_pool(&mut |_| {
                held = !ARCH.interrupts_enabled() && azos_sync::preempt::depth() > depth;
            });
            held && azos_sync::preempt::depth() == depth
        };
        if !check() || !ARCH.interrupts_enabled() {
            return Err("pool guard did not mask or restore IRQs");
        }
        let saved = ARCH.disable_all();
        let nested = check() && !ARCH.interrupts_enabled();
        ARCH.restore(saved);
        if !nested { return Err("pool guard reopened a masked caller"); }
        Ok(())
    }
}

pub use azos_crypto::entropy::{mix as pool_mix, next_seed_record as pool_next_seed_record};

const RING3_FEED: azos_crypto::entropy::FeedCredit = if azos_limits::ENTROPY_RING3_FEED_CREDIT {
    azos_crypto::entropy::FeedCredit::Credit
} else {
    azos_crypto::entropy::FeedCredit::MixOnly
};

/// Mix bytes a ring-3 driver (`tid`) read. Credited only when Kconfig `ENTROPY_RING3_FEED` says so.
pub fn pool_mix_ring3(input: &[u8], tid: u32) {
    use core::sync::atomic::{AtomicBool, Ordering};
    static SAID: AtomicBool = AtomicBool::new(false);
    let was = azos_crypto::entropy::seeded();
    let credit = RING3_FEED.credit(input.len());
    pool_mix(input, credit);
    if !SAID.swap(true, Ordering::AcqRel) {
        let how = if credit == 0 { "mixed, not credited" } else { "credited" };
        let now = if was {
            "the pool was seeded already"
        } else if azos_crypto::entropy::seeded() {
            "pool seeded"
        } else {
            "pool unseeded"
        };
        crate::kprintln!("[ENTROPY] {} bytes fed from ring 3 (tid {}), {}: {}", input.len(), tid, how, now);
    }
}

pub use azos_crypto::entropy::{
    SeedLoad, SeedTail, SEED_FILE_BYTES, SEED_FILE_SEED_BYTES,
};

/// The first ring-3 read refused on an unseeded pool this boot. The caller invokes this once.
/// `SAFETY_ENTROPY_UNSEEDED_REFUSED`, durably, with action code `1` (a ring-3 read) and the caller's TID as `detail`.
pub fn record_ring3_unseeded_refusal(tid: u32) {
    azos_records::kwarn!(
        "[ENTROPY] REFUSED: ring-3 read tid={} — pool unseeded; no entropy \
         source fed it this boot", tid);
    let _ = azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_ENTROPY_UNSEEDED_REFUSED, 1, tid);
}

