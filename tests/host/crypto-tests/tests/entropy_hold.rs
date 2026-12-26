// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What one hold of the entropy pool's lock costs, in SHA-256 blocks: nearly all of its time, and the same on every machine.
//! One test in its own binary: `select_hook` is process-global.

use azos_crypto::entropy::{seed_file_encode, SeedLoad, SEED_BYTES, SEED_FILE_BYTES, SEED_FILE_SEED_BYTES};
use azos_crypto::rng::{PoolState, Rng};
use azos_crypto::sha256::{blocks_wide, select_hook};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

/// Kconfig `LOCK_MAX_HOLD_US` is reached at about twice as many, on riscv64.
const MOST: usize = 20;

static BLOCKS: AtomicUsize = AtomicUsize::new(0);
static LONGEST: AtomicUsize = AtomicUsize::new(0);

fn counted(state: &mut [u32; 8], blocks: &[u8]) {
    BLOCKS.fetch_add(blocks.len() / 64, Relaxed);
    blocks_wide(state, blocks);
}

fn held(op: &mut dyn FnMut(&mut PoolState)) {
    static POOL: Mutex<PoolState> = Mutex::new(PoolState::new());
    let mut pool = POOL.lock().unwrap();
    let before = BLOCKS.load(Relaxed);
    op(&mut pool);
    LONGEST.fetch_max(BLOCKS.load(Relaxed) - before, Relaxed);
}

fn longest_in(what: &str, op: impl FnOnce()) {
    LONGEST.store(0, Relaxed);
    op();
    let longest = LONGEST.load(Relaxed);
    assert!(longest > 0, "{what}: no hold hashed anything");
    assert!(longest <= MOST, "{what}: a hold of {longest} blocks");
}

#[test]
fn pool_holds_are_short() {
    assert!(select_hook(counted));
    let rng = Rng::with_pool(held);
    let mut record = [0; SEED_FILE_BYTES];
    seed_file_encode(&[7; SEED_FILE_SEED_BYTES], &mut record);

    longest_in("seed record", || {
        let rotation = rng.apply_persisted_seed(None, &record, true, |_| Err(()));
        assert_eq!(rotation.load, SeedLoad::Stirred);
    });
    longest_in("long input", || rng.mix(None, &[1; 1024], 0));
    longest_in("first seed", || rng.mix(None, &[2; 2 * SEED_BYTES], SEED_BYTES));
    assert!(rng.seeded());
    rng.mix(None, &[4; 8], 0);
    longest_in("draw with new input", || assert!(rng.draw(None, &mut [0; 32], true)));
    longest_in("clone of the machine", || rng.vm_generation_changed(None, &[3; 16]));
    longest_in("next record", || assert!(rng.next_seed_record(None).is_some()));
}
