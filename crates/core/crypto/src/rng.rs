// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU ChaCha20 generators seeded by the kernel entropy pool.

#![forbid(unsafe_code)]

#[cfg(any(unix, windows))]
extern crate std;
use core::sync::atomic::{AtomicBool, Ordering};

use azos_crng::chacha;
use azos_crng::slot::Miss;
pub use azos_crng::Slot;
use azos_crng::{Subkey, KEY_BYTES};

use crate::atomic64::Atomic64;
use crate::ct::secure_zero;
use crate::entropy::{Pool, SEED_FILE_BYTES, SEED_FILE_SEED_BYTES, SeedRotation};

const RESEED_MS: u64 = 60_000;

const STALE_RESEED_MS: u64 = 1_000;

/// A last reseed later than any clock: the next draw is due one.
const DUE_NOW: u64 = u64::MAX;

/// The input one hold of the pool takes. The lock masks interrupts, so longer input goes in over several holds.
const MIX_BYTES: usize = 64;

pub struct Env {
    pub cpu: fn() -> usize,
    /// Monotonic milliseconds. A stalled tick delays scheduled reseeds.
    pub tick_ms: &'static Atomic64,
    /// Runs under the pool lock with interrupts masked. Must not reenter the generator.
    pub publish: fn(u64, bool),
    pub slots: &'static [Slot],
}

azos_common::ro_hook! {
    static ENV: &'static Env;
}

/// Install once at boot, before secondary CPUs start.
pub fn install(env: &'static Env) {
    ENV.set(env);
    GLOBAL.retire_boot_slot();
}

/// Pool state protected by the kernel's IRQ-saving spinlock.
pub struct PoolState {
    pool: Pool,
    base: [u8; KEY_BYTES],
    gen: u64,
}

impl PoolState {
    pub const fn new() -> Self {
        Self { pool: Pool::new(), base: [0; KEY_BYTES], gen: 0 }
    }
}

/// Calls the operation once under the same IRQ-saving lock on every invocation.
pub type WithPool = fn(&mut dyn FnMut(&mut PoolState));

azos_common::ro_hook! {
    static WITH_POOL: WithPool;
}

/// Bind the kernel pool before its first use, independently of the per-CPU environment.
pub fn install_pool(with_pool: WithPool) {
    WITH_POOL.set(with_pool);
}

enum Storage {
    Kernel(WithPool),
    #[cfg(any(unix, windows))]
    Hosted(std::sync::Mutex<PoolState>),
}

pub struct Rng {
    storage: Storage,
    seeded: AtomicBool,
    gen: Atomic64,
    /// When the last reseed ran, and whether input arrived since (both written under the lock, read as hints).
    last_ms: Atomic64,
    dirty: AtomicBool,
    boot: Slot,
}

fn global_pool(op: &mut dyn FnMut(&mut PoolState)) {
    if let Some(with_pool) = WITH_POOL.get() {
        return with_pool(op);
    }
    #[cfg(any(unix, windows))]
    {
        static POOL: std::sync::Mutex<PoolState> = std::sync::Mutex::new(PoolState::new());
        op(&mut POOL.lock().unwrap());
    }
    #[cfg(not(any(unix, windows)))]
    panic!("entropy pool used before installation");
}

static GLOBAL: Rng = Rng::with_pool(global_pool);

impl Rng {
    #[cfg(any(unix, windows))]
    pub const fn new() -> Self {
        Self::from_storage(Storage::Hosted(std::sync::Mutex::new(PoolState::new())))
    }

    /// The backing pool belongs exclusively to this generator.
    pub const fn with_pool(with_pool: WithPool) -> Self {
        Self::from_storage(Storage::Kernel(with_pool))
    }

    const fn from_storage(storage: Storage) -> Self {
        Self {
            storage,
            seeded: AtomicBool::new(false),
            gen: Atomic64::new(0),
            last_ms: Atomic64::new(0),
            dirty: AtomicBool::new(false),
            boot: Slot::new(),
        }
    }

    /// The first key from a seeded pool is made in a hold of its own: a mix and a reseed in one are too long.
    fn with<R>(&self, env: Option<&Env>, mut f: impl FnMut(&mut PoolState) -> R) -> R {
        let (result, unkeyed) = self.hold(|inner| (f(inner), self.unkeyed(inner)));
        if unkeyed {
            self.hold(|inner| self.first_key(env, inner));
        }
        result
    }

    fn unkeyed(&self, inner: &PoolState) -> bool {
        inner.pool.seeded() && !self.seeded.load(Ordering::Relaxed)
    }

    fn first_key(&self, env: Option<&Env>, inner: &mut PoolState) {
        // Another CPU may have made it between the holds.
        if self.unkeyed(inner) {
            // Publish the generation before a strict draw can see the seeded flag.
            self.reseed(env, inner, true);
            self.seeded.store(true, Ordering::Release);
        }
    }

    fn hold<R>(&self, mut op: impl FnMut(&mut PoolState) -> R) -> R {
        match &self.storage {
            Storage::Kernel(with_pool) => {
                let mut result = None;
                with_pool(&mut |inner| result = Some(op(inner)));
                result.expect("pool lock skipped the operation")
            }
            #[cfg(any(unix, windows))]
            Storage::Hosted(pool) => op(&mut pool.lock().unwrap()),
        }
    }

    fn now(env: Option<&Env>) -> u64 {
        env.map_or(0, |e| e.tick_ms.load(Ordering::Relaxed))
    }

    // Before seeding or clock installation, new input reaches the next draw immediately.
    fn due(&self, env: Option<&Env>) -> bool {
        match Self::now(env).checked_sub(self.last_ms.load(Ordering::Relaxed)) {
            None => true,
            Some(age) => {
                age >= RESEED_MS
                    || (self.dirty.load(Ordering::Relaxed)
                        && (env.is_none() || !self.seeded.load(Ordering::Relaxed) || age >= STALE_RESEED_MS))
            }
        }
    }

    fn reseed(&self, env: Option<&Env>, inner: &mut PoolState, seeded: bool) {
        inner.pool.generate(&mut inner.base);
        inner.gen = inner.gen.wrapping_add(1);
        self.last_ms.store(Self::now(env), Ordering::Relaxed);
        self.dirty.store(false, Ordering::Relaxed);
        self.gen.store(inner.gen, Ordering::Release);
        if let Some(e) = env {
            (e.publish)(inner.gen, seeded);
        }
    }

    fn reseed_if_due(&self, env: Option<&Env>, inner: &mut PoolState) {
        if inner.gen == 0 || self.due(env) {
            self.reseed(env, inner, self.seeded.load(Ordering::Relaxed));
        }
    }

    /// One block of the base key: it keeps the first half and the caller gets the second.
    fn base_block(&self, env: Option<&Env>, inner: &mut PoolState) -> [u8; KEY_BYTES] {
        self.reseed_if_due(env, inner);
        let mut blk = chacha::block(&inner.base, 0, &[0; 12]);
        inner.base.copy_from_slice(&blk[..KEY_BYTES]);
        let mut half = [0u8; KEY_BYTES];
        half.copy_from_slice(&blk[KEY_BYTES..]);
        secure_zero(&mut blk);
        half
    }

    pub fn mix(&self, env: Option<&Env>, input: &[u8], credit: usize) {
        self.absorb(env, input, credit, false);
    }

    /// `rekey`: from the hold that mixes the last of `input`, every draw on every CPU finds the reseed due.
    fn absorb(&self, env: Option<&Env>, input: &[u8], credit: usize, rekey: bool) {
        // An empty input is one empty mix.
        let (head, last) = input.split_at(input.len().saturating_sub(1) / MIX_BYTES * MIX_BYTES);
        for part in head.chunks(MIX_BYTES) {
            self.with(env, |inner| inner.pool.mix(part, 0));
        }
        self.with(env, |inner| {
            inner.pool.mix(last, 0);
            // All of it at once: a strict draw between two holds must not find a pool that has only a part.
            inner.pool.credit(credit.min(input.len()));
            self.dirty.store(true, Ordering::Relaxed);
            if rekey {
                self.last_ms.store(DUE_NOW, Ordering::Relaxed);
            }
        })
    }

    pub fn seeded(&self) -> bool {
        self.seeded.load(Ordering::Acquire)
    }

    pub fn credited(&self, env: Option<&Env>) -> usize {
        self.with(env, |inner| inner.pool.credited())
    }

    /// Let no input count toward the first seed any more. `false`: the pool is seeded, and stays so.
    pub fn stay_unseeded(&self, env: Option<&Env>) -> bool {
        self.with(env, |inner| inner.pool.stay_unseeded())
    }

    pub fn generation(&self) -> u64 {
        self.gen.load(Ordering::Acquire)
    }

    /// Writes `out` from this CPU's generator. `strict` refuses (and writes nothing) while unseeded.
    /// Returns whether the pool is seeded.
    pub fn draw(&self, env: Option<&Env>, out: &mut [u8], strict: bool) -> bool {
        let seeded = self.seeded();
        let said = seeded || (!strict && cfg!(feature = "fill-any-canary-claims-seeded"));
        let probe = out.is_empty() && !cfg!(feature = "fill-any-canary-probe-draws");
        if (strict && !seeded) || probe {
            return said;
        }
        let slot = env.and_then(|e| e.slots.get((e.cpu)())).unwrap_or(&self.boot);
        let sub = self.subkey(env, slot);
        sub.expand(out);
        said
    }

    fn subkey(&self, env: Option<&Env>, slot: &Slot) -> Subkey {
        if self.due(env) {
            self.with(env, |inner| self.reseed_if_due(env, inner));
        }
        for _ in 0..2 {
            match slot.subkey(self.generation()) {
                Ok(sub) => return sub,
                Err(Miss::Stale) => self.with(env, |inner| {
                    let mut key = self.base_block(env, inner);
                    slot.install(&key, inner.gen);
                    secure_zero(&mut key);
                }),
                Err(Miss::Busy) => break,
            }
        }
        Subkey::from_bytes(self.with(env, |inner| self.base_block(env, inner)))
    }

    /// A hypervisor said this machine was cloned or restored: mix what it gave and start a new generation.
    /// Two short holds. A draw on another CPU between them makes the new generation itself, with `id` in it.
    ///
    /// From a task or an interrupt handler, as [`mix`](Self::mix): the pool lock masks interrupts. Not from [`Env::publish`] or an
    /// NMI, which may hold that lock already. A driver that hears the notice in an interrupt calls it there, not from later work.
    pub fn vm_generation_changed(&self, env: Option<&Env>, id: &[u8]) {
        self.absorb(env, id, 0, true);
        self.with(env, |inner| self.reseed_if_due(env, inner));
    }

    /// Wipes the key of the slot a CPU without its own would use; the next draw on it re-keys from the base key.
    pub fn retire_boot_slot(&self) {
        self.boot.wipe();
    }

    pub fn apply_persisted_seed(
        &self, env: Option<&Env>, sector: &[u8], allow_credit: bool, write: impl FnOnce(&[u8]) -> Result<bool, ()>,
    ) -> SeedRotation {
        let load = self.with(env, |inner| inner.pool.stir_record(sector));
        let rotation = self.with(env, |inner| inner.pool.replace_record(load, allow_credit));
        rotation.store(write, || self.with(env, |inner| inner.pool.credit(SEED_FILE_SEED_BYTES)))
    }

    pub fn next_seed_record(&self, env: Option<&Env>) -> Option<[u8; SEED_FILE_BYTES]> {
        self.with(env, |inner| inner.pool.next_seed_record())
    }
}

/// Mix `input` into the kernel pool, counting `credit` of its bytes toward a seed.
pub fn mix(input: &[u8], credit: usize) {
    GLOBAL.mix(ENV.get(), input, credit)
}

pub fn seeded() -> bool {
    GLOBAL.seeded()
}

/// Bytes credited toward the first seed; what an unseeded boot fell short by is `SEED_BYTES` minus this.
pub fn credited() -> usize {
    GLOBAL.credited(ENV.get())
}

/// For a start that goes on without a seed: it makes no key, also when a source answers later. `false`: there is a seed.
pub fn stay_unseeded() -> bool {
    GLOBAL.stay_unseeded(ENV.get())
}

/// The reseed counter the vDSO page publishes.
pub fn generation() -> u64 {
    GLOBAL.generation()
}

/// Fill `out` from the kernel generator; `false` (nothing written) while the pool is unseeded.
pub fn fill(out: &mut [u8]) -> bool {
    GLOBAL.draw(ENV.get(), out, true)
}

/// Fill `out` whatever the pool's state; `true` when it is seeded. An empty `out` only asks.
pub fn fill_any(out: &mut [u8]) -> bool {
    GLOBAL.draw(ENV.get(), out, false)
}

pub fn vm_generation_changed(id: &[u8]) {
    GLOBAL.vm_generation_changed(ENV.get(), id)
}

/// Credit the persisted seed only after writing its replacement outside the pool lock.
pub fn apply_persisted_seed(
    sector: &[u8], allow_credit: bool, write: impl FnOnce(&[u8]) -> Result<bool, ()>,
) -> SeedRotation {
    GLOBAL.apply_persisted_seed(ENV.get(), sector, allow_credit, write)
}

pub fn next_seed_record() -> Option<[u8; SEED_FILE_BYTES]> {
    GLOBAL.next_seed_record(ENV.get())
}

const _: () = assert!(KEY_BYTES == 32 && SEED_FILE_SEED_BYTES == 64);
