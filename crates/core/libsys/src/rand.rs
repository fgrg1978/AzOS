// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process-local random bytes. Only a rekey needs the Entropy capability.

use crate::{dev, vdso_user_base};
use azos_abi::vdso::{VDSO_RNG_FLAGS_OFFSET, VDSO_RNG_GEN_OFFSET, VDSO_RNG_READY};
use azos_abi::ushell::{StartSeedSlot, START_SEED_BYTES, START_SEED_STRONG};
use azos_crng::{user::{Env, Rekey, StartSeed, State, SEED_BYTES}, KEY_BYTES};
pub(crate) use azos_crng::wipe;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

pub use azos_crng::user::Error;

const _: () = assert!(START_SEED_BYTES == SEED_BYTES);

static STATE: State = State::new();
static START: [AtomicU64; SEED_BYTES / 8] = [const { AtomicU64::new(0) }; SEED_BYTES / 8];
static START_GENERATION: AtomicU64 = AtomicU64::new(0);
static START_STRONG: AtomicBool = AtomicBool::new(false);

/// Take and wipe the seed supplied at native process entry.
///
/// # Safety
/// Call once, before starting threads. `word` must be zero or the kernel's
/// tagged address of the exclusively owned, writable startup slot.
pub unsafe extern "C" fn init(word: usize) {
    let addr = word & !START_SEED_STRONG;
    if addr == 0 || addr % core::mem::align_of::<StartSeedSlot>() != 0 {
        return;
    }
    let (_, generation) = status();
    // SAFETY: the entry ABI gives this process exclusive access to the aligned slot.
    let slot = unsafe { &mut *(addr as *mut StartSeedSlot) };
    for (dst, bytes) in START.iter().zip(slot.bytes.chunks_exact(8)) {
        dst.store(u64::from_le_bytes(bytes.try_into().unwrap()), Ordering::Relaxed);
    }
    wipe(&mut slot.bytes);
    START_STRONG.store(word & START_SEED_STRONG != 0, Ordering::Relaxed);
    START_GENERATION.store(generation, Ordering::Release);
}

struct Draw {
    ready: bool,
    generation: u64,
}

impl Env for Draw {
    fn generation(&self) -> u64 {
        self.generation
    }

    fn start_seed(&mut self) -> Option<StartSeed> {
        let generation = START_GENERATION.load(Ordering::Acquire);
        let mut seed = StartSeed { seed: [0; SEED_BYTES], strong: START_STRONG.load(Ordering::Relaxed) };
        for (src, bytes) in START.iter().zip(seed.seed.chunks_exact_mut(8)) {
            bytes.copy_from_slice(&src.swap(0, Ordering::Relaxed).to_le_bytes());
        }
        (generation == self.generation && seed.seed != [0; SEED_BYTES]).then_some(seed)
    }

    fn rekey(&mut self, key: &mut [u8; KEY_BYTES]) -> Result<(), Rekey> {
        if !self.ready {
            return Err(Rekey::NotReady);
        }
        let ep = dev::lookup(dev::key::ENTROPY, 0).ok_or(Rekey::Unavailable)?;
        dev::entropy_read(ep, key).map_err(|code| match code {
            dev::outcome::NOT_READY => Rekey::NotReady,
            _ => Rekey::Unavailable,
        })
    }
}

pub(super) fn draw(out: &mut [u8], strict: bool) -> Result<bool, Error> {
    let (ready, generation) = status();
    if strict && !ready {
        return Err(Error::NotSeeded);
    }
    let strong = STATE.fill(&mut Draw { ready, generation }, out, strict)?;
    // A restore can interrupt expansion after State has released the slot.
    if status().1 != generation {
        wipe(out);
        return Err(Error::Busy);
    }
    Ok(strong)
}

/// Fill with strong bytes. A draw interrupted by a generation change clears
/// the destination and returns `Busy` so the caller can retry.
pub fn fill(out: &mut [u8]) -> Result<(), Error> {
    draw(out, true).map(drop)
}

/// Allow a weak startup seed for non-secret uses. Returns the draw's strength.
pub fn fill_any(out: &mut [u8]) -> Result<bool, Error> {
    draw(out, false)
}

fn status() -> (bool, u64) {
    crate::pure::on_page(crate::vdso_layout_version(), page_status, || (false, 0))
}

fn page_status() -> (bool, u64) {
    let base = vdso_user_base();
    // SAFETY: the native vDSO maps both aligned atomic words for the process lifetime.
    let (flags, generation) = unsafe {
        (&*((base + VDSO_RNG_FLAGS_OFFSET) as *const AtomicU32),
         &*((base + VDSO_RNG_GEN_OFFSET) as *const AtomicU64))
    };
    (flags.load(Ordering::Acquire) & VDSO_RNG_READY != 0, generation.load(Ordering::Acquire))
}
