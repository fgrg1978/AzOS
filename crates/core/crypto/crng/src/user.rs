// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Process-local generator. A strong start seed needs no capability. A change of
//! generation requires fresh endpoint bytes before the state can serve again.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::slot::Held;
use crate::{chacha, scrub_stack, wipe, Slot, Subkey, KEY_BYTES};

pub const SEED_BYTES: usize = 16;

pub struct StartSeed {
    pub seed: [u8; SEED_BYTES],
    pub strong: bool,
}

impl StartSeed {
    fn install(&self, slot: &mut Held<'_>, generation: u64) {
        let mut key = [0; KEY_BYTES];
        for half in key.chunks_exact_mut(SEED_BYTES) {
            half.copy_from_slice(&self.seed);
        }
        let mut block = chacha::block(&key, 0, b"azos-rndseed");
        key.copy_from_slice(&block[..KEY_BYTES]);
        slot.install(&key, generation);
        wipe(&mut key);
        wipe(&mut block);
    }
}

impl Drop for StartSeed {
    fn drop(&mut self) {
        wipe(&mut self.seed);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rekey {
    NotReady,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    NotSeeded,
    NoKey,
    /// Another caller holds the slot. The caller may retry.
    Busy,
}

pub trait Env {
    fn generation(&self) -> u64;
    /// Take the process's startup seed once.
    fn start_seed(&mut self) -> Option<StartSeed>;
    /// Success supplies a full key from a seeded generator.
    fn rekey(&mut self, key: &mut [u8; KEY_BYTES]) -> Result<(), Rekey>;
}

pub struct State {
    slot: Slot,
    // Accessed only under the slot's busy flag, together with the key it describes.
    strong: AtomicBool,
    retry_on_strict: AtomicBool,
}

impl State {
    pub const fn new() -> Self {
        Self {
            slot: Slot::new(),
            strong: AtomicBool::new(false),
            retry_on_strict: AtomicBool::new(false),
        }
    }

    /// Returns the strength of the draw. A strict draw requires a strong key.
    /// On any error the destination is untouched.
    pub fn fill(&self, env: &mut impl Env, out: &mut [u8], strict: bool) -> Result<bool, Error> {
        let (subkey, strong) = self.draw(env, strict)?;
        subkey.expand(out);
        Ok(strong)
    }

    fn draw(&self, env: &mut impl Env, strict: bool) -> Result<(Subkey, bool), Error> {
        let mut slot = self.slot.try_lock().ok_or(Error::Busy)?;
        let generation = env.generation();
        let current = slot.generation();
        if current != Some(generation) {
            let seed = if current.is_none() { env.start_seed() } else { None };
            let strong = Self::refresh(&mut slot, env, generation, seed)?;
            self.strong.store(strong, Ordering::Relaxed);
            self.retry_on_strict.store(!strong && !strict, Ordering::Relaxed);
        } else if strict && self.retry_on_strict.load(Ordering::Relaxed) {
            // The first secret request may arrive with a newly held capability.
            self.retry_on_strict.store(false, Ordering::Relaxed);
            Self::refresh(&mut slot, env, generation, None).map_err(|_| Error::NotSeeded)?;
            self.strong.store(true, Ordering::Relaxed);
        }
        let strong = self.strong.load(Ordering::Relaxed);
        if strict && !strong {
            return Err(Error::NotSeeded);
        }
        let subkey = slot.subkey();
        drop(slot);
        scrub_stack();
        Ok((subkey, strong))
    }

    fn refresh(
        slot: &mut Held<'_>,
        env: &mut impl Env,
        generation: u64,
        seed: Option<StartSeed>,
    ) -> Result<bool, Error> {
        if let Some(seed) = seed.as_ref().filter(|seed| seed.strong) {
            seed.install(slot, generation);
            return Ok(true);
        }
        let mut key = [0; KEY_BYTES];
        let result = env.rekey(&mut key);
        if result.is_ok() {
            slot.install(&key, generation);
        }
        wipe(&mut key);
        match (result, seed) {
            (Ok(()), _) => Ok(true),
            (Err(_), Some(seed)) => {
                seed.install(slot, generation);
                Ok(false)
            }
            (Err(Rekey::NotReady), None) => Err(Error::NotSeeded),
            (Err(Rekey::Unavailable), None) => Err(Error::NoKey),
        }
    }
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for State {
    fn drop(&mut self) {
        self.slot.wipe();
    }
}
