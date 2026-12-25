// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The model of the kernel side: `map` hands out page-aligned zeroed memory
//! with the guard pages as bookkeeping, `fault` is a catchable panic.

use azos_ualloc::engine::{Config, Fault, Heap, SeedStatus, Sys};
use std::alloc::{alloc_zeroed, Layout};
use std::panic::{catch_unwind, AssertUnwindSafe};

pub const PAGE: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub struct Faulted(pub Fault, pub usize);

pub struct Model {
    /// The kernel's page size.
    pub page: usize,
    /// Entropy handed out, `None` = the pool refuses.
    pub entropy: Option<u64>,
    pub seed_status: SeedStatus,
    /// Naps until a busy generator is free.
    pub busy_naps: u32,
    pub naps: u32,
    pub notes: Vec<String>,
    /// Every body mapped: (base, len).
    pub mapped: Vec<(usize, usize)>,
    /// Every guard page handed out.
    pub guard_pages: Vec<usize>,
    pub unmapped: Vec<(usize, usize)>,
    /// Refuse a map after this many (to test the failure paths).
    pub map_budget: usize,
    /// Really free on unmap (the benchmark); tests keep stale memory readable.
    pub release: bool,
    /// The kernel's word on pressure ([`Sys::pressure`]).
    pub pressure: bool,
    /// How many times the engine asked.
    pub pressure_asked: usize,
}

impl Model {
    pub fn new(seed: Option<u64>) -> Model {
        Model { page: PAGE, entropy: seed, seed_status: SeedStatus::Strong, busy_naps: 0, naps: 0, notes: vec![], mapped: vec![], guard_pages: vec![], unmapped: vec![], map_budget: usize::MAX, release: false, pressure: false, pressure_asked: 0 }
    }
}

impl Sys for Model {
    fn page(&self) -> usize {
        self.page
    }

    fn map(&mut self, len: usize) -> Option<usize> {
        if self.map_budget == 0 {
            return None;
        }
        self.map_budget -= 1;
        assert_eq!(len % self.page, 0, "map length is a page multiple");
        let total = len + 2 * self.page;
        // SAFETY: non-zero size, valid power-of-two alignment.
        let p = unsafe { alloc_zeroed(Layout::from_size_align(total, self.page).unwrap()) } as usize;
        assert_ne!(p, 0);
        let body = p + self.page;
        self.guard_pages.push(p);
        self.guard_pages.push(body + len);
        self.mapped.push((body, len));
        Some(body)
    }

    fn unmap(&mut self, base: usize, len: usize) {
        assert!(self.mapped.contains(&(base, len)), "unmap of something that was mapped, same shape");
        self.unmapped.push((base, len));
        // Tests leak on purpose: a stale pointer must read the model, not
        // crash the harness.
        if self.release {
            let (p, total) = (base - self.page, len + 2 * self.page);
            // SAFETY: the pointer and layout `map` allocated.
            unsafe { std::alloc::dealloc(p as *mut u8, Layout::from_size_align(total, self.page).unwrap()) };
        }
    }

    fn entropy(&mut self, out: &mut [u8]) -> SeedStatus {
        assert_eq!(out.len(), 32, "one header key and one placement key");
        if self.naps < self.busy_naps {
            return SeedStatus::Busy;
        }
        let Some(mut s) = self.entropy else { return SeedStatus::None };
        for b in out.iter_mut() {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (s >> 33) as u8;
        }
        #[cfg(feature = "ualloc-csum-unkeyed-canary")]
        out[..16].fill(0);
        self.seed_status
    }

    fn pressure(&mut self) -> bool {
        self.pressure_asked += 1;
        self.pressure
    }

    fn nap(&mut self) {
        self.naps += 1;
    }

    fn note(&mut self, msg: &[u8]) {
        self.notes.push(String::from_utf8_lossy(msg).into_owned());
    }

    fn fault(&mut self, kind: Fault, addr: usize) -> ! {
        std::panic::panic_any(Faulted(kind, addr))
    }
}

pub type H = Heap<Model, 64, 16>;
pub type Big = Heap<Model, 4096, 256>;

pub fn plain() -> Config {
    Config { quarantine_bytes: 0, block_bytes: 16 * 1024, randomize: false, poison: false, seed_required: false }
}

pub fn hardened() -> Config {
    Config { quarantine_bytes: 4096, block_bytes: 16 * 1024, randomize: true, poison: true, seed_required: false }
}

pub fn heap(cfg: Config, seed: Option<u64>) -> H {
    Heap::new(Model::new(seed), cfg)
}

/// Run `f`; `Some(fault)` if the engine raised one.
pub fn fault_of<R>(f: impl FnOnce() -> R) -> Option<Faulted> {
    // The default hook prints every panic: the engine's own are expected.
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if info.payload().downcast_ref::<Faulted>().is_none() {
                prev(info);
            }
        }));
    });
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(_) => None,
        Err(e) => match e.downcast::<Faulted>() {
            Ok(f) => Some(*f),
            Err(e) => std::panic::resume_unwind(e),
        },
    }
}
