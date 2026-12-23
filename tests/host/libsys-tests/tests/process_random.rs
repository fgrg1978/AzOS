// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ushell::{StartSeedSlot, START_SEED_BYTES, START_SEED_STRONG};
use azos_abi::vdso::VDSO_RNG_READY;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

// Separate copies of the native process statics share the kernel's two words.
#[path = "../../../../crates/core/libsys/src/rand.rs"]
mod parent;
#[path = "../../../../crates/core/libsys/src/rand.rs"]
mod child;
#[path = "../../../../crates/core/libsys/src/rand.rs"]
mod weak;

#[path = "../../../../crates/core/libsys/src/pure.rs"]
#[allow(dead_code, reason = "the test reads part of the shared file")]
mod pure;

/// The page below has this reader's layout.
fn vdso_layout_version() -> u32 {
    azos_abi::vdso::VDSO_LAYOUT_VERSION
}

#[repr(C)]
struct Page {
    prefix: [u8; 120],
    generation: AtomicU64,
    flags: AtomicU32,
}
static PAGE: Page = Page { prefix: [0; 120], generation: AtomicU64::new(7), flags: AtomicU32::new(0) };

fn vdso_user_base() -> usize {
    &PAGE as *const Page as usize
}

mod dev {
    use super::*;
    pub use azos_devif::{key, outcome};

    pub static HANDLE: AtomicU32 = AtomicU32::new(0);
    pub static LOOKUPS: AtomicU32 = AtomicU32::new(0);
    pub static DRAWS: AtomicU32 = AtomicU32::new(0);
    pub static RESTORE_DURING_REKEY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub fn lookup(interface: u16, badge: u32) -> Option<u32> {
        assert_eq!((interface, badge), (key::ENTROPY, 0));
        LOOKUPS.fetch_add(1, Relaxed);
        let handle = HANDLE.load(Relaxed);
        (handle != 0).then_some(handle)
    }

    pub fn entropy_read(ep: u32, key: &mut [u8]) -> Result<(), u32> {
        assert_eq!(ep, HANDLE.load(Relaxed));
        assert_eq!(key.len(), azos_crng::KEY_BYTES);
        let n = DRAWS.fetch_add(1, Relaxed);
        key.fill(1 + n as u8);
        if RESTORE_DURING_REKEY.swap(false, Relaxed) {
            PAGE.generation.fetch_add(1, Relaxed);
        }
        Ok(())
    }
}

fn enter(entry: unsafe extern "C" fn(usize), strong: bool) {
    let mut stack = [const { StartSeedSlot { bytes: [0xa5; START_SEED_BYTES] } }; 3];
    let word = &mut stack[1] as *mut StartSeedSlot as usize | if strong { START_SEED_STRONG } else { 0 };
    // SAFETY: the register word tags the aligned, exclusively owned middle slot.
    unsafe { entry(word) };
    assert_eq!(stack[1].bytes, [0; START_SEED_BYTES]);
    assert_eq!(stack[0].bytes, [0xa5; START_SEED_BYTES]);
    assert_eq!(stack[2].bytes, [0xa5; START_SEED_BYTES]);
}

#[test]
fn restore_requires_fresh_entropy() {
    let mut out = [0; 64];
    enter(weak::init, false);
    assert_eq!(weak::fill_any(&mut out), Ok(false));
    assert_eq!(weak::fill(&mut out), Err(weak::Error::NotSeeded));

    PAGE.flags.store(VDSO_RNG_READY, Relaxed);
    enter(parent::init, true);
    enter(child::init, true);
    parent::fill(&mut out).unwrap();
    let first = out;
    assert_eq!(parent::fill_any(&mut out), Ok(true));
    assert_ne!(out, first);
    assert_eq!(dev::LOOKUPS.load(Relaxed), 0);

    PAGE.generation.fetch_add(1, Relaxed);
    let old = out;
    PAGE.flags.store(!VDSO_RNG_READY, Relaxed);
    assert_eq!(parent::fill(&mut out), Err(parent::Error::NotSeeded));
    assert_eq!(out, old);
    assert_eq!(dev::LOOKUPS.load(Relaxed), 0);
    PAGE.flags.store(VDSO_RNG_READY, Relaxed);
    assert_eq!(child::fill(&mut out), Err(child::Error::NoKey));
    assert_eq!(parent::fill(&mut out), Err(parent::Error::NoKey));
    assert_eq!(out, old);

    dev::HANDLE.store(37, Relaxed);
    dev::RESTORE_DURING_REKEY.store(true, Relaxed);
    assert_eq!(parent::fill(&mut out), Err(parent::Error::Busy));
    assert_eq!(out, [0; 64]);
    parent::fill(&mut out).unwrap();
    let restored = out;
    assert_eq!(child::fill_any(&mut out), Ok(true));
    assert_ne!(out, restored);
    assert_eq!(dev::DRAWS.load(Relaxed), 3);
}
