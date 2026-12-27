// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SHA-256 (FIPS 180-4). The block function is portable `sha2::compress256`, or an arch backend the CPU has. No caller chooses.

#[path = "sha256_core.rs"]
mod core_impl;
#[path = "sha256_blocks.rs"]
mod blocks;
// arch-only: the self-test exists where a fast path can be chosen: select_hook (not azos) and select_riscv (riscv64 Zbb/Zknh).
#[cfg(any(not(target_os = "azos"), all(target_arch = "riscv64", not(feature = "no-bitmanip"))))]
#[path = "sha256_kat.rs"]
mod kat;

pub use blocks::blocks_wide;
pub(crate) use core_impl::Hasher;
pub use core_impl::{chained, sha256, Digest, Sha256};
use core_impl::Block;
// arch-only: the riscv64 Zbb / Zknh block functions; every other ISA takes the portable code.
#[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
use blocks::rv;

use core::sync::atomic::{AtomicU8, Ordering};

static MODE: AtomicU8 = AtomicU8::new(MODE_GENERIC);
const MODE_GENERIC: u8 = 0;
const MODE_ZBB: u8 = 1;
const MODE_ZKNH: u8 = 2;
const MODE_HOOK: u8 = 3;
/// A whole-blocks function a platform registers with [`select_hook`]: `(state, blocks)`, `blocks.len()` a multiple of 64.
pub type BlocksFn = fn(&mut [u32; 8], &[u8]);

// Only a kernel seals the hook's page: a program has none, so no word of its data names a function to call.
#[cfg(not(target_os = "azos"))]
azos_common::ro_hook! {
    static HOOK: BlocksFn;
}

#[cfg(not(target_os = "azos"))]
fn hook() -> Option<BlocksFn> {
    HOOK.get_relaxed()
}
#[cfg(target_os = "azos")]
fn hook() -> Option<BlocksFn> {
    None
}

pub fn backend() -> &'static str {
    match MODE.load(Ordering::Relaxed) {
        MODE_ZBB => "zbb",
        MODE_ZKNH => "zknh",
        MODE_HOOK => "hook",
        _ => "generic",
    }
}

fn compress_blocks(state: &mut [u32; 8], blocks: &[Block]) {
    let mode = MODE.load(Ordering::Relaxed);
    if mode == MODE_GENERIC {
        return sha2::compress256(state, blocks);
    }
    // SAFETY: `GenericArray<u8, U64>` has the layout of `[u8; 64]`, so the blocks are `blocks.len() * 64` contiguous initialised bytes.
    let bytes = unsafe { core::slice::from_raw_parts(blocks.as_ptr().cast::<u8>(), blocks.len() * 64) };
    match mode {
        MODE_HOOK => {
            // `select_hook` stores the function before it publishes MODE_HOOK.
            match hook() {
                Some(f) => f(state, bytes),
                None => sha2::compress256(state, blocks),
            }
        }
        // arch-only: riscv64 extension arms; other ISAs fall to `_`.
        // SAFETY (both riscv arms): set only by `select_riscv`, after cpu@0 declared the extension and the path passed the self-test.
        #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
        MODE_ZBB => unsafe { rv::blocks_zbb(state, bytes) },
        #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
        MODE_ZKNH => unsafe { rv::blocks_zknh(state, bytes) },
        _ => sha2::compress256(state, blocks),
    }
}

/// Install a platform block function (aarch64: the ARMv8 SHA-2 instructions, wrapped by the kernel so the SIMD registers are free). Kept only if it passes the self-test. Returns whether it did.
/// Boot only, before anything else hashes.
#[cfg(not(target_os = "azos"))]
pub fn select_hook(f: BlocksFn) -> bool {
    HOOK.set(f);
    MODE.store(MODE_HOOK, Ordering::Release);
    if kat::self_test() {
        return true;
    }
    MODE.store(MODE_GENERIC, Ordering::Release);
    false
}

/// Back to the portable path, for good: a CPU that came up after [`select_hook`] lacks the hook's instructions. Needs no write to the sealed hook.
pub fn select_generic() {
    MODE.store(MODE_GENERIC, Ordering::Release);
}

/// riscv64: Zknh, else Zbb, else generic, from what every CPU declares. Returns the backend kept. Boot only, before anything else hashes.
// arch-only: an optional riscv64 extension path (Zbb/Zknh), probed at boot; every other ISA takes the portable code or the select_hook path (aarch64 SHA2 CE, x86_64 SHA-NI).
#[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
pub fn select_riscv(zbb: bool, zknh: bool) -> &'static str {
    // Zknh's path is compiled with Zbb on as well (rev8 word loads, and the code generator may pick other Zbb forms), so it needs both.
    for (on, mode) in [(zknh && zbb, MODE_ZKNH), (zbb, MODE_ZBB)] {
        if on {
            MODE.store(mode, Ordering::Release);
            if kat::self_test() {
                return backend();
            }
        }
    }
    MODE.store(MODE_GENERIC, Ordering::Release);
    backend()
}

/// `no-bitmanip` boards: no Zbb/Zknh code exists in the image; generic only.
#[cfg(all(target_arch = "riscv64", feature = "no-bitmanip"))]
pub fn select_riscv(_zbb: bool, _zknh: bool) -> &'static str {
    backend()
}
