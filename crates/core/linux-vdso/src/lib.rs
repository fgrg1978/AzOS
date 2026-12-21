// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Linux vDSO random draws from a per-thread, syscall-seeded state.
#![no_std]

use azos_abi::vdso::{VDSO_RNG_FLAGS_OFFSET, VDSO_RNG_GEN_OFFSET, VDSO_RNG_READY, VDSO_USER_BASE};
pub use azos_crng::chacha::block as chacha20_block;
use azos_crng::{wipe, KEY_BYTES};
use azos_linux_abi::{errno::{EFAULT, EINVAL, ENOSYS}, random::getrandom_flags_ok};
use core::{cell::UnsafeCell, mem::{size_of, MaybeUninit}, sync::atomic::{fence, AtomicU32, AtomicU64, Ordering}};

#[repr(C)]
struct Stream {
    key: [u8; KEY_BYTES],
    batch: [u8; KEY_BYTES],
    generation: u64,
    remaining: u64,
}

impl Stream {
    fn clear(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.batch);
        self.generation = 0;
        self.remaining = 0;
    }

    fn fill(&mut self, mut out: &mut [MaybeUninit<u8>]) {
        while !out.is_empty() {
            if self.remaining == 0 {
                // Each block has a new key, so its nonce and counter start at zero.
                let mut block = chacha20_block(&self.key, 0, &[0; 12]);
                self.key.copy_from_slice(&block[..KEY_BYTES]);
                self.batch.copy_from_slice(&block[KEY_BYTES..]);
                wipe(&mut block);
                self.remaining = KEY_BYTES as u64;
            }
            let start = KEY_BYTES - self.remaining as usize;
            let n = out.len().min(KEY_BYTES - start);
            let bytes = &mut self.batch[start..start + n];
            out[..n].write_copy_of_slice(bytes);
            wipe(bytes);
            self.remaining -= n as u64;
            out = &mut out[n..];
        }
    }
}

/// Opaque C layout. Zero-filled storage has no seed (generation zero).
#[repr(C)]
pub struct VgetrandomState {
    stream: UnsafeCell<Stream>,
    in_use: AtomicU64,
}

struct Claim<'a>(&'a VgetrandomState);

impl<'a> Claim<'a> {
    fn new(state: &'a VgetrandomState) -> Option<Self> {
        state.in_use.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).ok()?;
        Some(Self(state))
    }

    fn stream(&mut self) -> &mut Stream {
        // SAFETY: the claim excludes every other draw, so this is the only reference to the stream.
        unsafe { &mut *self.0.stream.get() }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.in_use.store(0, Ordering::Release);
    }
}

impl VgetrandomState {
    /// Install fresh kernel entropy. Sample its generation *before* obtaining the seed.
    pub fn seeded(seed: &[u8; KEY_BYTES], generation: u64) -> Self {
        Self {
            stream: UnsafeCell::new(Stream { key: *seed, batch: [0; KEY_BYTES], generation, remaining: 0 }),
            in_use: AtomicU64::new(0),
        }
    }

    /// Returns the byte count, or -ENOSYS when libc must draw from the kernel.
    /// Reentrant calls may share the state but must have separate output buffers.
    pub fn draw(&self, out: &mut [MaybeUninit<u8>], mut generation: impl FnMut() -> Option<u64>) -> isize {
        let fallback = -ENOSYS as isize;
        let Some(mut claim) = Claim::new(self) else { return fallback };
        let stream = claim.stream();
        let current = generation();
        if current != Some(stream.generation) || stream.generation == 0
            || stream.remaining > KEY_BYTES as u64
        {
            stream.clear();
            return if out.is_empty() && current.is_some() { 0 } else { fallback };
        }
        if out.is_empty() {
            return 0;
        }
        stream.fill(out);
        fence(Ordering::SeqCst);
        if generation() != current {
            // Erase any bytes copied during a restore.
            out.iter_mut().for_each(|b| { b.write(0); });
            stream.clear();
            fallback
        } else {
            out.len() as isize
        }
    }
}

/// The generation published in the kernel vDSO data page, when it is ready.
pub fn ready_generation(flags: &AtomicU32, generation: &AtomicU64) -> Option<u64> {
    (flags.load(Ordering::Acquire) & VDSO_RNG_READY != 0)
        .then(|| generation.load(Ordering::Acquire))
}

/// Returns -ENOSYS when libc must draw from the kernel.
///
/// # Safety
/// A correctly sized, aligned, non-null state must be initialized (all zeros are valid)
/// and writable. A nonempty output must be writable and disjoint from the state.
/// Reentrant calls may share the state but must have separate output buffers.
pub unsafe fn getrandom(
    buf: *mut u8, len: usize, flags: u32, state: *mut VgetrandomState, opaque_len: usize,
    generation: impl FnMut() -> Option<u64>,
) -> isize {
    if !getrandom_flags_ok(flags) {
        return -EINVAL as isize;
    }
    if state.is_null() || opaque_len != size_of::<VgetrandomState>() {
        return -ENOSYS as isize;
    }
    if !state.is_aligned() || len > isize::MAX as usize {
        return -EINVAL as isize;
    }
    if len != 0 && buf.is_null() {
        return -EFAULT as isize;
    }
    // SAFETY: the caller guarantees the state and a nonempty output are valid and disjoint;
    // the state is only shared (its fields are atomic or behind UnsafeCell), and the output
    // bytes may be uninitialized.
    let (state, out) = unsafe {
        let out = if len == 0 { &mut [] } else { core::slice::from_raw_parts_mut(buf.cast::<MaybeUninit<u8>>(), len) };
        (&*state, out)
    };
    state.draw(out, generation)
}

/// # Safety
/// The data page must be mapped at VDSO_USER_BASE and the buffers must satisfy [`getrandom`].
#[no_mangle]
pub unsafe extern "C" fn __vdso_getrandom(
    buf: *mut u8, len: usize, flags: u32, opaque_state: *mut VgetrandomState, opaque_len: usize,
) -> isize {
    // SAFETY: the loader maps the native data page, whose RNG words are aligned atomics at
    // these ABI offsets; libc provides the buffers.
    unsafe {
        let page = VDSO_USER_BASE as *const u8;
        let (flag_word, generation_word) = (
            &*page.add(VDSO_RNG_FLAGS_OFFSET).cast::<AtomicU32>(),
            &*page.add(VDSO_RNG_GEN_OFFSET).cast::<AtomicU64>(),
        );
        getrandom(buf, len, flags, opaque_state, opaque_len, || ready_generation(flag_word, generation_word))
    }
}
