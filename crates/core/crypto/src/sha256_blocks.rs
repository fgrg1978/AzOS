// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 SHA-256 blocks (Zbb rotates, Zknh sigmas) and portable [`blocks_wide`] for the host FIPS vectors.

static K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Block size in bytes (512 bits).
const BLOCK_SIZE: usize = 64;

// Compression function, FIPS 180-4 §6.2.2.

const SIG_ROT: u8 = 0; // `rotate_right`: a native rotate (aarch64, x86, riscv64 Zbb)
// arch-only: optional riscv64 Zbb/Zknh path, probed at boot. Other ISAs use portable code or select_hook.
#[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
const SIG_ZKNH: u8 = 2; // riscv64 Zknh: one instruction each

/// Zbb/Zknh word loads with portable rotates, for host tests via `select_hook`.
#[doc(hidden)]
pub fn blocks_wide(state: &mut [u32; 8], blocks: &[u8]) {
    blocks_with::<SIG_ROT>(state, blocks);
}

// arch-only: optional riscv64 Zbb/Zknh path, probed at boot. Other ISAs use portable code or select_hook.
#[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
pub(super) mod rv {
    use super::*;

    /// Zbb: `rotate_right` is `roriw` (rv64imac has none) and an aligned u64 swap is `rev8`.
    #[target_feature(enable = "zbb")]
    pub(crate) unsafe fn blocks_zbb(state: &mut [u32; 8], blocks: &[u8]) {
        blocks_with::<SIG_ROT>(state, blocks)
    }

    /// Zknh: the four sigma functions are one instruction each.
    #[target_feature(enable = "zbb")]
    pub(crate) unsafe fn blocks_zknh(state: &mut [u32; 8], blocks: &[u8]) {
        blocks_with::<SIG_ZKNH>(state, blocks)
    }

    macro_rules! zknh_op {
        ($name:ident, $insn:literal) => {
            #[inline(always)]
            pub(super) fn $name(x: u32) -> u32 {
                let r: u32;
                // SAFETY: register-only Zknh, reached only after `select_riscv` saw the extension. Bits 31:0 only, so `x` is a 32-bit operand (no zero-extension).
                unsafe {
                    core::arch::asm!(".option push", ".option arch, +zknh", concat!($insn, " {0}, {1}"), ".option pop",
                        out(reg) r, in(reg) x, options(pure, nomem, nostack));
                }
                r
            }
        };
    }
    zknh_op!(sum0, "sha256sum0");
    zknh_op!(sum1, "sha256sum1");
    zknh_op!(sig0, "sha256sig0");
    zknh_op!(sig1, "sha256sig1");
}

/// Big-endian message words. `align` is the block address mod 8 for the whole call: 0 and 4 use word loads.
#[inline(always)]
fn load_words(block: &[u8; BLOCK_SIZE], align: usize) -> [u32; 16] {
    let mut w = [0u32; 16];
    if align & 3 != 0 {
        macro_rules! be {
            ($($i:literal)*) => {$(
                w[$i] = u32::from_be_bytes([block[$i * 4], block[$i * 4 + 1], block[$i * 4 + 2], block[$i * 4 + 3]]);
            )*};
        }
        be!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        return w;
    }
    // SAFETY: `align` 0 is 8-aligned and 4 is 4-aligned. Each read is that width or narrower, and all 64 bytes are in bounds.
    if align == 0 {
        let p = block.as_ptr() as *const u64;
        for i in 0..8 {
            let v = u64::from_be(unsafe { p.add(i).read() });
            w[2 * i] = (v >> 32) as u32;
            w[2 * i + 1] = v as u32;
        }
    } else {
        let p = block.as_ptr() as *const u32;
        for (i, word) in w.iter_mut().enumerate() {
            *word = u32::from_be(unsafe { p.add(i).read() });
        }
    }
    w
}

/// Whole blocks into `state`. A tail shorter than 64 bytes is ignored.
/// Two passes: the schedule stores `W[t] + K[t]`, then the rounds reload one word. One pass needs ~30 live values and spills on rv64.
#[inline(always)]
fn blocks_with<const SIG: u8>(state: &mut [u32; 8], blocks: &[u8]) {
    let align = blocks.as_ptr() as usize & 7;
    let (chunks, _) = blocks.as_chunks::<BLOCK_SIZE>();
    for block in chunks {
        // The schedule writes every word before a read, so skip the 256-byte zeroing.
        let mut wk = core::mem::MaybeUninit::<[u32; 64]>::uninit();
        let wp = wk.as_mut_ptr() as *mut u32;
        // Opaque per block, or the 64 K loads are hoisted out of the loop and spilled.
        let k: &[u32; 64] = core::hint::black_box(&K);
        let mut w = load_words(block, align);
        macro_rules! sched {
            ($t:expr, $i:expr) => {
                if $t >= 16 {
                    w[$i] = sig1::<SIG>(w[($i + 14) & 15])
                        .wrapping_add(w[($i + 9) & 15])
                        .wrapping_add(sig0::<SIG>(w[($i + 1) & 15]))
                        .wrapping_add(w[$i]);
                }
                pin(&mut w[$i]);
                // SAFETY: `$t + $i` < 64, inside `wk`.
                unsafe { wp.add($t + $i).write(w[$i].wrapping_add(k[$t + $i])) };
            };
        }
        macro_rules! sched16 {
            ($t:expr) => {
                sched!($t, 0); sched!($t, 1); sched!($t, 2); sched!($t, 3);
                sched!($t, 4); sched!($t, 5); sched!($t, 6); sched!($t, 7);
                sched!($t, 8); sched!($t, 9); sched!($t, 10); sched!($t, 11);
                sched!($t, 12); sched!($t, 13); sched!($t, 14); sched!($t, 15);
            };
        }
        sched16!(0);
        sched16!(16);
        sched16!(32);
        sched16!(48);
        // Rounds must reload `wk` from memory, or this is the one-pass shape again.
        barrier(wp);
        // SAFETY: the 64 steps above wrote all 64 words.
        let wk = unsafe { wk.assume_init_ref() };
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        // `x`/`y`: this round's `b ^ c`, written as the next round's.
        let mut x = b ^ c;
        let mut y;
        macro_rules! round {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident,
             $bc:ident, $ab:ident, $t:expr) => {
                let t1 = $h
                    .wrapping_add(sum1::<SIG>($e))
                    .wrapping_add($g ^ ($e & ($f ^ $g)))
                    .wrapping_add(wk[$t]);
                $ab = $a ^ $b;
                let t2 = sum0::<SIG>($a).wrapping_add($b ^ ($ab & $bc));
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(t2);
            };
        }
        macro_rules! rounds8 {
            ($t:expr) => {
                round!(a, b, c, d, e, f, g, h, x, y, $t);
                round!(h, a, b, c, d, e, f, g, y, x, $t + 1);
                round!(g, h, a, b, c, d, e, f, x, y, $t + 2);
                round!(f, g, h, a, b, c, d, e, y, x, $t + 3);
                round!(e, f, g, h, a, b, c, d, x, y, $t + 4);
                round!(d, e, f, g, h, a, b, c, y, x, $t + 5);
                round!(c, d, e, f, g, h, a, b, x, y, $t + 6);
                round!(b, c, d, e, f, g, h, a, y, x, $t + 7);
            };
        }
        rounds8!(0);
        rounds8!(8);
        rounds8!(16);
        rounds8!(24);
        rounds8!(32);
        rounds8!(40);
        rounds8!(48);
        rounds8!(56);
        let _ = y;
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// Empty asm the compiler must order, so the unrolled schedule is not hoisted into extra spills.
#[inline(always)]
fn pin(x: &mut u32) {
    // SAFETY: empty template on each arm. It only claims to read and write `x`.
    // arch-only: codegen barrier against spills, not correctness. An ISA without an arm hashes the same.
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
    unsafe {
        core::arch::asm!("/* {0} */", inout(reg) *x, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("/* {0:w} */", inout(reg) *x, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("/* {0:e} */", inout(reg) *x, options(nomem, nostack, preserves_flags));
    }
}

/// Empty asm: stores to `*m` finish before it is reloaded.
#[inline(always)]
fn barrier(m: *mut u32) {
    #[cfg(any(target_arch = "riscv32", target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))]
    // SAFETY: an empty template; the pointer is only named in a comment.
    unsafe {
        core::arch::asm!("/* {0} */", in(reg) m, options(nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "riscv32", target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
    let _ = core::hint::black_box(m);
}

// SHA-256 sigma functions, FIPS 180-4 §4.1.2.

#[inline(always)]
fn sum0<const S: u8>(x: u32) -> u32 {
    // arch-only: riscv64 Zknh; S is never SIG_ZKNH elsewhere.
    #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
    if S == SIG_ZKNH {
        return rv::sum0(x);
    }
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline(always)]
fn sum1<const S: u8>(x: u32) -> u32 {
    // arch-only: riscv64 Zknh; S is never SIG_ZKNH elsewhere.
    #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
    if S == SIG_ZKNH {
        return rv::sum1(x);
    }
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline(always)]
fn sig0<const S: u8>(x: u32) -> u32 {
    // arch-only: riscv64 Zknh; S is never SIG_ZKNH elsewhere.
    #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
    if S == SIG_ZKNH {
        return rv::sig0(x);
    }
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline(always)]
fn sig1<const S: u8>(x: u32) -> u32 {
    // arch-only: riscv64 Zknh; S is never SIG_ZKNH elsewhere.
    #[cfg(all(target_arch = "riscv64", not(feature = "no-bitmanip")))]
    if S == SIG_ZKNH {
        return rv::sig1(x);
    }
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}
