// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Conversions between nanoseconds and the machine's tick counter: the RISC-V
//! `time` CSR, the Arm generic timer's count, the x86_64 clock's ticks.
//!
//! The ABI speaks nanoseconds; the counter ticks at a per-board frequency.
//! The kernel and ring 3 convert with the same two
//! functions, so a deadline computed from a clock read means the same instant
//! on both sides.
//!
//! Both split the value at the second so no intermediate product needs 128
//! bits. They are exact for any frequency up to 10^8 Hz and saturate, rather
//! than wrap, above that.

use core::sync::atomic::{fence, AtomicU32, Ordering};

/// Nanoseconds in one second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// The first counter value at or after `ns` nanoseconds, on a counter that
/// ticks `freq_hz` times per second. Rounds up, so a deadline converted here
/// is never reached early.
pub const fn ns_to_ticks_ceil(ns: u64, freq_hz: u64) -> u64 {
    let whole = (ns / NS_PER_SEC).saturating_mul(freq_hz);
    let part = ((ns % NS_PER_SEC).saturating_mul(freq_hz)).saturating_add(NS_PER_SEC - 1) / NS_PER_SEC;
    whole.saturating_add(part)
}

/// Nanoseconds elapsed at counter value `ticks`, rounded down.
///
/// `freq_hz` must not be 0; a zero frequency (a vDSO page that does not
/// publish one) returns 0.
pub const fn ticks_to_ns(ticks: u64, freq_hz: u64) -> u64 {
    if freq_hz == 0 {
        return 0;
    }
    let whole = (ticks / freq_hz).saturating_mul(NS_PER_SEC);
    let part = (ticks % freq_hz).saturating_mul(NS_PER_SEC) / freq_hz;
    whole.saturating_add(part)
}

/// A clock a deadline or a timestamp is read on.
///
/// One `u32`: the kind in bits 24..32, the index in bits 0..24. [`ClockId::MONO`]
/// is raw `0`, so a zero-filled field (a default descriptor)
/// names the monotonic boot clock.
///
/// Served: [`ClockId::MONO`], [`ClockId::REAL`], [`ClockId::TAI`] and
/// [`ClockId::BOOT`] (the vDSO's clock, [`ClockOffsets`]: the monotonic
/// counter plus an offset and a rate, no syscall). `TSC_RAW`, `TSN_DOMAIN` and
/// `VCPU` are reserved numbers so a caller can name them and be refused
/// (`Unsupported`) instead of silently read on the wrong clock.
///
/// Records and deadlines use TAI-based monotonic time,
/// TAI taken from PTP or NTP plus the leap-second row of the topology
/// (`[clock]`, [`tai_minus_utc`]). Until a time source has set it, `REAL` and
/// `TAI` read like `MONO` (time since boot, as Linux's `CLOCK_TAI` does before
/// its offset is set). The sources are the kernel's SNTP client
/// (`azos_net::ntp`) and, with Kconfig `PTPD`, the PTP daemon
/// (`userspace/services/ptpd`), which offers its measurements to the kernel's
/// `Clock` interface (source PTP). That daemon steers `REAL` and `TAI`. No id
/// names a network interface's own hardware clock: it is the device's, reached
/// by a capability, never by a number any program can write.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClockId(pub u32);

impl ClockId {
    /// Bits of the index.
    pub const INDEX_BITS: u32 = 24;
    /// Mask of the index.
    pub const INDEX_MASK: u32 = (1 << Self::INDEX_BITS) - 1;

    /// Kind: the monotonic boot clock (the vDSO's, `azos_libsys::vdso_now_ns`).
    pub const KIND_MONO: u8 = 0;
    /// Kind: wall-clock time (UTC, Unix epoch): the monotonic clock plus the
    /// real offset.
    pub const KIND_REAL: u8 = 1;
    /// Kind (reserved): the raw hardware counter, unscaled.
    pub const KIND_TSC_RAW: u8 = 2;
    /// Retired kind number, never given to another kind: it named a network
    /// interface's hardware clock by its index.
    pub const KIND_RETIRED: u8 = 3;
    /// Kind (reserved): time-sensitive-networking domain `index`.
    pub const KIND_TSN_DOMAIN: u8 = 4;
    /// Kind (reserved): the virtual time of vCPU `index`.
    pub const KIND_VCPU: u8 = 5;
    /// Kind: International Atomic Time, the Unix epoch, no leap seconds:
    /// UTC plus the TAI-UTC offset. What decision records and deadlines use.
    pub const KIND_TAI: u8 = 6;
    /// Kind: the monotonic clock plus the time the machine spent suspended
    /// (Linux's `CLOCK_BOOTTIME`). It reads as `MONO` until a system suspend
    /// finds the counter stopped across the sleep (`azos_drv_power::pm::suspend`).
    pub const KIND_BOOT: u8 = 7;

    /// The monotonic boot clock.
    pub const MONO: ClockId = ClockId::new(Self::KIND_MONO, 0);
    /// Wall-clock time.
    pub const REAL: ClockId = ClockId::new(Self::KIND_REAL, 0);
    /// International Atomic Time.
    pub const TAI: ClockId = ClockId::new(Self::KIND_TAI, 0);
    /// Monotonic time including suspend.
    pub const BOOT: ClockId = ClockId::new(Self::KIND_BOOT, 0);
    /// The raw hardware counter (reserved).
    pub const TSC_RAW: ClockId = ClockId::new(Self::KIND_TSC_RAW, 0);

    /// `kind` and `index` (an index past 24 bits is truncated).
    pub const fn new(kind: u8, index: u32) -> ClockId {
        ClockId((kind as u32) << Self::INDEX_BITS | (index & Self::INDEX_MASK))
    }
    /// TSN domain `n` (reserved).
    pub const fn tsn_domain(n: u32) -> ClockId {
        ClockId::new(Self::KIND_TSN_DOMAIN, n)
    }
    /// Virtual time of vCPU `n` (reserved).
    pub const fn vcpu(n: u32) -> ClockId {
        ClockId::new(Self::KIND_VCPU, n)
    }
    /// The kind (high bits).
    pub const fn kind(self) -> u8 {
        (self.0 >> Self::INDEX_BITS) as u8
    }
    /// The index (low bits).
    pub const fn index(self) -> u32 {
        self.0 & Self::INDEX_MASK
    }
    /// The raw `u32`, as it travels in a message descriptor.
    pub const fn raw(self) -> u32 {
        self.0
    }
    /// Is this the monotonic boot clock?
    pub const fn is_mono(self) -> bool {
        self.0 == Self::MONO.0
    }
}

/// Why a clock read was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockError {
    /// The clock is a reserved number no kernel serves yet.
    Unsupported,
}

/// Largest clock rate correction, in parts per billion, that writers publish
/// and readers apply: far below 10^9, so REAL and TAI never run backwards.
pub const CLOCK_RATE_PPB_MAX: i64 = 10_000_000;

/// How far each served clock runs ahead of the monotonic one, in nanoseconds.
/// At monotonic time `m`: `REAL = m + real + drift`, `TAI = m + tai + drift`,
/// `BOOT = m + boot`, where `drift = floor((m - mono_base) * rate_ppb / 10^9)`
/// (saturating). `real` and `tai` hold at `mono_base`. A time source (NTP or
/// PTP) slews by publishing a new rate from the current instant ([`rebased`](Self::rebased)),
/// which never moves REAL backwards, and steps only with [`stepped`](Self::stepped).
/// The vDSO publishes them ([`ClockWords`], [`ClockRateWords`]). All zero until a source sets
/// them, when every clock reads as the monotonic one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClockOffsets {
    /// Wall clock (UTC) minus monotonic, at `mono_base`.
    pub real: u64,
    /// TAI minus monotonic at `mono_base`: `real` plus the TAI-UTC seconds then in force.
    pub tai: u64,
    /// Boot clock minus monotonic: the total time spent suspended that the
    /// monotonic counter did not count. 0 until a system suspend finds the
    /// counter stopped across the sleep (`mm::vdso::vdso_add_suspended`).
    pub boot: u64,
    /// Monotonic nanoseconds at which `real` and `tai` hold.
    pub mono_base: u64,
    /// Rate correction of REAL and TAI from `mono_base`, parts per billion
    /// (clamped to [`CLOCK_RATE_PPB_MAX`] by writers and readers).
    pub rate_ppb: i64,
    /// Explicit steps so far (wrapping): a consumer that caches a REAL
    /// deadline re-reads it when this changes.
    pub step_gen: u64,
}

const fn clamp_rate(rate_ppb: i64) -> i64 {
    if rate_ppb > CLOCK_RATE_PPB_MAX {
        CLOCK_RATE_PPB_MAX
    } else if rate_ppb < -CLOCK_RATE_PPB_MAX {
        -CLOCK_RATE_PPB_MAX
    } else {
        rate_ppb
    }
}

impl ClockOffsets {
    /// Nothing set: every clock reads as the monotonic one.
    pub const ZERO: ClockOffsets = ClockOffsets { real: 0, tai: 0, boot: 0, mono_base: 0, rate_ppb: 0, step_gen: 0 };

    /// `floor((mono - mono_base) * rate_ppb / 10^9)`, exact for a `mono`
    /// before `mono_base` too; the rate is clamped first.
    pub fn drift_ns(&self, mono: u64) -> i64 {
        let rate = clamp_rate(self.rate_ppb);
        let dt = if mono >= self.mono_base {
            (mono - self.mono_base).min(i64::MAX as u64) as i64
        } else {
            -((self.mono_base - mono).min(i64::MAX as u64) as i64)
        };
        // Split at the second so neither product overflows 64 bits.
        let ns = NS_PER_SEC as i64;
        let whole = dt.div_euclid(ns).saturating_mul(rate);
        let part = (dt.rem_euclid(ns) * rate).div_euclid(ns);
        whole.saturating_add(part)
    }

    /// Wall clock (UTC) minus monotonic at monotonic time `mono`.
    pub fn real_offset(&self, mono: u64) -> u64 {
        self.real.saturating_add_signed(self.drift_ns(mono))
    }

    /// TAI minus monotonic at monotonic time `mono`.
    pub fn tai_offset(&self, mono: u64) -> u64 {
        self.tai.saturating_add_signed(self.drift_ns(mono))
    }

    fn real_at(&self, mono: u64) -> u64 {
        mono.saturating_add(self.real_offset(mono))
    }

    /// The first monotonic nanosecond at which REAL reads at least `real_ns`,
    /// exact (REAL is an integer, so the floor of the drift changes nothing);
    /// before `mono_base` it extends the rate backwards. Saturates to `0..=u64::MAX`.
    pub fn mono_of_real(&self, real_ns: u64) -> u64 {
        let ns = NS_PER_SEC as i128;
        let num = (real_ns as i128 - self.real as i128 - self.mono_base as i128) * ns;
        let den = ns + clamp_rate(self.rate_ppb) as i128;
        let m = self.mono_base as i128 - (-num).div_euclid(den);
        m.clamp(0, u64::MAX as i128) as u64
    }

    /// The first monotonic nanosecond at which the clock of `kind` (a
    /// [`ClockId`] kind) reads at least `ns`; `None` for a clock a deadline is
    /// not served on (`MONO`, `REAL` and `BOOT` are).
    pub fn mono_of(&self, kind: u8, ns: u64) -> Option<u64> {
        match kind {
            ClockId::KIND_MONO => Some(ns),
            ClockId::KIND_REAL => Some(self.mono_of_real(ns)),
            ClockId::KIND_BOOT => Some(ns.saturating_sub(self.boot)),
            _ => None,
        }
    }

    /// The same clocks with rate `rate_ppb` from monotonic time `mono_ns` on:
    /// REAL and TAI at `mono_ns` are unchanged, so a slew never steps them.
    pub fn rebased(self, mono_ns: u64, rate_ppb: i64) -> ClockOffsets {
        #[cfg(feature = "clock-offset-slew-canary")]
        let (real, tai) = (self.real, self.tai);
        #[cfg(not(feature = "clock-offset-slew-canary"))]
        let (real, tai) = (self.real_offset(mono_ns), self.tai_offset(mono_ns));
        ClockOffsets {
            real,
            tai,
            mono_base: mono_ns,
            rate_ppb: clamp_rate(rate_ppb),
            ..self
        }
    }

    /// The offsets after the wall clock read `unix_ns` (UTC nanoseconds since
    /// the Unix epoch) when the monotonic clock read `mono_ns`, which becomes
    /// `mono_base`. `tai` is `real` plus the TAI-UTC seconds `leaps` gives for
    /// that second (0 for a table that does not reach back that far, or an
    /// empty one: TAI then equals UTC, as Linux's does with no offset set).
    /// `boot`, `rate_ppb` and `step_gen` are kept.
    pub fn with_wall(self, mono_ns: u64, unix_ns: u64, leaps: impl IntoIterator<Item = (u64, u16)>) -> ClockOffsets {
        let real = unix_ns.saturating_sub(mono_ns);
        let leap = tai_minus_utc(leaps, unix_ns / NS_PER_SEC).unwrap_or(0) as u64;
        ClockOffsets { real, tai: real.saturating_add(leap * NS_PER_SEC), mono_base: mono_ns, ..self }
    }

    /// An explicit step: the wall clock at `mono_ns` moves by `delta_ns` and
    /// runs at `rate_ppb` from there. `step_gen` advances when the step moves
    /// REAL or TAI-UTC changes (a leap second in `leaps` passed).
    pub fn stepped(
        self,
        mono_ns: u64,
        delta_ns: i64,
        rate_ppb: i64,
        leaps: impl IntoIterator<Item = (u64, u16)>,
    ) -> ClockOffsets {
        let wall = self.real_at(mono_ns).saturating_add_signed(delta_ns);
        let mut o = self.with_wall(mono_ns, wall, leaps);
        o.rate_ppb = clamp_rate(rate_ppb);
        if delta_ns != 0 || o.tai.wrapping_sub(o.real) != self.tai.wrapping_sub(self.real) {
            o.step_gen = self.step_gen.wrapping_add(1);
        }
        o
    }
}

/// TAI minus UTC, in seconds, at Unix second `unix_secs`: the offset of the
/// last entry whose first second is not after it. `leaps` is the `[clock]`
/// row's table, oldest first, as `(utc_secs, tai_offset)`. `None` for an empty
/// table or a time before its first entry.
pub fn tai_minus_utc(leaps: impl IntoIterator<Item = (u64, u16)>, unix_secs: u64) -> Option<u16> {
    let mut at = None;
    for (from, off) in leaps {
        if from > unix_secs {
            break;
        }
        at = Some(off);
    }
    at
}

/// Now on clock `id`, in nanoseconds. `mono` reads the monotonic clock and
/// `offsets` the published [`ClockOffsets`]; each is called only if `id` needs
/// it, and a reserved id reads nothing and returns
/// [`ClockError::Unsupported`].
pub fn clock_now_with(
    id: ClockId,
    mono: impl FnOnce() -> u64,
    offsets: impl FnOnce() -> ClockOffsets,
) -> Result<u64, ClockError> {
    let real = match id.0 {
        x if x == ClockId::MONO.0 => return Ok(mono()),
        x if x == ClockId::REAL.0 => true,
        x if x == ClockId::TAI.0 => false,
        x if x == ClockId::BOOT.0 => {
            let m = mono();
            return Ok(m.saturating_add(offsets().boot));
        }
        _ => return Err(ClockError::Unsupported),
    };
    // Counter first, and never before the base: a counter read older than a
    // rebase published since then reads the rebase instant, where the old
    // and the new rate agree.
    let m = mono();
    let o = offsets();
    let m = m.max(o.mono_base);
    Ok(m.saturating_add(if real { o.real_offset(m) } else { o.tai_offset(m) }))
}

/// The vDSO page's clock words (at `vdso::VDSO_CLOCK_WORDS_OFFSET`): the
/// `real`, `tai` and `boot` of [`ClockOffsets`] under their own seqlock. The rate
/// they run at is in [`ClockRateWords`].
///
/// A separate generation word from the page's `seq`: the timer ISR drops a
/// tick's update when `seq` is odd, and a time source writing here, rarely
/// and from task context, must not make it lose ticks. The kernel
/// writes with [`ClockWords::update`]; ring 3 and the kernel's own readers
/// read with [`ClockWords::read`] (only loads, so a read-only mapping is
/// fine). The same type on both sides, so the protocol has one
/// implementation.
#[repr(C, align(8))]
pub struct ClockWords {
    /// Seqlock generation: even = stable, odd = a write is in progress.
    gen: AtomicU32,
    _pad: u32,
    real: Word64,
    tai: Word64,
    boot: Word64,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(ClockWords, gen) == 0);
    assert!(offset_of!(ClockWords, _pad) == 4);
    assert!(offset_of!(ClockWords, real) == 8);
    assert!(offset_of!(ClockWords, tai) == 16);
    assert!(offset_of!(ClockWords, boot) == 24);
    assert!(size_of::<ClockWords>() == 32);
};

/// The second clock block of the vDSO page (at `vdso::VDSO_CLOCK2_OFFSET`): the
/// base instant, the rate and the step count of [`ClockOffsets`]. Its generation
/// covers [`ClockWords`] too: every write goes through [`ClockRateWords::update`],
/// so a reader of the rate takes both blocks from one write.
#[repr(C, align(8))]
pub struct ClockRateWords {
    /// Seqlock generation of both blocks: even = stable, odd = a write is in progress.
    gen: AtomicU32,
    _pad: u32,
    mono_base: Word64,
    /// REAL at `mono_base`.
    real_base: Word64,
    /// `rate_ppb` as its two's-complement bits.
    rate_ppb: Word64,
    step_gen: Word64,
    _reserved: Word64,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(ClockRateWords, gen) == 0);
    assert!(offset_of!(ClockRateWords, _pad) == 4);
    assert!(offset_of!(ClockRateWords, mono_base) == 8);
    assert!(offset_of!(ClockRateWords, real_base) == 16);
    assert!(offset_of!(ClockRateWords, rate_ppb) == 24);
    assert!(offset_of!(ClockRateWords, step_gen) == 32);
    assert!(offset_of!(ClockRateWords, _reserved) == 40);
    assert!(size_of::<ClockRateWords>() == 48);
};

/// One 64-bit offset of the seqlock-guarded block. Only ever read or written
/// between two reads of `gen` (readers) or inside the claimed odd generation
/// (the single writer), so it needs no atomicity of its own: the generation
/// check rejects a torn read.
#[cfg(target_has_atomic = "64")]
type Word64 = core::sync::atomic::AtomicU64;

#[cfg(not(target_has_atomic = "64"))]
type Word64 = SplitWord64;

/// The same word on a target without 64-bit atomics (AzOS-micro, riscv32):
/// two 32-bit halves, the low half first, so the 8 bytes read as a
/// little-endian `u64` where one exists. A reader that sees the halves of two
/// different writes also sees a changed generation and retries.
#[cfg(any(test, not(target_has_atomic = "64")))]
#[repr(C)]
struct SplitWord64 {
    lo: AtomicU32,
    hi: AtomicU32,
}

#[cfg(any(test, not(target_has_atomic = "64")))]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(SplitWord64, lo) == 0);
    assert!(offset_of!(SplitWord64, hi) == 4);
    assert!(size_of::<SplitWord64>() == 8);
};

#[cfg(any(test, not(target_has_atomic = "64")))]
impl SplitWord64 {
    const fn new(v: u64) -> SplitWord64 {
        SplitWord64 { lo: AtomicU32::new(v as u32), hi: AtomicU32::new((v >> 32) as u32) }
    }
    fn load(&self, o: Ordering) -> u64 {
        self.lo.load(o) as u64 | (self.hi.load(o) as u64) << 32
    }
    fn store(&self, v: u64, o: Ordering) {
        self.lo.store(v as u32, o);
        self.hi.store((v >> 32) as u32, o);
    }
}

/// `read` inside one stable generation of `gen`: retried while a write is open or
/// completed in between. Spins while a write is open; the writer runs with
/// interrupts off and for a handful of instructions.
fn consistent<T>(gen: &AtomicU32, mut read: impl FnMut() -> T) -> T {
    loop {
        let g1 = gen.load(Ordering::Acquire);
        if g1 & 1 == 0 {
            let v = read();
            fence(Ordering::Acquire);
            if gen.load(Ordering::Relaxed) == g1 {
                return v;
            }
        }
        core::hint::spin_loop();
    }
}

/// `write` inside a claimed odd generation of `gen`. Writers exclude each other by
/// the even-to-odd compare-exchange, so a second one waits for the first.
fn claimed(gen: &AtomicU32, write: impl FnOnce()) {
    let mut g = gen.load(Ordering::Relaxed);
    loop {
        if g & 1 == 0 {
            match gen.compare_exchange_weak(g, g.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => g = now,
            }
        } else {
            core::hint::spin_loop();
            g = gen.load(Ordering::Relaxed);
        }
    }
    // The odd generation must be seen before any new value.
    fence(Ordering::Release);
    write();
    gen.store(g.wrapping_add(2), Ordering::Release);
}

impl ClockWords {
    /// All offsets zero, generation 0.
    pub const fn new() -> ClockWords {
        ClockWords { gen: AtomicU32::new(0), _pad: 0, real: Word64::new(0), tai: Word64::new(0), boot: Word64::new(0) }
    }

    fn load(&self) -> ClockOffsets {
        ClockOffsets {
            real: self.real.load(Ordering::Relaxed),
            tai: self.tai.load(Ordering::Relaxed),
            boot: self.boot.load(Ordering::Relaxed),
            ..ClockOffsets::ZERO
        }
    }

    /// A consistent copy of the three offsets, with no rate.
    pub fn read(&self) -> ClockOffsets {
        consistent(&self.gen, || self.load())
    }

    /// A consistent copy of the offsets together with what `now` reads (a
    /// counter), taken inside the same generation, so a step between the two
    /// reads never mixes an old counter with new offsets. `now` runs once per
    /// attempt and only loads.
    pub fn read_at<T>(&self, mut now: impl FnMut() -> T) -> (ClockOffsets, T) {
        consistent(&self.gen, || (self.load(), now()))
    }

    /// Replace the three offsets with those of `f` of the current ones, atomically
    /// for readers; unlike the per-tick page update, a time sync is never dropped.
    ///
    /// The caller must have interrupts masked: an interrupt that preempted
    /// the writer inside the window would leave every reader on this hart
    /// spinning on an odd generation.
    pub fn update(&self, f: impl FnOnce(ClockOffsets) -> ClockOffsets) {
        claimed(&self.gen, || {
            let new = f(self.load());
            self.real.store(new.real, Ordering::Relaxed);
            self.tai.store(new.tai, Ordering::Relaxed);
            self.boot.store(new.boot, Ordering::Relaxed);
        });
    }
}

impl Default for ClockWords {
    fn default() -> Self {
        Self::new()
    }
}

impl ClockRateWords {
    /// No rate and no step, generation 0.
    pub const fn new() -> ClockRateWords {
        ClockRateWords {
            gen: AtomicU32::new(0),
            _pad: 0,
            mono_base: Word64::new(0),
            real_base: Word64::new(0),
            rate_ppb: Word64::new(0),
            step_gen: Word64::new(0),
            _reserved: Word64::new(0),
        }
    }

    fn load(&self, words: &ClockWords) -> ClockOffsets {
        ClockOffsets {
            mono_base: self.mono_base.load(Ordering::Relaxed),
            rate_ppb: self.rate_ppb.load(Ordering::Relaxed) as i64,
            step_gen: self.step_gen.load(Ordering::Relaxed),
            ..words.read()
        }
    }

    /// Every field of the offsets, `words` and this block from one write.
    pub fn read(&self, words: &ClockWords) -> ClockOffsets {
        consistent(&self.gen, || self.load(words))
    }

    /// Replace the offsets of both blocks with `f` of the current ones, atomically
    /// for readers of either. Interrupts masked, as [`ClockWords::update`].
    pub fn update(&self, words: &ClockWords, f: impl FnOnce(ClockOffsets) -> ClockOffsets) {
        claimed(&self.gen, || {
            let new = f(self.load(words));
            words.update(|_| new);
            self.mono_base.store(new.mono_base, Ordering::Relaxed);
            self.real_base.store(new.mono_base.saturating_add(new.real), Ordering::Relaxed);
            self.rate_ppb.store(new.rate_ppb as u64, Ordering::Relaxed);
            self.step_gen.store(new.step_gen, Ordering::Relaxed);
        });
    }
}

impl Default for ClockRateWords {
    fn default() -> Self {
        Self::new()
    }
}

/// Multiplier of a counter that already counts the clock's ticks.
pub const COUNTER_MULT_ONE: u64 = 1 << 32;

/// Rate of a counter that `mult` scales to a clock of `clock_hz`, to the nearest Hz; 0 for a `mult` of 0.
pub const fn counter_hz(clock_hz: u64, mult: u64) -> u64 {
    if mult == 0 {
        return 0;
    }
    ((((clock_hz as u128) << 32) + mult as u128 / 2) / mult as u128) as u64
}

/// The scale from the counter ring 3 reads to the clock's ticks, the three
/// words at `vdso::VDSO_COUNTER_BASE_OFFSET` of the vDSO page, on every ISA:
/// `ticks = ticks_base + ((counter - counter_base) * mult) >> 32` (64 by 64
/// bits, 128-bit product). `mult` 0 means ring 3 has no counter to convert and
/// asks the kernel (`DOMAIN_UPTIME`).
///
/// The kernel may change the three while programs run (a guest moved to a
/// machine with another counter rate) and does so with the generation of the
/// page's [`ClockWords`] odd, so a reader takes them and the counter inside one
/// generation: [`counter_ticks`].
#[repr(C)]
pub struct CounterWords {
    counter_base: Word64,
    ticks_base: Word64,
    mult: Word64,
}

const _: () = {
    use core::mem::{offset_of, size_of};
    use crate::vdso::{VDSO_COUNTER_BASE_OFFSET, VDSO_COUNTER_MULT_OFFSET, VDSO_TICKS_BASE_OFFSET};
    assert!(offset_of!(CounterWords, counter_base) == 0);
    assert!(offset_of!(CounterWords, ticks_base) == 8);
    assert!(offset_of!(CounterWords, mult) == 16);
    assert!(size_of::<CounterWords>() == 24);
    assert!(VDSO_TICKS_BASE_OFFSET == VDSO_COUNTER_BASE_OFFSET + 8 && VDSO_COUNTER_MULT_OFFSET == VDSO_COUNTER_BASE_OFFSET + 16);
};

impl CounterWords {
    /// A scale, for a page built off the kernel (tests).
    pub const fn new(counter_base: u64, ticks_base: u64, mult: u64) -> CounterWords {
        CounterWords { counter_base: Word64::new(counter_base), ticks_base: Word64::new(ticks_base), mult: Word64::new(mult) }
    }

    /// Replace the scale. Called inside [`ClockWords::update`] once a program may read it.
    pub fn set(&self, counter_base: u64, ticks_base: u64, mult: u64) {
        self.counter_base.store(counter_base, Ordering::Relaxed);
        self.ticks_base.store(ticks_base, Ordering::Relaxed);
        self.mult.store(mult, Ordering::Relaxed);
    }
}

/// The clock's ticks by the counter `counter` reads, or `None` where ring 3
/// asks the kernel. A counter read before the scale's base (a rewrite raced the
/// read) reads the base.
#[inline(always)]
pub fn counter_ticks(clock: &ClockWords, scale: &CounterWords, counter: impl Fn() -> u64) -> Option<u64> {
    let (_, (base, ticks, mult, now)) = clock.read_at(|| {
        let l = |w: &Word64| w.load(Ordering::Relaxed);
        (l(&scale.counter_base), l(&scale.ticks_base), l(&scale.mult), counter())
    });
    if mult == 0 {
        return None;
    }
    let run = (now.saturating_sub(base) as u128 * mult as u128) >> 32;
    Some(ticks.wrapping_add(run as u64))
}

#[cfg(test)]
mod split_word_tests {
    use super::SplitWord64;
    use core::sync::atomic::Ordering;

    /// **The 64-bit-atomics-free word is its low half then its high half** (the offsets are asserted
    /// at build time): a store lands the low 32 bits in `lo` and the rest in `hi`, and a load returns the value whole.
    #[test]
    fn split_word_low_half_first() {
        let v = 0x1122_3344_5566_7788u64;
        let w = SplitWord64::new(v);
        assert_eq!((w.lo.load(Ordering::Relaxed), w.hi.load(Ordering::Relaxed)), (0x5566_7788, 0x1122_3344));
        let w = SplitWord64::new(0);
        w.store(v, Ordering::Relaxed);
        assert_eq!((w.lo.load(Ordering::Relaxed), w.hi.load(Ordering::Relaxed)), (0x5566_7788, 0x1122_3344));
        assert_eq!(w.load(Ordering::Relaxed), v);
    }
}
