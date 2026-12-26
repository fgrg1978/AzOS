// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for the driver crates the behaviour modules pull in: clock, `kprintln!`, GPIO and PWM.
//! Pin the clock with `clint::set_test_time` when a stamp has to be reproducible.

pub mod clint {
    /// 10 MHz, matching `platform::hw::TIMER_FREQ` for qemu. Tick constants come from here,
    /// so a hardcoded timebase changes what the code under test computes.
    pub const TIMER_FREQ: u64 = 10_000_000;

    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    static OVERRIDE_ON: AtomicBool = AtomicBool::new(false);
    static OVERRIDE_TS: AtomicU64 = AtomicU64::new(0);

    /// Pin the clock. `get_time()` stamps records, and a wall-clock value is not reproducible.
    pub fn set_test_time(t: u64) {
        OVERRIDE_TS.store(t, Ordering::Relaxed);
        OVERRIDE_ON.store(true, Ordering::Release);
    }

    pub fn clear_test_time() {
        OVERRIDE_ON.store(false, Ordering::Release);
    }

    pub fn get_time() -> u64 {
        if OVERRIDE_ON.load(Ordering::Acquire) {
            return OVERRIDE_TS.load(Ordering::Relaxed);
        }
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64 / 100
    }
}

thread_local! {
    /// How many `kprintln!` this thread ran. On target the console takes the UART lock.
    pub static KPRINTLN_CALLS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
    /// Ticks each console line of this thread takes on the pinned clock.
    pub static LINE_COST: core::cell::Cell<Option<u64>> = const { core::cell::Cell::new(None) };
    /// Run as each line of this thread is written.
    pub static ON_LINE: core::cell::Cell<Option<fn(&str)>> = const { core::cell::Cell::new(None) };
    /// What this thread's console said, while a test keeps it.
    pub static SAID: core::cell::RefCell<Option<String>> = const { core::cell::RefCell::new(None) };
}

#[macro_export]
macro_rules! kprintln {
    () => {{ $crate::KPRINTLN_CALLS.with(|c| c.set(c.get() + 1)); println!() }};
    ($($arg:tt)*) => {{ $crate::KPRINTLN_CALLS.with(|c| c.set(c.get() + 1)); println!($($arg)*) }};
}

/// On the host every level prints.
#[macro_export]
macro_rules! kerr {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kwarn {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kinfo {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kdebug {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsoleln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => { print!($($arg)*) };
}

pub mod klog {
    pub fn cpu_tag() -> u16 {
        0
    }

    pub use super::timebase::stamp_flags;
}

#[export_name = "azos_console_log"]
pub fn console_log(_level: usize, _module: &'static str, args: core::fmt::Arguments<'_>, newline: bool) {
    console_print(args, newline);
}

#[export_name = "azos_console_print"]
pub fn console_print(args: core::fmt::Arguments<'_>, newline: bool) {
    KPRINTLN_CALLS.with(|c| c.set(c.get() + 1));
    if let Some(cost) = LINE_COST.with(|c| c.get()) {
        clint::set_test_time(clint::get_time() + cost);
    }
    if let Some(f) = ON_LINE.with(|c| c.get()) {
        f(&format!("{args}"));
    }
    SAID.with(|s| if let Some(all) = s.borrow_mut().as_mut() { all.push_str(&format!("{args}\n")) });
    if newline { println!("{args}") } else { print!("{args}") }
}

#[export_name = "azos_console_try_print"]
pub fn console_try_print(args: core::fmt::Arguments<'_>) {
    console_print(args, false);
}

#[export_name = "azos_console_bypass_for_halt"]
pub fn console_bypass_for_halt() -> bool {
    true
}

pub mod wcet {
    use std::sync::atomic::{AtomicU64, Ordering};
    static CYCLES: AtomicU64 = AtomicU64::new(0);
    pub fn read_cycles() -> u64 {
        CYCLES.fetch_add(1000, Ordering::Relaxed)
    }
}


/// In-memory GPIO. The suite asserts pin level, so a swallowed write makes the shutter tests vacuous.
pub mod gpio {
    use std::sync::atomic::{AtomicU32, Ordering};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum GpioDir { Input, Output }

    const PINS: usize = 64;
    #[expect(clippy::declare_interior_mutable_const, reason = "Each array element needs its own zero-initialized atomic")]
    const ZERO: AtomicU32 = AtomicU32::new(0);
    static LEVEL: [AtomicU32; PINS] = [ZERO; PINS];

    pub fn gpio_set_direction(_pin: u32, _dir: GpioDir) -> i32 { 0 }

    /// Pin locked by another thread (`u32::MAX`: none). A locked write fails after a bounded wait where the real one would wait forever.
    static LOCKED_PIN: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn lock_pin_for_test(pin: u32) -> PinLock {
        LOCKED_PIN.store(pin, Ordering::SeqCst);
        PinLock
    }
    pub struct PinLock;
    impl Drop for PinLock {
        fn drop(&mut self) { LOCKED_PIN.store(u32::MAX, Ordering::SeqCst); }
    }

    pub fn gpio_write(pin: u32, val: u32) -> i32 {
        if (pin as usize) >= PINS { return -1; }
        if LOCKED_PIN.load(Ordering::SeqCst) == pin {
            std::thread::sleep(std::time::Duration::from_millis(300));
            return -1;
        }
        LEVEL[pin as usize].store(val & 1, Ordering::Release);
        0
    }

    pub fn gpio_read(pin: u32) -> i32 {
        if (pin as usize) >= PINS { return -1; }
        LEVEL[pin as usize].load(Ordering::Acquire) as i32
    }

    /// `motor_stop_panic`'s lock-free write. No interrupts here, so the store matches `gpio_write`.
    pub fn gpio_write_panic(pin: u32, val: u32) -> i32 {
        if (pin as usize) >= PINS { return -1; }
        LEVEL[pin as usize].store(val & 1, Ordering::Release);
        0
    }

    /// No pin hold in this stand-in. `syscall-tests` runs the motor layer against the real hold.
    pub fn gpio_release(_pin: u32) -> i32 { 0 }
    pub fn gpio_held(_pin: u32) -> Option<u32> { None }
}

/// The real claim sets: what a kernel service keeps from the generic ports.
#[path = "../../../../../../crates/drivers/gpio/src/claim.rs"]
pub mod claim;
#[path = "../../../../../../crates/drivers/actuator/src/pwm_claim.rs"]
pub mod pwm_claim;

/// In-memory `azos_drv_actuator::pwm`.
pub mod pwm {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    static PERIOD: AtomicU32 = AtomicU32::new(0);
    static DUTY: AtomicU32 = AtomicU32::new(0);

    static ENABLED: AtomicU32 = AtomicU32::new(0);
    pub fn pwm_enable(ch: u32) -> i32 { ENABLED.fetch_or(1 << (ch & 31), Ordering::SeqCst); 0 }
    pub fn pwm_disable(ch: u32) -> i32 { ENABLED.fetch_and(!(1 << (ch & 31)), Ordering::SeqCst); 0 }
    /// The real one is lock-free, and this one has no lock.
    pub fn pwm_disable_panic(ch: u32) -> i32 { pwm_disable(ch) }
    pub fn pwm_enabled(ch: u32) -> bool { ENABLED.load(Ordering::SeqCst) & (1 << (ch & 31)) != 0 }
    pub fn pwm_set_period(_ch: u32, ns: u32) -> i32 {
        PERIOD.store(ns, Ordering::Relaxed); 0
    }
    pub fn pwm_set_duty(_ch: u32, ns: u32) -> i32 {
        DUTY.store(ns, Ordering::Relaxed); 0
    }
    pub fn pwm_duty_ns() -> u32 { DUTY.load(Ordering::Relaxed) }

    /// Per-channel duty percent for motors. `DUTY` above is the gripper's nanosecond duty.
    const CHANNELS: usize = 8;
    #[expect(clippy::declare_interior_mutable_const, reason = "Each array element needs its own zero-initialized atomic")]
    const ZERO: AtomicU32 = AtomicU32::new(0);
    static DUTY_PCT: [AtomicU32; CHANNELS] = [ZERO; CHANNELS];

    pub fn pwm_set_duty_pct(ch: u32, pct: u32) -> i32 {
        if pwm_set_duty_pct_reporting(ch, pct).is_some() { 0 } else { -1 }
    }

    /// The applied percent comes back from the write, so the caller cannot race another writer.
    pub fn pwm_set_duty_pct_reporting(ch: u32, pct: u32) -> Option<u32> {
        if ch as usize >= CHANNELS || REFUSED_CH.load(Ordering::SeqCst) == ch { return None; }
        if pct != 0 && kept(ch) { return None; }
        store_pct(ch, pct)
    }

    fn store_pct(ch: u32, pct: u32) -> Option<u32> {
        if ch as usize >= CHANNELS { return None; }
        let p = pct.min(100);
        DUTY_PCT[ch as usize].store(p, Ordering::Relaxed);
        Some(p)
    }

    /// Channel whose locked writes the controller refuses (`u32::MAX`: none). The lock-free holding write still lands, as the real one bypasses the lock.
    static REFUSED_CH: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn refuse_channel_for_test(ch: u32) -> ChanRefusal {
        REFUSED_CH.store(ch, Ordering::SeqCst);
        ChanRefusal
    }
    pub struct ChanRefusal;
    impl Drop for ChanRefusal {
        fn drop(&mut self) { REFUSED_CH.store(u32::MAX, Ordering::SeqCst); }
    }

    pub fn pwm_duty_pct(ch: u32) -> Option<u32> {
        if ch as usize >= CHANNELS { return None; }
        Some(DUTY_PCT[ch as usize].load(Ordering::Relaxed))
    }

    /// Channel that refuses the holding write too (`u32::MAX`: none): it keeps its duty whoever asks.
    static DEAD_CH: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn refuse_every_write_for_test(ch: u32) -> DeadChannel {
        DEAD_CH.store(ch, Ordering::SeqCst);
        DeadChannel { _locked: refuse_channel_for_test(ch) }
    }
    pub struct DeadChannel { _locked: ChanRefusal }
    impl Drop for DeadChannel {
        fn drop(&mut self) { DEAD_CH.store(u32::MAX, Ordering::SeqCst); }
    }

    /// Lock-free duty write for `motor_stop_panic`. Same store as `pwm_set_duty_pct_reporting`.
    pub fn pwm_set_duty_pct_panic(ch: u32, pct: u32) -> i32 {
        if DEAD_CH.load(Ordering::SeqCst) == ch { return -1; }
        if store_pct(ch, pct).is_none() { return -1; }
        if KEEP_HOLDS.load(Ordering::SeqCst) { KEPT.fetch_or(1 << ch, Ordering::SeqCst); }
        0
    }

    /// Channel of a controller the board does not have (`u32::MAX`: none): it refuses every write and reads as nothing.
    static ABSENT_CH: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn absent_channel_for_test(ch: u32) -> AbsentChannel {
        ABSENT_CH.store(ch, Ordering::SeqCst);
        AbsentChannel { _dead: refuse_every_write_for_test(ch) }
    }
    pub struct AbsentChannel { _dead: DeadChannel }
    impl Drop for AbsentChannel {
        fn drop(&mut self) { ABSENT_CH.store(u32::MAX, Ordering::SeqCst); }
    }

    /// The duty, where the real one answers the whole channel. `None`: no such channel.
    pub fn pwm_get(ch: u32) -> Option<u32> {
        if ABSENT_CH.load(Ordering::SeqCst) == ch { None } else { pwm_duty_pct(ch) }
    }

    /// While the guard lives, the holding write holds its channel at 0 until [`pwm_release`], as the real one does.
    pub fn keep_holds_for_test() -> HoldsKept {
        KEPT.store(0, Ordering::SeqCst);
        KEEP_HOLDS.store(true, Ordering::SeqCst);
        HoldsKept
    }
    pub struct HoldsKept;
    impl Drop for HoldsKept {
        fn drop(&mut self) {
            KEEP_HOLDS.store(false, Ordering::SeqCst);
            KEPT.store(0, Ordering::SeqCst);
        }
    }
    static KEEP_HOLDS: AtomicBool = AtomicBool::new(false);
    static KEPT: AtomicU32 = AtomicU32::new(0);

    fn kept(ch: u32) -> bool {
        KEPT.load(Ordering::SeqCst) & (1 << (ch & 31)) != 0
    }

    /// Outside [`keep_holds_for_test`] the writes here take no hold. A test names the channel a stop holds at 0 (`u32::MAX`: none).
    static HELD_CH: AtomicU32 = AtomicU32::new(u32::MAX);

    pub fn hold_channel_for_test(ch: u32) -> ChanHeld {
        HELD_CH.store(ch, Ordering::SeqCst);
        ChanHeld
    }
    pub struct ChanHeld;
    impl Drop for ChanHeld {
        fn drop(&mut self) { HELD_CH.store(u32::MAX, Ordering::SeqCst); }
    }

    pub fn pwm_release(ch: u32) -> i32 { KEPT.fetch_and(!(1 << (ch & 31)), Ordering::SeqCst); 0 }
    pub fn pwm_held(ch: u32) -> Option<u32> { (HELD_CH.load(Ordering::SeqCst) == ch || kept(ch)).then_some(0) }
}

/// Host `azos_time`. Routes through `clint::get_time` so there is one settable clock.
/// `azos_arch::cpu::now_ticks` cannot be pinned on the host.
pub mod timebase {
    /// Same constant as `clint::TIMER_FREQ`, so both names read one timebase.
    pub use super::clint::TIMER_FREQ;

    #[inline(always)]
    pub fn now() -> u64 {
        super::clint::get_time()
    }

    /// The host clock is calibrated.
    pub fn stamp_flags() -> u8 {
        0
    }

    pub const fn vdso_ns(ticks: u64) -> u64 {
        if ticks == 0 { 0 } else { azos_abi::time::ticks_to_ns(ticks, TIMER_FREQ) }
    }
}

pub use timebase::{now, vdso_ns, TIMER_FREQ};

#[path = "../../../../../../crates/core/time/src/awake.rs"]
pub mod awake;
static AWAKE: awake::Awake = awake::Awake::new();
pub fn awake_now() -> u64 { AWAKE.read(now) }
pub fn machine_sleeps() { AWAKE.sleep(now()); }
pub fn machine_wakes() { AWAKE.wake(now()); }

#[path = "../../../../../../crates/core/time/src/timer_arm.rs"]
pub mod timer_arm;
pub fn sched_hz_get() -> u64 { 100 }
pub use azos_config::{WATCHDOG_MS_DEFAULT, WATCHDOG_MS_FLOOR};
#[path = "../../../../../../crates/core/time/src/watchdog.rs"]
pub mod watchdog;
pub mod watch;
pub use watch::{idle_keepalive_us, timer_overdue, watchdog, wdt_counter, wdt_has_hardware, wdt_init, wdt_kick, Cpu, ARCH, CFG_WATCHDOG_MS};

pub use wcet::read_cycles;

/// Real `azos_drv_base` sensor types. The sensor bus reads these streams.
#[path = "../../../../../../crates/drivers/base/src/instances.rs"]
pub mod instances;
#[path = "../../../../../../crates/drivers/base/src/sensors.rs"]
pub mod sensors;
