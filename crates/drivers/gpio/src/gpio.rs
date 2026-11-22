// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Board GPIO.
//!
//! QEMU virt has no controller, so those builds keep the pins in atomics.
//! The VF2 talks to the JH7110 sys iomux. The K1 talks to `spacemit,k1-gpio`,
//! and the register core for that part is [`crate::gpio_k1`].
//!
//! Every build also takes both edges of one input, the kill switch
//! (`azos_kill_switch`). The task calls [`gpio_edge_arm`] and
//! [`gpio_edge_rearm`]. [`gpio_edge_irq`], in the handler, acks and masks
//! the pin, stamps the edge and wakes the task ([`set_edge_waker`]). The
//! task samples, debounces (`crate::debounce`) and unmasks. On the sim,
//! [`gpio_inject`] is the switch QEMU does not model.
//!
//! A few other inputs are only counted in that handler, with nobody to wake.
//! A fan tachometer is hundreds of edges a second. [`gpio_count_arm`] once,
//! then [`gpio_count_take`] for the pulses since the last read. A counted
//! pin is acked and left unmasked.

pub const GPIO_MAX_PINS: usize = azos_devif::gpio::BOARD_PINS as usize;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering as EdgeOrdering};

/// What the tree records for one input. A `gpio-keys` child whose `gpios`
/// name this controller (Linux `Documentation/devicetree/bindings/input/gpio-keys.yaml`).
/// [`gpio_describe_key`] fills it in when the controller is bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyLine {
    /// `GPIO_ACTIVE_LOW` from the specifier (`dt-bindings/gpio/gpio.h`).
    pub active_low: bool,
    /// `debounce-interval`, in ms. The binding's 5 when the property is absent.
    pub debounce_ms: u32,
}

/// Specifier flag `GPIO_ACTIVE_LOW` (`include/dt-bindings/gpio/gpio.h`).
pub const GPIO_ACTIVE_LOW: u32 = 1;
/// `debounce-interval` used when a `gpio-keys` child omits one.
pub const GPIO_KEYS_DEBOUNCE_MS_DEFAULT: u32 = 5;

static KEY_DESCRIBED: AtomicU64 = AtomicU64::new(0);
static KEY_ACTIVE_LOW: AtomicU64 = AtomicU64::new(0);
static KEY_DEBOUNCE_MS: [AtomicU32; GPIO_MAX_PINS] = [const { AtomicU32::new(0) }; GPIO_MAX_PINS];

/// Store the tree's description of `pin`. `false` when `pin` is outside the
/// pins this kernel exposes.
pub fn gpio_describe_key(pin: u32, key: KeyLine) -> bool {
    if pin as usize >= GPIO_MAX_PINS {
        return false;
    }
    let bit = 1u64 << pin;
    KEY_DEBOUNCE_MS[pin as usize].store(key.debounce_ms, EdgeOrdering::Relaxed);
    if key.active_low {
        KEY_ACTIVE_LOW.fetch_or(bit, EdgeOrdering::Relaxed);
    } else {
        KEY_ACTIVE_LOW.fetch_and(!bit, EdgeOrdering::Relaxed);
    }
    KEY_DESCRIBED.fetch_or(bit, EdgeOrdering::Release);
    true
}

/// Description recorded for `pin`. `None` if the tree had nothing for it.
pub fn gpio_key(pin: u32) -> Option<KeyLine> {
    if pin as usize >= GPIO_MAX_PINS || KEY_DESCRIBED.load(EdgeOrdering::Acquire) & (1u64 << pin) == 0 {
        return None;
    }
    Some(KeyLine {
        active_low: KEY_ACTIVE_LOW.load(EdgeOrdering::Relaxed) & (1u64 << pin) != 0,
        debounce_ms: KEY_DEBOUNCE_MS[pin as usize].load(EdgeOrdering::Relaxed),
    })
}

/// How the armed line delivers edges. [`gpio_edge_arm`] returns this.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EdgeMode {
    /// The controller's line. On the sim, [`gpio_inject`] plays that part.
    Interrupt,
    /// Nothing was routed. The caller only has its own sample period.
    Polled,
}

azos_common::ro_hook! {
    /// Wake the task that armed the line. Runs in interrupt context.
    /// `true` when a task was made ready. The kernel installs this once, at boot.
    static EDGE_WAKER: fn() -> bool;
}

/// Install the wake. Done at boot, with the kill switch's callback.
pub fn set_edge_waker(wake: fn() -> bool) {
    EDGE_WAKER.set(wake);
}

/// Sentinel for [`EDGE_PIN`]. No line is armed.
const NO_PIN: u32 = u32::MAX;
/// The armed pin. [`NO_PIN`] while there isn't one.
static EDGE_PIN: AtomicU32 = AtomicU32::new(NO_PIN);
/// Timebase tick of the latest edge.
static EDGE_STAMP: AtomicU64 = AtomicU64::new(0);
/// Edges taken so far.
static EDGE_COUNT: AtomicU32 = AtomicU32::new(0);

/// Stamp the armed edge and wake its task. The handler calls this, and so
/// does the sim injector, after the pin has been acked and masked.
fn edge_taken() -> bool {
    EDGE_STAMP.store(azos_time::now(), EdgeOrdering::Relaxed);
    EDGE_COUNT.fetch_add(1, EdgeOrdering::Release);
    EDGE_WAKER.get().is_some_and(|wake| wake())
}

/// Latest edge. The tick is `timebase::now()` from when it was taken, then
/// the count of edges so far.
pub fn gpio_edge_stamp() -> (u64, u32) {
    let n = EDGE_COUNT.load(EdgeOrdering::Acquire);
    (EDGE_STAMP.load(EdgeOrdering::Relaxed), n)
}

#[inline(always)]
fn edge_pin() -> Option<u32> {
    match EDGE_PIN.load(EdgeOrdering::Acquire) {
        NO_PIN => None,
        p => Some(p),
    }
}

/// How many inputs can have their edges counted at once.
pub const COUNTED_PINS: usize = 4;
static COUNT_PIN: [AtomicU32; COUNTED_PINS] = [const { AtomicU32::new(NO_PIN) }; COUNTED_PINS];
static COUNT_EDGES: [AtomicU32; COUNTED_PINS] = [const { AtomicU32::new(0) }; COUNTED_PINS];

fn count_slot(pin: u32) -> Option<usize> {
    COUNT_PIN.iter().position(|p| p.load(EdgeOrdering::Acquire) == pin)
}

/// Slot already counting `pin`, or a free one. `None` when all four are busy.
fn count_slot_new(pin: u32) -> Option<usize> {
    count_slot(pin).or_else(|| {
        COUNT_PIN.iter().position(|p| {
            p.compare_exchange(NO_PIN, pin, EdgeOrdering::AcqRel, EdgeOrdering::Relaxed).is_ok()
        })
    })
}

/// Counting slots the handler should walk. The sim counts inside its injector.
#[cfg_attr(not(any(feature = "starfive", feature = "spacemit")), allow(dead_code))]
fn counted() -> impl Iterator<Item = (usize, u32)> {
    COUNT_PIN.iter().enumerate().filter_map(|(i, p)| match p.load(EdgeOrdering::Acquire) {
        NO_PIN => None,
        pin => Some((i, pin)),
    })
}

/// Pulses on `pin` since the last take. Both edges count, so a pulse is a
/// pair, and a leftover odd edge stays for next time. `None` if `pin` is
/// not being counted.
pub fn gpio_count_take(pin: u32) -> Option<u32> {
    let slot = count_slot(pin)?;
    let edges = COUNT_EDGES[slot].load(EdgeOrdering::Acquire);
    let pulses = edges / 2;
    COUNT_EDGES[slot].fetch_sub(pulses * 2, EdgeOrdering::AcqRel);
    // gpio-count-canary: the host test reads every edge back, not pulse pairs.
    Some(if cfg!(feature = "gpio-count-canary") { edges } else { pulses })
}

#[derive(Clone, Copy, PartialEq)]
pub enum GpioDir {
    Input  = 0,
    Output = 1,
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
mod sim {
    use super::*;
    use crate::hold::PinHold;
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    // One atomic per pin, per field. A write is a single store, so
    // `gpio_write_panic` (panic handler, and the motor safe-state path)
    // takes no lock. It cannot tear this pin or a neighbour.
    static VALUE: [AtomicU8; GPIO_MAX_PINS] = [const { AtomicU8::new(0) }; GPIO_MAX_PINS];
    static OUTPUT: [AtomicBool; GPIO_MAX_PINS] = [const { AtomicBool::new(false) }; GPIO_MAX_PINS];
    static VALID: [AtomicBool; GPIO_MAX_PINS] = [const { AtomicBool::new(false) }; GPIO_MAX_PINS];

    /// Stop-hold for this backend. The protocol lives in `crate::hold`.
    static HOLD: PinHold = PinHold::new();

    fn put(pin: u32, val: u32) {
        VALUE[pin as usize].store((val & 1) as u8, Ordering::Release);
    }

    /// A held pin stays an output. Floating it would drop the stop's drive.
    pub fn gpio_set_direction(pin: u32, dir: GpioDir) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        let input = dir == GpioDir::Input;
        if input && HOLD.held(pin).is_some() { return -1; }
        OUTPUT[pin as usize].store(!input, Ordering::Release);
        VALID[pin as usize].store(true, Ordering::Release);
        if input && HOLD.held_after(pin).is_some() {
            OUTPUT[pin as usize].store(true, Ordering::Release);
            return -1;
        }
        0
    }

    pub fn gpio_read(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        if !VALID[pin as usize].load(Ordering::Acquire) { return -1; }
        VALUE[pin as usize].load(Ordering::Acquire) as i32
    }

    /// -1 when `pin` is not an output, or the stop holds it at the other level.
    pub fn gpio_write(pin: u32, val: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        if !OUTPUT[pin as usize].load(Ordering::Acquire) { return -1; }
        if HOLD.refuses(pin, val) { return -1; }
        put(pin, val);
        if HOLD.after_write(pin, val, put) { 0 } else { -1 }
    }

    /// A toggle moves the pin, so a hold refuses it.
    pub fn gpio_toggle(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        if !OUTPUT[pin as usize].load(Ordering::Acquire) { return -1; }
        if HOLD.held(pin).is_some() { return -1; }
        let now = VALUE[pin as usize].fetch_xor(1, Ordering::AcqRel) as u32 ^ 1;
        if HOLD.after_write(pin, now, put) { 0 } else { -1 }
    }

    /// Panic and safe-state write. One store to this pin's atomic, so it
    /// never waits on a stalled writer and never tears another pin. `pin`
    /// stays at `val` until [`gpio_release`].
    pub fn gpio_write_panic(pin: u32, val: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        if !OUTPUT[pin as usize].load(Ordering::Acquire) { return -1; }
        HOLD.hold(pin, val);
        put(pin, val);
        0
    }

    /// Clear the hold [`gpio_write_panic`] left on `pin`.
    pub fn gpio_release(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        HOLD.release(pin);
        0
    }

    /// Level the stop is holding, or `None` when `pin` is free.
    pub fn gpio_held(pin: u32) -> Option<u32> {
        if pin as usize >= GPIO_MAX_PINS { return None; }
        HOLD.held(pin)
    }

    // Both-edge detect, latch and mask for the armed pin, same shape as the
    // board blocks. An edge that arrives while masked stays latched and is
    // taken on unmask. One lock, with interrupts off, covers the three words.
    // The wake runs after it drops.
    static EDGE_LOCK: azos_sync::SpinLock<()> = azos_sync::SpinLock::new(());
    static EDGE_DETECT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static EDGE_LATCHED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    static EDGE_UNMASKED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

    /// `EDGE_LOCK` is held. If `bit` is latched and unmasked, clear both.
    fn edge_claim(bit: u64) -> bool {
        if EDGE_LATCHED.load(Ordering::Relaxed) & EDGE_UNMASKED.load(Ordering::Relaxed) & bit == 0 {
            return false;
        }
        EDGE_LATCHED.fetch_and(!bit, Ordering::Relaxed);
        EDGE_UNMASKED.fetch_and(!bit, Ordering::Relaxed);
        true
    }

    /// Drive input `pin` from outside. QEMU has no switch and no pull-up, so
    /// this is that circuit. An edge on the armed pin is taken the way the
    /// board handlers take one. -1 if `pin` is an output (this side drives
    /// it) or outside the pins we expose.
    pub fn gpio_inject(pin: u32, high: bool) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || OUTPUT[pin as usize].load(Ordering::Acquire) {
            return -1;
        }
        let bit = 1u64 << pin;
        let taken = {
            let _g = EDGE_LOCK.lock_irqsave();
            let was = VALUE[pin as usize].swap(high as u8, Ordering::AcqRel) != 0;
            if was != high && EDGE_DETECT.load(Ordering::Relaxed) & bit != 0 {
                EDGE_LATCHED.fetch_or(bit, Ordering::Relaxed);
            }
            if was != high {
                if let Some(slot) = super::count_slot(pin) {
                    super::COUNT_EDGES[slot].fetch_add(1, Ordering::Relaxed);
                }
            }
            edge_claim(bit)
        };
        if taken {
            super::edge_taken();
        }
        0
    }

    /// No line to hand the kernel. The model delivers edges itself.
    pub fn gpio_irq_route(_enable: impl FnOnce(u32) -> bool) -> Option<u32> {
        None
    }

    /// The sim never owns a controller interrupt.
    pub fn gpio_edge_irq(_line: u32) -> Option<bool> {
        None
    }

    /// Arm `pin` for both edges, with the latch clear and the pin unmasked.
    /// Whatever was armed before is dropped.
    pub fn gpio_edge_arm(pin: u32) -> Option<EdgeMode> {
        if pin as usize >= GPIO_MAX_PINS || gpio_set_direction(pin, GpioDir::Input) != 0 {
            return None;
        }
        let bit = 1u64 << pin;
        let _g = EDGE_LOCK.lock_irqsave();
        EDGE_DETECT.store(bit, Ordering::Relaxed);
        EDGE_LATCHED.store(0, Ordering::Relaxed);
        EDGE_UNMASKED.store(bit, Ordering::Relaxed);
        super::EDGE_PIN.store(pin, Ordering::Release);
        Some(EdgeMode::Interrupt)
    }

    /// Unmask `pin` once the task has sampled. An edge that landed while it
    /// was masked is taken here.
    pub fn gpio_edge_rearm(pin: u32) {
        if super::edge_pin() != Some(pin) {
            return;
        }
        let bit = 1u64 << pin;
        let taken = {
            let _g = EDGE_LOCK.lock_irqsave();
            EDGE_UNMASKED.fetch_or(bit, Ordering::Relaxed);
            edge_claim(bit)
        };
        if taken {
            super::edge_taken();
        }
    }

    /// Drop detection, the latch and the mask for `pin`.
    pub fn gpio_edge_disarm(pin: u32) {
        if super::EDGE_PIN.compare_exchange(pin, super::NO_PIN, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return;
        }
        let _g = EDGE_LOCK.lock_irqsave();
        EDGE_DETECT.store(0, Ordering::Relaxed);
        EDGE_LATCHED.store(0, Ordering::Relaxed);
        EDGE_UNMASKED.store(0, Ordering::Relaxed);
    }

    /// Count both edges of `pin` (it is an input from here). They arrive
    /// through [`gpio_inject`]. `false` if `pin` is out of range, direction
    /// would not stick, or every counting slot is taken.
    pub fn gpio_count_arm(pin: u32) -> bool {
        pin < GPIO_MAX_PINS as u32
            && gpio_set_direction(pin, GpioDir::Input) == 0
            && super::count_slot_new(pin).is_some()
    }

    /// The sim has no device-tree specifier.
    pub fn gpio_specifier(_cells: &[u32]) -> Option<(u32, u32)> {
        None
    }
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub use sim::*;

// JH7110 `sysgpio` (`starfive,jh7110-sys-pinctrl`, `pinctrl@13040000`) is a
// pin mux, not a bit-per-pin GPIO. `DOUT` and `DOEN` are byte-per-pin
// selectors for internal output and output-enable sources (7 and 6 live
// bits). The level is a separate array, `GPIOIN`. Field layout matches
// Linux `pinctrl-starfive-jh7110.c` (`jh7110_gpio_set`, `jh7110_gpio_get`,
// `jh7110_gpio_direction_output`) and the offsets in
// `pinctrl-starfive-jh7110-sys.c`. Plain GPIO uses `GPOUT_LOW` / `GPOUT_HIGH`
// and `GPOEN_ENABLE` / `GPOEN_DISABLE` from
// `include/dt-bindings/pinctrl/starfive,jh7110-pinctrl.h`.

#[cfg(feature = "starfive")]
pub mod mmio {
    use super::*;
    use crate::gpio_jh7110_irq::Jh7110Irq;
    use azos_drvkit::Mmio;
    use crate::hold::PinHold;
    use azos_drv_base::window::{Taken, Window};
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    /// Offsets in the pad window. `pinctrl-starfive-jh7110-sys.c`:
    /// `JH7110_SYS_DOEN`, `JH7110_SYS_DOUT`, `JH7110_SYS_GPIOIN`.
    const DOEN:   usize = 0x000;
    const DOUT:   usize = 0x040;
    const GPIOIN: usize = 0x118;

    /// Pad-controller window. `gpio_attach` fills it when the bus binds the
    /// node. Empty means every call returns -1, and the panic path does not
    /// touch memory.
    static WINDOW: Window = Window::new();

    /// Fixed signal-source values for plain GPIO
    /// (`include/dt-bindings/pinctrl/starfive,jh7110-pinctrl.h`).
    const GPOUT_LOW:     u32 = 0;
    const GPOUT_HIGH:    u32 = 1;
    const GPOEN_ENABLE:  u32 = 0; // output
    const GPOEN_DISABLE: u32 = 1; // input (tri-state)
    /// `dout_mask = GENMASK(6,0)`.
    const DOUT_FIELD_MASK: u32 = 0x7F;
    /// `doen_mask = GENMASK(5,0)`.
    const DOEN_FIELD_MASK: u32 = 0x3F;

    // Four pins share each `DOUT`/`DOEN` word, one byte each. A direction
    // change or a level write rewrites that word, so it races another hart
    // on any of the other three pins. Bank 0 is motors, the payload actuator
    // and the camera.
    static GPIO_MMIO_LOCK: SpinLock<()> = SpinLock::new(());

    /// Pins the stop holds ([`gpio_write_panic`], panic handler and the
    /// safe-state drive). See `crate::hold`.
    ///
    /// That store is a read-modify-write of a word shared with three other
    /// pins, and it does not take the lock. A locked writer that sampled the
    /// word earlier and writes it back later would restore the old byte and
    /// lose the stop. Locked writers put the held pins back after their own
    /// update, still under the lock. A command that would change a held pin
    /// is refused. [`gpio_release`] is what clears the hold.
    static HOLD: PinHold = PinHold::new();

    /// Callers should have checked [`bound`]. A miss still cannot land off
    /// the controller. An unbound read is 0 and an unbound write is dropped.
    #[inline(always)]
    fn regs() -> Option<azos_drvkit::Window> {
        // SAFETY: the bus bound this base and the kernel mapped it. Every
        // offset used here is a word register in the pad controller window.
        WINDOW.base().map(|b| unsafe { azos_drvkit::Window::new(b) })
    }

    #[inline(always)]
    fn reg_read32(offset: usize) -> u32 {
        regs().map_or(0, |r| r.read32(offset))
    }

    #[inline(always)]
    fn reg_write32(offset: usize, val: u32) {
        if let Some(r) = regs() {
            r.write32(offset, val)
        }
    }

    #[inline(always)]
    fn bound() -> bool {
        WINDOW.base().is_some()
    }

    /// Whether the bus bound the pad controller. No window, no e-stop line.
    pub fn gpio_has_hardware() -> bool {
        bound()
    }

    /// Word and shift of `pin` in the byte-packed `DOUT`/`DOEN` arrays.
    /// `jh7110_gpio_set` uses `4 * (gpio / 4)` and `8 * (gpio % 4)`.
    #[inline(always)]
    pub const fn dout_doen_word_and_shift(pin: u32) -> (usize, u32) {
        (4 * (pin as usize / 4), 8 * (pin % 4))
    }

    /// Word and bit of `pin` in `GPIOIN`. `jh7110_gpio_get` uses
    /// `gpioin_reg_base + 4 * (gpio / 32)` and `BIT(gpio % 32)`.
    #[inline(always)]
    pub const fn gpioin_word_and_bit(pin: u32) -> (usize, u32) {
        ((pin as usize / 32) * 4, pin % 32)
    }

    /// Point `pin`'s `DOUT` byte at the plain high or low source.
    /// Caller holds `GPIO_MMIO_LOCK`, unless this is `gpio_write_panic`.
    fn dout_write(pin: u32, val: u32) {
        let (word, shift) = dout_doen_word_and_shift(pin);
        let mask = DOUT_FIELD_MASK << shift;
        let sel = if val & 1 != 0 { GPOUT_HIGH } else { GPOUT_LOW };
        let cur = reg_read32(DOUT + word);
        reg_write32(DOUT + word, (cur & !mask) | ((sel << shift) & mask));
    }

    /// Put held pins back after a locked store of `val` to `pin`. Under the
    /// lock. `true` when `val` is the level that remains.
    fn reassert_stops(pin: u32, val: u32) -> bool {
        HOLD.reassert_all(dout_write);
        !HOLD.refuses(pin, val)
    }

    /// Hand over the controller the bus bound at `base`, and the node's
    /// interrupt `line` (0 if the node names none). `Err` if one is already
    /// attached.
    ///
    /// Writes nothing. The window is the whole pad mux, not a spare GPIO
    /// bank. Forcing every `DOEN` byte to input would take output-enable off
    /// pads the firmware already routed (UART0 TX, I2C, PWM) and the console
    /// would go dead at bind. Direction changes when a user asks
    /// (`gpio_set_direction`, the motors, the payload, camera power,
    /// [`gpio_edge_arm`]). Every other pad keeps what the firmware left.
    pub fn gpio_attach(base: usize, line: u32) -> Result<(), Taken> {
        WINDOW.attach(base)?;
        LINE.store(line, Ordering::Release);
        Ok(())
    }

    /// Line number from the node. 0 until we know it.
    static LINE: AtomicU32 = AtomicU32::new(0);
    /// Set once [`gpio_irq_route`] has handed [`LINE`] to a CPU.
    static ROUTED: AtomicBool = AtomicBool::new(false);
    /// Serializes read-modify-write of the interrupt words. Each word covers
    /// 32 pins. Taken with interrupts off, from the kill-switch task and
    /// from the handler. Not `GPIO_MMIO_LOCK`. These are not the level
    /// registers, and the handler must not wait on a level writer.
    static IRQ_LOCK: SpinLock<()> = SpinLock::new(());

    /// Interrupt registers. `None` while the window is unbound.
    #[inline(always)]
    fn irq() -> Option<Jh7110Irq<azos_drvkit::Window>> {
        regs().map(Jh7110Irq::new)
    }

    /// Mask every pin, clear what the firmware left latched, then ask the
    /// kernel to route our line (`enable`). Returns that line once it is
    /// routed, including when an earlier call already did it.
    pub fn gpio_irq_route(enable: impl FnOnce(u32) -> bool) -> Option<u32> {
        let line = LINE.load(Ordering::Acquire);
        if !bound() || line == 0 {
            return None;
        }
        // The kill switch and a tachometer both ask. A second init would
        // mask pins the first caller already armed.
        if ROUTED.load(Ordering::Acquire) {
            return Some(line);
        }
        {
            let _g = IRQ_LOCK.lock_irqsave();
            if let Some(c) = irq() {
                c.init();
            }
        }
        if !enable(line) {
            return None;
        }
        ROUTED.store(true, Ordering::Release);
        Some(line)
    }

    /// Handler entry for `line`. `None` if this is not our line. Otherwise
    /// ack and mask the armed pin, stamp, and wake. `Some(true)` when that
    /// wake readied a task.
    pub fn gpio_edge_irq(line: u32) -> Option<bool> {
        if !ROUTED.load(Ordering::Acquire) || line != LINE.load(Ordering::Relaxed) {
            return None;
        }
        let taken = {
            let _g = IRQ_LOCK.lock_irqsave();
            irq().is_some_and(|c| {
                for (slot, pin) in super::counted() {
                    if c.take_counted(pin) {
                        super::COUNT_EDGES[slot].fetch_add(1, Ordering::Relaxed);
                    }
                }
                edge_pin().is_some_and(|pin| c.take(pin))
            })
        };
        Some(taken && edge_taken())
    }

    /// Count `pin` in the handler. Input, both edges, unmasked. `false` when
    /// the line is not routed (nothing would arrive), `pin` is out of range,
    /// direction did not stick, or no counting slot is free.
    pub fn gpio_count_arm(pin: u32) -> bool {
        if pin as usize >= GPIO_MAX_PINS || !ROUTED.load(Ordering::Acquire) {
            return false;
        }
        if gpio_set_direction(pin, GpioDir::Input) != 0 || super::count_slot_new(pin).is_none() {
            return false;
        }
        let Some(c) = irq() else { return false };
        let _g = IRQ_LOCK.lock_irqsave();
        c.set_both_edges(pin) && c.ack(pin) && c.set_unmasked(pin, true)
    }

    /// Arm `pin`. It becomes an input, both edges are enabled, a stale edge
    /// is cleared, then it is unmasked. The previous pin is masked. `Polled`
    /// if the line was never routed, and the caller samples on its own.
    pub fn gpio_edge_arm(pin: u32) -> Option<EdgeMode> {
        if pin as usize >= GPIO_MAX_PINS || gpio_set_direction(pin, GpioDir::Input) != 0 {
            return None;
        }
        if let Some(old) = edge_pin() {
            gpio_edge_disarm(old);
        }
        if !ROUTED.load(Ordering::Acquire) {
            super::EDGE_PIN.store(pin, Ordering::Release);
            return Some(EdgeMode::Polled);
        }
        let _g = IRQ_LOCK.lock_irqsave();
        let c = irq()?;
        c.set_both_edges(pin);
        c.ack(pin);
        super::EDGE_PIN.store(pin, Ordering::Release);
        c.set_unmasked(pin, true);
        Some(EdgeMode::Interrupt)
    }

    /// Unmask after the task has sampled. A latch from the masked stretch
    /// raises the line.
    pub fn gpio_edge_rearm(pin: u32) {
        if edge_pin() != Some(pin) || !ROUTED.load(Ordering::Acquire) {
            return;
        }
        let _g = IRQ_LOCK.lock_irqsave();
        if let Some(c) = irq() {
            c.set_unmasked(pin, true);
        }
    }

    /// Mask `pin` and forget that it was armed.
    pub fn gpio_edge_disarm(pin: u32) {
        if super::EDGE_PIN.compare_exchange(pin, super::NO_PIN, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return;
        }
        if ROUTED.load(Ordering::Acquire) {
            let _g = IRQ_LOCK.lock_irqsave();
            if let Some(c) = irq() {
                c.set_unmasked(pin, false);
            }
        }
    }

    /// One `gpios` pair for this controller (`#gpio-cells = <2>`). Pin, then flags.
    pub fn gpio_specifier(cells: &[u32]) -> Option<(u32, u32)> {
        match *cells {
            [pin, flags] if (pin as usize) < GPIO_MAX_PINS => Some((pin, flags)),
            _ => None,
        }
    }

    pub fn gpio_set_direction(pin: u32, dir: GpioDir) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || !bound() { return -1; }
        let (word, shift) = dout_doen_word_and_shift(pin);
        let mask = DOEN_FIELD_MASK << shift;
        let sel = match dir {
            GpioDir::Output => GPOEN_ENABLE,
            GpioDir::Input  => GPOEN_DISABLE,
        };
        let input = dir == GpioDir::Input;
        let _guard = GPIO_MMIO_LOCK.lock();
        // The stop is driving this pin. Do not tri-state it.
        if input && HOLD.held(pin).is_some() { return -1; }
        let cur = reg_read32(DOEN + word);
        reg_write32(DOEN + word, (cur & !mask) | ((sel << shift) & mask));
        if input && HOLD.held_after(pin).is_some() {
            let cur = reg_read32(DOEN + word);
            reg_write32(DOEN + word, (cur & !mask) | ((GPOEN_ENABLE << shift) & mask));
            return -1;
        }
        0
    }

    pub fn gpio_read(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || !bound() { return -1; }
        let (word, bit) = gpioin_word_and_bit(pin);
        ((reg_read32(GPIOIN + word) >> bit) & 1) as i32
    }

    /// -1 when the stop holds `pin` at the other level.
    pub fn gpio_write(pin: u32, val: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || !bound() { return -1; }
        let _guard = GPIO_MMIO_LOCK.lock();
        if HOLD.refuses(pin, val) { return -1; }
        dout_write(pin, val);
        if reassert_stops(pin, val) { 0 } else { -1 }
    }

    pub fn gpio_toggle(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || !bound() { return -1; }
        let (word, shift) = dout_doen_word_and_shift(pin);
        let mask = DOUT_FIELD_MASK << shift;
        let _guard = GPIO_MMIO_LOCK.lock();
        // Held pins cannot toggle. The stop's level would not survive it.
        if HOLD.held(pin).is_some() { return -1; }
        let cur = reg_read32(DOUT + word);
        let now_high = (cur >> shift) & DOUT_FIELD_MASK == GPOUT_HIGH;
        let sel = if now_high { GPOUT_LOW } else { GPOUT_HIGH };
        reg_write32(DOUT + word, (cur & !mask) | ((sel << shift) & mask));
        if reassert_stops(pin, (sel == GPOUT_HIGH) as u32) { 0 } else { -1 }
    }

    /// Panic and safe-state path. Does not take `GPIO_MMIO_LOCK`. A stuck
    /// holder, or a panic on another hart, would spin forever.
    ///
    /// The hold is published before the store. A locked writer still inside
    /// its read-modify-write puts the held level back when it finishes. The
    /// byte is read back and tried again, a bounded number of times, in case
    /// another lock-free writer laid a stale word over it. The pin stays put
    /// until [`gpio_release`].
    pub fn gpio_write_panic(pin: u32, val: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS || !bound() { return -1; }
        HOLD.hold(pin, val);
        let (word, shift) = dout_doen_word_and_shift(pin);
        let want = if val & 1 != 0 { GPOUT_HIGH } else { GPOUT_LOW };
        for _ in 0..4 {
            dout_write(pin, val);
            if (reg_read32(DOUT + word) >> shift) & DOUT_FIELD_MASK == want { break; }
        }
        0
    }

    /// Take [`gpio_write_panic`]'s hold off `pin`. The level is left alone.
    pub fn gpio_release(pin: u32) -> i32 {
        if pin as usize >= GPIO_MAX_PINS { return -1; }
        HOLD.release(pin);
        0
    }

    /// Level the stop wants on `pin`. `None` if the pin is not held.
    pub fn gpio_held(pin: u32) -> Option<u32> {
        if pin as usize >= GPIO_MAX_PINS { return None; }
        HOLD.held(pin)
    }

}

#[cfg(all(feature = "starfive", not(feature = "spacemit")))]
pub use mmio::*;

// Registers and offsets live in `gpio_k1.rs` (Linux `gpio-spacemit-k1.c`).
// This module owns the window the bus bound and the same `gpio_*` entry
// points the VF2 module has.
//
// A level write is one store to `GPSR` or `GPCR`, so the level path has no
// lock and a neighbour cannot undo the stop. `gpio_write_panic` only adds
// the hold from `crate::hold`. Direction is the read-modify-write of
// `GPDR`, under `DIR_LOCK`. Attach programs nothing, so reset and
// power-enable lines keep the level and direction U-Boot left. Edge detect
// is a pair of set and clear registers. Only `GAPMASK` is a
// read-modify-write, under `IRQ_LOCK`. The block has 128 pins and the kernel
// numbers `GPIO_MAX_PINS` (64). Pins 64..127, including the BPI-F3 user LED
// on GPIO 96, stay unreachable until that constant grows.

#[cfg(feature = "spacemit")]
pub mod k1 {
    use super::*;
    use crate::gpio_k1::{K1Gpio, PINS, PINS_PER_BANK};
    use crate::hold::PinHold;
    use azos_drv_base::window::{Taken, Window};
    use azos_sync::SpinLock;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    // The kernel's pin space must fit in the controller's.
    const _: () = assert!(GPIO_MAX_PINS as u32 <= PINS, "GPIO_MAX_PINS exceeds the pins of the K1 controller");

    /// `spacemit,k1-gpio` window, filled by `gpio_attach` at bind. Empty
    /// means there is no controller. Calls return -1 and the panic write
    /// does not touch the bus.
    static WINDOW: Window = Window::new();

    /// Covers the `GPDR` read-modify-write. Levels take no lock.
    static DIR_LOCK: SpinLock<()> = SpinLock::new(());

    /// Stop holds on this controller (`crate::hold`).
    static HOLD: PinHold = PinHold::new();

    /// Bound controller, or `None` before attach.
    #[inline(always)]
    fn controller() -> Option<K1Gpio<azos_drvkit::Window>> {
        // SAFETY: the bus bound this base and the kernel mapped it. `gpio_k1`
        // only uses its own register offsets, all below 0x200.
        WINDOW.base().map(|b| K1Gpio::new(unsafe { azos_drvkit::Window::new(b) }))
    }

    /// `pin` is one of the pins this kernel exposes. The K1 block is larger.
    #[inline(always)]
    fn exposed(pin: u32) -> bool {
        (pin as usize) < GPIO_MAX_PINS
    }

    /// Whether attach has run. No window means there is no e-stop output.
    pub fn gpio_has_hardware() -> bool {
        WINDOW.base().is_some()
    }

    /// Controller the bus bound at `base`, and the node's interrupt `line`
    /// (0 if the node names none). `Err` when a controller is already attached.
    pub fn gpio_attach(base: usize, line: u32) -> Result<(), Taken> {
        WINDOW.attach(base)?;
        LINE.store(line, Ordering::Release);
        azos_records::kprintln!("[GPIO] SpacemiT K1 controller @ {:#010x} ({} of {} pins exposed)",
            base, GPIO_MAX_PINS, PINS);
        Ok(())
    }

    /// The line all four banks share. 0 until the node tells us.
    static LINE: AtomicU32 = AtomicU32::new(0);
    /// [`gpio_irq_route`] has pointed [`LINE`] at a CPU.
    static ROUTED: AtomicBool = AtomicBool::new(false);
    /// `GAPMASK` is a read-modify-write. This lock, taken with interrupts
    /// off, keeps the kill-switch task and the handler off the same word.
    static IRQ_LOCK: SpinLock<()> = SpinLock::new(());

    /// Mask every pin, turn edge detect off, clear firmware latches, then
    /// ask the kernel to route the line (`enable`). The line, once routed.
    pub fn gpio_irq_route(enable: impl FnOnce(u32) -> bool) -> Option<u32> {
        let line = LINE.load(Ordering::Acquire);
        let c = controller()?;
        if line == 0 {
            return None;
        }
        // Init runs once. Doing it again would mask whatever the first
        // caller, kill switch or tachometer, had armed.
        if ROUTED.load(Ordering::Acquire) {
            return Some(line);
        }
        {
            let _g = IRQ_LOCK.lock_irqsave();
            c.edge_irq_init();
        }
        if !enable(line) {
            return None;
        }
        ROUTED.store(true, Ordering::Release);
        Some(line)
    }

    /// `line` from interrupt context. `None` when it is not ours. On our
    /// line, take the armed edge (ack, mask, stamp, wake). `Some(true)`
    /// means a task is ready.
    pub fn gpio_edge_irq(line: u32) -> Option<bool> {
        if !ROUTED.load(Ordering::Acquire) || line != LINE.load(Ordering::Relaxed) {
            return None;
        }
        let Some(c) = controller() else { return Some(false) };
        let taken = {
            let _g = IRQ_LOCK.lock_irqsave();
            for (slot, pin) in super::counted() {
                if c.take_counted(pin) {
                    super::COUNT_EDGES[slot].fetch_add(1, Ordering::Relaxed);
                }
            }
            edge_pin().is_some_and(|pin| c.take(pin))
        };
        Some(taken && edge_taken())
    }

    /// Count `pin` from the handler and leave it unmasked. `false` if we do
    /// not expose `pin`, the line is not routed, direction did not stick, or
    /// the four slots are full.
    pub fn gpio_count_arm(pin: u32) -> bool {
        if !exposed(pin) || !ROUTED.load(Ordering::Acquire) {
            return false;
        }
        if gpio_set_direction(pin, GpioDir::Input) != 0 || super::count_slot_new(pin).is_none() {
            return false;
        }
        let Some(c) = controller() else { return false };
        let _g = IRQ_LOCK.lock_irqsave();
        c.set_both_edges(pin, true) && c.ack(pin) && c.set_unmasked(pin, true)
    }

    /// Arm `pin` for both edges and unmask it. Anything armed earlier is
    /// disarmed first. `Polled` when the shared line is not routed, and the
    /// task samples on its own period.
    pub fn gpio_edge_arm(pin: u32) -> Option<EdgeMode> {
        if !exposed(pin) || gpio_set_direction(pin, GpioDir::Input) != 0 {
            return None;
        }
        let c = controller()?;
        if let Some(old) = edge_pin() {
            gpio_edge_disarm(old);
        }
        if !ROUTED.load(Ordering::Acquire) {
            super::EDGE_PIN.store(pin, Ordering::Release);
            return Some(EdgeMode::Polled);
        }
        let _g = IRQ_LOCK.lock_irqsave();
        c.set_both_edges(pin, true);
        // Anything latched before this arm is not this arm's edge. The
        // caller reads the level next.
        c.ack(pin);
        super::EDGE_PIN.store(pin, Ordering::Release);
        c.set_unmasked(pin, true);
        Some(EdgeMode::Interrupt)
    }

    /// Unmask `pin` after the sample. Edges that latched while it was masked
    /// are still in `GEDR` and raise the line from here.
    pub fn gpio_edge_rearm(pin: u32) {
        if edge_pin() != Some(pin) || !ROUTED.load(Ordering::Acquire) {
            return;
        }
        if let Some(c) = controller() {
            let _g = IRQ_LOCK.lock_irqsave();
            c.set_unmasked(pin, true);
        }
    }

    /// Mask `pin` and turn its edge detect off.
    pub fn gpio_edge_disarm(pin: u32) {
        if super::EDGE_PIN.compare_exchange(pin, super::NO_PIN, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return;
        }
        if let (true, Some(c)) = (ROUTED.load(Ordering::Acquire), controller()) {
            let _g = IRQ_LOCK.lock_irqsave();
            c.set_unmasked(pin, false);
            c.set_both_edges(pin, false);
        }
    }

    /// A `gpios` specifier (`#gpio-cells = <3>`, `spacemit,k1-gpio.yaml`).
    /// Bank, pin in the bank, flags, returned as `(pin, flags)`.
    pub fn gpio_specifier(cells: &[u32]) -> Option<(u32, u32)> {
        match *cells {
            [bank, off, flags] if off < PINS_PER_BANK => {
                let pin = bank.checked_mul(PINS_PER_BANK)?.checked_add(off)?;
                exposed(pin).then_some((pin, flags))
            }
            _ => None,
        }
    }

    /// Input is refused while the stop holds `pin`. The pin has to keep driving.
    pub fn gpio_set_direction(pin: u32, dir: GpioDir) -> i32 {
        if !exposed(pin) { return -1; }
        let Some(c) = controller() else { return -1 };
        let input = dir == GpioDir::Input;
        let _guard = DIR_LOCK.lock();
        if input && HOLD.held(pin).is_some() { return -1; }
        let ok = c.set_output(pin, !input);
        if input && HOLD.held_after(pin).is_some() {
            c.set_output(pin, true);
            return -1;
        }
        if ok { 0 } else { -1 }
    }

    pub fn gpio_read(pin: u32) -> i32 {
        if !exposed(pin) { return -1; }
        match controller().and_then(|c| c.level(pin)) {
            Some(high) => high as i32,
            None => -1,
        }
    }

    /// -1 when a hold is set and `val` is not the held level.
    pub fn gpio_write(pin: u32, val: u32) -> i32 {
        if !exposed(pin) { return -1; }
        let Some(c) = controller() else { return -1 };
        if HOLD.refuses(pin, val) { return -1; }
        let ok = c.set_level(pin, val & 1 != 0);
        let stands = HOLD.after_write(pin, val, |p, h| { c.set_level(p, h != 0); });
        if ok && stands { 0 } else { -1 }
    }

    /// The toggle would leave the stop's level, so a hold rejects it.
    pub fn gpio_toggle(pin: u32) -> i32 {
        if !exposed(pin) { return -1; }
        let Some(c) = controller() else { return -1 };
        if HOLD.held(pin).is_some() { return -1; }
        let ok = c.toggle(pin);
        if let Some(h) = HOLD.held_after(pin) {
            c.set_level(pin, h != 0);
            return -1;
        }
        if ok { 0 } else { -1 }
    }

    /// Panic and safe-state write. One store to a set or clear register.
    /// No lock, and the word is not shared with another pin. The hold lasts
    /// until [`gpio_release`].
    pub fn gpio_write_panic(pin: u32, val: u32) -> i32 {
        if !exposed(pin) { return -1; }
        let Some(c) = controller() else { return -1 };
        HOLD.hold(pin, val);
        if c.set_level(pin, val & 1 != 0) { 0 } else { -1 }
    }

    /// The stop gives `pin` back. The level stays until some later write.
    pub fn gpio_release(pin: u32) -> i32 {
        if !exposed(pin) { return -1; }
        HOLD.release(pin);
        0
    }

    /// `Some(level)` while the stop holds `pin`.
    pub fn gpio_held(pin: u32) -> Option<u32> {
        if !exposed(pin) { return None; }
        HOLD.held(pin)
    }
}

#[cfg(all(feature = "spacemit", not(feature = "starfive")))]
pub use k1::*;

// Both controllers in one image. Attach follows the node's `compatible`
// (`jh7110::gpio_attach` or `k1::gpio_attach`). Other entry points use the
// JH7110 when that window is bound, otherwise the K1, which answers -1 or
// `None` while it is unbound.
#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use mmio as jh7110;
#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use self::k1 as spacemit_k1;

#[cfg(all(feature = "starfive", feature = "spacemit"))]
mod either {
    use super::{k1 as b, mmio as a, EdgeMode, GpioDir};

    macro_rules! route {
        ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
            #[inline]
            pub fn $name($($arg: $ty),*) -> $ret {
                if a::gpio_has_hardware() { a::$name($($arg),*) } else { b::$name($($arg),*) }
            }
        )*};
    }

    route! {
        gpio_edge_irq(line: u32) -> Option<bool>;
        gpio_edge_arm(pin: u32) -> Option<EdgeMode>;
        gpio_edge_rearm(pin: u32) -> ();
        gpio_edge_disarm(pin: u32) -> ();
        gpio_specifier(cells: &[u32]) -> Option<(u32, u32)>;
        gpio_set_direction(pin: u32, dir: GpioDir) -> i32;
        gpio_read(pin: u32) -> i32;
        gpio_write(pin: u32, val: u32) -> i32;
        gpio_toggle(pin: u32) -> i32;
        gpio_write_panic(pin: u32, val: u32) -> i32;
        gpio_release(pin: u32) -> i32;
        gpio_held(pin: u32) -> Option<u32>;
    }

    pub fn gpio_has_hardware() -> bool {
        a::gpio_has_hardware() || b::gpio_has_hardware()
    }

    pub fn gpio_irq_route(enable: impl FnOnce(u32) -> bool) -> Option<u32> {
        if a::gpio_has_hardware() { a::gpio_irq_route(enable) } else { b::gpio_irq_route(enable) }
    }
}

#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub use either::*;
