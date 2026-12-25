// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PS/2 keyboard and mouse on the i8042 (x86_64), by interrupt: IRQ1 keyboard, IRQ12 mouse,
//! one shared body (the status byte names the port). The probe runs before either line is
//! unmasked. No driver unless the FADT 8042 flag is set and the self-test passes.
//! set and the self-test passes. Other ISAs read a floating bus, so [`init`] fails.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use azos_drvkit::PortIo;
use azos_sync::SpinLock;

use super::events;
use super::i8042::{self, Fail, Found, PORT_CMD, PORT_DATA, ST_AUX, ST_OBF};
use super::keymap::{pack, BTN_MOUSE, EV_KEY, EV_REL};
use super::stream::{Out, Stream};
use super::vouch;

/// The PC's ports. On another ISA the bus floats high.
struct Hw;

#[cfg(target_arch = "x86_64")]
impl PortIo for Hw {
    #[inline(always)]
    fn inb(&self, port: u16) -> u8 {
        let v: u8;
        // SAFETY: a read of the i8042's own ports (0x60/0x64).
        unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") v, options(nomem, nostack, preserves_flags)) };
        v
    }
    #[inline(always)]
    fn outb(&self, port: u16, v: u8) {
        // SAFETY: a write to the i8042's own ports (0x60/0x64).
        unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack, preserves_flags)) };
    }
}

#[cfg(not(target_arch = "x86_64"))]
impl PortIo for Hw {
    fn inb(&self, _port: u16) -> u8 { 0xFF }
    fn outb(&self, _port: u16, _v: u8) {}
}

/// Most bytes read in one interrupt. A stuck status bit must not pin the CPU in the handler.
const IRQ_BATCH: usize = 32;

static STREAM: SpinLock<Stream> = SpinLock::new(Stream::new());

/// What [`init`] found. Written once, before either line is enabled.
static FOUND: SpinLock<Option<Found>> = SpinLock::new(None);
static READY: AtomicBool = AtomicBool::new(false);

/// Wired lines (`u32::MAX` means not wired). The handler reads them without the lock.
static LINE_KBD: AtomicU32 = AtomicU32::new(u32::MAX);
static LINE_AUX: AtomicU32 = AtomicU32::new(u32::MAX);

static IRQS: AtomicU32 = AtomicU32::new(0);
static KBD_BYTES: AtomicU32 = AtomicU32::new(0);
static KEY_BYTES: AtomicU32 = AtomicU32::new(0);
static BYTE_DROPS: AtomicU32 = AtomicU32::new(0);
static MOUSE_BYTES: AtomicU32 = AtomicU32::new(0);
static MOUSE_REL: AtomicU32 = AtomicU32::new(0);
static MOUSE_BTN: AtomicU32 = AtomicU32::new(0);
static PUBLISHED: AtomicU32 = AtomicU32::new(0);
static RING_DROPS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub irqs: u32,
    pub kbd_bytes: u32,
    pub key_bytes: u32,
    /// Key bytes the RX ring refused: full, or a `^C` a lent console took.
    pub byte_drops: u32,
    pub mouse_bytes: u32,
    pub rel: u32,
    pub buttons: u32,
    pub published: u32,
    pub ring_drops: u32,
}

pub fn stats() -> Stats {
    Stats {
        irqs: IRQS.load(Ordering::Relaxed),
        kbd_bytes: KBD_BYTES.load(Ordering::Relaxed),
        key_bytes: KEY_BYTES.load(Ordering::Relaxed),
        byte_drops: BYTE_DROPS.load(Ordering::Relaxed),
        mouse_bytes: MOUSE_BYTES.load(Ordering::Relaxed),
        rel: MOUSE_REL.load(Ordering::Relaxed),
        buttons: MOUSE_BTN.load(Ordering::Relaxed),
        published: PUBLISHED.load(Ordering::Relaxed),
        ring_drops: RING_DROPS.load(Ordering::Relaxed),
    }
}

/// Probe in task context, before either line is enabled.
/// `Ok((keyboard, mouse))` says which ports answered.
pub fn init() -> Result<(bool, bool), Fail> {
    let found = i8042::init(&Hw, azos_limits::PS2_WAIT_SPINS as u32)?;
    *FOUND.lock() = Some(found);
    STREAM.lock().set_wheel(found.wheel);
    READY.store(true, Ordering::Release);
    Ok((found.kbd, found.aux))
}

/// Lines the kernel routed (`u32::MAX` means none). Call before the controller unmasks them.
pub fn set_irq_lines(kbd: u32, aux: u32) {
    LINE_KBD.store(kbd, Ordering::Release);
    LINE_AUX.store(aux, Ordering::Release);
}

/// A keyboard answered its reset and its line is wired.
pub fn has_keyboard() -> bool {
    LINE_KBD.load(Ordering::Acquire) != u32::MAX
}

/// Let the controller raise its lines. Route them first.
pub fn enable_irqs() -> Result<(), Fail> {
    let found = (*FOUND.lock()).ok_or(Fail::NoDevice)?;
    i8042::enable_irqs(&Hw, azos_limits::PS2_WAIT_SPINS as u32, &found)
}

pub fn owns_line(line: u32) -> bool {
    line != u32::MAX
        && (LINE_KBD.load(Ordering::Acquire) == line || LINE_AUX.load(Ordering::Acquire) == line)
}

/// Publish one event. `console` means the console holds the focus.
/// True when the caller must wake the parked reader.
fn publish(ty: u16, code: u16, value: u32, console: bool) -> bool {
    let r = events::publish(pack(ty, code, value), console);
    if r.kept() {
        PUBLISHED.fetch_add(1, Ordering::Relaxed);
    } else {
        RING_DROPS.fetch_add(1, Ordering::Relaxed);
    }
    if r.wake() {
        azos_console::uart::rx_nudge();
    }
    r.wake()
}

/// Interrupt entry, interrupts already off. `None` if `line` is not ours.
/// `Some(true)`: wake the console's parked reader.
/// Both lines share this body. The status byte names the port, so a byte is
/// never taken for the wrong device.
pub fn irq(line: u32) -> Option<bool> {
    if !owns_line(line) {
        return None;
    }
    if !READY.load(Ordering::Acquire) {
        return Some(false);
    }
    IRQS.fetch_add(1, Ordering::Relaxed);
    Some(drain(&Hw))
}

/// Take what the controller at `hw` has, and deliver it. True when the parked reader is owed a wake.
pub(crate) fn drain(hw: &impl PortIo) -> bool {
    let mut st = STREAM.lock();
    let mut wake = false;
    for _ in 0..IRQ_BATCH {
        let status = hw.inb(PORT_CMD);
        if status & ST_OBF == 0 {
            break;
        }
        let b = hw.inb(PORT_DATA);
        let aux = status & ST_AUX != 0;
        if aux {
            MOUSE_BYTES.fetch_add(1, Ordering::Relaxed);
        } else {
            KBD_BYTES.fetch_add(1, Ordering::Relaxed);
        }
        // Read per byte. The previous byte's attention chord may have moved the focus.
        let console = events::console_holds();
        // The byte comes right after the key that made it.
        let mut eaten = false;
        st.feed(aux, b, console, |o| match o {
            Out::Byte(_) if eaten => {}
            Out::Byte(c) => {
                if azos_console::uart::rx_push(c) {
                    KEY_BYTES.fetch_add(1, Ordering::Relaxed);
                    wake = true;
                } else {
                    BYTE_DROPS.fetch_add(1, Ordering::Relaxed);
                }
            }
            // The console took this key. The input stream gets it; the terminal ring does not.
            Out::Taken(code, value) => {
                eaten = vouch::KEYS.key(EV_KEY, code, value);
                if !eaten {
                    events::observe(pack(EV_KEY, code, value), true)
                }
            }
            // A task holds the focus. This goes to that holder, through the stream.
            Out::Withheld(ty, code, value) => {
                if !vouch::KEYS.key(ty, code, value) {
                    events::observe(pack(ty, code, value), false)
                }
            }
            Out::Attention => events::attention(),
            // A key with no byte is no digit, but it may be Ctrl or Alt.
            Out::Event(ty, code, value) if vouch::KEYS.key(ty, code, value) => {}
            Out::Event(ty, code, value) => {
                if ty == EV_REL {
                    MOUSE_REL.fetch_add(1, Ordering::Relaxed);
                } else if ty == EV_KEY && code >= BTN_MOUSE {
                    MOUSE_BTN.fetch_add(1, Ordering::Relaxed);
                }
                wake |= publish(ty, code, value, console);
            }
        });
    }
    wake
}
