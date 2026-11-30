// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Consumer of the input event ring: events the console has no byte for.
//! A full ring drops the newest event. A lost release would stick a modifier or button (Shift stuck turns mouse reporting off), so once that drop has been drained the held state is let go.

use crate::keys::{self, Mods};
use crate::mouse::{Mouse, Sink};
use azos_input_wire::event::*;
use azos_input_wire::screen::{Overlay, Viewer};
use azos_rings::region::{RingSleep, SpscRing};
use core::sync::atomic::{AtomicU32, Ordering};

/// Most events one [`Input::pump`] takes, so a flood cannot starve the terminal's other work.
pub const BATCH: usize = 128;

pub trait EventSource {
    fn pop(&mut self) -> Option<u64>;
    /// About to sleep. `false`: an event arrived meanwhile, so do not sleep.
    fn announce(&mut self) -> bool;
    /// Awake again: withdraw the announcement.
    fn woke(&mut self);
    /// Events the producer dropped since it began. The count wraps.
    fn drops(&self) -> u32;
}

impl EventSource for SpscRing {
    fn pop(&mut self) -> Option<u64> {
        match self.try_pop() {
            (azos_rings::region::RingStep::Blocked, _) => None,
            (_, w) => Some(w),
        }
    }

    fn announce(&mut self) -> bool {
        matches!(self.consumer_sleep(), RingSleep::Wait { .. })
    }

    fn woke(&mut self) {
        self.consumer_woke();
    }

    fn drops(&self) -> u32 {
        // SAFETY: the mapping is the event region. `main.rs` checked it reaches the counter's line (`DROPS_OFFSET`), and it stays mapped.
        unsafe { &*((self.base + DROPS_OFFSET) as *const AtomicU32) }.load(Ordering::Acquire)
    }
}

pub struct Input<R: EventSource> {
    ring: R,
    screen: Option<Viewer>,
    mods: Mods,
    mouse: Mouse,
    /// The last overlay written to the region.
    shown: Overlay,
    /// Producer drop count at which the held state was last made sure of.
    drops: u32,
}

impl<R: EventSource> Input<R> {
    /// Drop what piled up before there was a consumer. Stale keys and motion should not be acted on.
    pub fn new(mut ring: R, screen: Option<Viewer>) -> Self {
        while ring.pop().is_some() {}
        let drops = ring.drops();
        let mut s = Self { ring, screen, mods: Mods::new(), mouse: Mouse::new(), shown: Overlay::default(), drops };
        if let Some(scr) = &s.screen {
            s.mouse.sync(scr);
        }
        s
    }

    pub fn has_screen(&self) -> bool {
        self.screen.is_some()
    }

    pub fn console_key(&mut self) {
        self.mouse.key_pressed();
    }

    /// The foreground program is gone. Forget the mouse mode it left on.
    pub fn job_ended(&mut self) {
        if let Some(scr) = &self.screen {
            scr.clear_mouse_mode();
        }
    }

    pub fn pump(&mut self, now_ns: u64, sink: &mut impl Sink) -> bool {
        if let Some(scr) = &self.screen {
            self.mouse.sync(scr);
        }
        // Read before draining. A drop that lands while draining is seen the next time.
        let drops = self.ring.drops();
        let mut any = false;
        let mut drained = false;
        for _ in 0..BATCH {
            let Some(w) = self.ring.pop() else {
                drained = true;
                break;
            };
            any = true;
            let (ty, code, value) = unpack(w);
            self.event(ty, code, value, now_ns, sink);
        }
        // Only after the ring is empty, so no event from before the drop is still to come. What was pressed after it is forgotten as well.
        if drained && drops != self.drops {
            self.drops = drops;
            self.let_go(now_ns, sink);
        }
        any
    }

    pub fn announce(&mut self) -> bool {
        self.ring.announce()
    }

    pub fn woke(&mut self) {
        self.ring.woke();
    }

    /// Forget what is held: a release may have been dropped.
    fn let_go(&mut self, now_ns: u64, sink: &mut impl Sink) {
        self.mods = Mods::new();
        if let Some(scr) = &self.screen {
            self.mouse.release_all(now_ns, scr, &self.mods, sink);
        }
    }

    fn event(&mut self, ty: u16, code: u16, value: u32, now_ns: u64, sink: &mut impl Sink) {
        match ty {
            EV_KEY if code < BTN_MOUSE => {
                if self.mods.key(code, value) || value == 0 {
                    return;
                }
                self.mouse.key_pressed();
                // The secure-attention chord is the terminal server's alone. It is not an escape sequence, and a repeat (value 2) is not a second press.
                if attention(code, self.mods.ctrl(), self.mods.alt()) {
                    if value == 1 {
                        sink.attention();
                    }
                    return;
                }
                if let Some(seq) = keys::encode(code, &self.mods) {
                    sink.push(seq.bytes());
                }
            }
            EV_KEY => {
                if let Some(scr) = &self.screen {
                    self.mouse.button(code, value != 0, now_ns, scr, &self.mods, sink);
                }
            }
            EV_REL => {
                let Some(scr) = &self.screen else { return };
                match code {
                    // The value is a device's 32 bits, two's complement: any i32.
                    REL_X | REL_Y => self.mouse.rel(code, value as i32, scr, &self.mods, sink),
                    REL_WHEEL => self.mouse.wheel(value as i32, scr, &self.mods, sink),
                    _ => {}
                }
            }
            EV_ABS => {
                if let Some(scr) = &self.screen {
                    self.mouse.abs(code, value, scr, &self.mods, sink);
                }
            }
            _ => {}
        }
    }

    /// `true`: the overlay changed, was written to the screen region, and the renderer should draw it.
    pub fn flush_overlay(&mut self) -> bool {
        let Some(scr) = &self.screen else { return false };
        if !self.mouse.take_dirty() {
            return false;
        }
        let o = self.mouse.overlay();
        if o == self.shown {
            return false;
        }
        scr.set_overlay(&o);
        self.shown = o;
        true
    }

    #[cfg(test)]
    pub fn mods(&self) -> Mods {
        self.mods
    }

    #[cfg(test)]
    pub fn mouse(&self) -> &Mouse {
        &self.mouse
    }
}
