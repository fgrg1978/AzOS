// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The two halves of a ring-3 class driver over the mock: the kernel's side
//! (core, `Bridge`, the region it owns) and the driver's `Port`, joined by the
//! rule the class driver registers under. The driver's wait is a turn of the
//! kernel, which is what the scheduler would run while it sleeps. Suites for a
//! class (`usb-hid-tests`) place their driver over it.

use std::cell::RefCell;
use std::rc::Rc;

use azos_devif::outcome::{BAD_ARGUMENT, OK};
use azos_usb::class::{Claim, Match, Registry, UsbClass, UsbClassDirect};
use azos_usb::hw::Clock;
use azos_usb::listing::Lister;
use azos_usb::ring3::{Bridge, Layout, Port, Sys, View, Window, WindowMemory};
use azos_usb::usbcore::pipe::PipeRings;
use azos_usb::MAX_PIPES;

use crate::harness::Rig;
use crate::mock::Config;

pub const WINDOW: usize = 16 * 4096;

struct Proxy<'a>(&'a mut Bridge<'static>);

impl UsbClass for Proxy<'_> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> azos_devif::Out<u32> {
        azos_devif::Out::new(if self.0.offer(Claim(claim), vid_pid, triple, speed_port) { OK } else { BAD_ARGUMENT }, 0)
    }
    fn detach(&mut self, claim: u64) -> azos_devif::Out<u32> {
        self.0.retire(Claim(claim));
        azos_devif::Out::new(OK, 0)
    }
}

/// The kernel's half: the core, the bridge and the region it owns.
pub struct Kernel {
    pub rig: Rig,
    pub rule: Match,
    pub bridge: Bridge<'static>,
    pub view: View,
    pub woke_driver: u32,
}

impl Kernel {
    pub fn turn(&mut self) {
        let mut proxy = UsbClassDirect(Proxy(&mut self.bridge));
        let mut reg = Registry::new();
        reg.register(0, Lister::rule(), &mut self.rig.lister).unwrap();
        reg.register(1, self.rule, &mut proxy).unwrap();
        self.rig.usb.service(&mut reg);
        drop(reg);
        drop(proxy);
        let p = self.bridge.pump(&mut self.rig.usb, &self.view);
        if p.to_driver && self.view.ring_driver().is_some() {
            self.woke_driver += 1;
        }
        self.rig.hw.clock().delay_us(1_000);
    }
}

/// The driver's wait is a turn of the kernel, which is what the scheduler
/// would run while it sleeps.
pub struct KSys(pub Rc<RefCell<Kernel>>);

impl Sys for KSys {
    fn wake(&mut self, _addr: usize) {}
    fn park(&mut self, _view: &View, _seen: u32) -> bool {
        self.0.borrow_mut().turn();
        true
    }
}

pub struct Placed {
    pub kernel: Rc<RefCell<Kernel>>,
    pub port: Port<'static, KSys>,
    pub local: &'static [PipeRings; MAX_PIPES],
}


impl Placed {
    /// A core over the mock, a region of `upper` bytes of class rings and a
    /// [`WINDOW`], and a driver registered under `rule`.
    pub fn new(cfg: Config, rule: Match, upper: usize) -> Placed {
        let rig = Rig::with(cfg);
        let layout = Layout::new(upper, WINDOW);
        let region = rig.buffer(layout.total);
        // SAFETY: the mock's region is zeroed, page aligned and ours.
        let view = unsafe { View::create(region.cpu() as usize, layout) };
        let window = Window { cpu: region.cpu().wrapping_add(layout.window), bus: region.bus() + layout.window as u64, len: layout.window_len };
        let bridge = Bridge::new(rig.rings, window);
        let kernel = Rc::new(RefCell::new(Kernel { rig, rule, bridge, view, woke_driver: 0 }));
        let local: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
        // SAFETY: the window of the region the mock allocated, used by nothing else here.
        let mem = unsafe { WindowMemory::new(view.window(), layout.window_len) }.unwrap();
        let port = Port::new(view, KSys(kernel.clone()), mem, local);
        Placed { kernel, port, local }
    }

    /// The driver process starts again: new rings of its own, a new port over
    /// the same region, and the hello that resets the kernel's side.
    pub fn restart(&mut self) -> bool {
        let view = *self.port.view();
        let local: &'static [PipeRings; MAX_PIPES] = Box::leak(Box::new(std::array::from_fn(|_| PipeRings::new())));
        // SAFETY: the same window, whose old user has stopped.
        let mem = unsafe { WindowMemory::new(view.window(), view.layout.window_len) }.unwrap();
        self.port = Port::new(view, KSys(self.kernel.clone()), mem, local);
        self.local = local;
        self.port.hello()
    }

    pub fn turns(&self, n: u32) {
        for _ in 0..n {
            self.kernel.borrow_mut().turn();
        }
    }

    /// One round: the driver's descriptors out, a turn of the kernel, the completions in.
    pub fn round(&mut self) {
        self.port.pump();
        self.turns(1);
        self.port.pump();
    }
}

