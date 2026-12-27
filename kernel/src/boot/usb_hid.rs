// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel side of USB HID (Kconfig `USB_HID`): keys go through the keymap into the console RX ring or the input event ring. The class driver is `azos_usb_hid`.
//! `kernel` placement holds the driver. `ring3` holds a [`Proxy`](azos_usb_hid::ring3::Proxy) over `HIDDRV.ELF` and the same [`KernelSink`], so the console cannot tell them apart.
//! The other producers run in an interrupt with interrupts off. This task must mask interrupts for the push: those ring locks are taken that way, and an interrupt on the same hart would spin forever. The reader is woken afterwards ([`super::console_rx_wake`]).

use azos_arch::Interrupts;
use azos_drv_input::{events, vouch};
use azos_drv_input::keymap::{route, Keymap, Route, EV_KEY};
use azos_input_wire::event::pack;
use azos_sync::kmutex::Mutex;
use azos_usb::class::UsbClassDirect;
use azos_usb_hid::driver::MAX_BINDS;
use azos_usb_hid::guard::Guard;
#[cfg(not(feature = "usb-hid-ring3"))]
use azos_usb_hid::{HidClass, Policy};
use azos_usb_hid::Sink;

use crate::kprintln;

/// Where the events of the HID interfaces end.
pub(crate) struct KernelSink {
    keymaps: [Keymap; MAX_BINDS],
    /// A parked console reader is owed a wake: bytes were queued, or the terminal server was nudged, since the last [`KernelSink::take_wake`].
    wake: bool,
}

impl KernelSink {
    const fn new() -> KernelSink {
        KernelSink { keymaps: [Keymap::new(); MAX_BINDS], wake: false }
    }

    /// Whether the console's reader is owed a wake. Clears it.
    pub(crate) fn take_wake(&mut self) -> bool {
        core::mem::take(&mut self.wake)
    }
}

impl Sink for KernelSink {
    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32) {
        let Some(km) = self.keymaps.get_mut(dev as usize) else { return };
        let irq = azos_arch::ARCH.disable_all();
        let console = events::console_holds();
        let r = route(km, ty, code, value, console);
        if r == Route::Attention {
            events::attention();
        }
        match r {
            // A digit for the code on the trusted screen goes to no program.
            _ if vouch::KEYS.key(ty, code, value) => {}
            // A full console ring, or one not live yet, drops the byte, as the UART path does. The user types it again.
            Route::Byte(b) => {
                events::observe(pack(ty, code, value), true);
                self.wake |= azos_console::uart::rx_push(b)
            }
            // The release of a key that produced a byte still belongs on the input stream.
            Route::Consumed => {
                if ty == EV_KEY {
                    events::observe(pack(ty, code, value), true);
                }
            }
            // A task holds the focus, so this goes to the holder's stream only.
            Route::Withheld => events::observe(pack(ty, code, value), false),
            Route::Publish | Route::Attention => {
                // A full event ring drops the event and counts the drop. The terminal server resynchronizes on that counter.
                let r = events::publish(pack(ty, code, value), console);
                if r.wake() {
                    azos_console::uart::rx_nudge();
                    self.wake = true;
                }
            }
        }
        azos_arch::ARCH.restore(irq);
    }

    fn gone(&mut self, dev: u8) {
        if let Some(km) = self.keymaps.get_mut(dev as usize) {
            *km = Keymap::new();
        }
    }
}

/// The driver and its sink, held for a service turn of the `usb` task.
pub(crate) struct Hid {
    #[cfg(not(feature = "usb-hid-ring3"))]
    pub(crate) class: UsbClassDirect<HidClass<'static>>,
    #[cfg(feature = "usb-hid-ring3")]
    pub(crate) class: UsbClassDirect<azos_usb_hid::ring3::Proxy<'static>>,
    /// Holds the keys of a device plugged in after boot.
    guard: Guard,
    pub(crate) sink: KernelSink,
    /// Interfaces whose reports were flowing at the last turn, to print a change.
    running: usize,
    /// The driver's region, once made.
    #[cfg(feature = "usb-hid-ring3")]
    placed: Option<super::usb_ring3::Placed>,
}

#[cfg(not(feature = "usb-hid-ring3"))]
const fn driver() -> UsbClassDirect<HidClass<'static>> {
    UsbClassDirect(HidClass::new(&super::usb::RINGS, Policy::BUILD))
}

/// The region's shape: the HID driver's event ring and the window.
#[cfg(feature = "usb-hid-ring3")]
const LAYOUT: azos_usb::ring3::Layout =
    azos_usb::ring3::Layout::new(azos_usb_hid::ring3::UPPER_BYTES, azos_limits::USB_HID_RING3_WINDOW_KB as usize * 1024);

#[cfg(feature = "usb-hid-ring3")]
const fn driver() -> UsbClassDirect<azos_usb_hid::ring3::Proxy<'static>> {
    use azos_usb::ring3::Bridge;
    UsbClassDirect(azos_usb_hid::ring3::Proxy::new(
        Bridge::unarmed(&super::usb::RINGS),
        azos_usb_hid::Policy::BUILD,
    ))
}

/// The one HID driver of the one USB host. Static: it is about 15 KiB.
pub(crate) static HID: Mutex<Hid> = Mutex::new(Hid {
    class: driver(),
    guard: Guard::new(),
    sink: KernelSink::new(),
    running: 0,
    #[cfg(feature = "usb-hid-ring3")]
    placed: None,
});

#[cfg(not(feature = "usb-hid-ring3"))]
impl Hid {
    /// After the core's service: advance the interfaces, decode what arrived, and wake the console reader if input came.
    pub(crate) fn poll<R, M, C>(&mut self, usb: &mut azos_usb::usbcore::Usb<'static, R, M, C>)
    where
        R: azos_usb::hw::Regs,
        M: azos_usb::hw::Memory,
        C: azos_usb::hw::Clock,
    {
        let now_ms = super::usb::now_ms();
        self.class.0.poll(usb, now_ms, &mut self.guard.over(&mut super::usb::gate::GATE.lock(), &mut self.sink, now_ms));
        let running = self.class.0.running();
        if running != self.running {
            kprintln!("[USB-HID] {} interface(s) delivering reports", running);
            self.running = running;
        }
        if self.sink.take_wake() {
            super::console_rx_wake();
        }
    }
}

#[cfg(feature = "usb-hid-ring3")]
static DOOR: super::usb_ring3::Door = super::usb_ring3::Door::new();

/// Make the driver's region, before any task is seeded (its row is granted it). With no controller the row is left out:
/// its hello would never be answered. Canary `canary=usb-hid-absent-starts`: it starts anyway.
#[cfg(feature = "usb-hid-ring3")]
pub(crate) fn install_region() {
    if !super::usb::controllers_up() && !canary!("usb-hid-absent-starts") {
        super::launch::leave_unneeded("[USB-HID]", azos_topology::builder::TASK_HIDDRV_IMAGE, format_args!("no USB controller is up"));
        return;
    }
    HID.lock().placed = super::usb_ring3::create(azos_ipc::kregion::Region::UsbHid, LAYOUT, "HID");
}

/// Controller `index` is up: map its slice of the window. The first one mapped starts the door.
#[cfg(feature = "usb-hid-ring3")]
pub(crate) fn arm(index: usize, domain: &dyn azos_dma::DmaDomain, mask: u64) {
    let mut h = HID.lock();
    let Some(p) = h.placed else { return };
    if canary!("usb-hid-window-refused") {
        return;
    }
    let Some(window) = p.window(index, domain, mask, "HID") else { return };
    let first = (0..azos_usb::HC_MAX as u8).all(|k| h.class.0.bridge().window(k).is_none());
    h.class.0.arm(p.view, index as u8, window);
    if !first {
        return;
    }
    DOOR.arm(&p);
    azos_sched::task_create("usb-hid-door", door_task, 0, azos_sched::DEFAULT_PRIORITY);
}

/// After every controller was armed: with no slice mapped, the driver's hello is answered with nothing to serve.
#[cfg(feature = "usb-hid-ring3")]
pub(crate) fn close_if_unarmed() {
    let h = HID.lock();
    let Some(p) = h.placed else { return };
    if h.class.0.bridge().close_if_unarmed(&p.view) {
        azos_records::kwarn!("[USB-HID] no USB controller has a window for the ring-3 HID driver: it is told there is nothing to serve");
    }
}

#[cfg(feature = "usb-hid-ring3")]
fn door_task(_arg: usize) {
    DOOR.run(super::usb::usb_kick)
}

#[cfg(feature = "usb-hid-ring3")]
impl Hid {
    /// After the core's service: admit what is new, run the bridge, take the driver's events, and wake the driver and the console reader.
    pub(crate) fn poll(&mut self, usb: &mut dyn azos_usb::class::Controllers) {
        let Some(p) = self.placed else { return };
        let turn = self.class.0.poll(usb, &mut self.guard.over(&mut super::usb::gate::GATE.lock(), &mut self.sink, super::usb::now_ms()));
        if let Some(addr) = turn.wake_driver {
            azos_ipc::port::notify_wake_kernel(p.obj, (addr - p.view.base()) as u32, 1);
        }
        if turn.lost != 0 {
            azos_records::kwarn!("[USB-HID] {} answer(s) for a removed device dropped: the ring-3 driver did not read them", turn.lost);
        }
        if turn.cut_off {
            azos_records::kwarn!("[USB-HID] the ring-3 driver broke its region's contract: its pipes are closed and it is offered nothing more");
        }
        let running = self.class.0.offered();
        if running != self.running {
            kprintln!("[USB-HID] {} interface(s) offered to the ring-3 driver", running);
            self.running = running;
        }
        if self.sink.take_wake() {
            super::console_rx_wake();
        }
    }
}
