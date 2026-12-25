// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB NIC adapter for a [`NetFunction`] (CDC-ECM/NCM or SMSC LAN95xx), behind a sleeping mutex.
//! Opening pipes sleeps in the core. Every other use is short and never waits on the device.
//! Queuing a transfer kicks the `usb` task instead of waiting out `USB_POLL_MS`. That task wakes the net poller when frames wait.

use azos_devif::Out;
use azos_drv_api::net::{NetError, NetQueue, ETH_FRAME_MAX};
use azos_sync::kmutex::Mutex;
use azos_usb::class::cdc::SendError;
use azos_usb::class::net::NetFunction;
use azos_usb::class::{Controllers, UsbClass};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// The function came up: register the NIC.
    Up,
    /// The function went away or failed: unregister the NIC.
    Down,
}

pub struct UsbNic<F: NetFunction> {
    func: Mutex<F>,
    /// Wake the `usb` task: a transfer was queued.
    kick: fn(),
    /// The NIC was reported up and not yet down. Touched by the `usb` task only.
    up: core::sync::atomic::AtomicBool,
}

impl<F: NetFunction + Send> UsbNic<F> {
    pub fn new(func: F, kick: fn()) -> Self {
        UsbNic { func: Mutex::new(func), kick, up: core::sync::atomic::AtomicBool::new(false) }
    }

    /// A class driver to register with the USB core (once per rule): it takes this NIC's lock for each call, which the registry holds for a whole service call otherwise.
    pub fn class(&self) -> NicClass<'_, F> {
        NicClass(self)
    }

    /// Run after the core's service turn.
    pub fn drive(&self, usb: &mut dyn Controllers) -> Event {
        use core::sync::atomic::Ordering;
        let ready = {
            let mut f = self.func.lock();
            while let Some(claim) = f.session_wanted() {
                if !usb.with(claim, &mut |dev| f.open(dev)) {
                    break;
                }
            }
            f.service();
            if let Some(claim) = f.strike_owed() {
                usb.start_over(claim);
            }
            f.is_ready()
        };
        match (ready, self.up.swap(ready, Ordering::AcqRel)) {
            (true, false) => Event::Up,
            (false, true) => Event::Down,
            _ => Event::None,
        }
    }

    pub fn inspect<T>(&self, f: impl FnOnce(&F) -> T) -> T {
        f(&self.func.lock())
    }

    pub fn rx_pending(&self) -> bool {
        self.func.lock().rx_pending()
    }

    fn with<T>(&self, f: impl FnOnce(&mut F) -> T) -> T {
        let (r, submitted) = {
            let mut c = self.func.lock();
            let r = f(&mut c);
            (r, c.take_submitted())
        };
        if submitted {
            (self.kick)();
        }
        r
    }
}

impl<F: NetFunction + Send> NetQueue for UsbNic<F> {
    fn post(&self, frame: &[u8]) -> Result<usize, NetError> {
        self.with(|c| c.send(frame)).map(|()| frame.len()).map_err(|e| match e {
            SendError::NotReady => NetError::NotReady,
            SendError::BadLength => NetError::BadLength,
            SendError::QueueFull => NetError::QueueFull,
        })
    }

    fn ring(&self) {
        self.with(|c| c.ring());
    }

    /// One lock a frame, none while `f` runs (it may post): one copy into a stack buffer each.
    fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        let mut buf = [0u8; ETH_FRAME_MAX];
        let mut n = 0;
        while n < max {
            let len = self.with(|c| if c.is_ready() { c.recv(&mut buf) } else { 0 });
            if len == 0 {
                break;
            }
            f(&buf[..len.min(buf.len())]);
            n += 1;
        }
        n
    }

    fn mac(&self) -> [u8; 6] {
        self.func.lock().mac()
    }

    fn is_ready(&self) -> bool {
        self.func.lock().is_ready()
    }

    /// The task that turns the function wakes the poller when frames wait ([`UsbNic::rx_pending`]).
    fn wakes_poller(&self) -> bool {
        true
    }
}

pub struct NicClass<'a, F: NetFunction>(&'a UsbNic<F>);

impl<F: NetFunction + Send> UsbClass for NicClass<'_, F> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        self.0.func.lock().attach(claim, vid_pid, triple, speed_port)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        self.0.func.lock().detach(claim)
    }
}
