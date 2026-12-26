// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! CDC-ACM behind a sleeping mutex: opening pipes goes through controller commands, which sleep.
//! Nothing holds that lock across a wait for the device. `pump` only tries it. A queued transfer kicks the `usb` task instead of waiting out `USB_POLL_MS`.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_devif::uart::{Chunk, ChunkSink, ChunkSource, RxQueue, Status, TxQueue};
use azos_devif::{Cap, Out};
use azos_sync::kmutex::Mutex;
use azos_syscall::devices::SerialLine;
use azos_usb::class::cdc::CdcAcm;
use azos_usb::class::{Controllers, Match, UsbClass};
use azos_usb::confirm::Subject;
use azos_usb::hw::{Clock, Memory};

#[derive(Clone, Copy, Debug)]
pub(super) enum Event {
    None,
    /// Came up: offer it to the `Uart` table.
    Up(Subject),
    /// Went away or failed: withdraw it.
    Down,
}

pub(super) struct UsbSerial<'q, M: Memory, C: Clock> {
    acm: Mutex<CdcAcm<'q, M, C>>,
    /// Wake the `usb` task. A transfer was queued.
    kick: fn(),
    /// Reported up, not yet down. Only the `usb` task writes it.
    up: AtomicBool,
}

impl<'q, M: Memory + Send, C: Clock + Send> UsbSerial<'q, M, C> {
    pub(super) fn new(acm: CdcAcm<'q, M, C>, kick: fn()) -> Self {
        UsbSerial { acm: Mutex::new(acm), kick, up: AtomicBool::new(false) }
    }

    /// One registry entry each: communications interface, then data interface.
    pub(super) const fn rules() -> [Match; 2] {
        [CdcAcm::<'q, M, C>::comm_rule(), CdcAcm::<'q, M, C>::data_rule()]
    }

    /// Call twice, once per rule. The wrapper takes the lock per call. The registry would hold it for the whole service call.
    pub(super) fn class(&self) -> SerialClass<'_, 'q, M, C> {
        SerialClass(self)
    }

    /// After the core's turn. Open the pipes the core handed over.
    pub(super) fn drive(&self, usb: &mut dyn Controllers) -> Event {
        let ready = {
            let mut c = self.acm.lock();
            while let Some(claim) = c.session_wanted() {
                if !usb.with(claim, &mut |dev| c.open(dev)) {
                    break;
                }
            }
            c.service();
            if let Some(claim) = c.strike_owed() {
                usb.start_over(claim);
            }
            c.is_ready().then(|| c.data()).flatten()
        };
        let who = ready.and_then(|(claim, vid_pid)| {
            let f = usb.facts(claim, |_| false)?;
            let mut triple = 0;
            usb.with(claim, &mut |dev| triple = dev.info(1).value as u32);
            Some(Subject { claim, root_port: f.root_port, vid_pid, triple, before: f.before, named: f.named, unlisted: f.unlisted, approved: f.approved, contained: f.contained })
        });
        match (who, self.up.swap(who.is_some(), Ordering::AcqRel)) {
            (Some(who), false) => Event::Up(who),
            (None, true) => Event::Down,
            _ => Event::None,
        }
    }

    /// [`CdcAcm::at_rest`].
    pub(super) fn at_rest(&self) -> bool {
        self.acm.lock().at_rest()
    }

    /// What `f` asked for, a line setting too, is the next turn's: wake the task for it.
    fn with<T>(&self, f: impl FnOnce(&mut CdcAcm<'q, M, C>) -> T) -> T {
        let (r, submitted) = {
            let mut c = self.acm.lock();
            let r = f(&mut c);
            (r, c.take_submitted() || !c.at_rest())
        };
        if submitted {
            (self.kick)();
        }
        r
    }
}

/// `pump` is generic over the ends. The table hands it trait objects.
struct DynSink<'a>(&'a mut dyn ChunkSink);

impl ChunkSink for DynSink<'_> {
    fn push(&mut self, chunk: &Chunk) -> bool {
        self.0.push(chunk)
    }
}

struct DynSource<'a>(&'a mut dyn ChunkSource);

impl ChunkSource for DynSource<'_> {
    fn pop(&mut self) -> Option<Chunk> {
        self.0.pop()
    }
}

impl<'q, M: Memory + Send, C: Clock + Send> SerialLine for UsbSerial<'q, M, C> {
    fn configure(&self, baud: u32, data_bits: u32, parity: u32, stop_bits: u32) -> Out<()> {
        self.with(|c| azos_devif::Uart::configure(c, baud, data_bits, parity, stop_bits))
    }

    fn attach(&self, rx: Cap<RxQueue>, tx: Cap<TxQueue>) -> Out<()> {
        self.with(|c| azos_devif::Uart::attach(c, rx, tx))
    }

    fn attach_kernel(&self) -> Out<()> {
        self.with(|c| c.attach_kernel())
    }

    fn detach(&self) -> Out<()> {
        self.with(|c| azos_devif::Uart::detach(c))
    }

    fn status(&self) -> Out<Status> {
        azos_devif::Uart::status(&*self.acm.lock())
    }

    fn pump(&self, rx: &mut dyn ChunkSink, tx: &mut dyn ChunkSource) -> usize {
        let (moved, submitted) = {
            let Some(mut c) = self.acm.try_lock() else { return 0 };
            let moved = c.pump(&mut DynSink(rx), &mut DynSource(tx));
            (moved, c.take_submitted())
        };
        if submitted {
            (self.kick)();
        }
        moved
    }
}

pub(super) struct SerialClass<'a, 'q, M: Memory, C: Clock>(&'a UsbSerial<'q, M, C>);

impl<M: Memory + Send, C: Clock + Send> UsbClass for SerialClass<'_, '_, M, C> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        UsbClass::attach(&mut *self.0.acm.lock(), claim, vid_pid, triple, speed_port)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        UsbClass::detach(&mut *self.0.acm.lock(), claim)
    }
}
