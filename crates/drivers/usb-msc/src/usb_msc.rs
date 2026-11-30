// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB mass-storage (`USB_STORAGE`) behind a sleeping mutex: controller commands call `delay_us`.
//! One Bulk-Only command at a time (no tags). This disk is not the boot block device.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use azos_drv_api::block::DeviceWait;
use azos_records::kprintln;
use azos_sync::kmutex::Mutex;
use azos_usb::class::msc::{look, state_code, Fail, IoStatus, Look, Msc, State, Take};
use azos_usb::class::{UsbClass, UsbDevice as _};
use azos_usb::hw::{Clock, Memory, Regs};
use azos_usb::usbcore::Usb;
use azos_devif::Out;

use azos_drv_block::queue::{Claim, Failure, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, ReqQueue, HW_TAGS_MAX};

/// Waiters sleep and a queued transfer wakes the `usb` task ([`enable_sleep`]).
static SLEEP_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

azos_common::ro_hook! {
    /// Run the `usb` task now (a transfer was queued).
    static KICK_FN: fn();
}

/// Waiters sleep, and `kick` runs the `usb` task once a transfer is queued.
pub fn enable_sleep(kick: fn()) {
    KICK_FN.set(kick);
    SLEEP_ON.store(true, core::sync::atomic::Ordering::Release);
}

fn ns_to_ticks(ns: u64) -> u64 {
    let f = azos_time::TIMER_FREQ;
    (ns / 1_000_000_000).saturating_mul(f).saturating_add((ns % 1_000_000_000) * f / 1_000_000_000)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// The disk became ready (and a line was printed).
    Ready,
    /// The disk that was there (ready, failed, or still coming up) went away: retire what was mounted from it.
    Gone,
    /// The medium changed and the unit was identified again: [`Event::Gone`] then [`Event::Ready`].
    Swapped,
}

pub struct UsbDisk<'q, M: Memory, C: Clock> {
    msc: Mutex<Msc<'q, M, C>>,
    rq: ReqQueue,
    /// The task asleep in [`HwQueue::wait`].
    waiter: DeviceWait,
    /// Set since the reaper last looked. Rechecked once listed, so a turn from before that is not slept through.
    progress: AtomicBool,
    shown: AtomicU8,
    medium_gen: AtomicU32,
}

impl<'q, M: Memory + Send, C: Clock + Send> UsbDisk<'q, M, C> {
    pub fn new(msc: Msc<'q, M, C>) -> Self {
        UsbDisk { msc: Mutex::new(msc), rq: ReqQueue::new(), waiter: DeviceWait::new(), progress: AtomicBool::new(false), shown: AtomicU8::new(0), medium_gen: AtomicU32::new(0) }
    }

    /// [`UsbDisk::new`] in place. The request queue is `HARTS` x `DEPTH` and must not pass through the caller's frame.
    pub fn init<'a>(slot: &'a mut core::mem::MaybeUninit<Self>, msc: Msc<'q, M, C>) -> &'a mut Self {
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid and aligned for a `Self`, and each field is
        // written once before `&mut *p` exists.
        unsafe {
            core::ptr::addr_of_mut!((*p).msc).write(Mutex::new(msc));
            core::ptr::addr_of_mut!((*p).rq).write(const { ReqQueue::new() });
            core::ptr::addr_of_mut!((*p).waiter).write(DeviceWait::new());
            core::ptr::addr_of_mut!((*p).progress).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).shown).write(AtomicU8::new(0));
            core::ptr::addr_of_mut!((*p).medium_gen).write(AtomicU32::new(0));
            &mut *p
        }
    }

    pub const fn rule() -> azos_usb::class::Match {
        Msc::<'q, M, C>::rule()
    }

    /// The registry holds this disk's lock for a whole service call.
    pub fn class(&self) -> DiskClass<'_, 'q, M, C> {
        DiskClass(self)
    }

    /// After the core's turn: open a stick just handed over, advance, report, wake.
    pub fn drive<R: Regs, M2: Memory, C2: Clock>(&self, usb: &mut Usb<'_, R, M2, C2>) -> Event {
        let (state, id, sectors, medium_gen) = {
            let mut m = self.msc.lock();
            if let Some(claim) = m.session_wanted() {
                let mut session = usb.session(claim);
                m.open(&mut session);
            }
            m.service();
            if let Some(claim) = m.strike_owed() {
                let _ = usb.session(claim).misbehaved();
            }
            (m.state(), m.identity(), m.caps().map_or(0, |c| c.sectors), m.medium_gen())
        };
        let medium_moved = self.medium_gen.swap(medium_gen, Ordering::AcqRel) != medium_gen;
        let code = state_code(state);
        let was = self.shown.swap(code, Ordering::AcqRel);
        if was != code {
            if let State::Failed(f) = state {
                if f != Fail::Gone {
                    kprintln!("[USB] mass storage not used: {:?}", f);
                }
            }
        }
        let event = match look(was, state, medium_moved) {
            Look::Ready => Event::Ready,
            Look::Swapped => Event::Swapped,
            Look::Gone => Event::Gone,
            Look::Nothing => Event::None,
        };
        if let (Event::Ready | Event::Swapped, Some(id)) = (event, id) {
            ready_line(&id, sectors);
        }
        self.wake();
        event
    }

    fn wake(&self) {
        // The event first, then the look at who is listed (`DeviceWait`).
        self.progress.store(true, Ordering::SeqCst);
        let tid = self.waiter.sleeper();
        if tid != 0 {
            if SLEEP_ON.load(Ordering::Acquire) {
                azos_sync::wait_seam::wake(tid);
            }
        }
    }

    pub fn ready(&self) -> bool {
        self.msc.lock().state() == State::Ready
    }

    pub fn read(&self, owner: u32, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
        self.rq.transfer(self, owner, false, sector, count, 0, buf.as_mut_ptr(), buf.len())
    }

    /// `flags` is `FLAG_FUA` and `FLAG_PREFLUSH`, on each request.
    pub fn write(&self, owner: u32, sector: u64, count: u32, flags: u32, buf: &[u8]) -> Result<(), Failure> {
        // The queue only reads a write's buffer.
        self.rq.transfer(self, owner, true, sector, count, flags, buf.as_ptr() as *mut u8, buf.len())
    }

    pub fn flush(&self, owner: u32) -> Result<(), Failure> {
        self.rq.flush(self, owner)
    }
}

fn ready_line(id: &azos_usb::class::msc::Identity, sectors: u64) {
    kprintln!(
        "[USB] mass storage {:04x}:{:04x} {} {}: {} sectors",
        id.vid_pid >> 16,
        id.vid_pid & 0xffff,
        text(&id.inquiry.vendor),
        text(&id.inquiry.product),
        sectors
    );
}

/// An INQUIRY string without its padding (ASCII; anything else is a `?`).
fn text(b: &[u8]) -> &str {
    core::str::from_utf8(b).map(str::trim).unwrap_or("?")
}

pub struct DiskClass<'a, 'q, M: Memory, C: Clock>(&'a UsbDisk<'q, M, C>);

impl<M: Memory + Send, C: Clock + Send> UsbClass for DiskClass<'_, '_, M, C> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        let r = self.0.msc.lock().attach(claim, vid_pid, triple, speed_port);
        // A death of this disk's queue is reported once per disk, not once per boot.
        self.0.rq.rearm();
        r
    }
    fn detach(&mut self, claim: u64) -> Out<u32> {
        let r = self.0.msc.lock().detach(claim);
        // A task waiting for a command must see the disk go.
        self.0.wake();
        r
    }
}

impl<M: Memory + Send, C: Clock + Send> HwQueue for UsbDisk<'_, M, C> {
    fn caps(&self) -> HwCaps {
        match self.msc.lock().caps() {
            Some(c) => HwCaps { sectors: c.sectors, max_sectors: c.max_sectors, max_discard_sectors: 0, fua: false },
            // Nothing is queued while there is no disk: zero sectors makes the request layer refuse every request.
            None => HwCaps { sectors: 0, max_sectors: 1, max_discard_sectors: 0, fua: false },
        }
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    fn claim(&self) -> Claim {
        match self.msc.lock().take() {
            Take::Granted => Claim::Tag(0),
            Take::Busy => Claim::Busy,
            Take::Dead => Claim::Dead,
        }
    }

    fn start(&self, _tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let mut m = self.msc.lock();
        let r = match cmd.op {
            HwOp::Read => m.start_read(cmd.lba, cmd.sectors),
            HwOp::Write => m.start_write(cmd.lba, cmd.sectors, cmd.fua, cmd.segs),
            HwOp::Flush => m.start_flush(),
            HwOp::Discard => Err(()),
        };
        let kick = m.take_submitted();
        drop(m);
        if kick {
            self.kick();
        }
        r
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        // Cleared before the look: a turn after this store may be missing from it, and `wait` must not sleep through that.
        self.progress.store(false, Ordering::SeqCst);
        let mut m = self.msc.lock();
        let done = m.reap();
        let kick = m.take_submitted();
        drop(m);
        if kick {
            self.kick();
        }
        match done {
            Some(s) => {
                out[0] = HwDone {
                    tag: 0,
                    status: match s {
                        IoStatus::Ok => HwStatus::Ok,
                        IoStatus::Unsupported => HwStatus::Unsupported,
                        IoStatus::Io => HwStatus::Io,
                    },
                };
                1
            }
            None => 0,
        }
    }

    fn copy_out(&self, _tag: u8, off: usize, dst: &mut [u8]) {
        self.msc.lock().copy_out(off, dst);
    }

    fn release(&self, _tag: u8) {
        self.msc.lock().release();
    }

    fn wait(&self, until_ns: u64) -> bool {
        let tid = azos_sync::wait_seam::current();
        if tid == 0 || !SLEEP_ON.load(Ordering::Acquire) {
            return false;
        }
        // Re-check after listing: a wake that arrived before it reached nobody.
        self.waiter.park(tid, || self.progress.load(Ordering::SeqCst), || azos_sync::wait_seam::block_until(ns_to_ticks(until_ns)))
    }
}

impl<M: Memory + Send, C: Clock + Send> UsbDisk<'_, M, C> {
    fn kick(&self) {
        if SLEEP_ON.load(Ordering::Acquire) {
            if let Some(k) = KICK_FN.get() {
                k();
            }
        }
    }
}
