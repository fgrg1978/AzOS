// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB mass-storage (`USB_STORAGE`) behind a sleeping mutex: controller commands call `delay_us`.
//! A command slot of the driver is a tag of the queue: one over Bulk-Only, several over USB Attached SCSI. This disk is not the boot block device.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};

use azos_drv_api::block::{DeviceWait, DiskId, DiskName, DiskPath, SECTOR_SHIFT};
use azos_records::kprintln;
use azos_sync::kmutex::Mutex;
use azos_sync::SpinLock;
use azos_usb::class::msc::{look, state_code, Fail, Identity, IoStatus, Look, Msc, State, Take, UNITS};
use azos_usb::class::{Controllers, DeviceFacts, UsbClass};
use azos_usb::hw::{Clock, Memory};
use azos_devif::block::BlockRequest;
use azos_devif::Out;

use azos_drv_block::queue::{Claim, Failure, HwCaps, HwCmd, HwDone, HwOp, HwQueue, HwStatus, Outcome, ReqQueue, Ticket, HW_TAGS_MAX};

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

/// The `usb` task: it alone moves a queued transfer to the controller and takes its answer.
static SERVER: AtomicU32 = AtomicU32::new(0);

/// The calling task serves the controllers from here on.
pub fn serve_here() {
    SERVER.store(azos_sync::wait_seam::current(), Ordering::Release);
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

/// Which driver has it, as which unit, and the unit's [`Msc::unit_medium_gen`].
#[derive(Clone, Copy, PartialEq, Eq)]
struct Medium {
    driver: usize,
    unit: u8,
    gen: u32,
}

pub struct UsbDisk<'q, M: Memory, C: Clock> {
    /// Its driver, idle while the disk is another device's unit.
    msc: Mutex<Msc<'q, M, C>>,
    /// The disk whose device this one is a further unit of, and which ([`share`]).
    of: SpinLock<Option<(&'q UsbDisk<'q, M, C>, u8)>>,
    /// The console said that a unit of the device has no disk to be.
    told_full: AtomicBool,
    rq: ReqQueue,
    /// The task asleep in [`HwQueue::wait`].
    waiter: DeviceWait,
    /// Set since the reaper last looked. Rechecked once listed, so a turn from before that is not slept through.
    progress: AtomicBool,
    shown: AtomicU8,
    /// The console said that USB Attached SCSI was given up for Bulk-Only.
    told_bulk_only: AtomicBool,
    medium_gen: AtomicU32,
    /// The medium the disk was taken into use with ([`UsbDisk::accept`]). No command reaches another.
    accepted: SpinLock<Option<Medium>>,
    /// Where the disk is and its serial number, since it was last ready. `None` without one.
    name: Mutex<Option<DiskName>>,
}

/// When the machine goes down whatever a disk still owes, on the driver's clock. The first disk told of it sets it for all. 0: not yet.
static POWER_OFF_US: AtomicU64 = AtomicU64::new(0);

fn power_off_by(now_us: u64) -> u64 {
    let by = now_us + azos_limits::USB_MSC_POWEROFF_MS as u64 * 1000;
    match POWER_OFF_US.compare_exchange(0, by, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => by,
        Err(first) => first,
    }
}

impl<'q, M: Memory + Send, C: Clock + Send> UsbDisk<'q, M, C> {
    pub fn new(msc: Msc<'q, M, C>) -> Self {
        UsbDisk { msc: Mutex::new(msc), of: SpinLock::new(None), told_full: AtomicBool::new(false), rq: ReqQueue::new(), waiter: DeviceWait::new(), progress: AtomicBool::new(false), shown: AtomicU8::new(0), told_bulk_only: AtomicBool::new(false), medium_gen: AtomicU32::new(0), accepted: SpinLock::new(None), name: Mutex::new(None) }
    }

    /// [`UsbDisk::new`] in place. The request queue is `HARTS` x `DEPTH` and passes through neither the caller's frame nor `.rodata`.
    pub fn init<'a>(slot: &'a mut core::mem::MaybeUninit<Self>, msc: Msc<'q, M, C>) -> &'a mut Self {
        let p = slot.as_mut_ptr();
        // SAFETY: `p` is valid and aligned for a `Self`, and each field is
        // written once before `&mut *p` exists.
        unsafe {
            core::ptr::addr_of_mut!((*p).msc).write(Mutex::new(msc));
            core::ptr::addr_of_mut!((*p).of).write(SpinLock::new(None));
            core::ptr::addr_of_mut!((*p).told_full).write(AtomicBool::new(false));
            ReqQueue::init(&mut *core::ptr::addr_of_mut!((*p).rq).cast::<core::mem::MaybeUninit<ReqQueue>>());
            core::ptr::addr_of_mut!((*p).waiter).write(DeviceWait::new());
            core::ptr::addr_of_mut!((*p).progress).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).shown).write(AtomicU8::new(0));
            core::ptr::addr_of_mut!((*p).told_bulk_only).write(AtomicBool::new(false));
            core::ptr::addr_of_mut!((*p).medium_gen).write(AtomicU32::new(0));
            core::ptr::addr_of_mut!((*p).accepted).write(SpinLock::new(None));
            core::ptr::addr_of_mut!((*p).name).write(Mutex::new(None));
            &mut *p
        }
    }

    pub const fn rule() -> azos_usb::class::Match {
        Msc::<'q, M, C>::rule()
    }

    /// Run `f` on the driver that has the disk, and with the disk's place there.
    fn on<T>(&self, f: impl FnOnce(&mut Msc<'q, M, C>, u8) -> T) -> T {
        let of = *self.of.lock();
        match of {
            Some((device, unit)) => f(&mut device.msc.lock(), unit),
            None => f(&mut self.msc.lock(), 0),
        }
    }

    /// Take the medium that is there into use, once nothing is left of the one before it: its data disk and its volume are gone. Until then, and from the
    /// moment another one comes, every request ends `NoDevice`, also one queued before. `false`: it changed since it was reported, and that is reported next.
    pub fn accept(&self) -> bool {
        let there = self.on(|m, unit| {
            let reported = self.shown.load(Ordering::Acquire) == state_code(State::Ready) && self.medium_gen.load(Ordering::Acquire) == m.unit_medium_gen(unit);
            let there = reported && m.unit_state(unit) == State::Ready;
            if there {
                *self.accepted.lock() = Some(Self::medium(m, unit));
            }
            there
        });
        if there {
            self.rq.rearm();
        }
        there
    }

    fn medium(m: &Msc<'q, M, C>, unit: u8) -> Medium {
        Medium { driver: core::ptr::from_ref(m) as usize, unit, gen: m.unit_medium_gen(unit) }
    }

    /// Is the medium there the one that was accepted?
    fn serves(&self, m: &Msc<'q, M, C>, unit: u8) -> bool {
        *self.accepted.lock() == Some(Self::medium(m, unit))
    }

    /// The registry holds this disk's lock for a whole service call.
    pub fn class(&self) -> DiskClass<'_, 'q, M, C> {
        DiskClass(self)
    }

    /// [`Msc::rests_until_us`].
    pub fn rests_until_us(&self) -> Option<u64> {
        self.msc.lock().rests_until_us()
    }

    /// After the core's turn: open a stick just handed over, advance, report, wake.
    pub fn drive(&self, usb: &mut dyn Controllers) -> Event {
        let of = *self.of.lock();
        if let Some((device, unit)) = of {
            return self.report(usb, &device.msc.lock(), unit);
        }
        let left_uas = {
            let mut m = self.msc.lock();
            if let Some(claim) = m.session_wanted() {
                usb.with(claim, &mut |dev| m.open(dev));
            }
            m.service();
            if let Some(claim) = m.strike_owed() {
                let _ = usb.start_over(claim);
            }
            m.left_uas().map(|why| (why, m.stray_answers()))
        };
        if self.told_bulk_only.swap(left_uas.is_some(), Ordering::AcqRel) != left_uas.is_some() {
            if let Some((why, stray)) = left_uas {
                kprintln!("[USB] mass storage goes on as Bulk-Only, USB Attached SCSI ended: {:?}, {} answers for other commands", why, stray);
            }
        }
        self.report(usb, &self.msc.lock(), 0)
    }

    /// What became of unit `unit` of `m` since the last turn, said on the console.
    fn report(&self, usb: &mut dyn Controllers, m: &Msc<'q, M, C>, unit: u8) -> Event {
        let (state, id, caps, medium_gen, claim, queue) = (m.unit_state(unit), m.unit_identity(unit), m.unit_caps(unit), m.unit_medium_gen(unit), m.claim(), m.unit_queue(unit));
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
        if let (Event::Ready | Event::Swapped, Some(id), Some(caps)) = (event, id, caps) {
            ready_line(&id, &caps, queue);
            *self.name.lock() = claim.and_then(|c| name_of(c, id.lun, &usb.facts(c, |_| false)?));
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
        self.on(|m, unit| m.unit_state(unit)) == State::Ready
    }

    pub fn read(&self, owner: u32, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), Failure> {
        self.rq.read(self, owner, sector, count, buf)
    }

    /// `flags` is `FLAG_FUA` and `FLAG_PREFLUSH`, on each request.
    pub fn write(&self, owner: u32, sector: u64, count: u32, flags: u32, buf: &[u8]) -> Result<(), Failure> {
        self.rq.write(self, owner, sector, count, flags, buf)
    }

    pub fn flush(&self, owner: u32) -> Result<(), Failure> {
        self.rq.flush(self, owner)
    }

    /// Queue a flush, and leave the wait to [`UsbDisk::flushed`]: several disks flush side by side. `None`: nothing was written to the medium there,
    /// which was never taken into use ([`UsbDisk::accept`]), or there is none.
    pub fn start_flush(&self, owner: u32) -> Option<Result<Ticket, Failure>> {
        if !(self.ready() && self.on(|m, unit| self.serves(m, unit))) {
            return None;
        }
        // SAFETY: a flush has no buffer.
        Some(unsafe { self.rq.submit(self, &BlockRequest::flush(owner), core::ptr::null_mut()) })
    }

    pub fn flushed(&self, t: Ticket) -> Result<(), Failure> {
        match self.rq.wait(self, t) {
            Outcome::Ok => Ok(()),
            o => Err(Failure::Ended(o)),
        }
    }

    /// [`Msc::unit_is_quiet`].
    pub fn is_quiet(&self) -> bool {
        self.on(|m, unit| m.unit_is_quiet(unit))
    }

    /// The disk in use stopped answering, and which one it is.
    pub fn unanswered(&self) -> Option<Identity> {
        self.on(|m, unit| if self.serves(m, unit) && m.unit_state(unit) == State::Failed(Fail::Timeout) { m.unit_identity(unit) } else { None })
    }
}

/// Give each further disk of a device a place among `disks`: one that has no device now. `true`: one has a new unit, and says so at its next turn.
/// In the `usb` task, after every disk's [`UsbDisk::drive`].
pub fn share<'q, M: Memory + Send, C: Clock + Send>(disks: &[Option<&'q UsbDisk<'q, M, C>>]) -> bool {
    let mut gave = false;
    for d in disks.iter().flatten() {
        // Gone, and its last answers collected: the disk is free again.
        let of = *d.of.lock();
        if let Some((device, unit)) = of {
            let done = {
                let m = device.msc.lock();
                m.unit_state(unit) != State::Ready && m.unit_is_quiet(unit)
            };
            if done && d.shown.load(Ordering::Acquire) != state_code(State::Ready) {
                *d.of.lock() = None;
                d.msc.lock().reserve(false);
            }
            continue;
        }
        for unit in 1..UNITS as u8 {
            let driven = disks.iter().flatten().any(|x| matches!(*x.of.lock(), Some((o, u)) if core::ptr::eq(o, *d) && u == unit));
            if driven || d.msc.lock().unit_state(unit) != State::Ready {
                continue;
            }
            match disks.iter().flatten().find(|x| x.of.lock().is_none() && x.msc.lock().reserve(true)) {
                Some(x) => {
                    x.rq.rearm();
                    *x.of.lock() = Some((*d, unit));
                    gave = true;
                }
                None if !d.told_full.swap(true, Ordering::AcqRel) => {
                    kprintln!("[USB] mass storage: a further unit of a device is left alone, every disk is in use (USB_MSC_MAX)");
                }
                None => {}
            }
        }
    }
    gave
}

fn name_of(c: azos_usb::Claim, unit: u8, f: &DeviceFacts) -> Option<DiskName> {
    let path = DiskPath::Usb { controller: c.controller(), port: f.root_port, route: f.route, unit };
    let text = f.serial.as_str().as_bytes();
    let mut serial = [0; DiskId::MAX];
    serial.get_mut(..text.len())?.copy_from_slice(text);
    Some(DiskName { path, id: DiskId::serial(&serial)? })
}

fn ready_line(id: &Identity, caps: &azos_usb::class::msc::Caps, queue: u8) {
    kprintln!(
        "[USB] mass storage {:04x}:{:04x} {} {} unit {}: {} sectors, blocks of {}, {} at once",
        id.vid_pid >> 16,
        id.vid_pid & 0xffff,
        text(&id.inquiry.vendor),
        text(&id.inquiry.product),
        id.lun,
        caps.sectors,
        1u32 << caps.block_shift,
        queue
    );
}

/// An INQUIRY string without its padding (ASCII; anything else is a `?`).
pub fn text(b: &[u8]) -> &str {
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
        match self.on(|m, unit| m.unit_caps(unit)) {
            Some(c) => HwCaps { sectors: c.sectors, block_shift: c.block_shift, max_sectors: c.max_sectors, max_discard_sectors: 0, fua: false },
            // Nothing is queued while there is no disk: zero sectors makes the request layer refuse every request.
            None => HwCaps { sectors: 0, block_shift: SECTOR_SHIFT, max_sectors: 1, max_discard_sectors: 0, fua: false },
        }
    }

    fn name(&self) -> Option<DiskName> {
        *self.name.lock()
    }

    /// Two sticks may have one serial number, and a card is not in the name of its reader.
    fn still(&self, name: &DiskName) -> bool {
        self.on(|m, unit| self.serves(m, unit)) && self.name() == Some(*name)
    }

    fn last_call(&self) {
        self.on(|m, _| m.last_call(power_off_by(m.now_us())));
    }

    fn cpu(&self) -> usize {
        azos_arch::Cpu::hart_id(&azos_arch::ARCH)
    }

    fn claim(&self) -> Claim {
        match self.on(|m, unit| if self.serves(m, unit) { m.take_on(unit) } else { Take::Dead }) {
            Take::Granted(tag) => Claim::Tag(tag),
            Take::Busy => Claim::Busy,
            Take::Dead => Claim::Dead,
        }
    }

    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()> {
        let (r, kick) = self.on(|m, unit| {
            let r = match cmd.op {
                // It changed since the claim.
                _ if !self.serves(m, unit) => Err(()),
                HwOp::Read => m.start_read(tag, cmd.lba, cmd.sectors),
                HwOp::Write => m.start_write(tag, cmd.lba, cmd.sectors, cmd.fua, cmd.segs),
                HwOp::Flush => m.start_flush(tag),
                HwOp::Discard => Err(()),
            };
            (r, m.take_submitted())
        });
        if kick {
            self.kick();
        }
        r
    }

    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize {
        // Cleared before the look: a turn after this store may be missing from it, and `wait` must not sleep through that.
        self.progress.store(false, Ordering::SeqCst);
        let (n, kick) = self.on(|m, unit| {
            let mut n = 0;
            for (slot, (tag, s)) in out.iter_mut().zip(core::iter::from_fn(|| m.reap_on(unit))) {
                *slot = HwDone {
                    tag,
                    status: match s {
                        IoStatus::Ok => HwStatus::Ok,
                        IoStatus::Unsupported => HwStatus::Unsupported,
                        IoStatus::Medium => HwStatus::Medium,
                        IoStatus::Io => HwStatus::Io,
                    },
                    again: false,
                };
                n += 1;
            }
            (n, m.take_submitted())
        });
        if kick {
            self.kick();
        }
        n
    }

    fn server(&self) -> u32 {
        SERVER.load(Ordering::Acquire)
    }

    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]) {
        self.on(|m, _| m.copy_out(tag, off, dst));
    }

    fn release(&self, tag: u8) {
        self.on(|m, _| m.release(tag));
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
