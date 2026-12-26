// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `VmCtl` over a [`Host`]. The loop owns the machine. Another thread only accepts and posts through the [`Mailbox`].
//! A guest may use fewer CPUs or less memory than the signed row, never more. A failed create gives the machine back.
//! Pause stays pausing until [`Control::settle`] sees every vCPU hold the guest. The loop cannot wait, because it is the device model.

use crate::life::PrepareError;
use crate::loader::LoadError;
use azos_devif::outcome;
use azos_devif::vm::{RUN_PAUSED, RUN_RUNNING};
use azos_devif::vmctl::{
    cause, ConsoleLease, ImageName, Info, Receipt, VmCtl, ENDED_FAULTED, ENDED_NEVER, ENDED_STOPPED,
    IMAGE_MAX, STATE_CREATED, STATE_FREE, STATE_PAUSED, STATE_PAUSING, STATE_RUNNING,
};
use azos_devif::{Lent, MsgDesc, Out};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Rows this monitor serves: its row grants `vm.0` (`VMMD_VM`), so one.
pub const ROWS: u32 = 1;

/// The kernel `autostart` loads when the volume has it: beneath the guest
/// directory, where the disk image lives.
pub const DEFAULT_IMAGE: &[u8] = b"KERNEL.ELF";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub cpus: u32,
    pub mem_mib: u32,
}

/// A host step failed: [`cause`] and its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fail {
    pub cause: u32,
    pub arg: u64,
}

impl Fail {
    pub const fn new(cause: u32, arg: u64) -> Fail {
        Fail { cause, arg }
    }
}

/// One act on the machine. The decisions stay in [`Control`].
pub trait Host {
    /// `IMAGE_OPEN` when the name cannot be opened.
    fn open(&mut self, image: &[u8]) -> Result<(), Fail>;
    /// VM, RAM, trap page, device windows. Gives back what it made on failure.
    fn build(&mut self, cpus: u32, mem_mib: u32) -> Result<(), Fail>;
    /// Kernel into RAM, description beside it. `IMAGE_REFUSED` when the kernel is refused.
    fn load(&mut self) -> Result<(), Fail>;
    /// `START_REFUSED` carries the outcome.
    fn boot(&mut self) -> Result<(), Fail>;
    /// `PAUSE_REFUSED` releases any vCPU already asked.
    fn pause(&mut self) -> Result<(), Fail>;
    fn resume(&mut self) -> Result<(), Fail>;
    /// Also asks vCPUs the guest started after the pause.
    fn paused(&mut self) -> bool;
    /// `false` when a CPU did not end in time or the VM refused.
    fn halt(&mut self) -> bool;
    /// Fresh console ring, replacing any earlier one. The handle includes ring access.
    fn console(&mut self) -> Result<azos_abi::cap::HandleWord, Fail>;
    fn log(&mut self, line: &[u8]);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Free,
    Created,
    Running,
    /// A hold is asked; some vCPU has not taken it.
    Pausing,
    /// Every vCPU holds the guest.
    Paused,
}

pub trait Holder {
    /// `None` when the call did not reach the interface.
    fn state(&mut self) -> Option<u64>;
    /// `Err` carries the outcome.
    fn pause(&mut self) -> Result<(), u32>;
    fn resume(&mut self) -> Result<(), u32>;
}

fn runs(state: Option<u64>) -> bool {
    matches!(state, Some(s) if s & 0xFF == RUN_RUNNING)
}

/// A refusal releases the vCPUs already asked. One that already holds, or was asked, is left.
pub fn pause_all<C: Holder>(cpus: &mut [Option<C>], count: usize) -> Result<(), Fail> {
    for k in 0..count.min(cpus.len()) {
        let Some(c) = cpus[k].as_mut() else { continue };
        let st = c.state();
        if !runs(st) || st.is_some_and(|s| s & RUN_PAUSED != 0) {
            continue;
        }
        match c.pause() {
            // Asked already: the thread has not taken it yet.
            Ok(()) | Err(outcome::BUSY) => {}
            Err(code) => {
                for earlier in cpus[..k].iter_mut().flatten() {
                    let _ = earlier.resume();
                }
                return Err(Fail::new(cause::PAUSE_REFUSED, code as u64));
            }
        }
    }
    Ok(())
}

/// Every running vCPU is asked. The first refusal is the outcome, and the ones let go are asked to hold again: a guest runs whole or not at all.
pub fn resume_all<C: Holder>(cpus: &mut [Option<C>], count: usize) -> Result<(), Fail> {
    let mut first = None;
    let mut let_go = 0u64;
    for (k, c) in cpus.iter_mut().enumerate().take(count) {
        let Some(c) = c else { continue };
        if !runs(c.state()) {
            continue;
        }
        match c.resume() {
            Ok(()) => let_go |= 1 << k,
            Err(outcome::BUSY) => {}
            Err(code) => first = first.or(Some(code)),
        }
    }
    match first {
        None => Ok(()),
        Some(code) => {
            for (k, c) in cpus.iter_mut().enumerate().take(count) {
                if let Some(c) = c.as_mut().filter(|_| let_go >> k & 1 != 0) {
                    let _ = c.pause();
                }
            }
            Err(Fail::new(cause::PAUSE_REFUSED, code as u64))
        }
    }
}

/// Asks again any running vCPU that does not hold. One the guest started later would still enter.
pub fn all_held<C: Holder>(cpus: &mut [Option<C>], count: usize) -> bool {
    let mut held = true;
    for c in cpus.iter_mut().take(count).flatten() {
        let st = c.state();
        if runs(st) && st.is_some_and(|s| s & RUN_PAUSED == 0) {
            held = false;
            let _ = c.pause();
        }
    }
    held
}

/// The table: the one VM the monitor serves, and the refusals it has made.
pub struct Control {
    row: Row,
    phase: Phase,
    /// What the guest sees, while it is built.
    cpus: u32,
    mem_mib: u32,
    ended: u32,
    serial: u32,
}

/// Letters, digits and `. _ - /`, no empty, `.` or `..` component. Refused here before the kernel, with a receipt.
pub fn image_ok(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > IMAGE_MAX {
        return false;
    }
    if !name.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'/')) {
        return false;
    }
    name.split(|&c| c == b'/').all(|part| !part.is_empty() && part != b"." && part != b"..")
}

/// The number [`cause::IMAGE_REFUSED`] carries for a refused preparation.
pub fn refusal_code(e: &PrepareError) -> u64 {
    match e {
        PrepareError::Kernel(l) => match l {
            LoadError::Read => 1,
            LoadError::Truncated => 2,
            LoadError::NotElf => 3,
            LoadError::Machine => 4,
            LoadError::Phdrs => 5,
            LoadError::Loads => 6,
            LoadError::BadSegment => 7,
            LoadError::OutOfRam => 8,
            LoadError::Overlap => 9,
            LoadError::BadEntry => 10,
            LoadError::NoPvhEntry => 11,
        },
        PrepareError::Tree(_) | PrepareError::Pvh(_) => 12,
        PrepareError::NoRoom => 13,
        PrepareError::Args => 14,
    }
}

/// The interface outcome a cause answers with.
pub fn outcome_of(c: u32) -> u32 {
    match c {
        cause::NONE => outcome::OK,
        cause::NO_SUCH_ROW | cause::NO_SUCH_VM => outcome::NO_RESOURCE,
        cause::OVER_CPUS | cause::OVER_MEM => outcome::REFUSED,
        cause::IMAGE_NAME => outcome::BAD_ARGUMENT,
        cause::NOT_FREE | cause::RUNNING | cause::ALREADY_PAUSED => outcome::BUSY,
        cause::NOT_CREATED | cause::NOT_RUNNING | cause::NOT_PAUSED => outcome::NOT_READY,
        _ => outcome::FAULT,
    }
}

impl Control {
    pub const fn new(row: Row) -> Control {
        Control { row, phase: Phase::Free, cpus: row.cpus, mem_mib: row.mem_mib, ended: ENDED_NEVER, serial: 0 }
    }

    fn receipt(&self, id: u32) -> Receipt {
        Receipt { id, cause: cause::NONE, arg: 0, serial: self.serial }
    }

    fn refuse<H: Host>(&mut self, h: &mut H, op: &[u8], id: u32, f: Fail) -> Receipt {
        self.serial = self.serial.wrapping_add(1);
        h.log(b"[vmmd] ");
        h.log(op);
        h.log(b" refused: ");
        h.log(cause::text(f.cause));
        h.log(b"\n");
        Receipt { id, cause: f.cause, arg: f.arg, serial: self.serial }
    }

    pub fn create<H: Host>(&mut self, h: &mut H, row: u32, cpus: u32, mem_mib: u32, image: &[u8]) -> Result<Receipt, Receipt> {
        let op: &[u8] = b"create";
        if row >= ROWS {
            return Err(self.refuse(h, op, row, Fail::new(cause::NO_SUCH_ROW, ROWS as u64)));
        }
        let id = row;
        let (cpus, mem_mib) = (if cpus == 0 { self.row.cpus } else { cpus }, if mem_mib == 0 { self.row.mem_mib } else { mem_mib });
        #[cfg(not(feature = "canary-ctl-no-ceiling"))]
        if cpus > self.row.cpus {
            return Err(self.refuse(h, op, id, Fail::new(cause::OVER_CPUS, self.row.cpus as u64)));
        }
        #[cfg(not(feature = "canary-ctl-no-ceiling"))]
        if mem_mib > self.row.mem_mib {
            return Err(self.refuse(h, op, id, Fail::new(cause::OVER_MEM, self.row.mem_mib as u64)));
        }
        if self.phase != Phase::Free {
            return Err(self.refuse(h, op, id, Fail::new(cause::NOT_FREE, 0)));
        }
        #[cfg(not(feature = "canary-ctl-image-unchecked"))]
        if !image_ok(image) {
            return Err(self.refuse(h, op, id, Fail::new(cause::IMAGE_NAME, 0)));
        }
        if let Err(f) = h.open(image) {
            return Err(self.refuse(h, op, id, f));
        }
        if let Err(f) = h.build(cpus, mem_mib) {
            return Err(self.refuse(h, op, id, f));
        }
        if let Err(f) = h.load() {
            // Built for this kernel only, so give it back. If that fails too, `stop` retries it.
            if !h.halt() {
                self.phase = Phase::Created;
                return Err(self.refuse(h, op, id, Fail::new(cause::STOP_FAILED, f.cause as u64)));
            }
            return Err(self.refuse(h, op, id, f));
        }
        self.phase = Phase::Created;
        (self.cpus, self.mem_mib) = (cpus, mem_mib);
        Ok(self.receipt(id))
    }

    pub fn start<H: Host>(&mut self, h: &mut H, id: u32) -> Result<Receipt, Receipt> {
        let op: &[u8] = b"start";
        if id >= ROWS {
            return Err(self.refuse(h, op, id, Fail::new(cause::NO_SUCH_VM, 0)));
        }
        match self.phase {
            Phase::Free => return Err(self.refuse(h, op, id, Fail::new(cause::NOT_CREATED, 0))),
            Phase::Running | Phase::Pausing | Phase::Paused => {
                return Err(self.refuse(h, op, id, Fail::new(cause::RUNNING, 0)));
            }
            Phase::Created => {}
        }
        if let Err(f) = h.boot() {
            return Err(self.refuse(h, op, id, f));
        }
        self.phase = Phase::Running;
        Ok(self.receipt(id))
    }

    pub fn stop<H: Host>(&mut self, h: &mut H, id: u32) -> Result<Receipt, Receipt> {
        let op: &[u8] = b"stop";
        if id >= ROWS {
            return Err(self.refuse(h, op, id, Fail::new(cause::NO_SUCH_VM, 0)));
        }
        if self.phase == Phase::Free {
            return Err(self.refuse(h, op, id, Fail::new(cause::NOT_CREATED, 0)));
        }
        let freed = h.halt();
        // The guest is over either way. A VM that could not be given back stays unusable until restart.
        self.ended = ENDED_STOPPED;
        if !freed {
            return Err(self.refuse(h, op, id, Fail::new(cause::STOP_FAILED, 0)));
        }
        self.phase = Phase::Free;
        Ok(self.receipt(id))
    }

    pub fn pause<H: Host>(&mut self, h: &mut H, id: u32) -> Result<Receipt, Receipt> {
        let op: &[u8] = b"pause";
        if id >= ROWS {
            return Err(self.refuse(h, op, id, Fail::new(cause::NO_SUCH_VM, 0)));
        }
        match self.phase {
            Phase::Free => return Err(self.refuse(h, op, id, Fail::new(cause::NOT_CREATED, 0))),
            Phase::Created => return Err(self.refuse(h, op, id, Fail::new(cause::NOT_RUNNING, 0))),
            Phase::Pausing | Phase::Paused => {
                return Err(self.refuse(h, op, id, Fail::new(cause::ALREADY_PAUSED, 0)));
            }
            Phase::Running => {}
        }
        if let Err(f) = h.pause() {
            return Err(self.refuse(h, op, id, f));
        }
        self.phase = Phase::Pausing;
        self.settle(h);
        Ok(self.receipt(id))
    }

    /// Run on, or cancel a hold the vCPUs have not taken.
    pub fn resume<H: Host>(&mut self, h: &mut H, id: u32) -> Result<Receipt, Receipt> {
        let op: &[u8] = b"resume";
        if id >= ROWS {
            return Err(self.refuse(h, op, id, Fail::new(cause::NO_SUCH_VM, 0)));
        }
        match self.phase {
            Phase::Free => return Err(self.refuse(h, op, id, Fail::new(cause::NOT_CREATED, 0))),
            Phase::Created | Phase::Running => return Err(self.refuse(h, op, id, Fail::new(cause::NOT_PAUSED, 0))),
            Phase::Pausing | Phase::Paused => {}
        }
        if let Err(f) = h.resume() {
            // Some vCPU may run until it takes the hold again.
            self.phase = Phase::Pausing;
            self.settle(h);
            return Err(self.refuse(h, op, id, f));
        }
        self.phase = Phase::Running;
        Ok(self.receipt(id))
    }

    /// A pause asked becomes taken once every vCPU holds the guest.
    pub fn settle<H: Host>(&mut self, h: &mut H) {
        if self.phase == Phase::Pausing && h.paused() {
            self.phase = Phase::Paused;
        }
    }

    pub fn console<H: Host>(&mut self, h: &mut H, id: u32, rights: u16) -> Result<ConsoleLease, Receipt> {
        let op: &[u8] = b"console";
        if id >= ROWS {
            return Err(self.refuse(h, op, id, Fail::new(cause::NO_SUCH_VM, 0)));
        }
        if self.phase == Phase::Free {
            return Err(self.refuse(h, op, id, Fail::new(cause::NOT_CREATED, 0)));
        }
        match h.console() {
            Ok(handle) => Ok(ConsoleLease { receipt: self.receipt(id), ring: Lent::dup(handle, rights) }),
            Err(f) => Err(self.refuse(h, op, id, f)),
        }
    }

    /// The loop has given the machine back. `fault`: the last CPU ended on an exit nothing serves.
    pub fn finished(&mut self, fault: bool) {
        self.phase = Phase::Free;
        self.ended = if fault { ENDED_FAULTED } else { ENDED_STOPPED };
    }

    pub fn info(&self, index: u32) -> Option<Info> {
        (index < ROWS).then(|| {
            let (state, cpus, mem_mib) = match self.phase {
                Phase::Free => (STATE_FREE, self.row.cpus, self.row.mem_mib),
                Phase::Created => (STATE_CREATED, self.cpus, self.mem_mib),
                Phase::Running => (STATE_RUNNING, self.cpus, self.mem_mib),
                Phase::Pausing => (STATE_PAUSING, self.cpus, self.mem_mib),
                Phase::Paused => (STATE_PAUSED, self.cpus, self.mem_mib),
            };
            Info { id: index, state, cpus, mem_mib, ended: self.ended }
        })
    }

    /// [`DEFAULT_IMAGE`] on row 0, through the same calls a tool makes. `false` when the volume has no such kernel.
    pub fn autostart<H: Host>(&mut self, h: &mut H) -> bool {
        match self.create(h, 0, 0, 0, DEFAULT_IMAGE) {
            Ok(_) => {}
            Err(_) => return false,
        }
        self.start(h, 0).is_ok()
    }
}

fn answer<T>(r: Result<T, Receipt>, with: impl FnOnce(Receipt) -> T) -> Out<T> {
    match r {
        Ok(v) => Out::ok(v),
        Err(rc) => Out::new(outcome_of(rc.cause), with(rc)),
    }
}

/// Table and machine for one `VmCtlIdl` call.
pub struct Bound<'a, H: Host> {
    pub ctl: &'a mut Control,
    pub host: &'a mut H,
    /// `CapPerms` bits the console ring is lent with.
    pub ring_rights: u16,
}

impl<H: Host> VmCtl for Bound<'_, H> {
    fn list(&self, index: u32) -> Out<Info> {
        match self.ctl.info(index) {
            Some(i) => Out::ok(i),
            None => Out::err(outcome::NO_RESOURCE),
        }
    }

    fn create(&mut self, row: u32, cpus: u32, mem_mib: u32, image: ImageName) -> Out<Receipt> {
        let mut name = [0u8; IMAGE_MAX];
        let n = image.unpack(&mut name);
        answer(self.ctl.create(self.host, row, cpus, mem_mib, &name[..n]), |r| r)
    }

    fn start(&mut self, id: u32) -> Out<Receipt> {
        answer(self.ctl.start(self.host, id), |r| r)
    }

    fn stop(&mut self, id: u32) -> Out<Receipt> {
        answer(self.ctl.stop(self.host, id), |r| r)
    }

    fn console(&mut self, id: u32) -> Out<ConsoleLease> {
        answer(self.ctl.console(self.host, id, self.ring_rights), |receipt| ConsoleLease { receipt, ring: Lent::none() })
    }

    fn pause(&mut self, id: u32) -> Out<Receipt> {
        answer(self.ctl.pause(self.host, id), |r| r)
    }

    fn resume(&mut self, id: u32) -> Out<Receipt> {
        answer(self.ctl.resume(self.host, id), |r| r)
    }
}

use crate::guest::{GuestMem, OutOfRam};

/// A prefix of the row's RAM. `Vm::start` attaches all of it. The rest stays mapped and unused.
pub struct Limited<'a> {
    inner: &'a mut dyn GuestMem,
    bytes: u64,
}

impl<'a> Limited<'a> {
    pub fn new(inner: &'a mut dyn GuestMem, bytes: u64) -> Limited<'a> {
        let bytes = bytes.min(inner.range().1);
        Limited { inner, bytes }
    }
}

impl GuestMem for Limited<'_> {
    fn range(&self) -> (u64, u64) {
        (self.inner.range().0, if cfg!(feature = "canary-vmmd-limited-unbounded") { self.inner.range().1 } else { self.bytes })
    }

    fn read(&self, gpa: u64, out: &mut [u8]) -> Result<(), OutOfRam> {
        if !self.contains(gpa, out.len() as u64) {
            return Err(OutOfRam);
        }
        self.inner.read(gpa, out)
    }

    fn write(&mut self, gpa: u64, data: &[u8]) -> Result<(), OutOfRam> {
        if !self.contains(gpa, data.len() as u64) {
            return Err(OutOfRam);
        }
        self.inner.write(gpa, data)
    }
}

const IDLE: u32 = 0;
const POSTED: u32 = 1;
const DONE: u32 = 2;

pub trait Wake {
    /// The loop sleeps on the trap port. This makes that wait return.
    fn wake_monitor(&self);
    /// Sleep while `word` still holds `seen`.
    fn park(&self, word: &AtomicU32, seen: u32);
    fn unpark(&self, word: &AtomicU32);
}

/// One request at a time, between the thread that accepts the calls ([`Caller`]) and the loop ([`Answerer`]).
pub struct Mailbox {
    called: AtomicBool,
    answered: AtomicBool,
    state: AtomicU32,
    req: UnsafeCell<MaybeUninit<MsgDesc>>,
    rep: UnsafeCell<MaybeUninit<MsgDesc>>,
}

// SAFETY: `req` is written before `POSTED` (Release) and read after that load (Acquire). `rep` is the same around `DONE`.
// Neither word is touched in any other state, and each end exists once and lends itself to one call at a time.
unsafe impl Sync for Mailbox {}

pub struct Caller<'a>(&'a Mailbox);
pub struct Answerer<'a>(&'a Mailbox);

impl Mailbox {
    pub const fn new() -> Mailbox {
        Mailbox {
            called: AtomicBool::new(false),
            answered: AtomicBool::new(false),
            state: AtomicU32::new(IDLE),
            req: UnsafeCell::new(MaybeUninit::uninit()),
            rep: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// The accepting thread's end, once.
    pub fn caller(&self) -> Option<Caller<'_>> {
        (!self.called.swap(true, Ordering::Relaxed)).then_some(Caller(self))
    }

    /// The loop's end, once.
    pub fn answerer(&self) -> Option<Answerer<'_>> {
        (!self.answered.swap(true, Ordering::Relaxed)).then_some(Answerer(self))
    }
}

impl Caller<'_> {
    /// Hand `req` to the loop and sleep until it answers.
    pub fn call(&mut self, w: &impl Wake, req: &MsgDesc) -> MsgDesc {
        let b = self.0;
        // SAFETY: the state is IDLE: the loop does not touch `req`.
        unsafe { (*b.req.get()).write(*req) };
        b.state.store(POSTED, Ordering::Release);
        w.wake_monitor();
        loop {
            let s = b.state.load(Ordering::Acquire);
            if s == DONE {
                break;
            }
            w.park(&b.state, s);
        }
        // SAFETY: DONE was loaded with Acquire: the loop is finished with `rep`.
        let rep = unsafe { (*b.rep.get()).assume_init() };
        b.state.store(IDLE, Ordering::Release);
        rep
    }
}

impl Answerer<'_> {
    /// Run the request that waits, if one does, and answer it.
    pub fn serve(&mut self, w: &impl Wake, run: impl FnOnce(&MsgDesc) -> MsgDesc) -> bool {
        let b = self.0;
        if b.state.load(Ordering::Acquire) != POSTED {
            return false;
        }
        // SAFETY: POSTED was loaded with Acquire: the caller is done with `req` and waits for DONE.
        let req = unsafe { (*b.req.get()).assume_init() };
        let rep = run(&req);
        // SAFETY: the state is still POSTED: the caller only waits.
        unsafe { (*b.rep.get()).write(rep) };
        b.state.store(DONE, Ordering::Release);
        w.unpark(&b.state);
        true
    }
}

use crate::console::Term;
use azos_rings::region::SpscStream;

/// Own console, or a ring a tool drains. Bytes have already passed `console::Guarded`.
pub struct Sink<T: Term> {
    pub inner: T,
    ring: Option<SpscStream<'static>>,
    /// Bytes the current ring had no room for (its holder does not drain).
    lost: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Retired {
    pub ring: SpscStream<'static>,
    /// Bytes that did not fit while the sink wrote it.
    pub lost: u64,
}

impl<T: Term> Sink<T> {
    pub const fn new(inner: T) -> Sink<T> {
        Sink { inner, ring: None, lost: 0 }
    }

    /// The previous ring comes back, to be closed and released.
    pub fn attach(&mut self, ring: SpscStream<'static>) -> Option<Retired> {
        let old = self.detach();
        self.ring = Some(ring);
        old
    }

    /// Output goes back to `inner`. Detach before the region is released.
    pub fn detach(&mut self) -> Option<Retired> {
        let lost = core::mem::take(&mut self.lost);
        self.ring.take().map(|ring| Retired { ring, lost })
    }
}

impl<T: Term> Term for Sink<T> {
    fn write(&mut self, bytes: &[u8]) {
        match self.ring {
            Some(r) => {
                let (n, _) = r.write(bytes);
                self.lost += (bytes.len() - n) as u64;
            }
            None => self.inner.write(bytes),
        }
    }

    fn read(&mut self, _buf: &mut [u8]) -> usize {
        0
    }

    fn tick(&mut self, now_ns: u64) {
        self.inner.tick(now_ns);
    }
}
