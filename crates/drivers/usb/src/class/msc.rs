// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SCSI disks (class 8 / subclass 6): Bulk-Only (protocol 0x50: CBW, optional data, CSW) or, where the device and its controller have streams, USB Attached SCSI ([`uas`]) with several commands at once. One disk per device over Bulk-Only: its first logical unit that is one. Over USB Attached SCSI every unit that is one ([`Unit`]). Logical blocks of 512 to 4096 bytes. The interface counts in 512-byte sectors.
//! BBB §6.6–§6.7 and Reset Recovery §5.3.4, once per command and once per identification. A second or a failed recovery fails the disk and owes the core a strike ([`Msc::strike_owed`]), which resets the device. Medium change (28h, 3Ah, or a cause the device does not name, `USB_MSC_MEDIUM_CHANGE`) re-identifies. FUA is WRITE(10) plus SYNCHRONIZE CACHE(10).

use core::sync::atomic::{AtomicU32, Ordering};

use azos_devif::outcome::{BAD_ARGUMENT, BUSY, FAULT, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_scsi::bbb::{
    Csw, CSW_STATUS_FAIL, CSW_STATUS_OK, CSW_TOTAL_LEN, CBW_TOTAL_LEN, INTERFACE_CLASS, INTERFACE_PROTOCOL_BBB,
    INTERFACE_PROTOCOL_UAS, INTERFACE_SUBCLASS_SCSI, MAX_LUN, REQ_BULK_ONLY_RESET, REQ_GET_MAX_LUN,
};
use azos_scsi::initiator::{
    parse_inquiry, parse_luns, parse_read_capacity_10, parse_read_capacity_16, parse_sense, Capacity, CapacityError, Cdb, Inquiry,
    INQUIRY_LEN, READ_CAPACITY_10_LEN, READ_CAPACITY_16_LEN, READ_CAPACITY_16_MIN, SENSE_LEN,
};
use azos_drv_api::block::{SECTOR, SECTOR_SHIFT};
use azos_scsi::target::Sense;

use crate::class::{Claim, Match, Owed, Scope, UsbClass, UsbDevice};
use crate::hw::{Clock, DmaBuf, Memory, PAGE};
use crate::usbcore::desc::{Setup, REQ_SET_INTERFACE, RT_DIR_IN, RT_RECIP_INTERFACE, RT_TYPE_CLASS};
use crate::usbcore::pipe::{Completion, Dir, PipeEnd, PipeRings, Status, Transfer};
use crate::xhci::Speed;
use azos_rings::Push;

mod uas;

/// Commands held at once, over USB Attached SCSI. Bulk-Only has one.
const LANES: usize = if azos_limits::USB_STORAGE_UAS || TAGS <= crate::PIPE_DEPTH { TAGS } else { crate::PIPE_DEPTH };
const TAGS: usize = azos_limits::USB_STORAGE_UAS_TAGS as usize;

/// Units of one device that are disks (Kconfig `USB_MSC_MAX`: no more disks than that are driven).
pub const UNITS: usize = azos_limits::USB_MSC_MAX as usize;
/// Units looked at.
const LUNS_MAX: usize = 16;

const _: () = assert!(LANES <= crate::PIPE_DEPTH && LANES <= crate::xhci::stream::MAX_STREAMS, "USB_STORAGE_UAS_TAGS is at most USB_PIPE_DEPTH");

/// Bytes of a command's data staging buffer (Kconfig `USB_MSC_XFER_KB`).
const STAGE_BYTES: usize = azos_limits::USB_MSC_XFER_KB as usize * 1024;
/// Microseconds one command, and a unit becoming ready, may take (`USB_MSC_TIMEOUT_MS`).
const TIMEOUT_US: u64 = azos_limits::USB_MSC_TIMEOUT_MS as u64 * 1000;
/// Microseconds a SYNCHRONIZE CACHE may take (`USB_MSC_FLUSH_TIMEOUT_MS`).
const FLUSH_US: u64 = azos_limits::USB_MSC_FLUSH_TIMEOUT_MS as u64 * 1000;
/// Gap between two looks at a unit that is becoming ready.
const READY_RETRY_US: u64 = 100_000;
/// Gap between two looks at a device whose slots are all empty.
const MEDIUM_POLL_US: u64 = 2_000_000;

/// Sectors one command carries at most. Whole blocks of any size, and a count every CDB holds.
const MAX_SECTORS: u32 = (STAGE_BYTES / SECTOR) as u32;

const _: () = assert!(STAGE_BYTES % PAGE == 0 && STAGE_BYTES >= PAGE, "USB_MSC_XFER_KB is a multiple of 4");
const _: () = assert!(MAX_SECTORS <= u16::MAX as u32);

// The buffer: wrappers and small replies in the first page, data after it.
const CBW_OFF: usize = 0;
const CSW_OFF: usize = 64;
const SMALL_OFF: usize = 128;
const SMALL_LEN: usize = 64;
const LUNS_OFF: usize = 512;
const LUNS_LEN: usize = 8 + 8 * LUNS_MAX;
const DATA_OFF: usize = PAGE;
const _: () = assert!(CBW_TOTAL_LEN <= CSW_OFF - CBW_OFF && CSW_TOTAL_LEN <= SMALL_OFF - CSW_OFF);
const _: () = assert!(INQUIRY_LEN <= SMALL_LEN && SENSE_LEN <= SMALL_LEN && READ_CAPACITY_16_LEN <= SMALL_LEN);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoStatus {
    Ok,
    /// The device has no such command (a flush with no cache to flush).
    Unsupported,
    /// The device could not read or write the medium there.
    Medium,
    /// The command failed, or the disk did.
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Take {
    /// This command slot is the caller's: `start_*` it or `release` it.
    Granted(u8),
    /// Every slot is held (or the disk is still coming up).
    Busy,
    /// No disk, or the disk failed: nothing will ever be started.
    Dead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub sectors: u64,
    /// The unit's logical block, as a power of two of bytes. Every run is whole blocks.
    pub block_shift: u8,
    /// Sectors one command carries at most.
    pub max_sectors: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The device is not a block device (INQUIRY said a CD-ROM, a tape ...).
    NotBlockDevice,
    /// The interface has no bulk IN and bulk OUT endpoint.
    NoEndpoints,
    /// The core refused a pipe.
    Pipe,
    NoMemory,
    /// The unit did not become ready in time, or said so for good. One that only lacks a medium is waited for.
    NotReady,
    /// READ CAPACITY gave a medium this driver does not drive.
    Capacity(CapacityError),
    /// Only Reset Recovery repairs this: a transfer error, a bad CSW, or a phase error.
    Transport,
    /// A command did not finish in `USB_MSC_TIMEOUT_MS`, or a flush in `USB_MSC_FLUSH_TIMEOUT_MS`.
    Timeout,
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    /// A device was claimed; the `usb` task opens its pipes next.
    Claimed,
    /// Pipes open, identifying the unit.
    Probing,
    Ready,
    Failed(Fail),
}

/// The state as the code the caller remembers between two looks.
pub const fn state_code(s: State) -> u8 {
    match s {
        State::Idle => 0,
        State::Claimed => 1,
        State::Probing => 2,
        State::Ready => 3,
        State::Failed(Fail::Gone) => 4,
        State::Failed(_) => 5,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Nothing,
    Ready,
    /// A disk that was usable is not. An unplug, a hard failure, or a medium change that re-identifies all end it.
    Gone,
    /// The medium changed and the unit was ready again before the next look: [`Look::Gone`] then [`Look::Ready`].
    Swapped,
}

/// An unplug often lands on `Idle` in the same turn: any state but idle was a disk.
pub const fn look(was: u8, now: State, medium_moved: bool) -> Look {
    let code = state_code(now);
    if was == code {
        return if medium_moved && matches!(now, State::Ready) { Look::Swapped } else { Look::Nothing };
    }
    match now {
        State::Ready => Look::Ready,
        State::Failed(Fail::Gone) | State::Idle => if was != 0 { Look::Gone } else { Look::Nothing },
        _ => if was == 3 && !cfg!(feature = "canary-msc-look-ignores-failure") { Look::Gone } else { Look::Nothing },
    }
}

/// All the notes in `pending`, taken together, or `None` and left there if `stay` says so of them. A disk noted as gone and back while they are
/// looked at is taken with both or with neither: its return alone would be served before it went.
pub fn take_notes(pending: &AtomicU32, stay: impl Fn(u32) -> bool) -> Option<u32> {
    let mut what = pending.load(Ordering::SeqCst);
    while what != 0 {
        if stay(what) {
            return None;
        }
        match pending.compare_exchange(what, 0, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(now) => what = now,
        }
    }
    Some(what)
}

/// Which of the USB disks holds the mount point: the first one with a volume that becomes ready while nobody holds it.
/// When the holder goes, no disk that was there already takes over. A program would find another disk under the path it writes to.
pub struct Holder(Option<usize>);

impl Holder {
    pub const fn new() -> Holder {
        Holder(None)
    }

    pub fn disk(&self) -> Option<usize> {
        self.0
    }

    /// `gone`, a bit for each disk, has the holder's.
    pub fn is_gone(&self, gone: u32) -> bool {
        self.0.is_some_and(|i| gone & 1 << i != 0)
    }

    /// Bit `i` of `gone` and `ready` is disk `i`. In both, it went first and came back.
    pub fn turn(&mut self, gone: u32, ready: u32, retire: impl FnOnce(), mut mount: impl FnMut(usize) -> bool) {
        if self.is_gone(gone) {
            retire();
            self.0 = None;
        }
        for i in (0..32).filter(|i| ready & 1 << i != 0) {
            if self.0.is_none() && mount(i) {
                self.0 = Some(i);
            }
        }
    }
}

impl Default for Holder {
    fn default() -> Self {
        Self::new()
    }
}

/// The unit's identity, from INQUIRY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    pub inquiry: Inquiry,
    pub vid_pid: u32,
    pub lun: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Cbw,
    Data,
    Csw,
    /// CLEAR_FEATURE(ENDPOINT_HALT) on the data endpoint, then the CSW.
    ClearData,
    /// CLEAR_FEATURE(ENDPOINT_HALT) on bulk-IN, then the CSW again.
    ClearCsw,
    /// Reset Recovery: Bulk-Only Mass Storage Reset, then CLEAR_FEATURE(ENDPOINT_HALT) on bulk-IN, then bulk-OUT.
    Reset,
    ResetIn,
    ResetOut,
    /// Get Max LUN.
    MaxLun,
    /// SET_INTERFACE: the setting of the transport.
    Setting,
    /// USB Attached SCSI: the command, its answer and its data are all queued. See [`uas`].
    Attached,
}

impl Phase {
    const fn code(self) -> u32 {
        match self {
            Phase::Cbw => 1,
            Phase::Data => 2,
            Phase::Csw => 3,
            Phase::ClearData => 4,
            Phase::ClearCsw => 5,
            Phase::Reset => 6,
            Phase::ResetIn => 7,
            Phase::ResetOut => 8,
            Phase::MaxLun => 9,
            Phase::Setting => 10,
            // 11 to 13: `uas::Part`.
            Phase::Attached => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// REPORT LUNS, over USB Attached SCSI.
    Luns,
    Inquiry,
    /// Get Max LUN, once the first unit turned out to be no disk.
    MaxLun,
    Ready,
    SenseAfterReady,
    Capacity,
    /// READ CAPACITY(16), when (10) says the unit is larger than it can tell.
    Capacity16,
    SenseAfterCapacity,
    /// START STOP UNIT to a unit that asked for it.
    Start,
    /// The command the block layer started.
    Io,
    /// REQUEST SENSE after a failed [`Step::Io`].
    SenseAfterIo,
    /// The SYNCHRONIZE CACHE(10) of a FUA write.
    SyncAfterWrite,
    /// Reset Recovery's control requests ([`Phase::Reset`] ...).
    Recover,
    Setting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Data {
    None,
    In { off: usize, len: u32 },
    Out { off: usize, len: u32 },
}

impl Data {
    fn len(self) -> u32 {
        match self {
            Data::None => 0,
            Data::In { len, .. } | Data::Out { len, .. } => len,
        }
    }
}

#[derive(Clone, Copy)]
struct Run {
    step: Step,
    cdb: Cdb,
    data: Data,
    /// `dCBWTag` of the command (and of its CSW).
    tag: u32,
    phase: Phase,
    deadline_us: u64,
    actual: u32,
    stalled: bool,
    /// The CSW was already re-read once after a stall.
    csw_retried: bool,
    /// [`Phase::Attached`]: what has not completed, and what the device answered.
    waits: u8,
    answer: Option<Outcome>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoKind {
    Read,
    Write { fua: bool },
    Flush,
}

#[derive(Clone, Copy, Debug)]
struct Io {
    kind: IoKind,
    /// First logical block, and how many.
    lba: u64,
    blocks: u16,
    bytes: u32,
    /// A UNIT ATTENTION or an ABORTED COMMAND was already retried.
    retried: bool,
    /// The SYNCHRONIZE CACHE(10) of a FUA write is the command on the wire.
    syncing: bool,
    /// The command went through a Reset Recovery already.
    recovered: bool,
    /// The unit is not ready: until when it is waited for. 0 before the first such answer.
    ready_by_us: u64,
}

/// A command slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Free,
    /// Granted by [`Msc::take`], not started.
    Taken,
    Running,
    Finished(IoStatus),
    /// [`Msc::reap`] reported it; the caller copies the data out and releases.
    Reported,
}

/// A command slot and what serves it.
struct Lane {
    slot: Slot,
    /// Whose command it is: an index in `units`, and the number the device gives that unit.
    unit: u8,
    lun: u8,
    io: Option<Io>,
    run: Option<Run>,
    /// Wrappers and small replies in the first page, then the data stage.
    buf: Option<DmaBuf>,
    /// Why the last command failed, when the device said so with its answer.
    sense: Option<Sense>,
}

impl Lane {
    const FREE: Lane = Lane { slot: Slot::Free, unit: 0, lun: 0, io: None, run: None, buf: None, sense: None };
}

/// A logical unit that is a disk.
#[derive(Clone, Copy)]
struct Unit {
    /// Its number on the device. `None`: never used since the device came.
    lun: Option<u8>,
    /// `None`: there is no disk here now.
    caps: Option<Caps>,
    ident: Option<Identity>,
    /// [`Msc::medium_gen`].
    medium_gen: u32,
}

impl Unit {
    const NONE: Unit = Unit { lun: None, caps: None, ident: None, medium_gen: 0 };
}

struct Pipes<'q> {
    ctl: PipeEnd<'q>,
    bin: PipeEnd<'q>,
    bout: PipeEnd<'q>,
    ep_in: u8,
    ep_out: u8,
    /// USB Attached SCSI. `bin` and `bout` are then its data pipes.
    uas: Option<uas::Pipes<'q>>,
}

pub struct Msc<'q, M: Memory, C: Clock> {
    mem: M,
    clock: C,
    /// Highest bus address of the claim's controller ([`Memory::aim`]).
    mask: u64,
    rings: &'q [PipeRings],
    state: State,
    claim: Option<Claim>,
    vid_pid: u32,
    /// The core told us the device is gone; clean up on the next turn.
    gone: bool,
    pipes: Option<Pipes<'q>>,
    lanes: [Lane; LANES],
    /// The Bulk-Only setting's endpoints, in and out. `None`: the device has no such setting.
    bot: Option<(u8, u8)>,
    /// The setting of the open transport.
    setting: u8,
    /// Lanes with a buffer and a stream of their own.
    queue: u8,
    /// Lanes whose data transfer waits for a session to end it.
    cancel: u8,
    /// `USB_STORAGE_UAS`.
    attached_allowed: bool,
    /// Why USB Attached SCSI was given up for Bulk-Only on this device.
    left_uas: Option<Fail>,
    stray_answers: u32,
    units: [Unit; UNITS],
    /// The device's units, in a round over USB Attached SCSI: which one is looked at, and which of `units` were found again (bit n).
    luns: [u8; LUNS_MAX],
    nluns: u8,
    looked: u8,
    seen: u8,
    /// Another round is due, once no command is held: the medium of a unit changed.
    rewalk: bool,
    /// Another device's unit is driven under this one's name ([`Msc::reserve`]).
    reserved: bool,
    /// The unit under identification.
    ident: Option<Identity>,
    next_tag: u32,
    /// Absolute time the unit must be ready by, and the next TEST UNIT READY.
    ready_by_us: u64,
    next_try_us: u64,
    /// START STOP UNIT was sent since the unit was last ready.
    started: bool,
    /// The unit under identification, or the disk.
    lun: u8,
    /// The device's last unit. Asked only when unit 0 is no disk: some devices do not survive the question.
    max_lun: Option<u8>,
    /// Why the last unit looked at is no disk, and whether a unit of this round only lacks a medium.
    passed: Fail,
    slot_empty: bool,
    /// A whole round found empty slots only.
    waiting: bool,
    /// The machine goes down: nothing runs past this time, and nothing is recovered from. `u64::MAX` before that.
    last_call_us: u64,
    /// This identification went through a Reset Recovery already.
    probe_recovered: bool,
    uas_declined: u32,
    busy_declined: u32,
    /// `USB_MSC_MEDIUM_CHANGE`: a medium change under I/O re-probes the unit instead of retrying.
    medium_change: bool,
    /// A transfer went into a pipe since [`Msc::take_submitted`] last asked.
    submitted: bool,
    /// Reset Recovery is waiting for a session to reopen the bulk pipes, and why it started.
    reopen: Option<Fail>,
    /// Reset Recoveries that brought the disk back.
    recoveries: u32,
    owed: Owed,
}

impl<'q, M: Memory, C: Clock> Msc<'q, M, C> {
    /// A driver with no device. `rings` are indexed by pipe number.
    pub fn new(mem: M, clock: C, rings: &'q [PipeRings]) -> Self {
        Msc {
            mem,
            clock,
            mask: 0,
            rings,
            state: State::Idle,
            claim: None,
            vid_pid: 0,
            gone: false,
            pipes: None,
            lanes: [const { Lane::FREE }; LANES],
            bot: None,
            setting: 0,
            queue: 1,
            cancel: 0,
            attached_allowed: azos_limits::USB_STORAGE_UAS,
            left_uas: None,
            stray_answers: 0,
            units: [Unit::NONE; UNITS],
            luns: [0; LUNS_MAX],
            nluns: 0,
            looked: 0,
            seen: 0,
            rewalk: false,
            reserved: false,
            ident: None,
            next_tag: 0,
            ready_by_us: 0,
            next_try_us: 0,
            started: false,
            lun: 0,
            max_lun: None,
            passed: Fail::NotBlockDevice,
            slot_empty: false,
            waiting: false,
            last_call_us: u64::MAX,
            probe_recovered: false,
            uas_declined: 0,
            busy_declined: 0,
            medium_change: azos_limits::USB_MSC_MEDIUM_CHANGE,
            submitted: false,
            reopen: None,
            recoveries: 0,
            owed: Owed::none(),
        }
    }

    /// Class 8, subclass 6. The protocol is looked at in [`UsbClass::attach`].
    pub const fn rule() -> Match {
        Match {
            scope: Scope::Interface,
            vid_pid: None,
            class: Some(INTERFACE_CLASS),
            subclass: Some(INTERFACE_SUBCLASS_SCSI),
            protocol: None,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Of the first disk.
    pub fn identity(&self) -> Option<Identity> {
        self.unit_identity(0).or(self.ident)
    }

    /// [`Msc::state`] of unit `unit` alone. The first one stands for the device while it is looked at.
    pub fn unit_state(&self, unit: u8) -> State {
        match (self.state, self.unit(unit).caps) {
            (State::Probing, Some(_)) => State::Ready,
            (s, Some(_)) => s,
            (State::Ready, None) => State::Idle,
            (s, None) if unit == 0 => s,
            _ => State::Idle,
        }
    }

    pub fn unit_identity(&self, unit: u8) -> Option<Identity> {
        self.unit(unit).ident
    }

    pub fn unit_caps(&self, unit: u8) -> Option<Caps> {
        self.unit(unit).caps
    }

    /// Medium changes and unplugs seen on it. One that completes between two looks stays visible as a different number.
    pub fn unit_medium_gen(&self, unit: u8) -> u32 {
        self.unit(unit).medium_gen
    }

    /// No command of it is held.
    pub fn unit_is_quiet(&self, unit: u8) -> bool {
        self.lanes.iter().all(|l| l.slot == Slot::Free || l.unit != unit)
    }

    fn unit(&self, unit: u8) -> Unit {
        self.units.get(unit as usize).copied().unwrap_or(Unit::NONE)
    }

    /// Take no device, because the owner of this driver serves another one's unit. `false`: it has a device.
    pub fn reserve(&mut self, on: bool) -> bool {
        if on && (self.state != State::Idle || self.gone || !self.is_quiet()) {
            return false;
        }
        self.reserved = on;
        true
    }

    /// Interfaces with USB Attached SCSI only, on a bus or in a build that has none.
    pub fn uas_declined(&self) -> u32 {
        self.uas_declined
    }

    /// Sticks declined because a disk is already driven.
    pub fn busy_declined(&self) -> u32 {
        self.busy_declined
    }

    /// The machine goes down. A command not finished by `until_us` fails the disk, whatever time limit of its own it has left. It is not recovered, and the device is not reset for it.
    pub fn last_call(&mut self, until_us: u64) {
        self.last_call_us = until_us;
    }

    pub fn now_us(&self) -> u64 {
        self.clock.now_us()
    }

    /// The device the disk is on.
    pub fn claim(&self) -> Option<Claim> {
        self.claim
    }

    /// No command is held. A disk that comes back before the last one is collected may still owe its answer.
    pub fn is_quiet(&self) -> bool {
        self.lanes.iter().all(|l| l.slot == Slot::Free)
    }

    /// Commands the disk takes at once.
    pub fn queue(&self) -> u8 {
        if self.attached() { self.queue } else { 1 }
    }

    /// Commands unit `unit` takes at once. One where the medium can be changed: the drive tells that to one command alone, and would run the next on the new medium.
    pub fn unit_queue(&self, unit: u8) -> u8 {
        if self.unit_identity(unit).is_some_and(|i| i.inquiry.removable) { 1 } else { self.queue() }
    }

    /// Why this device is driven as Bulk-Only though it offered USB Attached SCSI.
    pub fn left_uas(&self) -> Option<Fail> {
        self.left_uas
    }

    /// Override Kconfig `USB_STORAGE_UAS` for devices claimed from now on (the host tests run both). A signed row that says Bulk-Only stands.
    pub fn allow_attached(&mut self, on: bool) {
        self.attached_allowed = on;
    }

    fn attached(&self) -> bool {
        self.pipes.as_ref().is_some_and(|p| p.uas.is_some())
    }

    fn running(&self) -> bool {
        self.lanes.iter().any(|l| l.slot == Slot::Running)
    }

    fn on_wire(&self) -> bool {
        self.lanes.iter().any(|l| l.run.is_some())
    }

    /// The first lane whose command is not on the wire.
    fn next_lane(&self) -> Option<usize> {
        self.lanes.iter().position(|l| l.slot == Slot::Running && l.run.is_none())
    }

    pub fn recoveries(&self) -> u32 {
        self.recoveries
    }

    /// A transfer was queued since the last call. The core submits it next, so the `usb` task is woken.
    pub fn take_submitted(&mut self) -> bool {
        core::mem::take(&mut self.submitted)
    }

    /// Claim whose pipes should be opened, or have a transfer ended: set by attach, by a recovery and by a failed command, cleared by [`Msc::open`].
    pub fn session_wanted(&self) -> Option<Claim> {
        let wanted = self.state == State::Claimed || (matches!(self.state, State::Ready | State::Probing) && (self.reopen.is_some() || self.cancel != 0));
        if wanted && !self.gone { self.claim } else { None }
    }

    /// When [`Msc::service`] has something to do that no completion and no new command announces, `u64::MAX` for never. `None`: a command runs, and may time out.
    pub fn rests_until_us(&self) -> Option<u64> {
        if self.gone || self.on_wire() || self.reopen.is_some() || self.running() || self.rewalk {
            return None;
        }
        match self.state {
            State::Claimed => None,
            State::Probing => Some(self.next_try_us),
            State::Idle | State::Ready | State::Failed(_) => Some(u64::MAX),
        }
    }

    /// The claim owed a strike: transport failed, it timed out, or it never became ready, and the driver gave up.
    pub fn strike_owed(&mut self) -> Option<Claim> {
        self.owed.take()
    }

    /// Open the claimed interface and start identification, or reopen the bulk pipes of a Reset Recovery.
    pub fn open(&mut self, dev: &mut dyn UsbDevice) {
        match self.state {
            State::Claimed => match self.open_pipes(dev) {
                Ok(()) => {
                    (self.started, self.probe_recovered) = (false, false);
                    (self.lun, self.max_lun, self.slot_empty, self.waiting) = (0, None, false, false);
                    (self.nluns, self.rewalk) = (0, false);
                    self.state = State::Probing;
                    self.begin_setting();
                }
                Err(f) => self.fail(f),
            },
            State::Ready | State::Probing => {
                let Some(why) = self.reopen.take() else { return self.end_data(dev) };
                if self.attached() {
                    return match self.open_bulk_only(dev) {
                        Ok(()) => self.begin_setting(),
                        Err(_) => self.fail(why),
                    };
                }
                match self.reopen_bulk(dev) {
                    Ok(()) => self.begin_reset(),
                    Err(_) => self.fail(why),
                }
            }
            _ => {}
        }
    }

    /// Close and reopen the bulk pipes so a transfer still in the controller is dropped with its endpoint.
    /// Close before releasing the ends, and drain after: a completion the close posts must not pin the ring.
    fn reopen_bulk(&mut self, dev: &mut dyn UsbDevice) -> Result<(), Fail> {
        let Some(Pipes { ctl, mut bin, mut bout, ep_in, ep_out, .. }) = self.pipes.take() else { return Err(Fail::Pipe) };
        let mut stopped = true;
        for e in [&mut bin, &mut bout] {
            stopped &= dev.pipe_close(e.id as u32).code != FAULT;
            while e.cq.pop().is_some() {}
        }
        drop((bin, bout));
        // A controller that did not stop may still use the staging buffer: no command goes through it again.
        let mut open = |ep| if stopped { open_one(dev, self.rings, ep) } else { Err(Fail::Pipe) };
        match (open(ep_in), open(ep_out)) {
            (Ok(bin), Ok(bout)) => {
                self.pipes = Some(Pipes { ctl, bin, bout, ep_in, ep_out, uas: None });
                Ok(())
            }
            (a, b) => {
                // Nothing is queued on what did open: give it back. The control pipe goes too; the core closes it at unplug.
                for e in [a.ok(), b.ok(), Some(ctl)].into_iter().flatten() {
                    let id = e.id;
                    drop(e);
                    let _ = dev.pipe_close(id as u32);
                }
                Err(Fail::Pipe)
            }
        }
    }

    fn open_pipes(&mut self, dev: &mut dyn UsbDevice) -> Result<(), Fail> {
        self.left_uas = None;
        self.bot = bulk_only(dev);
        if self.bot.is_none() && !self.attached_allowed {
            return Err(Fail::NoEndpoints);
        }
        self.lanes[0].buf = Some(self.mem.alloc_region(PAGE + STAGE_BYTES, PAGE, self.mask).ok_or(Fail::NoMemory)?);
        let r = match self.open_attached(dev) {
            Ok(()) => Ok(()),
            Err(f) if self.bot.is_none() => Err(f),
            Err(_) => self.open_bulk_only(dev),
        };
        if r.is_err() {
            self.free_buffers();
        }
        r
    }

    /// Close whatever is open and open setting 0's pipes.
    fn open_bulk_only(&mut self, dev: &mut dyn UsbDevice) -> Result<(), Fail> {
        self.close_all(dev);
        let (ep_in, ep_out) = self.bot.ok_or(Fail::NoEndpoints)?;
        let mut ends: [Option<PipeEnd<'q>>; 3] = [None, None, None];
        for (end, ep) in ends.iter_mut().zip([0, ep_in, ep_out]) {
            *end = open_one(dev, self.rings, ep).ok();
        }
        self.setting = 0;
        match ends {
            [Some(ctl), Some(bin), Some(bout)] => {
                self.pipes = Some(Pipes { ctl, bin, bout, ep_in, ep_out, uas: None });
                Ok(())
            }
            ends => {
                ends.into_iter().flatten().for_each(|e| give_back(dev, e));
                Err(Fail::Pipe)
            }
        }
    }

    fn close_all(&mut self, dev: &mut dyn UsbDevice) {
        self.cancel = 0;
        let Some(p) = self.pipes.take() else { return };
        let (command, status) = p.uas.map_or((None, None), |u| (Some(u.command), Some(u.status)));
        [Some(p.bin), Some(p.bout), command, status, Some(p.ctl)].into_iter().flatten().for_each(|e| give_back(dev, e));
    }

    fn free_buffers(&mut self) {
        for l in self.lanes.iter_mut() {
            if let Some(b) = l.buf.take() {
                self.mem.free_region(b);
            }
        }
    }

    /// Select the open transport's setting, then identify the unit or go on with what was held. Setting 0 is the one a device comes up with.
    fn begin_setting(&mut self) {
        if self.setting == 0 && self.left_uas.is_none() {
            return self.go_on();
        }
        self.lanes[0].run = Some(self.control_run(Step::Setting, Phase::Setting));
        self.submit_phase(0);
    }

    /// The transport is there.
    fn go_on(&mut self) {
        if self.state == State::Probing {
            return self.begin_probe();
        }
        if let Some(l) = self.next_lane() {
            self.begin_io(l);
        }
    }

    /// Of the first disk.
    pub fn caps(&self) -> Option<Caps> {
        self.unit_caps(0)
    }

    /// Of the first disk ([`Msc::unit_medium_gen`]).
    pub fn medium_gen(&self) -> u32 {
        self.unit_medium_gen(0)
    }

    /// Override Kconfig `USB_MSC_MEDIUM_CHANGE` (the host tests run both).
    pub fn set_medium_change(&mut self, on: bool) {
        self.medium_change = on;
    }

    pub fn take(&mut self) -> Take {
        self.take_on(0)
    }

    /// A command slot for unit `unit`. The units of a device share them.
    pub fn take_on(&mut self, unit: u8) -> Take {
        match self.state {
            // Soon it is known whether there is a disk.
            State::Ready if self.rewalk => Take::Busy,
            State::Ready if self.unit(unit).caps.is_none() => Take::Dead,
            State::Ready if self.unit_queue(unit) == 1 && !self.unit_is_quiet(unit) => Take::Busy,
            State::Ready => {
                // Without tags of its own, a command waits for the one before it.
                let lanes = if self.attached() { self.queue as usize } else if self.is_quiet() { 1 } else { 0 };
                match self.lanes[..lanes].iter().position(|l| l.slot == Slot::Free) {
                    Some(l) => {
                        let lun = self.unit(unit).lun.unwrap_or(0);
                        (self.lanes[l].slot, self.lanes[l].unit, self.lanes[l].lun) = (Slot::Taken, unit, lun);
                        Take::Granted(l as u8)
                    }
                    None => Take::Busy,
                }
            }
            // Nobody knows when a card comes.
            State::Probing if self.waiting => Take::Dead,
            State::Claimed | State::Probing => Take::Busy,
            State::Idle | State::Failed(_) => Take::Dead,
        }
    }

    /// Read `sectors` at `lba` on the slot [`Msc::take`] granted. On `Err` the slot is the caller's to [`Msc::release`].
    pub fn start_read(&mut self, slot: u8, lba: u64, sectors: u32) -> Result<(), ()> {
        self.start(slot, IoKind::Read, lba, sectors)
    }

    /// Write the concatenation of `segs`. `fua`: the data is on the medium when the command completes.
    pub fn start_write(&mut self, slot: u8, lba: u64, sectors: u32, fua: bool, segs: &[&[u8]]) -> Result<(), ()> {
        let want = sectors as usize * SECTOR;
        if segs.iter().map(|s| s.len()).sum::<usize>() != want {
            return Err(());
        }
        self.check_start(slot, lba, sectors)?;
        let buf = self.lanes[slot as usize].buf.as_ref().ok_or(())?;
        let mut off = DATA_OFF;
        for s in segs {
            buf.write_bytes(off, s);
            off += s.len();
        }
        self.start(slot, IoKind::Write { fua }, lba, sectors)
    }

    /// Start a flush of the whole medium.
    pub fn start_flush(&mut self, slot: u8) -> Result<(), ()> {
        self.start(slot, IoKind::Flush, 0, 0)
    }

    fn taken(&self, slot: u8) -> bool {
        self.state == State::Ready && self.lanes.get(slot as usize).is_some_and(|l| l.slot == Slot::Taken)
    }

    fn check_start(&self, slot: u8, lba: u64, sectors: u32) -> Result<Caps, ()> {
        let caps = self.lanes.get(slot as usize).and_then(|l| self.unit(l.unit).caps).filter(|_| self.taken(slot)).ok_or(())?;
        if sectors == 0 || sectors > caps.max_sectors {
            return Err(());
        }
        if lba.checked_add(sectors as u64).is_none_or(|e| e > caps.sectors) {
            return Err(());
        }
        let within = (1u64 << (caps.block_shift - SECTOR_SHIFT)) - 1;
        if (lba | sectors as u64) & within != 0 {
            return Err(());
        }
        Ok(caps)
    }

    fn start(&mut self, slot: u8, kind: IoKind, lba: u64, sectors: u32) -> Result<(), ()> {
        let shift = if kind != IoKind::Flush {
            self.check_start(slot, lba, sectors)?.block_shift - SECTOR_SHIFT
        } else if !self.taken(slot) {
            return Err(());
        } else {
            0
        };
        let l = slot as usize;
        self.lanes[l].io = Some(Io {
            kind,
            lba: lba >> shift,
            blocks: (sectors >> shift) as u16,
            bytes: sectors * SECTOR as u32,
            retried: false,
            syncing: false,
            recovered: false,
            ready_by_us: 0,
        });
        self.lanes[l].slot = Slot::Running;
        self.begin_io(l);
        Ok(())
    }

    /// A finished command and its slot, if any. Advances the machine first, so a poller needs no other call.
    pub fn reap(&mut self) -> Option<(u8, IoStatus)> {
        self.reap_on(0)
    }

    /// The same for unit `unit` alone.
    pub fn reap_on(&mut self, unit: u8) -> Option<(u8, IoStatus)> {
        self.service();
        self.lanes.iter_mut().enumerate().find_map(|(l, lane)| match lane.slot {
            Slot::Finished(s) if lane.unit == unit => {
                lane.slot = Slot::Reported;
                Some((l as u8, s))
            }
            _ => None,
        })
    }

    pub fn copy_out(&self, slot: u8, off: usize, dst: &mut [u8]) {
        let Some(buf) = self.lanes.get(slot as usize).and_then(|l| l.buf.as_ref()) else { return };
        if off.checked_add(dst.len()).is_some_and(|e| e <= STAGE_BYTES) {
            buf.read_bytes(DATA_OFF + off, dst);
        }
    }

    pub fn release(&mut self, slot: u8) {
        if let Some(l) = self.lanes.get_mut(slot as usize) {
            (l.slot, l.io) = (Slot::Free, None);
        }
    }

    pub fn service(&mut self) {
        if self.gone {
            self.cleanup();
            return;
        }
        loop {
            if let Some((l, phase, c)) = self.pop() {
                self.complete(l, phase, c);
            } else if let Some((part, c)) = self.pop_attached() {
                self.attached_done(part, c);
            } else {
                break;
            }
        }
        let now = self.clock.now_us();
        if now > self.last_call_us && self.running() {
            return self.fail(Fail::Timeout);
        }
        if !matches!(self.state, State::Probing | State::Ready) || self.reopen.is_some() {
            return;
        }
        if let Some(l) = self.lanes.iter().position(|l| l.run.is_some_and(|r| now > r.deadline_us)) {
            return self.transport_error(l, Fail::Timeout);
        }
        if now < self.next_try_us {
            return;
        }
        if self.state == State::Probing {
            // The unit is looked at when nothing asked of the old medium is left.
            return match self.ident {
                _ if self.on_wire() => {}
                None => self.begin_probe(),
                // Between two looks at a unit that is becoming ready.
                Some(_) => self.begin(0, Step::Ready, Cdb::test_unit_ready(), Data::None),
            };
        }
        if self.rewalk {
            if self.is_quiet() {
                (self.rewalk, self.nluns, self.ident) = (false, 0, None);
                self.begin_probe();
            }
            return;
        }
        while self.attached() || !self.on_wire() {
            let Some(l) = self.next_lane() else { break };
            self.begin_io(l);
        }
    }

    /// The next completion of the one command that goes phase by phase, and its lane.
    fn pop(&mut self) -> Option<(usize, Phase, Completion)> {
        let (l, run) = self.lanes.iter().enumerate().find_map(|(l, lane)| Some((l, lane.run.filter(|r| r.phase != Phase::Attached)?)))?;
        let p = self.pipes.as_mut()?;
        let pipe = match run.phase {
            Phase::Cbw => &mut p.bout,
            Phase::Data => match run.data {
                Data::Out { .. } => &mut p.bout,
                _ => &mut p.bin,
            },
            Phase::Csw => &mut p.bin,
            Phase::ClearData | Phase::ClearCsw | Phase::Reset | Phase::ResetIn | Phase::ResetOut | Phase::MaxLun | Phase::Setting | Phase::Attached => &mut p.ctl,
        };
        pipe.cq.pop().map(|c| (l, run.phase, c))
    }

    fn complete(&mut self, l: usize, phase: Phase, c: Completion) {
        let Some(mut run) = self.lanes[l].run else { return };
        if c.tag != Self::wire_tag(&run, phase.code()) {
            return self.transport_error(l, Fail::Transport);
        }
        let Some(buf) = self.lanes[l].buf.as_ref() else { return };
        match phase {
            Phase::Cbw => {
                if c.status != Status::Ok || c.actual as usize != CBW_TOTAL_LEN {
                    return self.transport_error(l, Fail::Transport);
                }
                run.phase = if run.data == Data::None { Phase::Csw } else { Phase::Data };
            }
            Phase::Data => {
                run.actual = c.actual;
                match c.status {
                    Status::Ok => {
                        if let Data::In { off, len } = run.data {
                            self.mem.from_device(buf.cpu().wrapping_add(off), (c.actual.min(len)) as usize);
                        }
                        run.phase = Phase::Csw;
                    }
                    Status::Stall => {
                        run.stalled = true;
                        run.phase = Phase::ClearData;
                    }
                    _ => return self.transport_error(l, Fail::Transport),
                }
            }
            Phase::ClearData => {
                if c.status != Status::Ok {
                    return self.transport_error(l, Fail::Transport);
                }
                run.phase = Phase::Csw;
            }
            Phase::Csw => match c.status {
                Status::Ok if c.actual as usize == CSW_TOTAL_LEN => {
                    self.mem.from_device(buf.cpu().wrapping_add(CSW_OFF), CSW_TOTAL_LEN);
                    let mut raw = [0u8; CSW_TOTAL_LEN];
                    buf.read_bytes(CSW_OFF, &mut raw);
                    return match Csw::parse(&raw) {
                        Some(csw) if csw.tag == run.tag => self.csw(l, run, csw),
                        _ => self.transport_error(l, Fail::Transport),
                    };
                }
                Status::Stall if !run.csw_retried => {
                    run.csw_retried = true;
                    run.phase = Phase::ClearCsw;
                }
                _ => return self.transport_error(l, Fail::Transport),
            },
            Phase::ClearCsw => {
                if c.status != Status::Ok {
                    return self.transport_error(l, Fail::Transport);
                }
                run.phase = Phase::Csw;
            }
            Phase::MaxLun => {
                let last = match c.status {
                    Status::Ok if c.actual == 1 => {
                        self.mem.from_device(buf.cpu().wrapping_add(SMALL_OFF), 1);
                        let mut last = [0u8];
                        buf.read_bytes(SMALL_OFF, &mut last);
                        last[0]
                    }
                    Status::Stall => 0,
                    _ => return self.transport_error(l, Fail::Transport),
                };
                self.lanes[l].run = None;
                self.max_lun = Some(last.min(MAX_LUN));
                return self.next_unit();
            }
            Phase::Setting => {
                if c.status != Status::Ok {
                    return self.transport_error(l, Fail::Transport);
                }
                self.lanes[l].run = None;
                return self.go_on();
            }
            Phase::Reset | Phase::ResetIn | Phase::ResetOut => {
                if c.status != Status::Ok {
                    return self.transport_error(l, Fail::Transport);
                }
                run.phase = match phase {
                    Phase::Reset => Phase::ResetIn,
                    Phase::ResetIn => Phase::ResetOut,
                    _ => {
                        self.lanes[l].run = None;
                        self.recoveries += 1;
                        return self.go_on();
                    }
                };
            }
            // Its completions come from `pop_attached`.
            Phase::Attached => return,
        }
        self.lanes[l].run = Some(run);
        self.submit_phase(l);
    }

    fn csw(&mut self, l: usize, run: Run, csw: Csw) {
        self.lanes[l].run = None;
        // Not a meaningful CSW (BBB §6.3.2): more is left over than the CBW asked for.
        if csw.data_residue > run.data.len() {
            return self.transport_error(l, Fail::Transport);
        }
        // Bytes both sent and processed: a device may pad its answer to the length asked and say so in the residue (BBB §6.7.2).
        let moved = if run.stalled { 0 } else { run.actual.min(run.data.len() - csw.data_residue) };
        match csw.status {
            CSW_STATUS_OK => {
                // A data stage that moved less than asked, or stalled, did not do what was asked.
                let short = run.stalled || csw.data_residue != 0 || run.actual != run.data.len();
                self.after(l, run.step, moved, if short { Outcome::Short } else { Outcome::Good });
            }
            CSW_STATUS_FAIL => self.after(l, run.step, moved, Outcome::CheckCondition),
            _ => self.transport_error(l, Fail::Transport),
        }
    }

    /// Ask why the last command failed. A device of USB Attached SCSI said so with its answer.
    fn ask_sense(&mut self, l: usize, step: Step) {
        if self.attached() {
            return self.after(l, step, 0, Outcome::Good);
        }
        self.begin(l, step, Cdb::request_sense(SENSE_LEN as u8), Data::In { off: SMALL_OFF, len: SENSE_LEN as u32 });
    }

    /// The command of `step` ended on lane `l`, and moved `actual` bytes. The unit is identified on lane 0.
    fn after(&mut self, l: usize, step: Step, actual: u32, out: Outcome) {
        let now = self.clock.now_us();
        // The medium it was meant for is gone, whatever it did to this one.
        let gone = self.state != State::Ready || self.unit(self.lanes[l].unit).caps.is_none();
        if gone && matches!(step, Step::Io | Step::SenseAfterIo | Step::SyncAfterWrite) {
            return self.finish_io(l, IoStatus::Io);
        }
        match (step, out) {
            (Step::Luns, _) => {
                let mut d = [0u8; LUNS_LEN];
                if let Some(buf) = self.lanes[l].buf.as_ref().filter(|_| out != Outcome::CheckCondition) {
                    self.mem.from_device(buf.cpu().wrapping_add(LUNS_OFF), LUNS_LEN);
                    buf.read_bytes(LUNS_OFF, &mut d);
                }
                // A device that does not know the command has unit 0.
                let n = parse_luns(&d[..(actual as usize).min(LUNS_LEN)], &mut self.luns);
                if n == 0 {
                    self.luns[0] = 0;
                }
                self.nluns = n.max(1) as u8;
                (self.looked, self.seen, self.lun, self.ident, self.next_try_us) = (0, 0, self.luns[0], None, now);
            }
            (Step::Inquiry, Outcome::Good) => {
                let mut d = [0u8; SMALL_LEN];
                self.small(l, &mut d);
                match parse_inquiry(&d[..INQUIRY_LEN]) {
                    Some(i) if i.is_block_device() => {
                        self.ident = Some(Identity { inquiry: i, vid_pid: self.vid_pid, lun: self.lun });
                        self.ready_by_us = now + TIMEOUT_US;
                        self.next_try_us = now;
                    }
                    Some(_) => self.pass(Fail::NotBlockDevice),
                    None => self.transport_error(l, Fail::Transport),
                }
                // The next TEST UNIT READY is started by `service`.
            }
            // Not every unit up to the last one is there.
            (Step::Inquiry, _) if self.lun != 0 => self.pass(Fail::NotBlockDevice),
            (Step::Inquiry, _) => self.transport_error(l, Fail::Transport),
            (Step::Ready, Outcome::Good) => self.begin(l, Step::Capacity, Cdb::read_capacity_10(), Data::In { off: SMALL_OFF, len: READ_CAPACITY_10_LEN as u32 }),
            (Step::Ready, _) => self.ask_sense(l, Step::SenseAfterReady),
            (Step::SenseAfterReady, _) => {
                let s = self.sense(l, actual, out);
                if s.is_some_and(|s| s.is_no_medium()) {
                    self.slot_empty = true;
                    return self.pass(Fail::NotReady);
                }
                if now > self.ready_by_us || !s.is_some_and(|s| s.is_not_ready() || s.is_unit_attention()) {
                    return self.pass(Fail::NotReady);
                }
                self.look_again(l, now, s);
            }
            (Step::Start, _) => self.next_try_us = now + READY_RETRY_US,
            (Step::Capacity, Outcome::Good) => {
                let mut d = [0u8; SMALL_LEN];
                self.small(l, &mut d);
                match parse_read_capacity_10(&d[..READ_CAPACITY_10_LEN]) {
                    Err(CapacityError::TooLarge) => self.begin(l, Step::Capacity16, Cdb::read_capacity_16(), Data::In { off: SMALL_OFF, len: READ_CAPACITY_16_LEN as u32 }),
                    c => self.sized(c),
                }
            }
            // An older unit ends after the block length.
            (Step::Capacity16, Outcome::Good | Outcome::Short) if actual as usize >= READ_CAPACITY_16_MIN => {
                let mut d = [0u8; SMALL_LEN];
                self.small(l, &mut d);
                self.sized(parse_read_capacity_16(&d[..READ_CAPACITY_16_MIN]));
            }
            (Step::Capacity | Step::Capacity16, _) => self.ask_sense(l, Step::SenseAfterCapacity),
            (Step::SenseAfterCapacity, _) => {
                let sense = self.sense(l, actual, out);
                if sense.is_some_and(|s| s.is_invalid_opcode()) {
                    return self.pass(Fail::Capacity(CapacityError::TooLarge));
                }
                // A unit attention before the first READ CAPACITY is normal; try once more through the ready loop.
                if now > self.ready_by_us || !sense.is_some_and(|s| s.is_unit_attention() || s.is_not_ready()) {
                    return self.pass(Fail::NotReady);
                }
                self.next_try_us = now + READY_RETRY_US;
            }
            (Step::Io, Outcome::Good) => self.io_next(l),
            (Step::Io, Outcome::Short) => self.finish_io(l, IoStatus::Io),
            (Step::Io, Outcome::CheckCondition) => self.ask_sense(l, Step::SenseAfterIo),
            (Step::SenseAfterIo, _) => {
                let reply = self.sense(l, actual, out);
                let sense = reply.unwrap_or(Sense::NONE);
                let Some(io) = self.lanes[l].io else { return };
                // With no readable sense the attention may have been a new medium, and it is not reported twice. A flush is left out: a stick
                // with no cache refuses every one of them.
                let unreadable = reply.is_none() && !io.syncing && io.kind != IoKind::Flush;
                let named = sense.is_medium_change() || sense.is_unnamed_change() || unreadable;
                let changed = self.medium_change && !cfg!(feature = "canary-msc-medium-retried") && named;
                if changed || sense.is_capacity_change() {
                    return self.medium_changed(l);
                }
                if (sense.is_unit_attention() || sense.is_aborted()) && !io.retried {
                    self.lanes[l].io = Some(Io { retried: true, ..io });
                    return self.begin_io(l);
                }
                if sense.is_becoming_ready() || sense.needs_start() {
                    let ready_by_us = if io.ready_by_us == 0 { now + TIMEOUT_US } else { io.ready_by_us };
                    if now < ready_by_us {
                        self.lanes[l].io = Some(Io { ready_by_us, ..io });
                        return self.look_again(l, now, Some(sense));
                    }
                }
                self.finish_io(l, match (sense.is_invalid_opcode(), io.kind, io.syncing) {
                    // No cache: a flush of its own is unsupported; a FUA write was durable when WRITE(10) completed.
                    (true, IoKind::Flush, _) => IoStatus::Unsupported,
                    (true, IoKind::Write { .. }, true) => IoStatus::Ok,
                    _ if sense.is_medium_error() => IoStatus::Medium,
                    _ => IoStatus::Io,
                });
            }
            (Step::SyncAfterWrite, Outcome::Good) => self.finish_io(l, IoStatus::Ok),
            // A device with no cache answers INVALID OPCODE: its writes were durable when they completed.
            (Step::SyncAfterWrite, _) => self.ask_sense(l, Step::SenseAfterIo),
            // Their control requests complete in `complete`, not with an answer.
            (Step::Recover | Step::MaxLun | Step::Setting, _) => {}
        }
    }

    /// READ CAPACITY answered: the unit is a disk of that size, or none this driver drives.
    fn sized(&mut self, c: Result<Capacity, CapacityError>) {
        let c = match c {
            Ok(c) => c,
            Err(e) => return self.pass(Fail::Capacity(e)),
        };
        self.started = false;
        // The place it had, a new one, or that of a unit that went. One too many has none.
        let place = |want: &dyn Fn(&Unit) -> bool| self.units.iter().position(want);
        let at = place(&|u| u.lun == Some(self.lun)).or_else(|| place(&|u| u.lun.is_none())).or_else(|| place(&|u| u.caps.is_none()));
        if let Some(i) = at {
            let caps = Caps { sectors: c.sectors, block_shift: c.block_shift, max_sectors: MAX_SECTORS };
            self.units[i] = Unit { lun: Some(self.lun), caps: Some(caps), ident: self.ident, medium_gen: self.units[i].medium_gen };
            self.seen |= 1 << i;
        }
        if self.attached() {
            return self.next_attached();
        }
        (self.slot_empty, self.waiting) = (false, false);
        self.state = State::Ready;
    }

    /// The unit under identification is no disk, because of `why`.
    fn pass(&mut self, why: Fail) {
        self.passed = why;
        if self.attached() {
            return self.next_attached();
        }
        if self.max_lun.is_some() {
            return self.next_unit();
        }
        self.lanes[0].run = Some(self.control_run(Step::MaxLun, Phase::MaxLun));
        self.submit_phase(0);
    }

    /// Identify the next unit. After the last one, start again later if a slot may still get its medium.
    fn next_unit(&mut self) {
        (self.ident, self.started) = (None, false);
        self.next_try_us = self.clock.now_us();
        if self.lun < self.max_lun.unwrap_or(0) {
            self.lun += 1;
            return;
        }
        if !self.slot_empty {
            return self.fail(self.passed);
        }
        self.wait_for_medium();
    }

    fn wait_for_medium(&mut self) {
        self.next_try_us += MEDIUM_POLL_US;
        (self.lun, self.slot_empty, self.waiting, self.probe_recovered) = (0, false, true, false);
    }

    /// The unit is not ready yet. Ask it to spin up if it waits for that, once, and look again later.
    fn look_again(&mut self, l: usize, now: u64, sense: Option<Sense>) {
        self.next_try_us = now + READY_RETRY_US;
        if sense.is_some_and(|s| s.needs_start()) && !core::mem::replace(&mut self.started, true) {
            self.begin(l, Step::Start, Cdb::start_unit(), Data::None);
        }
    }

    fn io_next(&mut self, l: usize) {
        let Some(io) = self.lanes[l].io else { return };
        if let IoKind::Write { fua: true } = io.kind {
            // Not yet durable: flush the cache under the same command.
            self.lanes[l].io = Some(Io { syncing: true, ..io });
            return self.begin(l, Step::SyncAfterWrite, Cdb::synchronize_cache_10(), Data::None);
        }
        self.finish_io(l, IoStatus::Ok);
    }

    /// The medium is not the one the geometry came from, or not the size it was. Every command held for it fails, capacity is forgotten, and the unit is identified again: no disk until READ CAPACITY of the new medium.
    fn medium_changed(&mut self, l: usize) {
        let unit = self.lanes[l].unit;
        let u = &mut self.units[unit as usize];
        (u.medium_gen, u.caps) = (u.medium_gen.wrapping_add(1), None);
        let (lun, ident) = (u.lun.unwrap_or(0), u.ident);
        self.lanes[l].run = None;
        self.fail_waiting(Some(unit));
        if self.attached() {
            // The other units go on until their commands are done.
            self.rewalk = true;
            return;
        }
        (self.lun, self.ident, self.state) = (lun, ident, State::Probing);
        (self.started, self.probe_recovered) = (false, false);
        let now = self.clock.now_us();
        self.ready_by_us = now + TIMEOUT_US;
        self.next_try_us = now;
    }

    fn finish_io(&mut self, l: usize, s: IoStatus) {
        if s == IoStatus::Ok {
            self.started = false;
        }
        if self.lanes[l].slot == Slot::Running {
            self.lanes[l].slot = Slot::Finished(s);
        }
    }

    /// The commands not on the wire end in an error: those of `unit`, or all.
    fn fail_waiting(&mut self, unit: Option<u8>) {
        for l in 0..LANES {
            let lane = &self.lanes[l];
            if lane.slot == Slot::Running && lane.run.is_none() && unit.is_none_or(|u| u == lane.unit) {
                self.finish_io(l, IoStatus::Io);
            }
        }
    }

    fn begin_io(&mut self, l: usize) {
        // From its first command: a FUA write is written again, not only synchronized.
        let Some(io) = self.lanes[l].io.as_mut() else { return self.finish_io(l, IoStatus::Io) };
        io.syncing = false;
        let io = *io;
        match io.kind {
            IoKind::Read => self.begin(l, Step::Io, Cdb::read(io.lba, io.blocks), Data::In { off: DATA_OFF, len: io.bytes }),
            IoKind::Write { .. } => self.begin(l, Step::Io, Cdb::write(io.lba, io.blocks), Data::Out { off: DATA_OFF, len: io.bytes }),
            IoKind::Flush => self.begin(l, Step::Io, Cdb::synchronize_cache_10(), Data::None),
        }
    }

    fn begin_probe(&mut self) {
        self.state = State::Probing;
        if self.attached() && self.nluns == 0 {
            return self.begin(0, Step::Luns, Cdb::report_luns(LUNS_LEN as u8), Data::In { off: LUNS_OFF, len: LUNS_LEN as u32 });
        }
        self.begin(0, Step::Inquiry, Cdb::inquiry(INQUIRY_LEN as u8), Data::In { off: SMALL_OFF, len: INQUIRY_LEN as u32 });
    }

    fn begin(&mut self, l: usize, step: Step, cdb: Cdb, data: Data) {
        self.next_tag = self.next_tag.wrapping_add(1);
        let attached = self.attached();
        self.lanes[l].sense = None;
        if self.state != State::Ready {
            self.lanes[l].lun = self.lun;
        }
        self.lanes[l].run = Some(Run {
            step,
            cdb,
            data,
            tag: self.next_tag,
            phase: if attached { Phase::Attached } else { Phase::Cbw },
            deadline_us: self.clock.now_us() + if cdb == Cdb::synchronize_cache_10() { FLUSH_US } else { TIMEOUT_US },
            actual: 0,
            stalled: false,
            csw_retried: false,
            waits: 0,
            answer: None,
        });
        if attached { self.submit_attached(l) } else { self.submit_phase(l) }
    }

    /// Transport failed as `f`: Reset Recovery, once per block command and once per identification. Already recovering, or a second time: the disk fails.
    fn transport_error(&mut self, l: usize, f: Fail) {
        if self.attached() && self.bot.is_some() {
            return self.leave_attached(f);
        }
        // `run` is `None` when a CSW was the trouble (`csw` took it).
        let recoverable = !self.attached()
            && self.lanes[l].run.is_none_or(|r| !matches!(r.step, Step::Recover | Step::Setting))
            && match self.state {
                State::Ready => self.lanes[l].io.is_some_and(|io| !io.recovered),
                State::Probing => !self.probe_recovered,
                _ => false,
            };
        if !recoverable || cfg!(feature = "canary-msc-no-recovery") {
            return self.fail(f);
        }
        self.lanes[l].run = None;
        if self.state == State::Probing {
            self.probe_recovered = true;
        } else if let Some(io) = self.lanes[l].io {
            self.lanes[l].io = Some(Io { recovered: true, retried: false, ..io });
        }
        // The bulk pipes are reopened in the next session (`open`).
        self.reopen = Some(f);
    }

    /// The bulk pipes are new: the recovery's control requests.
    fn begin_reset(&mut self) {
        self.lanes[0].run = Some(self.control_run(Step::Recover, Phase::Reset));
        self.submit_phase(0);
    }

    /// Requests on the control pipe, from `phase` on. There is no command block.
    fn control_run(&mut self, step: Step, phase: Phase) -> Run {
        self.next_tag = self.next_tag.wrapping_add(1);
        Run {
            step,
            cdb: Cdb::test_unit_ready(),
            data: Data::None,
            tag: self.next_tag,
            phase,
            deadline_us: self.clock.now_us() + TIMEOUT_US,
            actual: 0,
            stalled: false,
            csw_retried: false,
            waits: 0,
            answer: None,
        }
    }

    /// `code`: a [`Phase::code`] or a [`uas::Part`].
    fn wire_tag(run: &Run, code: u32) -> u32 {
        run.tag << 4 | code
    }

    fn submit_phase(&mut self, l: usize) {
        let (Some(run), Some(buf), lun) = (self.lanes[l].run, self.lanes[l].buf.as_ref(), self.lanes[l].lun) else { return };
        let Some(p) = self.pipes.as_mut() else { return };
        let tag = Self::wire_tag(&run, run.phase.code());
        let (pipe, t) = match run.phase {
            Phase::Cbw => {
                let cbw = run.cdb.cbw(lun, run.tag, run.data.len(), matches!(run.data, Data::In { .. })).encode();
                buf.write_bytes(CBW_OFF, &cbw);
                self.mem.to_device(buf.cpu().wrapping_add(CBW_OFF), CBW_TOTAL_LEN);
                (&mut p.bout, xfer(tag, Dir::Out, buf.bus_at(CBW_OFF), CBW_TOTAL_LEN as u32))
            }
            Phase::Data => match run.data {
                Data::In { off, len } => (&mut p.bin, xfer(tag, Dir::In, buf.bus_at(off), len)),
                Data::Out { off, len } => {
                    self.mem.to_device(buf.cpu().wrapping_add(off), len as usize);
                    (&mut p.bout, xfer(tag, Dir::Out, buf.bus_at(off), len))
                }
                Data::None => return,
            },
            Phase::Csw => (&mut p.bin, xfer(tag, Dir::In, buf.bus_at(CSW_OFF), CSW_TOTAL_LEN as u32)),
            Phase::ClearData | Phase::ClearCsw | Phase::ResetIn | Phase::ResetOut => {
                let ep = match (run.phase, run.data) {
                    (Phase::ClearData, Data::Out { .. }) | (Phase::ResetOut, _) => p.ep_out,
                    _ => p.ep_in,
                };
                let mut t = xfer(tag, Dir::Out, 0, 0);
                t.setup = Setup::clear_halt(ep).to_bytes();
                (&mut p.ctl, t)
            }
            Phase::MaxLun => {
                let iface = self.claim.map_or(0, |c| c.iface());
                let mut t = xfer(tag, Dir::In, buf.bus_at(SMALL_OFF), 1);
                t.setup = Setup {
                    request_type: RT_DIR_IN | RT_TYPE_CLASS | RT_RECIP_INTERFACE,
                    request: REQ_GET_MAX_LUN,
                    value: 0,
                    index: iface as u16,
                    length: 1,
                }
                .to_bytes();
                (&mut p.ctl, t)
            }
            Phase::Setting => {
                let iface = self.claim.map_or(0, |c| c.iface());
                let mut t = xfer(tag, Dir::Out, 0, 0);
                t.setup = Setup { request_type: RT_RECIP_INTERFACE, request: REQ_SET_INTERFACE, value: self.setting as u16, index: iface as u16, length: 0 }.to_bytes();
                (&mut p.ctl, t)
            }
            Phase::Attached => return,
            Phase::Reset => {
                let iface = self.claim.map_or(0, |c| c.iface());
                let mut t = xfer(tag, Dir::Out, 0, 0);
                t.setup = Setup {
                    request_type: RT_TYPE_CLASS | RT_RECIP_INTERFACE,
                    request: REQ_BULK_ONLY_RESET,
                    value: 0,
                    index: iface as u16,
                    length: 0,
                }
                .to_bytes();
                (&mut p.ctl, t)
            }
        };
        self.submitted = true;
        if !matches!(pipe.sq.push(t), Push::Pushed) {
            // One transfer per pipe is outstanding, so a full ring is broken.
            self.fail(Fail::Transport);
        }
    }

    /// A REQUEST SENSE may be answered with less than asked for (SPC-4): the rest of the area is padding or an older reply.
    fn sense(&mut self, l: usize, actual: u32, out: Outcome) -> Option<Sense> {
        if self.attached() {
            return self.lanes[l].sense.take();
        }
        if out == Outcome::CheckCondition {
            return None;
        }
        let mut d = [0u8; SMALL_LEN];
        self.small(l, &mut d);
        parse_sense(&d[..(actual as usize).min(SENSE_LEN)])
    }

    /// The first `SMALL_LEN` bytes of the small area, as the device left them.
    fn small(&self, l: usize, out: &mut [u8; SMALL_LEN]) {
        if let Some(buf) = self.lanes[l].buf.as_ref() {
            self.mem.from_device(buf.cpu().wrapping_add(SMALL_OFF), SMALL_LEN);
            buf.read_bytes(SMALL_OFF, out);
        }
    }

    fn fail(&mut self, f: Fail) {
        self.lanes.iter_mut().for_each(|l| l.run = None);
        self.reopen = None;
        self.cancel = 0;
        if self.last_call_us == u64::MAX && !matches!(self.state, State::Failed(_)) && (matches!(f, Fail::Transport | Fail::Timeout) || (f == Fail::NotReady && cfg!(feature = "canary-charge-not-ready"))) {
            self.owed.note(self.claim);
        }
        self.state = State::Failed(f);
        self.fail_waiting(None);
    }

    fn cleanup(&mut self) {
        if let Some(mut p) = self.pipes.take() {
            let uas = p.uas.as_mut().map(|u| [&mut u.command, &mut u.status]);
            for e in [&mut p.ctl, &mut p.bin, &mut p.bout].into_iter().chain(uas.into_iter().flatten()) {
                while e.cq.pop().is_some() {}
            }
        }
        self.free_buffers();
        // A command in the device when it left is reported failed.
        self.lanes.iter_mut().for_each(|l| l.run = None);
        self.fail_waiting(None);
        self.reopen = None;
        self.cancel = 0;
        for u in self.units.iter_mut() {
            *u = Unit { medium_gen: u.medium_gen, ..Unit::NONE };
        }
        (self.nluns, self.rewalk) = (0, false);
        self.ident = None;
        self.claim = None;
        self.gone = false;
        self.state = State::Idle;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Good,
    /// The answer is good, the data short or stalled.
    Short,
    CheckCondition,
}

/// Open endpoint `ep` (0: control) and take the driver's ends of its rings.
fn open_one<'q>(dev: &mut dyn UsbDevice, rings: &'q [PipeRings], ep: u8) -> Result<PipeEnd<'q>, Fail> {
    open_as(dev, rings, ep as u32)
}

/// [`open_one`] with the whole argument of [`UsbDevice::pipe_open`].
fn open_as<'q>(dev: &mut dyn UsbDevice, rings: &'q [PipeRings], ep: u32) -> Result<PipeEnd<'q>, Fail> {
    let p = dev.pipe_open(ep);
    if p.code != OK {
        return Err(Fail::Pipe);
    }
    let id = p.value as u8;
    match rings.get(id as usize).and_then(|r| PipeEnd::take(r, id)) {
        Some(e) => Ok(e),
        None => {
            let _ = dev.pipe_close(id as u32);
            Err(Fail::Pipe)
        }
    }
}

/// Close a pipe and give its ends back: a completion the close posts must not pin the ring.
fn give_back(dev: &mut dyn UsbDevice, mut e: PipeEnd<'_>) {
    let _ = dev.pipe_close(e.id as u32);
    while e.cq.pop().is_some() {}
}

/// The bulk endpoints of the interface's own setting, in and out, when that is Bulk-Only.
fn bulk_only(dev: &mut dyn UsbDevice) -> Option<(u8, u8)> {
    if dev.info(1).value as u8 != INTERFACE_PROTOCOL_BBB {
        return None;
    }
    let (mut ep_in, mut ep_out) = (None, None);
    let n = dev.info(4);
    for i in 0..if n.code == OK { n.value as u32 } else { 0 } {
        let e = dev.endpoint(i);
        let (addr, attrs) = (e.value as u8, (e.value >> 8) as u8);
        if e.code == OK && attrs & 3 == 2 {
            let slot = if addr & 0x80 != 0 { &mut ep_in } else { &mut ep_out };
            slot.get_or_insert(addr);
        }
    }
    ep_in.zip(ep_out)
}

fn xfer(tag: u32, dir: Dir, buf: u64, len: u32) -> Transfer {
    Transfer { tag, dir, setup: [0; 8], buf, len }
}

impl<M: Memory, C: Clock> UsbClass for Msc<'_, M, C> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        match triple as u8 {
            INTERFACE_PROTOCOL_BBB => {}
            // With no Bulk-Only setting to fall back to, and the streams it needs are USB 3's.
            INTERFACE_PROTOCOL_UAS if self.attached_allowed && Speed::from_psiv(speed_port >> 8).is_some_and(|s| s.is_super()) => {}
            INTERFACE_PROTOCOL_UAS => {
                self.uas_declined += 1;
                return Out::new(UNSUPPORTED, 0);
            }
            _ => return Out::new(UNSUPPORTED, 0),
        }
        if self.state != State::Idle || self.gone || self.reserved {
            self.busy_declined += 1;
            return Out::new(BUSY, 0);
        }
        let c = Claim(claim);
        if c.is_device_scope() {
            return Out::new(BAD_ARGUMENT, 0);
        }
        let Some(mask) = self.mem.aim(c.controller()) else { return Out::new(UNSUPPORTED, 0) };
        self.mask = mask;
        self.claim = Some(c);
        self.vid_pid = vid_pid;
        self.state = State::Claimed;
        Out::new(OK, 0)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        if self.claim == Some(Claim(claim)) {
            // The core killed the pipes: queued work completes as disconnected, and `service` drops the ring ends.
            self.gone = true;
            // What is plugged in next is another medium, whatever it calls itself.
            self.units.iter_mut().for_each(|u| u.medium_gen = u.medium_gen.wrapping_add(1));
            self.lanes.iter_mut().for_each(|l| l.run = None);
            self.state = State::Failed(Fail::Gone);
        }
        Out::new(OK, 0)
    }
}
