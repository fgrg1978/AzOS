// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The AHCI 1.3.1 driver runs on the host over a register-level HBA and ATA disk.
//!
//! The model follows the specifications, not the driver, and records as
//! `violations` what an HBA or a disk refuses: a port register with `GHC.AE`
//! clear, a command with the engine stopped or the FIS receiver off, a slot reissued
//! while in flight, a misaligned list or table, a reset while the firmware
//! owns the HBA, a link on a port that was never spun up, a queued command
//! without its `PxSACT` bit or with a tag that is not its slot, NCQ on an HBA
//! or disk without it or past the disk's depth, a non-queued command while
//! others are in the device, and anything but READ LOG EXT of the NCQ error
//! log after an NCQ error.
//!
//! A queued command leaves `PxCI` when sent and ends when its `PxSACT` bit
//! clears (Set Device Bits, `PxIS.SDBS`); the model writes no `PRDBC` for it.
//! With `lifo` the newest queued command finishes first. An NCQ error halts the port, leaves
//! every queued `PxSACT` bit set, and only READ LOG EXT of log 10h ends it.
//!
//! A successful FLUSH CACHE or FLUSH CACHE EXT copies the disk to `durable`.
//! FUA writes update their sectors there immediately. Without FUA support, the
//! model aborts WRITE DMA FUA EXT and records a violation for queued FUA. DATA
//! SET MANAGEMENT (06h, Features bit 0) zeroes the sectors its 8-byte ranges
//! name (a deallocated read is the disk's choice) and logs them; no TRIM in
//! IDENTIFY aborts it.
//!
//! SANITIZE DEVICE (B4h) is taken with the key of its feature in the LBA and
//! the failure bit in Count; it ends at once and runs until a test ends it.
//! Its status comes back in the D2H register FIS at 40h of the received FIS
//! area, which the model writes for this command alone.
//!
//! While the interrupt is off, each read of `PxCI` or `PxSACT` advances the
//! current command by one tick. Once `GHC.IE` and `PxIE`
//! are set, only sleeping (`h_block` to `step`, through the wait seam)
//! advances it; the model then raises its line and `Ahci::irq` wakes the
//! sleeper. Polling in interrupt mode never sees a command complete.
//!
//! Each test names the one-line change to the driver that must turn it red.

use super::ahci::*;
use azos_drv_api::block::{BlockError, EraseStep};
use azos_dma::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind, IdentityDomain};
use super::queue::{Claim, Failure, HwCmd, HwDone, HwOp, HwQueue, HwStatus, ReqQueue, HW_TAGS_MAX};
use azos_devif::block::FLAG_FUA;
use azos_drv_api::recovery::{Action, Class, Latch};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// AHCI 1.3.1 register offsets (the model's own copy).
const R_CAP: usize = 0x00;
const R_GHC: usize = 0x04;
const R_IS: usize = 0x08;
const R_PI: usize = 0x0C;
const R_CAP2: usize = 0x24;
const R_BOHC: usize = 0x28;
const P_BASE: usize = 0x100;
const P_STRIDE: usize = 0x80;
const P_CLB: usize = 0x00;
const P_CLBU: usize = 0x04;
const P_FB: usize = 0x08;
const P_FBU: usize = 0x0C;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SCTL: usize = 0x2C;
const P_SERR: usize = 0x30;
const P_SACT: usize = 0x34;
const P_CI: usize = 0x38;

/// `CAP.NCS`: 32 command slots.
const CAP_NCS_32: u32 = 31 << 8;
const CAP_SNCQ: u32 = 1 << 30;
const CAP_SSS: u32 = 1 << 27;
const CAP_SALP: u32 = 1 << 26;
const CAP_S64A: u32 = 1 << 31;
const GHC_HR: u32 = 1;
const GHC_IE: u32 = 2;
const GHC_AE: u32 = 1 << 31;
const CMD_ST: u32 = 1;
const CMD_SUD: u32 = 2;
const CMD_FRE: u32 = 1 << 4;
const CMD_ALPE: u32 = 1 << 26;
const CMD_ASP: u32 = 1 << 27;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;
const IS_DHRS: u32 = 1;
const IS_PSS: u32 = 1 << 1;
const IS_SDBS: u32 = 1 << 3;
const IS_IFS: u32 = 1 << 27;
const IS_TFES: u32 = 1 << 30;
const SERR_DIAG_X: u32 = 1 << 26;
const TFD_OK: u32 = 0x50;

const SECTOR: usize = 512;
const PAGE: usize = 4096;

/// The DMA domain of a controller coherent with the CPU's caches.
static COHERENT: IdentityDomain = IdentityDomain::new(true);

/// Added to the physical address to form the bus address, 4 GiB above it.
const SHIFT: u64 = 1 << 32;

/// A translating DMA domain: bus = physical + `SHIFT`. `honest`: `cpu_limit`
/// knows the slide; otherwise only a bus-side check refuses a high address.
struct Shifted {
    honest: bool,
    live: Mutex<Vec<(u64, usize)>>,
    maps: AtomicUsize,
    mapped_pages: AtomicUsize,
    enables: AtomicUsize,
    maps_at_enable: AtomicUsize,
    violations: Mutex<Vec<String>>,
}

impl Shifted {
    fn new(honest: bool) -> &'static Shifted {
        Box::leak(Box::new(Shifted {
            honest,
            live: Mutex::new(Vec::new()),
            maps: AtomicUsize::new(0),
            mapped_pages: AtomicUsize::new(0),
            enables: AtomicUsize::new(0),
            maps_at_enable: AtomicUsize::new(0),
            violations: Mutex::new(Vec::new()),
        }))
    }
    fn mapped(&self, bus: u64, len: usize) -> bool {
        self.live.lock().unwrap().iter().any(|&(b, l)| b <= bus && bus.saturating_add(len as u64) <= b + l as u64)
    }
    fn live(&self) -> usize {
        self.live.lock().unwrap().len()
    }
    fn maps(&self) -> usize {
        self.maps.load(Ordering::Relaxed)
    }
    fn enables(&self) -> usize {
        self.enables.load(Ordering::Relaxed)
    }
    fn violations(&self) -> Vec<String> {
        self.violations.lock().unwrap().clone()
    }
}

impl DmaDomain for Shifted {
    fn map(&self, pa: u64, len: usize, _dir: Direction) -> Result<DmaAddr, DmaError> {
        self.maps.fetch_add(1, Ordering::Relaxed);
        self.mapped_pages.fetch_add(len.div_ceil(PAGE), Ordering::Relaxed);
        self.live.lock().unwrap().push((pa + SHIFT, len));
        Ok(DmaAddr(pa + SHIFT))
    }
    fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
        let freed = azos_mm::pmm::freed_pages();
        let pa = self.phys_of(bus.0) as usize;
        if (0..len.div_ceil(PAGE)).any(|i| freed.contains(&(pa + i * PAGE))) {
            self.violations.lock().unwrap().push(format!("{:#x}+{len:#x} unmapped after its pages were freed", bus.0));
        }
        let mut live = self.live.lock().unwrap();
        let i = live.iter().position(|&e| e == (bus.0, len)).ok_or(DmaError::NotMapped)?;
        live.swap_remove(i);
        Ok(())
    }
    fn settle(&self) -> Result<(), DmaError> {
        Ok(())
    }
    fn coherent(&self) -> bool {
        true
    }
    fn kind(&self) -> DomainKind {
        DomainKind::Iommu("shifted")
    }
    fn enable(&self) -> Result<(), DmaError> {
        if self.enables.fetch_add(1, Ordering::Relaxed) == 0 {
            self.maps_at_enable.store(self.maps(), Ordering::Relaxed);
        }
        Ok(())
    }
    fn allow_msi(&self, _doorbell: u64) -> Result<(), DmaError> {
        Ok(())
    }
    fn cpu_limit(&self, bus_limit: u64) -> u64 {
        if self.honest { bus_limit.saturating_sub(SHIFT) } else { bus_limit }
    }
    fn phys_of(&self, bus: u64) -> u64 {
        bus.wrapping_sub(SHIFT)
    }
}

/// Successful waits finish in a few polls; the ones that must expire do so in tens of milliseconds.
/// An ABAR that holds all 32 port blocks.
const ABAR_LEN: u64 = 0x1100;

const BUDGETS: Budgets = Budgets {
    handoff_us: 200_000,
    reset_us: 200_000,
    stop_us: 100_000,
    link_us: 200_000,
    absent_us: 5_000,
    ready_us: 200_000,
    identify_us: 200_000,
    link_sleeps: false,
    io_us: 40_000,
    flush_us: 40_000,
    latch: Latch::ResetsWithin { resets: 1, window_s: 0 },
};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    /// The next data command ends with a task file error (UNC) and the port stops.
    TaskFile,
    /// The next command never completes.
    Hang,
    /// The next data command completes having moved 512 bytes too few.
    ShortCount,
}

/// The disk's last sanitize.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sane {
    Never,
    /// Parts of 65536.
    Running(u16),
    Done,
    Failed,
}

/// One command the HBA was told to run, as the model decoded it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Logged {
    cmd: u8,
    /// The command slot it was issued in.
    slot: usize,
    lba: u64,
    /// Sectors: the Count field, or the Features field of a queued command.
    count: u32,
    /// The PRDT: (bus address, byte count) per entry.
    prds: Vec<(u64, usize)>,
    write: bool,
    /// READ/WRITE FPDMA QUEUED.
    queued: bool,
    /// The FIS's Features byte (7:0) and Device register.
    features: u8,
    device: u8,
    /// PRIO of a queued command.
    prio: u8,
    /// The slot's header and its command table, in the driver's memory.
    hdr: u64,
    ctba: u64,
}

struct Pending {
    log: Logged,
    countdown: u32,
    /// Issue order, for which queued command the disk finishes next.
    seq: u64,
}

fn is_fpdma(cmd: u8) -> bool {
    cmd == 0x60 || cmd == 0x61
}

struct PortM {
    present: bool,
    atapi: bool,
    /// Polls of `PxSSTS` that read "device detected, no link" after spin-up.
    link_polls: u32,
    /// Polls of `PxTFD` that read BSY after reset or spin-up.
    busy_polls: u32,
    spun: bool,
    link_left: u32,
    busy_left: u32,
    clb: u32,
    clbu: u32,
    fb: u32,
    fbu: u32,
    is: u32,
    ie: u32,
    cmd: u32,
    tfd: u32,
    serr: u32,
    /// `PxSCTL`: `DET` (3:0) 1 holds the link in COMRESET.
    sctl: u32,
    ci: u32,
    sact: u32,
    running: bool,
    /// A fatal error stopped the engine: commands are ignored until `ST` is cleared.
    halted: bool,
    /// Commands stay the device's until they end or the device is reset (COMRESET, or an HBA reset that sends one).
    /// Stopping the engine clears `PxCI` and `PxSACT`, not the disk's queue.
    pending: Vec<Pending>,
    /// The failed NCQ tag, until READ LOG EXT of log 10h. A port restart does not end it.
    ncq_error: Option<u8>,
}

impl PortM {
    /// The signature and the task file arrive only while the FIS receiver runs and has an area.
    fn fis_ready(&self) -> bool {
        self.cmd & CMD_FRE != 0 && (self.fb | self.fbu) != 0
    }

    fn new(present: bool) -> Self {
        PortM {
            present,
            atapi: false,
            link_polls: 2,
            busy_polls: 3,
            spun: false,
            link_left: 0,
            busy_left: 0,
            clb: 0,
            clbu: 0,
            fb: 0,
            fbu: 0,
            is: 0,
            ie: 0,
            cmd: 0,
            tfd: TFD_OK,
            serr: 0,
            sctl: 0,
            ci: 0,
            sact: 0,
            running: false,
            halted: false,
            pending: Vec::new(),
            ncq_error: None,
        }
    }
}

struct Inner {
    cap: u32,
    cap2: u32,
    ghc: u32,
    his: u32,
    bohc: u32,
    /// Polls of `BOHC` before the firmware lets go after the OS asks.
    handoff_polls: u32,
    handoff_left: u32,
    /// Polls of `GHC` that still read HR after a reset.
    reset_polls: u32,
    reset_left: u32,
    ports: Vec<PortM>,
    disk: Vec<u8>,
    flush_ext: bool,
    /// FLUSH CACHE EXT is advertised and then aborted.
    flush_aborts: bool,
    logical_4k: bool,
    /// IDENTIFY says a queued command may carry a priority.
    priority: bool,
    /// IDENTIFY says the disk takes a link sleep the HBA starts.
    link_sleep: bool,
    lba48: bool,
    /// The disk's NCQ queue depth (IDENTIFY words 75-76); 0: no NCQ.
    depth: u8,
    /// The disk finishes the newest queued command first.
    lifo: bool,
    /// IDENTIFY word 84 bit 6: Force Unit Access.
    fua: bool,
    /// What a power cut leaves of `disk`.
    durable: Vec<u8>,
    /// IDENTIFY word 169 bit 0: TRIM; `trim_aborts`: advertised and aborted.
    trim: bool,
    trim_aborts: bool,
    /// IDENTIFY word 59, and how the sanitize it promises goes.
    word59: u16,
    sanitize: Sane,
    /// SANITIZE DEVICE is advertised, and refused.
    frozen: bool,
    /// Reads of `PxCI`/`PxSACT` a command takes while the HBA's interrupt is off.
    latency: u32,
    fault: Fault,
    /// Sectors whose data command always ends with a task file error (UNC).
    bad: Vec<u64>,
    /// LBAs whose first read ends with an interface CRC error.
    crc: Vec<u64>,
    /// `GHC.HR` sends the disks a COMRESET (the AHCI spec leaves it to the HBA).
    hr_comresets: bool,
    /// A task file error clears the command's `PxCI` bit too (an HBA that does).
    ci_clears_on_tfes: bool,
    /// `PxCMD.CR` and `FR` never drop once set.
    stop_stuck: bool,
    /// Only this port's engine and receiver never stop.
    stuck_port: Option<usize>,
    /// `GHC.HR` never clears from this reset on (the first one is bring-up's).
    hr_stuck_after: Option<u32>,
    /// IDENTIFY word 83 bit 12: FLUSH CACHE (E7h); word 85 bit 5: write cache on.
    flush_e7: bool,
    write_cache: bool,
    /// COMRESETs the disks saw.
    comresets: u32,
    /// Error register of the last failed queued command, for the NCQ error log.
    ncq_errreg: u8,
    /// Called as the HBA starts a command (cache-maintenance tests).
    on_issue: Option<fn()>,
    log: Vec<Logged>,
    resets: u32,
    flushes: u32,
    issued: u64,
    /// Most commands in the device at once.
    max_in_flight: usize,
    /// READ LOG EXT of the NCQ error log, answered.
    log_reads: u32,
    fua_writes: u32,
    /// The ranges TRIM deallocated: (first sector, sectors).
    trimmed: Vec<(u64, u32)>,
    /// `ST` 1 -> 0 transitions per port.
    stops: Vec<u32>,
    violations: Vec<String>,
    /// Every HBA memory access goes through this domain when set.
    domain: Option<&'static Shifted>,
    sink: Vec<u64>,
}

/// Runs before a register read, outside the lock, so a test can act at that exact point.
/// A read the hook itself makes does not run it again.
type ReadHook = Box<dyn FnMut(usize) + Send>;

#[derive(Clone)]
struct Mock(Arc<Mutex<Inner>>, Arc<Mutex<Option<ReadHook>>>);

fn virt(pa: u64) -> usize {
    azos_mm::addr::phys_to_virt(pa as usize)
}

impl Inner {
    /// Memory behind `bus`. If the domain is off or `bus` is unmapped, the access is a violation
    /// and lands in the sink, as a translating IOMMU would block it.
    fn dev(&mut self, bus: u64, len: usize) -> usize {
        let Some(d) = self.domain else { return virt(bus) };
        if d.enables() == 0 {
            self.violation(format!("DMA at {bus:#x} before the domain was enabled"));
        } else if d.mapped(bus, len) {
            return virt(d.phys_of(bus));
        } else {
            self.violation(format!("DMA at {bus:#x}+{len:#x}, outside the domain's mappings"));
        }
        if self.sink.len() * 8 < len {
            self.sink.resize(len.div_ceil(8), 0);
        }
        self.sink.as_mut_ptr() as usize
    }

    fn rd_dword(&mut self, bus: u64) -> u32 {
        let at = self.dev(bus, 4);
        // SAFETY: a dword of a page the driver gave the HBA, or of the sink.
        unsafe { std::ptr::read_volatile(at as *const u32) }
    }

    fn violation(&mut self, what: impl Into<String>) {
        self.violations.push(what.into());
    }

    fn irq_mode(&self) -> bool {
        self.ghc & GHC_IE != 0 && self.ports.iter().any(|p| p.ie != 0)
    }

    /// Does the interrupt line read asserted?
    fn line(&self) -> bool {
        self.ghc & GHC_IE != 0
            && self.ports.iter().enumerate().any(|(n, p)| p.is & p.ie != 0 && self.his >> n & 1 != 0)
    }

    fn port_index(off: usize) -> Option<(usize, usize)> {
        (off >= P_BASE).then(|| ((off - P_BASE) / P_STRIDE, (off - P_BASE) % P_STRIDE))
    }

    fn reset(&mut self) {
        self.resets += 1;
        if self.bohc & 1 != 0 && self.bohc & 2 == 0 {
            self.violation("HBA reset while the firmware owns it (BOHC.BOS set, OOS clear)");
        }
        self.ghc = 0;
        self.his = 0;
        self.reset_left = if self.hr_stuck_after.is_some_and(|n| self.resets > n) { u32::MAX } else { self.reset_polls };
        let sss = self.cap & CAP_SSS != 0;
        let comreset = self.hr_comresets;
        for p in self.ports.iter_mut() {
            let (present, atapi, link_polls, busy_polls) = (p.present, p.atapi, p.link_polls, p.busy_polls);
            // The HBA drops the commands it held; the disk drops its own only if this reset reached it.
            let (kept, ncq_error) = if comreset { (Vec::new(), None) } else { (std::mem::take(&mut p.pending), p.ncq_error) };
            *p = PortM::new(present);
            p.pending = kept;
            p.ncq_error = ncq_error;
            p.atapi = atapi;
            p.link_polls = link_polls;
            p.busy_polls = busy_polls;
            // Without staggered spin-up the device is up at reset.
            p.spun = !sss;
            p.link_left = link_polls;
            p.busy_left = busy_polls;
        }
    }

    fn rd(&mut self, off: usize) -> u32 {
        match off {
            R_CAP => return self.cap,
            R_GHC => {
                if self.reset_left > 0 {
                    self.reset_left -= 1;
                    return self.ghc | GHC_HR;
                }
                return self.ghc;
            }
            R_IS => return self.his,
            R_PI => return (0..self.ports.len()).fold(0, |m, n| m | 1 << n),
            R_CAP2 => return self.cap2,
            R_BOHC => {
                if self.bohc & 2 != 0 && self.bohc & 1 != 0 {
                    if self.handoff_left == 0 {
                        self.bohc &= !1;
                    } else {
                        self.handoff_left -= 1;
                    }
                }
                return self.bohc;
            }
            _ => {}
        }
        let Some((n, o)) = Self::port_index(off) else { return 0 };
        if n >= self.ports.len() {
            return 0;
        }
        if self.ghc & GHC_AE == 0 {
            self.violation(format!("port {n} register {o:#x} read with GHC.AE clear"));
        }
        let irq = self.irq_mode();
        let idle = self.tracked(n) == 0;
        let p = &mut self.ports[n];
        match o {
            P_CLB => p.clb,
            P_CLBU => p.clbu,
            P_FB => p.fb,
            P_FBU => p.fbu,
            // PCS shows DIAG.X.
            P_IS => p.is | if p.serr & SERR_DIAG_X != 0 { 1 << 6 } else { 0 },
            P_IE => p.ie,
            P_CMD => p.cmd,
            P_SERR => p.serr,
            P_SCTL => p.sctl,
            P_SSTS => {
                if !p.present || !p.spun {
                    0
                } else if p.sctl & 0xF == 1 || p.link_left > 0 {
                    p.link_left = p.link_left.saturating_sub(1);
                    1
                } else if idle && p.cmd & CMD_ALPE != 0 {
                    // Partial.
                    0x203
                } else {
                    0x103
                }
            }
            P_TFD => {
                if p.present && !p.fis_ready() {
                    // Reset value: BSY, DRQ and ERR, until the first FIS lands.
                    0x7F
                } else if p.present && p.busy_left > 0 && p.spun && p.link_left == 0 {
                    p.busy_left -= 1;
                    0x80
                } else {
                    p.tfd
                }
            }
            P_SIG => {
                if !p.present || !p.fis_ready() || p.busy_left > 0 {
                    0xFFFF_FFFF
                } else if p.atapi {
                    0xEB14_0101
                } else {
                    0x101
                }
            }
            P_CI | P_SACT => {
                if !irq {
                    self.tick(n);
                }
                let p = &self.ports[n];
                if o == P_CI { p.ci } else { p.sact }
            }
            _ => 0,
        }
    }

    fn wr(&mut self, off: usize, v: u32) {
        match off {
            R_GHC => {
                if v & GHC_HR != 0 {
                    self.reset();
                    return;
                }
                self.ghc = v;
                return;
            }
            R_IS => {
                self.his &= !v;
                return;
            }
            R_BOHC => {
                // OS ownership request: the firmware answers after some polls.
                if v & 2 != 0 && self.bohc & 2 == 0 {
                    self.bohc |= 2;
                    self.handoff_left = self.handoff_polls;
                }
                return;
            }
            _ => {}
        }
        let Some((n, o)) = Self::port_index(off) else { return };
        if n >= self.ports.len() {
            return;
        }
        if self.ghc & GHC_AE == 0 {
            self.violation(format!("port {n} register {o:#x} written with GHC.AE clear"));
        }
        match o {
            P_CLB => self.ports[n].clb = v,
            P_CLBU => self.ports[n].clbu = v,
            P_FB => self.ports[n].fb = v,
            P_FBU => self.ports[n].fbu = v,
            P_IS => self.ports[n].is &= !v,
            P_IE => self.ports[n].ie = v,
            P_SERR => self.ports[n].serr &= !v,
            P_SCTL => self.write_sctl(n, v),
            P_CMD => self.write_cmd(n, v),
            P_SACT => {
                if self.cap & CAP_SNCQ == 0 {
                    self.violation(format!("port {n}: PxSACT written on an HBA without NCQ"));
                }
                if !self.ports[n].running {
                    self.violation(format!("port {n}: PxSACT written with the engine stopped"));
                }
                self.ports[n].sact |= v;
            }
            P_CI => {
                let new = v & !self.ports[n].ci;
                self.ports[n].ci |= v;
                for k in 0..32 {
                    if new >> k & 1 != 0 {
                        self.issue(n, k);
                    }
                }
            }
            _ => {}
        }
    }

    fn write_cmd(&mut self, n: usize, v: u32) {
        let p = &mut self.ports[n];
        if v & CMD_SUD != 0 {
            if !p.spun {
                p.spun = true;
                p.link_left = p.link_polls;
            }
        }
        let was_running = p.running;
        let st = v & CMD_ST != 0;
        if st && !was_running {
            p.running = true;
        } else if !st && was_running {
            // The disk's NCQ error state outlives the engine stop.
            p.running = false;
            p.halted = false;
            p.ci = 0;
            p.sact = 0;
            p.tfd = TFD_OK;
            self.stops[n] += 1;
        }
        let stuck = self.stop_stuck || self.stuck_port == Some(n);
        let p = &mut self.ports[n];
        let fre = v & CMD_FRE != 0;
        let fre_on = fre && p.cmd & CMD_FRE == 0;
        let cr = p.running || (stuck && p.cmd & CMD_CR != 0);
        let fr = fre || (stuck && p.cmd & CMD_FR != 0);
        p.cmd = (v & !(CMD_CR | CMD_FR)) | if cr { CMD_CR } else { 0 } | if fr { CMD_FR } else { 0 };
        if fre_on {
            // The receiver may post a FIS into its area from now on.
            let fb = p.fb as u64 | (p.fbu as u64) << 32;
            self.dev(fb, 256);
        }
    }

    /// `DET` 1 is a COMRESET and resets the disk's queue and NCQ error state.
    /// Back at 0 the link renegotiates and the disk sends its signature (`PxSERR.DIAG.X`).
    fn write_sctl(&mut self, n: usize, v: u32) {
        let running = self.ports[n].running || self.ports[n].cmd & CMD_CR != 0;
        let (was, now) = (self.ports[n].sctl & 0xF, v & 0xF);
        if now == 1 && was != 1 {
            if running {
                self.violation(format!("port {n}: COMRESET with the command engine running"));
            }
            self.comresets += 1;
            let p = &mut self.ports[n];
            p.pending.clear();
            p.ncq_error = None;
        }
        let p = &mut self.ports[n];
        if was == 1 && now != 1 && p.present {
            p.link_left = p.link_polls;
            p.busy_left = p.busy_polls;
            p.spun = true;
            p.serr |= SERR_DIAG_X;
        }
        p.sctl = v;
    }

    /// The bits of `PxCI`/`PxSACT` the HBA still tracks.
    fn tracked(&self, n: usize) -> u32 {
        self.ports[n].ci | self.ports[n].sact
    }

    /// A fatal port error the model did not cause by a command: the engine halts, the disk goes on.
    fn raise(&mut self, n: usize, bits: u32) {
        let p = &mut self.ports[n];
        p.is |= bits;
        p.halted = true;
        self.his |= 1 << n;
    }

    /// `PxCI` bit `k` was written: decode that slot from the driver's memory.
    fn issue(&mut self, n: usize, k: usize) {
        let (clb, fb, running, fre, halted) = {
            let p = &self.ports[n];
            (p.clb as u64 | (p.clbu as u64) << 32, p.fb as u64 | (p.fbu as u64) << 32, p.running, p.cmd & CMD_FRE != 0, p.halted)
        };
        if !running || !fre {
            self.violation(format!("port {n}: command issued with the engine or the FIS receiver off"));
            return;
        }
        if halted {
            return;
        }
        if self.ports[n].pending.iter().any(|pd| pd.log.slot == k) {
            self.violation(format!("port {n}: slot {k} issued while the device holds queued tag {k}"));
            return;
        }
        if clb % 1024 != 0 || fb % 256 != 0 {
            self.violation(format!("port {n}: command list {clb:#x} / FIS area {fb:#x} misaligned"));
        }
        self.dev(fb, 256);
        let hdr = clb + 32 * k as u64;
        let dw0 = self.rd_dword(hdr);
        let ctba = self.rd_dword(hdr + 8) as u64 | (self.rd_dword(hdr + 12) as u64) << 32;
        if ctba % 128 != 0 {
            self.violation(format!("port {n}: command table {ctba:#x} not 128-byte aligned"));
        }
        if dw0 & 0x1F != 5 {
            self.violation(format!("port {n}: command FIS length {} dwords, not 5", dw0 & 0x1F));
        }
        let write = dw0 & (1 << 6) != 0;
        let prdtl = (dw0 >> 16) as usize;
        let mut fis = [0u8; 20];
        for i in 0..5 {
            fis[4 * i..4 * i + 4].copy_from_slice(&self.rd_dword(ctba + 4 * i as u64).to_le_bytes());
        }
        if fis[0] != 0x27 || fis[1] != 0x80 {
            self.violation(format!("port {n}: FIS {:#04x}/{:#04x} is not a command H2D register FIS", fis[0], fis[1]));
        }
        let cmd = fis[2];
        let queued = is_fpdma(cmd);
        let lba = fis[4] as u64
            | (fis[5] as u64) << 8
            | (fis[6] as u64) << 16
            | (fis[8] as u64) << 24
            | (fis[9] as u64) << 32
            | (fis[10] as u64) << 40;
        // A queued command's count is in Features; its Count field carries the tag in bits 7:3.
        let count = if queued { fis[3] as u32 | (fis[11] as u32) << 8 } else { fis[12] as u32 | (fis[13] as u32) << 8 };
        if cmd != 0xEC && fis[7] & 0x40 == 0 {
            self.violation(format!("command {cmd:#04x} without the LBA bit in the device register"));
        }
        let mut prds = Vec::new();
        for i in 0..prdtl {
            let e = ctba + 0x80 + 16 * i as u64;
            let dba = self.rd_dword(e) as u64 | (self.rd_dword(e + 4) as u64) << 32;
            let dbc = self.rd_dword(e + 12);
            if dba % 2 != 0 || dbc & 1 == 0 {
                self.violation(format!("PRD {i}: address {dba:#x} or count {dbc:#x} odd-ness wrong"));
            }
            prds.push((dba, (dbc & 0x3F_FFFF) as usize + 1));
        }
        let log = Logged { cmd, slot: k, lba, count, prds, write, queued, features: fis[3], device: fis[7], prio: fis[13] >> 6, hdr, ctba };
        self.log.push(log.clone());
        let (sact, others) = (self.ports[n].sact, self.ports[n].pending.len());
        let non_queued_in = self.ports[n].pending.iter().any(|pd| !pd.log.queued);
        let queued_in = self.ports[n].pending.iter().filter(|pd| pd.log.queued).count();
        let mut refuse = false;
        if queued {
            if sact >> k & 1 == 0 {
                self.violation(format!("port {n}: queued command in slot {k} without its PxSACT bit"));
            }
            if fis[12] >> 3 != k as u8 {
                self.violation(format!("port {n}: queued command in slot {k} carries tag {}", fis[12] >> 3));
            }
            if self.depth == 0 || self.cap & CAP_SNCQ == 0 {
                self.violation(format!("port {n}: queued command to a disk or an HBA without NCQ"));
            }
            if queued_in >= self.depth as usize {
                self.violation(format!("port {n}: {} queued commands for a disk of depth {}", queued_in + 1, self.depth));
            }
            if non_queued_in {
                self.violation(format!("port {n}: queued command issued while a command that is not queued is in flight"));
            }
            if self.ports[n].ncq_error.is_some() {
                self.violation(format!("port {n}: queued command issued before the NCQ error log was read"));
                refuse = true;
            }
            // The HBA sent it: it leaves PxCI; PxSACT says when it is over.
            self.ports[n].ci &= !(1 << k);
        } else {
            if others != 0 || sact != 0 {
                self.violation(format!(
                    "port {n}: command {cmd:#04x} that is not queued issued with {others} in flight (PxSACT {sact:#x})"
                ));
            }
            if self.ports[n].ncq_error.is_some() && !(cmd == 0x2F && lba & 0xFF == 0x10) {
                self.violation(format!("port {n}: command {cmd:#04x} before the NCQ error log was read"));
                refuse = true;
            }
        }
        if let Some(f) = self.on_issue {
            f();
        }
        self.issued += 1;
        let countdown = self.latency;
        let seq = self.issued;
        self.ports[n].pending.push(Pending { log, countdown, seq });
        self.max_in_flight = self.max_in_flight.max(self.ports[n].pending.len());
        if refuse {
            // Issued in the NCQ error state: the disk aborts it and the port halts.
            self.fail(n, k, 0x04);
            return;
        }
        if countdown == 0 {
            self.finish(n, k);
        }
    }

    /// The next command the disk works on: the oldest, or with `lifo` the newest queued one.
    fn current(&self, n: usize) -> Option<usize> {
        let p = &self.ports[n];
        // Only commands the HBA still tracks can finish; a stopped engine never shows the disk's old ones again.
        let live = self.tracked(n);
        let cands = p.pending.iter().filter(|pd| live >> pd.log.slot & 1 != 0);
        let pick = if self.lifo { cands.max_by_key(|pd| pd.seq) } else { cands.min_by_key(|pd| pd.seq) };
        pick.map(|pd| pd.log.slot)
    }

    /// A poll while the interrupt is off: the current command advances, and ends when its time has come.
    fn tick(&mut self, n: usize) {
        if self.ports[n].halted {
            return;
        }
        let Some(k) = self.current(n) else { return };
        let pd = self.ports[n].pending.iter_mut().find(|pd| pd.log.slot == k).unwrap();
        if pd.countdown == u32::MAX {
            return;
        }
        if pd.countdown > 0 {
            pd.countdown -= 1;
        }
        if pd.countdown == 0 {
            self.finish(n, k);
        }
    }

    /// The driver slept: every command ends in the disk's order, unless one fails and halts the port.
    fn advance(&mut self, n: usize) {
        while let Some(k) = self.current(n) {
            if self.ports[n].halted || self.ports[n].pending.iter().any(|pd| pd.log.slot == k && pd.countdown == u32::MAX) {
                return;
            }
            self.finish(n, k);
        }
    }

    /// Task file error on slot `k` (`errreg` is the error register): the port halts with ERR set.
    /// `PxCI` and `PxSACT` keep their bits. A queued command enters the NCQ error state and drops the queue.
    fn fail(&mut self, n: usize, k: usize, errreg: u32) {
        let p = &mut self.ports[n];
        let i = p.pending.iter().position(|pd| pd.log.slot == k).unwrap();
        let queued = p.pending.remove(i).log.queued;
        if self.ci_clears_on_tfes && !queued {
            p.ci &= !(1 << k);
        }
        p.tfd = TFD_OK | 1 | errreg << 8;
        p.is |= IS_TFES;
        p.halted = true;
        p.running = true;
        if queued {
            p.ncq_error = Some(k as u8);
            p.pending.clear();
            self.ncq_errreg = errreg as u8;
        }
        self.his |= 1 << n;
    }

    /// Slot `k`'s command ends.
    fn finish(&mut self, n: usize, k: usize) {
        let fault = std::mem::replace(&mut self.fault, Fault::None);
        if fault == Fault::Hang {
            // Never completes; the fault stays armed for no one.
            self.ports[n].pending.iter_mut().find(|pd| pd.log.slot == k).unwrap().countdown = u32::MAX;
            return;
        }
        let log = self.ports[n].pending.iter().find(|pd| pd.log.slot == k).unwrap().log.clone();
        let bytes: usize = log.prds.iter().map(|p| p.1).sum();
        let clb = self.ports[n].clb as u64 | (self.ports[n].clbu as u64) << 32;
        let (mut abort, mut moved, mut pio) = (None, bytes, false);
        match log.cmd {
            0xEC => {
                self.identify_into(&log.prds);
                pio = true;
            }
            0x2F => {
                pio = true;
                if log.lba & 0xFF != 0x10 || log.count != 1 || bytes != SECTOR {
                    self.violation(format!("READ LOG EXT of log {:#x}, {} sectors, {bytes} bytes", log.lba & 0xFF, log.count));
                }
                // NCQ Command Error log: the failed tag (NQ clear), status and error. Reading it ends the error state.
                let mut page = [0u8; SECTOR];
                match self.ports[n].ncq_error.take() {
                    Some(tag) => {
                        page[0] = tag;
                        page[2] = 0x41;
                        page[3] = self.ncq_errreg;
                        self.log_reads += 1;
                    }
                    None => page[0] = 0x80,
                }
                self.pio_in(&log.prds, &page);
            }
            0x25 | 0x35 | 0x3D | 0x60 | 0x61 => {
                let want = if log.count == 0 { 65536 } else { log.count as usize } * self.block();
                if want != bytes {
                    self.violation(format!("PRDT names {bytes} bytes for a {want}-byte command"));
                }
                if log.write != (log.cmd == 0x35 || log.cmd == 0x3D || log.cmd == 0x61) {
                    self.violation(format!("command {:#04x} with the header's write bit {}", log.cmd, log.write));
                }
                if log.lba as usize * self.block() + want > self.disk.len() {
                    self.violation(format!("command beyond the disk: lba {} count {}", log.lba, log.count));
                } else if fault == Fault::TaskFile || self.bad.contains(&log.lba) {
                    abort = Some(0x40);
                } else if let Some(i) = self.crc.iter().position(|&l| l == log.lba) {
                    self.crc.remove(i);
                    abort = Some(0x84);
                } else if log.cmd == 0x3D && !self.fua {
                    abort = Some(0x04);
                } else {
                    self.dma(&log);
                    if log.cmd == 0x3D || (log.cmd == 0x61 && log.device & 0x80 != 0) {
                        if !self.fua {
                            self.violation("a FUA write to a disk that does not advertise FUA");
                        }
                        self.fua_writes += 1;
                        let (a, b) = (log.lba as usize * self.block(), log.lba as usize * self.block() + want);
                        let data = self.disk[a..b].to_vec();
                        self.durable[a..b].copy_from_slice(&data);
                    }
                }
            }
            0x06 => {
                if log.features != 0x01 || !log.write || log.lba != 0 || log.count as usize * SECTOR != bytes || bytes == 0 {
                    self.violation(format!(
                        "DATA SET MANAGEMENT: features {:#04x}, write {}, lba {}, {} blocks for {bytes} bytes",
                        log.features, log.write, log.lba, log.count
                    ));
                }
                if !self.trim || self.trim_aborts {
                    abort = Some(0x04);
                } else {
                    let mut block = vec![0u8; bytes];
                    let mut off = 0;
                    for &(pa, len) in &log.prds {
                        let at = self.dev(pa, len);
                        // SAFETY: a PRD the driver named: memory it owns, or the sink.
                        unsafe { std::ptr::copy_nonoverlapping(at as *const u8, block[off..].as_mut_ptr(), len) };
                        off += len;
                    }
                    for e in block.chunks_exact(8) {
                        let v = u64::from_le_bytes(e.try_into().unwrap());
                        let (lba, n) = (v & 0xFFFF_FFFF_FFFF, (v >> 48) as u32);
                        if n == 0 {
                            continue;
                        }
                        let block = self.block();
                        if (lba + n as u64) as usize * block > self.disk.len() {
                            self.violation(format!("TRIM range beyond the disk: {lba} + {n}"));
                            continue;
                        }
                        self.disk[lba as usize * block..(lba as usize + n as usize) * block].fill(0);
                        self.trimmed.push((lba, n));
                    }
                }
            }
            0xEA | 0xE7 => {
                self.flushes += 1;
                let has = if log.cmd == 0xEA { self.flush_ext } else { self.flush_e7 };
                if self.flush_aborts || !has {
                    abort = Some(0x04);
                } else {
                    self.durable = self.disk.clone();
                }
            }
            0xB4 => {
                let refused = self.sanitize_device(&log);
                abort = refused.is_some().then_some(0x04);
                // Count 15:8, and LBA 15:0: how far, or why not.
                let (state, lba) = match (refused, self.sanitize) {
                    (Some(why), _) => (0, why as u16),
                    (None, Sane::Running(part)) => (1 << 6, part),
                    (None, Sane::Done) => (1 << 7, 0),
                    (None, _) => (0, 0),
                };
                let mut d2h = [0u8; 20];
                d2h[..6].copy_from_slice(&[0x34, 0x40, if refused.is_some() { 0x51 } else { 0x50 }, refused.map_or(0, |_| 4), lba as u8, (lba >> 8) as u8]);
                d2h[13] = state;
                let fb = self.ports[n].fb as u64 | (self.ports[n].fbu as u64) << 32;
                let at = self.dev(fb + 0x40, d2h.len());
                // SAFETY: the FIS area the driver gave the port, or the sink.
                unsafe { std::ptr::copy_nonoverlapping(d2h.as_ptr(), at as *mut u8, d2h.len()) };
            }
            c => self.violation(format!("unknown ATA command {c:#04x}")),
        }
        if let Some(errreg) = abort {
            // UNC for bad data, or ABRT when the disk refuses the command, in the error register.
            self.fail(n, k, errreg);
            return;
        }
        if fault == Fault::ShortCount {
            moved -= SECTOR;
        }
        let p = &mut self.ports[n];
        p.pending.retain(|pd| pd.log.slot != k);
        if log.queued {
            // Set Device Bits: this tag's `PxSACT` bit clears, and a queued command has no byte count.
            p.sact &= !(1 << k);
            p.is |= IS_SDBS;
        } else {
            p.ci &= !(1 << k);
            p.is |= if pio { IS_PSS } else { IS_DHRS };
            // PRDBC, in the slot's command header.
            let at = self.dev(clb + 32 * k as u64 + 4, 4);
            // SAFETY: slot `k`'s header, in the driver's command list page, or the sink.
            unsafe { std::ptr::write_volatile(at as *mut u32, moved as u32) };
        }
        self.his |= 1 << n;
    }

    /// SANITIZE DEVICE. `Some`: refused, with the reason the disk gives in LBA 7:0.
    fn sanitize_device(&mut self, log: &Logged) -> Option<u8> {
        if self.word59 & 1 << 12 == 0 || !log.prds.is_empty() {
            self.violation(format!("SANITIZE DEVICE {:#04x} to a disk without it, or with data", log.features));
            return Some(2);
        }
        let (bit, key) = match log.features {
            0x00 if self.sanitize == Sane::Failed && log.count != 1 => return Some(1),
            0x00 => {
                if log.count == 1 && self.sanitize == Sane::Failed {
                    self.sanitize = Sane::Never;
                }
                return None;
            }
            0x12 => (1 << 15, 0x426B_4572),
            0x11 => (1 << 13, 0x4372_7970),
            f => {
                self.violation(format!("SANITIZE DEVICE with feature {f:#04x}"));
                return Some(2);
            }
        };
        if self.word59 & bit == 0 || log.lba != key || log.count != 0x10 {
            self.violation(format!("SANITIZE DEVICE {:#04x}: word 59 {:#06x}, lba {:#x}, count {:#x}", log.features, self.word59, log.lba, log.count));
        }
        if self.frozen {
            return Some(3);
        }
        self.sanitize = Sane::Running(0);
        None
    }

    /// PIO data-in: `data` into the PRDs.
    fn pio_in(&mut self, prds: &[(u64, usize)], data: &[u8]) {
        let mut off = 0;
        for &(pa, len) in prds {
            let n = len.min(data.len() - off);
            let at = self.dev(pa, n);
            // SAFETY: a PRD the driver named: memory it owns, or the sink.
            unsafe { std::ptr::copy_nonoverlapping(data[off..].as_ptr(), at as *mut u8, n) };
            off += n;
        }
    }

    /// Bytes of a logical sector: the unit of every LBA and count.
    fn block(&self) -> usize {
        if self.logical_4k { 8 * SECTOR } else { SECTOR }
    }

    fn identify_into(&mut self, prds: &[(u64, usize)]) {
        let mut w = [0u16; 256];
        w[0] = 0x0040;
        let name = b"AZOS MODEL DISK                         ";
        for i in 0..20 {
            w[27 + i] = (name[2 * i] as u16) << 8 | name[2 * i + 1] as u16;
        }
        w[49] = 1 << 9;
        w[83] = 0x4000
            | if self.lba48 { 1 << 10 } else { 0 }
            | if self.flush_ext { 1 << 13 } else { 0 }
            | if self.flush_e7 { 1 << 12 } else { 0 };
        // Words 85-87 are valid when word 87 says so; word 85 bit 5 is the write cache being on.
        w[85] = if self.write_cache { 1 << 5 } else { 0 };
        w[87] = 0x4000;
        let sectors = (self.disk.len() / self.block()) as u64;
        w[60] = 0xFFFF; // 28-bit capacity: wrong on purpose, 100-103 are the truth
        w[61] = 0x0FFF;
        for i in 0..4 {
            w[100 + i] = (sectors >> (16 * i)) as u16;
        }
        w[106] = 0x4000;
        if self.logical_4k {
            w[106] |= 1 << 12;
            w[117] = 2048;
        }
        w[84] = 0x4000 | if self.fua { 1 << 6 } else { 0 };
        // Major version: ATA/ATAPI-4 to ATA8-ACS (bits 4-7).
        w[80] = 0x00F0;
        w[169] = self.trim as u16;
        w[59] = self.word59;
        // Serial ATA capabilities: Gen1 and Gen2 speeds, and NCQ at `depth`.
        w[76] = 0x0006;
        if self.depth > 0 {
            w[75] = self.depth as u16 - 1;
            w[76] |= 1 << 8 | (self.priority as u16) << 12;
        }
        w[76] |= (self.link_sleep as u16) << 9;
        let mut bytes = Vec::new();
        for x in w {
            bytes.extend_from_slice(&x.to_le_bytes());
        }
        self.pio_in(prds, &bytes);
    }

    fn dma(&mut self, log: &Logged) {
        let mut disk_off = log.lba as usize * self.block();
        for &(pa, len) in &log.prds {
            let at = self.dev(pa, len);
            // SAFETY: a PRD the driver named: staging memory it owns, or the sink.
            unsafe {
                if log.write {
                    std::ptr::copy_nonoverlapping(at as *const u8, self.disk[disk_off..].as_mut_ptr(), len);
                } else {
                    std::ptr::copy_nonoverlapping(self.disk[disk_off..].as_ptr(), at as *mut u8, len);
                }
            }
            disk_off += len;
        }
    }
}

impl Mock {
    fn rd32(&self, off: usize) -> u32 {
        let hook = self.1.lock().unwrap().take();
        if let Some(mut f) = hook {
            f(off);
            *self.1.lock().unwrap() = Some(f);
        }
        self.0.lock().unwrap().rd(off)
    }
    fn wr32(&self, off: usize, val: u32) {
        self.0.lock().unwrap().wr(off, val)
    }
}

registers32!(Mock, rd32, wr32);

impl Mock {
    /// An HBA of `ports` ports, with a `sectors`-sector disk on `disk_port` filled by `pattern`.
    fn new(ports: usize, disk_port: usize, sectors: usize) -> Mock {
        let mut disk = vec![0u8; sectors * SECTOR];
        for s in 0..sectors {
            disk[s * SECTOR..(s + 1) * SECTOR].fill(pattern(s as u64));
        }
        let mut ps: Vec<PortM> = (0..ports).map(|n| PortM::new(n == disk_port)).collect();
        for p in ps.iter_mut() {
            p.spun = false;
        }
        let m = Mock(Arc::new(Mutex::new(Inner {
            cap: CAP_SSS | CAP_S64A | CAP_NCS_32 | (ports as u32 - 1),
            cap2: 0,
            ghc: 0,
            his: 0,
            bohc: 0,
            handoff_polls: 3,
            handoff_left: 0,
            reset_polls: 2,
            reset_left: 0,
            ports: ps,
            durable: disk.clone(),
            disk,
            flush_ext: true,
            flush_aborts: false,
            logical_4k: false,
            priority: false,
            link_sleep: false,
            lba48: true,
            depth: 0,
            lifo: false,
            fua: false,
            trim: false,
            trim_aborts: false,
            word59: 0,
            sanitize: Sane::Never,
            frozen: false,
            latency: 2,
            fault: Fault::None,
            bad: Vec::new(),
            crc: Vec::new(),
            hr_comresets: true,
            ci_clears_on_tfes: false,
            stop_stuck: false,
            stuck_port: None,
            hr_stuck_after: None,
            flush_e7: false,
            write_cache: true,
            comresets: 0,
            ncq_errreg: 0,
            on_issue: None,
            log: Vec::new(),
            resets: 0,
            flushes: 0,
            issued: 0,
            max_in_flight: 0,
            log_reads: 0,
            fua_writes: 0,
            trimmed: Vec::new(),
            stops: vec![0; ports],
            violations: Vec::new(),
            domain: None,
            sink: Vec::new(),
        })), Arc::new(Mutex::new(None)));
        m
    }

    /// The HBA reaches memory only through `d`.
    fn behind(self, d: &'static Shifted) -> Mock {
        self.with(|m| m.domain = Some(d));
        self
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    fn violations(&self) -> Vec<String> {
        self.with(|m| m.violations.clone())
    }

    /// Commands the model ran, IDENTIFY first.
    fn log(&self) -> Vec<Logged> {
        self.with(|m| m.log.clone())
    }

    fn disk(&self, sector: usize, count: usize) -> Vec<u8> {
        self.with(|m| m.disk[sector * SECTOR..(sector + count) * SECTOR].to_vec())
    }

    /// What a power cut would leave of those sectors.
    fn durable(&self, sector: usize, count: usize) -> Vec<u8> {
        self.with(|m| m.durable[sector * SECTOR..(sector + count) * SECTOR].to_vec())
    }

    /// An HBA and a disk that queue, `depth` deep (32 slots in the HBA).
    fn ncq(ports: usize, disk_port: usize, sectors: usize, depth: u8) -> Mock {
        let m = Mock::new(ports, disk_port, sectors);
        m.with(|m| {
            m.cap |= CAP_SNCQ;
            m.depth = depth;
        });
        m
    }

    /// The HBA reports `bits` of `PxIS` on its own: the engine halts, and the disk keeps what it holds.
    fn raise(&self, bits: u32) {
        self.with(|m| m.raise(0, bits));
    }

    /// The device makes progress (the driver slept); the line is asserted.
    fn step(&self) -> bool {
        self.with(|m| {
            for n in 0..m.ports.len() {
                m.advance(n);
            }
            m.line()
        })
    }
}

fn pattern(sector: u64) -> u8 {
    (sector as u8).wrapping_mul(7).wrapping_add(3)
}

fn new_ahci(m: &Mock, irq: bool) -> Ahci<Mock> {
    Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, irq, BUDGETS).expect("attach")
}

fn data_cmd(op: HwOp, lba: u64, sectors: u32, segs: &[&[u8]]) -> HwCmd<'static> {
    // Leak the slices so the `'static` command outlives this call.
    let segs: Vec<&'static [u8]> = segs.iter().map(|s| &*Box::leak(s.to_vec().into_boxed_slice())).collect();
    HwCmd { op, lba, sectors, fua: false, segs: Box::leak(segs.into_boxed_slice()) }
}

/// Run one command through claim, start and reap, sleeping in `wait` in interrupt mode, and return its data.
fn run(hw: &Ahci<Mock>, cmd: &HwCmd<'_>) -> (HwStatus, Vec<u8>) {
    let tag = match hw.claim() {
        Claim::Tag(t) => t,
        c => panic!("claim answered {c:?}"),
    };
    hw.start(tag, cmd).expect("start");
    let status = finish(hw, &[tag])[0];
    let mut data = vec![0u8; cmd.sectors as usize * SECTOR];
    if status == HwStatus::Ok && cmd.op == HwOp::Read {
        hw.copy_out(tag, 0, &mut data);
    }
    hw.release(tag);
    (status, data)
}

/// Reap completions in any order and return their statuses in the order of `tags`.
/// A tag reported twice, or one that was not asked for, fails the test.
fn finish(hw: &Ahci<Mock>, tags: &[u8]) -> Vec<HwStatus> {
    let mut got: Vec<Option<HwStatus>> = vec![None; tags.len()];
    let mut out = [HwDone { tag: 0, status: HwStatus::Ok, again: false }; HW_TAGS_MAX];
    let t0 = crate::clint::Instant::now();
    while got.iter().any(|g| g.is_none()) {
        let n = hw.reap(&mut out);
        for d in &out[..n] {
            let i = tags.iter().position(|&t| t == d.tag).unwrap_or_else(|| panic!("tag {} reported, not started", d.tag));
            assert!(got[i].is_none(), "tag {} reported twice", d.tag);
            got[i] = Some(d.status);
        }
        assert!(t0.elapsed().as_secs() < 5, "the commands never ended: {got:?}");
        if !hw.wait(crate::clint::now_ns() + 10_000_000) {
            crate::clint::yield_now();
        }
    }
    got.into_iter().map(|g| g.unwrap()).collect()
}

fn read(hw: &Ahci<Mock>, lba: u64, sectors: u32) -> (HwStatus, Vec<u8>) {
    run(hw, &data_cmd(HwOp::Read, lba, sectors, &[]))
}

fn flush(hw: &Ahci<Mock>) -> HwStatus {
    run(hw, &HwCmd { op: HwOp::Flush, lba: 0, sectors: 0, fua: false, segs: &[] }).0
}

fn expect(m: &Mock, expected_violations: usize) {
    let v = m.violations();
    assert_eq!(v.len(), expected_violations, "model violations: {v:?}");
}

/// The per-slot rows are on the heap: what an attach builds and moves (through `attach_asked` and into the controller's
/// place) does not grow with the slots, and a disk driven through those rows still reads back what it holds.
/// Canary: a row back inline (`ct_va: [usize; MAX_SLOTS]`) at the default 32 slots.
#[test]
fn a_controller_does_not_carry_its_slot_rows() {
    let inline = MAX_SLOTS * (5 * core::mem::size_of::<u64>() + 2 * core::mem::size_of::<u64>());
    assert!(MAX_SLOTS < 32 || core::mem::size_of::<Ahci<Mock>>() < inline, "{} bytes", core::mem::size_of::<Ahci<Mock>>());
    let m = Mock::new(1, 0, 256);
    let hw = new_ahci(&m, false);
    assert_eq!(read(&hw, 3, 2), (HwStatus::Ok, [vec![pattern(3); SECTOR], vec![pattern(4); SECTOR]].concat()));
    expect(&m, 0);
}

/// The command FIS lays the 48-bit LBA out as three low bytes, the device
/// register, then three high bytes, and the count as low then high.
/// Canary: `f[8] = (lba >> 24) as u8` -> `f[8] = (lba >> 16) as u8`, or drop the Command bit.
#[test]
fn the_command_fis_is_laid_out_as_the_spec_has_it() {
    let f = h2d_fis(0x25, 0x0000_0123_4567_89AB, 0x0102);
    assert_eq!(
        f,
        [0x27, 0x80, 0x25, 0, 0xAB, 0x89, 0x67, 0x40, 0x45, 0x23, 0x01, 0, 0x02, 0x01, 0, 0, 0, 0, 0, 0]
    );
    // 65536 sectors is a count of 0.
    assert_eq!(&h2d_fis(0x35, 0, 65536)[12..14], &[0, 0]);
}

/// The header's first dword is the FIS length (5), write bit (6) and PRDT length in 31:16.
/// The table address follows in dwords 2 and 3. Canary: `<< 6` -> `<< 7`.
#[test]
fn the_command_header_and_the_prd_entry_are_encoded_as_the_spec_has_them() {
    let h = cmd_header(true, 3, 0x1_2345_6800);
    assert_eq!(h[0], 5 | 1 << 6 | 3 << 16);
    assert_eq!((h[1], h[2], h[3]), (0, 0x2345_6800, 1));
    assert_eq!(cmd_header(false, 1, 0)[0], 5 | 1 << 16);
    // A byte count of 4096 is 4095 in the entry.
    assert_eq!(prd_entry(0x2_0000_1000, 4096), Some([0x1000, 2, 0, 4095]));
    assert_eq!(prd_entry(0x1000, 512).unwrap()[3], 511);
}

fn ident_words() -> [u16; 256] {
    let mut w = [0u16; 256];
    w[83] = 0x4000 | 1 << 10 | 1 << 13;
    w[100] = 0x3456;
    w[101] = 0x0012;
    w[106] = 0x4000;
    w
}

/// Capacity is words 100-103, not the 28-bit words 60-61, and an ATAPI device,
/// a disk without 48-bit LBA, or 4 KiB logical sectors is refused.
/// Canary: `w[100]` -> `w[60]` in `decode_identify`, or drop the `w[83]` check.
#[test]
fn identify_is_decoded_and_the_disks_the_driver_cannot_drive_are_refused() {
    let mut w = ident_words();
    w[60] = 0xFFFF;
    w[61] = 0x0FFF;
    assert_eq!(decode_identify(&w), Ok(Ident { sectors: 0x12_3456, block_shift: 9, flush_ext: true, flush: false, write_cache: true, ncq_depth: 0, priority: false, fua: false, trim: false, ..Ident::default() }));
    // The serial number is words 10-19, the high byte of each first; the WWN is words 108-111 when word 87 says so.
    for (i, c) in b"WD-WX1234567        ".chunks(2).enumerate() {
        w[10 + i] = u16::from_be_bytes([c[0], c[1]]);
    }
    (w[108], w[109], w[110], w[111]) = (0x5001, 0x4ee2, 0xb000, 0x0001);
    let id = decode_identify(&w).unwrap();
    assert_eq!((&id.serial, id.wwn), (b"WD-WX1234567        ", [0; 8]));
    w[87] = 0x4100;
    assert_eq!(decode_identify(&w).unwrap().wwn, [0x50, 0x01, 0x4e, 0xe2, 0xb0, 0, 0, 1]);
    w[87] = 0;
    // Word 169 bit 0 is TRIM, on a disk of major version 7 (word 80) or later.
    w[169] = 1;
    w[80] = 0x00F0;
    assert!(decode_identify(&w).unwrap().trim);
    w[80] = 0x0070;
    assert!(!decode_identify(&w).unwrap().trim, "an ATA/ATAPI-6 disk");
    w[80] = 0xFFFF;
    assert!(!decode_identify(&w).unwrap().trim, "major version not reported");
    w[169] = 0;
    w[80] = 0;
    // Word 84 bit 6 is FUA, when word 84 is valid (bits 15:14 = 01b).
    w[84] = 0x4040;
    assert!(decode_identify(&w).unwrap().fua);
    w[84] = 0x0040;
    assert!(!decode_identify(&w).unwrap().fua, "word 84 not valid");
    w[84] = 0;
    w[83] &= !(1 << 13);
    assert!(!decode_identify(&w).unwrap().flush_ext);
    // Word 83 bit 12 is FLUSH CACHE; word 85 bit 5 the write cache being on
    // when word 87 says words 85-87 are valid, and on when it does not.
    assert!(!decode_identify(&w).unwrap().flush);
    w[83] |= 1 << 12;
    assert!(decode_identify(&w).unwrap().flush);
    assert!(decode_identify(&w).unwrap().write_cache, "word 87 not valid: the cache is taken to be on");
    w[87] = 0x4000;
    assert!(!decode_identify(&w).unwrap().write_cache);
    w[85] = 1 << 5;
    assert!(decode_identify(&w).unwrap().write_cache);

    let mut a = ident_words();
    a[0] = 0x8500;
    assert!(matches!(decode_identify(&a), Err(AhciError::Format(_))));
    let mut b = ident_words();
    b[83] &= !(1 << 10);
    assert!(matches!(decode_identify(&b), Err(AhciError::Format(_))));
    let mut c = ident_words();
    c[106] |= 1 << 12;
    // Words 117-118 count words: 2048 are 4 KiB, and the capacity is counted in those.
    for (words, shift) in [(256, 9), (512, 10), (2048, 12)] {
        c[117] = words;
        let id = decode_identify(&c).unwrap();
        assert_eq!((id.block_shift, id.sectors), (shift, 0x12_3456u64 << (shift - 9)));
    }
    for (lo, hi) in [(0, 0), (128, 0), (264, 0), (4096, 0), (256, 1), (0xFFFF, 0xFFFF)] {
        (c[117], c[118]) = (lo, hi);
        assert!(matches!(decode_identify(&c), Err(AhciError::Format(_))), "{lo:#x} {hi:#x}");
    }
    // Word 106 not valid: 512 bytes, whatever 117 holds.
    c[106] = 0x8000 | 1 << 12;
    assert_eq!(decode_identify(&c).unwrap().block_shift, 9);
    let mut d = ident_words();
    d[100] = 0;
    d[101] = 0;
    assert!(matches!(decode_identify(&d), Err(AhciError::Format(_))));
}

/// Word 59 says how the disk erases itself, blocks before the key. An overwrite, which takes hours, is not one of the ways.
/// Mutant `ahci-sanitize-assumed`.
#[test]
fn identify_names_own_erase() {
    let how = |w59: u16| {
        let mut w = ident_words();
        w[59] = w59;
        decode_identify(&w).unwrap().sanitize
    };
    assert_eq!((how(0xF000), how(0xB000), how(0x3000)), (Some(Sanitize::BlockErase), Some(Sanitize::BlockErase), Some(Sanitize::CryptoScramble)));
    assert_eq!((how(0x5000), how(0x1000), how(0xE100), how(0xFFFF), how(0)), (None, None, None, None, None));
}

/// The disk takes the command with its key, says how far it is, and what a failure was is asked and left.
/// Mutants `ahci-sanitize-unkeyed`, `ahci-sanitize-failure-kept`. Mutation: drop `forget_d2h` (the answer of the command before is read again).
#[test]
fn sanitize_says_how_far() {
    for w59 in [1 << 12 | 1 << 15, 1 << 12 | 1 << 13] {
        let m = Mock::new(1, 0, 256);
        m.with(|m| m.word59 = w59);
        let hw = new_ahci(&m, false);
        let own = hw.own_erase().expect("word 59 says it can");
        assert_eq!(own.look(), Some(EraseStep::Idle));
        assert_eq!((own.begin(), own.look()), (Ok(()), Some(EraseStep::Running(0))));
        m.with(|m| m.sanitize = Sane::Running(0x1234));
        assert_eq!(own.look(), Some(EraseStep::Running(0x1234)));
        m.with(|m| m.sanitize = Sane::Done);
        assert_eq!(own.look(), Some(EraseStep::Done));
        m.with(|m| m.sanitize = Sane::Failed);
        assert_eq!(own.look(), Some(EraseStep::Failed));
        own.give_up();
        assert_eq!(own.look(), Some(EraseStep::Idle), "the failure was left");
        m.with(|m| m.frozen = true);
        assert_eq!((own.begin(), own.look()), (Err(BlockError::Io), Some(EraseStep::Idle)));
        assert_eq!(read(&hw, 3, 2), (HwStatus::Ok, [vec![pattern(3); SECTOR], vec![pattern(4); SECTOR]].concat()));
        expect(&m, 0);
    }
    assert!(new_ahci(&Mock::new(1, 0, 256), false).own_erase().is_none());
}

/// Bring-up sets AE, resets, sets AE, spins the port up (no link until SUD),
/// starts the FIS receiver on aligned memory, and runs IDENTIFY first. Interrupts stay off.
/// Canaries: drop `CMD_SUD` in `probe_port` (no link: `NoDisk`); drop the AE write after reset
/// (accesses with AE clear); probe without the FIS receiver or `PxFB` (task file stays reset: `NoDisk`).
#[test]
fn attach_resets_the_hba_spins_the_port_up_and_identifies_the_disk() {
    let m = Mock::new(4, 0, 256);
    let hw = new_ahci(&m, false);
    assert_eq!(hw.sectors(), 256);
    let caps = hw.caps();
    assert_eq!(caps.sectors, 256);
    assert_eq!(caps.max_sectors as usize, XFER_SECTORS);
    assert!(!caps.fua, "this disk's IDENTIFY has no FUA");
    assert_eq!(caps.max_discard_sectors, 0, "nor TRIM");
    let log = m.log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].cmd, 0xEC);
    assert_eq!(log[0].prds.len(), 1);
    assert_eq!(log[0].prds[0].1, 512);
    m.with(|m| {
        assert_eq!(m.resets, 1);
        let p = &m.ports[0];
        assert!(p.running && p.cmd & CMD_FRE != 0 && p.cmd & CMD_SUD != 0);
        assert_eq!(p.ie, 0, "no interrupt was asked for");
        assert_eq!(m.ghc & GHC_IE, 0);
    });
    expect(&m, 0);
}

/// The disk is the first port with an ATA signature and a link.
/// An empty port, an ATAPI drive, and a later disk are left alone.
/// Canary: drop the `SIG_ATA` compare in `probe_port` (port 1 is taken, and its IDENTIFY is not a disk's).
#[test]
fn the_first_ata_port_is_the_disk() {
    let m = Mock::new(4, 2, 128);
    m.with(|m| {
        m.ports[1].present = true;
        m.ports[1].atapi = true;
        m.ports[3].present = true;
    });
    let hw = new_ahci(&m, false);
    assert_eq!(hw.sectors(), 128);
    m.with(|m| {
        assert!(m.ports[2].running);
        assert!(!m.ports[1].running && !m.ports[3].running && !m.ports[0].running);
    });
    expect(&m, 0);
}

/// No ATA device is `NoDisk`, and no port is left running or receiving FISes into pages that went back.
/// Canary: drop the `let _ = p.stop(b)` of a failed `probe_port`, or the `found` check.
#[test]
fn a_controller_with_no_disk_is_not_used() {
    let m = Mock::new(3, 0, 16);
    m.with(|m| {
        m.ports[0].present = false;
        m.ports[1].present = true;
        m.ports[1].atapi = true;
    });
    assert!(matches!(Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::NoDisk)));
    m.with(|m| assert!(m.ports.iter().all(|p| !p.running && p.cmd & CMD_FRE == 0)));
    expect(&m, 0);
}

/// `ask` over the disks of `m`: takes the ports in `mine`, and what it was asked.
fn attach_asked(m: &Mock, which: Which, mine: &[u8]) -> (Result<Ahci<Mock>, AhciError>, Vec<Option<u8>>) {
    let mut asked = Vec::new();
    let r = Ahci::attach_asked(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS, which, |disk: Option<&Ahci<Mock>>| {
        let port = disk.map(|a| a.port());
        asked.push(port);
        port.is_some_and(|p| mine.contains(&p))
    });
    (r, asked)
}

/// Every disk of the HBA is asked when the loader named a partition and no port, and only the one that has it stays up.
/// Canary `ahci-first-disk-only-canary`: the boot disk on a later port is not found, nor is a copy.
/// Mutation: drop `teardown` of a disk that was asked (the port is left running).
#[test]
fn every_disk_of_the_hba_is_asked_for_the_boot_partition() {
    let three = || {
        let m = Mock::new(5, 1, 64);
        m.with(|m| {
            m.ports[2].present = true;
            m.ports[4].present = true;
        });
        m
    };
    let only = |m: &Mock, port: usize| {
        m.with(|m| assert!((0..5).all(|n| m.ports[n].running == (n == port)), "ports besides {port} run"));
        expect(m, 0);
    };
    for mine in [1u8, 2, 4] {
        let m = three();
        let (r, asked) = attach_asked(&m, Which::Every, &[mine]);
        let hw = r.expect("the boot disk");
        assert_eq!((hw.port(), asked), (mine, vec![Some(1), Some(2), Some(4)]));
        assert_eq!(read(&hw, 9, 1), (HwStatus::Ok, m.disk(9, 1)));
        only(&m, mine as usize);
    }
    // Two have it: both are shown, and the caller decides.
    let m = three();
    assert_eq!(attach_asked(&m, Which::Every, &[1, 4]).1, vec![Some(1), Some(2), Some(4)]);
    // None has it.
    let m = three();
    assert!(matches!(attach_asked(&m, Which::Every, &[]).0, Err(AhciError::NotBootDisk)));
    m.with(|m| assert!(m.ports.iter().all(|p| !p.running)));
    // The loader named the port, or no partition: the others are left alone.
    let m = three();
    let (r, asked) = attach_asked(&m, Which::Port(2), &[2]);
    assert_eq!((r.expect("the port").port(), asked), (2, vec![Some(2)]));
    only(&m, 2);
    let m = three();
    assert_eq!(attach_asked(&m, Which::First, &[1, 2, 4]).1, vec![Some(1)]);
    // One disk: it is not brought up twice.
    let m = Mock::new(3, 1, 64);
    let (r, asked) = attach_asked(&m, Which::Every, &[1]);
    assert_eq!((r.expect("the disk").port(), asked), (1, vec![Some(1)]));
    assert_eq!(m.with(|m| m.resets), 1);
    // A disk that cannot be driven may have the partition: the caller hears of it.
    let m = Mock::new(1, 0, 64);
    m.with(|m| m.lba48 = false);
    let (r, asked) = attach_asked(&m, Which::Every, &[0]);
    assert!(matches!(r, Err(AhciError::Format(_))));
    assert_eq!(asked, vec![None]);
}

/// A port that does not stop may write its received FIS for as long as it likes, so it keeps the page it was given.
/// Canary `ahci-shared-fis-page-canary`: the disk's port is driven over that page.
#[test]
fn a_port_that_does_not_stop_keeps_its_page_to_itself() {
    let m = Mock::new(3, 2, 64);
    m.with(|m| {
        m.ports[0].present = true;
        m.ports[0].atapi = true;
        m.stuck_port = Some(0);
    });
    let hw = new_ahci(&m, false);
    assert_eq!(hw.port(), 2);
    m.with(|m| {
        assert_ne!((m.ports[0].fb, m.ports[0].fbu), (m.ports[2].fb, m.ports[2].fbu), "one FIS area for two ports");
        assert_eq!((m.ports[1].fb, m.ports[1].fbu), (m.ports[2].fb, m.ports[2].fbu), "a port that stopped gives it on");
    });
    assert_eq!(read(&hw, 9, 1), (HwStatus::Ok, m.disk(9, 1)));
}

/// A lying HBA: `PI` names a port whose block lies past the ABAR. That port is never programmed, and an ABAR smaller than
/// the global registers refuses the controller before the first write. Canary `ahci-port-past-bar-canary`.
#[test]
fn port_past_abar_ignored() {
    assert_eq!(ports_inside(u32::MAX, 0x1100), u32::MAX);
    assert_eq!(ports_inside(u32::MAX, 0x1000), 0x3fff_ffff, "4 KiB ABAR: ports 30 and 31 lie past it");
    assert_eq!(ports_inside(0b111, 0x1ff), 0b1);
    assert_eq!(ports_inside(0b100, 0x200), 0);

    let m = Mock::new(3, 2, 16);
    assert!(matches!(Ahci::attach(m.clone(), 0x200, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::NoDisk)));
    m.with(|m| {
        let p = &m.ports[2];
        assert_eq!((p.clb, p.clbu, p.fb, p.fbu, p.cmd), (0, 0, 0, 0, 0), "port 2 lies past the ABAR");
    });

    let m = Mock::new(1, 0, 16);
    assert!(matches!(Ahci::attach(m.clone(), 0xff, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::RegistersOutsideBar)));
    m.with(|m| assert_eq!((m.ghc, m.resets), (0, 0), "nothing written"));

    // Nor when the ports past a first disk are looked at for another.
    let m = Mock::new(3, 0, 16);
    m.with(|m| m.ports[2].present = true);
    let mut asked = Vec::new();
    let r = Ahci::attach_asked(m.clone(), 0x200, u64::MAX, &COHERENT, false, BUDGETS, Which::Every, |disk: Option<&Ahci<Mock>>| {
        asked.push(disk.map(|a| a.port()));
        true
    });
    assert_eq!((r.expect("the disk of port 0").port(), asked), (0, vec![Some(0)]));
    m.with(|m| assert_eq!((m.ports[2].clb, m.ports[2].fb, m.ports[2].cmd), (0, 0, 0), "port 2 lies past the ABAR"));
}

/// A disk that is not driveable fails attach, and the port is stopped again.
/// Canary: drop `teardown()` in `attach`.
#[test]
fn a_disk_the_driver_cannot_drive_stops_the_port_again() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| m.lba48 = false);
    assert!(matches!(Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Format(_))));
    m.with(|m| {
        assert!(!m.ports[0].running, "the port was left running");
        assert_eq!(m.resets, 2, "bring-up reset, then teardown reset");
    });
}

/// A failed bring-up returns its pages only after the port has stopped and the reset is confirmed.
/// A hang on a healthy HBA, and an empty controller whose port stopped, give them back.
/// A port that never stops keeps them.
/// Canary `ahci-free-unstopped-canary`: the pages go back regardless.
#[test]
fn a_failed_bring_up_keeps_its_pages_when_the_hba_did_not_stop() {
    let hang = |stuck: bool| {
        let m = Mock::new(1, 0, 16);
        m.with(|m| {
            m.fault = Fault::Hang;
            m.stop_stuck = stuck;
            m.hr_stuck_after = stuck.then_some(1);
        });
        let before = azos_mm::pmm::freed_pages().len();
        assert!(matches!(Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Identify(_))));
        azos_mm::pmm::freed_pages().len() - before
    };
    assert!(hang(false) > 0, "a stopped HBA's pages were not given back");
    assert_eq!(hang(true), 0, "pages were freed under an HBA that never stopped");

    let empty = |stuck: bool| {
        let m = Mock::new(1, 0, 16);
        m.with(|m| {
            m.ports[0].atapi = true;
            m.stop_stuck = stuck;
        });
        let before = azos_mm::pmm::freed_pages().len();
        assert!(matches!(Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::NoDisk)));
        azos_mm::pmm::freed_pages().len() - before
    };
    assert_eq!(empty(false), 1, "the command list page was not given back");
    assert_eq!(empty(true), 0, "the page of a port that would not stop was freed");
}

/// The firmware owns the HBA until it clears BOS: the OS sets OOS, waits, and only then resets.
/// Canary: drop `bios_handoff` (the model records a reset while the firmware still owns the HBA).
#[test]
fn the_hba_is_taken_from_the_firmware_before_it_is_reset() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| {
        m.cap2 = 1;
        m.bohc = 1;
    });
    let _hw = new_ahci(&m, false);
    m.with(|m| assert_eq!(m.bohc & 1, 0, "the firmware still owns the HBA"));
    expect(&m, 0);

    // A firmware that never lets go: refused, and still not reset.
    let m = Mock::new(1, 0, 16);
    m.with(|m| {
        m.cap2 = 1;
        m.bohc = 1;
        m.handoff_polls = u32::MAX;
    });
    assert!(matches!(Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Handoff)));
    m.with(|m| assert_eq!(m.resets, 0));
}

/// An HBA without 64-bit addressing gets only memory below 4 GiB: no low memory means no attach,
/// and every address it is given has a zero high half. A 64-bit HBA takes the high pages.
/// Canary: `dma_mask.min(0xFFFF_FFFF)` -> `dma_mask` in `attach` (the first attach then succeeds with high pages).
#[test]
fn an_hba_without_64bit_addressing_is_given_memory_below_4gib() {
    #[cfg(target_pointer_width = "64")]
    {
        let m = Mock::new(1, 0, 16);
        m.with(|m| m.cap &= !CAP_S64A);
        azos_mm::pmm::use_low_phys(false);
        let r = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS);
        assert!(matches!(r, Err(AhciError::NoMemory)), "a 32-bit HBA was given pages above 4 GiB");

        azos_mm::pmm::use_low_phys(true);
        let m = Mock::new(1, 0, 16);
        m.with(|m| m.cap &= !CAP_S64A);
        let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, BUDGETS).expect("low pages");
        azos_mm::pmm::use_low_phys(false);
        m.with(|m| {
            let p = &m.ports[0];
            assert_eq!((p.clbu, p.fbu), (0, 0));
        });
        let log = m.log();
        assert!(log[0].prds.iter().all(|&(pa, _)| pa < 1 << 32));
        drop(hw);

        // 64-bit capable: the high pages are fine.
        let m = Mock::new(1, 0, 16);
        let _hw = new_ahci(&m, false);
        expect(&m, 0);
    }
}

/// A read in every slot at once, each checked against the disk. Returns how many slots ran.
fn read_every_slot(hw: &Ahci<Mock>, m: &Mock) -> usize {
    let reads: Vec<(u64, u32)> = (0..hw.queue_counts().0 as u64).map(|i| (i * 16, 8)).collect();
    let tags: Vec<u8> = reads.iter().map(|&(lba, n)| start_read(hw, lba, n)).collect();
    assert_eq!(finish(hw, &tags), vec![HwStatus::Ok; tags.len()]);
    for (&t, &(lba, n)) in tags.iter().zip(&reads) {
        assert_eq!(take(hw, t, n), m.disk(lba as usize, n as usize), "slot {t}");
    }
    tags.len()
}

/// Behind a translating domain the HBA is given only mapped bus addresses
/// (command list, FIS area, tables and PRDs), and data moves both ways.
/// Canary `ahci-raw-addr-canary`.
#[test]
fn hba_sees_only_mapped_addresses() {
    let dom = Shifted::new(true);
    let m = Mock::ncq(1, 0, 4096, 32).behind(dom);
    let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS).expect("attach");
    let slots = read_every_slot(&hw, &m);
    let bytes: Vec<u8> = (0..8 * SECTOR).map(|i| (i % 253) as u8).collect();
    assert_eq!(run(&hw, &data_cmd(HwOp::Write, 3000, 8, &[&bytes])).0, HwStatus::Ok);
    assert_eq!(m.disk(3000, 8), bytes);
    assert_eq!(read(&hw, 3000, 8), (HwStatus::Ok, bytes));
    let (clb, fb) = m.with(|m| {
        let p = &m.ports[0];
        (p.clb as u64 | (p.clbu as u64) << 32, p.fb as u64 | (p.fbu as u64) << 32)
    });
    assert!(dom.mapped(clb, 1024) && dom.mapped(fb, 256), "command list {clb:#x}, FIS area {fb:#x}");
    let log = m.log();
    assert!(log.iter().all(|l| dom.mapped(l.ctba, 0x80 + 16 * l.prds.len())), "a command table outside the domain");
    assert!(log.iter().flat_map(|l| &l.prds).all(|&(bus, len)| dom.mapped(bus, len)), "a PRD outside the domain");
    let mut used: Vec<usize> = log.iter().map(|l| l.slot).collect();
    used.sort();
    used.dedup();
    assert_eq!(used.len(), slots, "every slot carried a command");
    expect(&m, 0);
    assert_eq!(dom.violations(), Vec::<String>::new());
}

/// The domain is enabled once, before the HBA first reaches memory.
/// Pages mapped after that are in place by the first command.
/// Canary `ahci-late-enable-canary`.
#[test]
fn enable_precedes_first_hba_dma() {
    let dom = Shifted::new(true);
    let m = Mock::ncq(1, 0, 4096, 32).behind(dom);
    let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS).expect("attach");
    assert_eq!(dom.enables(), 1);
    let at_enable = dom.maps_at_enable.load(Ordering::Relaxed);
    assert!(at_enable >= 1 && dom.maps() > at_enable, "slot pages mapped after enable: {at_enable} of {}", dom.maps());
    read_every_slot(&hw, &m);
    expect(&m, 0);
}

/// A bring-up that fails after mapping unmaps every run before it frees it, and frees exactly the pages it mapped.
/// Canary `ahci-free-mapped-canary`.
#[test]
fn failed_attach_unmaps_before_free() {
    let bring_up = |setup: fn(&mut Inner)| {
        let dom = Shifted::new(true);
        let m = Mock::new(1, 0, 16).behind(dom);
        m.with(setup);
        let before = azos_mm::pmm::freed_pages().len();
        let r = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS).err();
        let freed = azos_mm::pmm::freed_pages().len() - before;
        expect(&m, 0);
        assert!(dom.maps() > 0, "nothing was mapped");
        assert_eq!(dom.live(), 0, "mappings left after a failed bring-up");
        assert_eq!(dom.violations(), Vec::<String>::new());
        assert_eq!(freed, dom.mapped_pages.load(Ordering::Relaxed), "pages freed against pages mapped");
        r
    };
    assert!(matches!(bring_up(|m| m.ports[0].atapi = true), Some(AhciError::NoDisk)));
    assert!(matches!(bring_up(|m| m.fault = Fault::Hang), Some(AhciError::Identify(_))));
}

/// A 32-bit HBA whose bus lies past 4 GiB gets no address, whether or not `cpu_limit` knows the slide.
/// Nothing stays mapped. With 64-bit addressing both domains work. Canary `ahci-bus-limit-canary`.
#[test]
fn hba32_bus_stays_below_4gib() {
    for honest in [true, false] {
        azos_mm::pmm::use_low_phys(true);
        let dom = Shifted::new(honest);
        let m = Mock::new(1, 0, 16).behind(dom);
        m.with(|m| m.cap &= !CAP_S64A);
        let r = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS);
        azos_mm::pmm::use_low_phys(false);
        assert!(matches!(r, Err(AhciError::NoMemory)), "honest {honest}: a 32-bit HBA got {:?}", r.as_ref().err());
        m.with(|m| {
            let p = &m.ports[0];
            assert_eq!((p.clb, p.clbu, p.fb, p.fbu), (0, 0, 0, 0), "honest {honest}");
        });
        assert!(m.log().is_empty(), "honest {honest}");
        assert_eq!(dom.live(), 0, "honest {honest}: mappings left");
        assert_eq!(dom.maps() > 0, !honest, "only the lying domain reaches the bus-side check");
        assert_eq!(dom.violations(), Vec::<String>::new());
        expect(&m, 0);

        let dom = Shifted::new(honest);
        let m = Mock::new(1, 0, 16).behind(dom);
        let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS).expect("64-bit HBA");
        assert_eq!(read(&hw, 5, 2), (HwStatus::Ok, m.disk(5, 2)));
        expect(&m, 0);
    }
}

/// With `--features page-16k`, a DMA run asks for kernel frames and frees that same run in one call.
/// Canary `dma-pages-4k-unit-canary`.
#[test]
fn dma_frames_follow_the_granule() {
    use azos_dma::PageSource;
    for len in [4096usize, 3 * 4096, 64 * 1024 + 1] {
        let frames = len.div_ceil(azos_arch_api::PAGE_SIZE);
        let asked = azos_mm::pmm::asked_frames().len();
        let pa = azos_mm::dma_pages::DmaPages.alloc(len).expect("no run");
        assert_eq!(azos_mm::pmm::asked_frames()[asked..], [frames], "{len:#x} bytes");
        azos_mm::dma_pages::DmaPages.free(pa, len);
        assert_eq!(azos_mm::pmm::freed_runs().last(), Some(&(pa as usize, frames)), "{len:#x} bytes");
    }
}

/// The command list, the FIS area and every command table fit in two runs, and under a 16 KiB granule in the frames their bytes need, not in one
/// each. Every table is on one device page, aligned as the HBA wants, and carries a command. Canary `dma-frame-per-structure-canary`.
#[test]
fn structures_share_frames() {
    let dom = Shifted::new(true);
    let m = Mock::ncq(1, 0, 4096, 32).behind(dom);
    let before = azos_mm::pmm::asked_frames().len();
    let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, dom, false, BUDGETS).expect("attach");
    let asked = azos_mm::pmm::asked_frames()[before..].to_vec();
    let slots = read_every_slot(&hw, &m);
    let tables = &asked[..asked.len() - slots];
    assert!(asked[tables.len()..].iter().all(|n| n == &asked[tables.len()]), "one staging run per slot: {asked:?}");
    assert!(tables.len() <= 2, "runs of structures: {tables:?}");
    // One page holds the list, the FIS area and the first tables; the rest are tables.
    let table = (0x80 + 16 * XFER_PAGES).next_multiple_of(128);
    let pages = 1 + slots.saturating_sub((PAGE - 0x800) / table).div_ceil(PAGE / table);
    assert_eq!(tables.iter().sum::<usize>(), (pages * PAGE).div_ceil(azos_arch_api::PAGE_SIZE), "{pages} device pages");
    let mut at: Vec<u64> = m.log().iter().filter(|l| l.cmd == 0x60).map(|l| l.ctba).collect(); // READ FPDMA QUEUED
    at.sort();
    at.dedup();
    assert_eq!(at.len(), slots);
    for (i, &a) in at.iter().enumerate() {
        assert!(a % 128 == 0 && a % PAGE as u64 + table as u64 <= PAGE as u64, "table at {a:#x}");
        assert!(i == 0 || a - at[i - 1] >= table as u64, "tables at {:#x} and {a:#x} overlap", at[i - 1]);
    }
    expect(&m, 0);
    assert_eq!(dom.violations(), Vec::<String>::new());
}

/// Without a run for everything, a frame at a time; without a frame, what was got so far. Canary `dma-frame-per-structure-canary`.
#[test]
fn runs_fall_back_to_frames() {
    use crate::dma_pages::{in_runs, FRAME_PAGES};
    let try_with = |n: usize, largest: usize, total: usize| {
        let (mut runs, mut left) = (Vec::new(), total);
        let got = in_runs(n, |first, pages| {
            let fits = pages <= largest && pages <= left;
            if fits {
                left -= pages;
                runs.push((first, pages));
            }
            fits
        });
        (got, runs)
    };
    assert_eq!(try_with(21, 32, 64), (21, vec![(0, 21)]));
    let (got, runs) = try_with(21, FRAME_PAGES, 64);
    assert_eq!((got, runs.len()), (21, 21usize.div_ceil(FRAME_PAGES)));
    assert!(runs.windows(2).all(|w| w[0].0 + w[0].1 == w[1].0), "{runs:?}");
    assert_eq!(try_with(8, FRAME_PAGES, FRAME_PAGES).0, FRAME_PAGES.min(8));
    assert_eq!(try_with(0, 0, 0), (0, vec![]));
    assert_eq!(try_with(3, 0, 0), (0, vec![]));
}

/// A run whose map was refused goes back to the allocator. A `MaybeMapped` run does not,
/// and a mapped run comes back with its bus address.
/// Canary (by hand): free the run in `alloc_mapped` whatever `map` said.
#[test]
fn maybe_mapped_run_stays_out() {
    use crate::dma_pages::alloc_mapped;
    let dom = Shifted::new(true);
    let freed = |pa: u64| azos_mm::pmm::freed_pages().contains(&(pa as usize));
    for (why, back) in [(DmaError::MaybeMapped, false), (DmaError::TableFull, true)] {
        let mut asked = 0;
        let r = alloc_mapped(dom, u64::MAX, PAGE, |pa| {
            asked = pa;
            Err(why)
        });
        assert_eq!(r, Err(why));
        assert_eq!(freed(asked), back, "{why:?}: run at {asked:#x}");
    }
    let (pa, bus) = alloc_mapped(dom, u64::MAX, PAGE, |pa| dom.map(pa, PAGE, Direction::ToDevice)).expect("a run");
    assert_eq!((bus.0, freed(pa)), (pa + SHIFT, false));
    assert!(dom.mapped(bus.0, PAGE));
}

/// Each completion register read is ordered before the data the HBA wrote is read: bring-up, one command, and a queued one.
/// Canary: `io_rmb` dropped after the `PxCI` or the `PxSACT` read.
#[test]
fn completions_ordered_before_data() {
    use azos_dma::order::trace::{count, Barrier};
    let start = count(Barrier::IoRmb);
    let hw = new_ahci(&Mock::new(1, 0, 256), false);
    let up = count(Barrier::IoRmb);
    assert!(up > start, "the identify data");
    assert_eq!(read(&hw, 40, 1).0, HwStatus::Ok);
    assert_eq!(count(Barrier::IoRmb), up + 1, "PxCI");
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let hw = new_ahci(&Mock::ncq(1, 0, 256, 32), false);
    let up = count(Barrier::IoRmb);
    assert_eq!(read(&hw, 40, 1).0, HwStatus::Ok);
    assert_eq!(count(Barrier::IoRmb), up + 1, "PxSACT");
}

/// A read returns the disk's sectors across the bounce pages (13 sectors: a 4096 + 2560 PRDT), as READ DMA EXT.
/// Canary: `ATA_READ_DMA_EXT` -> `0x24`, or `copy_out` ignoring `off`.
#[test]
fn a_read_returns_the_disk_through_a_prdt_over_the_staging_pages() {
    let m = Mock::new(1, 0, 256);
    let hw = new_ahci(&m, false);
    let (st, data) = read(&hw, 40, 13);
    assert_eq!(st, HwStatus::Ok);
    assert_eq!(data, m.disk(40, 13));
    let l = &m.log()[1];
    assert_eq!((l.cmd, l.lba, l.count, l.write), (0x25, 40, 13, false));
    assert_eq!(l.prds.iter().map(|p| p.1).collect::<Vec<_>>(), vec![4096, 2560]);
    let (st, data) = read(&hw, 255, 1);
    assert_eq!((st, data), (HwStatus::Ok, m.disk(255, 1)));
    assert_eq!(m.log()[2].prds, vec![(m.log()[2].prds[0].0, 512)]);
    expect(&m, 0);
}

/// A write from segments that miss sector and page boundaries reaches the disk as WRITE DMA EXT with the write bit set.
/// Canary: `stage_in` advancing `off` by one segment too few, or `write` false in `build_command`.
#[test]
fn a_write_copies_its_segments_in_order_and_reaches_the_disk() {
    let m = Mock::new(1, 0, 256);
    let hw = new_ahci(&m, false);
    let bytes: Vec<u8> = (0..10 * SECTOR).map(|i| (i * 31 % 251) as u8).collect();
    let (a, rest) = bytes.split_at(700);
    let (b, c) = rest.split_at(3000);
    let (st, _) = run(&hw, &data_cmd(HwOp::Write, 100, 10, &[a, b, c]));
    assert_eq!(st, HwStatus::Ok);
    assert_eq!(m.disk(100, 10), bytes);
    let l = &m.log()[1];
    assert_eq!((l.cmd, l.lba, l.count, l.write), (0x35, 100, 10, true));
    assert_eq!(l.prds.iter().map(|p| p.1).collect::<Vec<_>>(), vec![4096, 1024]);
    let (st, back) = read(&hw, 100, 10);
    assert_eq!((st, back), (HwStatus::Ok, bytes));
    expect(&m, 0);
}

/// Only one command is in the HBA: the slot is `Busy` while held and free after `release`.
/// Canary: always returning `Tag(0)` fails the second claim's `Busy` assertion.
#[test]
fn one_command_is_in_the_device_at_a_time() {
    let m = Mock::new(1, 0, 1024);
    let hw = new_ahci(&m, false);
    assert!(matches!(hw.claim(), Claim::Tag(0)));
    assert!(matches!(hw.claim(), Claim::Busy));
    hw.release(0);
    assert!(matches!(hw.claim(), Claim::Tag(0)));
    // The driver refuses what the device cannot do, without touching it.
    let big = data_cmd(HwOp::Read, 0, XFER_SECTORS as u32 + 1, &[]);
    assert!(hw.start(0, &big).is_err());
    let past = data_cmd(HwOp::Read, 1020, 8, &[]);
    assert!(hw.start(0, &past).is_err());
    // No TRIM in this disk's IDENTIFY.
    assert!(hw.start(0, &HwCmd { op: HwOp::Discard, lba: 0, sectors: 8, fua: false, segs: &[] }).is_err());
    hw.release(0);
    // Nor a slot that was not claimed.
    assert!(hw.start(0, &data_cmd(HwOp::Read, 0, 1, &[])).is_err());
    assert_eq!(m.log().len(), 1, "only IDENTIFY ran");
    assert_eq!(hw.queue_counts().0, 1);
    expect(&m, 0);
}

/// The request layer cuts a transfer larger than one command into commands and reassembles them.
/// Canary: `max_sectors` larger than `XFER_SECTORS` in `caps` (the driver refuses the command).
#[test]
fn the_request_layer_cuts_a_big_transfer_into_commands() {
    let m = Mock::new(1, 0, 1024);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 2 + 5;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.read(hw, 10, 7, count, &mut buf).expect("read");
    assert_eq!(buf, m.disk(7, count as usize));
    let w: Vec<u8> = (0..buf.len()).map(|i| (i % 253) as u8).collect();
    q.write(hw, 10, 500, count, 0, &w).expect("write");
    assert_eq!(m.disk(500, count as usize), w);
    assert!(m.log().len() >= 1 + 3 + 3, "{} commands", m.log().len());
    expect(&m, 0);
}

/// A disk with FLUSH CACHE EXT is sent 0xEA with no data.
/// A disk without it is `Unsupported`, and the HBA is not touched.
/// Canary: `HwOp::Flush if self.flush_ext` -> `HwOp::Flush if true`
/// (the command is sent, the model aborts it, and the log shows it).
#[test]
fn flush_is_sent_where_the_disk_has_it_and_unsupported_where_it_does_not() {
    let m = Mock::new(1, 0, 16);
    let hw = new_ahci(&m, false);
    assert_eq!(flush(&hw), HwStatus::Ok);
    let l = m.log().last().unwrap().clone();
    assert_eq!((l.cmd, l.prds.len()), (0xEA, 0));
    assert_eq!(m.with(|m| m.flushes), 1);
    expect(&m, 0);

    // No flush command and the write cache off: nothing to flush.
    let m = Mock::new(1, 0, 16);
    m.with(|m| {
        m.flush_ext = false;
        m.write_cache = false;
    });
    let hw = new_ahci(&m, false);
    assert_eq!(flush(&hw), HwStatus::Unsupported);
    assert_eq!(m.log().len(), 1, "no command was sent for a flush the disk does not have");
    assert_eq!(read(&hw, 0, 1).0, HwStatus::Ok);
    expect(&m, 0);
}

/// An aborted FLUSH CACHE EXT is `Io`, not `Unsupported` (that would look like nothing to flush).
/// The port is restarted so the next command works.
/// Canary `ahci-flush-lie-canary` (the abort is `Unsupported` again).
#[test]
fn an_aborted_flush_is_an_io_error_and_the_port_carries_on() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| m.flush_aborts = true);
    let hw = new_ahci(&m, false);
    assert_eq!(flush(&hw), HwStatus::Io);
    assert_eq!(m.with(|m| m.stops[0]), 1, "the port was not restarted");
    assert_eq!(read(&hw, 3, 2).0, HwStatus::Ok);
    expect(&m, 0);
}

/// A disk without FLUSH CACHE EXT but with FLUSH CACHE (E7h) is flushed with E7h.
/// Canary `ahci-flush-lie-canary`: no command is sent and the flush is `Unsupported`.
#[test]
fn a_disk_with_only_the_28_bit_flush_is_flushed_with_it() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| {
        m.flush_ext = false;
        m.flush_e7 = true;
    });
    let hw = new_ahci(&m, false);
    let mut data = vec![0x6Bu8; SECTOR];
    data[0] = 1;
    let (st, _) = run(&hw, &data_cmd(HwOp::Write, 2, 1, &[&data]));
    assert_eq!(st, HwStatus::Ok);
    assert_eq!(m.durable(2, 1), vec![pattern(2); SECTOR], "the write is not durable before the flush");
    assert_eq!(flush(&hw), HwStatus::Ok);
    assert_eq!(m.log().last().unwrap().cmd, 0xE7);
    assert_eq!(m.durable(2, 1), data, "the flush did not reach the medium");
    expect(&m, 0);
}

/// A disk with a write cache and no flush command cannot be made durable, so the flush fails.
/// A disk with the cache off has nothing to flush. Canary `ahci-flush-lie-canary` (`Unsupported`).
#[test]
fn a_disk_with_a_write_cache_and_no_flush_command_fails_the_flush() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| m.flush_ext = false);
    let hw = new_ahci(&m, false);
    assert_eq!(flush(&hw), HwStatus::Io);
    assert_eq!(m.log().len(), 1, "no command was sent for a flush the disk does not have");
    assert_eq!(read(&hw, 0, 1).0, HwStatus::Ok);
    expect(&m, 0);
}

/// A task file error fails that command (`Medium`: the model sets UNC), the driver restarts the port, and the next read works.
/// The disk is not dead. Canary: `restart_port` returning `true` at entry (commands stay ignored,
/// and the next read times out and kills the driver).
#[test]
fn a_port_error_fails_the_command_and_the_port_is_restarted() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::TaskFile);
    let (st, _) = read(&hw, 8, 4);
    assert_eq!(st, HwStatus::Medium);
    assert!(!hw.is_dead());
    m.with(|m| {
        assert_eq!(m.stops[0], 1);
        assert!(m.ports[0].running && !m.ports[0].halted);
        assert_eq!(m.ports[0].is, 0, "PxIS was left set");
        assert_eq!(m.ports[0].serr, 0, "PxSERR was left set");
    });
    let (st, data) = read(&hw, 8, 4);
    assert_eq!((st, data), (HwStatus::Ok, m.disk(8, 4)));
    expect(&m, 0);
}

fn records() -> Vec<(Class, Action, u64)> {
    crate::recovery_records::taken()
        .into_iter()
        .map(|(c, device, a, d)| {
            assert_eq!(device, "ahci", "the record names another device");
            (c, a, d)
        })
        .collect()
}

/// A command the disk never answers ends `Timeout`. The driver resets the HBA, which stops its DMA,
/// brings the same disk back on the same memory, and records `block-timeout` action 2 for that sector.
/// Canary: `resets: 0` (Kconfig `DEVICE_TIMEOUT_RESETS=0`) or drop `reset_after_timeout`
/// (the claim answers `Busy`, or the engine stays stopped).
#[test]
fn a_command_past_its_budget_resets_the_hba_once_and_the_disk_carries_on() {
    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::Hang);
    let (st, _) = read(&hw, 5, 1);
    assert_eq!(st, HwStatus::Timeout);
    assert!(!hw.is_dead(), "one timeout latched the disk dead");
    assert_eq!(hw.resets(), 1);
    m.with(|m| {
        assert_eq!(m.resets, 2, "bring-up reset, then the timeout's reset");
        assert!(m.ports[0].running, "the port's engine was not started again");
    });
    let (st, data) = read(&hw, 3, 2);
    assert_eq!(st, HwStatus::Ok, "the disk did not carry on after the reset");
    assert_eq!(data, m.disk(3, 2));
    assert_eq!(records(), vec![(Class::Block, Action::Reset, 5)]);
    expect(&m, 0);
}

/// A second timeout finds the reset spent: the driver resets the HBA, latches dead,
/// refuses later claims, and records the latch (`block-timeout` action 5).
/// With `resets: 0` the first timeout does the same, because that budget is what a board configures.
/// Canary: make `Recovery::timed_out` reset forever (drop the `spent` test), or drop the `dead` check in `claim`.
#[test]
fn a_second_timeout_latches_the_driver_dead_and_says_so() {
    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::Hang);
    assert_eq!(read(&hw, 1, 1).0, HwStatus::Timeout);
    assert!(!hw.is_dead());
    m.with(|m| m.fault = Fault::Hang);
    assert_eq!(read(&hw, 7, 1).0, HwStatus::Timeout);
    assert!(hw.is_dead(), "a second timeout was reset again");
    m.with(|m| {
        assert_eq!(m.resets, 3, "bring-up, the first timeout's reset, the latch's reset");
        assert!(!m.ports[0].running, "the HBA still runs its engine");
    });
    assert!(matches!(hw.claim(), Claim::Dead));
    assert!(hw.start(0, &data_cmd(HwOp::Read, 0, 1, &[])).is_err());
    assert_eq!(records(), vec![(Class::Block, Action::Reset, 1), (Class::Block, Action::Latched, 7)]);
    expect(&m, 0);

    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, Budgets { latch: Latch::ResetsWithin { resets: 0, window_s: 0 }, ..BUDGETS }).expect("attach");
    m.with(|m| m.fault = Fault::Hang);
    assert_eq!(read(&hw, 2, 1).0, HwStatus::Timeout);
    assert!(hw.is_dead(), "with no reset to give, the first timeout must latch");
    assert_eq!(hw.resets(), 0);
    assert!(matches!(hw.claim(), Claim::Dead));
    assert_eq!(records(), vec![(Class::Block, Action::Latched, 2)]);
    expect(&m, 0);
}

/// The rule the disks have by default: a timeout that a reset cures costs its command, however many came before.
/// Then two in a row with nothing read between them: the disk is given up, and the IDENTIFY of the reset is no answer.
/// Mutations: `Recovery::new(.., 1, 0)` in `attach`, or drop `answered` in `count_ok` (the second timeout latches); call `answered` in `exec_polled` (it never does).
#[test]
fn a_disk_the_reset_brings_back_is_not_given_up() {
    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, Budgets { latch: Latch::ResetsInRow(1), ..BUDGETS }).expect("attach");
    for lba in [1, 7, 9] {
        m.with(|m| m.fault = Fault::Hang);
        assert_eq!(read(&hw, lba, 1).0, HwStatus::Timeout);
        assert!(!hw.is_dead());
        assert_eq!(read(&hw, lba, 1), (HwStatus::Ok, m.disk(lba as usize, 1)));
    }
    for lba in [20, 21] {
        m.with(|m| m.fault = Fault::Hang);
        assert_eq!(read(&hw, lba, 1).0, HwStatus::Timeout);
    }
    assert!(hw.is_dead(), "reset for ever");
    assert_eq!(records(), [(Action::Reset, 1), (Action::Reset, 7), (Action::Reset, 9), (Action::Reset, 20), (Action::Latched, 21)]
        .map(|(action, lba)| (Class::Block, action, lba)));
    expect(&m, 0);
}

/// A reset that finds a different disk (another size) latches dead and records `ResetFailed` (action 6).
/// It does not serve a disk the layer sized for another one.
/// Canary: drop the `id == self.ident` check in `same_disk_started`.
#[test]
fn a_reset_that_finds_another_disk_latches_dead() {
    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| {
        m.fault = Fault::Hang;
        m.disk.truncate(32 * SECTOR);
    });
    assert_eq!(read(&hw, 4, 1).0, HwStatus::Timeout);
    assert!(hw.is_dead());
    assert!(matches!(hw.claim(), Claim::Dead));
    assert_eq!(records(), vec![(Class::Block, Action::ResetFailed, 4)]);
}

/// A transfer that moved fewer bytes than the PRDT named is an error, even though the HBA reported success.
/// Canary: drop the `moved != bytes` check in `outcome`.
#[test]
fn a_short_transfer_is_an_error() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::ShortCount);
    assert_eq!(read(&hw, 0, 4).0, HwStatus::Io);
    assert_eq!(read(&hw, 0, 4).0, HwStatus::Ok);
    expect(&m, 0);
}

/// Claim a slot and start a read of `sectors` at `lba`.
fn start_read(hw: &Ahci<Mock>, lba: u64, sectors: u32) -> u8 {
    let Claim::Tag(t) = hw.claim() else { panic!("no free slot") };
    hw.start(t, &data_cmd(HwOp::Read, lba, sectors, &[])).expect("start");
    t
}

/// The data of a finished read in slot `tag`, and the slot released.
fn take(hw: &Ahci<Mock>, tag: u8, sectors: u32) -> Vec<u8> {
    let mut data = vec![0u8; sectors as usize * SECTOR];
    hw.copy_out(tag, 0, &mut data);
    hw.release(tag);
    data
}

fn cmds(m: &Mock) -> Vec<u8> {
    m.log().iter().map(|l| l.cmd).collect()
}

/// Queued commands put the sector count in Features (bytes 3 and 11) and the tag in Count bits 7:3.
/// READ LOG EXT names the log in LBA 7:0 and the sectors in Count.
/// Canary: `(tag & 0x1F) << 3` -> `tag & 0x1F` in `fpdma_fis`, or leave the count in bytes 12-13.
#[test]
fn the_queued_command_fis_carries_the_count_in_features_and_the_tag_in_count() {
    assert_eq!(
        fpdma_fis(false, 0x0000_0123_4567_89AB, 0x0102, 5, false),
        [0x27, 0x80, 0x60, 0x02, 0xAB, 0x89, 0x67, 0x40, 0x45, 0x23, 0x01, 0x01, 5 << 3, 0, 0, 0, 0, 0, 0, 0]
    );
    let w = fpdma_fis(true, 7, 65536, 31, false);
    assert_eq!((w[2], w[3], w[7], w[11], w[12]), (0x61, 0, 0x40, 0, 31 << 3));
    // FUA is the Device register's bit 7, beside the LBA bit.
    assert_eq!(fpdma_fis(true, 7, 1, 0, true)[7], 0xC0);
    assert_eq!(&read_log_fis(0x10, 1)[..14], &[0x27, 0x80, 0x2F, 0, 0x10, 0, 0, 0x40, 0, 0, 0, 0, 1, 0]);
}

/// Word 76 bit 8 advertises NCQ. Word 75 bits 4:0 encode queue depth minus one.
/// Word 76 values 0 and FFFFh indicate an unimplemented word.
/// The depth is the least of the disk, the HBA's slots and `AHCI_NCQ_DEPTH`, or 1 when either side does not queue.
/// Canaries: drop `w76_valid` (FFFFh then reads as NCQ); drop the `CAP_SNCQ` test in `queue_depth`.
#[test]
fn the_queue_depth_is_the_disks_the_hbas_and_the_configured_whichever_is_least() {
    let mut w = ident_words();
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 0);
    w[76] = 0x0106;
    w[75] = 31;
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 32);
    w[75] = 7;
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 8);
    assert!(!decode_identify(&w).unwrap().priority);
    w[76] |= 1 << 12;
    assert!(decode_identify(&w).unwrap().priority);
    w[76] = 0xFFFF;
    let id = decode_identify(&w).unwrap();
    assert_eq!((id.ncq_depth, id.priority), (0, false), "word 76 not implemented");
    let id = |d| Ident { sectors: 1, block_shift: 9, flush_ext: true, flush: false, write_cache: true, ncq_depth: d, fua: false, trim: false, ..Ident::default() };
    let cap = |slots: u32, sncq: bool| (slots - 1) << 8 | if sncq { CAP_SNCQ } else { 0 };
    assert_eq!(queue_depth(cap(32, true), &id(32)), MAX_SLOTS);
    assert_eq!(queue_depth(cap(32, true), &id(8)), 8.min(MAX_SLOTS));
    assert_eq!(queue_depth(cap(4, true), &id(32)), 4.min(MAX_SLOTS));
    assert_eq!(queue_depth(cap(32, false), &id(32)), 1, "the HBA does not queue");
    assert_eq!(queue_depth(cap(32, true), &id(0)), 1, "the disk does not queue");
}

/// A disk or an HBA without NCQ gets one slot and READ DMA EXT. With both, the disk's depth is how many claims succeed.
/// Canary: `queue_depth` ignoring `CAP_SNCQ` (the disk behind an HBA without NCQ is sent FPDMA commands).
#[test]
fn a_disk_or_an_hba_without_ncq_gets_one_command_at_a_time() {
    let m = Mock::new(1, 0, 64);
    m.with(|m| m.cap |= CAP_SNCQ);
    let hw = new_ahci(&m, false);
    assert_eq!(hw.queue_counts().0, 1);
    assert_eq!(read(&hw, 3, 2), (HwStatus::Ok, m.disk(3, 2)));
    assert_eq!(m.log()[1].cmd, 0x25);
    expect(&m, 0);

    let m = Mock::ncq(1, 0, 64, 32);
    m.with(|m| m.cap &= !CAP_SNCQ);
    let hw = new_ahci(&m, false);
    assert_eq!(hw.queue_counts().0, 1);
    assert_eq!(read(&hw, 3, 2), (HwStatus::Ok, m.disk(3, 2)));
    assert_eq!(m.log()[1].cmd, 0x25);
    expect(&m, 0);

    let m = Mock::ncq(1, 0, 64, 8);
    let hw = new_ahci(&m, false);
    let depth = 8.min(MAX_SLOTS);
    assert_eq!(hw.queue_counts().0, depth);
    for t in 0..depth {
        assert!(matches!(hw.claim(), Claim::Tag(x) if x as usize == t));
    }
    assert!(matches!(hw.claim(), Claim::Busy));
    expect(&m, 0);
}

/// A disk that takes priorities is told of the urgent command, and a slot is there for it however many ordinary ones are sent.
#[test]
fn urgent_command_is_marked() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let sent = |priority: bool, urgent: bool| {
        let m = Mock::ncq(1, 0, 64, 32);
        m.with(|m| m.priority = priority);
        let hw = new_ahci(&m, false);
        let mut taken = 0;
        while let Claim::Tag(_) = hw.claim() {
            taken += 1;
        }
        let tag = if urgent { hw.claim_urgent() } else { hw.claim() };
        let Claim::Tag(tag) = tag else { return (taken, None) };
        hw.start(tag, &HwCmd { op: HwOp::Read, lba: 3, sectors: 1, fua: false, segs: &[] }).unwrap();
        (taken, Some(m.log().last().unwrap().prio))
    };
    let on = azos_limits::BLK_DEVICE_PRIORITY;
    assert_eq!(sent(false, true), (MAX_SLOTS, None), "the disk says nothing of priorities");
    assert_eq!(sent(true, true), if on { (MAX_SLOTS - 1, Some(0b10)) } else { (MAX_SLOTS, None) });
    assert_eq!(sent(true, false).1, None);
    let m = Mock::ncq(1, 0, 64, 32);
    m.with(|m| m.priority = true);
    let hw = new_ahci(&m, false);
    assert_eq!(read(&hw, 3, 1).0, HwStatus::Ok);
    assert_eq!(m.log().last().unwrap().prio, 0, "an ordinary command says nothing");
    // The mark goes with the command, not with the slot.
    if let Claim::Tag(t) = hw.claim_urgent() {
        hw.release(t);
    }
    assert_eq!(read(&hw, 3, 1).0, HwStatus::Ok);
    assert_eq!(m.log().last().unwrap().prio, 0);
}

/// Over a disk that queues, a large read and write reach the disk as FPDMA commands with more than one in flight.
/// Canary: drop `p.wr(P_SACT, bit)` in `kick` (a queued command without its bit), or `claim` answering only slot 0.
#[test]
fn with_ncq_several_commands_are_in_the_disk_at_once() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 4096, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.queue_counts().0, MAX_SLOTS);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 8 + 5;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.read(hw, 10, 7, count, &mut buf).expect("read");
    assert_eq!(buf, m.disk(7, count as usize));
    let w: Vec<u8> = (0..buf.len()).map(|i| (i % 251) as u8).collect();
    q.write(hw, 10, 1000, count, 0, &w).expect("write");
    assert_eq!(m.disk(1000, count as usize), w);
    let log = m.log();
    assert!(log[1..].iter().all(|l| l.queued && (l.cmd == 0x60) != l.write), "{:?}", cmds(&m));
    let deepest = m.with(|m| m.max_in_flight);
    assert!(deepest >= 2, "at most {deepest} command(s) in the disk at once");
    assert!(hw.queue_counts().1 >= 2);
    expect(&m, 0);
}

/// Queued commands may finish newest-first, and each slot still gets its own sectors.
/// A queued command leaves `PxCI` before it is over and has no byte count, so the end is `PxSACT` alone.
/// Canaries: `st.queued & !p.rd(P_SACT)` -> `st.queued & !p.rd(P_CI)` (data not there yet);
/// apply the `PRDBC` check to queued commands (every one `Io`).
#[test]
fn queued_commands_end_out_of_order_each_with_its_own_data() {
    host_needs!(MAX_SLOTS >= 4, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 512, 32);
    m.with(|m| m.lifo = true);
    let hw = new_ahci(&m, false);
    let reads = [(10u64, 3u32), (100, 8), (200, 1), (300, 16)];
    let tags: Vec<u8> = reads.iter().map(|&(lba, n)| start_read(&hw, lba, n)).collect();
    assert_eq!(m.with(|m| m.ports[0].sact), 0xF, "four queued commands in the disk");
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Ok; 4]);
    for (&t, &(lba, n)) in tags.iter().zip(&reads) {
        assert_eq!(take(&hw, t, n), m.disk(lba as usize, n as usize), "slot {t}");
    }
    expect(&m, 0);
}

/// A command that is not queued waits until the queued ones finish, and a command started after it waits for it.
/// Canary: drop `(!c.queued && st.queued != 0)` in `kick` (the flush is issued with `PxSACT` set).
#[test]
fn a_flush_waits_for_the_queue_to_drain_and_what_follows_waits_for_it() {
    host_needs!(MAX_SLOTS >= 5, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.latency = 4);
    let hw = new_ahci(&m, false);
    let mut tags: Vec<u8> = (0..3).map(|i| start_read(&hw, 8 * i, 2)).collect();
    let Claim::Tag(f) = hw.claim() else { panic!() };
    hw.start(f, &HwCmd { op: HwOp::Flush, lba: 0, sectors: 0, fua: false, segs: &[] }).unwrap();
    tags.push(f);
    tags.push(start_read(&hw, 64, 1));
    assert_eq!(&cmds(&m)[1..], &[0x60, 0x60, 0x60], "the flush went into a busy queue");
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Ok; 5]);
    assert_eq!(&cmds(&m)[1..], &[0x60, 0x60, 0x60, 0xEA, 0x60]);
    expect(&m, 0);
}

/// An NCQ error fails the tag the error log names and issues the others again.
/// The one that already finished is not resent.
/// The model refuses any command but READ LOG EXT of log 10h until that log is read.
/// Canaries: skip the log (queued commands go out in the error state); `culprit = log.held` (every command fails);
/// read the tag from the log's byte 1.
#[test]
fn an_ncq_error_fails_the_tag_the_log_names_and_issues_the_others_again() {
    host_needs!(MAX_SLOTS >= 4, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.bad.push(40));
    let hw = new_ahci(&m, false);
    // The bad read is tag 1, so the first ends before the error and the log names a tag other than 0.
    let reads = [(50u64, 2u32), (40, 2), (60, 4), (70, 1)];
    let tags: Vec<u8> = reads.iter().map(|&(lba, n)| start_read(&hw, lba, n)).collect();
    let st = finish(&hw, &tags);
    assert_eq!(st, vec![HwStatus::Ok, HwStatus::Medium, HwStatus::Ok, HwStatus::Ok]);
    for (i, (&t, &(lba, n))) in tags.iter().zip(&reads).enumerate() {
        if i != 1 {
            assert_eq!(take(&hw, t, n), m.disk(lba as usize, n as usize), "slot {t}");
        }
    }
    hw.release(tags[1]);
    assert!(!hw.is_dead());
    assert_eq!(m.with(|m| m.log_reads), 1);
    let c = cmds(&m);
    let at = c.iter().position(|&x| x == 0x2F).expect("no READ LOG EXT");
    assert_eq!(c[1..at], [0x60; 4]);
    assert_eq!(c[at + 1..], [0x60; 2], "the two the error stopped issued again");
    m.with(|m| assert_eq!(m.stops[0], 1, "the port was restarted"));
    assert_eq!(read(&hw, 80, 2), (HwStatus::Ok, m.disk(80, 2)));
    expect(&m, 0);
}

/// A command that two NCQ errors stopped is issued again once, then fails, including a good read stopped twice.
/// Canary: drop the `retried` test in `ncq_log_step` (the good read is sent a third time and ends `Ok`).
#[test]
fn a_command_two_ncq_errors_stopped_fails() {
    host_needs!(MAX_SLOTS >= 3, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.bad.extend([10, 20]));
    let hw = new_ahci(&m, false);
    let tags: Vec<u8> = [10u64, 20, 30].iter().map(|&lba| start_read(&hw, lba, 1)).collect();
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Medium, HwStatus::Medium, HwStatus::Io], "only the read stopped twice was not named");
    assert_eq!(m.with(|m| m.log_reads), 2);
    for t in tags {
        hw.release(t);
    }
    assert!(!hw.is_dead());
    expect(&m, 0);
}

/// Reap for `ms` milliseconds, as a waiting layer does, so the model's polls advance time.
/// No command may complete during that wait.
fn reap_for(hw: &Ahci<Mock>, ms: u64) {
    let mut out = [HwDone { tag: 0, status: HwStatus::Ok, again: false }; HW_TAGS_MAX];
    let t0 = crate::clint::Instant::now();
    while t0.elapsed().as_millis() < ms as u128 {
        assert_eq!(hw.reap(&mut out), 0, "a command ended early: {:?}", out[0]);
        crate::clint::sleep(std::time::Duration::from_millis(1));
    }
}

/// A queued command past its budget resets the HBA once: that command ends `Timeout`, and the others
/// the reset abandoned end `Reset` and are not issued again. The disk still queues.
/// Canaries include ending the other commands with `Io`, reissuing them, or latching dead on the first timeout.
#[test]
fn an_ncq_command_past_its_budget_resets_once_and_the_others_end_reset() {
    host_needs!(MAX_SLOTS >= 3, "CONFIG_AHCI_NCQ_DEPTH=32");
    crate::recovery_records::listen();
    let m = Mock::ncq(1, 0, 256, 32);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::Hang);
    let late = start_read(&hw, 9, 1);
    // The others half a budget later: still inside theirs when it runs out.
    reap_for(&hw, BUDGETS.io_us / 2000);
    let others = [start_read(&hw, 20, 2), start_read(&hw, 30, 1)];
    let issued = m.with(|m| m.issued);
    let st = finish(&hw, &[late, others[0], others[1]]);
    assert_eq!(st, vec![HwStatus::Timeout, HwStatus::Reset, HwStatus::Reset]);
    for t in [late, others[0], others[1]] {
        hw.release(t);
    }
    assert!(!hw.is_dead(), "one timeout latched the disk dead");
    assert_eq!(hw.resets(), 1);
    assert_eq!(m.with(|m| m.resets), 2, "bring-up reset, then the timeout's reset");
    assert_eq!(m.with(|m| m.issued), issued + 1, "only IDENTIFY after the reset: the others were issued again");
    assert_eq!(records(), vec![(Class::Block, Action::Reset, 9)]);
    assert_eq!(hw.queue_counts().0, MAX_SLOTS);
    let tags: Vec<u8> = [40u64, 50].iter().map(|&lba| start_read(&hw, lba, 1)).collect();
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Ok; 2]);
    assert_eq!(take(&hw, tags[0], 1), m.disk(40, 1));
    assert_eq!(take(&hw, tags[1], 1), m.disk(50, 1));
    assert!(cmds(&m).ends_with(&[0xEC, 0x60, 0x60]), "{:?}", cmds(&m));
    expect(&m, 0);
}

/// An interface error with commands queued stops the engine, not the disk's queue, so the driver
/// resets the link before reusing the tags and ends those commands `Reset`.
/// Canary `ahci-no-link-reset-canary`: the plain engine restart, the commands end `Io`,
/// and the next two reads meet the disk's old tags.
#[test]
fn an_interface_error_with_commands_queued_resets_the_disk_before_tags_are_reused() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 64, 4);
    let hw = new_ahci(&m, false);
    let first = [start_read(&hw, 4, 1), start_read(&hw, 9, 2)];
    assert_eq!(m.with(|m| m.ports[0].pending.len()), 2, "both commands are in the disk");
    m.raise(IS_IFS);
    assert_eq!(finish(&hw, &first), vec![HwStatus::Reset; 2]);
    for t in first {
        hw.release(t);
    }
    assert!(!hw.is_dead());
    assert_eq!(m.with(|m| m.comresets), 1, "the disk was not reset through the link");
    let again = [start_read(&hw, 4, 1), start_read(&hw, 9, 2)];
    assert_eq!(finish(&hw, &again), vec![HwStatus::Ok; 2]);
    assert_eq!(take(&hw, again[0], 1), m.disk(4, 1));
    assert_eq!(take(&hw, again[1], 2), m.disk(9, 2));
    expect(&m, 0);
}

/// ICRC in the error register blames the cable: the link is reset and the command ends `Reset`, which the request layer sends again.
/// What a queued one stopped goes out by itself once the link is back.
/// Canary `ahci-crc-as-disk-canary`: the command ends `Io`, for good, and the link is left as it was.
#[test]
fn an_interface_crc_error_resets_the_link_and_may_be_retried() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.crc.push(8));
    assert_eq!(read(&hw, 8, 4).0, HwStatus::Reset);
    assert_eq!(m.with(|m| m.comresets), 1, "the link was not reset");
    assert!(!hw.is_dead());
    assert_eq!(read(&hw, 8, 4), (HwStatus::Ok, m.disk(8, 4)));
    expect(&m, 0);
    host_needs!(MAX_SLOTS >= 3, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 256, 32);
    let hw = new_ahci(&m, false);
    m.with(|m| m.crc.push(40));
    let tags = [start_read(&hw, 40, 2), start_read(&hw, 60, 4), start_read(&hw, 70, 1)];
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Reset, HwStatus::Ok, HwStatus::Ok]);
    assert_eq!(m.with(|m| (m.comresets, m.log_reads)), (1, 1));
    assert_eq!(take(&hw, tags[1], 4), m.disk(60, 4));
    assert_eq!(take(&hw, tags[2], 1), m.disk(70, 1));
    hw.release(tags[0]);
    assert!(!hw.is_dead());
    expect(&m, 0);
}

/// The link sleeps only where the build, the HBA and the disk all say so, never deeper than Partial, and a reset of a sleeping link finds the disk and leaves it awake.
#[test]
fn sleeping_link_survives_its_reset() {
    let port = |m: &Mock| m.with(|m| (m.ports[0].cmd & (CMD_ALPE | CMD_ASP), m.ports[0].sctl >> 8 & 0xF));
    let up = |build: bool, hba: bool, disk: bool| {
        let m = Mock::new(1, 0, 64);
        m.with(|m| {
            m.cap |= if hba { CAP_SALP } else { 0 };
            m.link_sleep = disk;
        });
        let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &COHERENT, false, Budgets { link_sleeps: build, ..BUDGETS }).expect("attach");
        (m, hw)
    };
    for (build, hba, disk) in [(false, true, true), (true, false, true), (true, true, false)] {
        assert_eq!(port(&up(build, hba, disk).0), (0, 0), "{build} {hba} {disk}");
    }
    let (m, hw) = up(true, true, true);
    assert_eq!(port(&m), (CMD_ALPE, 2));
    assert_eq!(read(&hw, 3, 2), (HwStatus::Ok, m.disk(3, 2)));
    m.with(|m| m.crc.push(8));
    assert_eq!(read(&hw, 8, 4).0, HwStatus::Reset);
    assert!(!hw.is_dead(), "a sleeping link was taken for one that is down");
    assert_eq!(port(&m).0, 0);
    assert_eq!(read(&hw, 8, 4), (HwStatus::Ok, m.disk(8, 4)));
    expect(&m, 0);
}

/// Where `GHC.HR` does not reset the disk, the driver resets the link itself so the abandoned tags can be reused.
/// Canary `ahci-no-hr-comreset-canary`: the reset trusts `GHC.HR`, and the reads after it meet the disk's old tags.
#[test]
fn a_timeout_reset_resets_the_disk_where_the_hba_reset_does_not() {
    host_needs!(MAX_SLOTS >= 3, "CONFIG_AHCI_NCQ_DEPTH=32");
    crate::recovery_records::listen();
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.hr_comresets = false);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::Hang);
    let late = start_read(&hw, 9, 1);
    reap_for(&hw, BUDGETS.io_us / 2000);
    let others = [start_read(&hw, 20, 2), start_read(&hw, 30, 1)];
    let st = finish(&hw, &[late, others[0], others[1]]);
    assert_eq!(st, vec![HwStatus::Timeout, HwStatus::Reset, HwStatus::Reset]);
    for t in [late, others[0], others[1]] {
        hw.release(t);
    }
    assert!(!hw.is_dead());
    assert_eq!(m.with(|m| m.comresets), 1);
    let tags: Vec<u8> = [40u64, 50, 60].iter().map(|&lba| start_read(&hw, lba, 1)).collect();
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Ok; 3]);
    for (t, lba) in tags.iter().zip([40usize, 50, 60]) {
        assert_eq!(take(&hw, *t, 1), m.disk(lba, 1));
    }
    expect(&m, 0);
}

/// An error that halted the engine while idle is cleared before the next command.
/// Otherwise that command spends the one timeout reset.
/// Canary `ahci-idle-error-canary`.
#[test]
fn an_error_that_halted_the_engine_while_idle_is_cleared_before_the_next_command() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.raise(IS_TFES);
    let (st, data) = read(&hw, 6, 2);
    assert_eq!((st, data), (HwStatus::Ok, m.disk(6, 2)));
    assert_eq!(m.with(|m| m.resets), 1, "the read spent the timeout reset");
    assert_eq!(m.with(|m| m.stops[0]), 1);
    expect(&m, 0);
}

/// The port restart after a fatal error does not hold the lock that `start` and `reap` take,
/// so another caller is answered at once and its command is issued once the port is back.
/// Canary `ahci-restart-locked-canary`: the restart runs under the lock and the caller waits
/// (the test reports it, it does not hang).
#[test]
fn a_port_restart_does_not_hold_the_lock_of_the_other_callers() {
    host_needs!(MAX_SLOTS >= 3, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 64, 4);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    let first = [start_read(hw, 4, 1), start_read(hw, 9, 1)];
    m.raise(IS_IFS);
    let blocked = Arc::new(Mutex::new(None));
    let spawned = Arc::new(Mutex::new(None));
    let (m2, b2, s2) = (m.clone(), blocked.clone(), spawned.clone());
    let mut fired = false;
    *m.1.lock().unwrap() = Some(Box::new(move |off| {
        if off != P_BASE + P_SSTS || fired || m2.with(|i| i.comresets) == 0 {
            return;
        }
        fired = true;
        let (tx, rx) = std::sync::mpsc::channel();
        *s2.lock().unwrap() = Some(std::thread::spawn(move || {
            let Claim::Tag(t) = hw.claim() else { panic!("no free slot") };
            hw.start(t, &data_cmd(HwOp::Read, 20, 1, &[])).expect("start");
            let _ = tx.send(());
            t
        }));
        *b2.lock().unwrap() = Some(rx.recv_timeout(std::time::Duration::from_millis(150)).is_err());
    }));
    assert_eq!(finish(hw, &first), vec![HwStatus::Reset; 2]);
    let other = spawned.lock().unwrap().take().expect("the other caller never ran").join().unwrap();
    assert_eq!(*blocked.lock().unwrap(), Some(false), "a caller of start waited for the port restart");
    assert_eq!(finish(hw, &[other]), vec![HwStatus::Ok]);
    assert_eq!(take(hw, other, 1), m.disk(20, 1));
    expect(&m, 0);
}

/// Reading `PxCI` completes the flush and sets ERR. Reading the task file afterward sees the error.
/// The halted engine is restarted for the next read.
/// Canary `ahci-tfd-first-canary`: the flush is `Ok`.
#[test]
fn a_command_that_fails_as_it_is_looked_at_is_not_ok() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| {
        m.flush_aborts = true;
        m.ci_clears_on_tfes = true;
    });
    let hw = new_ahci(&m, false);
    assert_eq!(flush(&hw), HwStatus::Io);
    assert_eq!(read(&hw, 1, 1).0, HwStatus::Ok);
    expect(&m, 0);
}

/// The interrupt handler does not touch the port during the timeout reset's IDENTIFY, so a task file
/// error raised on that `PxIS` poll stays for the IDENTIFY. A cause the handler stole would time out.
/// Canary `ahci-irq-in-reset-canary`: the handler reads and clears `PxIS`.
#[test]
fn the_interrupt_handler_does_not_read_the_port_while_it_is_reset() {
    crate::recovery_records::listen();
    let m = Mock::new(1, 0, 64);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    let kept = Arc::new(Mutex::new(None));
    let (m2, k2) = (m.clone(), kept.clone());
    *m.1.lock().unwrap() = Some(Box::new(move |off| {
        if off != P_BASE + P_IS || m2.with(|i| i.resets) != 2 || k2.lock().unwrap().is_some() {
            return;
        }
        m2.with(|i| i.ports[0].is |= IS_TFES);
        hw.irq();
        *k2.lock().unwrap() = Some(m2.with(|i| i.ports[0].is & IS_TFES != 0));
    }));
    m.with(|m| m.fault = Fault::Hang);
    assert_eq!(read(hw, 5, 1).0, HwStatus::Timeout);
    assert_eq!(*kept.lock().unwrap(), Some(true), "the handler cleared the cause the reset's IDENTIFY looks for");
}

/// A PRDT entry holds 1 byte to 4 MiB. A length of 0, which would underflow the count, or past 4 MiB is refused.
/// Canary `ahci-no-guards-canary`.
#[test]
fn a_prd_entry_refuses_a_length_it_cannot_hold() {
    assert_eq!(prd_entry(0x1000, 0), None);
    assert_eq!(prd_entry(0x1000, (1 << 22) + 1), None);
    assert_eq!(prd_entry(0x1000, 1 << 22).unwrap()[3], (1 << 22) - 1);
}

/// FUA belongs to a write: a flush or a discard that carries it is refused, and not counted as a FUA write.
/// Canary `ahci-no-guards-canary`.
#[test]
fn fua_on_a_flush_or_a_discard_is_refused() {
    let m = Mock::new(1, 0, 64);
    m.with(|m| {
        m.trim = true;
        m.fua = true;
    });
    let hw = new_ahci(&m, false);
    let Claim::Tag(t) = hw.claim() else { panic!("no slot") };
    assert!(hw.start(t, &HwCmd { op: HwOp::Flush, lba: 0, sectors: 0, fua: true, segs: &[] }).is_err());
    assert!(hw.start(t, &HwCmd { op: HwOp::Discard, lba: 4, sectors: 8, fua: true, segs: &[] }).is_err());
    hw.release(t);
    assert_eq!(hw.queue_counts().2, 0);
    assert_eq!(m.log().len(), 1, "a command reached the HBA");
}

/// `release` and `copy_out` ignore a tag past the slots or a copy past the staging pages.
/// Canary `ahci-no-guards-canary`.
#[test]
fn a_tag_or_an_offset_past_the_staging_is_ignored() {
    let m = Mock::new(1, 0, 16);
    let hw = new_ahci(&m, false);
    let Claim::Tag(t) = hw.claim() else { panic!("no slot") };
    hw.release(200);
    hw.release(33);
    let mut buf = [0xA5u8; 8];
    hw.copy_out(250, 0, &mut buf);
    hw.copy_out(t, XFER_SECTORS * SECTOR - 4, &mut buf);
    hw.copy_out(t, usize::MAX - 2, &mut buf);
    assert_eq!(buf, [0xA5; 8], "a copy that was out of range wrote");
    match hw.claim() {
        Claim::Tag(u) => assert_ne!(u, t, "the claimed slot was released"),
        Claim::Busy => {}
        c => panic!("claim answered {c:?}"),
    }
    hw.release(t);
}

/// A disk that reports more sectors than a 48-bit LBA names is sized to that LBA's reach,
/// not to the value the FIS would truncate.
/// Canary `ahci-no-guards-canary`.
#[test]
fn a_capacity_past_the_48_bit_lba_is_clamped() {
    let mut w = ident_words();
    w[100] = 0;
    w[101] = 0;
    w[103] = 0xFFFF;
    assert_eq!(decode_identify(&w).unwrap().sectors, 1 << 48);
}

mod noncoherent {
    use super::*;

    static NONCOHERENT: IdentityDomain = IdentityDomain::new(false);
    static CALLS: Mutex<Vec<(&'static str, usize, usize)>> = Mutex::new(Vec::new());

    unsafe fn clean_fn(va: usize, len: usize) {
        CALLS.lock().unwrap().push(("clean", va, len));
    }
    unsafe fn flush_fn(va: usize, len: usize) {
        CALLS.lock().unwrap().push(("flush", va, len));
    }
    fn issued() {
        CALLS.lock().unwrap().push(("issue", 0, 0));
    }

    /// Is `[at, at + len)` inside the union of the `kind` maintenance calls?
    fn covered(calls: &[(&'static str, usize, usize)], kind: &str, at: usize, len: usize) -> bool {
        (at..at + len).all(|b| calls.iter().any(|c| c.0 == kind && c.1 <= b && b < c.1 + c.2))
    }

    /// Before writing `PxCI`, the driver cleans the header, table and write data for non-coherent DMA
    /// and drops a read's pages from the cache. After the command
    /// it drops the header and those pages again, so the CPU reads what the HBA wrote.
    /// Canary `ahci-no-sync-canary`: no call.
    #[test]
    fn a_non_coherent_controller_gets_cache_maintenance_around_each_command() {
        let _h = crate::dwmshc_tests::CACHE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
        azos_dma::cache::install(clean_fn, flush_fn);
        let m = Mock::new(1, 0, 64);
        let hw = Ahci::attach(m.clone(), ABAR_LEN, u64::MAX, &NONCOHERENT, false, BUDGETS).expect("attach");
        m.with(|m| m.on_issue = Some(issued));
        let split = |m: &Mock| {
            let calls: Vec<_> = CALLS.lock().unwrap().drain(..).collect();
            let at = calls.iter().position(|c| c.0 == "issue").expect("the HBA was never told");
            let l = m.log().last().unwrap().clone();
            (calls[..at].to_vec(), calls[at + 1..].to_vec(), l)
        };

        CALLS.lock().unwrap().clear();
        let data: Vec<u8> = (0..2 * SECTOR).map(|i| i as u8).collect();
        assert_eq!(run(&hw, &data_cmd(HwOp::Write, 8, 2, &[&data])).0, HwStatus::Ok);
        let (before, _, l) = split(&m);
        let prdt_end = l.ctba as usize + 0x80 + 16 * l.prds.len();
        assert!(covered(&before, "clean", l.hdr as usize, 32), "header: {before:?}");
        assert!(covered(&before, "clean", l.ctba as usize, prdt_end - l.ctba as usize), "table: {before:?}");
        for &(pa, len) in &l.prds {
            assert!(covered(&before, "clean", pa as usize, len), "write data: {before:?}");
        }

        CALLS.lock().unwrap().clear();
        let (st, got) = read(&hw, 8, 2);
        assert_eq!((st, got), (HwStatus::Ok, data));
        let (before, after, l) = split(&m);
        assert!(covered(&before, "clean", l.hdr as usize, 32), "header: {before:?}");
        for &(pa, len) in &l.prds {
            assert!(covered(&before, "flush", pa as usize, len), "read pages before: {before:?}");
            assert!(covered(&after, "flush", pa as usize, len), "read pages after: {after:?}");
        }
        assert!(covered(&after, "flush", l.hdr as usize, 32), "the byte count: {after:?}");
        expect(&m, 0);
    }
}

/// Pull the disk of port 0 and put one in: the same, or one of half its size. What was in it is lost.
fn swap_disk(m: &mut Inner, other: bool) {
    if other {
        let half = m.disk.len() / 2;
        m.disk.truncate(half);
    }
    let p = &mut m.ports[0];
    p.pending.clear();
    p.serr |= SERR_DIAG_X;
}

/// A disk put in while the driver is up gets no command before it is identified, and none at all when it is another one.
/// Found by the next command with the port empty, by the next one beside others, and while the engine is started again after an error.
/// Mutants `ahci-swap-unseen`, `ahci-swap-unseen-beside`, `ahci-swap-forgotten`.
#[test]
fn swapped_disk_is_never_reached() {
    let write = |lba| data_cmd(HwOp::Write, lba, 1, &[&[0xEE; SECTOR]]);
    let written = |m: &Mock| m.log().iter().filter(|l| l.write).count();
    for other in [true, false] {
        let m = Mock::new(1, 0, 64);
        let hw = new_ahci(&m, false);
        m.with(|m| swap_disk(m, other));
        assert_eq!((run(&hw, &write(4)).0, written(&m)), (HwStatus::Reset, 0));
        assert_eq!((hw.is_dead(), m.with(|m| m.comresets)), (other, 1));
        if !other {
            assert_eq!((run(&hw, &write(4)).0, written(&m)), (HwStatus::Ok, 1), "the same disk is back");
        }
        expect(&m, 0);
    }

    // The engine stops for an error, and the disk changes under it.
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.raise(IS_TFES);
    let (m2, mut fired) = (m.clone(), false);
    *m.1.lock().unwrap() = Some(Box::new(move |off| {
        if off == P_BASE + P_CMD && !std::mem::replace(&mut fired, true) {
            m2.with(|m| swap_disk(m, true));
        }
    }));
    assert_eq!((read(&hw, 4, 1).0, hw.is_dead()), (HwStatus::Reset, true));

    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 64, 4);
    let hw = new_ahci(&m, false);
    let first = start_read(&hw, 4, 1);
    m.with(|m| swap_disk(m, true));
    let Claim::Tag(second) = hw.claim() else { panic!("no free slot") };
    hw.start(second, &write(5)).expect("start");
    assert_eq!((finish(&hw, &[first, second]), written(&m), hw.is_dead()), (vec![HwStatus::Reset; 2], 0, true));
}

/// A link error may be the disk being pulled: the one that answers after the link reset is identified before it is given anything.
/// Mutant `ahci-relink-any-disk`.
#[test]
fn relink_finds_another_disk() {
    for other in [false, true] {
        let m = Mock::new(1, 0, 64);
        let hw = new_ahci(&m, false);
        let t = start_read(&hw, 4, 1);
        m.raise(IS_IFS);
        m.with(|m| if other { m.disk.truncate(32 * SECTOR) });
        assert_eq!((finish(&hw, &[t]), hw.is_dead()), (vec![HwStatus::Reset], other));
        hw.release(t);
        if !other {
            assert_eq!(read(&hw, 4, 1), (HwStatus::Ok, m.disk(4, 1)));
        }
        expect(&m, 0);
    }
}

/// The same disk pulled and put back is counted, before a command meets it and only once. A link reset of the driver's own is not.
/// Mutants `ahci-pulled-unseen`, `ahci-pulled-forgotten`, `ahci-gone-uncounted`, `ahci-own-reset-counted`.
#[test]
fn pulled_disk_is_counted() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    assert_eq!(hw.arrivals(), 0, "the one that was brought up");
    for pulls in 1..3 {
        m.with(|m| swap_disk(m, false));
        assert_eq!(hw.arrivals(), pulls, "no command has met it");
        assert_eq!((read(&hw, 4, 1).0, hw.arrivals()), (HwStatus::Reset, pulls));
        assert_eq!((read(&hw, 4, 1).0, hw.arrivals()), (HwStatus::Ok, pulls));
    }
    for (gone, arrivals) in [(0, 2), (1, 3)] {
        let t = start_read(&hw, 4, 1);
        // The link is down when the driver looks: the disk is out, and is back by the time the reset ends.
        m.with(|m| m.ports[0].link_left = gone);
        m.raise(IS_IFS);
        assert_eq!((finish(&hw, &[t]), hw.arrivals()), (vec![HwStatus::Reset], arrivals));
        hw.release(t);
    }
    expect(&m, 0);
}

/// If the disk reports a different queue depth after reset, the driver latches dead
/// even when the reported capacity matches.
/// Canary: compare only `sectors` and `flush_ext` in `same_disk_started`.
#[test]
fn a_reset_that_finds_another_queue_depth_latches_dead() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    crate::recovery_records::listen();
    let m = Mock::ncq(1, 0, 64, 32);
    let hw = new_ahci(&m, false);
    m.with(|m| {
        m.fault = Fault::Hang;
        m.depth = 2;
    });
    let t = start_read(&hw, 6, 1);
    assert_eq!(finish(&hw, &[t]), vec![HwStatus::Timeout]);
    hw.release(t);
    assert!(hw.is_dead());
    assert!(matches!(hw.claim(), Claim::Dead));
    assert_eq!(records(), vec![(Class::Block, Action::ResetFailed, 6)]);
}

/// Write `count` sectors at `lba` through the request layer with `flags`.
fn layer_write(hw: &'static Ahci<Mock>, lba: u64, count: u32, flags: u32) -> (Result<(), Failure>, Vec<u8>) {
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let w: Vec<u8> = (0..count as usize * SECTOR).map(|i| (i * 13 % 241) as u8 ^ lba as u8).collect();
    let r = q.write(hw, 10, lba, count, flags, &w);
    (r, w)
}

/// With NCQ and FUA advertised, a forced write is WRITE FPDMA QUEUED with the FUA bit,
/// durable when it completes, and no flush is sent.
/// Canary: `fpdma_fis(.., cmd.fua)` -> `fpdma_fis(.., false)` in `start` (the data stays in the cache).
#[test]
fn a_fua_write_with_ncq_is_on_the_medium_when_it_completes() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 1024, 32);
    m.with(|m| m.fua = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert!(hw.caps().fua);
    let count = XFER_SECTORS as u32 + 3;
    let (r, w) = layer_write(hw, 40, count, FLAG_FUA);
    r.expect("FUA write");
    assert_eq!(m.durable(40, count as usize), w, "a power cut loses a FUA write");
    let log = m.log();
    assert!(log[1..].iter().all(|l| l.cmd == 0x61 && l.device == 0xC0), "{:?}", cmds(&m));
    assert_eq!(m.with(|m| (m.flushes, m.fua_writes)), (0, 2));
    assert_eq!(hw.queue_counts().2, 2, "the driver's count of FUA writes");
    // Without the flag: queued, not forced, and a power cut loses it.
    let (r, w) = layer_write(hw, 400, 4, 0);
    r.expect("write");
    assert_eq!(m.disk(400, 4), w);
    assert_ne!(m.durable(400, 4), w);
    assert_eq!(m.log().last().unwrap().device, 0x40);
    expect(&m, 0);
}

/// Without NCQ a forced write is WRITE DMA FUA EXT (0x3D), and it is on the medium when it completes.
/// Canary: `(true, true) => ATA_WRITE_DMA_FUA_EXT` -> `ATA_WRITE_DMA_EXT` in `start`.
#[test]
fn a_fua_write_without_ncq_is_write_dma_fua_ext() {
    let m = Mock::new(1, 0, 256);
    m.with(|m| m.fua = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.queue_counts().0, 1);
    assert!(hw.caps().fua);
    let (r, w) = layer_write(hw, 9, 5, FLAG_FUA);
    r.expect("FUA write");
    assert_eq!(m.durable(9, 5), w);
    assert_eq!(m.log()[1].cmd, 0x3D);
    assert_eq!(m.with(|m| m.flushes), 0);
    expect(&m, 0);
}

/// A disk that does not advertise FUA is not offered it. The layer refuses a forced write
/// (`UNSUPPORTED`, so callers fall back to write then flush), and so does the driver.
/// A plain write followed by a flush is on the medium.
/// Canary: returning `fua: true` in `caps` fails the capability assertion.
#[test]
fn a_disk_without_fua_is_not_asked_for_it() {
    let m = Mock::ncq(1, 0, 256, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert!(!hw.caps().fua);
    let (r, _) = layer_write(hw, 9, 5, FLAG_FUA);
    assert_eq!(r, Err(Failure::Refused(azos_devif::outcome::UNSUPPORTED)));
    let Claim::Tag(t) = hw.claim() else { panic!() };
    let seg = [0u8; SECTOR];
    assert!(hw.start(t, &HwCmd { op: HwOp::Write, lba: 0, sectors: 1, fua: true, segs: &[&seg] }).is_err());
    hw.release(t);
    let (r, w) = layer_write(hw, 9, 5, 0);
    r.expect("write");
    assert_eq!(flush(&hw), HwStatus::Ok);
    assert_eq!(m.durable(9, 5), w);
    assert_eq!(m.with(|m| m.fua_writes), 0);
    expect(&m, 0);
}

/// DATA SET MANAGEMENT is 06h with the TRIM bit in Features and one block in Count.
/// A 70000-sector range is two little-endian entries (65535, then 4465):
/// the 48-bit LBA, with the count in the top 16 bits, and the rest of the block zero.
/// Canaries: `<< 48` -> `<< 32` in `trim_ranges`; drop `f[3] = DSM_TRIM`.
#[test]
fn the_trim_command_and_its_range_block_are_laid_out_as_the_spec_has_them() {
    let f = dsm_trim_fis();
    assert_eq!(&f[..14], &[0x27, 0x80, 0x06, 0x01, 0, 0, 0, 0x40, 0, 0, 0, 0, 1, 0]);
    let mut b = [0xAAu8; 512];
    trim_ranges(0x12_3456_789A, 70000, &mut b);
    assert_eq!(&b[..8], &[0x9A, 0x78, 0x56, 0x34, 0x12, 0x00, 0xFF, 0xFF]);
    let second = 0x12_3456_789Au64 + 65535;
    let mut want = second.to_le_bytes();
    want[6..8].copy_from_slice(&((70_000u32 - 65535) as u16).to_le_bytes());
    assert_eq!(&b[8..16], &want);
    assert!(b[16..].iter().all(|&x| x == 0));
    assert_eq!(TRIM_MAX_SECTORS, 64 * 65535);
}

/// With TRIM advertised, a discard deallocates exactly those sectors and no neighbour.
/// It waits for queued reads to drain before DATA SET MANAGEMENT is issued.
/// Canaries: `max_discard_sectors: if self.trim {..} else {0}` -> `0` (the layer refuses);
/// `trim_ranges` called with `cmd.sectors / 2`.
#[test]
fn a_discard_trims_exactly_its_sectors() {
    let m = Mock::ncq(1, 0, 72_016, 32);
    m.with(|m| m.trim = true);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.caps().max_discard_sectors, TRIM_MAX_SECTORS);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let neighbours = || [99usize, 108, 1999, 72_000].map(|s| m.disk(s, 1));
    let before = neighbours();
    q.discard(hw, 10, 0, &[(100, 8), (2000, 70_000)], true).expect("discard");
    let mut t = m.with(|m| m.trimmed.clone());
    t.sort();
    assert_eq!(t, vec![(100, 8), (2000, 65535), (2000 + 65535, 70_000 - 65535)]);
    assert_eq!(hw.queue_counts().3, 2, "the driver's count of TRIM commands");
    assert!(m.disk(100, 8).iter().all(|&b| b == 0));
    assert!(m.disk(2000, 70_000).iter().all(|&b| b == 0));
    assert!(neighbours() == before, "a sector next to a trimmed range changed");
    // Behind queued reads: issued once they are over.
    if MAX_SLOTS >= 3 {
        let tags = vec![start_read(hw, 10, 2), start_read(hw, 20, 2)];
        let Claim::Tag(d) = hw.claim() else { panic!() };
        hw.start(d, &HwCmd { op: HwOp::Discard, lba: 30, sectors: 4, fua: false, segs: &[] }).unwrap();
        let st = finish(hw, &[tags[0], tags[1], d]);
        assert_eq!(st, vec![HwStatus::Ok; 3]);
        for t in tags {
            hw.release(t);
        }
        hw.release(d);
        assert_eq!(*cmds(&m).last().unwrap(), 0x06);
    }
    expect(&m, 0);
}

/// Without TRIM, discard is refused and the disk is not touched. A disk that advertises TRIM and aborts it
/// ends `Unsupported`, not `Io`, and carries on.
/// Canaries: `HwOp::Discard if self.trim` -> `HwOp::Discard` (the model aborts and logs it);
/// `optional` false for TRIM (`Io`).
#[test]
fn a_disk_without_trim_is_not_asked_and_one_that_aborts_it_has_none() {
    let m = Mock::ncq(1, 0, 256, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.caps().max_discard_sectors, 0);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    assert_eq!(q.discard(hw, 10, 0, &[(8, 8)], true), Err(Failure::Refused(azos_devif::outcome::UNSUPPORTED)));
    let Claim::Tag(d) = hw.claim() else { panic!() };
    assert!(hw.start(d, &HwCmd { op: HwOp::Discard, lba: 8, sectors: 8, fua: false, segs: &[] }).is_err());
    hw.release(d);
    assert!(!cmds(&m).contains(&0x06));

    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| {
        m.trim = true;
        m.trim_aborts = true;
    });
    let hw = new_ahci(&m, false);
    let (st, _) = run(&hw, &HwCmd { op: HwOp::Discard, lba: 8, sectors: 8, fua: false, segs: &[] });
    assert_eq!(st, HwStatus::Unsupported);
    assert_eq!(read(&hw, 8, 8), (HwStatus::Ok, m.disk(8, 8)));
    expect(&m, 0);
}

thread_local! {
    static HARNESS: RefCell<Option<(Mock, usize)>> = const { RefCell::new(None) };
    static WOKEN: Cell<u32> = const { Cell::new(0) };
    static BLOCKED: Cell<u32> = const { Cell::new(0) };
    /// The controller's interrupt reaches nobody.
    static LOST: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn h_tid() -> u32 {
    7
}

/// True when this thread's AHCI model should answer the shared `wait_fake` seam.
pub(crate) fn harness_active() -> bool {
    HARNESS.with(|h| h.borrow().is_some())
}

pub(crate) fn h_wake(tid: u32) {
    assert_eq!(tid, 7);
    WOKEN.with(|w| w.set(w.get() + 1));
}

/// The driver slept, so the device advances, and the handler runs if its line is asserted.
pub(crate) fn h_block(_deadline: u64) -> bool {
    BLOCKED.with(|b| b.set(b.get() + 1));
    HARNESS.with(|h| {
        let h = h.borrow();
        let (m, ahci) = h.as_ref().unwrap();
        if m.step() && !LOST.with(|l| l.get()) {
            // SAFETY: the pointer of the `Ahci` the running test owns.
            unsafe { &*(*ahci as *const Ahci<Mock>) }.irq();
        }
    });
    true
}

/// With interrupts enabled, the device completes the command when the driver sleeps. The handler then wakes it.
/// IE is enabled only after IDENTIFY. A driver that polled would never finish.
/// Canary: `wait()` returns `false` at entry (the test's bound fires), or `irq()` does not call `wake` (WOKEN stays 0).
#[test]
fn with_the_interrupt_on_the_driver_sleeps_and_the_handler_wakes_it() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, true);
    m.with(|m| {
        assert_eq!(m.ports[0].ie & IS_TFES, IS_TFES);
        assert_ne!(m.ghc & GHC_IE, 0);
    });
    assert!(!hw.irq_mode(), "sleeping not enabled yet: the waiter spins");
    crate::wait_fake::install();
    hw.enable_sleep();
    assert!(hw.irq_mode());
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), &hw as *const Ahci<Mock> as usize)));
    WOKEN.with(|w| w.set(0));
    BLOCKED.with(|b| b.set(0));

    for lba in [0u64, 16, 33] {
        let (st, data) = read(&hw, lba, 3);
        assert_eq!((st, data), (HwStatus::Ok, m.disk(lba as usize, 3)));
    }
    let (taken, slept) = hw.irq_counts();
    assert!(taken >= 3, "interrupts taken: {taken}");
    assert!(slept >= 3, "waits that slept: {slept}");
    assert!(WOKEN.with(|w| w.get()) >= 3, "the handler did not wake the sleeper");
    expect(&m, 0);
    HARNESS.with(|h| *h.borrow_mut() = None);
}

/// A controller whose interrupts reach nobody answers right and slowly. The driver says so once, when it has lasted, and says nothing
/// while they come.
/// Mutant `ahci-silent-disk-unsaid`.
#[test]
fn silent_disk_says_so_once() {
    use azos_drv_api::block::{IrqWatch, SILENT_DISK};
    let _t = crate::clint::VirtualTime::start();
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, true);
    crate::wait_fake::install();
    hw.enable_sleep();
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), &hw as *const Ahci<Mock> as usize)));
    let heard = crate::warned::count(SILENT_DISK);
    let step = IrqWatch::LOST_S * 1_000_000 / u64::from(IrqWatch::ROW);
    for (lost, step, said) in [(false, step, heard), (true, 0, heard), (true, step, heard + 1)] {
        LOST.with(|l| l.set(lost));
        let before = hw.irq_counts();
        for _ in 0..3 * IrqWatch::ROW {
            crate::clint::advance_us(step);
            assert_eq!(read(&hw, 16, 3), (HwStatus::Ok, m.disk(16, 3)));
        }
        let (taken, slept) = hw.irq_counts();
        assert_eq!(taken == before.0, lost);
        assert!(slept - before.1 >= 3 * IrqWatch::ROW, "a read that did not sleep");
        assert_eq!(crate::warned::count(SILENT_DISK), said, "lost: {lost}, step {step} us");
    }
    LOST.with(|l| l.set(false));
    HARNESS.with(|h| *h.borrow_mut() = None);
}

/// A fatal error arriving by interrupt fails the command and restarts the port, the same as a polled error.
/// A disk of 4 KiB logical sectors is addressed in them: data and TRIM, queued or not.
/// Mutation: hand `cmd.lba` and `cmd.sectors` to `fpdma_fis` or `h2d_fis` (the model sees a PRDT an eighth of the command).
#[test]
fn a_4kn_disk_is_addressed_in_its_own_sectors() {
    for ncq in [false, true] {
        let m = if ncq { Mock::ncq(1, 0, 512, 32) } else { Mock::new(1, 0, 512) };
        m.with(|m| (m.logical_4k, m.trim) = (true, true));
        let hw = new_ahci(&m, false);
        let caps = hw.caps();
        assert_eq!((caps.sectors, caps.block_shift, caps.max_discard_sectors), (512, 12, 8 * TRIM_MAX_SECTORS));
        let bytes: Vec<u8> = (0..16 * SECTOR).map(|i| (i / 7) as u8).collect();
        assert_eq!(run(&hw, &data_cmd(HwOp::Write, 24, 16, &[&bytes])).0, HwStatus::Ok);
        assert_eq!(m.disk(24, 16), bytes);
        assert_eq!(read(&hw, 24, 16), (HwStatus::Ok, bytes));
        assert_eq!(run(&hw, &data_cmd(HwOp::Discard, 32, 8, &[])).0, HwStatus::Ok);
        assert_eq!(m.disk(32, 8), vec![0u8; 8 * SECTOR]);
        assert_ne!(m.disk(24, 8), vec![0u8; 8 * SECTOR], "the block before the TRIM");
        let Claim::Tag(t) = hw.claim() else { panic!("no free slot") };
        assert!(hw.start(t, &data_cmd(HwOp::Read, 1, 8, &[])).is_err(), "a run inside a logical sector");
        hw.release(t);
        expect(&m, 0);
    }
}

/// Canary: `harvest` not OR-ing into `events` (the cause is cleared and lost,
/// and the command hangs until the driver dies).
#[test]
fn a_port_error_raised_by_interrupt_is_not_lost() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, true);
    crate::wait_fake::install();
    hw.enable_sleep();
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), &hw as *const Ahci<Mock> as usize)));
    m.with(|m| m.fault = Fault::TaskFile);
    assert_eq!(read(&hw, 0, 2).0, HwStatus::Medium);
    assert!(!hw.is_dead());
    assert_eq!(read(&hw, 0, 2).0, HwStatus::Ok);
    expect(&m, 0);
    HARNESS.with(|h| *h.borrow_mut() = None);
}

/// NCQ completions in interrupt mode are Set Device Bits interrupts.
/// The error-log read ends with a PIO Setup interrupt.
/// The transfer over the bad sector fails, the driver lives, and the next transfer works.
/// Canary: polling in interrupt mode never sees progress (the test's bound fires);
/// `IS_SDBS` left out of `IE_MASK` (the sleeping reaper is woken only by its slice).
#[test]
fn ncq_by_interrupt_and_its_error_recovery() {
    host_needs!(MAX_SLOTS >= 2, "CONFIG_AHCI_NCQ_DEPTH=32");
    let m = Mock::ncq(1, 0, 2048, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, true)));
    crate::wait_fake::install();
    hw.enable_sleep();
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), hw as *const Ahci<Mock> as usize)));
    WOKEN.with(|w| w.set(0));
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 4;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.read(hw, 10, 100, count, &mut buf).expect("read");
    assert_eq!(buf, m.disk(100, count as usize));
    assert!(m.with(|m| m.max_in_flight) >= 2);
    assert!(WOKEN.with(|w| w.get()) >= 1, "no interrupt woke the reaper");
    m.with(|m| {
        assert_ne!(m.ports[0].ie & IS_SDBS, 0, "no interrupt for queued completions");
        m.bad.push(100 + XFER_SECTORS as u64);
    });
    assert!(q.read(hw, 10, 100, count, &mut buf).is_err());
    assert!(!hw.is_dead());
    assert_eq!(m.with(|m| m.log_reads), 1);
    m.with(|m| m.bad.clear());
    q.read(hw, 10, 1000, count, &mut buf).expect("read after the error");
    assert_eq!(buf, m.disk(1000, count as usize));
    expect(&m, 0);
    HARNESS.with(|h| *h.borrow_mut() = None);
}
