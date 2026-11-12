// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `ahci.rs` (the AHCI 1.3 SATA host driver) run on the host over a
//! register-level model of an HBA and an ATA disk.
//!
//! The model is written from the AHCI 1.3.1 and ATA specifications, not from
//! the driver: its own register offsets, its own walk of the command list,
//! command table and PRDT out of the "physical" pages the driver gave it, and
//! a disk that answers the ATA commands the driver uses. It refuses what an
//! HBA and a disk refuse (a port register touched with `GHC.AE` clear, a
//! command issued with the engine stopped or the FIS receiver off, a slot
//! issued while its command is in flight, a misaligned list or table, a
//! reset while the firmware owns the HBA, a port that was never spun up
//! showing a link; a queued command without its `PxSACT` bit, with a tag that
//! is not its slot, on an HBA or a disk without NCQ or past the disk's depth;
//! a command that is not queued while others are in the device; anything but
//! READ LOG EXT of the NCQ error log after an NCQ error) and records what it
//! saw as `violations`, so a test asserts on the driver's behaviour and not
//! on its own bookkeeping.
//!
//! NCQ: a queued command (READ/WRITE FPDMA QUEUED) leaves `PxCI` when the HBA
//! sends it and is over when its `PxSACT` bit clears (a Set Device Bits FIS,
//! `PxIS.SDBS`); the model writes no `PRDBC` for it. With `lifo` the disk
//! finishes the newest queued command first. An error on a queued command
//! halts the port, leaves every queued command's `PxSACT` bit set and puts
//! the disk in the NCQ error state, which only READ LOG EXT of log 10h ends.
//!
//! The disk has a volatile cache: `durable` is what a power cut leaves, the
//! medium as of the last FLUSH CACHE EXT plus every FUA write (WRITE DMA FUA
//! EXT, or WRITE FPDMA QUEUED with its FUA bit). A FUA write to a disk whose
//! IDENTIFY does not advertise FUA is refused.
//!
//! TRIM: DATA SET MANAGEMENT (06h, Features bit 0) carries its ranges as a
//! data-out block of 8-byte entries; the model zeroes the sectors it names
//! (what a deallocated sector reads is the disk's choice) and logs them. A
//! disk without TRIM in IDENTIFY aborts it.
//!
//! Time: while the HBA's interrupt is off, every poll of a port register
//! makes the model's device progress (`latency` reads of `PxCI` per command);
//! once the driver has turned the interrupt on (`GHC.IE` and `PxIE`), reads
//! no longer advance it and the only thing that does is the driver sleeping
//! (`h_block` -> `step`, through the wait seam), after which the model raises its line
//! and the "interrupt controller" calls the handler (`Ahci::irq`), which wakes
//! the sleeper. A driver that polled in interrupt mode would never see its
//! command complete.
//!
//! Each test names its canary: the one-line change to `ahci.rs` that must
//! turn it red.

use super::ahci::*;
use azos_dma::IdentityDomain;
use super::queue::{Claim, Failure, HwCmd, HwDone, HwOp, HwQueue, HwStatus, ReqQueue, HW_TAGS_MAX};
use azos_devif::block::FLAG_FUA;
use azos_drv_api::recovery::{Action, Class};
use std::cell::{Cell, RefCell};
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
const CAP_S64A: u32 = 1 << 31;
const GHC_HR: u32 = 1;
const GHC_IE: u32 = 2;
const GHC_AE: u32 = 1 << 31;
const CMD_ST: u32 = 1;
const CMD_SUD: u32 = 2;
const CMD_FRE: u32 = 1 << 4;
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

/// The DMA domain of a controller coherent with the CPU's caches.
static COHERENT: IdentityDomain = IdentityDomain::new(true);

/// Budgets the model's time fits in: every wait that succeeds does so in a
/// handful of polls; the ones that must expire do so in tens of milliseconds.
const BUDGETS: Budgets = Budgets {
    handoff_us: 200_000,
    reset_us: 200_000,
    stop_us: 100_000,
    link_us: 200_000,
    absent_us: 5_000,
    ready_us: 200_000,
    identify_us: 200_000,
    io_us: 40_000,
    flush_us: 40_000,
    resets: 1,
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
    /// A fatal error stopped the engine: commands are ignored until `ST` is
    /// cleared.
    halted: bool,
    /// The commands in the device. A command is the DEVICE's until it ends or
    /// the device is reset (COMRESET, or an HBA reset that sends one): stopping
    /// the HBA's engine clears `PxCI`/`PxSACT`, not the disk's queue.
    pending: Vec<Pending>,
    /// The disk's NCQ error state: the tag that failed, until READ LOG EXT of
    /// log 10h is read. A port restart does not end it.
    ncq_error: Option<u8>,
}

impl PortM {
    /// The device's FISes (its signature, the task file after reset) reach the
    /// port only while the FIS receiver runs and has an area to write to.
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
    // the disk
    disk: Vec<u8>,
    flush_ext: bool,
    /// FLUSH CACHE EXT is advertised and then aborted.
    flush_aborts: bool,
    logical_4k: bool,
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
    /// Reads of `PxCI`/`PxSACT` a command takes while the HBA's interrupt is off.
    latency: u32,
    fault: Fault,
    /// Sectors whose data command always ends with a task file error (UNC).
    bad: Vec<u64>,
    /// `GHC.HR` sends the disks a COMRESET (the AHCI spec leaves it to the HBA).
    hr_comresets: bool,
    /// A task file error clears the command's `PxCI` bit too (an HBA that does).
    ci_clears_on_tfes: bool,
    /// `PxCMD.CR` and `FR` never drop once set.
    stop_stuck: bool,
    /// `GHC.HR` never clears from this reset on (the first one is bring-up's).
    hr_stuck_after: Option<u32>,
    /// IDENTIFY word 83 bit 12: FLUSH CACHE (E7h); word 85 bit 5: write cache on.
    flush_e7: bool,
    write_cache: bool,
    /// COMRESETs the disks saw.
    comresets: u32,
    /// Called as the HBA starts a command (cache-maintenance tests).
    on_issue: Option<fn()>,
    // evidence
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
}

/// Runs before the model answers a register read, outside its lock: a test
/// that needs something to happen at one exact point of the driver (an
/// interrupt in the middle of a reset, another caller while a port restarts)
/// does it here. A read the hook itself makes does not run it again.
type ReadHook = Box<dyn FnMut(usize) + Send>;

#[derive(Clone)]
struct Mock(Arc<Mutex<Inner>>, Arc<Mutex<Option<ReadHook>>>);

fn virt(pa: u64) -> usize {
    azos_mm::addr::phys_to_virt(pa as usize)
}

fn rd_dword(pa: u64) -> u32 {
    // SAFETY: a dword of a page the driver gave the HBA.
    unsafe { std::ptr::read_volatile(virt(pa) as *const u32) }
}

impl Inner {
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
            // The HBA forgets the commands it held; the disk forgets its own
            // only when something reset it.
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
        let p = &mut self.ports[n];
        match o {
            P_CLB => p.clb,
            P_CLBU => p.clbu,
            P_FB => p.fb,
            P_FBU => p.fbu,
            P_IS => p.is,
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
            // Stopping clears PxCI and PxSACT and ends whatever the engine
            // held; the disk's NCQ error state outlives it.
            p.running = false;
            p.halted = false;
            p.ci = 0;
            p.sact = 0;
            p.tfd = TFD_OK;
            self.stops[n] += 1;
        }
        let stuck = self.stop_stuck;
        let p = &mut self.ports[n];
        let fre = v & CMD_FRE != 0;
        let cr = p.running || (stuck && p.cmd & CMD_CR != 0);
        let fr = fre || (stuck && p.cmd & CMD_FR != 0);
        p.cmd = (v & !(CMD_CR | CMD_FR)) | if cr { CMD_CR } else { 0 } | if fr { CMD_FR } else { 0 };
    }

    /// `PxSCTL`: `DET` 1 is a COMRESET, which resets the disk (its queue and
    /// its NCQ error state); back to 0 the link renegotiates and the disk
    /// sends its signature again (`PxSERR.DIAG.X`).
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

    /// A fatal port error the model did not cause by a command: the engine
    /// halts, the disk goes on.
    fn raise(&mut self, n: usize, bits: u32) {
        let p = &mut self.ports[n];
        p.is |= bits;
        p.halted = true;
        self.his |= 1 << n;
    }

    /// `PxCI` bit `k` written: decode slot `k`'s command out of the driver's
    /// memory.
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
        let hdr = clb + 32 * k as u64;
        let dw0 = rd_dword(hdr);
        let ctba = rd_dword(hdr + 8) as u64 | (rd_dword(hdr + 12) as u64) << 32;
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
            fis[4 * i..4 * i + 4].copy_from_slice(&rd_dword(ctba + 4 * i as u64).to_le_bytes());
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
        // A queued command's sector count is in the Features field; its Count
        // field carries the tag in bits 7:3.
        let count = if queued { fis[3] as u32 | (fis[11] as u32) << 8 } else { fis[12] as u32 | (fis[13] as u32) << 8 };
        if cmd != 0xEC && fis[7] & 0x40 == 0 {
            self.violation(format!("command {cmd:#04x} without the LBA bit in the device register"));
        }
        let mut prds = Vec::new();
        for i in 0..prdtl {
            let e = ctba + 0x80 + 16 * i as u64;
            let dba = rd_dword(e) as u64 | (rd_dword(e + 4) as u64) << 32;
            let dbc = rd_dword(e + 12);
            if dba % 2 != 0 || dbc & 1 == 0 {
                self.violation(format!("PRD {i}: address {dba:#x} or count {dbc:#x} odd-ness wrong"));
            }
            prds.push((dba, (dbc & 0x3F_FFFF) as usize + 1));
        }
        let log = Logged { cmd, slot: k, lba, count, prds, write, queued, features: fis[3], device: fis[7], hdr, ctba };
        self.log.push(log.clone());
        // What the HBA and the disk refuse.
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
            // The disk aborts it: a task file error, the port halts.
            self.fail(n, k, 0x04);
            return;
        }
        if countdown == 0 {
            self.finish(n, k);
        }
    }

    /// The command the disk works on next: the oldest, or with `lifo` the
    /// newest queued one.
    fn current(&self, n: usize) -> Option<usize> {
        let p = &self.ports[n];
        // Only what the HBA still tracks finishes: after its engine stopped
        // the disk's old commands never reach `PxCI`/`PxSACT` again.
        let live = self.tracked(n);
        let cands = p.pending.iter().filter(|pd| live >> pd.log.slot & 1 != 0);
        let pick = if self.lifo { cands.max_by_key(|pd| pd.seq) } else { cands.min_by_key(|pd| pd.seq) };
        pick.map(|pd| pd.log.slot)
    }

    /// A poll of the port while the interrupt is off: the current command
    /// progresses, and ends when its time has come.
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

    /// The driver slept: every command in the device ends (in the disk's
    /// order) unless one fails and halts the port.
    fn advance(&mut self, n: usize) {
        while let Some(k) = self.current(n) {
            if self.ports[n].halted || self.ports[n].pending.iter().any(|pd| pd.log.slot == k && pd.countdown == u32::MAX) {
                return;
            }
            self.finish(n, k);
        }
    }

    /// A task file error on slot `k`'s command (`errreg`: the error
    /// register): ERR, the port halts, `PxCI` and `PxSACT` keep their bits.
    /// On a queued command the disk enters its NCQ error state and drops its
    /// whole queue.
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
                // The NCQ Command Error log: the failed tag (NQ clear), its
                // status and error; reading it ends the error state.
                let mut page = [0u8; SECTOR];
                match self.ports[n].ncq_error.take() {
                    Some(tag) => {
                        page[0] = tag;
                        page[2] = 0x41;
                        page[3] = 0x40;
                        self.log_reads += 1;
                    }
                    None => page[0] = 0x80,
                }
                self.pio_in(&log.prds, &page);
            }
            0x25 | 0x35 | 0x3D | 0x60 | 0x61 => {
                let want = if log.count == 0 { 65536 } else { log.count as usize } * SECTOR;
                if want != bytes {
                    self.violation(format!("PRDT names {bytes} bytes for a {want}-byte command"));
                }
                if log.write != (log.cmd == 0x35 || log.cmd == 0x3D || log.cmd == 0x61) {
                    self.violation(format!("command {:#04x} with the header's write bit {}", log.cmd, log.write));
                }
                if (log.lba as usize + want / SECTOR) * SECTOR > self.disk.len() {
                    self.violation(format!("command beyond the disk: lba {} count {}", log.lba, log.count));
                } else if fault == Fault::TaskFile || self.bad.contains(&log.lba) {
                    abort = Some(0x40);
                } else if log.cmd == 0x3D && !self.fua {
                    abort = Some(0x04);
                } else {
                    self.dma(&log);
                    if log.cmd == 0x3D || (log.cmd == 0x61 && log.device & 0x80 != 0) {
                        if !self.fua {
                            self.violation("a FUA write to a disk that does not advertise FUA");
                        }
                        self.fua_writes += 1;
                        let (a, b) = (log.lba as usize * SECTOR, log.lba as usize * SECTOR + want);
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
                        // SAFETY: a PRD the driver named: memory it owns.
                        unsafe { std::ptr::copy_nonoverlapping(virt(pa) as *const u8, block[off..].as_mut_ptr(), len) };
                        off += len;
                    }
                    for e in block.chunks_exact(8) {
                        let v = u64::from_le_bytes(e.try_into().unwrap());
                        let (lba, n) = (v & 0xFFFF_FFFF_FFFF, (v >> 48) as u32);
                        if n == 0 {
                            continue;
                        }
                        if (lba + n as u64) as usize * SECTOR > self.disk.len() {
                            self.violation(format!("TRIM range beyond the disk: {lba} + {n}"));
                            continue;
                        }
                        self.disk[lba as usize * SECTOR..(lba as usize + n as usize) * SECTOR].fill(0);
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
            c => self.violation(format!("unknown ATA command {c:#04x}")),
        }
        if let Some(errreg) = abort {
            // Task file error: the error register's UNC (data) or ABRT (a
            // command the disk refuses).
            self.fail(n, k, errreg);
            return;
        }
        if fault == Fault::ShortCount {
            moved -= SECTOR;
        }
        let p = &mut self.ports[n];
        p.pending.retain(|pd| pd.log.slot != k);
        if log.queued {
            // A Set Device Bits FIS: the tag's PxSACT bit clears. The HBA
            // does not count a queued command's bytes.
            p.sact &= !(1 << k);
            p.is |= IS_SDBS;
        } else {
            p.ci &= !(1 << k);
            p.is |= if pio { IS_PSS } else { IS_DHRS };
            // PRDBC, in the slot's command header.
            // SAFETY: slot `k`'s header, in the driver's command list page.
            unsafe { std::ptr::write_volatile((virt(clb + 32 * k as u64) + 4) as *mut u32, moved as u32) };
        }
        self.his |= 1 << n;
    }

    /// PIO data-in: `data` into the PRDs.
    fn pio_in(&mut self, prds: &[(u64, usize)], data: &[u8]) {
        let mut off = 0;
        for &(pa, len) in prds {
            let n = len.min(data.len() - off);
            // SAFETY: a PRD the driver named: memory it owns.
            unsafe { std::ptr::copy_nonoverlapping(data[off..].as_ptr(), virt(pa) as *mut u8, n) };
            off += n;
        }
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
        let sectors = (self.disk.len() / SECTOR) as u64;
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
        // Serial ATA capabilities: Gen1 and Gen2 speeds, and NCQ at `depth`.
        w[76] = 0x0006;
        if self.depth > 0 {
            w[75] = self.depth as u16 - 1;
            w[76] |= 1 << 8;
        }
        let mut bytes = Vec::new();
        for x in w {
            bytes.extend_from_slice(&x.to_le_bytes());
        }
        self.pio_in(prds, &bytes);
    }

    fn dma(&mut self, log: &Logged) {
        let mut disk_off = log.lba as usize * SECTOR;
        for &(pa, len) in &log.prds {
            // SAFETY: a PRD the driver named: staging memory it owns.
            unsafe {
                if log.write {
                    std::ptr::copy_nonoverlapping(virt(pa) as *const u8, self.disk[disk_off..].as_mut_ptr(), len);
                } else {
                    std::ptr::copy_nonoverlapping(self.disk[disk_off..].as_ptr(), virt(pa) as *mut u8, len);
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
    /// An HBA with `ports` ports, the disk on `disk_port`, `sectors` sectors
    /// holding `pattern(sector)` bytes.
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
            lba48: true,
            depth: 0,
            lifo: false,
            fua: false,
            trim: false,
            trim_aborts: false,
            latency: 2,
            fault: Fault::None,
            bad: Vec::new(),
            hr_comresets: true,
            ci_clears_on_tfes: false,
            stop_stuck: false,
            hr_stuck_after: None,
            flush_e7: false,
            write_cache: true,
            comresets: 0,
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
        })), Arc::new(Mutex::new(None)));
        m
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

    /// The HBA reports `bits` of `PxIS` on its own (an interface or bus error):
    /// the engine halts, the disk keeps what it holds.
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
    Ahci::attach(m.clone(), u64::MAX, &COHERENT, irq, BUDGETS).expect("attach")
}

fn data_cmd(op: HwOp, lba: u64, sectors: u32, segs: &[&[u8]]) -> HwCmd<'static> {
    // SAFETY-free trick: the test keeps the slices alive for the call by
    // leaking them; a few KiB per test.
    let segs: Vec<&'static [u8]> = segs.iter().map(|s| &*Box::leak(s.to_vec().into_boxed_slice())).collect();
    HwCmd { op, lba, sectors, fua: false, segs: Box::leak(segs.into_boxed_slice()) }
}

/// What the request layer does with one command: claim, start, reap until it
/// is done (sleeping in `wait` when the driver is in interrupt mode), copy a
/// read's data out, release.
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

/// Reap until every one of `tags` is reported (sleeping in `wait` when the
/// driver is in interrupt mode); their statuses, in `tags`' order. A tag
/// reported twice, or one not asked for, fails the test.
fn finish(hw: &Ahci<Mock>, tags: &[u8]) -> Vec<HwStatus> {
    let mut got: Vec<Option<HwStatus>> = vec![None; tags.len()];
    let mut out = [HwDone { tag: 0, status: HwStatus::Ok }; HW_TAGS_MAX];
    let t0 = std::time::Instant::now();
    while got.iter().any(|g| g.is_none()) {
        let n = hw.reap(&mut out);
        for d in &out[..n] {
            let i = tags.iter().position(|&t| t == d.tag).unwrap_or_else(|| panic!("tag {} reported, not started", d.tag));
            assert!(got[i].is_none(), "tag {} reported twice", d.tag);
            got[i] = Some(d.status);
        }
        assert!(t0.elapsed().as_secs() < 5, "the commands never ended: {got:?}");
        if !hw.wait(t0.elapsed().as_nanos() as u64 + 10_000_000) {
            std::hint::spin_loop();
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

// ── The wire ────────────────────────────────────────────────────────────

/// **Discriminates.** The FIS lays the 48-bit LBA out as three low bytes,
/// the device register, three high bytes; the count as low, high. Swap the
/// `lba >> 24` and `lba` bytes, or drop the Command bit, and the expected
/// bytes differ. Canary: `f[8] = (lba >> 24) as u8` -> `f[8] = (lba >> 16) as u8`.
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

/// **Discriminates.** The header's first dword is the FIS length in dwords
/// (5), the write bit (6) and the PRDT length in 31:16; the table address
/// follows in dwords 2 and 3. Canary: `<< 6` -> `<< 7`.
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

/// **Discriminates.** The capacity is words 100-103, not the 28-bit words
/// 60-61 (set to nonsense here), and the checks refuse an ATAPI device, a
/// disk without 48-bit LBA and one with 4 KiB logical sectors. Canary:
/// `w[100]` -> `w[60]` in `decode_identify`; or drop the `w[83]` check.
#[test]
fn identify_is_decoded_and_the_disks_the_driver_cannot_drive_are_refused() {
    let mut w = ident_words();
    w[60] = 0xFFFF;
    w[61] = 0x0FFF;
    assert_eq!(decode_identify(&w), Ok(Ident { sectors: 0x12_3456, flush_ext: true, flush: false, write_cache: true, ncq_depth: 0, fua: false, trim: false }));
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
    c[117] = 2048;
    assert!(matches!(decode_identify(&c), Err(AhciError::Format(_))));
    // A logical sector of 256 words is 512 bytes: fine.
    c[117] = 256;
    assert!(decode_identify(&c).is_ok());
    let mut d = ident_words();
    d[100] = 0;
    d[101] = 0;
    assert!(matches!(decode_identify(&d), Err(AhciError::Format(_))));
}

// ── Bring-up ────────────────────────────────────────────────────────────

/// **Discriminates.** The HBA is taken (AE, reset, AE), the port is spun up
/// (the model shows no link until SUD), pointed at 1 KiB / 256-byte aligned
/// memory, started with the FIS receiver on, and IDENTIFY DEVICE runs first:
/// one PRDT entry of 512 bytes. Interrupts stay off (not asked for).
/// Canaries: drop the `CMD_SUD` write in `probe_port` (the model shows no
/// link: NoDisk); drop the AE write after the reset (the model records
/// register accesses with AE clear); probe without the FIS receiver or
/// without `PxFB` (the model's task file stays at its reset value, no
/// signature: NoDisk).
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

/// **Discriminates.** The disk is the first port with an ATA signature and a
/// link: port 0 is empty, port 1 an ATAPI drive, port 2 the disk, port 3 a
/// second disk that must be left alone. Canary: drop the `SIG_ATA` compare
/// in `probe_port` (port 1 is taken, and its IDENTIFY is not a disk's).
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

/// **Discriminates.** No ATA device on any port is `NoDisk`, and does not
/// leave a port running or receiving FISes into pages that went back.
/// Canary: drop the `let _ = p.stop(b)` of a failed `probe_port`; or the
/// `found` check.
#[test]
fn a_controller_with_no_disk_is_not_used() {
    let m = Mock::new(3, 0, 16);
    m.with(|m| {
        m.ports[0].present = false;
        m.ports[1].present = true;
        m.ports[1].atapi = true;
    });
    assert!(matches!(Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::NoDisk)));
    m.with(|m| assert!(m.ports.iter().all(|p| !p.running && p.cmd & CMD_FRE == 0)));
    expect(&m, 0);
}

/// **Discriminates.** A disk that is not driveable fails the attach and the
/// port is stopped again. Canary: drop `teardown()` in `attach`.
#[test]
fn a_disk_the_driver_cannot_drive_stops_the_port_again() {
    let m = Mock::new(1, 0, 16);
    m.with(|m| m.lba48 = false);
    assert!(matches!(Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Format(_))));
    m.with(|m| {
        assert!(!m.ports[0].running, "the port was left running");
        assert_eq!(m.resets, 2, "bring-up reset, then teardown reset");
    });
}

/// **Discriminates.** A failed bring-up gives its pages back only once the
/// port has stopped and the HBA reset is confirmed: an IDENTIFY that hangs on
/// a disk that never drops BSY, on an HBA whose port will not stop and whose
/// reset never completes, leaves the HBA free to write into them (the model
/// records every page given back). The same bring-up on a healthy HBA does
/// give them back, and so does an empty controller whose port stopped; one
/// whose port would not stop keeps its page. Canary
/// `ahci-free-unstopped-canary`: the pages go back regardless.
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
        assert!(matches!(Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Identify(_))));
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
        assert!(matches!(Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::NoDisk)));
        azos_mm::pmm::freed_pages().len() - before
    };
    assert_eq!(empty(false), 1, "the command list page was not given back");
    assert_eq!(empty(true), 0, "the page of a port that would not stop was freed");
}

/// **Discriminates.** The firmware owns the HBA until it lets go: the OS
/// asks (OOS), waits for BOS to clear, and only then resets (the model
/// records a reset while the firmware owns it). Canary: drop `bios_handoff`.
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
    assert!(matches!(Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS), Err(AhciError::Handoff)));
    m.with(|m| assert_eq!(m.resets, 0));
}

/// **Discriminates.** An HBA without 64-bit addressing is given only memory
/// below 4 GiB. The host's heap is above that, so with no low memory the
/// attach finds none; with low memory every address the HBA was given has a
/// zero high half. An HBA with 64-bit addressing takes the high pages.
/// Canary: `dma_mask.min(0xFFFF_FFFF)` -> `dma_mask` in `attach` (the first
/// attach then succeeds with high pages).
#[test]
fn an_hba_without_64bit_addressing_is_given_memory_below_4gib() {
    #[cfg(target_pointer_width = "64")]
    {
        let m = Mock::new(1, 0, 16);
        m.with(|m| m.cap &= !CAP_S64A);
        azos_mm::pmm::use_low_phys(false);
        let r = Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS);
        assert!(matches!(r, Err(AhciError::NoMemory)), "a 32-bit HBA was given pages above 4 GiB");

        azos_mm::pmm::use_low_phys(true);
        let m = Mock::new(1, 0, 16);
        m.with(|m| m.cap &= !CAP_S64A);
        let hw = Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, BUDGETS).expect("low pages");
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

// ── The data path ───────────────────────────────────────────────────────

/// **Discriminates.** A read returns the sectors the disk holds, across the
/// bounce pages (13 sectors is 6656 B: a 4096 + 2560 PRDT), as READ DMA EXT
/// with the right LBA and count. Canary: `ATA_READ_DMA_EXT` -> `0x24`; or
/// `copy_out` ignoring `off`.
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
    // One sector: one entry of 512.
    let (st, data) = read(&hw, 255, 1);
    assert_eq!((st, data), (HwStatus::Ok, m.disk(255, 1)));
    assert_eq!(m.log()[2].prds, vec![(m.log()[2].prds[0].0, 512)]);
    expect(&m, 0);
}

/// **Discriminates.** A write reaches the disk byte for byte from segments
/// that do not fall on sector or page boundaries, as WRITE DMA EXT with the
/// write bit set; a read right after returns it. Canary: `stage_in` advancing
/// `off` by one segment too few; or `write` false in `build_command`.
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

/// **Discriminates.** Only one command is ever in the HBA: the slot is
/// `Busy` while held, free again after `release`, and the model records no
/// second command. Canary: `claim` always `Tag(0)` (the layer then starts a
/// second command and the model records it).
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

/// **Discriminates.** The real request layer drives the disk: a transfer of
/// more than one command's sectors is cut into commands and reassembled; a
/// write and a read back match. Canary: `max_sectors` larger than
/// `XFER_SECTORS` in `caps` (the driver refuses the command and the transfer
/// fails).
#[test]
fn the_request_layer_cuts_a_big_transfer_into_commands() {
    let m = Mock::new(1, 0, 1024);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 2 + 5;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.transfer(hw, 10, false, 7, count, 0, buf.as_mut_ptr(), buf.len()).expect("read");
    assert_eq!(buf, m.disk(7, count as usize));
    let mut w: Vec<u8> = (0..buf.len()).map(|i| (i % 253) as u8).collect();
    q.transfer(hw, 10, true, 500, count, 0, w.as_mut_ptr(), w.len()).expect("write");
    assert_eq!(m.disk(500, count as usize), w);
    assert!(m.log().len() >= 1 + 3 + 3, "{} commands", m.log().len());
    expect(&m, 0);
}

// ── Flush ───────────────────────────────────────────────────────────────

/// **Discriminates.** A disk with FLUSH CACHE EXT is sent it (0xEA, no data,
/// no PRDT); a disk without it is `Unsupported` and the HBA is not touched.
/// Canary: `HwOp::Flush if self.flush_ext` -> `HwOp::Flush if true` (the
/// second half then sends the command and the model aborts it: Unsupported
/// still, but a command was logged, which the assertion refuses).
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
    // Still usable.
    assert_eq!(read(&hw, 0, 1).0, HwStatus::Ok);
    expect(&m, 0);
}

/// **Discriminates.** A disk that advertises FLUSH CACHE EXT and aborts it has
/// not written its cache back: the flush is an I/O error (the stack turns
/// `Unsupported` into "nothing to flush", and an fsync over it would succeed
/// with the data in the cache), and the port is restarted so the next command
/// works. Canary `ahci-flush-lie-canary` (the abort is `Unsupported` again).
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

/// **Discriminates.** A disk without FLUSH CACHE EXT but with FLUSH CACHE
/// (E7h) is flushed with it. Canary `ahci-flush-lie-canary`: no command is
/// sent and the flush is `Unsupported`.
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

/// **Discriminates.** A disk with a write cache and no flush command at all
/// cannot be made durable: the flush fails, where a disk with the cache off
/// has nothing to flush. Canary `ahci-flush-lie-canary` (`Unsupported`).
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

// ── Failure ─────────────────────────────────────────────────────────────

/// **Discriminates.** A task file error fails that command (`Io`), the driver
/// restarts the port (the engine stopped, errors cleared, started again: the
/// model ignores commands until `ST` toggles), and the next read works. The
/// disk is not dead. Canary: `restart_port` returning `true` at entry (the
/// model keeps ignoring commands and the next read times out and kills the
/// driver).
#[test]
fn a_port_error_fails_the_command_and_the_port_is_restarted() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::TaskFile);
    let (st, _) = read(&hw, 8, 4);
    assert_eq!(st, HwStatus::Io);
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

/// **Discriminates.** A command past its budget (the disk never answers it)
/// ends `Timeout`; the driver resets the HBA (which stops its DMA), brings
/// the port up again over the same memory, checks it is the same disk, and
/// carries on: the next read returns the disk, and the reset is recorded
/// (`block-timeout` action 2, the command's sector). Canary: build the
/// driver with no reset left (`resets: 0`, Kconfig
/// `DEVICE_TIMEOUT_RESETS=0`: the next test runs it) or drop the
/// `reset_after_timeout` call (the claim then answers `Busy` or the read
/// finds the engine stopped).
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

/// **Discriminates.** A second timeout finds the reset spent: the driver
/// resets the HBA and latches dead, refuses every later claim, and records
/// the latch (`block-timeout` action 5). With no reset to give (`resets: 0`)
/// the first timeout does the same: the policy's budget is what a board
/// configures. Canary: make `Recovery::timed_out` reset forever (drop the
/// `spent` test), or drop the `dead` check in `claim`.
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
    let hw = Ahci::attach(m.clone(), u64::MAX, &COHERENT, false, Budgets { resets: 0, ..BUDGETS }).expect("attach");
    m.with(|m| m.fault = Fault::Hang);
    assert_eq!(read(&hw, 2, 1).0, HwStatus::Timeout);
    assert!(hw.is_dead(), "with no reset to give, the first timeout must latch");
    assert_eq!(hw.resets(), 0);
    assert!(matches!(hw.claim(), Claim::Dead));
    assert_eq!(records(), vec![(Class::Block, Action::Latched, 2)]);
    expect(&m, 0);
}

/// **Discriminates.** A reset that finds a different disk behind the port
/// (another size) does not bring it back: the driver latches dead and records
/// `ResetFailed` (action 6), rather than serve a disk the layer sized for
/// another one. Canary: drop the `id == self.ident` check in
/// `reset_after_timeout`.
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

/// **Discriminates.** A transfer that moved fewer bytes than the PRDT named
/// (PRDBC short) is an error, though the HBA reported success. Canary: drop
/// the `moved != bytes` check in `outcome`.
#[test]
fn a_short_transfer_is_an_error() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, false);
    m.with(|m| m.fault = Fault::ShortCount);
    assert_eq!(read(&hw, 0, 4).0, HwStatus::Io);
    assert_eq!(read(&hw, 0, 4).0, HwStatus::Ok);
    expect(&m, 0);
}

// ── Native command queuing ──────────────────────────────────────────────

/// Claim a slot and start a read of `sectors` at `lba` in it.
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

/// **Discriminates.** READ/WRITE FPDMA QUEUED carry the sector count in the
/// Features bytes (3 and 11), the tag in bits 7:3 of the Count byte (12) and
/// the LBA where every command has it; READ LOG EXT names the log in LBA 7:0
/// and the sectors in Count. Canary: `(tag & 0x1F) << 3` -> `tag & 0x1F` in
/// `fpdma_fis`; or the count left in bytes 12-13.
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

/// **Discriminates.** IDENTIFY word 76 bit 8 is NCQ, at the depth word 75
/// holds minus one; a word 76 of 0 or FFFFh is not implemented. The driver's
/// depth is the smallest of the disk's, the HBA's slots and Kconfig
/// `AHCI_NCQ_DEPTH`, and 1 (no queuing) when the HBA or the disk does not
/// queue. Canaries: drop the `w76_valid` test (FFFFh then reads as NCQ); drop
/// the `CAP_SNCQ` test in `queue_depth`.
#[test]
fn the_queue_depth_is_the_disks_the_hbas_and_the_configured_whichever_is_least() {
    let mut w = ident_words();
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 0);
    w[76] = 0x0106;
    w[75] = 31;
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 32);
    w[75] = 7;
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 8);
    w[76] = 0xFFFF;
    assert_eq!(decode_identify(&w).unwrap().ncq_depth, 0, "word 76 not implemented");
    let id = |d| Ident { sectors: 1, flush_ext: true, flush: false, write_cache: true, ncq_depth: d, fua: false, trim: false };
    let cap = |slots: u32, sncq: bool| (slots - 1) << 8 | if sncq { CAP_SNCQ } else { 0 };
    assert_eq!(queue_depth(cap(32, true), &id(32)), MAX_SLOTS);
    assert_eq!(queue_depth(cap(32, true), &id(8)), 8.min(MAX_SLOTS));
    assert_eq!(queue_depth(cap(4, true), &id(32)), 4.min(MAX_SLOTS));
    assert_eq!(queue_depth(cap(32, false), &id(32)), 1, "the HBA does not queue");
    assert_eq!(queue_depth(cap(32, true), &id(0)), 1, "the disk does not queue");
}

/// **Discriminates.** A disk without NCQ behind an HBA with it, and a disk
/// with NCQ behind an HBA without it, both get one slot and READ DMA EXT:
/// the model records a queued command to either as a violation, and a
/// `PxSACT` write to the HBA without NCQ. With both, the disk's depth (8)
/// is the number of slots claimed before `Busy`. Canary: `queue_depth`
/// ignoring `CAP_SNCQ` (the second disk is sent FPDMA commands).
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

/// **Discriminates.** The real request layer over a disk that queues 32
/// deep: a read and a write of many commands' worth reach the disk byte for
/// byte as READ/WRITE FPDMA QUEUED, with more than one in the disk at once;
/// the model checks every tag is its slot and has its `PxSACT` bit. Canary:
/// `p.wr(P_SACT, bit)` dropped in `kick` (the model: a queued command without
/// its bit); `claim` answering only slot 0 (one in flight).
#[test]
fn with_ncq_several_commands_are_in_the_disk_at_once() {
    if MAX_SLOTS < 2 {
        return;
    }
    let m = Mock::ncq(1, 0, 4096, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, false)));
    assert_eq!(hw.queue_counts().0, MAX_SLOTS);
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 8 + 5;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.transfer(hw, 10, false, 7, count, 0, buf.as_mut_ptr(), buf.len()).expect("read");
    assert_eq!(buf, m.disk(7, count as usize));
    let mut w: Vec<u8> = (0..buf.len()).map(|i| (i % 251) as u8).collect();
    q.transfer(hw, 10, true, 1000, count, 0, w.as_mut_ptr(), w.len()).expect("write");
    assert_eq!(m.disk(1000, count as usize), w);
    let log = m.log();
    assert!(log[1..].iter().all(|l| l.queued && (l.cmd == 0x60) != l.write), "{:?}", cmds(&m));
    let deepest = m.with(|m| m.max_in_flight);
    assert!(deepest >= 2, "at most {deepest} command(s) in the disk at once");
    assert!(hw.queue_counts().1 >= 2);
    expect(&m, 0);
}

/// **Discriminates.** Queued commands end in any order: the disk finishes
/// the newest first, and every slot still gets its own sectors. A queued
/// command has left `PxCI` long before it is over and the model writes no
/// byte count for it, so the end is `PxSACT` alone. Canaries: queued
/// commands read as over by their `PxCI` bit (`st.queued & !p.rd(P_SACT)` ->
/// `st.queued & !p.rd(P_CI)`: data not there yet); the `PRDBC` check applied
/// to queued commands (every one `Io`).
#[test]
fn queued_commands_end_out_of_order_each_with_its_own_data() {
    if MAX_SLOTS < 4 {
        return;
    }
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

/// **Discriminates.** A command that is not queued (FLUSH CACHE EXT) waits
/// until the queued ones in the disk are over, and a read started after it
/// waits for it: the commands reach the disk in the order they were started,
/// and the model records no command issued beside a queued one. Canary:
/// drop `(!c.queued && st.queued != 0)` in `kick` (the flush is issued with
/// `PxSACT` set).
#[test]
fn a_flush_waits_for_the_queue_to_drain_and_what_follows_waits_for_it() {
    if MAX_SLOTS < 5 {
        return;
    }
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

/// **Discriminates.** An error on a queued command (a bad sector): the
/// driver restarts the port, reads the NCQ error log (READ LOG EXT, log
/// 10h), fails the tag the log names (1) and issues the two others the error
/// stopped again from their slots, which end with their data; the one that
/// ended before the error is not sent again; the disk carries on. The model
/// refuses any command but that READ LOG EXT until it is read. Canaries:
/// skip the log (`ncq_error` arming the held commands again without it: the
/// model records the queued commands sent into its error state); `culprit =
/// log.held` (every command fails); the tag read from the log's byte 1.
#[test]
fn an_ncq_error_fails_the_tag_the_log_names_and_issues_the_others_again() {
    if MAX_SLOTS < 4 {
        return;
    }
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.bad.push(40));
    let hw = new_ahci(&m, false);
    // The bad read is the second (tag 1): the first ends before the error,
    // and the log names a tag that is not 0.
    let reads = [(50u64, 2u32), (40, 2), (60, 4), (70, 1)];
    let tags: Vec<u8> = reads.iter().map(|&(lba, n)| start_read(&hw, lba, n)).collect();
    let st = finish(&hw, &tags);
    assert_eq!(st, vec![HwStatus::Ok, HwStatus::Io, HwStatus::Ok, HwStatus::Ok]);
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

/// **Discriminates.** A command another tag's error stopped is issued again
/// once: if a second error stops it again it fails. Three reads, two of them
/// on bad sectors: the first error fails one bad read and sends the other
/// two again; the second fails the other bad read, and the good one,
/// stopped twice, fails too. Canary: drop the `retried` test in
/// `ncq_log_step` (the good read is sent a third time and ends `Ok`).
#[test]
fn a_command_two_ncq_errors_stopped_fails() {
    if MAX_SLOTS < 3 {
        return;
    }
    let m = Mock::ncq(1, 0, 256, 32);
    m.with(|m| m.bad.extend([10, 20]));
    let hw = new_ahci(&m, false);
    let tags: Vec<u8> = [10u64, 20, 30].iter().map(|&lba| start_read(&hw, lba, 1)).collect();
    assert_eq!(finish(&hw, &tags), vec![HwStatus::Io; 3]);
    assert_eq!(m.with(|m| m.log_reads), 2);
    for t in tags {
        hw.release(t);
    }
    assert!(!hw.is_dead());
    expect(&m, 0);
}

/// Reap for `ms` milliseconds, as a waiting layer does: the device makes
/// progress and nothing of `tags` may end meanwhile.
fn reap_for(hw: &Ahci<Mock>, ms: u64) {
    let mut out = [HwDone { tag: 0, status: HwStatus::Ok }; HW_TAGS_MAX];
    let t0 = std::time::Instant::now();
    while t0.elapsed().as_millis() < ms as u128 {
        assert_eq!(hw.reap(&mut out), 0, "a command ended early: {:?}", out[0]);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// **Discriminates.** With NCQ, a queued command past its budget (the disk
/// never answers it, and the two queued behind it stay in the disk) goes to
/// the one timeout policy: the driver resets the HBA, brings the port up
/// again and finds the same disk; the late command ends `Timeout`, the two
/// others the reset abandoned end `Reset` and are not issued again (a write
/// may or may not have reached the medium), the reset is recorded with the
/// late command's sector, and the disk carries on, still queuing. Canaries:
/// end the others `Io` or issue them again in `reset_and_resume` (statuses,
/// or the model's command log); drop the `resetting` test in `claim`; latch
/// on the first NCQ timeout (`is_dead`).
#[test]
fn an_ncq_command_past_its_budget_resets_once_and_the_others_end_reset() {
    if MAX_SLOTS < 3 {
        return;
    }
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

/// **Discriminates.** An interface error (`PxIS.IFS`) with commands queued
/// stops the HBA's engine, not the disk's queue: the model keeps what the disk
/// was given across an `ST` toggle and refuses a slot issued while the disk
/// holds its tag. The driver resets the disk through the link before the tags
/// go round again, and ends the commands `Reset` (a write may have reached the
/// medium). Canary `ahci-no-link-reset-canary`: the plain engine restart, the
/// commands end `Io` and the next two reads meet the disk's old tags.
#[test]
fn an_interface_error_with_commands_queued_resets_the_disk_before_tags_are_reused() {
    if MAX_SLOTS < 2 {
        return;
    }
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

/// **Discriminates.** The timeout's HBA reset does not reset the disk on every
/// HBA (the model's `hr_comresets` off keeps the disk's queue across `GHC.HR`):
/// the driver resets the link itself after the HBA, so the tags of the commands
/// the reset abandoned can be given again. Canary
/// `ahci-no-hr-comreset-canary`: the reset trusts `GHC.HR`, and the reads
/// after it meet the disk's old tags.
#[test]
fn a_timeout_reset_resets_the_disk_where_the_hba_reset_does_not() {
    if MAX_SLOTS < 3 {
        return;
    }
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

/// **Discriminates.** An error that stopped the engine while nothing was in
/// the device (a task file error raised after its command ended) is cleared
/// before the next command is issued: the model ignores commands until `ST`
/// toggles, so a driver that drops the event spends its one timeout reset on
/// the next read. Canary `ahci-idle-error-canary`.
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

/// **Discriminates.** The port restart after a fatal error (a link reset takes
/// milliseconds) does not hold the lock every `start` and `reap` takes: a
/// caller that starts a command while the link is held in COMRESET is answered
/// at once, and its command is issued once the port is back. The model runs
/// the other caller at the first read of `PxSSTS` after the COMRESET. Canary
/// `ahci-restart-locked-canary`: the restart runs under the lock and the
/// caller waits for it (the test reports it, it does not hang).
#[test]
fn a_port_restart_does_not_hold_the_lock_of_the_other_callers() {
    if MAX_SLOTS < 3 {
        return;
    }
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

/// **Discriminates.** A command that ends in an error between the driver's
/// two looks at the port is an error: the model completes the flush with ERR
/// and ABRT on the very read of `PxCI` that sees it end (an HBA that clears
/// `PxCI` on a task file error), so the task file read before it says "fine".
/// The driver reads `PxCI` first. The next read works (the halted engine is
/// restarted). Canary `ahci-tfd-first-canary`: the flush is `Ok`.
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

/// **Discriminates.** The interrupt handler leaves the port's registers alone
/// while the timeout's reset has them: an interrupt at the first poll of
/// `PxIS` of the reset's IDENTIFY, with a task file error raised, does not
/// clear the cause (the IDENTIFY then sees the error and fails at once; one
/// stolen by the handler is a "timed out" 200 ms later). The model needs the
/// interrupt at that exact read, which a hardware interrupt makes only by
/// chance: the handler is called from the model's read hook. Canary
/// `ahci-irq-in-reset-canary`: the handler reads and clears `PxIS`.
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

// ── The driver's boundary ───────────────────────────────────────────────

/// **Discriminates.** A PRDT entry holds 1 to 4 MiB: a length of 0 (which
/// would underflow the count) or past it is refused. Canary
/// `ahci-no-guards-canary`.
#[test]
fn a_prd_entry_refuses_a_length_it_cannot_hold() {
    assert_eq!(prd_entry(0x1000, 0), None);
    assert_eq!(prd_entry(0x1000, (1 << 22) + 1), None);
    assert_eq!(prd_entry(0x1000, 1 << 22).unwrap()[3], (1 << 22) - 1);
}

/// **Discriminates.** FUA belongs to a write: a flush or a discard that
/// carries it is refused (and not counted as a FUA write). Canary
/// `ahci-no-guards-canary`.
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

/// **Discriminates.** `release` and `copy_out` take a tag and an offset from
/// the request layer: a tag past the slots or a copy past the staging pages is
/// ignored, not a shift overflow or an index out of bounds in the kernel.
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

/// **Discriminates.** A disk that reports more sectors than a 48-bit LBA
/// names is sized to the LBA's reach, not to what the FIS would truncate.
/// Canary `ahci-no-guards-canary`.
#[test]
fn a_capacity_past_the_48_bit_lba_is_clamped() {
    let mut w = ident_words();
    w[100] = 0;
    w[101] = 0;
    w[103] = 0xFFFF;
    assert_eq!(decode_identify(&w).unwrap().sectors, 1 << 48);
}

// ── DMA coherence ───────────────────────────────────────────────────────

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

    /// **Discriminates.** A controller whose DMA is not coherent (the domain
    /// says so) sees RAM, not the CPU's caches: before `PxCI` the slot's
    /// header, its command table (FIS and PRDT) and the data of a write are
    /// written back, a read's pages are dropped from the cache; once the
    /// command is over the header (the byte count) and a read's pages are
    /// dropped again, so the CPU reads what the HBA wrote. The model names
    /// the memory of each command and splits the maintenance calls at the
    /// moment the HBA starts it. Canary `ahci-no-sync-canary`: no call.
    #[test]
    fn a_non_coherent_controller_gets_cache_maintenance_around_each_command() {
        let _h = crate::dwmshc_tests::CACHE_HOOKS.lock().unwrap_or_else(|e| e.into_inner());
        azos_dma::cache::install(clean_fn, flush_fn);
        let m = Mock::new(1, 0, 64);
        let hw = Ahci::attach(m.clone(), u64::MAX, &NONCOHERENT, false, BUDGETS).expect("attach");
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

/// **Discriminates.** The reset compares the whole IDENTIFY record, not
/// only the size and the flush: a disk that comes back the same size but
/// queuing to another depth is another disk (the slots were sized for this
/// one), and the driver latches dead (`ResetFailed`). Canary: compare only
/// `sectors` and `flush_ext` in `reset_after_timeout`.
#[test]
fn a_reset_that_finds_another_queue_depth_latches_dead() {
    if MAX_SLOTS < 2 {
        return;
    }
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

// ── Force Unit Access ───────────────────────────────────────────────────

/// Write `count` sectors at `lba` through the request layer with `flags`.
fn layer_write(hw: &'static Ahci<Mock>, lba: u64, count: u32, flags: u32) -> (Result<(), Failure>, Vec<u8>) {
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let mut w: Vec<u8> = (0..count as usize * SECTOR).map(|i| (i * 13 % 241) as u8 ^ lba as u8).collect();
    let r = q.transfer(hw, 10, true, lba, count, flags, w.as_mut_ptr(), w.len());
    (r, w)
}

/// **Discriminates.** A disk with NCQ whose IDENTIFY advertises FUA: the
/// driver says so (`caps.fua`), and a write the request layer asks to force
/// is WRITE FPDMA QUEUED with the FUA bit, on the medium a power cut leaves
/// when it completes, with no flush sent. Canary: `fpdma_fis(.., cmd.fua)`
/// -> `fpdma_fis(.., false)` in `start` (the data is in the cache only).
#[test]
fn a_fua_write_with_ncq_is_on_the_medium_when_it_completes() {
    if MAX_SLOTS < 2 {
        return;
    }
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

/// **Discriminates.** Without NCQ a forced write is WRITE DMA FUA EXT (0x3D),
/// on the medium when it completes. Canary: `(true, true) =>
/// ATA_WRITE_DMA_FUA_EXT` -> `ATA_WRITE_DMA_EXT` in `start`.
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

/// **Discriminates.** A disk whose IDENTIFY does not advertise FUA: the
/// driver says so, the request layer refuses a forced write
/// (`UNSUPPORTED`, so `blkdev::fua_commit` callers fall back to write then
/// flush), the driver refuses one handed to it directly, and a plain write
/// followed by a flush is on the medium. Canary: `fua: self.fua` -> `fua:
/// true` in `caps` (the layer sends the forced write; the model records a
/// FUA write to a disk without FUA).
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

// ── TRIM ────────────────────────────────────────────────────────────────

/// **Discriminates.** DATA SET MANAGEMENT is 06h with the TRIM bit in
/// Features and one block in Count; a range of 70000 sectors is two entries
/// (65535, then 4465), each the 48-bit LBA with the count in the top 16
/// bits, little-endian, the rest of the block zero. Canaries: `<< 48` ->
/// `<< 32` in `trim_ranges`; `f[3] = DSM_TRIM` dropped.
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

/// **Discriminates.** A disk whose IDENTIFY has TRIM: the driver offers
/// discard (`max_discard_sectors`), and the request layer's discard of two
/// ranges (one of them two range entries long) deallocates exactly those
/// sectors and no neighbour, as DATA SET MANAGEMENT that waits for the queue
/// of reads in the disk to drain (the model records a command that is not
/// queued issued beside queued ones). Canaries: `max_discard_sectors: if
/// self.trim {..} else {0}` -> `0` (the layer refuses); `trim_ranges` called
/// with `cmd.sectors / 2`.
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

/// **Discriminates.** A disk without TRIM in IDENTIFY: no discard is offered,
/// the request layer refuses one (`UNSUPPORTED`: `blkdev::discard` answers
/// `Unsupported` and FAT32 stops asking), and the driver refuses one handed
/// to it without touching the disk. A disk that advertises TRIM and aborts it
/// ends `Unsupported` too, not `Io`, and carries on. Canaries:
/// `HwOp::Discard if self.trim` -> `HwOp::Discard` (the driver sends it to
/// the disk without TRIM, which the model aborts and logs); `optional`
/// false for the TRIM (`Io`).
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

// ── Completion by interrupt ─────────────────────────────────────────────

thread_local! {
    static HARNESS: RefCell<Option<(Mock, usize)>> = const { RefCell::new(None) };
    static WOKEN: Cell<u32> = const { Cell::new(0) };
    static BLOCKED: Cell<u32> = const { Cell::new(0) };
}

pub(crate) fn h_tid() -> u32 {
    7
}

/// Whether the calling test thread runs an AHCI model: the shared seam
/// (`wait_fake`) then answers as the controller's interrupt harness.
pub(crate) fn harness_active() -> bool {
    HARNESS.with(|h| h.borrow().is_some())
}

pub(crate) fn h_wake(tid: u32) {
    assert_eq!(tid, 7);
    WOKEN.with(|w| w.set(w.get() + 1));
}

/// The driver sleeps: the device makes progress, and if its line is then
/// asserted the interrupt controller runs the handler.
pub(crate) fn h_block(_deadline: u64) -> bool {
    BLOCKED.with(|b| b.set(b.get() + 1));
    HARNESS.with(|h| {
        let h = h.borrow();
        let (m, ahci) = h.as_ref().unwrap();
        if m.step() {
            // SAFETY: the pointer of the `Ahci` the running test owns.
            unsafe { &*(*ahci as *const Ahci<Mock>) }.irq();
        }
    });
    true
}

/// **Discriminates.** With the interrupt on, a command's completion is only
/// seen after the driver slept and the handler ran: the model does not
/// advance on reads, so a driver that polled would never finish. The waiter
/// is woken by the handler (`wake` called with its TID), the interrupt
/// counters move, and IE is enabled only after IDENTIFY. Canary:
/// `wait()` returning `false` at entry (the command never completes in the
/// model's interrupt time; the test's bound fires); or `irq()` not calling
/// `wake` (WOKEN stays 0).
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

/// **Discriminates.** A fatal error arriving by interrupt is handled like a
/// polled one: the sleeping reaper sees the harvested cause, fails the
/// command and restarts the port. Canary: `harvest` not OR-ing into
/// `events` (the cause is cleared at the device and lost: the command then
/// hangs until its budget and the driver dies).
#[test]
fn a_port_error_raised_by_interrupt_is_not_lost() {
    let m = Mock::new(1, 0, 64);
    let hw = new_ahci(&m, true);
    crate::wait_fake::install();
    hw.enable_sleep();
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), &hw as *const Ahci<Mock> as usize)));
    m.with(|m| m.fault = Fault::TaskFile);
    assert_eq!(read(&hw, 0, 2).0, HwStatus::Io);
    assert!(!hw.is_dead());
    assert_eq!(read(&hw, 0, 2).0, HwStatus::Ok);
    expect(&m, 0);
    HARNESS.with(|h| *h.borrow_mut() = None);
}

/// **Discriminates.** NCQ in interrupt mode, through the request layer: the
/// completions are Set Device Bits interrupts, and an NCQ error's log read is
/// a PIO command whose end is a PIO Setup interrupt; the transfer over the
/// bad sector fails, the driver lives, the next transfer works. Canary: a
/// driver that polls in interrupt mode never sees the model progress (the
/// test's bound fires); `IS_SDBS` out of `IE_MASK` (no interrupt for queued
/// completions: the sleeping reaper is woken only by its slice).
#[test]
fn ncq_by_interrupt_and_its_error_recovery() {
    if MAX_SLOTS < 2 {
        return;
    }
    let m = Mock::ncq(1, 0, 2048, 32);
    let hw: &'static Ahci<Mock> = Box::leak(Box::new(new_ahci(&m, true)));
    crate::wait_fake::install();
    hw.enable_sleep();
    HARNESS.with(|h| *h.borrow_mut() = Some((m.clone(), hw as *const Ahci<Mock> as usize)));
    WOKEN.with(|w| w.set(0));
    let q: &'static ReqQueue = Box::leak(Box::new(ReqQueue::new()));
    let count = XFER_SECTORS as u32 * 4;
    let mut buf = vec![0u8; count as usize * SECTOR];
    q.transfer(hw, 10, false, 100, count, 0, buf.as_mut_ptr(), buf.len()).expect("read");
    assert_eq!(buf, m.disk(100, count as usize));
    assert!(m.with(|m| m.max_in_flight) >= 2);
    assert!(WOKEN.with(|w| w.get()) >= 1, "no interrupt woke the reaper");
    m.with(|m| {
        assert_ne!(m.ports[0].ie & IS_SDBS, 0, "no interrupt for queued completions");
        m.bad.push(100 + XFER_SECTORS as u64);
    });
    assert!(q.transfer(hw, 10, false, 100, count, 0, buf.as_mut_ptr(), buf.len()).is_err());
    assert!(!hw.is_dead());
    assert_eq!(m.with(|m| m.log_reads), 1);
    m.with(|m| m.bad.clear());
    q.transfer(hw, 10, false, 1000, count, 0, buf.as_mut_ptr(), buf.len()).expect("read after the error");
    assert_eq!(buf, m.disk(1000, count as usize));
    expect(&m, 0);
    HARNESS.with(|h| *h.borrow_mut() = None);
}
