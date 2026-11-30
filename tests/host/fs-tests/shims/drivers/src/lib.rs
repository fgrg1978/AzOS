// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host stand-in for the RV64-only driver crates the filesystem tests cannot link.

use std::sync::Mutex;

pub const SHIM_SECTOR: usize = 512;

struct Disk {
    data: Vec<u8>,
    reads: u32,
    writes: u32,
    fail_after: Option<u32>,
    /// Every read that covers this sector fails.
    bad_sector: Option<u64>,
    write_fail_after: Option<u32>,
    /// Fail only the write whose ordinal (`writes` before it) is this, then let later writes through.
    write_fail_nth: Option<u32>,
    /// `Some` while the write cache is volatile: what survives a power cut.
    durable: Option<Vec<u8>>,
    flush_mode: FlushMode,
    events: Vec<DiskEvent>,
    log: Vec<LogEntry>,
    fua: bool,
    discard: bool,
    flushes: u32,
    discards: Vec<DiscardEntry>,
    discard_calls: u32,
}

/// One discard the device took: the sectors, and how many writes and confirmed flushes it had seen before (what ordered it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardEntry { pub sector: u64, pub count: u32, pub writes_before: u32, pub flushes_before: u32 }

/// `Fua`: the writes of that command, logged just before, are durable, and nothing issued later is ordered before them.
/// A flush for the power-cut model, but not one the device was asked to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEntry { Write(u64, Vec<u8>), Flush, Fua }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushMode { Ok, Unsupported, Io }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskEvent { Write(u64), Flush }

static DISK: Mutex<Option<Disk>> = Mutex::new(None);

static ON_DISCARD: Mutex<Option<fn(&[(u64, u32)])>> = Mutex::new(None);

/// Install or remove the hook run on every discard before the device lock is taken: the volume as it is while the chain is discarded.
pub fn disk_on_discard(f: Option<fn(&[(u64, u32)])>) {
    *ON_DISCARD.lock().unwrap() = f;
}

/// Install `image`. The length need not be sector-aligned. Reads past the end fail, as a short image does on hardware.
pub fn disk_load(image: Vec<u8>) {
    *DISK.lock().unwrap() = Some(Disk {
        data: image, reads: 0, writes: 0, fail_after: None, bad_sector: None, write_fail_after: None, write_fail_nth: None,
        durable: None, flush_mode: FlushMode::Ok, events: Vec::new(), log: Vec::new(),
        fua: false, discard: false, flushes: 0, discards: Vec::new(), discard_calls: 0,
    });
}

/// Native FUA on or off. With it, `fua_commit` answers yes and a `write_run` with `fua` is durable when it returns.
pub fn disk_fua(on: bool) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.fua = on; }
}

/// Discard support on or off. Off, and `blkdev::discard` answers Unsupported.
pub fn disk_discard(on: bool) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.discard = on; }
}

/// Discards the device took since the last call (or `disk_load`).
pub fn disk_take_discards() -> Vec<DiscardEntry> {
    DISK.lock().unwrap().as_mut().map(|d| core::mem::take(&mut d.discards)).unwrap_or_default()
}

pub fn disk_flushes() -> u32 {
    DISK.lock().unwrap().as_ref().map_or(0, |d| d.flushes)
}

/// `blkdev::discard` calls since the load, including those the device refused.
pub fn disk_discard_calls() -> u32 {
    DISK.lock().unwrap().as_ref().map_or(0, |d| d.discard_calls)
}

/// Write/flush log since the last call (or `disk_load`). A multi-sector write is one entry per sector: the device may persist part of it.
pub fn disk_take_log() -> Vec<LogEntry> {
    DISK.lock().unwrap().as_mut().map(|d| core::mem::take(&mut d.log)).unwrap_or_default()
}

/// From now a write is durable only after a successful `blkdev::flush`. Everything on the disk at this moment counts as durable.
pub fn disk_writeback() {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.durable = Some(d.data.clone()); }
}

/// What a power cut leaves: the durable image under a volatile cache, the whole disk otherwise.
pub fn disk_durable_image() -> Vec<u8> {
    let g = DISK.lock().unwrap();
    let d = g.as_ref().expect("no disk loaded");
    d.durable.clone().unwrap_or_else(|| d.data.clone())
}

/// The whole medium as the device holds it now, volatile cache included.
pub fn disk_image() -> Vec<u8> {
    DISK.lock().unwrap().as_ref().expect("no disk loaded").data.clone()
}

pub fn disk_flush_mode(m: FlushMode) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.flush_mode = m; }
}

/// Write/flush sequence issued since the last call (or `disk_load`). The call clears it.
pub fn disk_events() -> Vec<DiskEvent> {
    DISK.lock().unwrap().as_mut().map(|d| core::mem::take(&mut d.events)).unwrap_or_default()
}

/// Fail every read from the `n`-th on. `0` fails immediately.
pub fn disk_fail_after(n: u32) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.fail_after = Some(n); }
}

/// Every read that covers `sector` fails. The next `disk_load` clears it.
pub fn disk_bad_sector(sector: u64) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.bad_sector = Some(sector); }
}

/// Fail every write from the `n`-th on (`0` fails immediately). The device is left untouched, and `writes` still increments.
pub fn disk_write_fail_after(n: u32) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.write_fail_after = Some(n); }
}

/// Fail only the `n`-th write from now (`0` is the next) and let later writes through. The device is not touched.
pub fn disk_write_fail_nth(n: u32) {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.write_fail_nth = Some(d.writes + n); }
}

pub fn disk_write_fail_clear() {
    if let Some(d) = DISK.lock().unwrap().as_mut() { d.write_fail_after = None; d.write_fail_nth = None; }
}

/// `(reads, writes)` issued since `disk_load`.
pub fn disk_stats() -> (u32, u32) {
    DISK.lock().unwrap().as_ref().map(|d| (d.reads, d.writes)).unwrap_or((0, 0))
}

pub fn disk_peek(sector: u64) -> Option<Vec<u8>> {
    let g = DISK.lock().unwrap();
    let d = g.as_ref()?;
    let off = (sector as usize).checked_mul(SHIM_SECTOR)?;
    d.data.get(off..off + SHIM_SECTOR).map(|s| s.to_vec())
}

/// Write a sector straight into the device, past `blkdev::write`: no counters, no write-fail check. Another hart's writer.
pub fn disk_poke(sector: u64, bytes: &[u8]) {
    let mut g = DISK.lock().unwrap();
    if let Some(d) = g.as_mut() {
        let off = (sector as usize) * SHIM_SECTOR;
        let end = (off + bytes.len()).min(d.data.len());
        if end > off {
            d.data[off..end].copy_from_slice(&bytes[..end - off]);
        }
    }
}

/// The kernel's partition table. The FAT32 driver mounts from it.
#[path = "../../../../../../crates/drivers/block/src/partition.rs"]
pub mod partition;

/// The kernel's write observer. The shim's `blkdev::write` reports through it exactly as the kernel's does.
#[path = "../../../../../../crates/drivers/block/src/write_observer.rs"]
pub mod write_observer;

/// Next read covering sector `.0` returns the old bytes, then, before the caller uses them, `.2` is written to sector `.1` through `blkdev::write`.
static WRITE_DURING_READ: Mutex<Option<(u64, u64, Vec<u8>)>> = Mutex::new(None);

pub fn disk_write_during_read_of(trigger: u64, sector: u64, bytes: &[u8]) {
    *WRITE_DURING_READ.lock().unwrap() = Some((trigger, sector, bytes.to_vec()));
}

/// Called at the start of every device write, before its bytes land: what a reader on another hart would see then.
static BEFORE_WRITE: Mutex<Option<fn()>> = Mutex::new(None);

pub fn disk_before_write(f: Option<fn()>) {
    *BEFORE_WRITE.lock().unwrap() = f;
}

pub mod blkdev {
    use super::*;

    pub fn read(sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        super::write_observer::before_read(sector, count);
        read_quiet(sector, count, buf)
    }

    pub fn note_external_read(sector: u64, count: u32) {
        super::write_observer::before_read(sector, count);
    }

    pub fn set_read_observer(f: fn(u64, u32), held: fn(u64, u32) -> bool) {
        super::write_observer::set_read(f, held);
    }

    pub fn read_would_wait(sector: u64, count: u32) -> bool {
        super::write_observer::read_would_wait(sector, count)
    }

    pub fn capacity_sectors() -> u64 {
        DISK.lock().unwrap().as_ref().map_or(0, |d| (d.data.len() / SHIM_SECTOR) as u64)
    }

    pub fn read_quiet(sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        {
            let mut g = DISK.lock().unwrap();
            let d = g.as_mut().ok_or(())?;
            if let Some(n) = d.fail_after {
                if d.reads >= n { d.reads += 1; return Err(()); }
            }
            if let Some(b) = d.bad_sector {
                if (sector..sector + count as u64).contains(&b) { d.reads += 1; return Err(()); }
            }
            let len = (count as usize) * SHIM_SECTOR;
            let off = (sector as usize).checked_mul(SHIM_SECTOR).ok_or(())?;
            let end = off.checked_add(len).ok_or(())?;
            if end > d.data.len() || buf.len() < len { return Err(()); }
            buf[..len].copy_from_slice(&d.data[off..end]);
            d.reads += 1;
        }
        let racing = {
            let mut w = WRITE_DURING_READ.lock().unwrap();
            match w.as_ref() {
                Some((t, _, _)) if (sector..sector + count as u64).contains(t) => w.take(),
                _ => None,
            }
        };
        if let Some((_, s, bytes)) = racing {
            let n = (bytes.len() / SHIM_SECTOR) as u32;
            write(s, n, &bytes)?;
        }
        Ok(())
    }

    pub fn write(sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
        let r = write_quiet(sector, count, buf);
        super::write_observer::notify(sector, count);
        r
    }

    pub fn note_external_write(sector: u64, count: u32) {
        super::write_observer::notify(sector, count);
    }

    pub fn set_write_observer(f: fn(u64, u32)) {
        super::write_observer::set(f);
    }

    pub fn write_quiet(sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
        let hook = *BEFORE_WRITE.lock().unwrap();
        if let Some(f) = hook { f(); }
        let mut g = DISK.lock().unwrap();
        let d = g.as_mut().ok_or(())?;
        if let Some(n) = d.write_fail_after {
            if d.writes >= n { d.writes += 1; return Err(()); }
        }
        if d.write_fail_nth == Some(d.writes) {
            d.write_fail_nth = None;
            d.writes += 1;
            return Err(());
        }
        let len = (count as usize) * SHIM_SECTOR;
        let off = (sector as usize).checked_mul(SHIM_SECTOR).ok_or(())?;
        let end = off.checked_add(len).ok_or(())?;
        if end > d.data.len() || buf.len() < len { return Err(()); }
        d.data[off..end].copy_from_slice(&buf[..len]);
        d.writes += 1;
        d.events.push(DiskEvent::Write(sector));
        for i in 0..count as usize {
            d.log.push(LogEntry::Write(
                sector + i as u64, buf[i * SHIM_SECTOR..(i + 1) * SHIM_SECTOR].to_vec()));
        }
        Ok(())
    }

    use azos_drv_api::block::FlushError;

    /// With `preflush`, a flush first (`Unsupported` passes, as there is nothing to order; any other failure stops the write), then the device write.
    /// With `fua`, those sectors are durable when it returns.
    pub fn write_run(sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), ()> {
        if fua && !fua_commit() {
            return Err(());
        }
        if preflush {
            match flush() {
                Ok(()) | Err(FlushError::Unsupported) => {}
                Err(FlushError::Io) => return Err(()),
            }
        }
        write_quiet(sector, count, buf)?;
        if fua {
            let mut g = DISK.lock().unwrap();
            let d = g.as_mut().ok_or(())?;
            let (lo, hi) = (sector as usize * SHIM_SECTOR, (sector as usize + count as usize) * SHIM_SECTOR);
            let now = d.data[lo..hi].to_vec();
            if let Some(dur) = d.durable.as_mut() { dur[lo..hi].copy_from_slice(&now); }
            d.log.push(LogEntry::Fua);
        }
        Ok(())
    }

    /// Kconfig `BLK_FUA` and a device whose FUA is native.
    pub fn fua_commit() -> bool {
        azos_limits::BLK_FUA && DISK.lock().unwrap().as_ref().is_some_and(|d| d.fua)
    }

    pub const DISCARD: bool = !azos_limits::BLK_DISCARD_OFF;

    pub use azos_drv_api::block::DiscardError;

    /// The sectors read as zeros afterwards, on the medium and in the durable image alike.
    pub fn discard(runs: &[(u64, u32)]) -> Result<(), DiscardError> {
        if !DISCARD || runs.is_empty() { return Ok(()); }
        let hook = *ON_DISCARD.lock().unwrap();
        if let Some(f) = hook { f(runs); }
        let mut g = DISK.lock().unwrap();
        let d = g.as_mut().ok_or(DiscardError::Io)?;
        d.discard_calls += 1;
        if !d.discard { return Err(DiscardError::Unsupported); }
        for &(sector, count) in runs {
            let (lo, hi) = (sector as usize * SHIM_SECTOR, (sector as usize + count as usize) * SHIM_SECTOR);
            if hi > d.data.len() { return Err(DiscardError::Io); }
            d.data[lo..hi].fill(0);
            if let Some(dur) = d.durable.as_mut() { dur[lo..hi].fill(0); }
            d.discards.push(DiscardEntry { sector, count, writes_before: d.writes, flushes_before: d.flushes });
        }
        Ok(())
    }

    /// Answer per `disk_flush_mode`. On `Ok`, everything written so far becomes durable. A failed flush makes nothing durable.
    pub fn flush() -> Result<(), FlushError> {
        let mut g = DISK.lock().unwrap();
        let d = g.as_mut().ok_or(FlushError::Io)?;
        match d.flush_mode {
            FlushMode::Unsupported => return Err(FlushError::Unsupported),
            FlushMode::Io => return Err(FlushError::Io),
            FlushMode::Ok => {}
        }
        d.events.push(DiskEvent::Flush);
        d.log.push(LogEntry::Flush);
        d.flushes += 1;
        if d.durable.is_some() { d.durable = Some(d.data.clone()); }
        Ok(())
    }
}

/// Diagnostics go to stdout. Swallowing them would hide a message a failing test wants to show.
#[macro_export]
macro_rules! kprintln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}

/// Leveled forms: every level prints on the host.
#[macro_export]
macro_rules! kerr {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kwarn {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kinfo {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kdebug {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsoleln {
    () => { println!() };
    ($($arg:tt)*) => { println!($($arg)*) };
}
#[macro_export]
macro_rules! kconsole {
    ($($arg:tt)*) => { print!($($arg)*) };
}

/// `vfs::init` installs the `/dev/stdout` callback, so `putc` has to exist. Bytes go to stdout, which the test harness captures per test.
pub mod uart {
    use std::io::Write;

    pub fn putc(c: u8) {
        let _ = std::io::stdout().write_all(&[c]);
    }

    /// `/dev/stdout`'s device callback writes through this.
    pub fn console_write_ring3(bytes: &[u8]) {
        let _ = std::io::stdout().write_all(bytes);
    }
}

