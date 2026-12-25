// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The order of an installation. A disk is given its first table last, once what the table names is durable and was read back, so one that was cut short starts nothing and can be installed again.

use azos_crypto::sha256::{Digest, Sha256};
use azos_devif::block::{BlankDisk, ASKED_ERASED, ASKED_NOT_DONE, ASKED_OPEN};
use azos_devif::outcome;
use azos_drv_api::partition::{Guid, SECTOR};

use crate::gpt::{Ids, Layout, RECORDS_SECTORS};

/// Bytes read or written at a time.
pub const CHUNK: usize = 64 * 1024;
/// Tables written before giving up on names no other disk has.
const TRIES: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The system's image, on the medium.
    Image,
    /// The disk that is installed.
    Disk,
}

/// The machine under the installer. Sectors are of 512 bytes. A read or write is of whole ones and at most [`CHUNK`] bytes.
pub trait Machine {
    fn read(&mut self, from: Source, sector: u64, buf: &mut [u8]) -> bool;
    fn write(&mut self, sector: u64, buf: &[u8]) -> bool;
    /// `Block::ask`, or with `erase` `Block::erase`. `Err`: the outcome.
    fn ask(&mut self, name: u64, erase: bool) -> Result<(), u32>;
    /// `Block::asked`, once the question is off the screen.
    fn answer(&mut self) -> u32;
    /// `Block::installed`.
    fn installed(&mut self) -> Result<u32, u32>;
    fn random(&mut self, out: &mut Guid) -> bool;
    /// Tell the person where it is.
    fn tell(&mut self, step: Step);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The question on the trusted screen: may everything on the disk be erased?
    Erase,
    /// May the system be installed on it? With `erases`, one yes is for both.
    Install { erases: bool },
    Copy { done: u64, of: u64 },
    Check { done: u64, of: u64 },
    Table,
}

/// Why the disk has no system on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    TooSmall,
    /// This build installs on empty disks only.
    EmptyOnly,
    /// Nobody typed the code.
    No,
    /// They did, and the kernel found another disk there, or this one not as it was.
    Changed,
    /// The question could not be put: the outcome.
    Unasked(u32),
    /// The image on the medium could not be read.
    Source,
    /// The disk could not be written, or read back.
    Disk,
    /// What the disk gives back is not what the medium gave.
    Differs,
    NoRandom,
    /// Another disk here has a partition with the same GUID.
    Twin,
    /// The kernel found no table where one was written.
    Table,
}

/// Put the system of `system` sectors on `disk`, with `swap` sectors of swap named `swap_id`. `used`: something is written on the disk.
/// With an `Err` the disk starts nothing.
pub fn install<M: Machine>(m: &mut M, disk: &BlankDisk, used: bool, system: u64, swap: (u64, Guid), buf: &mut [u8; CHUNK]) -> Result<(), Stop> {
    let plan = Layout::plan(disk.sectors, disk.block_shift, system, swap.0).ok_or(Stop::TooSmall)?;
    open(m, disk.name, used)?;
    let sum = copy(m, plan.system.first, system, buf)?;
    // The keys, the marks and the identity of the machine that made the medium are not this one's. The first boot makes them.
    buf.fill(0);
    let waiting = azos_crypto::secure_channel::link_key_waiting();
    buf[..waiting.len()].copy_from_slice(&waiting);
    wrote(m.write(plan.records.first, &buf[..RECORDS_SECTORS as usize * SECTOR]))?;
    let same = read_back(m, plan.system.first, system, buf)? == sum;
    let records = &mut buf[..RECORDS_SECTORS as usize * SECTOR];
    wrote(m.read(Source::Disk, plan.records.first, records))?;
    let (mark, rest) = records.split_at(waiting.len());
    if !same || mark != waiting || rest.iter().any(|&b| b != 0) {
        return Err(Stop::Differs);
    }
    m.tell(Step::Table);
    for _ in 0..TRIES {
        let ids = Ids { disk: fresh(m)?, parts: [fresh(m)?, swap.1, fresh(m)?] };
        tables(m, &plan, &ids, buf)?;
        match m.installed() {
            Ok(_) => return Ok(()),
            Err(outcome::REFUSED) => no_table(m)?,
            Err(_) => {
                no_table(m)?;
                return Err(Stop::Table);
            }
        }
    }
    Err(Stop::Twin)
}

/// Have the person open the disk. A used one is asked for as it is first: only a build with one yes for both takes it.
fn open<M: Machine>(m: &mut M, name: u64, used: bool) -> Result<(), Stop> {
    if used {
        match ask(m, name, false, Step::Install { erases: true }) {
            Err(Stop::Unasked(outcome::REFUSED)) => {}
            asked => return heard(m, asked, ASKED_OPEN),
        }
        let asked = ask(m, name, true, Step::Erase);
        if asked == Err(Stop::Unasked(outcome::REFUSED)) {
            return Err(Stop::EmptyOnly);
        }
        heard(m, asked, ASKED_ERASED)?;
    }
    let asked = ask(m, name, false, Step::Install { erases: false });
    heard(m, asked, ASKED_OPEN)
}

fn ask<M: Machine>(m: &mut M, name: u64, erase: bool, step: Step) -> Result<(), Stop> {
    m.ask(name, erase).map_err(Stop::Unasked)?;
    m.tell(step);
    Ok(())
}

fn heard<M: Machine>(m: &mut M, asked: Result<(), Stop>, want: u32) -> Result<(), Stop> {
    asked?;
    match m.answer() {
        got if got == want => Ok(()),
        ASKED_NOT_DONE => Err(Stop::Changed),
        _ => Err(Stop::No),
    }
}

fn copy<M: Machine>(m: &mut M, to: u64, sectors: u64, buf: &mut [u8; CHUNK]) -> Result<Digest, Stop> {
    let mut sum = Sha256::new();
    for (at, len) in chunks(sectors) {
        m.tell(Step::Copy { done: at, of: sectors });
        let part = &mut buf[..len];
        if !m.read(Source::Image, at, part) {
            return Err(Stop::Source);
        }
        sum.update(part);
        wrote(m.write(to + at, part))?;
    }
    Ok(sum.finalize())
}

fn read_back<M: Machine>(m: &mut M, from: u64, sectors: u64, buf: &mut [u8; CHUNK]) -> Result<Digest, Stop> {
    let mut sum = Sha256::new();
    for (at, len) in chunks(sectors) {
        m.tell(Step::Check { done: at, of: sectors });
        let part = &mut buf[..len];
        wrote(m.read(Source::Disk, from + at, part))?;
        sum.update(part);
    }
    Ok(sum.finalize())
}

/// `(sector, bytes)` of each piece of a run.
fn chunks(sectors: u64) -> impl Iterator<Item = (u64, usize)> {
    const RUN: u64 = (CHUNK / SECTOR) as u64;
    (0..sectors.div_ceil(RUN)).map(move |i| (i * RUN, (sectors - i * RUN).min(RUN) as usize * SECTOR))
}

/// The second table, all of the first but its first sector, and that one alone once the rest is durable.
fn tables<M: Machine>(m: &mut M, plan: &Layout, ids: &Ids, buf: &mut [u8; CHUNK]) -> Result<(), Stop> {
    let (at, len) = plan.backup(ids, buf);
    wrote(m.write(at, &buf[..len]))?;
    let len = plan.primary(ids, buf);
    wrote(m.write(1, &buf[SECTOR..len]))?;
    durable(m)?;
    wrote(m.write(0, &buf[..SECTOR]))
}

/// The kernel did not take the table: the disk is left with none.
fn no_table<M: Machine>(m: &mut M) -> Result<(), Stop> {
    wrote(m.write(0, &[0; SECTOR]))?;
    durable(m)
}

/// With no table on the disk yet, `installed` finds none and has made what was written durable.
fn durable<M: Machine>(m: &mut M) -> Result<(), Stop> {
    wrote(m.installed() == Err(outcome::NO_RESOURCE))
}

fn wrote(ok: bool) -> Result<(), Stop> {
    if ok { Ok(()) } else { Err(Stop::Disk) }
}

/// A random GUID, marked as one (version 4).
fn fresh<M: Machine>(m: &mut M) -> Result<Guid, Stop> {
    let mut g = [0; 16];
    if !m.random(&mut g) {
        return Err(Stop::NoRandom);
    }
    // Its first three fields are little-endian, so the version is in the high half of byte 7.
    g[7] = g[7] & 0x0F | 0x40;
    g[8] = g[8] & 0x3F | 0x80;
    Ok(g)
}

impl core::fmt::Display for Stop {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Stop::TooSmall => "the disk is too small for the system",
            Stop::EmptyOnly => "it has data, and this system installs on empty disks only: empty it elsewhere",
            Stop::No => "nobody typed the code, so nothing was written",
            Stop::Changed => "the code was typed, but the disk was left: it is not the one that was shown, something is written on it by now, or it could not be erased. List the disks again",
            Stop::Unasked(outcome::BUSY) => "another question is on the screen, the last one was refused a moment ago, or this system uses the disk: try again in a minute",
            Stop::Unasked(outcome::NOT_READY) => "this machine has no trusted screen, or no randomness for a code",
            Stop::Unasked(outcome::NO_RESOURCE | outcome::REFUSED) => "the disk is not what it was: list the disks again",
            Stop::Unasked(_) => "this program may not ask for a disk",
            Stop::Source => "the image on the medium could not be read",
            Stop::Disk => "the disk could not be written or read",
            Stop::Differs => "the disk does not give back what was written",
            Stop::NoRandom => "there is no randomness yet for the disk's name",
            Stop::Twin => "another disk of this machine has a partition with the same name: take it out",
            Stop::Table => "the kernel does not find the partitions that were written",
        })
    }
}
