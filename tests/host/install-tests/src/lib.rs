// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The installer over a machine in memory: `userspace/lib/install`. What it writes is read by the kernel's own partition parser.
#![cfg(test)]

use azos_devif::block::{BlankDisk, ASKED_ERASED, ASKED_NOT_DONE, ASKED_OPEN, ASKED_REFUSED, BLANK_ID_SERIAL, BLANK_ID_WWN};
use azos_devif::outcome;
use azos_drv_api::partition::{parse, verify_backup, Guid, Scheme, Table, SECTOR};
use azos_install::{afterwards, install, Layout, Machine, Said, Source, Step, Stop, CHUNK, RECORDS_SECTORS};

const IMAGE: u64 = 300;
const SWAP: u64 = 2048;
const SWAP_ID: Guid = [0x46; 16];
/// Room for all three partitions and both tables.
const DISK: u64 = 8 << 11;

/// What the kernel does with a used disk (Kconfig `BLK_INSTALL_USED_*`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    Separate,
    OneYes,
    Never,
}

struct Fake {
    image: Vec<u8>,
    disk: Vec<u8>,
    /// What a power cut leaves.
    durable: Vec<u8>,
    shift: u8,
    used: bool,
    rule: Rule,
    /// Questions put to the person: was it about an erase?
    asked: Vec<bool>,
    says_yes: bool,
    /// Another disk is there by the time of the answer to this question, the first being 1.
    swapped_at: usize,
    answer: u32,
    /// Writes that land before the disk takes no more.
    writes: usize,
    done: usize,
    /// The sector the disk gives back wrong.
    bad: Option<u64>,
    flush_fails: bool,
    /// How many tables another disk's names are in.
    twins: usize,
    random: u8,
    steps: Vec<Step>,
}

impl Fake {
    fn new(shift: u8) -> Fake {
        // Old data everywhere but where the kernel looks to call a disk blank.
        let mut disk = vec![0xAA; DISK as usize * SECTOR];
        let tail = disk.len() - (34 << shift);
        disk[..1 << 20].fill(0);
        disk[tail..].fill(0);
        Fake {
            image: (0..IMAGE as usize * SECTOR).map(|i| (i / 7) as u8).collect(),
            durable: disk.clone(),
            disk,
            shift,
            used: false,
            rule: Rule::Separate,
            asked: Vec::new(),
            says_yes: true,
            swapped_at: 0,
            answer: 0,
            writes: usize::MAX,
            done: 0,
            bad: None,
            flush_fails: false,
            twins: 0,
            random: 0,
            steps: Vec::new(),
        }
    }

    fn run(&mut self) -> Result<(), Stop> {
        let disk = BlankDisk { name: 7, sectors: DISK, block_shift: self.shift, ..BlankDisk::default() };
        self.run_on(&disk)
    }

    fn run_on(&mut self, disk: &BlankDisk) -> Result<(), Stop> {
        let used = self.used;
        install(self, disk, used, IMAGE, (SWAP, SWAP_ID), &mut [0; CHUNK])
    }

    fn table(&self) -> Table {
        table(&self.disk, self.shift)
    }
}

fn table(disk: &[u8], shift: u8) -> Table {
    parse(DISK, shift, &mut |lba, out: &mut [u8; SECTOR]| {
        out.copy_from_slice(&disk[lba as usize * SECTOR..][..SECTOR]);
        Ok(())
    })
    .expect("a table that does not add up")
}

impl Machine for Fake {
    fn read(&mut self, from: Source, sector: u64, buf: &mut [u8]) -> bool {
        let at = sector as usize * SECTOR;
        let of = if from == Source::Image { &self.image } else { &self.disk };
        buf.copy_from_slice(&of[at..at + buf.len()]);
        let run = sector..sector + (buf.len() / SECTOR) as u64;
        if let Some(bad) = self.bad.filter(|b| from == Source::Disk && run.contains(b)) {
            buf[(bad - sector) as usize * SECTOR] ^= 1;
        }
        true
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> bool {
        assert_eq!(self.answer, ASKED_OPEN, "written before the person said yes");
        if self.done == self.writes {
            return false;
        }
        self.done += 1;
        let at = sector as usize * SECTOR;
        if sector == 0 && buf.iter().any(|&b| b != 0) {
            assert_eq!(buf.len(), SECTOR, "the first sector goes alone");
            assert!(self.disk == self.durable, "a table over what a power cut can still lose");
        }
        self.disk[at..at + buf.len()].copy_from_slice(buf);
        true
    }

    fn ask(&mut self, _name: u64, erase: bool) -> Result<(), u32> {
        let allowed = match self.rule {
            Rule::Separate => erase,
            Rule::OneYes => true,
            Rule::Never => false,
        };
        if self.used && !allowed {
            return Err(outcome::REFUSED);
        }
        self.asked.push(erase);
        self.answer = match (self.says_yes, erase) {
            (false, _) => ASKED_REFUSED,
            _ if self.asked.len() == self.swapped_at => ASKED_NOT_DONE,
            (true, true) => ASKED_ERASED,
            (true, false) => ASKED_OPEN,
        };
        self.used &= !self.says_yes;
        Ok(())
    }

    fn answer(&mut self) -> u32 {
        self.answer
    }

    fn installed(&mut self) -> Result<u32, u32> {
        if self.flush_fails {
            return Err(outcome::FAULT);
        }
        self.durable = self.disk.clone();
        let t = self.table();
        if t.scheme == Scheme::None {
            return Err(outcome::NO_RESOURCE);
        }
        if self.twins != 0 {
            self.twins -= 1;
            return Err(outcome::REFUSED);
        }
        Ok(t.count as u32)
    }

    fn random(&mut self, out: &mut Guid) -> bool {
        self.random += 1;
        *out = [self.random; 16];
        true
    }

    fn tell(&mut self, step: Step) {
        self.steps.push(step);
    }
}

/// The kernel's parser reads both tables, on a disk of 512-byte blocks and on one of 4 KiB.
#[test]
fn both_tables_read_back() {
    for shift in [9, 12] {
        let mut m = Fake::new(shift);
        assert_eq!(m.run(), Ok(()));
        let t = m.table();
        assert_eq!((t.scheme, t.count), (Scheme::Gpt, 3));
        let (system, swap, records) = (t.parts[0], t.parts[1], t.parts[2]);
        assert!(system.sectors >= IMAGE && !system.is_swap() && !system.is_records());
        assert!(swap.is_swap() && swap.sectors == SWAP && t.guids[1] == SWAP_ID);
        assert!(records.is_records() && records.sectors >= RECORDS_SECTORS);
        assert!(m.disk[system.start as usize * SECTOR..][..m.image.len()] == m.image[..]);
        let mut read = |lba: u64, out: &mut [u8; SECTOR]| {
            out.copy_from_slice(&m.disk[lba as usize * SECTOR..][..SECTOR]);
            Ok(())
        };
        assert_eq!(verify_backup(DISK, shift, &mut read), Ok(()));
    }
}

/// Cut at every write: no reader finds a table until the last one, neither on the disk nor on what a power cut leaves of it.
#[test]
fn a_cut_leaves_no_table() {
    let mut whole = Fake::new(9);
    assert_eq!(whole.run(), Ok(()));
    assert!(whole.done > 4);
    for writes in 0..whole.done {
        let mut m = Fake { writes, ..Fake::new(9) };
        assert_eq!(m.run(), Err(Stop::Disk));
        assert_eq!((m.table().scheme, table(&m.durable, 9).scheme), (Scheme::None, Scheme::None), "after {writes} writes");
    }
    let mut m = Fake { flush_fails: true, ..Fake::new(9) };
    assert_eq!((m.run(), m.table().scheme), (Err(Stop::Disk), Scheme::None), "a table over an image that is not durable");
}

/// Nothing of what was in the middle of the disk is in the machine's records: only the mark that it has no identity yet.
#[test]
fn records_start_empty() {
    let mut m = Fake::new(9);
    assert_eq!(m.run(), Ok(()));
    let t = m.table();
    let at = t.parts[t.records_index().unwrap()].start;
    let records = &m.disk[at as usize * SECTOR..][..RECORDS_SECTORS as usize * SECTOR];
    let mark = azos_crypto::secure_channel::link_key_waiting();
    assert!(records.starts_with(&mark) && records[mark.len()..].iter().all(|&b| b == 0), "the first boot makes its identity");
    let kept = include_str!("../../../../kernel/src/reserved_tail.rs");
    assert!(kept.contains(&format!("pub const TAIL_SECTORS: u32 = {RECORDS_SECTORS};")), "the kernel keeps another number of sectors there");
    let mut m = Fake { bad: Some(at), ..Fake::new(9) };
    assert_eq!((m.run(), m.table().scheme), (Err(Stop::Differs), Scheme::None));
}

/// Two disks with a partition of one name are both closed, so no two get one. The swap's is what a build's row names.
#[test]
fn two_installs_share_no_guid() {
    let mut m = Fake::new(9);
    assert_eq!(m.run(), Ok(()));
    let first = m.table();
    let mut m = Fake { random: m.random, ..Fake::new(9) };
    assert_eq!(m.run(), Ok(()));
    let second = m.table();
    let all = [first.disk, first.guids[0], first.guids[2], second.disk, second.guids[0], second.guids[2]];
    for (i, g) in all.iter().enumerate() {
        assert!(!all[..i].contains(g), "{g:02x?} twice");
        assert_eq!((g[7] >> 4, g[8] >> 6), (4, 2), "not marked as random");
    }
}

#[test]
fn a_flipped_sector_is_reported() {
    let mut m = Fake { bad: Some(2048 + IMAGE - 1), ..Fake::new(9) };
    assert_eq!((m.run(), m.table().scheme), (Err(Stop::Differs), Scheme::None));
}

/// Before the person is asked anything.
#[test]
fn small_disk_is_refused_first() {
    let mut m = Fake::new(9);
    let least = (1..DISK).find(|&n| Layout::plan(n, 9, IMAGE, SWAP).is_some()).unwrap();
    for (sectors, block_shift) in [(least - 1, 9), (0, 9), (DISK, 8), (DISK, 13)] {
        let disk = BlankDisk { sectors, block_shift, ..BlankDisk::default() };
        assert_eq!(m.run_on(&disk), Err(Stop::TooSmall));
    }
    assert_eq!((m.asked.len(), m.done), (0, 0));
}

#[test]
fn a_no_writes_nothing() {
    for used in [false, true] {
        let mut m = Fake { says_yes: false, used, ..Fake::new(9) };
        assert_eq!((m.run(), m.asked.len(), m.done), (Err(Stop::No), 1, 0));
    }
}

/// The person said yes, and the kernel found another disk there: they are not told that they said no.
#[test]
fn swapped_disk_is_said() {
    for (used, swapped_at) in [(false, 1), (true, 1), (true, 2)] {
        let mut m = Fake { used, swapped_at, ..Fake::new(9) };
        assert_eq!((m.run(), m.asked.len(), m.done), (Err(Stop::Changed), swapped_at, 0));
    }
}

/// The program follows whatever the kernel does with a used disk: it has no rule of its own.
#[test]
fn each_used_rule_is_followed() {
    for (rule, want, asked, one_yes) in [
        (Rule::Separate, Ok(()), &[true, false][..], false),
        (Rule::OneYes, Ok(()), &[false][..], true),
        (Rule::Never, Err(Stop::EmptyOnly), &[][..], false),
    ] {
        let mut m = Fake { used: true, rule, ..Fake::new(9) };
        assert_eq!((m.run(), &m.asked[..]), (want, asked));
        assert_eq!(m.steps.contains(&Step::Install { erases: true }), one_yes, "what the person was told");
    }
    let mut m = Fake { rule: Rule::Never, ..Fake::new(9) };
    assert_eq!((m.run(), &m.asked[..]), (Ok(()), &[false][..]), "an empty disk");
}

/// A name another disk has: new ones are tried, and a disk the kernel would not take is left with no table.
#[test]
fn a_twin_gets_new_names() {
    let mut m = Fake { twins: 2, ..Fake::new(9) };
    assert_eq!((m.run(), m.table().scheme), (Ok(()), Scheme::Gpt));
    let mut m = Fake { twins: 3, ..Fake::new(9) };
    assert_eq!((m.run(), m.table().scheme, table(&m.durable, 9).scheme), (Err(Stop::Twin), Scheme::None, Scheme::None));
}

/// The list has the kernel's own words for a disk: the digits of its name and what it says it is. Two with one serial number differ.
/// Mutant `install-list-without-tag`.
#[test]
fn list_says_the_kernels_name() {
    use azos_drv_api::block::{DiskId, DiskName, DiskPath, DiskTag, IdKind};
    const KEY: [u64; 2] = [3, 4];
    let sent = |name: DiskName| {
        let id_kind = if name.id.kind() == IdKind::Serial { BLANK_ID_SERIAL } else { BLANK_ID_WWN };
        BlankDisk { name: name.digest(&KEY), id: *name.id.padded(), id_kind, id_len: name.id.as_bytes().len() as u8, ..BlankDisk::default() }
    };
    let serial = DiskId::serial(b"WD-1234             ").unwrap();
    let port = |port| DiskName { path: DiskPath::Pci { function: 0x118, port: Some(port) }, id: serial };
    let virtio = DiskName { path: DiskPath::Mmio(0x1000_8000), id: DiskId::wwn(&[0xAB; 8]).unwrap() };
    let said = |name: DiskName| Said(&sent(name)).to_string();
    for (name, id) in [(port(2), "serial WD-1234"), (virtio, "wwn abababababababab")] {
        assert_eq!(said(name), format!("disk {}, {id}", DiskTag(name.digest(&KEY))));
    }
    assert_ne!(said(port(2)), said(port(3)));
    assert_eq!(Said(&BlankDisk { name: 0x1_0000_0002, ..BlankDisk::default() }).to_string(), "disk 00000003", "one that says nothing of itself");
}

/// The disk that is written has three partitions, none for packages, and an image that has packages elsewhere says so.
#[test]
fn disk_without_packages_is_said() {
    assert!(afterwards(true).contains("installs no packages"));
    assert_eq!(afterwards(false), "");
    let main = include_str!("../../../../userspace/services/install/src/main.rs");
    assert!(main.contains("afterwards(azos_limits::PKG_VOLUME)"));
}
