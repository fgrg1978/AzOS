// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `INSTALL.ELF`: put the system on a disk of this machine.
//!
//! ```text
//! install      list the disks
//! install N    install on disk N of the list
//! ```
//! It writes nothing until the person at the machine typed the code the kernel shows them, which it never sees. Exit 0 once the disk has the system, 1 when it does not, 2 on a usage error.

#![no_std]
#![no_main]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_devif::block::{asked_part, asked_state, badge_of_guid, guid_from_text, BlankDisk, ASKED_ERASED, ASKED_ERASING, ASKED_NOTHING, ASKED_WAITING, ASKED_WHOLE, INSTALL_TARGET, SECTOR_BYTES};
use azos_devif::{outcome, BlockCall};
use azos_install::{afterwards, install, Machine, Said, Source, Step, CHUNK};
use azos_libsys as sys;
use azos_login::CodePlace;
use sys::dev::{BlockClient, Ep};
use sys::roles::Role;

const fn guid(text: &str) -> [u8; 16] {
    match guid_from_text(text.as_bytes()) {
        Some(g) => g,
        None => panic!("INSTALL_IMAGE_PARTITION or MM_SWAP_PARTITION is not a GPT GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)"),
    }
}

/// The system's image on the medium.
const IMAGE: u32 = badge_of_guid(&guid(azos_limits::INSTALL_IMAGE_PARTITION));
const SWAP_ID: [u8; 16] = guid(azos_limits::MM_SWAP_PARTITION);
/// Swap for the system that is installed, in sectors: none where the build does not swap to a partition.
const SWAP: u64 = if azos_limits::MM_SWAP_BACKEND_PARTITION { (azos_limits::INSTALL_SWAP_MIB as u64) << 11 } else { 0 };

const ANSWER_POLL_MS: u64 = 200;
const ERASE_POLL_MS: u64 = 1_000;
/// Longer than the kernel gives any command to a disk, with its retries.
const IO_WAIT_NS: u64 = 120_000_000_000;
const PAUSE_MIN_NS: u64 = 20_000;

static BUF: sys::Lock<[u8; CHUNK]> = sys::Lock::new([0; CHUNK]);

/// A line at a time: another task's output cannot land in the middle of one.
struct Line {
    b: [u8; 400],
    n: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &c in s.as_bytes() {
            if self.n == self.b.len() {
                self.flush();
            }
            self.b[self.n] = c;
            self.n += 1;
        }
        Ok(())
    }
}

impl Line {
    fn flush(&mut self) {
        let _ = sys::roles::write_all(Role::Out, &self.b[..self.n]);
        self.n = 0;
    }
}

fn say(args: core::fmt::Arguments<'_>) {
    let mut line = Line { b: [0; 400], n: 0 };
    let _ = core::fmt::Write::write_fmt(&mut line, args);
    line.flush();
}

struct Kernel {
    /// `block.install_target`.
    target: sys::HandleWord,
    ring: sys::ring::Ring<'static>,
    tag: u64,
    /// The last tenth that was said.
    tenth: u64,
}

impl Kernel {
    fn block(&self) -> BlockClient<Ep> {
        BlockClient::new(Ep(self.target))
    }

    /// One entry at a time: the ring's data buffer has room for no more. After a `false` the buffer may still be the disk's, so nothing else is asked of this ring.
    fn entry(&mut self, write: bool, badge: u32, sector: u64, len: usize) -> bool {
        self.tag += 1;
        if !self.ring.block(write, badge, 0, len as u32, sector, self.tag) || sys::ring::enter(&self.ring).is_err() {
            return false;
        }
        let since = sys::vdso_now_ns();
        let mut pause = PAUSE_MIN_NS;
        loop {
            match self.ring.pop() {
                Some(c) => return c.tag() == self.tag && c.result() == Ok(len as u32),
                None if sys::vdso_now_ns().saturating_sub(since) > IO_WAIT_NS => return false,
                None => {
                    let _ = sys::time::sleep_for(pause);
                    pause = (pause * 2).min(PAUSE_MIN_NS << 5);
                }
            }
        }
    }

    /// Bytes one entry carries.
    fn room(&self) -> usize {
        self.ring.data_len() / SECTOR_BYTES * SECTOR_BYTES
    }

    fn progress(&mut self, what: &str, done: u64, of: u64) {
        let tenth = done * 10 / of.max(1) + 1;
        if done == 0 || tenth != self.tenth {
            self.tenth = tenth;
            say(format_args!("install: {what}, {} %\n", (tenth - 1) * 10));
        }
    }
}

impl Machine for Kernel {
    fn read(&mut self, from: Source, sector: u64, buf: &mut [u8]) -> bool {
        let badge = if from == Source::Image { IMAGE } else { INSTALL_TARGET };
        let room = self.room();
        buf.chunks_mut(room).zip(0u64..).all(|(piece, i)| {
            self.entry(false, badge, sector + i * (room / SECTOR_BYTES) as u64, piece.len()) && self.ring.copy_out(0, piece)
        })
    }

    fn write(&mut self, sector: u64, buf: &[u8]) -> bool {
        let room = self.room();
        buf.chunks(room).zip(0u64..).all(|(piece, i)| {
            self.ring.fill(0, piece) && self.entry(true, INSTALL_TARGET, sector + i * (room / SECTOR_BYTES) as u64, piece.len())
        })
    }

    fn ask(&mut self, name: u64, erase: bool) -> Result<(), u32> {
        let mut disk = self.block();
        sys::dev::value(if erase { disk.erase(name) } else { disk.ask(name) })
    }

    fn answer(&mut self) -> u32 {
        // The last tenth of an erase that was said: a disk that does not say how far it is gets one line.
        let mut said = None;
        loop {
            let answer = sys::dev::value(self.block().asked()).unwrap_or(ASKED_NOTHING);
            match asked_state(answer) {
                ASKED_WAITING => sys::sleep(ANSWER_POLL_MS),
                ASKED_ERASING => {
                    let tenth = asked_part(answer) as u32 * 10 >> 16;
                    if said != Some(tenth) {
                        say(format_args!("install: the disk erases all of itself, {} %. This may take hours\n", tenth * 10));
                        said = Some(tenth);
                    }
                    sys::sleep(ERASE_POLL_MS);
                }
                ASKED_ERASED if answer & ASKED_WHOLE != 0 => {
                    say(format_args!("install: the disk erased all of itself, and what it held is gone\n"));
                    return ASKED_ERASED;
                }
                ASKED_ERASED => {
                    say(format_args!("install: its tables are erased. What its files held stays until it is written over\n"));
                    return ASKED_ERASED;
                }
                state => return state,
            }
        }
    }

    fn installed(&mut self) -> Result<u32, u32> {
        sys::dev::value(self.block().installed())
    }

    fn random(&mut self, out: &mut [u8; 16]) -> bool {
        sys::dev::lookup(sys::dev::key::ENTROPY, 0).is_some_and(|pool| sys::dev::entropy_read(pool, out).is_ok())
    }

    fn tell(&mut self, step: Step) {
        const CODE: &str = CodePlace { screen: azos_limits::HMI_TRUSTED_PLANE, wired: azos_limits::UART_CONSOLE_WIRED }.disk_code();
        match step {
            Step::Erase => say(format_args!("install: there is data on this disk. May ALL of it be erased? {CODE}\n")),
            Step::Install { erases: true } => say(format_args!("install: there is data on this disk. May ALL of it be erased, and the system be installed? {CODE}\n")),
            Step::Install { erases: false } => say(format_args!("install: may the system be installed on this disk? {CODE}\n")),
            Step::Copy { done, of } => self.progress("copying the system", done, of),
            Step::Check { done, of } => self.progress("reading it back", done, of),
            Step::Table => say(format_args!("install: writing the partition table\n")),
        }
    }
}

/// The disks of the machine but the one it was started from, the empty ones first. With each, is it used?
fn disks(target: sys::HandleWord) -> impl Iterator<Item = (BlankDisk, bool)> {
    let list = move |used: bool| {
        (0..).map_while(move |n| {
            let block = BlockClient::new(Ep(target));
            sys::dev::value(if used { block.used(n) } else { block.blank(n) }).ok().map(|d| (d, used))
        })
    };
    list(false).chain(list(true))
}

fn show(n: usize, d: &BlankDisk, used: bool) {
    let (mb, what) = (d.sectors >> 11, if used { "HAS DATA" } else { "empty" });
    say(format_args!("  {n}  {}, {mb} MB, {what}\n", Said(d)));
}

fn number(text: &[u8]) -> Option<usize> {
    core::str::from_utf8(text).ok()?.parse().ok().filter(|&n| n != 0)
}

fn run() -> i32 {
    let asked = sys::arg(1);
    let wanted = asked.and_then(number);
    if sys::arg(2).is_some() || asked.is_some() != wanted.is_some() {
        say(format_args!("usage: install [N]\n"));
        return 2;
    }
    let Some(target) = sys::dev::lookup(sys::dev::key::BLOCK, INSTALL_TARGET) else {
        say(format_args!("install: this program was given no right to ask for a disk\n"));
        return 1;
    };
    // The kernel numbers the disks with a key it cannot draw yet.
    let block = BlockClient::new(Ep(target));
    if [block.blank(0), block.used(0)].map(|a| sys::dev::value(a).err()).contains(&Some(outcome::NOT_READY)) {
        say(format_args!("install: this machine has not gathered enough randomness yet. Try again in a moment\n"));
        return 1;
    }
    let Some(n) = wanted else {
        if disks(target).zip(1..).map(|((d, used), n)| show(n, &d, used)).count() == 0 {
            say(format_args!("install: this machine has no other disk that says which it is\n"));
        } else {
            say(format_args!("install N puts the system on disk N\n"));
        }
        return 0;
    };
    let Some((disk, used)) = disks(target).nth(n - 1) else {
        say(format_args!("install: there is no disk {n}\n"));
        return 1;
    };
    let image = sys::dev::lookup(sys::dev::key::BLOCK, IMAGE).and_then(|ep| sys::dev::value(BlockClient::new(Ep(ep)).sectors()).ok()).filter(|&n| n != 0);
    let Some(image) = image else {
        say(format_args!("install: this medium has no system image (partition {})\n", azos_limits::INSTALL_IMAGE_PARTITION));
        return 1;
    };
    let Ok(ring) = sys::ring::setup() else {
        say(format_args!("install: no io_ring\n"));
        return 1;
    };
    show(n, &disk, used);
    let mut kernel = Kernel { target, ring, tag: 0, tenth: 0 };
    match install(&mut kernel, &disk, used, image, (SWAP, SWAP_ID), BUF.lock().leak()) {
        Ok(()) => {
            say(format_args!("install: done. Take the installation medium out and restart the machine.\n"));
            let more = afterwards(azos_limits::PKG_VOLUME);
            if !more.is_empty() {
                say(format_args!("install: {more}\n"));
            }
            0
        }
        Err(why) => {
            say(format_args!("install: NOT INSTALLED: {why}\n"));
            1
        }
    }
}

#[sys::main(panic_exit = 70)]
fn main() -> i32 {
    run()
}
