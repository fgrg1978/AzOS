// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How a task launches and ends a guest. Its warrant for `endpoint.vmctl` is the whole authority: the guest may be smaller than the signed row, never larger, and the kernel must sit under the monitor's one directory.
//! [`VmCtl::pause`] stops vCPU entry, keeps registers and raised interrupt lines, and the guest clock does not count the hold. The hold lands within a timer tick, or when a device model's answer lands. [`STATE_PAUSING`] until every vCPU has held, then [`STATE_PAUSED`]. Device models keep running: a request already in flight completes, and the console ring keeps what was written before.
//! A refusal is a [`Receipt`]: [`cause`] (0 when served), the number that explains it, and a serial of refusals. A caller with no warrant never reaches the monitor. That refusal is the kernel's capability denial, in the decision journal.

use crate::outcome::Out;
use azos_idl::{azos_interface, Lent, Reader, Wire, Writer};

pub const VMCTL_ID: u32 = 0x564D_0003;

pub const NAME: &[u8] = b"vmctl";

/// Guest console output: an `azos_rings` byte ring of [`CONSOLE_RING_CAP`] at the start, [`CONSOLE_RING_PAGES`] pages. The monitor produces and the holder consumes.
/// [`ConsoleRing::close`] is a head-line word the ring protocol does not use. An empty ring cannot tell a quiet guest from a writer who has stopped.
pub struct ConsoleRing;

/// Closed word: the head line's second word. The first is the head index.
const CLOSED_OFF: usize = 8;

impl ConsoleRing {
    fn closed_word(base: usize) -> &'static core::sync::atomic::AtomicU32 {
        // `base` starts a console ring (2 pages, 64-byte aligned, zeroed when made), shared by the monitor and its one holder.
        azos_rings::region::atomic_at(base, CLOSED_OFF)
    }

    /// The ring at `base` is not written any more. Call after the last byte is published and before the region is released.
    pub fn close(base: usize) {
        Self::closed_word(base).store(1, core::sync::atomic::Ordering::Release);
    }

    /// Whether the monitor has stopped writing. Once this is true, a drain sees every byte published before the close.
    pub fn closed(base: usize) -> bool {
        Self::closed_word(base).load(core::sync::atomic::Ordering::Acquire) != 0
    }
}

/// Data bytes of the console ring (a power of two).
pub const CONSOLE_RING_CAP: u32 = 4096;
pub const CONSOLE_RING_PAGES: u64 = 2;

pub const IMAGE_MAX: usize = 32;
pub const IMAGE_WORDS: usize = IMAGE_MAX / 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageName(pub [u64; IMAGE_WORDS]);

impl ImageName {
    /// `name` packed. `None` if it is empty or longer than [`IMAGE_MAX`] (refused, never truncated).
    pub fn pack(name: &[u8]) -> Option<ImageName> {
        if name.is_empty() || name.len() > IMAGE_MAX {
            return None;
        }
        let mut b = [0u8; IMAGE_MAX];
        b[..name.len()].copy_from_slice(name);
        Some(ImageName(core::array::from_fn(|i| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[i * 8..i * 8 + 8]);
            u64::from_le_bytes(w)
        })))
    }

    pub fn unpack(&self, out: &mut [u8; IMAGE_MAX]) -> usize {
        for (i, w) in self.0.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        out.iter().position(|&c| c == 0).unwrap_or(IMAGE_MAX)
    }
}

impl Wire for ImageName {
    const WORDS: usize = IMAGE_WORDS;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.0.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        ImageName(<[u64; IMAGE_WORDS]>::get(r))
    }
}

pub const STATE_FREE: u32 = 0;
pub const STATE_CREATED: u32 = 1;
pub const STATE_RUNNING: u32 = 2;

/// A pause was asked and some vCPU still enters the guest.
pub const STATE_PAUSING: u32 = 3;
/// Every vCPU holds the guest. Nothing of it runs.
pub const STATE_PAUSED: u32 = 4;

pub const ENDED_NEVER: u32 = 0;
pub const ENDED_STOPPED: u32 = 1;
/// The last run ended on an exit nothing serves.
pub const ENDED_FAULTED: u32 = 2;

/// One table entry. While [`STATE_FREE`], `cpus` and `mem_mib` are the row's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub id: u32,
    pub state: u32,
    pub cpus: u32,
    pub mem_mib: u32,
    pub ended: u32,
}

impl Wire for Info {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        for v in [self.id, self.state, self.cpus, self.mem_mib, self.ended] {
            v.put(w);
        }
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Info { id: u32::get(r), state: u32::get(r), cpus: u32::get(r), mem_mib: u32::get(r), ended: u32::get(r) }
    }
}

pub mod cause {
    pub const NONE: u32 = 0;
    /// The monitor serves no VM for this row (`arg`: how many rows it serves).
    pub const NO_SUCH_ROW: u32 = 1;
    /// More CPUs than the row declares (`arg`: the row's).
    pub const OVER_CPUS: u32 = 2;
    /// More memory than the row declares (`arg`: the row's MiB).
    pub const OVER_MEM: u32 = 3;
    /// The row's machine is already built or running.
    pub const NOT_FREE: u32 = 4;
    pub const NO_SUCH_VM: u32 = 5;
    /// Not a plain relative path: empty, absolute, an empty or `..` component, or a byte outside the printable set.
    pub const IMAGE_NAME: u32 = 6;
    pub const IMAGE_OPEN: u32 = 7;
    /// Not a kernel the guest can run (`arg`: the loader's error number, 1 read, 2 truncated, 3 not ELF, 4 machine, 5 headers, 6 loads, 7 segment, 8 out of RAM, 9 overlap, 10 entry, 11 no PVH entry, 12 the description, 13 no room for it, 14 the guest's arguments not read).
    pub const IMAGE_REFUSED: u32 = 8;
    /// The machine could not be built (`arg`: the step, 1 the VM, 2 RAM, 3 the trap page, 4 the monitor's own memory budget, 5 the rate of the guest's counter is not known).
    pub const BUILD: u32 = 9;
    pub const NOT_CREATED: u32 = 10;
    pub const RUNNING: u32 = 11;
    /// The kernel refused to start the boot CPU (`arg`: the outcome).
    pub const START_REFUSED: u32 = 12;
    /// The machine could not be given back in time (`arg`: 0 from `stop`; from a `create` whose load failed, the cause of that failure).
    /// The row stays built: `stop` retries the give-back.
    pub const STOP_FAILED: u32 = 13;
    pub const NO_CONSOLE: u32 = 14;
    pub const NOT_RUNNING: u32 = 15;
    /// A pause is already asked (or taken).
    pub const ALREADY_PAUSED: u32 = 16;
    pub const NOT_PAUSED: u32 = 17;
    /// The kernel refused to hold or release a vCPU (`arg`: the outcome). vCPUs already held are released again.
    pub const PAUSE_REFUSED: u32 = 18;

    pub const fn text(c: u32) -> &'static [u8] {
        match c {
            NO_SUCH_ROW => b"the monitor serves no VM for that row",
            OVER_CPUS => b"more CPUs than the row declares",
            OVER_MEM => b"more memory than the row declares",
            NOT_FREE => b"the machine is already built",
            NO_SUCH_VM => b"no such VM",
            IMAGE_NAME => b"the image name is not a plain relative path",
            IMAGE_OPEN => b"the image cannot be opened beneath the guest directory",
            IMAGE_REFUSED => b"the image is not a kernel this guest can run",
            BUILD => b"the machine could not be built",
            NOT_CREATED => b"the VM holds no kernel",
            RUNNING => b"the guest already runs",
            START_REFUSED => b"the kernel refused to start the boot CPU",
            STOP_FAILED => b"the machine could not be given back",
            NO_CONSOLE => b"no console ring could be made",
            NOT_RUNNING => b"the guest does not run",
            ALREADY_PAUSED => b"the guest is already paused",
            NOT_PAUSED => b"the guest is not paused",
            PAUSE_REFUSED => b"the kernel refused to hold a vCPU",
            _ => b"refused",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    pub id: u32,
    pub cause: u32,
    pub arg: u64,
    /// Refusals so far, this one included when the request was refused.
    pub serial: u32,
}

impl Wire for Receipt {
    const WORDS: usize = 4;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.id.put(w);
        self.cause.put(w);
        self.arg.put(w);
        self.serial.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        Receipt { id: u32::get(r), cause: u32::get(r), arg: u64::get(r), serial: u32::get(r) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleLease {
    pub receipt: Receipt,
    pub ring: Lent<ConsoleRing>,
}

impl Default for ConsoleLease {
    fn default() -> Self {
        ConsoleLease { receipt: Receipt::default(), ring: Lent::none() }
    }
}

impl Wire for ConsoleLease {
    const WORDS: usize = Receipt::WORDS + <Lent<ConsoleRing> as Wire>::WORDS;
    const CAPS: usize = <Lent<ConsoleRing> as Wire>::CAPS;
    fn put(&self, w: &mut Writer<'_>) {
        self.receipt.put(w);
        self.ring.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        ConsoleLease { receipt: Receipt::get(r), ring: <Lent<ConsoleRing> as Wire>::get(r) }
    }
}

#[azos_interface(id = 0x564D_0003, level = 1)]
pub trait VmCtl {
    /// Entry `index` of the table (`NO_RESOURCE` past its end).
    #[idempotent]
    fn list(&self, index: u32) -> Out<Info>;
    /// Build row `row` with `cpus` CPUs and `mem_mib` MiB (0 means the row's) and load `image` from under the monitor's guest directory (`/fat/VM`). Nothing runs yet.
    /// `REFUSED` with a [`Receipt`] when the row is unknown, the request exceeds the row, the machine is not free, or the image is refused.
    fn create(&mut self, row: u32, cpus: u32, mem_mib: u32, image: ImageName) -> Out<Receipt>;
    fn start(&mut self, id: u32) -> Out<Receipt>;
    /// End VM `id` and give the machine back, whether created or running.
    fn stop(&mut self, id: u32) -> Out<Receipt>;
    /// Lend VM `id`'s console ([`ConsoleRing`]). Replaces an earlier ring, which is closed.
    fn console(&mut self, id: u32) -> Out<ConsoleLease>;
    fn pause(&mut self, id: u32) -> Out<Receipt>;
    fn resume(&mut self, id: u32) -> Out<Receipt>;
}
