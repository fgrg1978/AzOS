// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `EXT4D.ELF`: a read-only ext4 volume served in ring 3.
//! A volume it will not serve ends with code 0. The verdict is final, so nothing restarts it. A panic is a failure, and its row restarts it.

#![no_std]
#![no_main]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

mod gather;
mod lane;
mod service;

use azos_abi::cap::{CapPerms, SHM_FS_SHARE};
use azos_devif::fs::{DirIdl, NodeIdl, DIR_ID, REGION_GUID_BYTES};
use azos_devif::BlockCall;
use azos_ext4::{BlockSource, IoError, Slot, Volume};
use azos_libsys as sys;
use azos_srv::sys::Calls;
use azos_srv::{Handler, Server};
use azos_abi::ipc_msg::{MsgDesc, MSG_BADGED};
use gather::{Gather, SECTOR};
use lane::{Naps, Port, Rings};
use service::{Host, Service};

fn log(line: &[u8]) {
    let _ = sys::console_write(sys::STDOUT, line);
}

const WINDOW: usize = azos_ext4::MAX_BLOCK;
/// Superblock, a descriptor block, inode table blocks, and the directory being walked.
const WINDOWS: usize = 16;
/// The longest wait for one block entry (`FS_EXT4_RING3_REPLY_MS`).
const BLOCK_WAIT_MS: u64 = azos_limits::FS_EXT4_RING3_REPLY_MS as u64;
const PAUSE_MIN_NS: u64 = 50_000;

struct RingPort {
    ring: sys::ring::Ring<'static>,
    /// The submission queue's entries: its room when the kernel has taken them all.
    entries: u32,
    badge: u32,
}

impl RingPort {
    fn open(badge: u32) -> Option<RingPort> {
        sys::ring::setup().ok().map(|ring| RingPort { entries: ring.room(), ring, badge })
    }
}

fn word(c: &sys::ring::Cqe) -> i32 {
    c.result().map_or_else(|e| -(e.code() as i32), |v| v as i32)
}

impl Port for RingPort {
    fn window(&self) -> usize {
        self.ring.data_len()
    }
    fn queue(&self, sector: u64, len: usize, tag: u64) -> bool {
        self.ring.block(false, self.badge, 0, len as u32, sector, tag)
    }
    fn untaken(&self) -> bool {
        self.ring.room() < self.entries
    }
    fn enter(&self, each: &mut dyn FnMut(u64, i32)) -> bool {
        sys::ring::enter_and_drain(&self.ring, |c| each(c.tag(), word(&c))).is_ok()
    }
    fn pop(&self) -> Option<(u64, i32)> {
        self.ring.pop().map(|c| (c.tag(), word(&c)))
    }
    fn copy(&self, skip: usize, out: &mut [u8]) {
        assert!(skip + out.len() <= self.ring.data_len());
        // SAFETY: inside the ring's data buffer (checked above); no entry that names the buffer is in flight ([`Rings`]).
        unsafe { core::ptr::copy_nonoverlapping(self.ring.data().add(skip), out.as_mut_ptr(), out.len()) };
    }
}

struct Clock {
    waiting_since: u64,
}

impl Naps for Clock {
    fn nap(&mut self, idle: u32) -> bool {
        let now = sys::vdso_now_ns();
        if idle == 0 {
            self.waiting_since = now;
        }
        if now.saturating_sub(self.waiting_since) >= BLOCK_WAIT_MS * 1_000_000 {
            return false;
        }
        let _ = sys::time::sleep_for(PAUSE_MIN_NS << idle.min(4));
        true
    }
}

/// File data is not kept. The kernel's page cache holds what a client read.
struct Disk {
    rings: Gather<Rings<RingPort, Clock>>,
    badge: u32,
    bytes: u64,
    cache: [(u64, u64); WINDOWS],
    data: &'static mut [[u8; WINDOW]; WINDOWS],
    clock: u64,
}

impl Disk {
    fn raw(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        if off.checked_add(buf.len() as u64).is_none_or(|end| end > self.bytes) {
            return Err(IoError);
        }
        self.rings.read(off, buf)
    }
}

impl BlockSource for Disk {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let base = off / WINDOW as u64 * WINDOW as u64;
        let inner = (off - base) as usize;
        if inner + buf.len() > WINDOW {
            return self.raw(off, buf);
        }
        self.clock += 1;
        let slot = match self.cache.iter().position(|&(b, used)| used != 0 && b == base) {
            Some(s) => s,
            None => {
                let s = (0..WINDOWS).min_by_key(|&i| self.cache[i].1).unwrap_or(0);
                let n = self.bytes.checked_sub(base).ok_or(IoError)?.min(WINDOW as u64) as usize;
                // The slot names nothing while it is read, so a failed read claims nothing.
                self.cache[s] = (0, 0);
                self.rings.read(base, &mut self.data[s][..n])?;
                s
            }
        };
        self.cache[slot] = (base, self.clock);
        buf.copy_from_slice(&self.data[slot][inner..inner + buf.len()]);
        Ok(())
    }

    fn read_data(&mut self, off: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.raw(off, buf)
    }

    /// Through the whole cache as one buffer, so every lane is in use.
    fn stream(&mut self, off: u64, len: u64, sink: &mut dyn FnMut(&[u8])) -> Result<(), IoError> {
        if off.checked_add(len).is_none_or(|end| end > self.bytes) {
            return Err(IoError);
        }
        let badge = self.badge;
        self.rings.lanes.ports.widen(|| RingPort::open(badge));
        self.cache = [(0, 0); WINDOWS];
        let buf = self.data.as_flattened_mut();
        let mut done = 0;
        while done < len {
            let n = (len - done).min(buf.len() as u64) as usize;
            self.rings.read(off + done, &mut buf[..n])?;
            sink(&buf[..n]);
            done += n as u64;
        }
        Ok(())
    }

    fn stream_end(&mut self) {
        self.rings.lanes.narrow();
        self.rings.narrowed();
    }

    fn len(&self) -> u64 {
        self.bytes
    }
}

struct Kernel {
    region: &'static mut [u8],
    /// `READ` + the lendable call right on `endpoint.ext4`.
    source: sys::Cap<sys::targets::Endpoint>,
}

impl Host for Kernel {
    fn region(&mut self) -> &mut [u8] {
        self.region
    }
    fn derive(&mut self, badge: u32) -> Option<azos_abi::cap::HandleWord> {
        // The server's copy keeps `DELEGATE`, which lending needs. The opener gets the call right alone (`NODE_RIGHTS`).
        let rights = CapPerms::WRITE.union(CapPerms::DELEGATE);
        sys::caps::derive_with(&self.source, rights, badge, 0, &[]).ok().map(sys::Cap::into_raw)
    }
    fn revoke(&mut self, handle: azos_abi::cap::HandleWord) -> bool {
        // The replacement (also when the answer is `Pending`: the copies are gone either way) is not wanted. Drop closes it, or the old handle when the call failed.
        let Some(mut h) = sys::Cap::<sys::targets::Endpoint>::from_raw(handle) else { return false };
        sys::caps::revoke(&mut h).is_ok()
    }
    fn incarnation(&mut self) -> u32 {
        // Clock in milliseconds: a restart comes later than the last open of the run before, which was numbered from its own start.
        (sys::vdso_now_ns() / 1_000_000) as u32
    }
    fn call_steps(&mut self) -> u32 {
        BLOCK_WAIT_MS as u32
    }
}

/// The partition to serve: the one the kernel names at the end of the region, through the capability this row was granted for it.
fn partition(region: &[u8]) -> Option<(azos_abi::cap::HandleWord, u32)> {
    let guid: &[u8; REGION_GUID_BYTES] = region.last_chunk()?;
    if *guid == [0; REGION_GUID_BYTES] {
        return None;
    }
    let badge = azos_devif::block::badge_of_guid(guid);
    sys::dev::lookup(sys::dev::key::BLOCK, badge).map(|h| (h, badge))
}

fn map_share() -> Option<&'static mut [u8]> {
    let (va, bytes) = sys::map_region(SHM_FS_SHARE).ok()?;
    // SAFETY: the kernel mapped `bytes` bytes read-write at `va` for the life
    // of the task; the kernel reads what this task writes there only between
    // a call and its reply, and copies it before it checks it.
    Some(unsafe { core::slice::from_raw_parts_mut(va.cast_mut(), bytes) })
}

/// Statics, past the stack.
static WINDOWS_MEM: sys::Lock<[[u8; WINDOW]; WINDOWS]> = sys::Lock::new([[0; WINDOW]; WINDOWS]);
/// Room for the blocks a journal changed, 16 bytes each. Untouched pages of it on a clean volume.
static SLOTS: sys::Lock<[Slot; azos_limits::FS_EXT4_RING3_REPLAY_SLOTS]> =
    sys::Lock::new([Slot::FREE; azos_limits::FS_EXT4_RING3_REPLAY_SLOTS]);
static SERVICE: sys::Lock<Option<Service<Disk, Kernel>>> = sys::Lock::new(None);

#[sys::main(panic_exit = 70)]
fn main() -> ! {
    let Some(region) = map_share() else {
        log(b"[EXT4D] no shared region: nothing to serve\n");
        sys::exit(0);
    };
    let Some((part, badge)) = partition(region) else {
        log(b"[EXT4D] no partition named and granted: nothing to serve\n");
        sys::exit(0);
    };
    let sectors = match sys::dev::value(sys::dev::BlockClient::new(sys::dev::Ep(part)).sectors()) {
        Ok(n) => n,
        Err(_) => {
            log(b"[EXT4D] the partition's length is not known\n");
            sys::exit(0);
        }
    };
    let Some(ring) = RingPort::open(badge) else {
        log(b"[EXT4D] no io_ring\n");
        sys::exit(0);
    };
    let disk = Disk {
        rings: Gather::new(Rings::new(ring, Clock { waiting_since: 0 })),
        badge,
        bytes: sectors.saturating_mul(SECTOR as u64),
        cache: [(0, 0); WINDOWS],
        data: WINDOWS_MEM.lock().leak(),
        clock: 0,
    };
    let source = sys::caps::lookup_endpoint(b"ext4", CapPerms::READ.union(CapPerms::WRITE).union(CapPerms::DELEGATE), CapPerms::NONE);
    let Ok(source) = source else {
        log(b"[EXT4D] no endpoint to serve\n");
        sys::exit(0);
    };
    let vol = match Volume::mount_replaying(disk, SLOTS.lock().leak()) {
        Ok(v) => v,
        Err(e) => {
            let mut line = [0u8; 96];
            let n = refusal(&mut line, e);
            log(&line[..n]);
            sys::exit(0);
        }
    };
    if vol.replayed().is_some() {
        log(b"[EXT4D] the volume was not unmounted: its journal is replayed in memory\n");
    }
    log(b"[EXT4D] serving a read-only ext4 volume on endpoint.ext4\n");
    let svc = SERVICE.lock().leak();
    *svc = Some(Service::new(vol, Kernel { region, source }));
    let Some(svc) = svc.as_mut() else { sys::exit(1) };
    Server::calls_only(Calls).run(&mut Fs(svc))
}

fn refusal(out: &mut [u8; 96], e: azos_ext4::MountError) -> usize {
    use azos_ext4::MountError as M;
    let why: &[u8] = match e {
        M::Io => b"the partition could not be read",
        M::BadMagic => b"not an ext2/3/4 volume",
        M::BlockSize(_) => b"block size",
        M::InodeSize(_) => b"inode size",
        M::DescSize(_) => b"descriptor size",
        M::Geometry => b"geometry",
        M::Incompat(_) => b"an incompatible feature it does not read",
        M::RoCompat(_) => b"bigalloc",
        M::NeedsRecovery => b"the journal needs recovery",
        M::Journal => b"the journal does not add up",
        M::JournalFeature(_) => b"a journal feature it does not read",
        M::JournalDamaged(_) => b"a committed transaction of the journal is damaged",
        M::JournalTooLarge => b"the journal needs more FS_EXT4_RING3_REPLAY_SLOTS",
        M::ChecksumType(_) => b"checksum type",
        M::SuperChecksum => b"superblock checksum",
        M::Group(_) => b"group descriptor",
        M::Root => b"root directory",
    };
    let head = b"[EXT4D] refused: ";
    let n = head.len() + why.len();
    out[..head.len()].copy_from_slice(head);
    out[head.len()..n].copy_from_slice(why);
    out[n] = b'\n';
    n + 1
}

struct Fs(&'static mut Service<Disk, Kernel>);

impl Handler<Calls> for Fs {
    fn call(&mut self, _k: &mut Calls, _handle: u64, req: &MsgDesc, rep: &mut MsgDesc) {
        self.0.badge = if req.flags & MSG_BADGED != 0 { req.badge as u32 } else { 0 };
        if (req.words[0] >> 32) as u32 == DIR_ID {
            let _ = DirIdl::dispatch(self.0, req, rep);
        } else {
            let _ = NodeIdl::dispatch(self.0, req, rep);
        }
    }
}
