// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file that does not fit is not read. An image with no row is `Denied` before any address space exists, with a `SAFETY_EXEC_REFUSED` record.
//! The bounce slot is released when the child is created.

use crate::file_ops::file_ops;
use crate::exec_bounce::ExecBuf;
use crate::handlers::{EXEC_MAX_BYTES, STREAM_MAX_BYTES};
use azos_abi::error::Status;
use azos_abi::ushell::{Role, RoleEntry};
#[cfg(feature = "personality-linux")]
use crate::row_seed::Kept;
use crate::row_seed::{self, Grant, Seeded};
use azos_ipc::cap_seed::SeedOutcome;
use azos_records::kwarn;
use azos_sched::process::elf_bounds::{lay_head, HEAD_BYTES};
use azos_sched::spawn::SpawnError;
use azos_topology::{BandEntry, MaybeStr};

/// Refusals, priority floors and aborts always print. A success prints only with `spawn-log`.
const SPAWN_LOG: bool = cfg!(feature = "spawn-log");

/// `SAFETY_EXEC_REFUSED` action code for a spawn with no row. 0 = autorun, 1 = shell `exec`, 2 = ring 3 with no profile, 3 = shell `spawn`.
pub const SPAWN_REFUSED_ACTION_NO_ROW: u8 = 4;
/// The bytes at load did not hash to the digest the image was planned by.
pub const SPAWN_REFUSED_ACTION_STREAM_DIGEST: u8 = 6;

/// The child is what a ring-3 `SYS_SPAWN_EX` of the same file would start, with the calling kernel task as its parent.
pub fn spawn_path(path: &[u8]) -> i64 {
    spawn_path_hooked(path, &mut |_| {})
}

/// `before_release` runs once the child is seeded and before it is released, so it has run no user instruction. Not called when no child was created.
pub fn spawn_path_hooked(path: &[u8], before_release: &mut dyn FnMut(u32)) -> i64 {
    match spawn_path_ex(path, &mut |_, _| true, &mut |child| {
        // Native entry needs its vDSO address. An empty role list would lend nothing, so the console is named.
        if !child.is_linux() && !crate::ushell::write_startup(child, &[], 0, &[], 0, &[RoleEntry::new(Role::Console, 0)]) {
            return false;
        }
        before_release(child.tid());
        true
    }) {
        SpawnEx::Started(tid) => tid as i64,
        SpawnEx::Failed(rc) => rc,
        SpawnEx::Aborted => azos_abi::error::Status::NoMemory.to_syscall_ret(),
        SpawnEx::Refused => Status::Refused.to_syscall_ret(),
    }
}

/// Length and digest. Larger than the bounce buffer, the descriptor [`with_elf`] streams it through again.
pub(crate) struct ImageRead {
    pub total: usize,
    pub digest: [u8; 32],
    /// The digest came from the verified-image cache.
    pub hit: bool,
    /// The content stamp, when it held across the read. A kept image is keyed by it.
    pub stamp: Option<crate::file_ops::ContentStamp>,
    streamed: bool,
    /// The bytes from the start of the file it is judged by, at the start of the buffer. All of them when it is not streamed.
    head: usize,
    file: ImageFile,
}

/// The most of a streamed image that is judged before the rest is read. What is left of the buffer streams it.
const HEAD_MAX_BYTES: usize = EXEC_MAX_BYTES / 2;
const _: () = assert!(HEAD_BYTES <= HEAD_MAX_BYTES, "EXEC_BOUNCE_KB holds the head of an image and a run of the rest");

/// A streamed image whose digest is cached is not hashed here: the load hashes every byte it copies and refuses a mismatch.
pub(crate) fn read_image(ops: &dyn crate::file_ops::FileOps, path: &[u8], slot: &mut ExecBuf) -> Result<ImageRead, i64> {
    let stat = ops.stat(path).map(|st| st.size as usize);
    let size = stat.unwrap_or(0);
    slot.bill(stat.map_or(EXEC_MAX_BYTES, |n| n.min(EXEC_MAX_BYTES)));
    let buf = &mut slot[..];
    let mut file = ImageFile { fd: -1 };
    if size <= buf.len() {
        let v = crate::image_cache::read_verified(ops, path, buf)?;
        return Ok(ImageRead { total: v.total, digest: v.digest, hit: v.hit, stamp: v.stamp, streamed: false, head: v.total, file });
    }
    if size > STREAM_MAX_BYTES {
        kwarn!("[SPAWN] REFUSED: image of {} bytes exceeds {}", size, STREAM_MAX_BYTES);
        return Err(azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    let stamp = ops.content_stamp(path).filter(|s| s.size == size as u64);
    file.fd = ops.open_at(crate::file_ops::ROOT_DIR, path, azos_abi::fs::OpenFlags::READ) as i32;
    if file.fd < 0 { return Err(crate::image_cache::NOTHING_READ); }
    let first = file.read_full(ops, 0, &mut buf[..HEAD_BYTES]);
    let head = azos_sched::process::image_head_len(&buf[..first], size, HEAD_MAX_BYTES).max(HEAD_BYTES);
    let (hdr, chunk) = buf.split_at_mut(head);
    let mut at = 0;
    let v = crate::image_cache::read_verified_stream(ops, path, stamp, size, hdr, chunk, |dst| {
        let n = file.read_full(ops, at, dst);
        at += n;
        n
    })?;
    Ok(ImageRead { total: v.total, digest: v.digest, hit: v.hit, stamp: v.stamp, streamed: true, head, file })
}

/// The bytes in `buf`, or the header and a filler that streams the segments again and checks the digest.
pub(crate) fn with_elf<R>(
    ops: &dyn crate::file_ops::FileOps,
    img: &ImageRead,
    path: &[u8],
    buf: &mut [u8],
    f: &mut dyn FnMut(azos_sched::spawn::ElfImage<'_>) -> R,
) -> R {
    if !img.streamed {
        return f(azos_sched::spawn::ElfImage::Bytes(&buf[..img.total]));
    }
    let (hdr, chunk) = buf.split_at_mut(img.head);
    let hdr = &*hdr;
    let mut fill = |user_pt: usize, delta: usize| -> bool {
        let mut h = azos_caps::seccomp::ImageHasher::new();
        let mut rd = |off: usize, dst: &mut [u8]| {
            let n = img.file.read_full(ops, off, dst);
            lay_head(hdr, off, &mut dst[..n]);
            n
        };
        if !azos_sched::process::fill_elf_segments(user_pt, delta, hdr, img.total, chunk, &mut rd, &mut h) {
            return false;
        }
        // The bytes in memory must be the bytes the image was planned by.
        if h.finalize() == img.digest {
            return true;
        }
        let head = u32::from_be_bytes([img.digest[0], img.digest[1], img.digest[2], img.digest[3]]);
        let recorded = crate::handlers::record_exec_refused_recorded(SPAWN_REFUSED_ACTION_STREAM_DIGEST, head);
        kwarn!(
            "[SPAWN] REFUSED: {} changed between its hash and its load (digest mismatch){}",
            core::str::from_utf8(path).unwrap_or("?"),
            if recorded { " (recorded)" } else { "" },
        );
        false
    };
    f(azos_sched::spawn::ElfImage::Streamed { hdr: &hdr[..], len: img.total, digest: &img.digest, fill: &mut fill })
}

/// Closed on every exit.
struct ImageFile {
    fd: i32,
}

impl ImageFile {
    /// Read from byte `from` until `dst` is full or the file ends; the bytes read.
    fn read_full(&self, ops: &dyn crate::file_ops::FileOps, from: usize, dst: &mut [u8]) -> usize {
        let mut n = 0;
        while n < dst.len() {
            let r = ops.read(self.fd, azos_abi::fs::Place::At((from + n) as u64), &mut dst[n..]);
            if r <= 0 { break; }
            n += r as usize;
        }
        n
    }
}

impl Drop for ImageFile {
    fn drop(&mut self) {
        if self.fd >= 0 {
            if let Some(o) = file_ops() { let _ = o.close(self.fd); }
        }
    }
}

/// Where a spawn's image comes from (SPAWNCACHE).
enum Source {
    /// Frames an earlier spawn of the same, unchanged bytes kept.
    Kept(crate::image_cache::Pinned),
    /// The file, read now, in the bounce slot that holds it until the child is created.
    Read(ImageRead, ExecBuf),
}

/// What [`spawn_path_ex`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnEx {
    /// The child was released; its TID.
    Started(u32),
    /// `authorize` said no: no child was created.
    Refused,
    /// The child was released into an immediate exit and runs no user instruction.
    Aborted,
    /// What `SYS_SPAWN_EX` returns on its own refusals.
    Failed(i64),
}

/// `authorize` runs after the digest and the row are known, before any address space exists. `before_release` may write the parked child and may abort it.
pub fn spawn_path_ex(
    path: &[u8],
    authorize: &mut dyn FnMut(&str, &[u8; 32]) -> bool,
    before_release: &mut dyn FnMut(&mut azos_sched::spawn::SpawnPrepared) -> bool,
) -> SpawnEx {
    if path.is_empty() { return SpawnEx::Failed(Status::Invalid.to_syscall_ret()); }
    let ops = match file_ops() { Some(o) => o, None => return SpawnEx::Failed(Status::Unsupported.to_syscall_ret()) };
    let t_entry = census::now();
    let mut cs = census::Local::default();

    // Hashed and loaded under one hold of the buffer, before any capability table is touched.
    // Same stamp as a spawn that already verified these bytes: start from the frames it kept. Nothing is read or hashed.
    let stamp = if crate::image_cache::FRAME_BUDGET != 0 { ops.content_stamp(path) } else { None };
    let (child, plan, sched, hit, digest) = {
        // Read twice: once to hash (the plan is the digest), once to copy while hashing again. The spawn goes ahead only if they match.
        // A kept image takes no bounce slot.
        let mut src = match stamp.as_ref().and_then(crate::image_cache::frames_for) {
            Some(pin) => Source::Kept(pin),
            None => {
                let Some(mut buf) = crate::exec_bounce::exec_bounce() else { return SpawnEx::Failed(Status::NoMemory.to_syscall_ret()) };
                match read_image(ops, path, &mut buf) {
                    Ok(i) => Source::Read(i, buf),
                    Err(e) => return SpawnEx::Failed(e),
                }
            }
        };
        let (digest, hit) = match &src {
            Source::Kept(p) => (p.digest, true),
            Source::Read(i, _) => (i.digest, i.hit),
        };
        let digest = crate::image_by_name::bound_digest(path, digest);
        let t_policy = census::now();
        cs.add(census::READ, t_entry, t_policy);

        let plan = match azos_caps::spawn_policy::plan_spawn(&digest) {
            Ok(plan) => plan,
            Err(errno) => {
                // The exec handlers' own check, on the same bytes. A refusal pays a second hash. A spawn pays one.
                let _ = crate::handlers::exec_image_is_bound_by_digest(&digest);
                crate::exec_grant::record(
                    azos_sched::current_task_tid(), crate::exec_grant::Site::SpawnEx, crate::exec_grant::Basis::Unbound, &digest,
                );
                return SpawnEx::Failed(errno.to_syscall_ret());
            }
        };
        // No row, no process. Before any address space exists, on the key the caps, class and budget are looked up by.
        if !has_row(plan.topology_key) {
            let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
            kwarn!(
                "[SPAWN] REFUSED: {} has no topology row -- a spawned image must have one",
                plan.topology_key,
            );
            crate::handlers::record_exec_refused(SPAWN_REFUSED_ACTION_NO_ROW, head);
            crate::exec_grant::record(
                azos_sched::current_task_tid(), crate::exec_grant::Site::SpawnEx, crate::exec_grant::Basis::NoRow, &digest,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        // The caller's launch grant, on the image the bytes resolve to.
        if !authorize(plan.profile.image, &digest) {
            return SpawnEx::Refused;
        }
        // Created in its row's class and priority, so it is never runnable at the default first.
        // A real-time row with a reservation must be `mem = "locked"`. Refused before any child exists.
        if crate::topo_sched::row_band_entry(plan.topology_key.as_bytes())
            == Some(BandEntry::NotLocked)
        {
            kwarn!(
                "[SPAWN][SCHED-RT] REFUSED {}: a real-time band row must be mem = \"locked\" -- errno -{}",
                plan.topology_key, azos_abi::error::Status::Denied as i32,
            );
            crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN_RT, 0);
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        let sched = crate::topo_sched::resolve(plan.topology_key.as_bytes());
        // Admitted before any child exists, so a refusal is an errno. Created at the ring-3 floor and enters the band only once the reservation is its.
        if let crate::topo_sched::TopoSched::Apply { rt: Some(r), .. } = sched {
            if let Err(why) = azos_sched::rt::check(&r) {
                kwarn!(
                    "[SPAWN][SCHED-RT] REFUSED {}: reservation runtime_us={} period_us={} \
                     deadline_us={} band={} does not fit ({}) -- status -{}",
                    plan.topology_key, r.runtime_us, r.period_us, r.deadline_us, r.band,
                    why.name(), why.status().code(),
                );
                crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN_RT, 0);
                return SpawnEx::Failed(match (why, why.status()) {
                    // Over within a period: a supervisor asks again and counts no failure.
                    (azos_sched::rt_core::Refusal::RunAhead, _) => azos_abi::error::Status::Again,
                    (_, azos_abi::error::Status::Invalid) => azos_abi::error::Status::Invalid,
                    _ => azos_abi::error::Status::Busy,
                }.to_syscall_ret());
            }
        }
        let params = match sched {
            crate::topo_sched::TopoSched::Apply { priority, class, rt: Some(_), .. } =>
                Some((crate::topo_sched::band_refused_priority(priority), class as u8)),
            crate::topo_sched::TopoSched::Apply { priority, class, .. } => Some((priority, class as u8)),
            _ => None,
        };
        // A locked row whose image could fork or demand-page is refused.
        let (mem, _) = crate::topo_sched::resolve_mem(plan.profile.image, None);
        if !crate::topo_sched::mem_row_admissible(mem, plan.profile) {
            kwarn!(
                "[SPAWN][MEM] REFUSED {}: a locked row, but its profile can fork or demand-page",
                plan.profile.image,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        if !crate::topo_sched::partition_admissible(mem) {
            kwarn!(
                "[SPAWN][QOS] REFUSED {}: its row's partition {} cannot be isolated here (QOS_PARTITION_REFUSE)",
                plan.profile.image, mem.partition,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        // In the slot before the child is runnable. A personality this build leaves out is refused, never run native.
        let personality = azos_topology::get()
            .map_or(azos_personality::PersonalityId::NATIVE, |t| t.abi_of(plan.topology_key.as_bytes()));
        if !crate::personality::built(personality) {
            kwarn!(
                "[SPAWN] REFUSED: {} is a row of personality {}, which this kernel does not build",
                plan.profile.image, personality.0,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        let hosted = crate::personality::runtime(personality);
        // Preserve a single-hart row's pin even if its reservation later loses admission.
        let pin = match sched {
            crate::topo_sched::TopoSched::Apply { rt: Some(r), .. } => azos_sched::rt_core::sole_hart_pin(r.cpu_mask),
            _ => azos_sched::rt_core::sole_hart_pin(0),
        };
        let t_elf = census::now();
        cs.add(census::POLICY, t_policy, t_elf);
        let prepare = |elf: azos_sched::spawn::ElfImage<'_>| {
            azos_sched::spawn::spawn_prepare(elf, plan.filter, plan.profile.image, params, mem, personality, hosted, pin, true)
        };
        let prepared = match &mut src {
            Source::Kept(p) => prepare(azos_sched::spawn::ElfImage::Cached { pages: &p.pages, kept: p.kept }),
            Source::Read(img, buf) => with_elf(ops, img, path, &mut buf[..], &mut |elf| prepare(elf)),
        };
        cs.add(census::ELF_AS, t_elf, census::now());
        let child = match prepared {
            Ok(child) => child,
            Err(e) => {
                if e == SpawnError::Interp {
                    crate::handlers::record_interp_refused(&digest);
                }
                if matches!(e, SpawnError::BadImage | SpawnError::Abi | SpawnError::Isa | SpawnError::Interp | SpawnError::ForeignInterp) {
                    kwarn!("[SPAWN] REFUSED: {} -- its image does not load ({:?})", plan.profile.image, e);
                }
                return SpawnEx::Failed(refusal(e));
            }
        };
        // Before anything writes into the child.
        if let Source::Read(img, buf) = &src {
            if let Some(st) = img.stamp.filter(|_| crate::image_cache::FRAME_BUDGET != 0) {
                let hdr = &buf[..img.head];
                if let Some((pages, kept)) =
                    azos_sched::spawn::capture_image(&child, hdr, crate::image_cache::FRAME_BUDGET)
                {
                    crate::image_cache::keep_frames(&st, &img.digest, pages, kept);
                }
            }
        }
        (child, plan, sched, hit, digest)
    };

    let t_post = census::now();
    let mut child = child;
    let tid = child.tid();
    let me = azos_sched::current_task_tid();
    // Before the reservation: the gate judges it on the child's labels.
    azos_ipc::endpoint::label::descend(me, tid);
    crate::families::install_image(tid, plan.topology_key, &digest);
    // Remembered before the reservation. Recorded after, `rt::reserve` finds no row and every reservation goes.
    crate::seed_row::record_row_named(tid, plan.topology_key.as_bytes());
    // The reservation, then the band: never the band without it.
    let sched = match sched {
        crate::topo_sched::TopoSched::Apply { priority, class, declared, floored, rt: Some(r) } => {
            let idx = azos_sched::idx_for_tid(tid).unwrap_or(usize::MAX);
            match azos_sched::rt::reserve(idx, r) {
                Ok(_) => {
                    azos_sched::rt::set_base_priority(idx, priority);
                    crate::topo_sched::TopoSched::Apply { priority, class, declared, floored, rt: Some(r) }
                }
                Err(_) => {
                    // Lost the race, or the Domain is held by its `rt_time` row: the child runs at the floor, without a reservation.
                    crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN_RT, tid);
                    crate::topo_sched::TopoSched::Apply {
                        priority: crate::topo_sched::band_refused_priority(priority),
                        class, declared, floored: true, rt: None,
                    }
                }
            }
        }
        other => other,
    };
    crate::topo_sched::apply_principal(tid, plan.topology_key, Some(me));
    match sched {
        crate::topo_sched::TopoSched::Apply { priority, class, declared, floored, .. } => {
            crate::topo_sched::apply_timer_slack(tid, plan.topology_key);
            crate::topo_sched::apply_call_budget(tid, plan.topology_key);
            if floored {
                crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN_FLOOR, tid);
            }
            // A class range or the ring-3 floor that moved the number is never applied silently.
            if SPAWN_LOG || floored || declared as u32 != priority {
                let t_p = census::now();
                azos_records::kprintln!(
                    "[SPAWN][PRIO] tid={} row={} class={} declared={} applied={}{}",
                    tid, plan.topology_key, class.name(), declared, priority,
                    if floored { " RAISED to the ring-3 floor" } else { "" },
                );
                cs.add(census::PRINT, t_p, census::now());
            }
        }
        crate::topo_sched::TopoSched::Refused => {
            crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN, tid);
            kwarn!(
                "[SPAWN][PRIO] REFUSED tid={} row={} names a class this build does not schedule \
                 — runs at the default priority",
                tid, plan.topology_key,
            );
        }
        crate::topo_sched::TopoSched::NoRow => {}
    }
    let seeded = seed_caps(tid, plan.topology_key);
    // A capability the row declares that could not be minted for want of room is no decision of the topology: the child does not run, and the caller is told.
    if let Seeded::NoRoom { minted } = seeded {
        kwarn!(
            "[SPAWN] REFUSED: {} -- no room to mint its capabilities (minted {}), the child does not run",
            plan.profile.image, minted,
        );
        return SpawnEx::Failed(azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    // Before the caller's hook lays out the stack and the descriptors.
    if !crate::personality::on_spawn(child.personality(), &child, plan.topology_key, path) {
        kwarn!(
            "[SPAWN] REFUSED: {} -- its personality ({}) has no room for another task",
            plan.profile.image, child.personality().name(),
        );
        return SpawnEx::Failed(azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    if !before_release(&mut child) {
        azos_records::kprintln!("[SPAWN] tid={} {} aborted before its first instruction",
            tid, plan.profile.image);
        return SpawnEx::Aborted;
    }
    // A plain `SYS_SPAWN_EX` gave no stack: the personality's default layout, if it has one.
    if crate::personality::exec_layout(child.personality(), &mut child, None, plan.profile.image.as_bytes()) == Some(false) {
        return SpawnEx::Failed(azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    if let Some(row) = crate::seed_row::row_of(tid) {
        azos_sched::scheduler::row_note_start(row as u16 + 1, azos_time::now());
    }
    if !azos_sched::spawn::spawn_release(child) {
        return SpawnEx::Failed(Status::Refused.to_syscall_ret());
    }
    let t_p = census::now();
    match seeded {
        Seeded::Caps { minted, skipped } => if SPAWN_LOG {
            azos_records::kprintln!(
                "[SPAWN] tid={} {} profile, caps minted={} (skipped {})",
                tid, plan.profile.image, minted, skipped,
            )
        },
        // The topology is installed once at boot. Said out loud if the row is gone anyway.
        Seeded::NoRoom { .. } | Seeded::NoRow | Seeded::NoTopology => azos_records::kprintln!(
            "[SPAWN] tid={} {} profile, its topology row vanished after the check — \
             starts with no capabilities",
            tid, plan.profile.image,
        ),
    }
    let t_end = census::now();
    cs.add(census::PRINT, t_p, t_end);
    cs.add(census::POST, t_post, t_end);
    cs.done(t_entry, hit);
    SpawnEx::Started(tid)
}

/// Off in every build that ships. On a miss the image is hashed in the same pass that reads it, so `sha256` is 0. Without the feature every call below is empty.
pub mod census {
    pub const READ: usize = 0;
    pub const SHA256: usize = 1;
    pub const POLICY: usize = 2;
    pub const ELF_AS: usize = 3;
    pub const POST: usize = 4;
    pub const PRINT: usize = 5;
    pub const TOTAL: usize = 6;
    pub const EVERY: u64 = 32;

    #[cfg(feature = "spawn-census")]
    mod imp {
        use core::sync::atomic::{AtomicU64, Ordering};
        static ACC: [[AtomicU64; 7]; 2] = [const { [const { AtomicU64::new(0) }; 7] }; 2];
        static N: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
        const NAMES: [&str; 7] = ["read", "sha256", "policy", "elf+as", "post", "print", "total"];
        pub fn now() -> u64 { azos_time::now() }
        /// One spawn's phases, committed by [`Local::done`] under its kind.
        #[derive(Default)]
        pub struct Local([u64; 7]);
        impl Local {
            pub fn add(&mut self, i: usize, t0: u64, t1: u64) { self.0[i] += t1.wrapping_sub(t0); }
            pub fn done(mut self, t_entry: u64, hit: bool) {
                self.add(super::TOTAL, t_entry, now());
                let k = hit as usize;
                for (a, v) in ACC[k].iter().zip(self.0.iter()) { a.fetch_add(*v, Ordering::Relaxed); }
                let n = N[k].fetch_add(1, Ordering::Relaxed) + 1;
                let every = if hit { super::EVERY } else { 1 };
                if n % every != 0 { return; }
                let f = azos_time::TIMER_FREQ;
                let mut line = [0u64; 7];
                for (j, a) in ACC[k].iter().enumerate() {
                    line[j] = a.swap(0, Ordering::Relaxed).saturating_mul(1_000_000_000 / f) / every;
                }
                azos_records::kprintln!(
                    "[SPAWN-CENSUS] kind={} spawns={} hits={} misses={} avg_ns {}={} {}={} {}={} {}={} {}={} {}={} {}={}",
                    if hit { "hit" } else { "miss" }, n,
                    N[1].load(Ordering::Relaxed), N[0].load(Ordering::Relaxed),
                    NAMES[0], line[0], NAMES[1], line[1], NAMES[2], line[2], NAMES[3], line[3],
                    NAMES[4], line[4], NAMES[5], line[5], NAMES[6], line[6],
                );
            }
        }
    }
    #[cfg(feature = "spawn-census")]
    pub use imp::{now, Local};

    #[cfg(not(feature = "spawn-census"))]
    #[inline(always)]
    pub fn now() -> u64 { 0 }
    /// One spawn's phases (nothing without `spawn-census`).
    #[cfg(not(feature = "spawn-census"))]
    #[derive(Default)]
    pub struct Local;
    #[cfg(not(feature = "spawn-census"))]
    impl Local {
        #[inline(always)]
        pub fn add(&mut self, _: usize, _: u64, _: u64) {}
        #[inline(always)]
        pub fn done(self, _: u64, _: bool) {}
    }
}

/// `false` with no topology installed: nothing then admits the image.
fn has_row(key: &str) -> bool {
    azos_topology::get().is_some_and(|topo| {
        topo.find_task(&MaybeStr::from_bytes(key.as_bytes())).is_some()
    })
}

/// The child is held and its slot claimed, so these are the first `cap_store` operations for its TID. The row is remembered: a foreign fork seeds from it again.
pub(crate) fn seed_caps(tid: u32, key: &str) -> Seeded {
    let Some(topo) = azos_topology::get() else { return Seeded::NoTopology };
    let Some(row) = crate::seed_row::row_index(key.as_bytes()) else { return Seeded::NoRow };
    crate::seed_row::record_row(tid, row);
    row_seed::seed(topo, tid, row, false, None, |grant, outcome| say_refused(tid, grant, outcome))
}

/// [`row_seed::fits`] for the row named `key`. No such row has room for nothing.
#[cfg(feature = "personality-linux")]
pub(crate) fn caps_fit(tid: u32, key: &str, kept: &Kept<'_>) -> bool {
    azos_topology::get().zip(crate::seed_row::row_index(key.as_bytes())).is_some_and(|(topo, row)| row_seed::fits(topo, tid, row, kept))
}

/// [`row_seed::reseat`] into the row named `key`, which `tid` is remembered by from here on.
#[cfg(feature = "personality-linux")]
pub(crate) fn reseat_caps(tid: u32, key: &str, kept: &Kept<'_>, between: impl FnOnce()) -> (usize, Seeded) {
    let Some(topo) = azos_topology::get() else { return (0, Seeded::NoTopology) };
    let Some(row) = crate::seed_row::row_index(key.as_bytes()) else { return (0, Seeded::NoRow) };
    let between = || {
        between();
        crate::seed_row::record_row(tid, row);
    };
    row_seed::reseat(topo, tid, row, kept, between, |grant, outcome| say_refused(tid, grant, outcome))
}

/// What a spawn or a Linux `execve` prints of a grant the minter refused: less authority than the row declares.
fn say_refused(tid: u32, grant: Grant<'_>, outcome: Option<SeedOutcome>) {
    if outcome != Some(SeedOutcome::Refused) {
        return;
    }
    match grant {
        Grant::Row(cap) => kwarn!(
            "[SPAWN][CAP-SEED] REFUSED kind={:?} target={} perms={:?} tid={} \
             — the task runs without a capability its topology declares",
            cap.kind, cap.target.as_str(), cap.perms, tid,
        ),
        Grant::Names => kwarn!(
            "[SPAWN][CAP-SEED] REFUSED the name service for tid={} \
             — the task runs without a capability its imports declare",
            tid,
        ),
        Grant::Console => kwarn!("[SPAWN][CAP-SEED] REFUSED the console for tid={}", tid),
    }
}

/// [`azos_ipc::cap_seed::row_badge`]. `inspect.names` lists that row's imports under the same number.
pub fn names_badge(row: usize) -> u32 {
    azos_ipc::cap_seed::row_badge(row)
}

/// Refusals a caller can distinguish before the child exists.
pub fn refusal(e: SpawnError) -> i64 {
    match e {
        SpawnError::OverBudget => azos_abi::error::Status::Quota.to_syscall_ret(),
        SpawnError::Abi | SpawnError::OldBuild => azos_abi::error::Status::AbiVersion.to_syscall_ret(),
        SpawnError::Isa => azos_abi::error::Status::IsaFeature.to_syscall_ret(),
        _ => Status::Refused.to_syscall_ret(),
    }
}
