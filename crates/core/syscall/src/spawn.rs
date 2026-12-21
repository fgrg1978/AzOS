// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A file that does not fit is not read. An image with no row is `Denied` before any address space exists, with a `SAFETY_EXEC_REFUSED` record.
//! `EXEC_BOUNCE` is released when the child is created.

use crate::file_ops::file_ops;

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
        before_release(child.tid());
        true
    }) {
        SpawnEx::Started(tid) => tid as i64,
        SpawnEx::Failed(rc) => rc,
        // Neither hook above says no.
        SpawnEx::Refused | SpawnEx::Aborted => -1,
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
    file: ImageFile,
}

/// A streamed image whose digest is cached is not hashed here: the load hashes every byte it copies and refuses a mismatch.
pub(crate) fn read_image(ops: &dyn crate::file_ops::FileOps, path: &[u8], buf: &mut [u8]) -> Result<ImageRead, i64> {
    let size = ops.stat(path).map(|st| st.size as usize).unwrap_or(0);
    let mut file = ImageFile { fd: -1 };
    if size <= buf.len() {
        let v = crate::image_cache::read_verified(ops, path, buf)?;
        return Ok(ImageRead { total: v.total, digest: v.digest, hit: v.hit, stamp: v.stamp, streamed: false, file });
    }
    if size > STREAM_MAX_BYTES {
        azos_records::kwarn!("[SPAWN] REFUSED: image of {} bytes exceeds {}", size, STREAM_MAX_BYTES);
        return Err(azos_abi::error::Status::NoMemory.to_syscall_ret());
    }
    let stamp = ops.content_stamp(path).filter(|s| s.size == size as u64);
    let known = stamp.as_ref().and_then(crate::image_cache::digest_for);
    file.fd = ops.open_at(crate::file_ops::ROOT_DIR, crate::file_ops::rel_to_root(path), azos_abi::fs::OpenFlags::READ) as i32;
    if file.fd < 0 { return Err(-1); }
    let (hdr, chunk) = buf.split_at_mut(STREAM_HDR_BYTES);
    if let Some(digest) = known {
        if file.read_full(ops, hdr) != hdr.len() { return Err(-1); }
        return Ok(ImageRead { total: size, digest, hit: true, stamp, streamed: true, file });
    }
    let mut h = azos_caps::seccomp::ImageHasher::new();
    let mut off = 0usize;
    while off < size {
        let want = chunk.len().min(size - off);
        if file.read_full(ops, &mut chunk[..want]) != want { return Err(-1); }
        if off == 0 {
            let n = want.min(hdr.len());
            hdr[..n].copy_from_slice(&chunk[..n]);
        }
        h.update(&chunk[..want]);
        off += want;
    }
    let digest = h.finalize();
    // Remembered only if no write of the volume overlapped the pass.
    let held = stamp.filter(|s| ops.content_stamp(path) == Some(*s));
    if let Some(s) = held.as_ref() { crate::image_cache::remember(s, &digest); }
    Ok(ImageRead { total: size, digest, hit: false, stamp: held, streamed: true, file })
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
    let (hdr, chunk) = buf.split_at_mut(STREAM_HDR_BYTES);
    let mut fill = |user_pt: usize| -> bool {
        if ops.lseek(img.file.fd, 0, 0) != 0 { return false; }
        let mut h = azos_caps::seccomp::ImageHasher::new();
        let mut first = true;
        let mut rd = |_off: usize, dst: &mut [u8]| {
            let n = img.file.read_full(ops, dst);
            // Gate canary only (`stream-hash-flip-canary`): the file changes between the two reads.
            if cfg!(feature = "stream-hash-flip-canary") && first && n > 0 {
                dst[n - 1] ^= 0x01;
            }
            first = false;
            n
        };
        if !azos_sched::process::fill_elf_segments(user_pt, hdr, img.total, chunk, &mut rd, &mut h) {
            return false;
        }
        // The bytes in memory must be the bytes the image was planned by. Compiled out only by the gate canary that proves this check is what refuses.
        if cfg!(feature = "stream-hash-nocheck-canary") || h.finalize() == img.digest {
            return true;
        }
        let head = u32::from_be_bytes([img.digest[0], img.digest[1], img.digest[2], img.digest[3]]);
        let recorded = crate::handlers::record_exec_refused_recorded(SPAWN_REFUSED_ACTION_STREAM_DIGEST, head);
        azos_records::kwarn!(
            "[SPAWN] REFUSED: {} changed between its hash and its load (digest mismatch){}",
            core::str::from_utf8(path).unwrap_or("?"),
            if recorded { " (recorded)" } else { "" },
        );
        false
    };
    f(azos_sched::spawn::ElfImage::Streamed { hdr: &hdr[..], len: img.total, fill: &mut fill })
}

/// The program header table must lie inside them.
const STREAM_HDR_BYTES: usize = 4096;
/// The largest image a spawn streams (a static BusyBox is about 1 MiB).
const STREAM_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Closed on every exit.
struct ImageFile {
    fd: i32,
}

impl ImageFile {
    /// Read until `dst` is full or the file ends; the bytes read.
    fn read_full(&self, ops: &dyn crate::file_ops::FileOps, dst: &mut [u8]) -> usize {
        let mut n = 0;
        while n < dst.len() {
            let r = ops.read(self.fd, &mut dst[n..]);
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
    /// The file, read now.
    Read(ImageRead),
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
    if path.is_empty() { return SpawnEx::Failed(-1); }
    let ops = match file_ops() { Some(o) => o, None => return SpawnEx::Failed(-1) };
    let t_entry = census::now();
    let mut cs = census::Local::default();

    // Hashed and loaded under one hold of the buffer, before any capability table is touched.
    // Same stamp as a spawn that already verified these bytes: start from the frames it kept. Nothing is read or hashed.
    let stamp = if crate::image_cache::FRAME_BUDGET != 0 { ops.content_stamp(path) } else { None };
    let (child, plan, sched, hit, digest) = {
        let Some(mut buf) = crate::handlers::exec_bounce() else { return SpawnEx::Failed(-1) };
        // Read twice: once to hash (the plan is the digest), once to copy while hashing again. The spawn goes ahead only if they match.
        let src = match stamp.as_ref().and_then(crate::image_cache::frames_for) {
            Some(pin) => Source::Kept(pin),
            None => match read_image(ops, path, &mut buf[..]) {
                Ok(i) => Source::Read(i),
                Err(e) => return SpawnEx::Failed(e),
            },
        };
        let (digest, hit) = match &src {
            Source::Kept(p) => (p.digest, true),
            Source::Read(i) => (i.digest, i.hit),
        };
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
            azos_records::kwarn!(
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
            == Some(azos_topology::BandEntry::NotLocked)
        {
            azos_records::kwarn!(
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
                azos_records::kwarn!(
                    "[SPAWN][SCHED-RT] REFUSED {}: reservation runtime_us={} period_us={} \
                     deadline_us={} band={} does not fit ({}) -- status -{}",
                    plan.topology_key, r.runtime_us, r.period_us, r.deadline_us, r.band,
                    why.name(), why.status().code(),
                );
                crate::topo_sched::record_refusal(crate::topo_sched::SITE_SPAWN_RT, 0);
                return SpawnEx::Failed(if why.status() == azos_abi::error::Status::Invalid {
                    azos_abi::error::Status::Invalid.to_syscall_ret()
                } else {
                    azos_abi::error::Status::Busy.to_syscall_ret()
                });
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
            azos_records::kwarn!(
                "[SPAWN][MEM] REFUSED {}: a locked row, but its profile can fork or demand-page",
                plan.profile.image,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        if !crate::topo_sched::partition_admissible(mem) {
            azos_records::kwarn!(
                "[SPAWN][QOS] REFUSED {}: its row's partition {} cannot be isolated here (QOS_PARTITION_REFUSE)",
                plan.profile.image, mem.partition,
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        // In the slot before the child is runnable. A personality this build leaves out is refused, never run native.
        let personality = azos_topology::get()
            .map_or(azos_personality::PersonalityId::NATIVE, |t| t.abi_of(plan.topology_key.as_bytes()));
        if !crate::personality::built(personality) {
            azos_records::kwarn!(
                "[SPAWN] REFUSED: {} is a row of the {} personality, which this kernel does not build",
                plan.profile.image, personality.name(),
            );
            return SpawnEx::Failed(azos_abi::error::Status::Denied.to_syscall_ret());
        }
        let hosted = crate::personality::runtime(personality);
        // Preserve a single-hart row's pin even if its reservation later loses admission.
        let pin = match sched {
            crate::topo_sched::TopoSched::Apply { rt: Some(r), .. } => azos_sched::rt_core::sole_hart_pin(r.cpu_mask),
            _ => -1,
        };
        let t_elf = census::now();
        cs.add(census::POLICY, t_policy, t_elf);
        let prepare = |elf: azos_sched::spawn::ElfImage<'_>| {
            azos_sched::spawn::spawn_prepare(elf, plan.filter, plan.profile.image, params, mem, personality, hosted, pin)
        };
        let prepared = match &src {
            Source::Kept(p) => prepare(azos_sched::spawn::ElfImage::Cached { pages: &p.pages, kept: p.kept }),
            Source::Read(img) => with_elf(ops, img, path, &mut buf[..], &mut |elf| prepare(elf)),
        };
        cs.add(census::ELF_AS, t_elf, census::now());
        let child = match prepared {
            Ok(child) => child,
            Err(e) => return SpawnEx::Failed(refusal(e)),
        };
        // Before anything writes into the child.
        if let Source::Read(img) = &src {
            if let Some(st) = img.stamp.filter(|_| crate::image_cache::FRAME_BUDGET != 0) {
                let hdr = &buf[..if img.streamed { STREAM_HDR_BYTES } else { img.total }];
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
    // The node identity derives from this, so it is set before the child can run.
    crate::link_key::record_image_measurement(tid, digest);
    // The row's `[policy.NAME]` limits bind the child's Domain before it can run.
    crate::families::install_policy(
        azos_sched::tid_domain(tid).unwrap_or(azos_sched::domain::NONE),
        plan.topology_key,
    );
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
    match sched {
        crate::topo_sched::TopoSched::Apply { priority, class, declared, floored, .. } => {
            crate::topo_sched::apply_timer_slack(tid, plan.topology_key);
            crate::topo_sched::apply_call_budget(tid, plan.topology_key);
            crate::topo_sched::apply_principal(tid, plan.topology_key, Some(azos_sched::current_task_tid()));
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
            azos_records::kwarn!(
                "[SPAWN][PRIO] REFUSED tid={} row={} names a class this build does not schedule \
                 — runs at the default priority",
                tid, plan.topology_key,
            );
        }
        crate::topo_sched::TopoSched::NoRow => {}
    }
    let seeded = seed_caps(tid, plan.topology_key);
    // Before the caller's hook lays out the stack and the descriptors.
    if !crate::personality::on_spawn(child.personality(), &child, plan.topology_key, path) {
        azos_records::kwarn!(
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
    if !azos_sched::spawn::spawn_release(child) {
        return SpawnEx::Failed(-1);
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
        Seeded::NoRow | Seeded::NoTopology => azos_records::kprintln!(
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

/// A row that grants nothing and a missing row are different answers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seeded {
    /// A row was found and walked.
    Caps {
        /// Capabilities minted into the child's table.
        minted: u32,
        /// Declared capabilities that produced nothing.
        skipped: u32,
    },
    /// No topology task is named after this image. [`spawn_path`] refuses it before it gets here.
    NoRow,
    /// No topology is installed at all.
    NoTopology,
}

/// `false` with no topology installed: nothing then admits the image.
fn has_row(key: &str) -> bool {
    azos_topology::get().is_some_and(|topo| {
        topo.find_task(&azos_topology::MaybeStr::from_bytes(key.as_bytes())).is_some()
    })
}

/// The child is held and its slot claimed, so these are the first `cap_store` operations for its TID. The row is remembered: a foreign fork seeds from it again.
pub(crate) fn seed_caps(tid: u32, key: &str) -> Seeded {
    if azos_topology::get().is_none() {
        return Seeded::NoTopology;
    }
    let Some(row) = crate::seed_row::row_index(key.as_bytes()) else { return Seeded::NoRow };
    crate::seed_row::record_row(tid, row);
    seed_row(tid, row)
}

/// A kernel-hosted endpoint goes only to a task whose filter lists its interface. The topology names the `autorun` row, not an image, so without this the companion-link key would follow CONFIG.INI.
#[cfg(feature = "personality-foreign")]
pub(crate) fn withheld(spec: &azos_topology::CapSpec, f: &azos_sched::filter::SyscallFilter) -> bool {
    if spec.kind != azos_abi::cap::CapKind::Endpoint {
        return false;
    }
    match azos_devif::parse_target(spec.target.as_str()) {
        Some((iface, _)) => !f.iface_listed(iface.key),
        None => infer_call_withheld(spec) && !f.iface_listed(azos_devif::key::INFER),
    }
}

/// Goes only to an image whose profile lists `azos_devif::key::INFER`.
fn infer_call_withheld(spec: &azos_topology::CapSpec) -> bool {
    spec.target.as_str() == azos_devif::infer::ENDPOINT && azos_devif::infer::grant_badge(spec.perms.bits()).is_some()
}

/// The autorun loader has the image's profile and no filter in force yet.
pub fn withheld_by_profile(spec: &azos_topology::CapSpec, p: &azos_caps::seccomp::ImageProfile) -> bool {
    if spec.kind != azos_abi::cap::CapKind::Endpoint {
        return false;
    }
    match azos_devif::parse_target(spec.target.as_str()) {
        Some((iface, _)) => !p.ifaces.contains(&iface.key),
        None => infer_call_withheld(spec) && !p.ifaces.contains(&azos_devif::key::INFER),
    }
}


pub(crate) fn seed_row(tid: u32, row: usize) -> Seeded {
    let Some(topo) = azos_topology::get() else { return Seeded::NoTopology };
    let Some(task) = topo.tasks().get(row) else { return Seeded::NoRow };
    use azos_ipc::cap_seed::SeedOutcome;
    // Marked weak before the first mint; a table that cannot be marked is seeded with nothing.
    if task.shadow && !azos_caps::cap_store::mark_weak(tid) {
        azos_records::kwarn!("[SPAWN][CAP-SEED] row {} is shadow but tid={} cannot be weak: no capabilities seeded", row, tid);
        return Seeded::Caps { minted: 0, skipped: 0 };
    }
    let mut minted = 0u32;
    let mut skipped = 0u32;
    for cap in topo.caps_of(task) {
        // Only on a gated console. None otherwise: no question to a service that may be down.
        if azos_topology::builder::login_call_withheld(cap, topo.logins().len()) {
            continue;
        }
        // The only way a seeded capability carries `TRANSFER`. A row that says nothing stays non-transferable.
        let seeded = if azos_ipc::cap_seed::is_packages_call(cap.kind, cap.target.as_str(), cap.perms) {
            // The installer asks the `ota` envelope of the row that called it:
            // the call right carries that ceiling, stamped here.
            let level = topo.effect_ceiling(task.class_name.as_bytes(), azos_topology::EffectKind::Ota) as u8;
            azos_ipc::cap_seed::seed_packages_call(tid, cap.grant_perms(), azos_common::envelope::ota_badge(level))
        } else {
            azos_ipc::cap_seed::seed_one_cap_ops(tid, cap.kind, cap.grant_perms(), cap.target.as_str(), cap.ops)
        };
        match seeded {
            SeedOutcome::Minted(_) => minted = minted.saturating_add(1),
            // A documented gap, not this topology's fault. Counted, quiet.
            SeedOutcome::NoMinter => skipped = skipped.saturating_add(1),
            // The minter said no: less authority than the row declares. Said out loud, not counted as "no minter".
            SeedOutcome::Refused => {
                skipped = skipped.saturating_add(1);
                azos_records::kwarn!(
                    "[SPAWN][CAP-SEED] REFUSED kind={:?} target={} perms={:?} tid={} \
                     — the task runs without a capability its topology declares",
                    cap.kind, cap.target.as_str(), cap.perms, tid,
                );
            }
        }
    }
    // Stamped with the row's index + 1, never 0. No imports: nothing, so the row cannot reach the server.
    if !topo.imports_of(task).is_empty() {
        match azos_ipc::cap_seed::seed_names_import(tid, names_badge(row)) {
            SeedOutcome::Minted(_) => minted = minted.saturating_add(1),
            _ => {
                skipped = skipped.saturating_add(1);
                azos_records::kwarn!(
                    "[SPAWN][CAP-SEED] REFUSED the name service for row {} tid={} \
                     — the task runs without a capability its imports declare",
                    row, tid,
                );
            }
        }
    }
    // Not a row's to withhold. The image profile's op-class mask is.
    match azos_ipc::cap_seed::seed_console(tid) {
        Some(_) => minted = minted.saturating_add(1),
        None => {
            skipped = skipped.saturating_add(1);
            azos_records::kwarn!("[SPAWN][CAP-SEED] REFUSED the console for tid={}", tid);
        }
    }
    Seeded::Caps { minted, skipped }
}

/// Index plus one, so no row is 0 (an unbadged call). `inspect.names` lists that row's imports under the same number.
pub fn names_badge(row: usize) -> u32 {
    row as u32 + 1
}

/// `AbiVersion` for an ABI this kernel does not serve, `-1` for any other.
pub fn refusal(e: azos_sched::spawn::SpawnError) -> i64 {
    match e {
        azos_sched::spawn::SpawnError::Abi => azos_abi::error::Status::AbiVersion.to_syscall_ret(),
        _ => -1,
    }
}
