// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Autorun and the ELF loader: `autorun_task` and `load_and_exec_image`.

use azos_ipc::cap_seed::SeedOutcome;
use azos_syscall::row_seed::Grant;
use azos_topology::loader_admit::{admit, staging_frames, Refusal};
use crate::*;

/// Load the ELF named by `AUTORUN_PATH` and exec it. `arg` is the path length.
/// Same body on every ISA. The calls it makes are already portable.
#[cfg(feature = "autorun")]
pub(crate) fn autorun_task(arg: usize) {
    let path_len = arg;
    let path = unsafe { &*(&raw const AUTORUN_PATH) };
    load_and_exec_image(&path[..path_len]);
}

/// Loader priority (`TASK_AUTORUN_PRIORITY`). The CPU comes from `TASK_AUTORUN_PLACE`.
pub(crate) const AUTORUN_PRIORITY: u32 = azos_limits::TASK_AUTORUN_PRIORITY as u32;
const _: () = assert!(
    AUTORUN_PRIORITY >= azos_sched::RT_PRIORITY_THRESHOLD,
    "TASK_AUTORUN_PRIORITY is inside the real-time band: the loader and the program \
     it becomes would never be preempted by the tick",
);

/// `SAFETY_EXEC_REFUSED`'s `action_code` for an image the loader could not stage:
/// more frames than the row allows, than one allocator run can form, or than
/// are free. `detail` is how many frames it asked for.
const REFUSED_ACTION_IMAGE_ROOM: u8 = 7;

/// Staging for one image: a frame run of the file's exact size, freed on drop.
/// There is no buffer shared by the loader. Autorun and a supervisor successor
/// each take what they need, and neither waits on the other.
///
/// Not charged to a Domain. This is a kernel task, and its Domain has no limit
/// until `exec_commit` installs the program's, so a charge here would always
/// succeed. It would also raise the Domain high-water and `mm_peak_global`
/// with frames that are gone before the program runs. [`admit`] checks
/// [`staging_limit`] before a frame is taken. The frames come from the free
/// pool only between the read and the copy. If the pool cannot spare them,
/// the load is [`Refusal::NoFrames`].
struct Staging {
    base: usize,
    frames: usize,
}

impl Staging {
    /// `None` when no contiguous physical run of that length is free.
    fn take(frames: u32) -> Option<Staging> {
        azos_mm::pmm::alloc_contiguous(frames as usize)
            .ok()
            .map(|pa| Staging { base: pa.as_usize(), frames: frames as usize })
    }

    fn bytes(&mut self, len: usize) -> &mut [u8] {
        assert!(len <= self.frames << PAGE_SHIFT);
        // SAFETY: the frames are this value's alone (`alloc_contiguous` handed
        // them out zeroed and nothing else names them), reached through the
        // kernel's linear map, and `len` bytes lie inside the run.
        unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(self.base) as *mut u8, len) }
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        for i in 0..self.frames {
            azos_mm::pmm::free_page(azos_mm::addr::PhysAddr::new(self.base + (i << PAGE_SHIFT)));
        }
    }
}

const PAGE_SHIFT: usize = azos_limits::PAGE_SHIFT as usize;

/// Frame budget for staging `path`, before the digest picks a row. The row
/// is the one named after the file, or `autorun`. A renamed file, or a program
/// a package runs under another's row, is bounded by the name it has. Exec
/// checks the row the digest names.
fn staging_limit(path: &[u8]) -> u32 {
    let name = path.rsplit(|&c| c == b'/').next().unwrap_or(path);
    let row = azos_topology::get()
        .and_then(|topo| topo.row_mem(name, Some(azos_topology::AUTORUN_ROW), azos_topology::RING3_DEFAULT_PAGES));
    staging_frames(row.map(|m| m.limit), 1 << PAGE_SHIFT)
}

/// Say, and record durably, that an image was not staged: a robot whose
/// program did not start is likely to be power-cycled next, so the receipt
/// is written at once (`SAFETY_EXEC_REFUSED`, action [`REFUSED_ACTION_IMAGE_ROOM`],
/// the frames it needed). An empty file is an error to read, not a refusal.
fn refuse_image_room(path: &str, size: u64, why: Refusal) {
    match why {
        Refusal::Empty => {
            azos_records::kerr!("[AUTORUN] {} is empty or not a regular file", path);
            return;
        }
        Refusal::OverBudget { frames, limit } => azos_records::kwarn!(
            "[AUTORUN] REFUSED: {} ({} bytes) needs {} frames, its row's budget is {}",
            path, size, frames, limit),
        Refusal::TooLarge { frames, max_run } => azos_records::kwarn!(
            "[AUTORUN] REFUSED: {} ({} bytes) needs {} frames, the allocator forms runs of {} at most",
            path, size, frames, max_run),
        Refusal::NoFrames { frames } => azos_records::kwarn!(
            "[AUTORUN] REFUSED: {} ({} bytes): no run of {} free frames", path, size, frames),
    }
    let _ = azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_EXEC_REFUSED, REFUSED_ACTION_IMAGE_ROOM, why.frames());
}

/// What the seed of `image`'s task made of one grant of the `autorun` row.
fn report_grant(tid: u32, image: &str, grant: Grant<'_>, outcome: Option<SeedOutcome>) {
    let cap = match grant {
        Grant::Row(cap) => cap,
        _ if matches!(outcome, Some(SeedOutcome::Minted(_))) => return,
        Grant::Names => {
            azos_records::kwarn!("[AUTORUN][CAP-SEED] REFUSED the name service for tid {}", tid);
            return;
        }
        Grant::Console => {
            azos_records::kwarn!("[AUTORUN][CAP-SEED] REFUSED the console for tid {}", tid);
            return;
        }
    };
    let target = cap.target.as_str();
    match outcome {
        None => azos_records::kwarn!(
            "[AUTORUN][CAP-SEED] WITHHELD kind={:?} target={} tid={} — {}'s seccomp row does not list its interface",
            cap.kind, target, tid, image,
        ),
        Some(SeedOutcome::Minted(handle)) => kprintln!(
            "[AUTORUN][CAP-SEED] minted kind={:?} target={} perms={:?} tid={} handle={:#010x}",
            cap.kind, target, cap.perms, tid, handle.to_word(),
        ),
        // The program runs without a capability the signed topology gives it. Written down: a console line is gone by the time
        // someone asks why an actuation was denied.
        Some(SeedOutcome::Refused) => {
            // The first number names the site: 0 is autorun.
            let _ = azos_actuation::logger::log_safety_violation_durable(
                azos_actuation::logger::SAFETY_CAP_SEED_REFUSED, 0, cap.kind as u32);
            azos_records::kwarn!(
                "[AUTORUN][CAP-SEED] REFUSED kind={:?} target={} perms={:?} tid={} — runs without a capability its topology declares",
                cap.kind, target, cap.perms, tid,
            );
        }
        Some(SeedOutcome::NoMinter) => kprintln!(
            "[AUTORUN][CAP-SEED] skipped kind={:?} target={} (no typed minter yet)", cap.kind, target,
        ),
    }
}

/// First task-hosted endpoint the row named `row` serves
/// (`READ` on `endpoint.<name>`), if it serves one.
fn served_endpoint(row: &str) -> Option<&'static [u8]> {
    let t = azos_topology::get()?;
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == row.as_bytes())?;
    t.caps_of(row)
        .iter()
        .filter(|c| c.kind == azos_abi::cap::CapKind::Endpoint && c.perms.contains(azos_abi::cap::CapPerms::READ))
        .find_map(azos_topology::types::endpoint_target)
}

// Autorun, and every successor the supervisor starts for a supervised
// driver. A restart reads the image again, hashes it again, and applies the
// same policy. Returns only when the program could not be started.
pub(crate) fn load_and_exec_image(path_slice: &[u8]) {
    // Beside `gate_speed`'s fail-closed default. No ring-3 program starts
    // until the actuation gate is installed. An ordering bug stops the
    // motors instead of moving them.
    if !azos_actuation::gate::gate_installed() {
        azos_records::kwarn!("[AUTORUN] REFUSED: actuation gate is not installed -- \
                   refusing to start any ring-3 program");
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_ACTUATION_GATE_ABSENT, 0, 0);
        return;
    }
    // An autorun program holds the `autorun` row's rights, never a safe row's.
    if azos_actuation::estop::safe_mode_active() {
        azos_records::kwarn!("[AUTORUN] REFUSED: safe mode -- {} not started",
            core::str::from_utf8(path_slice).unwrap_or("?"));
        return;
    }

    kprintln!("[AUTORUN] Loading ELF: {}",
        core::str::from_utf8(path_slice).unwrap_or("?"));

    // Stat first, then stage exactly that many bytes (`Staging`). Over the
    // row's budget (`staging_limit`), refuse and leave a receipt. The size is
    // a plan: the read has to return that many bytes and then stop.
    let shown = core::str::from_utf8(path_slice).unwrap_or("?");
    let Some(st) = azos_fs::vfs_stat(path_slice) else {
        kprintln!("[AUTORUN] File not found: {}", shown);
        return;
    };
    let size = if st.is_dir { 0 } else { st.size };
    let max_run = 1u32 << azos_limits::PMM_MAX_ORDER.min(31);
    let frames = match admit(size, 1 << PAGE_SHIFT, staging_limit(path_slice), max_run) {
        Ok(frames) => frames,
        Err(why) => return refuse_image_room(shown, size, why),
    };
    let Some(mut staging) = Staging::take(frames) else {
        return refuse_image_room(shown, size, Refusal::NoFrames { frames });
    };
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path_slice, azos_fs::O_RDONLY);
    if fd < 0 {
        kprintln!("[AUTORUN] File not found: {}", shown);
        return;
    }
    let want = size as usize;
    let buf = staging.bytes(want);
    let mut n = 0usize;
    while n < want {
        let r = azos_fs::vfs_read(&mut fd_table, fd, buf[n..].as_mut_ptr(), want - n);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    // One byte past the planned size. A file that grew is not the image that
    // was sized, and a prefix of it must not be hashed.
    let mut probe = 0u8;
    let after = azos_fs::vfs_read(&mut fd_table, fd, &mut probe, 1);
    azos_fs::vfs_close(&mut fd_table, fd);
    if after < 0 {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} could not be read ({} of {} bytes)", shown, n, want);
        return;
    }
    let grew = after > 0;
    if n != want || grew {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} changed while it was read ({} of {} bytes planned{})",
            shown, n, want, if grew { ", and more follows" } else { "" });
        return;
    }
    let buf = &*buf;

    // Bind the seccomp profile from the bytes just read, before any grant.
    // `image_for_digest` checks the SHA-256 of `buf[..n]` against the digests
    // the build stored for the ELFs it copied (`azos_caps::seccomp`,
    // `$AZOS_OUT/build/image_hashes.rs`). That slice is the one `exec_user`
    // loads from this staging buffer. No profile (replaced, rebuilt after the
    // kernel, never profiled) means no exec and no capability, under any name.
    let digest = azos_syscall::image_by_name::bound_digest(path_slice, azos_caps::seccomp::image_digest(&buf[..n]));
    let Some(profile) = azos_caps::seccomp::image_for_digest(&digest) else {
        let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        azos_records::kwarn!("[AUTORUN] REFUSED: {} ({} bytes, sha256 {:08x}{:08x}...) matches no seccomp image profile",
            core::str::from_utf8(path_slice).unwrap_or("?"), n, head,
            u32::from_be_bytes([digest[4], digest[5], digest[6], digest[7]]));
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_EXEC_REFUSED, 0, head);
        #[cfg(feature = "cap-deny-smoke")]
        exec_refusal_readback(head);
        return;
    };
    kprintln!("[AUTORUN] {} ({} bytes) is {} by its SHA-256",
        core::str::from_utf8(path_slice).unwrap_or("?"), n, profile.image);
    if let Err(refused) = azos_syscall::exec_grant::floor_check(
        azos_sched::current_task_tid(), azos_syscall::exec_grant::Site::Autorun, &digest,
    ) {
        azos_records::kwarn!("[AUTORUN] REFUSED: {}: {}", shown, refused.why());
        let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_EXEC_REFUSED, refused.action(), head);
        return;
    }
    // A server is a `start = true` row. The component manager restarts it
    // while the kernel still holds its endpoints. Nothing restarts an autorun
    // image, so those endpoints would die with it. Asked of the row the bytes
    // run under, whatever the file is called.
    if let Some(ep) = served_endpoint(profile.image) {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} serves endpoint.{}: a server is a start = true row \
                   of the component manager", shown, core::str::from_utf8(ep).unwrap_or("?"));
        return;
    }
    // Install the profile before any grant. The image must not run under some
    // other filter that is already in force. Install keeps that filter. A
    // refusal further down leaves it on a task that is about to exit.
    if azos_caps::seccomp::install_image_profile(profile) != 0 {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} -- a syscall filter is already in force, not its profile -- not exec'd",
            profile.image);
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_EXEC_REFUSED, 0, 0);
        #[cfg(feature = "ktest")]
        FILTER_REFUSALS.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        return;
    }

    let (mem, mem_row) = azos_syscall::topo_sched::resolve_mem(profile.image, Some("autorun"));

    // Grant before the process runs. The topology's `autorun` row
    // (`azos_topology::default_minimal`) is minted into this task's table.
    //
    // Every call resolves a handle in that table. An empty one refuses every
    // `sensor_read` and `motor_speed` from ring 3. Reflex treats a failed
    // range read as "no obstacle" (`range_front > 0`), so a blind daemon and
    // a daemon on a clear road look the same.
    //
    // This is the only seed. No capability check reads the global handle table.
    //
    // The tid does not change across `exec_user`. This kernel task becomes the
    // user process, so a grant here reaches the process about to run.
    // `cap_seed` requires this call to come after the task's own pool slot
    // was claimed. We are already that task.
    {
        let tid = azos_sched::current_task_tid();
        let topo = azos_topology::get();
        // The table is a shadow row's if either row the image runs under is one.
        let weak = topo.is_some_and(|t| azos_syscall::row_seed::any_shadow(t, &["autorun", mem_row]));
        // A fork child of this task is seeded from the same row.
        azos_syscall::seed_row::record_row_named(tid, b"autorun");
        let (minted, skipped) = match topo.zip(azos_syscall::seed_row::row_index(b"autorun")).and_then(|(t, row)| Some((t, row, t.tasks().get(row)?))) {
            Some((topo, row, task)) => {
                // The row's private scratch, and that of each row it may start,
                // exists before its program runs: the volume may carry no
                // component manager to make it.
                for dir in azos_topology::builder::scratches_for(topo, task) {
                    let root = azos_topology::builder::SCRATCH_ROOT;
                    match azos_fs::vfs::vfs_mkdir_beneath(root, dir) {
                        Ok(()) => {}
                        Err(azos_fs::FsErr::Exists) if azos_fs::vfs::vfs_stat_beneath(root, dir).is_ok_and(|s| s.is_dir) => {}
                        Err(e) => {
                            azos_records::kwarn!("[AUTORUN] REFUSED: scratch {:?} unavailable: {:?}", core::str::from_utf8(dir), e);
                            return;
                        }
                    }
                }
                // The frame budget is applied later, from the image's row, along
                // with class and priority (`azos_sched::exec_user_mem`).
                // Here the row only decides the io_ring SQ poller. Off,
                // unless the row names an idle time.
                if task.sqpoll_idle_ms != 0 {
                    let ok = azos_ipc::io_ring::io_ring_permit_sqpoll(tid, task.sqpoll_idle_ms);
                    kprintln!("[AUTORUN][SQPOLL] tid={} may start io_ring SQ pollers, idle {} ms{}",
                        tid, task.sqpoll_idle_ms, if ok { "" } else { " (REFUSED: no poller in this kernel, or the permit table is full)" });
                }
                let seeded = azos_syscall::row_seed::seed(topo, tid, row, weak, Some(profile.ifaces), |grant, outcome| {
                    report_grant(tid, profile.image, grant, outcome)
                });
                match seeded.whole() {
                    Ok(counts) => counts,
                    Err(short) => {
                        azos_records::kwarn!("[AUTORUN] REFUSED: {} -- no room for the capabilities of its row ({:?}) -- not exec'd",
                            profile.image, short);
                        let _ = azos_actuation::logger::log_safety_violation_durable(
                            azos_actuation::logger::SAFETY_EXEC_REFUSED, 0, 0);
                        return;
                    }
                }
            }
            None => {
                kprintln!("[AUTORUN][CAP-SEED] no 'autorun' task in an installed topology — the console alone is minted");
                if weak && !azos_caps::cap_store::mark_weak(tid) {
                    return;
                }
                if azos_ipc::cap_seed::seed_console(tid).is_some() { (1, 0) } else { (0, 1) }
            }
        };
        kprintln!(
            "[AUTORUN] Typed caps minted via topology bridge: {} (skipped {}) for tid {}",
            minted, skipped, tid,
        );
    }

    // cap-deny-smoke reads the audit record back when this image is in audit
    // mode. Spawned here, while this is still a kernel task. The probe waits
    // for the program to make its unlisted call.
    #[cfg(feature = "cap-deny-smoke")]
    {
        // The single call each audit-mode image makes outside its row
        // (`tests/host/seccomp-tests`, `AUDITED_PROBES`). The probe counts a
        // record only when it carries that number.
        let expected: usize = match profile.image {
            "CAPTEST.ELF" => 116,
            "ABITEST.ELF" => 999,
            _ => 0,
        };
        if profile.audit {
            azos_sched::task_create(
                "seccomp-audit-smoke", seccomp_audit_smoke_task, expected,
                azos_sched::DEFAULT_PRIORITY,
            );
        }
    }

    // `mem`: the frame budget from the row named after the image, else `autorun`. Same
    // lookup order as class and priority. It covers the image, the stack, and
    // the page tables `exec_user_mem` charges below, plus later heap,
    // anonymous, demand, shm, and io_ring pages. `mem = "locked"` is a
    // reservation and removes fork and demand paging. A profile that can do
    // either of those is refused.
    if !azos_syscall::topo_sched::mem_row_admissible(mem, profile) {
        azos_records::kwarn!("[AUTORUN][MEM] REFUSED: {} runs under the locked row {} but its seccomp \
                   profile can fork or demand-page -- not exec'd",
            profile.image, mem_row);
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_EXEC_REFUSED, 0, 0);
        return;
    }
    if !azos_syscall::topo_sched::partition_admissible(mem) {
        azos_records::kwarn!("[AUTORUN][QOS] REFUSED: {} runs under row {}, whose partition {} cannot be isolated \
                   here (QOS_PARTITION_REFUSE) -- not exec'd", profile.image, mem_row, mem.partition);
        return;
    }
    if !azos_syscall::personality::row_is_native(mem_row) {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} is a row of another personality, which only a spawn starts", mem_row);
        let _ = azos_actuation::logger::log_safety_violation_durable(
            azos_actuation::logger::SAFETY_EXEC_REFUSED, 0, 0);
        return;
    }
    kprintln!("[AUTORUN][MEM] tid={} {} row={} budget={} pages ({} KiB){}",
        azos_sched::current_task_tid(), profile.image, mem_row, mem.limit, mem.limit * 4,
        if mem.locked { " LOCKED" } else { "" });

    kprintln!("[AUTORUN] Read {} bytes, exec'ing...", n);
    let realtime = azos_syscall::topo_sched::image_is_realtime(profile.image, Some("autorun"));
    let Some(prepared) = azos_sched::process::exec_prepare_mem(&buf[..n], Some(mem), realtime) else {
        azos_records::kerr!("[AUTORUN] exec_user failed");
        return;
    };
    // The image has been copied into its own address space. Free the staging
    // frames before the switch, so the program does not run beside a second copy.
    drop(staging);
    let tid = azos_sched::current_task_tid();
    azos_syscall::families::install_autorun(tid, mem_row, &digest);
    azos_sched::process::exec_commit(prepared);
    // This image becomes init, the last reaper for orphaned user children.
    // Both ISAs pass through here. aarch64 takes the exec hand-off in its
    // trap path, not below. A supervised successor runs this body too and
    // takes the role over.
    azos_sched::scheduler::set_init_tid(azos_sched::current_task_tid());
    kprintln!("[AUTORUN] tid={} is init (reaper of last resort)", azos_sched::current_task_tid());
    {
        // What the new address space already costs: image, stack, and page
        // tables, before the program runs an instruction.
        let (used, limit) = azos_sched::current_user_pages();
        kprintln!("[AUTORUN][MEM] exec charged {} pages (image+stack+tables) of {}", used, limit);
    }
    // Audit mode enforces nothing, so this is a warning.
    // `tools/bench/vsbench_compare.sh` reads a missing warning, on a warn-level
    // kernel, as "ran under its own profile".
    if profile.audit {
        azos_records::kwarn!("[AUTORUN] seccomp: {} runs under the {} profile (audit mode)",
            core::str::from_utf8(path_slice).unwrap_or("?"), profile.image);
    } else {
        kprintln!("[AUTORUN] seccomp: {} runs under the {} profile",
            core::str::from_utf8(path_slice).unwrap_or("?"), profile.image);
    }
    // Class and priority come from the signed topology: the image's row (the
    // key `SYS_SPAWN_EX` uses), or else `autorun`. Skip this and every autorun
    // program stays at `AUTORUN_PRIORITY`. Applied after exec, same as the
    // filter, so a failed exec changes nothing. The loader itself ran at
    // `AUTORUN_PRIORITY` up to here.
    {
        use azos_syscall::topo_sched::{self, TopoSched};
        let tid = azos_sched::current_task_tid();
        match topo_sched::resolve_image(profile.image, Some("autorun")) {
            (TopoSched::Apply { priority, class, declared, floored, rt }, row) => {
                // A band row that reserved memory but still demand-pages never
                // enters the band. `resolve` already dropped it to the floor.
                if topo_sched::row_band_entry(row.as_bytes())
                    == Some(azos_topology::BandEntry::NotLocked)
                {
                    azos_records::kwarn!("[AUTORUN][SCHED-RT] REFUSED tid={} row={}: a real-time band row \
                               must be mem = \"locked\" -- runs at the ring-3 floor", tid, row);
                    let _ = azos_actuation::logger::log_safety_violation_durable(
                        azos_actuation::logger::SAFETY_TOPO_CLASS_REFUSED,
                        topo_sched::SITE_AUTORUN_RT, tid);
                }
                // Take the row's reservation first. The band priority applies
                // only when that succeeds. On refusal: the floor, and a record.
                let priority = match rt {
                    Some(r) => {
                        let me = azos_sched::idx_for_tid(tid).unwrap_or(usize::MAX);
                        match azos_sched::rt::reserve(me, r) {
                            Ok(_) => priority,
                            Err(_) => {
                                let _ = azos_actuation::logger::log_safety_violation_durable(
                                    azos_actuation::logger::SAFETY_TOPO_CLASS_REFUSED,
                                    topo_sched::SITE_AUTORUN_RT, tid);
                                topo_sched::band_refused_priority(priority)
                            }
                        }
                    }
                    None => priority,
                };
                topo_sched::apply_timer_slack(tid, row);
                topo_sched::apply_call_budget(tid, row);
                topo_sched::apply_principal(tid, row, None);
                let was = azos_sched::set_current_sched_params(priority, class as u8);
                kprintln!("[AUTORUN][PRIO] tid={} {} row={} class={} declared={} applied={} (was {}){}",
                    tid, profile.image, row, class.name(), declared, priority, was,
                    if floored { " RAISED to the ring-3 floor" } else { "" });
                if floored {
                    let _ = azos_actuation::logger::log_safety_violation_durable(
                        azos_actuation::logger::SAFETY_TOPO_CLASS_REFUSED,
                        topo_sched::SITE_AUTORUN_FLOOR, tid);
                }
            }
            (TopoSched::Refused, row) => {
                let _ = azos_actuation::logger::log_safety_violation_durable(
                    azos_actuation::logger::SAFETY_TOPO_CLASS_REFUSED,
                    topo_sched::SITE_AUTORUN, tid);
                azos_records::kwarn!("[AUTORUN][PRIO] REFUSED tid={} {} row={} names a class this build \
                           does not schedule — runs at priority {}",
                    tid, profile.image, row,
                    azos_sched::task_priority(tid).unwrap_or(0));
            }
            (TopoSched::NoRow, _) => kprintln!(
                "[AUTORUN][PRIO] tid={} {} has no topology row — runs at priority {}",
                tid, profile.image, azos_sched::task_priority(tid).unwrap_or(0)),
        }
    }
    // This task is still a kernel task. It cannot take the ecall/SRET path a
    // user process uses. Take the hand-off published on this task's own slot.
    // The new satp is already installed, and `sret_to_user` writes that same
    // value again. Returning from here would `task_exit` with the exec still
    // pending, and the user process would never start.
    if let Some(ctx) = azos_sched::take_current_task_exec_ctx() {
        kprintln!("[AUTORUN] SRET to user-space entry={:#x}", ctx.entry);
        unsafe {
            azos_sched::sret_to_user(
                ctx.entry   as usize,
                ctx.user_sp as usize,
                ctx.satp    as usize,
                ctx.seed_word,
            );
        }
    }
}

/// Longest autorun path, counting the NUL.
///
/// A second cut, after `MAX_VAL` in `azos_config`. That one counts what it
/// drops and boot says so. This one is silent, and it stays silent only while
/// it is strictly longer than `MAX_VAL`. The assert below is that margin.
/// Push `MAX_VAL` past 63 and a path is cut here with no counter. A 17-byte
/// path cut to 16 showed up as "[AUTORUN] File not found". The build fails
/// instead.
// Pure data, same bytes on every ISA. Every `kernel_main` reads and writes it.
#[cfg(feature = "autorun")]
pub(crate) const AUTORUN_PATH_MAX: usize = 64;
#[cfg(feature = "autorun")]
const _: () = assert!(
    AUTORUN_PATH_MAX > azos_config::MAX_VAL,
    "AUTORUN_PATH_MAX must leave room for the longest value CONFIG.INI can \
     hold plus its NUL, or the autorun path is cut a second time in silence",
);

/// Autorun path. Boot fills it. `autorun_task` reads it.
#[cfg(feature = "autorun")]
pub(crate) static mut AUTORUN_PATH: [u8; AUTORUN_PATH_MAX] = [0u8; AUTORUN_PATH_MAX];

#[cfg(feature = "ktest")]
static FILTER_REFUSALS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[cfg(feature = "ktest")]
const KTEST_IMAGE: &[u8] = b"/fat/HELLO.ELF";

#[cfg(feature = "ktest")]
fn exec_under_a_filter(_: usize) {
    if let Some(p) = azos_caps::seccomp::profile_named(b"HELLO.ELF") {
        let _ = azos_caps::seccomp::install_image_profile(p);
    }
    load_and_exec_image(KTEST_IMAGE);
}

#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    // Canary: drop the filter refusal in `load_and_exec_image` and the probe
    // execs the image and never comes back.
    fn autorun_refuses_exec_under_a_filter() {
        use core::sync::atomic::Ordering::Acquire;
        if azos_fs::vfs_stat(KTEST_IMAGE).is_none() {
            return azos_ktest::skip!("no /fat/HELLO.ELF on this boot");
        }
        if azos_caps::seccomp::profile_named(b"HELLO.ELF").is_none() {
            return Err("HELLO.ELF has no image profile in this build");
        }
        let before = FILTER_REFUSALS.load(Acquire);
        crate::ktest::probe("ktest-exec-filter", exec_under_a_filter, 0, azos_limits::KTEST_LATE_PRIORITY as u32, -1)
            .map_err(|_| "an image was exec'd under a filter already in force")?;
        if FILTER_REFUSALS.load(Acquire) != before + 1 {
            return Err("the loader returned before its filter refusal");
        }
        crate::kprintln!("[KTEST] loader: HELLO.ELF refused under a filter already in force");
        Ok(())
    }
}
