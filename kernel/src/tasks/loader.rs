// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Autorun and the ELF loader: `autorun_task` and `load_and_exec_image`.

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
/// is the one named after the file, or `autorun`. A renamed file is bounded
/// by the name it has now. Exec checks the row the digest names.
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

/// First task-hosted endpoint the row named after this image serves
/// (`READ` on `endpoint.<name>`), if it serves one.
fn served_endpoint(path: &[u8]) -> Option<&'static [u8]> {
    let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
    let t = azos_topology::get()?;
    let row = t.tasks().iter().find(|r| r.name.as_bytes() == name)?;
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
    // Safe mode: no ring-3 program runs.
    if azos_actuation::estop::safe_mode_active() {
        azos_records::kwarn!("[AUTORUN] REFUSED: safe mode -- {} not started",
            core::str::from_utf8(path_slice).unwrap_or("?"));
        return;
    }

    // A server is a `start = true` row. The component manager restarts it
    // while the kernel still holds its endpoints. Nothing restarts an autorun
    // image, so those endpoints would die with it.
    if let Some(ep) = served_endpoint(path_slice) {
        azos_records::kwarn!("[AUTORUN] REFUSED: {} serves endpoint.{}: a server is a start = true row \
                   of the component manager", core::str::from_utf8(path_slice).unwrap_or("?"),
            core::str::from_utf8(ep).unwrap_or("?"));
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
    let grew = azos_fs::vfs_read(&mut fd_table, fd, &mut probe, 1) > 0;
    azos_fs::vfs_close(&mut fd_table, fd);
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
    let digest = azos_caps::seccomp::image_digest(&buf[..n]);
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
    // DICE: the digest that just matched is this Domain's image measurement.
    // `linkkey` derives the node identity from it.
    if let Some(idx) = azos_sched::idx_for_tid(azos_sched::current_task_tid()) {
        azos_sched::domain::set_measurement(azos_sched::task_domain(idx), digest);
    }

    // Grant before the process runs. The topology's `autorun` row
    // (`azos_topology::default_minimal`) is minted into this task's table.
    //
    // Hardware syscalls check that table. Typed calls resolve a handle.
    // Untyped calls ask `cap_check`. An empty table makes every `sensor_read`
    // and `motor_speed` from ring 3 return E_PERM. Reflex treats a failed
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
        let mut minted = 0u32;
        let mut skipped = 0u32;
        // A fork child of this task is seeded from the same row.
        azos_syscall::seed_row::record_row_named(tid, b"autorun");
        match azos_topology::get() {
            Some(topo) => match topo.find_task(&azos_topology::MaybeStr::from_bytes(b"autorun")) {
                Some(task) => {
                    // The row's private scratch exists before its program runs: the
                    // volume may carry no component manager to make it.
                    if let Some(dir) = azos_topology::builder::scratch_of(topo, task) {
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
                            tid, task.sqpoll_idle_ms, if ok { "" } else { " (REFUSED: permit table full)" });
                    }
                    for cap in topo.caps_of(task) {
                        let target = cap.target.as_str();
                        // A kernel endpoint (link keys, entropy pool) goes
                        // only to an image whose seccomp row lists that interface.
                        // The topology names the `autorun` row, not an image, so
                        // the key would otherwise follow whatever CONFIG.INI
                        // names. Audit rows (CAPTEST.ELF, ABITEST.ELF) let an
                        // unlisted call through. For those, holding the
                        // capability would be enough.
                        if azos_syscall::spawn::withheld_by_profile(cap, profile) {
                            skipped += 1;
                            azos_records::kwarn!(
                                "[AUTORUN][CAP-SEED] WITHHELD kind={:?} target={} tid={} \
                                 — {}'s seccomp row does not list its interface",
                                cap.kind, target, tid, profile.image,
                            );
                            continue;
                        }
                        use azos_ipc::cap_seed::SeedOutcome;
                        match azos_ipc::cap_seed::seed_one_cap_ops(
                            tid, cap.kind,
    // Topology grants set `transfer`, so the holder can pass them on.
    cap.grant_perms(),
    target,
    cap.ops,
                        ) {
                            SeedOutcome::Minted(handle) => {
                                minted += 1;
                                kprintln!(
                                    "[AUTORUN][CAP-SEED] minted kind={:?} target={} perms={:?} \
                                     tid={} handle={:#010x}",
                                    cap.kind, target, cap.perms, tid, handle.as_raw(),
                                );
                            }
                            // The kind has a minter, and the minter refused. The program
                            // will run without a capability the signed topology
                            // gives it. Written down: a console line is gone by
                            // the time someone asks why an actuation was denied.
                            SeedOutcome::Refused => {
                                skipped += 1;
                                let _ = azos_actuation::logger::log_safety_violation_durable(
                                    azos_actuation::logger::SAFETY_CAP_SEED_REFUSED,
                                    // action_code names the SITE, as
                                    // `SAFETY_EXEC_REFUSED` does: 0 = autorun.
                                    0,
                                    cap.kind as u32,
                                );
                                azos_records::kwarn!(
                                    "[AUTORUN][CAP-SEED] REFUSED kind={:?} target={} perms={:?} \
                                     tid={} — runs without a capability its topology declares",
                                    cap.kind, target, cap.perms, tid,
                                );
                            }
                            SeedOutcome::NoMinter => {
                                skipped += 1;
                                kprintln!(
                                    "[AUTORUN][CAP-SEED] skipped kind={:?} target={} \
                                     (no typed minter yet)",
                                    cap.kind, target,
                                );
                            }
                        }
                    }
                }
                None => kprintln!("[AUTORUN][CAP-SEED] no 'autorun' task in topology — nothing minted"),
            },
            None => kprintln!("[AUTORUN][CAP-SEED] topology not installed — nothing minted"),
        }
        // The console is granted to every task, outside the row.
        match azos_ipc::cap_seed::seed_console(tid) {
            Some(_) => minted += 1,
            None => {
                skipped += 1;
                azos_records::kwarn!("[AUTORUN][CAP-SEED] REFUSED the console for tid {}", tid);
            }
        }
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

    // Frame budget from the row named after the image, else `autorun`. Same
    // lookup order as class and priority. It covers the image, the stack, and
    // the page tables `exec_user_mem` charges below, plus later heap,
    // anonymous, demand, shm, and io_ring pages. `mem = "locked"` is a
    // reservation and removes fork and demand paging. A profile that can do
    // either of those is refused.
    let (mem, mem_row) = azos_syscall::topo_sched::resolve_mem(profile.image, Some("autorun"));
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
    kprintln!("[AUTORUN][MEM] tid={} {} row={} budget={} pages ({} KiB){}",
        azos_sched::current_task_tid(), profile.image, mem_row, mem.limit, mem.limit * 4,
        if mem.locked { " LOCKED" } else { "" });

    kprintln!("[AUTORUN] Read {} bytes, exec'ing...", n);
    let Some(prepared) = azos_sched::process::exec_prepare_mem(&buf[..n], Some(mem)) else {
        azos_records::kerr!("[AUTORUN] exec_user failed");
        return;
    };
    // The image has been copied into its own address space. Free the staging
    // frames before the switch, so the program does not run beside a second copy.
    drop(staging);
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
