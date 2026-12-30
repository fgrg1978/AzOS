// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Topology install and memory admission against the DTB/fallback RAM window.

use azos_arch::Cpu as _;
use azos_decision::numbers::{FloorRecord, FloorWhy};
use azos_topology::device_record::StoredFloor;
use super::record_pair::{read_pair, Paired};
use crate::*;

// REQ-015
/// Install the static topology before any task that mints a capability
/// from it can run.
///
/// Shared between both `kernel_main`s (riscv64 called this in place; aarch64 never called it at all, which is why `captest` and
/// `abitest`'s topology-seeded checks — `cap_lookup(Endpoint, ...)` for
/// `endpoint.demo` among them — failed there: `azos_topology::get()`
/// returned `None`, and the autorun cap-seed bridge logs "topology not
/// installed — nothing minted" instead of granting anything).
///
/// The topology comes from the volume when Kconfig
/// `TOPOLOGY_SOURCE` says so — `/fat/CAPS.TOM` + `CAPS.SIG` and
/// `/fat/SCHED.TOM`: one signature over CAPS.TOM, whose top-level binding
/// names SCHED.TOM's SHA-256, this device's id and a counter no lower than
/// the floor in reserved tail sector `TOPOLOGY_FLOOR_SECTOR`; nothing is
/// parsed before the signature and the hash match; then admitted (the checks
/// below, run on the candidate BEFORE it is published) — and from
/// `fill_default_minimal` (builder.rs) otherwise. FAT32 is mounted in Phase 6, long before this
/// point, so nothing moved. Which one, and what a missing or refused set
/// does, is `azos_topology::signed::decide`'s table; this function reads
/// the files, prints, records (`SAFETY_TOPO_SOURCE`) and halts.
///
/// Built in place in the topology's static slot: the table is sized by the
/// limits and is megabytes on the fleet profile. Built on the boot stack
/// and passed by value, it ran past the stack into `.bss` and the fleet
/// image faulted in the driver registry it had overwritten.
///
/// `num_cpus` gates deadline admission: the install-time check can only
/// assume every CPU a mask names, so a profile pinned to a CPU this board
/// does not have is refused here, once the board's real hart count is
/// known, before anything is spawned. Halts the board on either failure —
/// callers do not return past this on an error path.
///
pub(crate) fn install_topology(num_cpus: usize) -> (azos_topology::Installed, azos_topology::signed::SourceAction) {
    use azos_topology::signed::{SourceAction, SourcePolicy};
    let t0 = azos_time::now();
    let policy = SourcePolicy::KCONFIG;
    let action = if policy == SourcePolicy::Builtin {
        SourceAction::Builtin
    } else {
        signed_source(policy, num_cpus)
    };
    super::safe_set::note_source(action);
    match action {
        SourceAction::Signed => {}
        SourceAction::Builtin
        | SourceAction::FallbackMissing
        | SourceAction::FallbackInvalid(_) => {
            install_builtin(num_cpus);
            // Measured boot: the built-in topology is part of the kernel image
            // already measured; the PCR says which topology source ran.
            super::measure::topology(None);
        }
        SourceAction::HaltMissing | SourceAction::HaltInvalid(_) => halt_without_topology(),
    }
    // The cost of the whole choice, file reads and verification included:
    // under `-icount shift=0` a nanosecond is one instruction.
    let ticks = azos_time::now().wrapping_sub(t0);
    kprintln!(
        "[TOPO] Topology installed: {} classes, {} tasks, from the {} in {} ticks ({} ns)",
        azos_topology::get().map(|t| t.classes_len()).unwrap_or(0),
        azos_topology::get().map(|t| t.tasks_len()).unwrap_or(0),
        if action == SourceAction::Signed { "signed files" } else { "built-in topology" },
        ticks, ticks_to_ns(ticks),
    );
    if let Some(t) = azos_topology::get() {
        say_package_signers(t, action == SourceAction::Signed);
        azos_devhost::output_gate::say_bad_marks();
    }
    // A signed topology was admitted, with its memory reserved, before it
    // was published (`signed_candidate`). The built-in one is admitted here,
    // the same way, and halts the board if it does not fit.
    if action != SourceAction::Signed {
        if let Some(topo) = azos_topology::get() {
            let _ = admit(topo, num_cpus, Mode::Final);
        }
    }
    // `[sched] isolcpus`: the load balancer leaves those CPUs alone.
    // Also with no topology: RCU_NOCBS_CPUS alone may name every CPU.
    let isolcpus = azos_topology::get().map_or(0, |t| t.sched_config().isolcpus as u64);
    let absent = azos_sched::scheduler::fairq::set_isolated_cpus(isolcpus);
    if absent != 0 {
        azos_records::kwarn!("[TOPO] isolcpus names CPUs past NR_CPUS {}: {:#x} isolate nothing", azos_limits::NR_CPUS, absent);
    }
    declare_endpoints();
    #[cfg(feature = "pci")]
    super::pci_allow::judge_rows();
    // The topology's static routes, now that the interfaces they name exist.
    #[cfg(feature = "net")]
    super::net::install_static_routes();
    if let Some(e) = azos_topology::early_read() {
        azos_records::kerr!("[TOPO] {}:{} read the topology before it was installed: that step found none and did not apply \
                   what the topology says", e.file(), e.line);
    }
    (azos_topology::installed().unwrap_or_else(|| halt_without_topology()), action)
}

/// Whose packages this device admits, said once at boot: a development image says that it trusts the TEST key.
fn say_package_signers(t: &azos_topology::Topology<'_>, signed: bool) {
    use azos_topology::test_signer::{key_id_of_test, voice, Voice};
    match voice(t, signed, key_id_of_test()) {
        Voice::NoVolume => {}
        Voice::BuiltIn => kprintln!("[PKG] the built-in topology admits no package: a signed topology names the signers"),
        Voice::NoSigner => kprintln!("[PKG] the signed topology names no package signer: no package installs"),
        Voice::WithTest(n) => kprintln!("[PKG] {} package signer(s), one of them the TEST key: a development image trusts it", n),
        Voice::Named(n) => kprintln!("[PKG] {} package signer(s)", n),
    }
}

/// Create every endpoint the topology grants, unclaimed, in row order,
/// before anything is spawned. Ring 3 finds an endpoint by its pool index
/// (`cap_lookup`) and has no by-name lookup, so the index must follow the
/// topology, not the spawn order: created at the first seed instead,
/// `endpoint.term` took index 0 on a volume whose `TERMD.ELF` started before
/// autorun was seeded, and `abitest` found no `endpoint.demo` at 0.
fn declare_endpoints() {
    let Some(t) = azos_topology::get() else { return };
    let mut n = 0usize;
    for task in t.tasks() {
        for c in t.caps_of(task) {
            if c.kind == azos_abi::cap::CapKind::Endpoint
                && azos_ipc::cap_seed::declare_topology_endpoint(c.target.as_str())
            {
                n += 1;
            }
        }
    }
    kprintln!("[TOPO] {} named endpoint(s) declared", n);
}

/// The rows installed are the built-in ones (see `late_core_class_check`).
// arch-only: x86 hybrid cores (CPUID core types).
#[cfg(target_arch = "x86_64")]
static BUILTIN_ROWS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn install_builtin(num_cpus: usize) {
    // arch-only: x86 hybrid cores (CPUID core types).
    #[cfg(target_arch = "x86_64")]
    BUILTIN_ROWS.store(true, core::sync::atomic::Ordering::Relaxed);
    let tie = |t: &mut azos_topology::Topology<'static>| {
        azos_topology::fill_default_minimal(t);
        // No built-in budget was measured on a smaller core class.
        if azos_sched::topo::differs() && azos_sched::topo::ASYM {
            let n = t.tie_profiled_rows_to_class(0, azos_sched::topo::class_mask(0));
            kprintln!("[TOPO] {} built-in real-time row(s) tied to core class 0", n);
        }
    };
    if let Err(e) = azos_topology::init_with(tie) {
        if let azos_topology::InitError::Admission(a) = &e {
            record_neverallow(a);
            record_lease_refusal(a);
            record_undeclared_row(a, num_cpus);
        }
        azos_records::kerr!("[TOPO] Topology install FAILED: {:?} — halting", e);
        loop { azos_arch::ARCH.wait_for_interrupt(); }
    }
}

/// A topology refused by a `neverallow` rule (`azos_topology::neverallow`)
/// leaves a decision record: the row as subject, the rule, the kind of the
/// grant that matched and its index in the row as the numbers. Any other
/// admission refusal has its own record or none; this is for that one.
fn record_neverallow(e: &azos_topology::AdmissionError) {
    let azos_topology::AdmissionError::Neverallow(r) = e else { return };
    if let Some(rc) = azos_topology::boot_admission::neverallow_receipt(e) {
        rc.record();
    }
    azos_records::kerr!("[TOPO] neverallow rule {} ({}) refuses row {}, grant {}: {}",
        r.rule, r.rule().id, r.row, r.grant, r.rule().text);
}

/// A topology refused because a `[device.NAME]` row's effect lease asks for
/// coast on a gravity axis, or is incomplete, leaves a `Rule::DeviceAdmission`
/// record (`boot_admission::lease_receipt`).
fn record_lease_refusal(e: &azos_topology::AdmissionError) {
    let Some(rc) = azos_topology::boot_admission::lease_receipt(e) else { return };
    rc.record();
    azos_records::kerr!("[TOPO] a device row's effect lease is refused: {:?}", e);
}

/// A topology refused because a row with `isolated = true` names no CPU
/// (`Deadline(IsolatedWithoutCpu)`: the topology never picks the CPU of an
/// isolated row), or because an EDF class's row declares no profile, leaves the
/// boot admission's record
/// (`boot_admission::undeclared_row_receipt`: `Rule::DeadlineAdmission`,
/// subject = the CPUs of this board, `[0, 0, row + 1]`). This is the
/// install-time check (`admission_check`), which runs before [`admit`], so
/// `admit`'s own record for a deadline refusal is never reached for it.
fn record_undeclared_row(e: &azos_topology::AdmissionError, num_cpus: usize) {
    use azos_topology::{AdmissionError, DeadlineRefusal};
    if let Some(rc) = azos_topology::boot_admission::undeclared_row_receipt(e, num_cpus) {
        rc.record();
    }
    match e {
        AdmissionError::Deadline(DeadlineRefusal::IsolatedWithoutCpu { task }) =>
            azos_records::kerr!("[TOPO] row {} has isolated = true and no cpu_mask: an isolated row must name its CPU", task),
        AdmissionError::Deadline(DeadlineRefusal::EdfWithoutProfile { task }) =>
            azos_records::kerr!("[TOPO] row {} is of an edf class and declares no period_us and runtime_us: it would run as a fair task", task),
        _ => {}
    }
}

/// Halt the boot hart with no topology installed: nothing the topology admits
/// (no ring-3 row, no kernel task it places) has been created, and nothing is
/// ever created. The `SAFETY_TOPO_SOURCE` record was written before this.
fn halt_without_topology() -> ! {
    // The boot brings the screen up after this point, and whoever stands at the board may have nothing else to read.
    #[cfg(feature = "fb-generic")]
    super::fb::init();
    super::show_no_volume(true);
    azos_records::kerr!("[TOPO] HALTED: no capability topology installed — the boot stops here");
    loop { azos_arch::ARCH.wait_for_interrupt(); }
}

// ── The signed topology on the volume (Kconfig TOPOLOGY_SOURCE) ─────────────

/// Bytes of the CAPS.TOM buffer (Kconfig `TOPOLOGY_CAPS_MAX_KB`).
const CAPS_MAX: usize = azos_limits::TOPOLOGY_CAPS_MAX_KB * 1024;
/// Bytes of the SCHED.TOM buffer (Kconfig `TOPOLOGY_SCHED_MAX_KB`).
const SCHED_MAX: usize = azos_limits::TOPOLOGY_SCHED_MAX_KB * 1024;
/// A sidecar is a `DSIG` of the configured algorithm; one byte more so a longer
/// file reads as the wrong length (`VerifyError::BadSidecar`), never as a
/// truncated signature.
const SIG_READ: usize = azos_crypto::sig::DSIG_FILE_MAX + 1;

pub(super) use azos_fs::WholeFile as FileRead;

/// The text of `path`, of up to `max` bytes. It lives as long as the kernel: every name and grant target of an
/// installed signed topology borrows from it. The buffer keeps its size: a smaller one would need the heap again.
fn read_kept(path: &[u8], max: usize) -> (FileRead, &'static [u8]) {
    let (read, text) = azos_fs::vfs_read_owned(path, max);
    (read, text.leak())
}

/// Read, verify, parse and admit the signed set, install it if it passes,
/// and return what the policy does. Prints the outcome with its cost, and
/// writes the `SAFETY_TOPO_SOURCE` record for every outcome but `Signed`.
fn signed_source(
    policy: azos_topology::signed::SourcePolicy,
    num_cpus: usize,
) -> azos_topology::signed::SourceAction {
    use azos_topology::signed::{decide, SourceAction};
    let t0 = azos_time::now();
    let device = super::config_auth::read_device_record();
    let stored = stored_floor();
    let floor = stored.judged_by(azos_limits::TOPOLOGY_FLOOR_REFUSE_UNREADABLE);
    let ctx = azos_topology::signed::DeviceContext::bound(device.map(|r| r.device_id), floor);
    let mut place = azos_topology::Place::default();
    let (candidate, caps, sched_len, counter) = signed_candidate(num_cpus, &ctx, &mut place);
    let ticks = azos_time::now().wrapping_sub(t0);
    let ns = ticks_to_ns(ticks);
    // A set judged by a floor nothing could read, a store that reads and holds a damaged floor, set or not, or a provisioned
    // device whose floor is gone.
    let present = !matches!(candidate, azos_topology::signed::Candidate::Absent);
    let lost = match stored {
        StoredFloor::At(_) => false,
        StoredFloor::Unreadable => present || super::config_auth::tail_writable(),
        StoredFloor::Unset => device.is_some(),
    };
    if lost {
        floor_unreadable();
    }
    let action = decide(policy, candidate);
    match action {
        SourceAction::Signed => {
            kprintln!(
                "[TOPO] source: signed /fat/CAPS.TOM ({} B) + /fat/SCHED.TOM ({} B), verified, bound \
                 (counter {}, floor {}), parsed and admitted in {} ticks ({} ns)",
                caps.len(), sched_len, counter.unwrap_or(0), floor, ticks, ns,
            );
            // Measured boot: CAPS.TOM as verified (it binds SCHED.TOM's hash).
            super::measure::topology(Some(caps));
            if let Some(c) = counter {
                super::floors::admit_topology(c, azos_topology::signed::floor_mark(caps));
            }
        }
        SourceAction::Builtin => {}
        SourceAction::FallbackMissing => {
            azos_records::kwarn!("[TOPO] WARNING: no signed topology on the volume (CAPS.TOM/SCHED.TOM and \
                       their .SIG) — the built-in topology is installed ({} ticks, {} ns)", ticks, ns);
            record(azos_actuation::logger::TOPO_ACTION_FALLBACK_MISSING, 0);
        }
        SourceAction::FallbackInvalid(r) => {
            azos_records::kerr!("[TOPO] REFUSED: the signed topology on the volume: {:?} — the built-in \
                       topology is installed ({} ticks, {} ns){}", r, ticks, ns, refusal_note(&r, &place));
            record(azos_actuation::logger::TOPO_ACTION_FALLBACK_INVALID, r.code());
        }
        SourceAction::HaltMissing => {
            azos_records::kerr!("[TOPO] REFUSED: no signed topology on the volume and \
                       TOPOLOGY_SOURCE_SIGNED_REQUIRED ({} ticks)", ticks);
            record(azos_actuation::logger::TOPO_ACTION_HALT_MISSING, 0);
        }
        SourceAction::HaltInvalid(r) => {
            azos_records::kerr!("[TOPO] REFUSED: the signed topology on the volume: {:?} — the policy \
                       halts ({} ticks){}", r, ticks, refusal_note(&r, &place));
            record(azos_actuation::logger::TOPO_ACTION_HALT_INVALID, r.code());
        }
    }
    action
}

/// What explains a refusal beyond its name: the row and the key of a file that does not parse, and for `Unprovisioned` the
/// state of the reserved tail, where the device record is and which is used only when no filesystem or partition reaches it
/// (`reserved_tail::verdict`).
fn refusal_note(r: &azos_topology::signed::SignedRefusal, place: &azos_topology::Place<'_>) -> alloc::string::String {
    use azos_topology::signed::SignedRefusal;
    match r {
        SignedRefusal::Parse(..) => alloc::format!("; refused at {place}"),
        SignedRefusal::Unprovisioned => alloc::format!("; reserved tail: {:?}", crate::reserved_tail::verdict()),
        _ => alloc::string::String::new(),
    }
}

/// Timebase ticks to nanoseconds (`TIMER_FREQ` is per board).
fn ticks_to_ns(ticks: u64) -> u64 {
    (ticks as u128 * 1_000_000_000 / (azos_time::TIMER_FREQ as u128).max(1)) as u64
}

/// The durable `SAFETY_TOPO_SOURCE` record. The flight recorder is armed in
/// Phase 6 (`install_flight_recorder`), right after the FAT32 mount.
fn record(action: u8, detail: u32) {
    match azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_TOPO_SOURCE, action, detail,
    ) {
        Ok(n) => kprintln!("[TOPO] SAFETY_TOPO_SOURCE action {} detail {:#010x} recorded ({} record(s) flushed)",
            action, detail, n),
        // No recorder at all (a boot without a FAT volume, where every file
        // is "missing" by construction): a warning, not an error, so a
        // diskless boot does not print an error line on every boot.
        Err(_) if !azos_actuation::logger::logger_active() => azos_records::kwarn!(
            "[TOPO] SAFETY_TOPO_SOURCE action {} not recorded: no flight recorder (no volume)", action),
        Err(_) => azos_records::kerr!("[TOPO] SAFETY_TOPO_SOURCE action {} NOT recorded: the flight recorder \
                             is unavailable — this line is the only record", action),
    }
}

/// The topology counter floor a signed set is held to, as `TOPOLOGY_FLOOR_REFUSE_UNREADABLE` judges the stored one.
pub(crate) fn read_topo_floor() -> u64 {
    stored_floor().judged_by(azos_limits::TOPOLOGY_FLOOR_REFUSE_UNREADABLE)
}

/// The floor in the current copy of its record.
fn stored_floor() -> StoredFloor {
    match read_pair(Paired::TopologyFloor) {
        Ok(cur) => StoredFloor::of(Some(&cur.sector)),
        Err(_) => StoredFloor::Unreadable,
    }
}

/// The reserved tail is not ours (a partition or the filesystem reaches it, or its layout is unknown), or neither copy of the
/// floor can be used, holds a record or is left.
fn floor_unreadable() {
    let (why, fault) = (crate::reserved_tail::verdict(), read_pair(Paired::TopologyFloor).err());
    if azos_limits::TOPOLOGY_FLOOR_REFUSE_UNREADABLE {
        azos_records::kerr!("[TOPO] topology counter floor unreadable (reserved tail: {:?}, copies: {:?}): every signed topology is \
                   refused until tools/sign/device_provision.py --set-topo-floor writes it again", why, fault);
    } else {
        azos_records::kwarn!("[TOPO] WARNING: topology counter floor unreadable (reserved tail: {:?}, copies: {:?}); \
                   the floor is 0 for this boot: an older signed topology is accepted", why, fault);
    }
    azos_decision::numbers::record_floor(FloorRecord::Topology, 0, 0, FloorWhy::Unreadable);
}

/// Hand `take` the volume's CAPS.TOM if its signature verifies. For the first boot of an installed disk, before any topology.
pub(super) fn with_medium_caps<R>(take: impl FnOnce(Option<&[u8]>) -> R) -> R {
    let ((FileRead::Read(_), caps), (FileRead::Read(_), sig)) =
        (azos_fs::vfs_read_owned(azos_topology::CAPS_TOML_PATH, CAPS_MAX), azos_fs::vfs_read_owned(azos_topology::CAPS_SIG_PATH, SIG_READ)) else { return take(None) };
    take(azos_topology::verify_signature(&caps, &sig, &azos_topology::TRUSTED_PUBKEY).is_ok().then_some(&caps[..]))
}

/// What the volume holds, installed into the topology slot if it passes:
/// `(candidate, CAPS.TOM, SCHED.TOM bytes, its counter)`, and in `place` where a file that does not parse was refused. A SCHED.SIG
/// left on the volume is not read (retired: CAPS.TOM's `sched_sha256` binds
/// SCHED.TOM under CAPS.SIG).
fn signed_candidate(
    num_cpus: usize,
    ctx: &azos_topology::signed::DeviceContext,
    place: &mut azos_topology::Place<'static>,
) -> (azos_topology::signed::Candidate, &'static [u8], usize, Option<u64>) {
    use azos_topology::signed::{Candidate, SignedFile, SignedFiles, SignedRefusal};
    use azos_topology::TryInitError;
    let (caps, caps_text) = read_kept(azos_topology::CAPS_TOML_PATH, CAPS_MAX);
    let (caps_sig, sig_text) = read_kept(azos_topology::CAPS_SIG_PATH, SIG_READ);
    let (sched, sched_text) = read_kept(azos_topology::SCHED_TOML_PATH, SCHED_MAX);
    let reads = [caps, caps_sig, sched];
    let present = reads.iter().enumerate()
        .fold(0u8, |m, (i, r)| if *r == FileRead::Absent { m } else { m | 1 << i });
    let sched_len = sched_text.len();
    if present == 0 {
        return (Candidate::Absent, &[], 0, None);
    }
    if present != 0b111 {
        return (Candidate::Refused(SignedRefusal::Incomplete { present }), caps_text, sched_len, None);
    }
    if caps == FileRead::TooLarge {
        return (Candidate::Refused(SignedRefusal::TooLarge(SignedFile::Caps)), &[], sched_len, None);
    }
    if sched == FileRead::TooLarge {
        return (Candidate::Refused(SignedRefusal::TooLarge(SignedFile::Sched)), caps_text, 0, None);
    }
    // A sidecar that is too large was read as SIG_READ bytes and fails
    // the length check of the `DSIG` in `verify_signature`.
    let files = SignedFiles { caps: caps_text, caps_sig: sig_text, sched: sched_text };
    // A set this machine took over from its medium names the medium's device.
    let medium = super::identity::adopted().filter(|a| a.is_caps(files.caps));
    let named = medium.and_then(|_| azos_topology::parse_binding(files.caps).ok()?.device);
    let ctx = &azos_topology::signed::DeviceContext { device_id: ctx.device_id.map(|own| named.unwrap_or(own)), ..*ctx };
    let mut counter = None;
    // The staged packages ride on the signed candidate: merged before the
    // kernel's check, so the check judges what will run. A candidate the check
    // refuses is tried once more without them, to learn whose refusal it is:
    // if the signed topology alone passes, the packages caused it and the trial
    // they began is undone (`pkg_boot`); if it is refused too, they are not to
    // blame and are kept as the apply left them.
    #[cfg(feature = "pkg-boot-apply")]
    let mut staged: Option<super::pkg_boot::Staged> = None;
    #[cfg_attr(not(feature = "pkg-boot-apply"), expect(unused_mut, reason = "only a refusal of packages tries again"))]
    let mut outcome = azos_topology::try_init_with(
        |t| {
            counter = azos_topology::signed::fill_signed_at(t, &files, &azos_topology::TRUSTED_PUBKEY, ctx, place)?;
            check_boot_volume(t)?;
            azos_topology::signed::check_tree(files.caps, super::dt_source::in_use())?;
            #[cfg(feature = "pkg-boot-apply")]
            {
                staged = super::pkg_boot::apply(t);
            }
            #[cfg(not(feature = "pkg-boot-apply"))]
            if t.volumes().iter().any(|v| v.mount.as_bytes() == azos_pkg::apply::STAGE_MOUNT) {
                kprintln!("[PKG] the topology declares a staging volume; this build applies no package (Kconfig PKG_BOOT_APPLY)");
            }
            Ok(())
        },
        |t| admit(t, num_cpus, Mode::Candidate),
    );
    #[cfg(feature = "pkg-boot-apply")]
    let refused = matches!(&outcome, Err(e) if !matches!(e, TryInitError::AlreadyInit));
    #[cfg(feature = "pkg-boot-apply")]
    // `take` only for a refusal: an accepted candidate keeps its packages for `finish`.
    if let Some(s) = if refused { staged.take() } else { None } {
        outcome = azos_topology::try_init_with(
            |t| {
                counter = azos_topology::signed::fill_signed_at(t, &files, &azos_topology::TRUSTED_PUBKEY, ctx, place)?;
                check_boot_volume(t)?;
                azos_topology::signed::check_tree(files.caps, super::dt_source::in_use())
            },
            |t| admit(t, num_cpus, Mode::Candidate),
        );
        if outcome.is_ok() {
            s.undo();
        } else {
            s.keep();
        }
    }
    #[cfg(feature = "pkg-boot-apply")]
    if let (true, Some(s)) = (outcome.is_ok(), staged.take()) {
        s.finish();
    }
    let candidate = match outcome {
        Ok(()) => Candidate::Valid,
        // The signed fill runs the install-time admission itself (`fill_signed`).
        Err(TryInitError::Fill(r)) => {
            if let SignedRefusal::Admission(e) = &r {
                record_undeclared_row(e, num_cpus);
            }
            Candidate::Refused(r)
        }
        Err(TryInitError::Check(r)) => Candidate::Refused(r),
        Err(TryInitError::Admission(e)) => {
            record_neverallow(&e);
            record_undeclared_row(&e, num_cpus);
            Candidate::Refused(SignedRefusal::Admission(e))
        }
        Err(TryInitError::AlreadyInit) => {
            azos_records::kerr!("[TOPO] Topology install FAILED: the slot was already taken — halting");
            loop { azos_arch::ARCH.wait_for_interrupt(); }
        }
    };
    (candidate, caps_text, sched_len, counter)
}

/// `[storage] root`: the volume these files were read from is the partition they were signed for.
fn check_boot_volume(t: &azos_topology::Topology<'_>) -> Result<(), azos_topology::signed::SignedRefusal> {
    match t.storage_root() {
        Some(root) if super::boot_part::mounted() != Some(root) => Err(azos_topology::signed::SignedRefusal::BootVolume),
        _ => Ok(()),
    }
}

/// What the memory admission of `topo` keeps apart: the kernel's own reserve and, with Kconfig `DRIVER_SWAP`, a live update's successor.
pub(crate) fn reserve_pages(topo: &azos_topology::Topology<'_>) -> u64 {
    use azos_topology::boot_admission as ba;
    let update = if cfg!(feature = "driver-swap") { ba::live_update_pages(topo, azos_topology::RING3_DEFAULT_PAGES) } else { 0 };
    ba::kernel_reserve_pages() + update
}

/// Who [`admit`] answers to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A signed candidate: a refusal is returned, and the built-in topology
    /// is still there to fall back to.
    Candidate,
    /// The topology that will run: a refusal halts the board.
    Final,
}

/// The boot admission of one topology, the signed candidate's or the
/// built-in one's, in one place:
/// 1. deadlines on this board's CPUs, and the real-time band cap;
/// 2. huge-leaf rows against Kconfig `LOCKED_HUGE_LEAVES`;
/// 3. the DMA pool reserved, then every ring-3 row's frame budget checked
///    against the RAM left (`Topology::memory_admission`);
/// 4. each 2 MiB-leaf region reserved, which admission has just counted.
///
/// The memory is reserved, not estimated, so what is admitted is what the
/// allocator really gave: a pool or a region that has the frames but no
/// contiguous (or aligned) run for them is refused here, before a signed
/// topology is published, instead of halting the board after it. On a
/// refusal everything this call reserved is released, so the fallback
/// starts from the same RAM. Booting a topology whose budgets cannot all be
/// honoured would turn a declared guarantee into a race for the last frames.
fn admit(
    topo: &azos_topology::Topology<'static>,
    num_cpus: usize,
    mode: Mode,
) -> Result<(), azos_topology::signed::SignedRefusal> {
    use azos_topology::signed::SignedRefusal;
    use azos_topology::{AdmissionError, MemoryRefusal};

    // 1. Deadlines and the band: decided and recorded by the step the host
    // dry boot (`tools/gate/azos_sim`) replays too.
    use azos_decision::{record, Rule, Verdict};
    use azos_topology::boot_admission::{self as ba, DeadlineOutcome};
    let rows = topo.tasks().len() as u64;
    // The cross-level rule binds only in the order the scheduler dispatches
    // reservations in (`classes::level_order`; the `sched-dl-in-level`
    // canary is armed before this runs), as at run-time `reserve`.
    let mut classes = [0u8; azos_sched::topo::MAX_CPUS];
    let n = num_cpus.min(classes.len());
    for (c, k) in classes[..n].iter_mut().enumerate() {
        *k = azos_sched::topo::class(c);
    }
    let step = ba::deadline_step_booked(
        topo,
        num_cpus,
        azos_sched::classes::level_order(),
        &classes[..n],
        ba::irq_booking(super::BOOT_CPU, crate::irq_thread::THREADS_LINES),
    );
    step.receipts().for_each(ba::Receipt::record);
    let (r, band) = match step.outcome {
        DeadlineOutcome::Refused(e) => {
            if mode == Mode::Final {
                halt_refused(format_args!("[TOPO] Deadline admission REFUSED on {} CPU(s): {:?}", num_cpus, e));
            }
            return Err(SignedRefusal::Admission(e));
        }
        DeadlineOutcome::Admitted(r) => (r, None),
        DeadlineOutcome::BandRefused(r, e) => (r, Some(e)),
    };
    if r.placed > 0 {
        kprintln!("[TOPO] Deadline admission: {} real-time task(s) placed on {} CPU(s)", r.placed, num_cpus);
    }
    if let Some(e) = band {
        if mode == Mode::Final {
            halt_refused(format_args!("[TOPO] Deadline admission REFUSED: {:?} — the band's rows on that CPU exceed \
                 RT_BAND_CAP_PCT={} %", e, azos_limits::RT_BAND_CAP_PCT));
        }
        return Err(SignedRefusal::Admission(AdmissionError::Deadline(e)));
    }

    // 1b. Cache partitions: the plan of the rows' ids, the controllers
    // programmed with it, and each partitioned row isolated or not.
    admit_partitions(topo, mode)?;

    // 2. A row that asks for a 2 MiB-leaf region on a kernel built without
    // the option is refused, not run without the region it was written for.
    if let Some((i, t)) = ba::huge_leaves_refusal(topo) {
        if mode == Mode::Final {
            halt_refused(format_args!("[TOPO] Memory admission REFUSED: row {} ({}) declares mem_huge_mib = {} but this \
                 kernel was built without LOCKED_HUGE_LEAVES", i, t.name.as_str(), t.mem_huge_mib));
        }
        return Err(SignedRefusal::HugeLeaves);
    }

    // 3. The DMA pool, then the rows' budgets against what is left. Below,
    // sizes are topology pages (4 KiB, `TOPOLOGY_PAGE`); the allocator counts
    // frames of PAGE_SIZE. The conversions keep a signed topology meaning the
    // same bytes under an aarch64 16/64 KiB granule.
    let page = azos_arch_api::PAGE_SIZE as u64;
    let floor = dma_floor_pages();
    let pool = topo.dma_pool_pages(floor);
    // Held to the end of this call: the frames go back when it returns.
    #[cfg(feature = "dma-contig-canary")]
    let _frag = dma_contig_canary::fragment(azos_topology::frames_for(pool, page) as usize);
    let free_before = azos_topology::units_for(azos_mm::pmm::free_pages() as u64, page);
    match azos_mm::pmm::reserve_dma_pool(azos_topology::frames_for(pool, page) as usize) {
        Ok(base) => kprintln!(
            "[MM] DMA pool: {} KiB reserved at {:#x} (floor {} KiB, {} pipeline(s) declare {} KiB)",
            pool * 4, base.as_usize(), floor * 4, topo.pipelines().len(),
            topo.pipelines().iter().map(|p| p.dma_pages as u64 * 4).sum::<u64>(),
        ),
        Err(_) => {
            let e = MemoryRefusal::DmaPool { need: pool, free: free_before };
            record(Rule::MemoryAdmission, Verdict::Refuse, rows as u32, [pool, free_before, 0]);
            if mode == Mode::Final {
                halt_refused(format_args!("[TOPO] Memory admission REFUSED: {:?}", e));
            }
            return Err(SignedRefusal::Admission(AdmissionError::Memory(e)));
        }
    }
    let reserve = reserve_pages(topo);
    let free = azos_topology::units_for(azos_mm::pmm::free_pages() as u64, page);
    let headroom = match topo.memory_admission(free, reserve, azos_topology::RING3_DEFAULT_PAGES, &may_fork) {
        Ok(m) => {
            record(Rule::MemoryAdmission, Verdict::Admit, m.rows as u32, [m.need as u64, m.free as u64, m.reserve_pages as u64]);
            kprintln!(
                "[TOPO] Memory admission: {} ring-3 row(s) ({} locked, {} forking), {} instance(s): {} locked + {} ceiling + {} COW copy + {} kernel reserve = {} of {} free pages",
                m.rows, m.locked_rows, m.fork_rows, m.instances, m.locked_pages, m.ceiling_pages, m.cow_pages, m.reserve_pages, m.need, m.free,
            );
            m.headroom
        }
        Err(e) => {
            let need = match e {
                AdmissionError::Memory(MemoryRefusal::Overcommit { need, .. }) => need,
                _ => 0,
            };
            azos_decision::record_slack(
                Rule::MemoryAdmission,
                Verdict::Refuse,
                rows as u32,
                rows as u32,
                [need, free, reserve as u64],
                if azos_decision::rederive::mem_overcommits(need, free) {
                    azos_decision::Slack::of(azos_decision::slack::unit::PAGES, azos_decision::rederive::mem_over_by(need, free))
                } else {
                    azos_decision::Slack::NONE
                },
            );
            if mode == Mode::Final {
                halt_refused(format_args!("[TOPO] Memory admission REFUSED: {:?}", e));
            }
            azos_mm::pmm::release_dma_pool();
            return Err(SignedRefusal::Admission(e));
        }
    };

    // 4. The 2 MiB-leaf regions, each one physically contiguous and 2 MiB
    // aligned (`azos_sched::scheduler::row_arena_reserve`); exec maps them with 2 MiB leaves.
    if azos_limits::LOCKED_HUGE_LEAVES {
        for (i, t) in topo.tasks().iter().enumerate() {
            if t.mem_huge_mib == 0 {
                continue;
            }
            let bytes = t.mem_huge_mib as usize * 1024 * 1024;
            match azos_sched::scheduler::row_arena_reserve((i + 1) as u16, bytes) {
                Ok(pa) => kprintln!(
                    "[MM] huge region: row {} ({}) {} MiB reserved at pa {:#x}, mapped with 2 MiB leaves at exec",
                    i, t.name.as_str(), t.mem_huge_mib, pa,
                ),
                Err(err) => {
                    if mode == Mode::Final {
                        halt_refused(format_args!("[TOPO] Memory admission REFUSED: row {} ({}) huge region of {} MiB: {:?}",
                            i, t.name.as_str(), t.mem_huge_mib, err));
                    }
                    azos_sched::scheduler::row_arena_release_all();
                    azos_mm::pmm::release_dma_pool();
                    return Err(SignedRefusal::Admission(AdmissionError::Memory(
                        MemoryRefusal::HugeRegion { task: i as u16, mib: t.mem_huge_mib })));
                }
            }
        }
    }
    // What the admitted bases leave is all the rows' growth may take
    // (`azos_mm::budget::set_growth_pool`), in frames.
    azos_mm::budget::set_growth_pool(headroom * azos_topology::TOPOLOGY_PAGE / page);
    Ok(())
}

/// Kernel feature `dma-contig-canary` (gate rows "topology: DMA pool needs a
/// run"): the boot's first [`admit`] reserves its DMA pool with one free frame
/// in every `pool` taken, so no free run is as long as the pool while the
/// free total still covers the pool and every row's budget; the frames go
/// back when that admission returns. An admission that reserves the pool
/// refuses it (`DmaPool`); one that compared the pool with the free total
/// would admit it.
#[cfg(feature = "dma-contig-canary")]
mod dma_contig_canary {
    use crate::kprintln;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    /// The frames the canary can fragment: those of the first `RAM_SIZE` MiB
    /// (Kconfig `RAM_SIZE` is the RAM a board is expected to have, and the
    /// canary's gate rows boot with exactly that much).
    const WORDS: usize = azos_limits::RAM_SIZE * 1024 * 1024 / azos_arch_api::PAGE_SIZE / 64 + 1;
    /// The frames taken, by `pmm::frame_index`.
    static TAKEN: [AtomicU64; WORDS] = [const { AtomicU64::new(0) }; WORDS];
    static DONE: AtomicBool = AtomicBool::new(false);

    /// Frames taken until dropped; `base` is the physical address of frame 0.
    pub(super) struct Fragmented {
        base: usize,
    }

    /// Take one free frame in every `pool` (at least every other one), on
    /// the first call of the boot only.
    pub(super) fn fragment(pool: usize) -> Option<Fragmented> {
        if DONE.swap(true, Ordering::AcqRel) {
            return None;
        }
        let page = azos_arch_api::PAGE_SIZE;
        let before = azos_mm::pmm::free_pages();
        let mut pa = azos_mm::pmm::next_free_addr();
        let first = azos_mm::pmm::frame_index(pa)?;
        let base = pa - first * page;
        let stride = pool.max(2);
        let mut taken = 0usize;
        while let Some(i) = azos_mm::pmm::frame_index(pa).filter(|&i| i < WORDS * 64) {
            if i % stride == stride - 1 && azos_mm::pmm::range_is_free(pa, page) {
                azos_mm::pmm::reserve_range(pa, page);
                TAKEN[i / 64].fetch_or(1 << (i % 64), Ordering::Relaxed);
                taken += 1;
            }
            pa += page;
        }
        kprintln!(
            "[CANARY] dma-contig: {} of {} free frames taken, one in every {}: {} free, no free run of {}",
            taken, before, stride, azos_mm::pmm::free_pages(), stride,
        );
        Some(Fragmented { base })
    }

    impl Drop for Fragmented {
        fn drop(&mut self) {
            let page = azos_arch_api::PAGE_SIZE;
            let mut back = 0usize;
            for (w, word) in TAKEN.iter().enumerate() {
                let mut bits = word.swap(0, Ordering::Relaxed);
                while bits != 0 {
                    let i = w * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    azos_mm::pmm::release_reserved(azos_mm::addr::PhysAddr::new(self.base + i * page), 1);
                    back += 1;
                }
            }
            kprintln!("[CANARY] dma-contig: {} frames given back, {} free", back, azos_mm::pmm::free_pages());
        }
    }
}

/// The partition step of [`admit`]: publish the plan, program the
/// controllers, write one `partition` record per partitioned row
/// (`boot_admission::partition_step`, which the host dry boot replays), and
/// under Kconfig `QOS_PARTITION_REFUSE` refuse a topology with a row the
/// hardware cannot isolate. Time-protection rows are announced with the
/// mechanisms this CPU has.
fn admit_partitions(topo: &azos_topology::Topology<'static>, mode: Mode) -> Result<(), azos_topology::signed::SignedRefusal> {
    use azos_arch::Cpu;
    use azos_arch_api::qos;
    use azos_topology::boot_admission as ba;
    let planned = qos::PLAN.publish(ba::partition_ids(topo));
    azos_arch::ARCH.qos_apply_plan();
    let c = azos_arch::ARCH.qos_controller();
    if planned != 0 {
        kprintln!("[QOS] partition plan: {} partition(s); controller {:?}, {} capacity bits, ids up to {}",
            planned, c.kind, c.cbm_width, c.alloc_max);
    }
    let iso = |id| qos::isolation(id, c, qos::PLAN.rank(id)).map_err(qos::Refusal::code);
    let controller = (c.kind as u64) << 16 | c.alloc_max as u64;
    let step = ba::partition_step(topo, iso, controller, azos_limits::QOS_PARTITION_REFUSE, |r| {
        r.record();
        if r.verdict != azos_decision::Verdict::Admit {
            kprintln!("[QOS] row {} partition {}: NOT isolated (why {})", r.subject - 1, r.numbers[0], r.numbers[2]);
        }
    });
    let tp_rows = topo.tasks().iter().filter(|t| t.time_protection && t.package_of == 0).count();
    if tp_rows != 0 {
        if azos_sched::timeprot::ON {
            kprintln!("[TP] {} time-protected row(s); flush mechanisms on this CPU: {:#x} (1 L1D, 2 branch), pad {} ns",
                tp_rows, azos_arch::ARCH.time_protect_caps(), azos_sched::timeprot::PAD_NS);
        } else if azos_limits::PREDICTOR_BARRIER_OPT_IN {
            kprintln!("[TP] {} row(s) opt in to the predictor barrier; no L1D flush or pad (built without TIME_PROTECTION)", tp_rows);
        } else {
            azos_records::kwarn!("[TP] {} row(s) ask for time protection; this kernel is built without TIME_PROTECTION: none runs", tp_rows);
        }
    }
    match step {
        Ok(()) => Ok(()),
        Err((row, why)) => {
            if mode == Mode::Final {
                halt_refused(format_args!("[TOPO] Partition admission REFUSED: row {} declares a partition this machine \
                     cannot isolate (why {}; QOS_PARTITION_REFUSE)", row, why));
            }
            Err(azos_topology::signed::SignedRefusal::Partition { row: row as u16, why })
        }
    }
}

/// x86: the core types are known only once every CPU has run, after the rows
/// were admitted. The signed rows, whose budgets were measured, are checked
/// against them now, and one not on one core class halts the board as at boot
/// admission. The built-in rows were measured nowhere and are tied to the biggest
/// class when they start (`azos_syscall::topo_sched::row_reservation`).
// arch-only: x86 hybrid cores (CPUID core types).
#[cfg(target_arch = "x86_64")]
pub(crate) fn late_core_class_check(num_cpus: usize) {
    let Some(topo) = azos_topology::get() else { return };
    if BUILTIN_ROWS.load(core::sync::atomic::Ordering::Relaxed) && !canary!("asym-late-check-rows") {
        kprintln!("[TOPO] built-in real-time rows go to core class 0 when they start");
        return;
    }
    let mut classes = [0u8; azos_sched::topo::MAX_CPUS];
    let n = num_cpus.min(classes.len());
    for (c, k) in classes[..n].iter_mut().enumerate() {
        *k = azos_sched::topo::class(c);
    }
    if let Err(e) = azos_topology::boot_admission::core_class_check(topo, &classes[..n]) {
        azos_decision::record(azos_decision::Rule::DeadlineAdmission, azos_decision::Verdict::Refuse, n as u32,
            [0, topo.tasks().len() as u64, e.record_row()]);
        halt_refused(format_args!("[TOPO] Deadline admission REFUSED once the core types are known: {:?}", e));
    }
}

/// A refusal of the topology that will run: the board stops here.
fn halt_refused(what: core::fmt::Arguments<'_>) -> ! {
    azos_records::kerr!("{} — halting", what);
    loop { azos_arch::ARCH.wait_for_interrupt(); }
}

/// `DMA_POOL_FLOOR_KB` in topology pages.
fn dma_floor_pages() -> u64 {
    (azos_limits::DMA_POOL_FLOOR_KB as u64).div_ceil(4)
}

fn may_fork(t: &azos_topology::TaskSpec<'_>) -> bool {
    use azos_caps::seccomp;
    azos_topology::boot_admission::may_fork(t, |name| seccomp::profile_named(name).map(seccomp::profile_can_fork))
}

/// `mem_start + mem_size` for display and for the W^X "outside the image"
/// sweep range — both ISAs' `kernel_main` compute this from `mem_size`
/// straight off a DTB `/memory` node, several times each (the "RAM
/// detected"/"assumed from Kconfig" `kprintln!` arms, then again once each for the
/// two `strip_exec_outside_image`/`verify_no_exec_outside_image` calls).
/// A hostile `mem_size` (e.g. `usize::MAX`) can carry that raw addition
/// past `usize::MAX`; under this kernel's release profile
/// (`overflow-checks = true`, `panic = "abort"`) an unchecked `+` there is
/// an immediate, undiagnosed board reset — the same failure class DTB
/// audit closed on the parser side and `pmm::init` now refuses on the
/// `mem_start > kernel_end` side. Saturating instead of refusing here:
/// unlike `pmm::init`'s range, this one only feeds a log line and the W^X
/// sweep's upper bound, and `azos_mm::pmm::init` (called first, on
/// every path to this) is what already refuses to boot on a `mem_start`
/// it cannot trust — this helper just keeps the arithmetic that runs
/// after that decision from resetting the board on its own account.
#[inline]
pub(crate) fn mem_range_end(mem_start: usize, mem_size: usize) -> usize {
    mem_start.saturating_add(mem_size)
}
