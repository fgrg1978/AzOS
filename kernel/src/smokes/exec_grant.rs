// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The launch check of an exec, in a running kernel.
//!
//! * `exec_with_a_launch_grant_is_admitted_with_a_record`: a spawn naming the
//!   handle of a launch grant on an image is admitted, and the admission is
//!   one `exec-grant` record naming the basis and the site; the same grant
//!   does not admit another image.
//! * `exec_without_a_launch_grant_is_refused_with_a_record`: a task holding
//!   none is refused for an image no grant names and for one the table knows,
//!   each with one `exec-grant` refusal. Canary `canary=exec-grant-skip`: the
//!   check finds a grant on every image, the refusal is an admission, `not ok`.

use azos_abi::cap::CapPerms;
use azos_decision::{Rule, Verdict};
use azos_sync::SpinLock;
use azos_syscall::exec_grant::{decide, held_grant, launch_grant, Basis, Site};
use core::sync::atomic::{AtomicBool, Ordering};

const PRIO: u32 = 5;
const GRANTED: &str = "KTXGRANT.ELF";
const KNOWN: &str = "KTXKNOWN.ELF";
const UNKNOWN: &str = "KTXNONE.ELF";
const DIGEST: [u8; 32] = [0xE7; 32];

type Verdict_ = Result<(), &'static str>;

static DONE: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
static REASON: SpinLock<[Option<Verdict_>; 2]> = SpinLock::new([None, None]);

fn recorded(tid: u32, since: u64, verdict: Verdict, basis: Basis, site: Site) -> bool {
    let mut found = false;
    azos_decision::for_each(|r| {
        found |= r.seq > since
            && r.rule == Rule::ExecGrant as u8
            && r.verdict == verdict as u8
            && r.subject == tid
            && r.n[1] == basis as u64
            && r.n[2] == site as u64
            && r.n[0] == u64::from_be_bytes([DIGEST[0]; 8]);
    });
    found || !azos_decision::ON
}

fn admitted(tid: u32) -> Verdict_ {
    let cap = azos_ipc::launch_cap::launch_grant_cap(tid, GRANTED, CapPerms::EXEC).ok_or("the launch grant was not minted")?;
    let grant = launch_grant(tid, cap.raw().as_raw() as u64).map_err(|_| "the minted handle did not resolve")?;
    let since = azos_decision::total();
    if decide(tid, Site::SpawnEx, Some(grant), GRANTED, &DIGEST) != Ok(Basis::Image) {
        return Err("a spawn naming the grant was refused");
    }
    if !recorded(tid, since, Verdict::Admit, Basis::Image, Site::SpawnEx) {
        return Err("the admission left no exec-grant record");
    }
    azos_ipc::launch_cap::launch_resource(KNOWN.as_bytes()).ok_or("the launch table refused a name")?;
    if decide(tid, Site::SpawnEx, Some(grant), KNOWN, &DIGEST).is_ok() {
        return Err("a grant on one image admitted another");
    }
    Ok(())
}

fn refused(tid: u32) -> Verdict_ {
    azos_ipc::launch_cap::launch_resource(KNOWN.as_bytes()).ok_or("the launch table refused a name")?;
    for image in [KNOWN, UNKNOWN] {
        let since = azos_decision::total();
        if decide(tid, Site::Execve, held_grant(tid, image, &DIGEST), image, &DIGEST).is_ok() {
            return Err("a task holding no grant was admitted");
        }
        if !recorded(tid, since, Verdict::Refuse, Basis::NoGrant, Site::Execve) {
            return Err("the refusal left no exec-grant record");
        }
    }
    Ok(())
}

fn body(k: usize) {
    let tid = azos_sched::current_task_tid();
    let r = if k == 0 { admitted(tid) } else { refused(tid) };
    azos_caps::cap_store::with_table(tid, |t| t.delete_where(|_, _| true));
    REASON.lock()[k] = Some(r);
    DONE[k].store(true, Ordering::Release);
}

fn run(name: &'static str, k: usize) -> Verdict_ {
    azos_sched::task_create_affinity(name, body, k, PRIO, -1);
    crate::ktest::wait("the task never reported", || DONE[k].load(Ordering::Acquire))?;
    REASON.lock()[k].take().unwrap_or(Err("no verdict"))
}

azos_ktest::ktest_late! {
    fn exec_with_a_launch_grant_is_admitted_with_a_record() {
        run("exec-grant-yes", 0)
    }
}

azos_ktest::ktest_late! {
    fn exec_without_a_launch_grant_is_refused_with_a_record() {
        run("exec-grant-no", 1)
    }
}

/// An image whose ABI note has the type of one built before the freeze, for
/// this kernel's machine: an ELF header and one `PT_NOTE` header, nothing to
/// load. `pre` false gives the note of this ABI instead.
fn note_image(pre: bool) -> [u8; 152] {
    let mut b = [0u8; 152];
    b[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1]);
    let machine = <azos_arch::ArchImpl as azos_arch_api::ArchPlatform>::ELF_MACHINE;
    b[18..20].copy_from_slice(&machine.to_le_bytes());
    b[32..40].copy_from_slice(&64u64.to_le_bytes());
    b[54..56].copy_from_slice(&56u16.to_le_bytes());
    b[56..58].copy_from_slice(&1u16.to_le_bytes());
    // PT_NOTE at 64: its 24 bytes at file offset 128.
    b[64..68].copy_from_slice(&4u32.to_le_bytes());
    b[72..80].copy_from_slice(&128u64.to_le_bytes());
    b[96..104].copy_from_slice(&24u64.to_le_bytes());
    let ty = if pre { azos_abi::ABI_NOTE_TYPE_PRE_V1 } else { azos_abi::ABI_NOTE_TYPE };
    let desc = if pre { 10 } else { azos_abi::ABI_VERSION };
    b[128..132].copy_from_slice(&5u32.to_le_bytes());
    b[132..136].copy_from_slice(&4u32.to_le_bytes());
    b[136..140].copy_from_slice(&ty.to_le_bytes());
    b[140..145].copy_from_slice(azos_abi::ABI_NOTE_NAME);
    b[148..152].copy_from_slice(&desc.to_le_bytes());
    b
}

azos_ktest::ktest_late! {
    fn a_pre_freeze_image_is_refused_at_spawn() {
        let spawn = |img: &[u8]| {
            let mem = azos_sched::process::MemSpec {
                limit: 0, locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, partition: 0, ceiling: 0,
            };
            azos_sched::spawn::spawn_prepare(
                azos_sched::spawn::ElfImage::Bytes(img),
                azos_sched::filter::SyscallFilter::disabled(),
                "ABIPRE.ELF",
                None,
                mem,
                azos_abi::personality::PersonalityId::NATIVE,
                false,
            )
            .err()
        };
        match spawn(&note_image(true)) {
            Some(e) if azos_syscall::spawn::refusal(e) == azos_abi::error::Status::AbiVersion.to_syscall_ret() => {}
            Some(_) => return Err("a pre-freeze image was refused, but not as AbiVersion"),
            None => return Err("a pre-freeze image was prepared"),
        }
        // The control: this ABI's note passes the note and fails on what is
        // not there (no segment to load), not as an ABI refusal.
        if spawn(&note_image(false)) == Some(azos_sched::spawn::SpawnError::Abi) {
            return Err("an image of this ABI was refused as another ABI's");
        }
        Ok(())
    }
}
