// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_abi::ushell::{START_SEED_BYTES, START_SEED_STRONG};
use azos_arch_api::ArchPlatform;
use azos_sched::{process::{self, USER_STACK_TOP}, spawn};
use azos_sync::SpinLock;

type Seed = [u8; START_SEED_BYTES];
type Verdict = Result<(), &'static str>;

// A single RX segment. No instruction is run from this fixture.
fn image() -> [u8; 128] {
    let mut elf = [0; 128];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&<azos_arch::ArchImpl as ArchPlatform>::ELF_MACHINE.to_le_bytes());
    let entry = 0x20_0000u64;
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    elf[72..80].copy_from_slice(&120u64.to_le_bytes());
    elf[80..88].copy_from_slice(&entry.to_le_bytes());
    elf[96..104].copy_from_slice(&8u64.to_le_bytes());
    elf[104..112].copy_from_slice(&8u64.to_le_bytes());
    elf[112..120].copy_from_slice(&(azos_arch::PAGE_SIZE as u64).to_le_bytes());
    elf
}

fn read_slot(pt: usize, sp: u64, word: u64, was_ready: bool) -> Result<Seed, &'static str> {
    let addr = word as usize & !START_SEED_STRONG;
    let tagged = word as usize & START_SEED_STRONG != 0;
    if addr != USER_STACK_TOP - START_SEED_BYTES || addr % 16 != 0 || sp > addr as u64 {
        return Err("seed outside the initial stack slot");
    }
    if (was_ready && !tagged) || (tagged && !azos_crypto::entropy::seeded()) {
        return Err("incorrect seed strength");
    }
    let mut bytes = [0; START_SEED_BYTES];
    if azos_mm::uaccess::copy_in(pt, &mut bytes, addr).is_err() || bytes == [0; START_SEED_BYTES] {
        return Err("seed missing from the image");
    }
    Ok(bytes)
}

fn prepare(elf: spawn::ElfImage<'_>, limit: u32) -> Result<spawn::SpawnPrepared, spawn::SpawnError> {
    let mem = process::MemSpec { limit, locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, ceiling: 0, partition: 0, wide_va: false };
    spawn::spawn_prepare(elf, azos_sched::filter::SyscallFilter::disabled(), "seed-probe", None, mem,
        azos_abi::personality::PersonalityId::NATIVE, false, -1, false, azos_sched::row_gate::Seat::Own)
}

azos_ktest::ktest_late! {
    fn interpreter_refusal_is_recorded() {
        let mut elf = [0u8; 192];
        elf[..120].copy_from_slice(&image()[..120]);
        let entry = 0x20_0000u64 + 176;
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[72..80].copy_from_slice(&176u64.to_le_bytes());
        elf[80..88].copy_from_slice(&entry.to_le_bytes());
        elf[120..124].copy_from_slice(&process::elf_bounds::PT_INTERP.to_le_bytes());
        elf[128..136].copy_from_slice(&184u64.to_le_bytes());
        elf[152..160].copy_from_slice(&7u64.to_le_bytes());
        elf[184..191].copy_from_slice(b"/ld.so\0");

        let digest = azos_crypto::sha256::sha256(&elf);
        let violations = || azos_actuation::logger::logger_analytics().safety_violations;
        let mut fill_called = false;
        let mut fill = |_, _| { fill_called = true; false };
        let stream = spawn::ElfImage::Streamed { hdr: &elf[..176], len: elf.len(), digest: &digest, text: None, fill: &mut fill };
        for attempt in [spawn::ElfImage::Bytes(&elf), stream] {
            let before = violations();
            if !matches!(prepare(attempt, 0), Err(spawn::SpawnError::ForeignInterp)) {
                return Err("spawn did not refuse the foreign interpreter");
            }
            if violations() == before {
                return Err("the loader dropped the refusal before recording it");
            }
        }
        if fill_called { return Err("a refused stream reached the frame filler"); }
        #[cfg(feature = "cap-deny-smoke")]
        {
            use azos_actuation::logger as log;
            // The disk smoke scans the first log file of a fresh volume.
            if log::logger_active() && log::logger_current_serial() == 0 {
                let head = u32::from_be_bytes(digest[..4].try_into().unwrap());
                crate::ktest::wait("the foreign interpreter refusal never reached disk", || {
                    log::logger_request_flush();
                    super::find_safety_record_detail_on_disk(log::SAFETY_EXEC_REFUSED, log::EXEC_REFUSED_INTERPRETER, Some(head)).0
                })?;
            }
        }
        Ok(())
    }
}

fn sibling(elf: &[u8]) -> Result<Seed, &'static str> {
    let ready = azos_crypto::entropy::seeded();
    let mut child = prepare(spawn::ElfImage::Bytes(elf), 0).map_err(|_| "spawn refused")?;
    let result = (|| {
        if !child.write_startup(32, &mut |_, buf| { buf.fill(0x55); Some(buf.len()) }) {
            return Err("startup block refused");
        }
        let (sp, startup, word) = child.ktest_start_args();
        if sp >= startup || startup.checked_add(32) != Some((USER_STACK_TOP - START_SEED_BYTES) as u64) {
            return Err("startup block overlaps the stack or seed");
        }
        let space = azos_sched::scheduler::task_aspace(child.tid()).ok_or("missing child space")?;
        read_slot(space.root(), sp, word, ready)
    })();
    spawn::spawn_abort(child);
    result
}

fn probe() -> Verdict {
    let elf = image();
    match prepare(spawn::ElfImage::Bytes(&elf), 1) {
        Err(err) if azos_syscall::spawn::refusal(err) == azos_abi::error::Status::Quota.to_syscall_ret() => {}
        Err(_) => return Err("over-budget spawn did not return quota"),
        Ok(child) => { spawn::spawn_abort(child); return Err("one frame admitted an ELF and its stack"); }
    }
    let a = sibling(&elf)?;
    let b = sibling(&elf)?;
    let ready = azos_crypto::entropy::seeded();
    if process::exec_user(&elf) != 0 { return Err("exec refused"); }
    let ctx = process::take_current_task_exec_ctx().ok_or("missing exec hand-off")?;
    let c = read_slot(azos_sched::current_user_pt(), ctx.user_sp, ctx.seed_word, ready)?;
    if a == b || a == c || b == c { return Err("a fresh image reused a seed"); }

    let mut protect = |pt, _| azos_mm::vmm::protect_user_range(pt, USER_STACK_TOP - azos_arch::PAGE_SIZE, USER_STACK_TOP, false) == 1;
    let digest = azos_crypto::sha256::sha256(&elf);
    match prepare(spawn::ElfImage::Streamed { hdr: &elf, len: elf.len(), digest: &digest, text: None, fill: &mut protect }, 0) {
        Err(spawn::SpawnError::NoMemory) => Ok(()),
        Err(_) => Err("spawn refused before the seed copy"),
        Ok(child) => { spawn::spawn_abort(child); Err("spawn admitted a read-only seed slot") }
    }
}

azos_ktest::ktest_late! {
    fn native_spawn_and_exec_seed_slots() {
        static RESULT: SpinLock<Verdict> = SpinLock::new(Err("seed probe did not report"));
        crate::ktest::probe("native-seed", |_| *RESULT.lock() = probe(), 0, azos_limits::KTEST_LATE_PRIORITY as u32, -1)?;
        *RESULT.lock()
    }
}
