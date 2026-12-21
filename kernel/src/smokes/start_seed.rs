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
    if !azos_mm::uaccess::copy_in(pt, bytes.as_mut_ptr(), addr, bytes.len()) || bytes == [0; START_SEED_BYTES] {
        return Err("seed missing from the image");
    }
    Ok(bytes)
}

fn prepare(elf: spawn::ElfImage<'_>) -> Result<spawn::SpawnPrepared, spawn::SpawnError> {
    let mem = process::MemSpec { limit: 0, locked: false, row: 0, instances: 0, huge_mib: 0, kmem_kib: 0, ceiling: 0, partition: 0 };
    spawn::spawn_prepare(elf, azos_sched::filter::SyscallFilter::disabled(), "seed-probe", None, mem,
        azos_abi::personality::PersonalityId::NATIVE, false, -1)
}

fn sibling(elf: &[u8]) -> Result<Seed, &'static str> {
    let ready = azos_crypto::entropy::seeded();
    let mut child = prepare(spawn::ElfImage::Bytes(elf)).map_err(|_| "spawn refused")?;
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
    let a = sibling(&elf)?;
    let b = sibling(&elf)?;
    let ready = azos_crypto::entropy::seeded();
    if process::exec_user(&elf) != 0 { return Err("exec refused"); }
    let ctx = process::take_current_task_exec_ctx().ok_or("missing exec hand-off")?;
    let c = read_slot(azos_sched::current_user_pt(), ctx.user_sp, ctx.seed_word, ready)?;
    if a == b || a == c || b == c { return Err("a fresh image reused a seed"); }

    let mut protect = |pt| azos_mm::vmm::protect_user_range(pt, USER_STACK_TOP - azos_arch::PAGE_SIZE, USER_STACK_TOP, false) == 1;
    match prepare(spawn::ElfImage::Streamed { hdr: &elf, len: elf.len(), fill: &mut protect }) {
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
