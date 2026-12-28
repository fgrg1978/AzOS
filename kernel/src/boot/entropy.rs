// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot-time entropy: the pool, the stack canary, and the persisted seed.

use crate::*;
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "fw-device-tree")]
pub(super) fn install_dt_seed(blob: &mut [u8]) {
    if azos_limits::ENTROPY_DT_SEED_OFF {
        azos_dtb::dtb_take_rng_seed(blob, &mut []);
        return;
    }
    let mut seed = [0u8; 64];
    let n = azos_dtb::dtb_take_rng_seed(blob, &mut seed);
    if n != 0 {
        let credited = if azos_limits::ENTROPY_DT_SEED_CREDIT { n } else { 0 };
        super::entropy_pool::pool_mix(&seed[..n], credited);
        azos_crypto::ct::secure_zero(&mut seed);
        kprintln!("[ENTROPY] device tree rng-seed: {} bytes mixed, credited {}", n, credited);
    }
}

/// The x86_64 loader's seed outside the device tree: EFI RNG or Limine's EFI random-seed table.
fn install_boot_seed() {
    let mut seed = [0u8; 64];
    let n = azos_arch_api::ArchPlatform::boot_seed(&azos_arch::ARCH, &mut seed);
    if n == 0 {
        return;
    }
    if azos_limits::ENTROPY_EFI_SEED_OFF {
        kprintln!("[ENTROPY] EFI random seed: {} bytes wiped, not mixed (ENTROPY_EFI_SEED=off)", n);
    } else {
        let credited = if azos_limits::ENTROPY_EFI_SEED_CREDIT { n } else { 0 };
        super::entropy_pool::pool_mix(&seed[..n], credited);
        kprintln!("[ENTROPY] EFI random seed: {} bytes mixed, credited {}", n, credited);
    }
    azos_crypto::ct::secure_zero(&mut seed);
}

// A boot that waits for a seed needs a source that can give one.
const _: () = assert!(
    azos_limits::ENTROPY_CREDITED_AT_BOOT || !WAITS,
    "no entropy source is credited before the first program, and ENTROPY_UNSEEDED_FAIL_CLOSED or SYSIMAGE_PLACE_REQUIRE \
     refuses until there is a seed: this image would never have its network, or its programs. Credit a source \
     (ENTROPY_CPU_SOURCE), or turn the option off"
);
const _: () = assert!(
    azos_limits::ENTROPY_CREDITED_AT_BOOT || !azos_limits::OTA_FLOOR_UNREADABLE_HALT,
    "OTA_FLOOR_UNREADABLE_HALT waits for a seed to read the TPM's floor, and no entropy source is credited before the first program: \
     after an update this image could wait for ever. Enable one: ENTROPY_CPU_SOURCE_CREDIT with RV_ZKR, A64_RNG or X86_RDSEED \
     allowed, or, with ENTROPY_OUTSIDE_CREDIT, ENTROPY_TPM_SOURCE_CREDIT or ENTROPY_SEED_SOURCE_CREDIT"
);

const CREDIT_JITTER: bool = azos_limits::ENTROPY_JITTER_ASSESSED && azos_limits::ENTROPY_JITTER_SOURCE_CREDIT;

fn mix_jitter(deadline: Option<u64>) -> usize {
    // 0 on a core whose cycle counter the boot found closed.
    let cycles = || azos_arch_api::Pmu::cycles(&azos_arch::ARCH);
    let (mut digest, bytes) = azos_crypto::jitter::batch_until(azos_time::now, cycles, CREDIT_JITTER, deadline);
    super::entropy_pool::pool_mix(&digest, bytes);
    azos_crypto::ct::secure_zero(&mut digest);
    bytes
}

pub(super) fn install_jitter() {
    if azos_limits::ENTROPY_JITTER_SOURCE_OFF || azos_crypto::entropy::seeded() {
        return;
    }
    let limit = if CREDIT_JITTER { 4 } else { 1 };
    let mut total = 0;
    for batches in 1..=limit {
        total += mix_jitter(None);
        let seeded = azos_crypto::entropy::seeded();
        if seeded || batches == limit {
            let status = if seeded { ", pool seeded" } else { "" };
            kprintln!("[ENTROPY] jitter batches: {}, credited {}{}", batches, total, status);
            break;
        }
    }
}

/// Draw the CPU's instruction into the pool: what it gave, and the bytes of it that were credited.
/// The draw is twice the seed (`DRAW_PER_CREDIT`), so Zkr alone seeds the pool.
fn mix_cpu() -> (azos_arch_api::entropy::CpuSeed, usize) {
    use azos_arch_api::entropy::{CpuCredit, CpuSeed, DRAW_PER_CREDIT};
    if CpuCredit::CONFIG == CpuCredit::Off || canary!("entropy-cpu-skip") {
        return (CpuSeed::NONE, 0);
    }
    let mut seed = [0u8; super::entropy_pool::POOL_SEED_BYTES * DRAW_PER_CREDIT];
    let got = azos_arch_api::ArchPlatform::cpu_seed(&azos_arch::ARCH, &mut seed);
    let credited = if CpuCredit::CONFIG == CpuCredit::Credit { got.credit() } else { 0 };
    if got.bytes != 0 {
        super::entropy_pool::pool_mix(&seed[..got.bytes], credited);
    }
    azos_crypto::ct::secure_zero(&mut seed);
    (got, credited)
}

/// Seed the kernel entropy pool from virtio-rng, then the CPU entropy instruction.
/// Unseeded, the TCP ISN secret, DHCP/DNS/NTP ids and link keys stay on their runtime-counter paths, and the stack canary stays fixed.
/// Must run before every draw, and before [`install_entropy_seed`] (the persisted seed, once the block device is up): the TCP ISN secret (`net_init`), the DHCP/DNS/NTP ids, the ephemeral link keys, and the stack canary, which must be set before the first task exists.
/// riscv64 calls this right before `blkdev::init()`. aarch64 calls it after `map_mmio_region()`, because the VirtIO-MMIO window is not live until then. A device that answers the probe and then does not deliver is a failure.
/// No real board has virtio-rng. The instruction chosen in `cpu_features` (`ArchPlatform::cpu_seed`: Zkr `seed`, FEAT_RNG `RNDRRS`, `RDSEED`/`RDRAND`) is drawn whether or not virtio-rng was there.
/// Mixed as Kconfig `ENTROPY_CPU_SOURCE` says: `credit` (the default: each instruction at its own rate, `azos_arch_api::entropy::Source::credit`, RDSEED and RNDRRS 1:1, Zkr ES16 1:2, RDRAND 0), `mix-only`, or `off` (never read).
/// A CPU with no such instruction, or one its extension choice leaves at `n`, reads nothing.
/// Canary `entropy-cpu-skip`: the CPU source is not drawn. `entropy-cpu-late`: it first answers in the wait of [`finish_entropy_boot`].
/// Kconfig `TPM`. A TPM 2.0 found by `boot/tpm.rs` is asked for 48 random bytes (`ENTROPY_TPM_SOURCE`, the same three policies as the CPU's; credit only from an on-die TPM or `TPM_BUS_TRUSTED`, `tpm::credit`). The same step starts it, extends the kernel image into its PCR and brings up the stop state's and the security log's NV indexes; the floors' wait for [`install_floors`].
pub(crate) fn install_entropy(dtb_ptr: usize) {
    azos_caps::cap_store::set_isa_code(super::isa::ISA_CODE);
    use azos_arch_api::entropy::CpuCredit;
    use azos_drv_virtio::virtio::rng::{read_seed, SeedRead};
    let mut seed = [0u8; crate::boot::entropy_pool::POOL_SEED_BYTES];
    install_boot_seed();
    let virtio = read_seed(&mut seed);
    match virtio {
        SeedRead::Read(n) => {
            let credited = if azos_limits::ENTROPY_OUTSIDE_CREDIT { n } else { 0 };
            crate::boot::entropy_pool::pool_mix(&seed[..n], credited);
            if credited != 0 {
                kprintln!("[ENTROPY] pool seeded: {} bytes from virtio-rng", n);
            } else {
                kprintln!("[ENTROPY] virtio-rng: {} bytes mixed, not credited (ENTROPY_OUTSIDE_CREDIT)", n);
            }
        }
        SeedRead::NotPresent => {}
        SeedRead::Failed(why) => azos_records::kerr!(
            "[ENTROPY] FAILED: virtio-rng read ({})", why),
    }
    if !canary!("entropy-cpu-late") && CPU_LATE_WAITS == 0 {
        let (got, credited) = mix_cpu();
        let name = got.source.name();
        if credited != 0 && azos_crypto::entropy::seeded() {
            kprintln!("[ENTROPY] pool seeded: {} bytes from {} (credited {})", got.bytes, name, credited);
        } else if credited != 0 {
            azos_records::kwarn!("[ENTROPY] cpu source: only {} bytes from {} before it stopped \
                                  delivering (credited {}, short of a seed)", got.bytes, name, credited);
        } else if got.bytes != 0 {
            let why = match CpuCredit::CONFIG {
                CpuCredit::Credit => "DRBG output, never counted toward a seed",
                _ => "ENTROPY_CPU_SOURCE=mix-only",
            };
            kprintln!("[ENTROPY] cpu source: {} bytes from {} mixed, not credited ({})", got.bytes, name, why);
        }
    }
    #[cfg(feature = "tpm")]
    {
        let up = crate::boot::tpm::init(dtb_ptr);
        let credit = crate::boot::tpm::credit();
        if up && credit != CpuCredit::Off {
            let tpm = &mut seed[..];
            if crate::boot::tpm::random(tpm) {
                let credited = credit == CpuCredit::Credit;
                crate::boot::entropy_pool::pool_mix(tpm, if credited { tpm.len() } else { 0 });
                if credited && azos_crypto::entropy::seeded() {
                    kprintln!("[ENTROPY] pool seeded: {} bytes from the TPM (credited)", tpm.len());
                } else if credited {
                    azos_records::kwarn!("[ENTROPY] TPM source: {} bytes mixed, credited, short of a seed", tpm.len());
                } else if crate::boot::tpm::CREDIT == CpuCredit::Credit {
                    kprintln!("[ENTROPY] TPM source: {} bytes mixed, not credited \
                               (a TPM on a board bus, TPM_BUS_TRUSTED=n)", tpm.len());
                } else {
                    kprintln!("[ENTROPY] TPM source: {} bytes mixed, not credited \
                               (ENTROPY_TPM_SOURCE=mix-only)", tpm.len());
                }
            }
        }
        crate::boot::tpm::install_nv(up);
    }
    #[cfg(not(feature = "tpm"))]
    let _ = dtb_ptr;
    crate::boot::measure::kernel();
    if (matches!(virtio, SeedRead::NotPresent) || !azos_limits::ENTROPY_OUTSIDE_CREDIT) && !azos_crypto::entropy::seeded() {
        azos_records::kwarn!("[ENTROPY] pool unseeded: no entropy device or boot source seeded it");
    }
    if azos_limits::ALLOC_RANDOM {
        let mut w = [0u8; 8];
        if azos_crypto::entropy::fill(&mut w) {
            azos_mm::pmm::shuffle(u64::from_ne_bytes(w) | 1);
        }
        azos_crypto::ct::secure_zero(&mut w);
    }
    azos_crypto::ct::secure_zero(&mut seed);
    azos_net::set_random_source(azos_crypto::rng::fill_any);
    // Ring 3's door onto this pool (`crates/core/syscall/src/entropy.rs`), after the seed read, so the first caller sees this boot's seeded state.
    azos_syscall::entropy::set_entropy_hooks(
        azos_crypto::rng::fill_any,
        crate::boot::entropy_pool::record_ring3_unseeded_refusal,
        crate::boot::entropy_pool::pool_mix_ring3,
    );
}

static BOOT_UNSEEDED: AtomicBool = AtomicBool::new(false);

pub(crate) fn network_allowed() -> bool {
    use azos_crypto::seed_policy::{verdict, Posture, Use, Verdict};
    let posture = Posture::from_fail_closed(azos_limits::ENTROPY_UNSEEDED_FAIL_CLOSED);
    verdict(posture, !BOOT_UNSEEDED.load(Ordering::Acquire), Use::BootNetwork) == Verdict::Allowed
}

pub(crate) fn boot_unseeded() -> bool {
    BOOT_UNSEEDED.load(Ordering::Acquire)
}

/// Whether this build refuses something for the whole boot without a seed, and so waits for one first.
const WAITS: bool =
    azos_crypto::seed_policy::boot_waits(azos_limits::ENTROPY_UNSEEDED_FAIL_CLOSED, azos_limits::SYSIMAGE_PLACE_REQUIRE);

/// Ask a TPM whose bytes count once more: it may have been busy when [`install_entropy`] asked.
#[cfg(feature = "tpm")]
fn mix_tpm() {
    let mut seed = [0u8; super::entropy_pool::POOL_SEED_BYTES];
    if super::tpm::credit() == azos_arch_api::entropy::CpuCredit::Credit && super::tpm::random(&mut seed) {
        super::entropy_pool::pool_mix(&seed, seed.len());
    }
    azos_crypto::ct::secure_zero(&mut seed);
}

/// Kconfig `ENTROPY_CPU_TEST_LATE`: the waits for a seed in which the CPU's instruction gives nothing.
const CPU_LATE_WAITS: u32 = if azos_limits::ENTROPY_CPU_TEST_LATE_AFTER {
    2
} else if azos_limits::ENTROPY_CPU_TEST_LATE_FLOOR {
    1
} else {
    0
};
const _: () = assert!(
    CPU_LATE_WAITS == 0 || (azos_limits::BUILD_TYPE_DEV && !cfg!(feature = "secure-boot-enforced")),
    "ENTROPY_CPU_TEST_LATE withholds the CPU's seed: a gate test, never in a signed or a release image"
);
static CPU_HELD: azos_crypto::seed_policy::HeldWaits = azos_crypto::seed_policy::HeldWaits::new(CPU_LATE_WAITS);

/// Ask every source that may credit, for `ms` at most. Is the pool seeded?
pub(super) fn wait_for_seed(ms: u64) -> bool {
    let end = azos_time::deadline_after_ms(ms);
    let cpu = !CPU_HELD.sits_out();
    if !cpu {
        azos_records::kwarn!("[ENTROPY] test: the CPU's instruction sits out this wait of {} ms (ENTROPY_CPU_TEST_LATE)", ms);
    }
    #[cfg(feature = "tpm")]
    mix_tpm();
    while azos_time::now() < end && !azos_crypto::rng::seeded() {
        if cpu {
            mix_cpu();
        }
        if CREDIT_JITTER && !azos_crypto::rng::seeded() {
            mix_jitter(Some(end));
        } else {
            core::hint::spin_loop();
        }
    }
    azos_crypto::rng::seeded()
}

fn floor_needs_seed() -> bool {
    #[cfg(feature = "tpm")]
    return super::tpm::floor_needs_seed();
    #[cfg(not(feature = "tpm"))]
    false
}

/// All boot sources, including the rotated seed, have had a chance to credit. A source that was not ready is asked again.
pub(crate) fn finish_entropy_boot() {
    let start = azos_time::now_ms();
    // A floor behind another loader or kernel is read with random numbers, and a build may not start without it.
    if (WAITS || azos_limits::OTA_FLOOR_UNREADABLE_HALT) && !azos_crypto::rng::seeded() {
        if azos_crypto::seed_policy::wait_in_steps(azos_limits::ENTROPY_UNSEEDED_WAIT_MS as u64, azos_limits::ENTROPY_UNSEEDED_HOLD,
            azos_limits::OTA_FLOOR_UNREADABLE_HALT, floor_needs_seed, wait_for_seed) {
            kprintln!("[ENTROPY] pool seeded after {} ms of waiting", azos_time::now_ms().saturating_sub(start));
        }
    }

    let mut c = [0u8; 8];
    let seeded = azos_crypto::rng::fill_any(&mut c);
    BOOT_UNSEEDED.store(!seeded, Ordering::Release);
    if !seeded {
        azos_records::kwarn!("[ENTROPY] DEGRADED: pool unseeded after {} ms; network services {}",
            azos_time::now_ms().saturating_sub(start), if network_allowed() { "allowed" } else { "off" });
        if network_allowed() {
            azos_records::kwarn!("[ENTROPY] WARNING: key generation, TLS, DNS, NTP, NAT and firewall keys wait for the seed \
                                  (credited {} of {} bytes)", azos_crypto::rng::credited(), azos_crypto::entropy::SEED_BYTES);
        }
    }
    if azos_sched::scheduler::set_stack_canary(u64::from_le_bytes(c), seeded) {
        if seeded {
            kprintln!("[SEC] Stack canary drawn from the entropy pool");
        } else {
            kprintln!("[SEC] Stack canary drawn from the UNSEEDED pool; replaced at the first task created once seeded");
        }
    } else {
        azos_records::kerr!("[SEC] Stack canary FAILED: the canary was refused");
    }
    azos_crypto::ct::secure_zero(&mut c);
}

/// Timing of the processor into the pool, for a code that is drawn before a seed.
pub(super) fn stir_timing() {
    const MS: u64 = 5;
    if !azos_limits::ENTROPY_JITTER_SOURCE_OFF {
        mix_jitter(Some(azos_time::deadline_after_ms(MS)));
    }
}

/// Does this start count against an update that no start confirmed yet?
fn trial_counted() -> bool {
    #[cfg(feature = "boot-slots")]
    return azos_ota::ota_on_trial() && azos_ota::ota_boot_unconfirmed();
    #[cfg(not(feature = "boot-slots"))]
    false
}

/// A source gave the seed that a start waited for: start again where that ends the wait
/// ([`azos_crypto::seed_policy::restart_helps`]). It returns where it does not.
pub(super) fn start_again_with_seed() {
    let kept = entropy_seed_refresh_at_power_off() && azos_limits::ENTROPY_SEED_SOURCE_CREDIT;
    if !azos_crypto::seed_policy::restart_helps(kept, trial_counted()) {
        azos_records::kerr!("[ENTROPY] the pool is seeded, too late for this start, and no seed can be kept for the next one, which would wait as \
                             long: NOT starting again. Look at the TPM, the processor and the disk, or build with a longer ENTROPY_UNSEEDED_WAIT_MS");
        return;
    }
    azos_records::kwarn!("[ENTROPY] the pool is seeded: starting again");
    azos_console::uart::console_flush_for_reboot();
    azos_arch::Boot::reboot(&azos_arch::ARCH)
}

/// The rollback floors the TPM holds. After [`finish_entropy_boot`]: an index that an earlier loader or kernel defined is
/// believed only in a session with a key from the seeded pool, and the persisted seed may be what seeds it. Before the
/// volume is mounted: BOOTMETA and the key set are read against these floors.
pub(crate) fn install_floors() {
    #[cfg(feature = "tpm")]
    crate::boot::tpm::install_floor();
    #[cfg(feature = "key-rotation")]
    if !azos_ota::key_floor::keys_active() {
        azos_records::kwarn!("[OTA] key floor: bootmeta-only: whoever can write the volume can lower the key set's floors");
        azos_decision::record_fallback(azos_decision::Guard::KeyFloorOnVolume, azos_decision::Verdict::Refuse, [super::isa::ISA_CODE, 0, 0]);
    }
}

/// Whether this boot may read and write the persisted-seed sector: set by [`install_entropy_seed`] once the tail check passed, read by the orderly power-off refresh.
static ENTROPY_SEED_STORE_USABLE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Write a seed record to the reserved sector and flush. `Ok(true)`: written and flushed. `Ok(false)`: written, the device cannot confirm a flush. `Err`: the write or the flush failed.
fn entropy_seed_store(rec: &[u8]) -> Result<bool, ()> {
    crate::reserved_tail::write(crate::reserved_tail::Whole::EntropySeed, rec)?;
    match azos_drv_block::blkdev::flush() {
        Ok(()) => Ok(true),
        Err(azos_drv_api::block::FlushError::Unsupported) => Ok(false),
        Err(_) => Err(()),
    }
}

/// Rotate the reserved seed before the first task or stack-canary draw.
/// Seed-only boot requires the board's credit policy and a confirmed flush.
pub(crate) fn install_entropy_seed() {
    use crate::boot::entropy_pool as el;
    use crate::reserved_tail::ENTROPY_SEED;

    if azos_limits::ENTROPY_SEED_SOURCE_OFF {
        return;
    }
    let cap = azos_drv_block::blkdev::capacity_sectors();
    if cap == 0 {
        kprintln!("[ENTROPY] persisted seed: no block device — pool as before (diskless)");
        return;
    }
    let tail = crate::reserved_tail::verdict();
    if tail != el::SeedTail::Clear {
        kprintln!("[ENTROPY] persisted seed: skipped — reserved tail not usable ({:?}: no \
                   headroom past the filesystem, or no usable records partition); pool as before", tail);
        return;
    }
    let mut sector = [0u8; 512];
    if crate::reserved_tail::read(ENTROPY_SEED, &mut sector).is_err() {
        kprintln!("[ENTROPY] persisted seed: skipped — reserved sector {} unreadable; pool as before",
                  ENTROPY_SEED);
        return;
    }
    ENTROPY_SEED_STORE_USABLE.store(true, core::sync::atomic::Ordering::Release);

    let rotation = azos_crypto::entropy::apply_persisted_seed(&sector, azos_limits::ENTROPY_SEED_SOURCE_CREDIT, entropy_seed_store);
    azos_crypto::ct::secure_zero(&mut sector);
    match rotation.load {
        el::SeedLoad::Absent => kprintln!(
            "[ENTROPY] persisted seed: no valid record in reserved sector {} (absent, short or \
             corrupt) — nothing mixed", ENTROPY_SEED),
        el::SeedLoad::Credited => kprintln!(
            "[ENTROPY] persisted seed: mixed {} bytes, credited (no other source) — pool seeded",
            el::SEED_FILE_SEED_BYTES),
        el::SeedLoad::Stirred if !azos_crypto::entropy::seeded() => kprintln!(
            "[ENTROPY] persisted seed: mixed without credit — pool unseeded"),
        el::SeedLoad::Stirred => kprintln!(
            "[ENTROPY] persisted seed: mixed {} bytes, not credited (pool already seeded)",
            el::SEED_FILE_SEED_BYTES),
    }
    match rotation.stored {
        None => kprintln!(
            "[ENTROPY] persisted seed: pool unseeded — nothing honest to write; sector left as found"),
        Some(Ok(true)) => kprintln!(
            "[ENTROPY] persisted seed: rewritten and flushed ({} bytes)", el::SEED_FILE_BYTES),
        Some(Ok(false)) => kprintln!(
            "[ENTROPY] persisted seed: rewritten, flush unsupported by the device (durability unconfirmed)"),
        Some(Err(())) => azos_records::kerr!(
            "[ENTROPY] persisted seed: REWRITE FAILED — replacement not confirmed durable"),
    }
}

/// Orderly power-off or reboot: replace the seed with fresh pool output so the next boot starts from this boot. Best-effort, and only when this boot found the tail usable and the pool is seeded.
/// Never called on a crash path (that boot's seed was already replaced at boot).
/// `true`: the disk confirmed the new record.
pub(crate) fn entropy_seed_refresh_at_power_off() -> bool {
    if !ENTROPY_SEED_STORE_USABLE.load(core::sync::atomic::Ordering::Acquire) {
        return false;
    }
    match crate::boot::entropy_pool::pool_next_seed_record() {
        None => {
            kprintln!("[ENTROPY] persisted seed: pool unseeded at power-off — not refreshed");
            false
        }
        Some(mut rec) => {
            let stored = entropy_seed_store(&rec);
            match stored {
                Ok(true) => kprintln!(
                    "[ENTROPY] persisted seed: refreshed and flushed at orderly power-off"),
                Ok(false) => kprintln!(
                    "[ENTROPY] persisted seed: refreshed at orderly power-off, flush unsupported \
                     (durability unconfirmed)"),
                Err(()) => azos_records::kerr!(
                    "[ENTROPY] persisted seed: power-off refresh FAILED — the seed written at \
                     boot stays"),
            }
            for b in rec.iter_mut() { *b = 0; }
            stored == Ok(true)
        }
    }
}
