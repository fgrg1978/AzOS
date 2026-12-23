// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TPM 2.0 at boot (Kconfig `TPM`). The driver (`azos_tpm`) is pure: TIS/FIFO against a register file and a clock it is handed. This file finds the TPM, hands over the registers and the clock, and holds the one device.
//! [`random`] seeds the pool beside virtio-rng and the CPU instruction (`entropy.rs`, Kconfig `ENTROPY_TPM_SOURCE`). Measured boot (`measure.rs`) extends a PCR per stage through [`extend_stage`], in the order learned: kernel, DMA posture, configuration, topology. One `Rule::MeasuredBoot` record per extend.
//! Kconfig `OTA_FLOOR_TPM_NV`: an NV index holds the epoch floor beside BOOTMETA's (`azos_ota::floor`). Kconfig `SEC_LOG_SEAL_TPM_NV`: an extend index holds the security-log seal anchor (`boot::seclog`). Those indexes, and the key set's floors, are owner-hierarchy indexes with an empty auth value, written only under a policy session over the TPM root's board PCRs (`KEYSTORE_TPM_NV_PCRS`, `azos_tpm::root::Binding`): the floors only where the loader extended PCR 4, the security log also on a weaker binding, recorded. Kconfig `KEYSTORE_TPM_NV`: a 32-byte NV index holds the secret the `tpm_nv` backend derives from ([`install_keystore_root`]; `azos_syscall::keys`).
//! x86_64: ACPI `TPM2`. Start method 6 is the PC-client TIS window; 7 is the CRB (`azos_tpm::crb`) at the control area, locality registers 0x40 below, buffers where the control area says; 2 and 8 are the CRB with an ACPI start, driven with `START` alone (`_DSM` needs AML). Windows come from the table and the control area (`_CRS` is AML). riscv64 and aarch64: the first `tcg,tpm_tis-spi` node. `reg` is the chip select, `spi-max-frequency` the clock, bus is Kconfig `TPM_SPI_BUS`. Bytes go through `Spi` (`azos_devif`).
//! No TPM, no answer, or not a TPM 2.0: every entry point below is a no-op and the boot is unchanged. A later failure costs that stage (counted and printed), not the boot. The boot measures events only after confirming the SHA-256 bank holds its four PCRs.
//! The driver polls, bounded by the PTP timeouts. `pause_us` spins on the timebase, before the scheduler runs. A dead TPM costs its timeouts once, then is dropped. `NV_DefineSpace` can take 30 s, once per device, when the floor index is first provisioned.

use azos_decision::{Guard, Rule, Verdict};
use azos_tpm::gate;
use azos_tpm::measurement::KernelSource;
use azos_tpm::tis::{Clock, Tis};
use azos_tpm::root::Binding;
use azos_tpm::tpm::{Bound, Tpm, CHAIN_INDEX, COUNTER_INDEX, FLOOR_INDEX, KEY_FLOOR_INDEX};
use azos_tpm::Error;
use azos_ota::{floor, key_floor};
use azos_arch_api::entropy::CpuCredit;
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::*;
use super::measure;

/// Kconfig `ENTROPY_TPM_SOURCE`: what the boot does with the TPM's bytes.
pub(crate) const CREDIT: CpuCredit = if azos_limits::ENTROPY_TPM_SOURCE_OFF {
    CpuCredit::Off
} else if azos_limits::ENTROPY_TPM_SOURCE_MIX {
    CpuCredit::MixOnly
} else {
    CpuCredit::Credit
};

const KERNEL_SOURCES: [KernelSource; 3] = [KernelSource::BuildId, KernelSource::LiveText, KernelSource::ImageId];

const _: () = assert!(
    KernelSource::BuildId as u64 == azos_crypto::dice::HOW_BUILD_ID
        && KernelSource::LiveText as u64 == azos_crypto::dice::HOW_LIVE_TEXT
        && KernelSource::ImageId as u64 == azos_crypto::dice::HOW_IMAGE_ID
);

/// Boot stages, in `Rule::MeasuredBoot`'s `stage` numbering. The PCR is `TPM_PCR_BASE + stage - 1`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Stage {
    Kernel(KernelSource),
    Config,
    Topology,
    Dma,
}

impl Stage {
    fn pcr(self) -> u8 {
        azos_limits::TPM_PCR_BASE as u8 + self.number() - 1
    }

    fn number(self) -> u8 {
        match self {
            Stage::Kernel(_) => measure::KERNEL,
            Stage::Config => measure::CONFIG,
            Stage::Topology => measure::TOPOLOGY,
            Stage::Dma => azos_crypto::measure::STAGE_DMA,
        }
    }

    fn of(number: u8, how: u64) -> Option<Self> {
        match number {
            measure::KERNEL => KERNEL_SOURCES.into_iter().find(|s| *s as u64 == how).map(Stage::Kernel),
            measure::CONFIG => Some(Stage::Config),
            measure::TOPOLOGY => Some(Stage::Topology),
            azos_crypto::measure::STAGE_DMA => Some(Stage::Dma),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Stage::Kernel(_) => "kernel",
            Stage::Config => "config",
            Stage::Topology => "topology",
            Stage::Dma => "dma",
        }
    }
}

struct KClock;

impl KClock {
    fn us() -> u64 {
        (azos_time::now() as u128 * 1_000_000
            / (azos_time::TIMER_FREQ as u128).max(1)) as u64
    }
}

impl Clock for KClock {
    fn now_us(&mut self) -> u64 {
        Self::us()
    }

    fn pause_us(&mut self, us: u32) {
        let t0 = Self::us();
        while Self::us().wrapping_sub(t0) < u64::from(us) {
            core::hint::spin_loop();
        }
    }
}

/// A window [`probe`] mapped (identity: VA = PA): the TIS localities, or the CRB control area, locality registers and buffers.
#[cfg(target_arch = "x86_64")]
type Mmio = azos_drvkit::Window;

#[cfg(target_arch = "x86_64")]
fn window(pa: u64) -> Mmio {
    // SAFETY: every caller passes a region `probe` mapped just before, and the driver's offsets stay inside it (TIS locality 0, the only page the kernel's `Tis` uses; the CRB's `CTRL_BYTES`, its locality registers and the buffers' spans).
    unsafe { azos_drvkit::Window::new(pa as usize) }
}

/// x86_64's two interfaces, chosen from the TPM2 table at run time.
#[cfg(target_arch = "x86_64")]
enum Iface {
    Tis(Tis<azos_tpm::mmio::MmioTis<Mmio>, KClock>),
    Crb(azos_tpm::crb::Crb<Mmio, KClock>),
}

#[cfg(target_arch = "x86_64")]
impl azos_tpm::Transport for Iface {
    fn probe(&mut self) -> Result<azos_tpm::tis::DeviceInfo, Error> {
        match self {
            Iface::Tis(t) => t.probe(),
            Iface::Crb(c) => c.probe(),
        }
    }
    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], dur: azos_tpm::tis::Duration) -> Result<usize, Error> {
        match self {
            Iface::Tis(t) => t.transmit(cmd, rsp, dur),
            Iface::Crb(c) => c.transmit(cmd, rsp, dur),
        }
    }
    fn pause_us(&mut self, us: u32) {
        KClock.pause_us(us)
    }
}

/// The driver's SPI bus: the `Spi` interface of the TPM's chip select, called in this address space.
#[cfg(not(target_arch = "x86_64"))]
type TpmSpi = azos_devif::spi::SpiDirect<azos_drv_bus::spi::SpiPort>;

#[cfg(not(target_arch = "x86_64"))]
type Iface = Tis<azos_tpm::spi::SpiTis<TpmSpi>, KClock>;

/// The TPM, once [`init`] found and started it. A sleeping lock: a command is milliseconds, and the floor's raise runs from the watchdog task, so nothing that must not wait takes it.
static TPM: Mutex<Option<Tpm<Iface>>> = Mutex::new(None);

/// Cleared when the boot cannot confirm SHA-256 covers its PCRs.
static MEASURE: AtomicBool = AtomicBool::new(true);
#[cfg(feature = "boot-slots")]
static KERNEL_EVENT: Mutex<Option<([u8; 32], KernelSource)>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Tpm<Iface>) -> T) -> Option<T> {
    TPM.lock().as_mut().map(f)
}

/// x86_64: the TIS window or the CRB the `TPM2` table names, mapped. `None` when there is no table, it names another interface, the control area names unusable buffers, or a window cannot be mapped.
#[cfg(target_arch = "x86_64")]
fn probe(_dtb_ptr: usize) -> Option<(Iface, &'static str)> {
    use azos_tpm::acpi::{Interface, Tpm2Table};
    let p = azos_arch::firmware::platform::platform();
    let &(_, pa, len) = p.acpi.tables().iter().find(|t| &t.0 == b"TPM2")?;
    // ACPI memory is not in the direct map (the PMM keeps the firmware's reserved ranges out). The table is read through an identity alias.
    if !super::map_mmio_region(pa as usize, len as usize) {
        return None;
    }
    // SAFETY: `pa..pa + len` is the table the ACPI walk found and verified, mapped just above.
    let bytes = unsafe { core::slice::from_raw_parts(pa as usize as *const u8, len as usize) };
    let table = match Tpm2Table::parse(bytes) {
        Ok(t) => t,
        Err(e) => {
            azos_records::kwarn!("[TPM] the ACPI TPM2 table is unusable ({:?}): TPM not used", e);
            return None;
        }
    };
    match table.interface() {
        Interface::Tis { base } => {
            if !super::map_mmio_region(base as usize, 0x1000) {
                return None;
            }
            Some((Iface::Tis(Tis::new(azos_tpm::mmio::MmioTis::new(window(base)), KClock, 0)), "acpi TPM2, TIS"))
        }
        Interface::Crb { control_area, start } => {
            use azos_tpm::crb::{self, StartMethod, CTRL_BYTES};
            // Locality registers (0x40 below, method 7) through the control area, one window. On the PTP layout it holds the buffers too.
            let lo = crb::head_for(control_area, start).unwrap_or(control_area) & !0xFFF;
            let hi = (control_area + CTRL_BYTES + 0xFFF) & !0xFFF;
            if !super::map_mmio_region(lo as usize, (hi - lo) as usize) {
                return None;
            }
            let buf = match crb::read_buffers(&window(control_area)) {
                Ok(b) => b,
                Err(e) => {
                    azos_records::kwarn!("[TPM] ACPI TPM2 CRB at {:#x}: its control area names no usable buffers \
                                          ({:?}): TPM not used", control_area, e);
                    return None;
                }
            };
            for (pa, n) in [(buf.cmd, buf.cmd_span()), (buf.rsp, buf.rsp_span())] {
                if !super::map_mmio_region(pa as usize, n as usize) {
                    return None;
                }
            }
            let via = match start {
                StartMethod::Crb => "acpi TPM2, CRB",
                StartMethod::Acpi => "acpi TPM2, CRB with ACPI start (_DSM not run)",
            };
            let win = crb::Windows {
                ctrl: window(control_area),
                head: crb::head_for(control_area, start).map(window),
                cmd: window(buf.cmd),
                rsp: window(buf.rsp),
            };
            Some((Iface::Crb(crb::Crb::new(win, KClock, start, buf)), via))
        }
        Interface::Unsupported(m) => {
            kprintln!("[TPM] ACPI TPM2 start method {}: not driven, TPM not used", m);
            None
        }
    }
}

/// riscv64, aarch64: the device tree's `tcg,tpm_tis-spi` node, on `TPM_SPI_BUS`, if a device answers that chip select.
#[cfg(not(target_arch = "x86_64"))]
fn probe(dtb_ptr: usize) -> Option<(Iface, &'static str)> {
    use azos_devif::Spi as _;
    if dtb_ptr == 0 {
        return None;
    }
    let blob = azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8;
    // SAFETY: the pointer is the one the firmware handed the kernel; `dtb_spi_slave` bounds every read by the blob's own header.
    let node = unsafe { azos_dtb::dtb_spi_slave(blob, b"tcg,tpm_tis-spi") }?;
    let (bus, cs) = (azos_limits::TPM_SPI_BUS as u8, node.cs as u8);
    let cs_exists = || node.cs <= u32::from(u8::MAX) && azos_drv_bus::spi::spi_detect(bus, cs);
    match azos_tpm::spi::may_probe(azos_drv_bus::spi::SPI_CONTROLLER_DRIVEN, cs_exists) {
        Ok(()) => {}
        Err(azos_tpm::spi::NotProbed::NoController) => {
            kprintln!("[TPM] device tree node on spi.{}.{}: this board's SPI controller has no driver: TPM not used",
                      bus, node.cs);
            return None;
        }
        Err(azos_tpm::spi::NotProbed::NoChipSelect) => {
            kprintln!("[TPM] device tree node (cs {}) but nothing answers spi.{}.{}: TPM not used",
                      node.cs, bus, cs);
            return None;
        }
    }
    let mut port = azos_drv_bus::spi::SpiPort::new(bus, cs);
    // The TPM's SPI is mode 0. A controller that cannot take the part's clock keeps its own: slower, same bytes.
    if !port.set_mode(0).is_ok() {
        azos_records::kwarn!("[TPM] spi.{}.{}: the controller refused mode 0: TPM not used", bus, cs);
        return None;
    }
    if node.max_hz != 0 {
        let hz = node.max_hz.clamp(azos_devif::spi::SPEED_MIN_HZ, azos_devif::spi::SPEED_MAX_HZ);
        if azos_drv_bus::spi::clock_refusal_is_final(port.set_speed(hz).code) {
            azos_records::kwarn!("[TPM] spi.{}.{}: {} Hz is below the SPI clock floor: TPM not used", bus, cs, hz);
            return None;
        }
    }
    let regs = azos_tpm::spi::SpiTis::new(azos_devif::spi::SpiDirect(port));
    Some((Tis::new(regs, KClock, 0), "device tree tcg,tpm_tis-spi"))
}

/// A code for the decision record's `how`: the TPM response code, or above 32 bits a name for the driver's own error.
fn error_code(e: Error) -> u64 {
    match e {
        Error::Tpm(rc) => u64::from(rc),
        Error::Bus => 1 << 32,
        Error::NoDevice => 2 << 32,
        Error::NotTpm2 => 3 << 32,
        Error::Timeout(_) => 4 << 32,
        Error::BadLocality | Error::BadCommand | Error::BadArgument => 5 << 32,
        Error::ExpectMismatch | Error::BadResponseSize | Error::Truncated
        | Error::TrailingData | Error::Malformed => 6 << 32,
        Error::NvMismatch => 7 << 32,
        Error::Fatal => 8 << 32,
        Error::NoEntropy => 9 << 32,
        Error::Integrity => 10 << 32,
        Error::BadApproval => 11 << 32,
    }
}

/// Is the timebase running? Timeouts are read off it, so a clock that stands still would make every wait endless.
fn clock_runs() -> bool {
    let t0 = azos_time::now();
    for _ in 0..1_000_000 {
        if azos_time::now() != t0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Find the TPM, start it. `false`, boot unchanged, when there is no TPM or it does not work. Call once, at the entropy step: after the device windows are mapped, before anything draws from the pool.
pub(crate) fn init(dtb_ptr: usize) -> bool {
    let Some((iface, via)) = probe(dtb_ptr) else { return false };
    if !clock_runs() {
        azos_records::kwarn!("[TPM] the timebase does not advance: TPM not used");
        return false;
    }
    let mut tpm = Tpm::new(iface);
    let pin = azos_limits::KEYSTORE_TPM_EK_NAME;
    if !pin.is_empty() {
        let Some(digest) = hex_bytes::<32>(pin) else {
            azos_records::kerr!("[TPM] KEYSTORE_TPM_EK_NAME is not 64 hex digits: TPM not used");
            return false;
        };
        let mut name = [0; 34];
        name[..2].copy_from_slice(&azos_tpm::wire::ALG_SHA256.to_be_bytes());
        name[2..].copy_from_slice(&digest);
        tpm.pin_salt_ek(name);
        kprintln!("[TPM] sessions are salted to the pinned endorsement key");
    }
    let info = match tpm.probe() {
        Ok(i) => i,
        Err(e) => {
            kprintln!("[TPM] {}: no TPM 2.0 answers ({:?})", via, e);
            return false;
        }
    };
    if let Err(e) = tpm.startup(azos_tpm::tpm::StartupType::Clear) {
        azos_records::kerr!("[TPM] {}: Startup failed ({:?}): TPM not used", via, e);
        return false;
    }
    if let Err(e) = tpm.limits() {
        azos_records::kerr!("[TPM] {}: cannot read TPM limits ({:?}): TPM not used", via, e);
        return false;
    }
    kprintln!("[TPM] TPM 2.0 vendor {:#06x} device {:#06x} rev {} via {}", info.vid, info.did, info.rid, via);
    check_banks(&mut tpm);
    *TPM.lock() = Some(tpm);
    true
}

/// The rollback floors and the security log's anchor and counter, after the entropy step has mixed every boot source: their session salt and keys come from the pool, so earlier they would be read by password.
pub(crate) fn install_nv() {
    install_floor();
    install_seclog();
}

/// Orderly power-off or reboot (`azos_syscall::handlers::orderly_storage_down`, devices hook): `TPM2_Shutdown(STATE)`, so the next `Startup(CLEAR)` does not count an unorderly shutdown toward dictionary-attack lockout. The TPM leaves [`TPM`] first. Bounded by the command timeouts; power-off continues either way.
pub(crate) fn shutdown() {
    let Some(mut tpm) = TPM.lock().take() else { return };
    match tpm.shutdown(azos_tpm::tpm::StartupType::State) {
        Ok(()) => kprintln!("[ORDERLY] tpm: TPM2_Shutdown(STATE) ok"),
        Err(e) => azos_records::kwarn!("[ORDERLY] tpm: TPM2_Shutdown(STATE) failed ({:?}): the next Startup \
                   counts an unorderly shutdown", e),
    }
}

/// The boot's PCRs, `TPM_PCR_BASE` and the three after it.
fn boot_pcrs() -> core::ops::Range<u8> {
    azos_limits::TPM_PCR_BASE as u8..Stage::Dma.pcr() + 1
}

/// The banks, for the boot line: ` sha1 sha256`.
struct Banks<'a>(&'a [azos_tpm::tpm::PcrBank]);

impl core::fmt::Display for Banks<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, " {}", azos_tpm::wire::alg_name(b.alg)))
    }
}

/// The release policy uses SHA-256 even when other banks also measure the stages.
fn check_banks(tpm: &mut Tpm<Iface>) {
    use azos_tpm::wire::ALG_SHA256;
    let pcrs = boot_pcrs();
    let banks = match tpm.pcr_banks() {
        Ok(b) => b,
        Err(e) => {
            MEASURE.store(false, Ordering::Relaxed);
            azos_records::kwarn!("[TPM] GetCapability(PCRS) failed ({:?}): the boot is not measured", e);
            return;
        }
    };
    kprintln!("[TPM] PCR banks:{}", Banks(banks.banks()));
    if !banks.holds(ALG_SHA256, pcrs.clone()) {
        MEASURE.store(false, Ordering::Relaxed);
        azos_records::kwarn!("[TPM] the SHA-256 bank does not hold PCR{}..PCR{} (the firmware's allocation): \
                              the boot is not measured", pcrs.start, pcrs.end - 1);
    }
}

/// Fill `out` with TPM random bytes (the pool's seed source). `false` when there is no TPM or it failed.
pub(crate) fn random(out: &mut [u8]) -> bool {
    match with(|t| t.get_random(out)) {
        Some(Ok(())) => true,
        Some(Err(e)) => {
            azos_records::kerr!("[TPM] GetRandom failed ({:?}): no bytes from the TPM", e);
            false
        }
        None => false,
    }
}

/// Extend the stage in every allocated bank and record its SHA-256 measurement.
fn extend(stage: Stage, event: [u8; 32], how: u64) {
    if !MEASURE.load(Ordering::Relaxed) {
        return;
    }
    let pcr = stage.pcr();
    let Some(r) = with(|t| sealed(t, "measure", |s| match stage {
        Stage::Kernel(source) => source.extend(s, pcr, &event),
        Stage::Config | Stage::Topology | Stage::Dma => s.pcr_event(pcr, &event),
    })) else { return };
    match r {
        Ok(digest) => {
            #[cfg(feature = "boot-slots")]
            if let Stage::Kernel(source) = stage { *KERNEL_EVENT.lock() = Some((event, source)); }
            let d8 = be64(&digest[..8]);
            azos_decision::record(Rule::MeasuredBoot, Verdict::Admit, u32::from(pcr), [u64::from(stage.number()), d8, how]);
            kprintln!("[TPM] PCR{} <- {} {}", pcr, stage.name(), Hex(&digest));
            match with(|t| t.pcr_read(pcr)) {
                Some(Ok(value)) => kprintln!("[TPM] PCR{} read-back {}", pcr, Hex(&value)),
                Some(Err(e)) => azos_records::kwarn!("[TPM] PCR{} read-back failed ({:?})", pcr, e),
                None => {}
            }
        }
        Err(e) => {
            azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, u32::from(pcr),
                                  [u64::from(stage.number()), be64(&event[..8]), error_code(e)]);
            azos_records::kerr!("[TPM] PCR{} extend ({}) FAILED ({:?}): the stage is not measured",
                                pcr, stage.name(), e);
        }
    }
}

fn hex_bytes<const N: usize>(hex: &str) -> Option<[u8; N]> {
    if hex.len() != 2 * N || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

struct Hex<'a>(&'a [u8; 32]);

impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.chunks_exact(8).try_for_each(|c| write!(f, "{:016x}", be64(c)))
    }
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// The PCR side of `measure.rs`'s stages. `how` of the kernel stage names its source.
pub(crate) fn extend_stage(number: u8, digest: [u8; 32], how: u64) {
    match Stage::of(number, how) {
        Some(stage) => extend(stage, digest, how),
        None => azos_records::kerr!("[TPM] stage {} (how {}) has no PCR: not measured", number, how),
    }
}

/// The approval of a slot sits beside its image: `KERN_<slot>.BIN` with the extension `.TPL`.
#[cfg(feature = "boot-slots")]
const fn tpl_path<const N: usize>(bin: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(bin);
    let (_, ext) = out.split_at_mut(N - 4);
    assert!(matches!(&*ext, b".BIN"));
    ext.copy_from_slice(b".TPL");
    out
}
#[cfg(feature = "boot-slots")]
const TPL_PATH_A: [u8; azos_ota::OTA_SLOT_A_PATH.len()] = tpl_path(azos_ota::OTA_SLOT_A_PATH);
#[cfg(feature = "boot-slots")]
const TPL_PATH_B: [u8; azos_ota::OTA_SLOT_B_PATH.len()] = tpl_path(azos_ota::OTA_SLOT_B_PATH);
#[cfg(feature = "boot-slots")]
const TPL_PATH_R: [u8; azos_ota::OTA_SLOT_R_PATH.len()] = tpl_path(azos_ota::OTA_SLOT_R_PATH);

fn release(t: &mut Tpm<Iface>) -> Result<Option<azos_tpm::root::Release>, Error> {
    if !azos_limits::KEYSTORE_TPM_NV_AUTHORIZE {
        return Ok(None);
    }
    #[cfg(feature = "boot-slots")]
    {
        use azos_ota::{running_slot, SLOT_A, SLOT_B, SLOT_R};
        use super::topology::{read_whole, FileRead};
        use azos_tpm::approval::{Approval, BYTES};
        let path: &[u8] = match running_slot() {
            Some(SLOT_A) => &TPL_PATH_A,
            Some(SLOT_B) => &TPL_PATH_B,
            Some(SLOT_R) => &TPL_PATH_R,
            _ => return Err(Error::BadApproval),
        };
        let mut bytes = [0; BYTES + 1];
        if read_whole(path, &mut bytes) != FileRead::Read(BYTES) {
            return Err(Error::BadApproval);
        }
        let ap = Approval::parse(&bytes[..BYTES])?;
        let hex = azos_limits::KEYSTORE_TPM_POLICY_KEY;
        let (id, source) = (*KERNEL_EVENT.lock()).ok_or(Error::BadApproval)?;
        if id != ap.image_id {
            return Err(Error::BadApproval);
        }
        let key = hex_bytes::<64>(hex).ok_or(Error::BadApproval)?;
        azos_tpm::root::Release::verify(t, &key, Stage::Kernel(source).pcr(), &ap, source).map(Some)
    }
    #[cfg(not(feature = "boot-slots"))]
    { let _ = t; Err(Error::BadApproval) }
}

/// The board PCRs the TPM root, the floors and the security log's indexes are bound to (Kconfig `KEYSTORE_TPM_NV_PCRS`).
fn bound_mask() -> u32 {
    azos_limits::KEYSTORE_TPM_NV_PCRS as u32
}

fn read_binding(t: &mut Tpm<Iface>) -> Result<Binding, Error> {
    let own = boot_pcrs().fold(0, |bits, p| bits | 1 << p);
    Binding::read(t, bound_mask(), own)
}

fn vacuous_why(binding: &Binding, g: gate::Gate) -> &'static str {
    match g {
        gate::Gate::Unchained => "no declared measured boot chain (KEYSTORE_TPM_CHAIN)",
        _ if binding.measured => "no external measurement by the loader (PCR 4)",
        _ => "no external measurement",
    }
}

pub(crate) fn install_keystore_root() -> bool {
    use azos_crypto::{ct::secure_zero, keystore::Backend, rng};
    use azos_records::{kerr, kwarn};
    use azos_tpm::tpm::SECRET_INDEX;
    if !azos_limits::KEYSTORE_TPM_NV {
        return false;
    }
    let mask = bound_mask();
    let mut secret = [0; 32];
    let r = with(|t| {
        let binding = read_binding(t)?;
        let g = gate::root_gate(&binding, azos_limits::KEYSTORE_TPM_NV_VACUOUS_REFUSE,
            azos_limits::KEYSTORE_TPM_CHAIN);
        if g != gate::Gate::Admit {
            let advisory = g == gate::Gate::Advisory;
            let guard = if advisory { Guard::RootVacuous } else { Guard::RootVacuousRefused };
            let receipt = azos_decision::record_fallback(guard, Verdict::Refuse,
                [super::isa::ISA_CODE, u64::from(SECRET_INDEX), u64::from(mask)]);
            kwarn!("[KEYS] TPM root PCR mask {:#08x} has {} (refuse={}), receipt {}", mask, vacuous_why(&binding, g), !advisory, receipt);
            if !advisory { return Err(Error::BadApproval); }
        }
        let release = release(t)?;
        binding.load(t, release.as_ref(), &mut rng::fill, &mut secret)
    });
    let installed = match r {
        Some(Ok(())) => {
            let ok = azos_syscall::keys::install_root(Backend::TpmNv, &secret);
            if ok {
                kprintln!("[KEYS] TPM NV index {:#010x}: the tpm_nv backend has its root (index locked \
                           until the next TPM reset)", SECRET_INDEX);
            }
            ok
        }
        Some(Err(Error::NoEntropy)) => {
            kwarn!("[KEYS] TPM NV index {:#010x} needs seeded entropy for its HMAC session: \
                                  the tpm_nv backend has no root", SECRET_INDEX);
            false
        }
        Some(Err(Error::NvMismatch)) => {
            kerr!("[KEYS] TPM NV index {:#010x} exists and is not ours (attributes, size or policy \
                                 differ): the tpm_nv backend has no root", SECRET_INDEX);
            false
        }
        Some(Err(Error::Tpm(azos_tpm::wire::RC_NV_LOCKED))) => {
            kerr!("[KEYS] TPM NV index {:#010x} is locked: the TPM was not reset since a boot \
                                 read it (a warm restart that kept the TPM's session); the tpm_nv backend \
                                 has no root until a reset", SECRET_INDEX);
            false
        }
        Some(Err(e)) => {
            kerr!("[KEYS] TPM NV root unavailable ({:?})", e);
            false
        }
        None => false,
    };
    secure_zero(&mut secret);
    installed
}

/// Record the first use of password authorization before issuing the command.
fn sealed<R>(t: &mut Tpm<Iface>, what: &str, op: impl FnOnce(&mut azos_tpm::salted::Sealed<Iface>) -> Result<R, Error>)
    -> Result<R, Error> {
    static RECORDED: AtomicBool = AtomicBool::new(false);
    t.with_nv(&mut azos_crypto::rng::fill, |s| {
        if !s.is_salted() && !RECORDED.swap(true, Ordering::Relaxed) {
            let receipt = azos_decision::record_fallback(Guard::NvPassword, Verdict::Refuse,
                [super::isa::ISA_CODE, 0, 0]);
            azos_records::kwarn!("[TPM] {}: pool unseeded, commands use password authorization until seeding, receipt {}", what, receipt);
        }
        op(s)
    }).map(|(value, _)| value)
}

fn floor_raise(index: u32, to: u32) -> Option<u32> {
    match with(|t| sealed(t, "floor", |s| s.floor_raise(index, bound_mask(), to)))? {
        Ok(now) => Some(now),
        Err(e) => {
            azos_records::kerr!("[TPM] floor index {:#010x}: raising to {} FAILED ({:?}): the volume's floor holds alone",
                index, to, e);
            None
        }
    }
}

static FLOOR: floor::Backend = floor::Backend { raise: |to| floor_raise(FLOOR_INDEX, to) };

static KEY_FLOORS: key_floor::KeyBackend = key_floor::KeyBackend {
    raise: |i, to| floor_raise(KEY_FLOOR_INDEX[i], to),
    max: azos_tpm::tpm::FLOOR_MAX,
};

/// The key set's floors beside BOOTMETA's, read before the key set replays; any failure leaves BOOTMETA's alone.
fn install_key_floors(binding: &Binding) {
    let r = with(|t| {
        for index in KEY_FLOOR_INDEX {
            binding.provision(t, index, Bound::Floor)?;
        }
        sealed(t, "key set floors", |s| {
            let mut now = [0; 3];
            let mut undeletable = true;
            for (n, index) in now.iter_mut().zip(KEY_FLOOR_INDEX) {
                let (level, kind) = s.floor_read_adopted(index, binding)?;
                *n = level;
                undeletable &= kind == azos_tpm::tpm::Adopted::Undeletable;
            }
            Ok((now, undeletable))
        })
    });
    match r {
        Some(Ok((now, undeletable))) => {
            key_floor::install_keys(&KEY_FLOORS, now);
            kprintln!("[TPM] key set floors: NV indexes {:#010x}.. hold epoch {}, module epoch {}, sequence {}{}",
                KEY_FLOOR_INDEX[0], now[0], now[1], now[2],
                if undeletable { " (undeletable)" } else { ", ADVISORY: owner-hierarchy indexes" });
        }
        Some(Err(e)) => azos_records::kerr!(
            "[TPM] key set floors: the NV indexes cannot be provisioned or read ({:?}): BOOTMETA's floors hold alone", e),
        None => {}
    }
}

/// Define the floor's NV index (once), read it, and install it as the OTA floor's second home. The indexes are bound to the board PCRs; with no loader measurement in them nothing defines an index, and BOOTMETA's floor holds alone, as it does after any failure.
fn install_floor() {
    use azos_records::{kerr, kwarn};
    if !azos_limits::OTA_FLOOR_TPM_NV {
        return;
    }
    let binding = match with(read_binding) {
        Some(Ok(b)) => b,
        Some(Err(e)) => {
            kerr!("[TPM] OTA rollback floor: the PCR binding cannot be read ({:?}): not used, the volume's floor holds alone", e);
            return;
        }
        None => return,
    };
    let g = gate::floor_gate(&binding, azos_limits::KEYSTORE_TPM_CHAIN);
    if g != gate::Gate::Admit {
        let receipt = azos_decision::record_fallback(Guard::FloorUnmeasured, Verdict::Refuse,
            [super::isa::ISA_CODE, u64::from(FLOOR_INDEX), u64::from(bound_mask())]);
        kwarn!("[TPM] OTA rollback floor: PCR mask {:#08x} has {}: no NV index is defined, the volume's floor holds alone, \
                receipt {}", bound_mask(), vacuous_why(&binding, g), receipt);
        return;
    }
    if cfg!(feature = "key-rotation") {
        install_key_floors(&binding);
    }
    let r = with(|t| {
        binding.provision(t, FLOOR_INDEX, Bound::Floor)?;
        sealed(t, "floor", |s| s.floor_read_adopted(FLOOR_INDEX, &binding))
    });
    match r {
        Some(Ok((now, kind))) => {
            floor::install(&FLOOR, now);
            if kind == azos_tpm::tpm::Adopted::Undeletable {
                kprintln!("[TPM] OTA rollback floor: NV index {:#010x} (undeletable), holds epoch {}", FLOOR_INDEX, now);
            } else {
                kwarn!(
                    "[TPM] OTA rollback floor: NV index {:#010x} holds epoch {}, ADVISORY: an owner-hierarchy index, \
                     which whoever can send TPM owner commands can undefine and define again at zero",
                    FLOOR_INDEX, now
                );
                azos_decision::record_fallback(Guard::FloorAdvisory, Verdict::Refuse, [super::isa::ISA_CODE, 0, 0]);
            }
        }
        Some(Err(Error::NvMismatch)) => kerr!(
            "[TPM] OTA rollback floor: NV index {:#010x} exists and is not ours (attributes, size or \
             policy differ: a password index of an earlier build, or other PCRs): not used, the volume's floor holds alone",
            FLOOR_INDEX),
        Some(Err(e)) => kerr!(
            "[TPM] OTA rollback floor: the NV index cannot be provisioned or read ({:?}): not used, \
             the volume's floor holds alone", e),
        None => {}
    }
}

fn chain_increment() -> Option<u64> {
    match with(|t| sealed(t, "security log", |s| s.counter_increment(COUNTER_INDEX, bound_mask())))? {
        Ok(v) => Some(v),
        Err(e) => {
            azos_records::kerr!("[TPM] security log: NV_Increment FAILED ({:?})", e);
            None
        }
    }
}

fn chain_extend(data: &[u8; 32]) -> bool {
    match with(|t| sealed(t, "security log", |s| s.chain_extend(CHAIN_INDEX, bound_mask(), data))) {
        Some(Ok(())) => true,
        Some(Err(e)) => {
            azos_records::kerr!("[TPM] security log: NV_Extend FAILED ({:?})", e);
            false
        }
        None => false,
    }
}

fn chain_value() -> Option<[u8; 32]> {
    with(|t| sealed(t, "security log", |s| s.chain_read(CHAIN_INDEX)))?.ok()
}

static CHAIN: super::seclog::Hw =
    super::seclog::Hw { increment: chain_increment, extend: chain_extend, read: chain_value };

/// Define the anchor's extend index and the counter (once), read both, and install them as the security log's seal. Both are bound to the board PCRs: with none measured by anything external the binding is advisory (recorded), and refused where Kconfig `KEYSTORE_TPM_NV_VACUOUS_REFUSE` holds. Any failure leaves the log forward-only, and its anchor record says why.
fn install_seclog() {
    use azos_seclog::Reason;
    if !azos_limits::SEC_LOG_SEAL_TPM_NV || !azos_records::SECURITY {
        return;
    }
    let mut rebound = false;
    let r = with(|t| {
        let binding = read_binding(t)?;
        let g = gate::root_gate(&binding, azos_limits::KEYSTORE_TPM_NV_VACUOUS_REFUSE, azos_limits::KEYSTORE_TPM_CHAIN);
        if g != gate::Gate::Admit {
            let advisory = g == gate::Gate::Advisory;
            let guard = if advisory { Guard::SeclogAdvisory } else { Guard::SeclogRefused };
            let receipt = azos_decision::record_fallback(guard, Verdict::Refuse,
                [super::isa::ISA_CODE, u64::from(CHAIN_INDEX), u64::from(bound_mask())]);
            azos_records::kwarn!("[TPM] security log: PCR mask {:#08x} has {} (refuse={}), receipt {}",
                bound_mask(), vacuous_why(&binding, g), !advisory, receipt);
            if !advisory {
                return Err(Error::BadApproval);
            }
        }
        let provisioned = binding.provision(t, CHAIN_INDEX, Bound::Chain)
            .and_then(|_| binding.provision(t, COUNTER_INDEX, Bound::Counter));
        if provisioned == Err(Error::NvMismatch) {
            rebound = binding.rebound(t, CHAIN_INDEX, Bound::Chain) || binding.rebound(t, COUNTER_INDEX, Bound::Counter);
        }
        provisioned?;
        sealed(t, "security log", |s| {
            let (anchor, a) = s.chain_read_adopted(CHAIN_INDEX, &binding)?;
            let (counter, c) = s.counter_read_adopted(COUNTER_INDEX, &binding)?;
            Ok((a, c, anchor, counter))
        })
    });
    match r {
        Some(Ok((a, c, anchor, counter))) => {
            // Undeletable only if neither index can be reset.
            let undeletable = a == azos_tpm::tpm::Adopted::Undeletable && c == azos_tpm::tpm::Adopted::Undeletable;
            super::seclog::install_hw(&CHAIN, anchor, counter, undeletable);
            kprintln!(
                "[TPM] security log: anchor in NV index {:#010x}{}, counter in {:#010x} at {}",
                CHAIN_INDEX,
                if undeletable {
                    " (undeletable)"
                } else {
                    " (owner hierarchy: whoever can send TPM owner commands can reset it; the counter shows a removed seal, not a rewrite)"
                },
                COUNTER_INDEX,
                counter
            );
        }
        Some(Err(e)) => {
            let reason = match gate::seclog_why(&e, rebound) {
                gate::Why::Unmeasured => Reason::Unmeasured,
                gate::Why::BindingChanged => Reason::BindingChanged,
                gate::Why::IndexUnusable => Reason::IndexUnusable,
                gate::Why::ReadFailed => Reason::ReadFailed,
            };
            super::seclog::forward_because(reason);
            azos_records::kerr!(
                "[TPM] security log: NV indexes {:#010x}/{:#010x} cannot be provisioned or read ({:?}, {}): the seals are forward-only",
                CHAIN_INDEX, COUNTER_INDEX, e, reason.name())
        }
        None => {}
    }
}
