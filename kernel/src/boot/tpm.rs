// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The TPM 2.0 at boot (Kconfig `TPM`). The driver (`azos_tpm`) is pure: TIS/FIFO against a register file and a clock it is handed. This file finds the TPM, hands over the registers and the clock, and holds the one device.
//! [`random`] seeds the pool beside virtio-rng and the CPU instruction (`entropy.rs`, Kconfig `ENTROPY_TPM_SOURCE`). Measured boot (`measure.rs`) extends a PCR per stage through [`extend_stage`], in the order learned: kernel, DMA posture, configuration, topology. One `Rule::MeasuredBoot` record per extend.
//! Kconfig `OTA_FLOOR_TPM_NV`: an NV index holds the epoch floor beside BOOTMETA's (`azos_ota::floor`). Kconfig `SEC_LOG_SEAL_TPM_NV`: an extend index holds the security-log seal anchor (`boot::seclog`). Those indexes, and the key set's floors, are owner-hierarchy indexes with an empty auth value, written only under a policy session over the TPM root's board PCRs (`KEYSTORE_TPM_NV_PCRS`, `azos_tpm::root::Binding`): the floors only where the loader extended PCR 4, the security log also on a weaker binding, recorded. Kconfig `KEYSTORE_TPM_NV`: a 32-byte NV index holds the secret the `tpm_nv` backend derives from ([`install_keystore_root`]; `azos_syscall::keys`).
//! Kconfig `STOP_STATE_TPM`: an extend index vouches for the stop state on the medium ([`stop_anchor`]).
//! x86_64: ACPI `TPM2`. Start method 6 is the PC-client TIS window; 7 is the CRB (`azos_tpm::crb`) at the control area, locality registers 0x40 below, buffers where the control area says; 2 and 8 are the CRB with an ACPI start, driven with `START` alone (`_DSM` needs AML). Windows come from the table and the control area (`_CRS` is AML). riscv64 and aarch64: the device tree ([`probe`]); a tree made from ACPI tables only says that they name a TPM, which is not driven. For the SPI node, `reg` is the chip select, `spi-max-frequency` the clock, bus is Kconfig `TPM_SPI_BUS`. Bytes go through `Spi` (`azos_devif`).
//! No TPM, no answer, or not a TPM 2.0: every entry point below is a no-op and the boot goes on as Kconfig `TPM_ABSENT` says ([`missing`]). A later failure costs that stage (counted and printed), not the boot. The boot measures events only after confirming the SHA-256 bank holds its four PCRs.
//! The driver polls, bounded by the PTP timeouts. `pause_us` spins on the timebase, before the scheduler runs. A dead TPM costs its timeouts once, then is dropped. `NV_DefineSpace` can take 30 s, once per device, when the floor index is first provisioned.

use azos_decision::{Guard, Rule, Verdict};
use azos_tpm::gate;
use azos_tpm::measurement::KernelSource;
use azos_tpm::tis::{Clock, Tis};
use azos_tpm::root::Binding;
use azos_tpm::tpm::{Bound, Tpm, CHAIN_INDEX, COUNTER_INDEX, FLOOR_ANCHOR_INDEX, FLOOR_INDEX, KEY_FLOOR_INDEX, SSH_KEY_COUNTER_INDEX, STOP_ANCHOR_INDEX};
use azos_tpm::Error;
use azos_ota::floor::{self, OnLoss};
use azos_ota::{floor_anchor, key_floor};
use azos_arch_api::entropy::CpuCredit;
use azos_sync::kmutex::Mutex;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::*;
use super::measure;

/// Kconfig `ENTROPY_TPM_SOURCE`: what the boot does with the TPM's bytes, before [`credit`] looks at the TPM found.
pub(crate) const CREDIT: CpuCredit = if azos_limits::ENTROPY_TPM_SOURCE_OFF {
    CpuCredit::Off
} else if azos_limits::ENTROPY_TPM_SOURCE_MIX {
    CpuCredit::MixOnly
} else {
    CpuCredit::Credit
};

/// [`CREDIT`] as the TPM [`init`] found earns it: credit only from an on-die TPM, or from one on a board bus the board declares trusted (Kconfig `TPM_BUS_TRUSTED`). `Off` with no TPM.
pub(crate) fn credit() -> CpuCredit {
    use azos_tpm::Transport as _;
    let Some(bus) = with(|t| t.transport().bus()) else { return CpuCredit::Off };
    let trusted = azos_limits::TPM_BUS_TRUSTED || canary!("tpm-credit-any-bus");
    match CREDIT {
        CpuCredit::Credit if !bus.credits(trusted) => CpuCredit::MixOnly,
        c => c,
    }
}

/// Kconfig `TPM_ABSENT`.
const ON_NO_TPM: OnLoss = if azos_limits::TPM_ABSENT_REFUSE {
    OnLoss::RefuseUpdates
} else if azos_limits::TPM_ABSENT_RECORD {
    OnLoss::Record
} else {
    OnLoss::GoOn
};

/// Kconfig `OTA_FLOOR_UNREADABLE`.
const ON_NO_FLOOR: OnLoss = if azos_limits::OTA_FLOOR_UNREADABLE_HALT {
    OnLoss::Halt
} else if azos_limits::OTA_FLOOR_UNREADABLE_REFUSE {
    OnLoss::AskPerson
} else {
    OnLoss::Record
};

/// What this boot lacks of a floor this image keeps in the TPM: the most that was seen.
static FLOOR_LOST: AtomicU8 = AtomicU8::new(0);
/// The pool had no seed for the session that reads it. The TPM still holds it.
const NO_SEED: u8 = 1;
const LOST: u8 = 2;

pub(super) fn floor_lost() -> bool {
    FLOOR_LOST.load(Ordering::Acquire) != 0
}

/// The floor is not lost: this boot had no random numbers to read it with.
pub(super) fn floor_waits_for_seed() -> bool {
    FLOOR_LOST.load(Ordering::Acquire) == NO_SEED
}

/// Every index that holds a floor of this build. A set of them is a mask of their places here.
const FLOOR_INDEXES: [u32; 5] = [FLOOR_INDEX, KEY_FLOOR_INDEX[0], KEY_FLOOR_INDEX[1], KEY_FLOOR_INDEX[2], FLOOR_ANCHOR_INDEX];
/// The TPM has no such index. On a new volume nobody made it yet; on another it is lost ([`settle_floors`]).
static ABSENT: AtomicU8 = AtomicU8::new(0);
/// A part of the floor was undefined, and the rest contradicts what is left.
static BROKEN: AtomicU8 = AtomicU8::new(0);
/// An index did not answer, or is not ours: no repair here brings its floor back.
static UNREAD: AtomicBool = AtomicBool::new(false);

fn place_of(index: u32) -> u8 {
    FLOOR_INDEXES.iter().position(|&i| i == index).map_or(0, |place| 1 << place)
}

fn members(set: u8) -> impl Iterator<Item = u32> {
    FLOOR_INDEXES.into_iter().filter(move |&index| set & place_of(index) != 0)
}

/// `read`, and again after a pause where the TPM or its bus may do better.
fn tried_again<R>(read: impl FnMut() -> Option<Result<R, Error>>) -> Option<Result<R, Error>> {
    const PAUSE_US: u32 = 100_000;
    gate::tried_again(read, || KClock.pause_us(PAUSE_US))
}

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
type Mmio = azos_drvkit::Window;

fn window(pa: u64) -> Mmio {
    // SAFETY: every caller passes a region `probe` mapped just before, and the driver's offsets stay inside it (TIS locality 0, the only page the kernel's `Tis` uses; the CRB's `CTRL_BYTES`, its locality registers and the buffers' spans).
    unsafe { azos_drvkit::Window::new(pa as usize) }
}

#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("boot::tpm: name what this ISA's firmware may describe besides a TIS window");

/// What the firmware may name besides a TIS window. x86_64: the CRB of the TPM2 table.
#[cfg(target_arch = "x86_64")]
type Other = azos_tpm::crb::Crb<Mmio, KClock>;
/// riscv64, aarch64: the FIFO behind the SPI chip select of the device tree's node, its bus called in this address space.
#[cfg(not(target_arch = "x86_64"))]
type Other = Tis<azos_tpm::spi::SpiTis<azos_devif::spi::SpiDirect<azos_drv_bus::spi::SpiPort>>, KClock>;

/// The interface the probe found: x86_64 from the TPM2 table, riscv64 and aarch64 from the device tree.
enum Iface {
    Tis(Tis<azos_tpm::mmio::MmioTis<Mmio>, KClock>),
    Other(Other),
}

impl azos_tpm::Transport for Iface {
    fn probe(&mut self) -> Result<azos_tpm::tis::DeviceInfo, Error> {
        match self {
            Iface::Tis(t) => t.probe(),
            Iface::Other(t) => t.probe(),
        }
    }
    fn transmit(&mut self, cmd: &[u8], rsp: &mut [u8], dur: azos_tpm::tis::Duration) -> Result<usize, Error> {
        match self {
            Iface::Tis(t) => t.transmit(cmd, rsp, dur),
            Iface::Other(t) => t.transmit(cmd, rsp, dur),
        }
    }
    fn pause_us(&mut self, us: u32) {
        KClock.pause_us(us)
    }
    fn bus(&self) -> azos_tpm::Bus {
        match self {
            Iface::Tis(t) => t.bus(),
            Iface::Other(t) => t.bus(),
        }
    }
}

/// Locality 0 of a TIS whose page is at `base`, mapped.
fn tis_mmio(base: u64) -> Option<Iface> {
    if !super::map_mmio_region(base as usize, azos_tpm::mmio::LOCALITY_STRIDE) {
        return None;
    }
    Some(Iface::Tis(Tis::new(azos_tpm::mmio::MmioTis::new(window(base)), KClock, 0)))
}

/// The TPM, once [`init`] found and started it. A sleeping lock: a command is milliseconds, and the floor's raise runs from the watchdog task, so nothing that must not wait takes it.
static TPM: Mutex<Option<Tpm<Iface>>> = Mutex::new(None);
/// The firmware names a TPM, also when [`TPM`] is empty because it does not work or cannot be driven.
static FOUND: AtomicBool = AtomicBool::new(false);

/// Cleared when the boot cannot confirm SHA-256 covers its PCRs.
static MEASURE: AtomicBool = AtomicBool::new(true);
#[cfg(feature = "boot-slots")]
static KERNEL_EVENT: Mutex<Option<([u8; 32], KernelSource)>> = Mutex::new(None);
/// The firmware's log, once it replayed to the TPM's PCRs: the release's boot-code list is checked against it.
static FIRMWARE_LOG: Mutex<Option<azos_tpm::eventlog::Replay>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut Tpm<Iface>) -> T) -> Option<T> {
    TPM.lock().as_mut().map(f)
}

/// The TPM's interface, what found it, and the memory of the firmware's event log.
type Probed = (Iface, &'static str, Option<(u64, u32)>);

/// x86_64: the TIS window or the CRB the `TPM2` table names, mapped. `None` when there is no table, it names another interface, the control area names unusable buffers, or a window cannot be mapped.
#[cfg(target_arch = "x86_64")]
fn probe() -> Option<Probed> {
    use azos_tpm::acpi::{Interface, Tpm2Table};
    let p = azos_arch::firmware::platform::platform();
    let (pa, len) = p.acpi.tpm2.filter(|_| !canary!("tpm-acpi-name-skip"))?;
    FOUND.store(true, Ordering::Relaxed);
    let bytes: &[u8] = if len == 0 {
        &[]
    } else {
        // ACPI memory is not in the direct map (the PMM keeps the firmware's reserved ranges out). The table is read through an identity alias.
        if !super::map_mmio_region(pa as usize, len as usize) {
            return None;
        }
        // SAFETY: `pa..pa + len` is the table the ACPI walk found and verified, mapped just above.
        unsafe { core::slice::from_raw_parts(pa as usize as *const u8, len as usize) }
    };
    let table = match Tpm2Table::parse(bytes) {
        Ok(t) => t,
        Err(e) => {
            azos_records::kwarn!("[TPM] the ACPI TPM2 table is unusable ({:?}): TPM not used", e);
            return None;
        }
    };
    match table.interface() {
        Interface::Tis { base } => Some((tis_mmio(base)?, "acpi TPM2, TIS", table.log)),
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
            Some((Iface::Other(crb::Crb::new(win, KClock, start, buf)), via, table.log))
        }
        Interface::Unsupported(m) => {
            kprintln!("[TPM] ACPI TPM2 start method {}: not driven, TPM not used", m);
            None
        }
    }
}

/// riscv64, aarch64: the device tree's first `tcg,tpm-tis-mmio` node (Kconfig `TPM_TIS_MMIO_DT`), else its `tcg,tpm_tis-spi` node.
/// With neither, a TPM the firmware's ACPI tables name counts as found, not used.
#[cfg(not(target_arch = "x86_64"))]
fn probe() -> Option<Probed> {
    let blob = crate::boot::dt_tree::tree()?;
    if azos_limits::TPM_TIS_MMIO_DT && canary!("tpm-tis-mmio-skip") {
        kprintln!("[TPM] canary tpm-tis-mmio-skip: the device tree TIS node is passed over");
    } else if azos_limits::TPM_TIS_MMIO_DT {
        use azos_tpm::mmio::{dt_node, DtNode};
        let mut found = DtNode::Other;
        let _ = azos_dtb::dtb_devices(blob, &mut |d| {
            if found == DtNode::Other {
                found = dt_node(d.compatible, d.base, d.size);
            }
        });
        if found != DtNode::Other {
            FOUND.store(true, Ordering::Relaxed);
        }
        match found {
            DtNode::Window(base) => return Some((tis_mmio(base)?, "device tree tcg,tpm-tis-mmio", None)),
            DtNode::Unusable => {
                azos_records::kwarn!("[TPM] device tree tcg,tpm-tis-mmio node holds no locality 0 page: TPM not used");
                return None;
            }
            DtNode::Other => {}
        }
    }
    let spi = probe_spi(blob);
    // A node says more than the name, and under the image's own tree the name is the firmware's word against a signed node.
    if FOUND.load(Ordering::Relaxed) {
        return spi;
    }
    if azos_dtb::dtb_leaves_out(blob, b"tpm") {
        FOUND.store(true, Ordering::Relaxed);
        azos_records::kwarn!("[TPM] the firmware's ACPI tables name a TPM, and only AML says where it answers: TPM not used");
    }
    None
}

/// The device tree's `tcg,tpm_tis-spi` node, on `TPM_SPI_BUS`, if a device answers that chip select.
#[cfg(not(target_arch = "x86_64"))]
fn probe_spi(blob: azos_dtb::Dtb<'_>) -> Option<Probed> {
    use azos_devif::Spi as _;
    let node = azos_dtb::dtb_spi_slave(blob, b"tcg,tpm_tis-spi")?;
    FOUND.store(true, Ordering::Relaxed);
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
    Some((Iface::Other(Tis::new(regs, KClock, 0)), "device tree tcg,tpm_tis-spi", None))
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
pub(crate) fn init() -> bool {
    let Some((iface, via, log)) = probe() else { return false };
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
    if let Some((base, len)) = log {
        firmware_log(&mut tpm, base, len);
    }
    *TPM.lock() = Some(tpm);
    true
}

/// The most of a firmware's log that is read; firmwares reserve 64 KiB to a few hundred.
const FIRMWARE_LOG_MAX: u32 = 1 << 20;

/// Replay what the firmware says it measured against the PCRs it left. A log that holds up lists every digest that
/// went into PCR 4, the code that ran before the kernel; which of them is the loader is for whoever knows the digests to say. A log that
/// does not hold up, or an empty one, is recorded as refused. Nothing else depends on it.
fn firmware_log(tpm: &mut Tpm<Iface>, base: u64, len: u32) {
    use azos_crypto::measure::{digest_prefix, FIRMWARE_LOG_RECORD};
    use azos_records::kwarn;
    if len > FIRMWARE_LOG_MAX || !super::map_mmio_region(base as usize, len as usize) {
        azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, u32::MAX, [FIRMWARE_LOG_RECORD, 0, u64::from(len)]);
        kwarn!("[TPM] firmware log: {} bytes at {:#x} are not read", len, base);
        return;
    }
    // SAFETY: the TPM2 table, whose checksum was verified, gives this memory to the log, and it was mapped just above; no driver writes it.
    let bytes = unsafe { core::slice::from_raw_parts(base as usize as *const u8, len as usize) };
    if bytes.iter().all(|&b| b == 0) {
        azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, u32::MAX, [FIRMWARE_LOG_RECORD, 0, 0]);
        kprintln!("[TPM] firmware log: empty, the code that started the kernel is not known");
        return;
    }
    let checked = azos_tpm::eventlog::Replay::of(bytes).and_then(|r| Ok((r.mismatch(|p| tpm.pcr_read(p))?, r)));
    let refuse = |pcr: u32, code: u64| azos_decision::record(Rule::MeasuredBoot, Verdict::Refuse, pcr, [FIRMWARE_LOG_RECORD, 0, code]);
    match checked {
        Ok((None, r)) => {
            azos_decision::record(Rule::MeasuredBoot, Verdict::Admit, r.boot_code().len() as u32,
                                  [FIRMWARE_LOG_RECORD, digest_prefix(r.boot_code_pcr()), u64::from(r.events)]);
            kprintln!("[TPM] firmware log: {} events replay to PCRs 0 to 7, {} of them boot code (PCR 4)", r.events, r.boot_code().len());
            for d in r.boot_code() {
                kprintln!("[TPM] firmware log: boot code {}", Hex(d));
            }
            *FIRMWARE_LOG.lock() = Some(r);
        }
        Ok((Some(pcr), _)) => {
            refuse(u32::from(pcr), 0);
            kwarn!("[TPM] firmware log: PCR{} holds another history than the log's: what started the kernel is not known", pcr);
        }
        Err(e) => {
            refuse(u32::MAX, error_code(e));
            kwarn!("[TPM] firmware log: unusable ({:?}): what started the kernel is not known", e);
        }
    }
}

/// This image declares a measured boot chain and keeps a floor in the TPM, so the machine it is for has one.
const EXPECTS_FLOOR: bool = azos_limits::OTA_FLOOR_TPM_NV && azos_limits::KEYSTORE_TPM_CHAIN;

/// [`init`] found no TPM to use. One that is unplugged or held in reset is not a way around what it holds: its floor is as
/// unreadable as a broken one's, and the stop state is not vouched for.
fn missing() {
    if EXPECTS_FLOOR {
        FLOOR_LOST.fetch_max(LOST, Ordering::AcqRel);
    }
    // On its own too: it stands in a recovery system, which the other answer may let start.
    let _ = ON_NO_TPM.apply();
    if ON_NO_TPM.without_tpm(EXPECTS_FLOOR.then_some(ON_NO_FLOOR)).apply() {
        let receipt = azos_decision::record_fallback(Guard::TpmMissing, Verdict::Refuse, [super::isa::ISA_CODE, u64::from(EXPECTS_FLOOR), 0]);
        kprintln!("[TPM] none answers: the boot is not measured{}{}, receipt {}",
            if EXPECTS_FLOOR { ", this image expects one" } else { "" }, updates_note(), receipt);
    }
    install_stop_anchor();
}

fn updates_note() -> &'static str {
    if floor::updates_refused() { " and takes no update" } else { "" }
}

/// A floor of this build is in an index that cannot be read.
fn floor_unreadable(index: u32, why: Error) {
    FLOOR_LOST.fetch_max(if why == Error::NoEntropy { NO_SEED } else { LOST }, Ordering::AcqRel);
    UNREAD.store(true, Ordering::Release);
    let _ = ON_NO_FLOOR.apply();
    let receipt = azos_decision::record_fallback(Guard::FloorUnreadable, Verdict::Refuse,
        [super::isa::ISA_CODE, u64::from(index), error_code(why)]);
    azos_records::kerr!("[TPM] floor index {:#010x} is lost to this boot ({:?}): the volume's floor holds alone{}, receipt {}",
        index, why, updates_note(), receipt);
}

/// The stop state's index and the security log's anchor and counter, after the entropy step has mixed every boot source: their session salt and keys come from the pool, so earlier they would be read by password. `started`: what [`init`] returned. The SSH key's step runs also without a TPM that works.
pub(crate) fn install_nv(started: bool) {
    if started {
        install_stop_anchor();
        install_seclog();
    } else {
        missing();
    }
    install_ssh_key_counter(started);
}

fn next_ssh_key_change() -> Option<u64> {
    match with(|t| sealed(t, "SSH key", |s| s.open_counter_increment(SSH_KEY_COUNTER_INDEX)))? {
        Ok(n) => Some(n),
        Err(e) => {
            azos_records::kerr!("[TPM] SSH key: its change could not be counted ({:?})", e);
            None
        }
    }
}

/// Count the changes of the first user's SSH key, so that no old copy of the disk brings a removed one back. The first
/// count is made here: 0 is the number of a key set on a machine with no TPM, and opens on no other. A count whose answer was lost
/// is there at the next try. While the TPM does not answer no key is good and none can be set.
fn install_ssh_key_counter(started: bool) {
    use azos_syscall::first_user::{changes, count_verdict, install_changes, Changes};
    if !azos_limits::CONSOLE_FIRST_USER {
        return;
    }
    let mut tries = 0u32;
    let answer = tried_again(|| {
        tries += 1;
        // Runtime `tpm-count-lost-once`: the first answer is lost on the bus; `tpm-count-lost`: every answer is.
        if canary!("tpm-count-lost") || (tries == 1 && canary!("tpm-count-lost-once")) {
            return Some(Err(Error::Bus));
        }
        with(|t| {
            t.counter_provision(&[], SSH_KEY_COUNTER_INDEX, &[])?;
            sealed(t, "SSH key", |s| match s.counter_read(SSH_KEY_COUNTER_INDEX)? {
                0 => s.open_counter_increment(SSH_KEY_COUNTER_INDEX),
                n => Ok(n),
            })
        })
    });
    let mut why = 0;
    if let Some(Err(e)) = answer {
        why = error_code(e);
        azos_records::kerr!("[TPM] SSH key: NV index {:#010x} cannot be defined or read in {} tries ({:?})", SSH_KEY_COUNTER_INDEX, tries, e);
    }
    let said = changes(FOUND.load(Ordering::Relaxed), started, answer.and_then(Result::ok));
    match said {
        Changes::Counted(n) => kprintln!("[TPM] SSH key: NV index {:#010x} counts its changes, at {}", SSH_KEY_COUNTER_INDEX, n),
        Changes::Silent => azos_records::kerr!("[TPM] SSH key: the TPM does not say which key is the last: the first user's logs nobody in \
            until a boot where it does"),
        Changes::NoTpm => {}
    }
    if let Some(verdict) = count_verdict(said, tries) {
        azos_decision::record_fallback(Guard::SshKeyUncounted, verdict, [super::isa::ISA_CODE, u64::from(tries), why]);
    }
    install_changes(said, next_ssh_key_change);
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

/// The stages are in and the keystore root is read: extend the TCG separator into each stage's PCR, so nothing that drives the
/// TPM later in this boot meets the signed half of the root's policy. A stage PCR that an index is bound to stays open: the
/// floors and the security log are written while the system runs.
pub(crate) fn close_stages() {
    if !MEASURE.load(Ordering::Relaxed) {
        return;
    }
    let (mut closed, mut bound) = (0, 0);
    for pcr in boot_pcrs() {
        if bound_mask() & 1 << pcr != 0 {
            bound += 1;
            continue;
        }
        match with(|t| sealed(t, "separator", |s| s.pcr_event(pcr, &azos_crypto::measure::SEPARATOR))) {
            Some(Ok(_)) => closed += 1,
            Some(Err(e)) => azos_records::kerr!("[TPM] PCR{} separator FAILED ({:?}): the stage stays open", pcr, e),
            None => return,
        }
    }
    kprintln!("[TPM] {} stage PCRs closed by their separator, {} left open (KEYSTORE_TPM_NV_PCRS)", closed, bound);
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
        use super::topology::FileRead;
        use azos_tpm::approval::{Approval, MAX_BYTES};
        use azos_tpm::root::{BootCode, Release};
        let path: &[u8] = match running_slot() {
            Some(SLOT_A) => &TPL_PATH_A,
            Some(SLOT_B) => &TPL_PATH_B,
            Some(SLOT_R) => &TPL_PATH_R,
            _ => return Err(Error::BadApproval),
        };
        let mut bytes = [0; MAX_BYTES + 1];
        let FileRead::Read(n @ ..=MAX_BYTES) = azos_fs::vfs_read_whole(path, &mut bytes, usize::MAX, &mut |_| {}) else {
            return Err(Error::BadApproval);
        };
        let ap = Approval::parse(&bytes[..n])?;
        let hex = azos_limits::KEYSTORE_TPM_POLICY_KEY;
        let (id, source) = (*KERNEL_EVENT.lock()).ok_or(Error::BadApproval)?;
        if id != ap.image_id {
            return Err(Error::BadApproval);
        }
        let key = hex_bytes::<64>(hex).ok_or(Error::BadApproval)?;
        let log = FIRMWARE_LOG.lock().clone();
        let boot_code = log.as_ref().map_or(BootCode::Unknown, |r| BootCode::Logged(r.boot_code()));
        let admitted = matches!(boot_code, BootCode::Logged(l) if ap.admits_boot_code(l));
        let strict = azos_limits::KEYSTORE_TPM_BOOT_CODE;
        if !admitted {
            azos_records::kwarn!("[KEYS] TPM root: the boot code in PCR 4 is {} the release's signed list (strict={})",
                                 if log.is_some() { "not all in" } else { "not known against" }, strict);
        }
        Release::verify(t, &key, Stage::Kernel(source).pcr(), &ap, source, boot_code, strict).map(Some)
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
        binding.load(t, release.as_ref(), &mut rng::fill, &mut secret)?;
        if canary!("tpm-root-plain-write") {
            kwarn!("[KEYS] canary tpm-root-plain-write: the root index is written without a session");
            let _ = t.nv_write(SECRET_INDEX, &[], 0, &[0; 32]);
        }
        Ok(())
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
    if ABSENT.load(Ordering::Acquire) & place_of(index) != 0 {
        azos_records::kwarn!("[TPM] floor index {:#010x} is gone and not defined again: the volume's floor of {} holds alone", index, to);
        return None;
    }
    let r = with(|t| {
        let binding = read_binding(t)?;
        sealed(t, "floor", |s| match s.floor_raise(index, &binding, to) {
            // Every value asked for here was verified: the epoch of a confirmed boot, or a floor the key chain proves. Where the
            // loss waits for a person, only their yes puts the floor back ([`repair_floors`]).
            Err(Error::Integrity) if !floor::updates_refused() => {
                let kept = s.floor_reopen(index, &binding)?;
                BROKEN.fetch_and(!place_of(index), Ordering::AcqRel);
                kprintln!("[TPM] floor index {:#010x}: its indexes are whole again at {}", index, kept);
                s.floor_raise(index, &binding, to)
            }
            r => r,
        })
    });
    match r? {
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

/// The TPM answers, and the floor `index` or a part of it is not there any more. What that costs is what one that cannot be
/// read does.
fn floor_gone(index: u32, how: u64) -> u64 {
    FLOOR_LOST.fetch_max(LOST, Ordering::AcqRel);
    let _ = ON_NO_FLOOR.apply();
    azos_decision::record_fallback(Guard::FloorAdvisory, Verdict::Refuse, [super::isa::ISA_CODE, how, u64::from(index)])
}

/// Somebody with owner authority undefined an index of the floor `index`. What the others prove still holds beside the
/// volume's floor.
fn floor_broken(index: u32, proven: u32) {
    BROKEN.fetch_or(place_of(index), Ordering::AcqRel);
    let receipt = floor_gone(index, 1);
    azos_records::kerr!("[TPM] floor index {:#010x}: an index of it was undefined: at least {} holds, and it may have been higher{}, receipt {}",
        index, proven, updates_note(), receipt);
}

/// This start defined floors the TPM had not, because its volume is a new one, as a recovery medium's is.
#[cfg(feature = "blk-repair-target")]
static FLOORS_MADE: AtomicBool = AtomicBool::new(false);

/// Did the TPM have no floors before this start? The machine's own disk may know some.
#[cfg(feature = "blk-repair-target")]
pub(super) fn floors_made() -> bool {
    FLOORS_MADE.load(Ordering::Acquire)
}

/// The TPM's epoch is at zero, as in one that was cleared and whose floors an earlier start of a medium defined. A confirmed
/// start raises it.
#[cfg(feature = "blk-repair-target")]
pub(super) fn floor_at_zero() -> bool {
    floor::active() && floor::lift(0) == 0
}

/// Decide about the indexes the TPM does not have, once the volume says whether it is a new one and before its first record
/// is written: a new one has them defined. On any other the TPM was cleared or exchanged, or somebody undefined them: an
/// index made without a word would read as a floor of zero.
#[cfg(feature = "boot-slots")]
pub(super) fn settle_floors(new_volume: impl FnOnce() -> bool) {
    let absent = ABSENT.load(Ordering::Acquire);
    if absent == 0 {
        return;
    }
    let new = new_volume();
    #[cfg(feature = "blk-repair-target")]
    FLOORS_MADE.store(new, Ordering::Release);
    if !new {
        for index in members(absent) {
            let receipt = floor_gone(index, 3);
            azos_records::kerr!("[TPM] floor index {:#010x} is gone, and this volume is not a new one: the TPM was cleared or exchanged, or \
                somebody undefined it. The volume's floor holds alone{}, receipt {}", index, updates_note(), receipt);
        }
    }
    if new || !floor::updates_refused() {
        define_floors();
    }
}

/// Define what [`ABSENT`] names, empty. `false` when the TPM did not take one.
fn define_floors() -> bool {
    use azos_tpm::tpm::Adopted;
    for index in members(ABSENT.load(Ordering::Acquire)) {
        let kind = if index == FLOOR_ANCHOR_INDEX { Bound::Chain } else { Bound::Floor };
        let made = with(|t| {
            let binding = read_binding(t)?;
            binding.provision(t, index, kind)
        });
        let undeletable = match made {
            Some(Ok(adopted)) => adopted == Adopted::Undeletable,
            Some(Err(e)) => {
                floor_unreadable(index, e);
                return false;
            }
            None => return false,
        };
        ABSENT.fetch_and(!place_of(index), Ordering::AcqRel);
        match index {
            FLOOR_INDEX => floor_here(&FloorNow { level: 0, undeletable, frozen: false, whole: true }),
            FLOOR_ANCHOR_INDEX => anchor_here(undeletable, false),
            _ => kprintln!("[TPM] key set floor: NV index {:#010x} defined", index),
        }
    }
    true
}

/// Is a floor of this build still bound to an earlier loader or kernel? Only a session with a key from the seeded pool reads it
/// then. It changes nothing in the TPM.
pub(super) fn floor_needs_seed() -> bool {
    if !azos_limits::OTA_FLOOR_TPM_NV {
        return false;
    }
    let waits = FLOOR_INDEXES.into_iter().any(|index| {
        let read = with(|t| {
            let binding = read_binding(t)?;
            sealed(t, "floor", |s| match index {
                FLOOR_ANCHOR_INDEX => s.chain_carried(index, &binding).map(drop),
                _ => s.floor_carry_banks(index, &binding).map(drop),
            })
        });
        matches!(read, Some(Err(Error::NoEntropy)))
    });
    if waits {
        azos_records::kwarn!("[TPM] the rollback floor is read with random numbers, and there are none yet: waiting for them");
    }
    waits
}

/// Is there a floor that a person may have put back ([`repair_floors`])?
pub(super) fn floors_gone() -> bool {
    (ABSENT.load(Ordering::Acquire) | BROKEN.load(Ordering::Acquire)) != 0
}

/// Put back what is gone. Only after a person's yes: an index that is absent starts empty, and one that is broken holds what
/// the rest of it proves. `true` when the TPM holds every floor again.
pub(super) fn repair_floors() -> bool {
    for index in members(BROKEN.load(Ordering::Acquire)) {
        let whole = with(|t| {
            let binding = read_binding(t)?;
            sealed(t, "floor", |s| s.floor_reopen(index, &binding))
        });
        match whole {
            Some(Ok(kept)) => {
                BROKEN.fetch_and(!place_of(index), Ordering::AcqRel);
                kprintln!("[TPM] floor index {:#010x}: its indexes are whole again at {}", index, kept);
            }
            Some(Err(e)) => {
                azos_records::kerr!("[TPM] floor index {:#010x}: it could not be put back ({:?})", index, e);
                return false;
            }
            None => return false,
        }
    }
    define_floors() && !UNREAD.load(Ordering::Acquire)
}

/// A floor as this boot goes by it.
struct FloorNow {
    level: u32,
    undeletable: bool,
    /// Nothing raises it: it stayed with the PCR values of an earlier loader or kernel.
    frozen: bool,
    whole: bool,
}

/// Adopt what there is of a floor, or take it over from the PCR values of an earlier loader or kernel, and read it. One with
/// no index at all reads as 0 and is [`ABSENT`].
fn read_floor(t: &mut Tpm<Iface>, index: u32, binding: &Binding) -> Result<FloorNow, Error> {
    match sealed(t, "floor", |s| s.floor_carry_banks(index, binding))? {
        None => {
            ABSENT.fetch_or(place_of(index), Ordering::AcqRel);
            return Ok(FloorNow { level: 0, undeletable: false, frozen: false, whole: false });
        }
        Some(c) if c.frozen => {
            let receipt = azos_decision::record_fallback(Guard::FloorAdvisory, Verdict::Refuse, [super::isa::ISA_CODE, 2, u64::from(index)]);
            azos_records::kwarn!("[TPM] floor index {:#010x}: the bound PCRs changed and it cannot be defined again: it holds {} and rises \
                no more, receipt {}", index, c.level, receipt);
            if !c.whole {
                floor_broken(index, c.level);
            }
            return Ok(FloorNow { level: c.level, undeletable: true, frozen: true, whole: c.whole });
        }
        Some(c) if c.moved => kprintln!("[TPM] floor index {:#010x}: the bound PCRs changed, defined again at {}", index, c.level),
        _ => {}
    }
    binding.provision(t, index, Bound::Floor)?;
    let f = sealed(t, "floor", |s| s.floor_state(index, binding))?;
    if !f.whole {
        floor_broken(index, f.level);
    }
    Ok(FloorNow { level: f.level, undeletable: f.kind == azos_tpm::tpm::Adopted::Undeletable, frozen: false, whole: f.whole })
}

/// The key set's floors beside BOOTMETA's, read before the key set replays; any failure leaves BOOTMETA's alone.
fn install_key_floors(binding: &Binding) {
    let r = tried_again(|| with(|t| {
        let mut now = [0; 3];
        let mut undeletable = true;
        for (n, index) in now.iter_mut().zip(KEY_FLOOR_INDEX) {
            let f = read_floor(t, index, binding)?;
            *n = f.level;
            undeletable &= f.undeletable;
        }
        Ok::<_, Error>((now, undeletable))
    }));
    match r {
        Some(Ok((now, undeletable))) => {
            key_floor::install_keys(&KEY_FLOORS, now);
            kprintln!("[TPM] key set floors: NV indexes {:#010x}.. hold epoch {}, module epoch {}, sequence {}{}",
                KEY_FLOOR_INDEX[0], now[0], now[1], now[2],
                if undeletable { " (undeletable)" } else { ", ADVISORY: owner-hierarchy indexes" });
        }
        Some(Err(e)) => floor_unreadable(KEY_FLOOR_INDEX[0], e),
        None => {}
    }
}

/// The anchor's value is still in an index bound to the PCR values of an earlier loader or kernel.
static ANCHOR_MOVED: AtomicBool = AtomicBool::new(false);

static ANCHOR: floor_anchor::Backend = floor_anchor::Backend {
    read: anchor_value,
    extend: |data| chain_extend(FLOOR_ANCHOR_INDEX, "floor anchor", data),
    moved: || ANCHOR_MOVED.load(Ordering::Acquire),
    renewable: anchor_renewable,
    renew: anchor_renew,
};

fn anchor_value() -> Option<[u8; 32]> {
    if ABSENT.load(Ordering::Acquire) & place_of(FLOOR_ANCHOR_INDEX) != 0 {
        return None;
    }
    let r = tried_again(|| with(|t| {
        if !ANCHOR_MOVED.load(Ordering::Acquire) {
            return sealed(t, "floor anchor", |s| s.chain_read(FLOOR_ANCHOR_INDEX));
        }
        let binding = read_binding(t)?;
        let now = sealed(t, "floor anchor", |s| s.chain_carried(FLOOR_ANCHOR_INDEX, &binding))?.ok_or(Error::Integrity)?;
        ANCHOR_MOVED.store(now.moved, Ordering::Release);
        Ok(now.value)
    }));
    match r? {
        Ok(value) => Some(value),
        Err(e) => {
            floor_unreadable(FLOOR_ANCHOR_INDEX, e);
            None
        }
    }
}

/// Bind the anchor to this boot. Only for floors that its old value vouched for, or a repair by hand.
fn anchor_renew(data: &[u8; 32]) -> bool {
    let bound = anchor_rebinding(|s, binding| s.chain_rebind(FLOOR_ANCHOR_INDEX, binding, data));
    if bound {
        ANCHOR_MOVED.store(false, Ordering::Release);
        kprintln!("[TPM] OTA floor anchor: NV index {:#010x}: the bound PCRs changed, defined again over the same floors", FLOOR_ANCHOR_INDEX);
    }
    bound
}

fn anchor_renewable() -> bool {
    anchor_rebinding(|s, binding| s.chain_rebindable(FLOOR_ANCHOR_INDEX, binding))
}

/// A step of the move to this boot's PCR values. `false`, and recorded, when the TPM refuses it.
fn anchor_rebinding(step: impl FnOnce(&mut azos_tpm::salted::Sealed<Iface>, &Binding) -> Result<(), Error>) -> bool {
    let r = with(|t| {
        let binding = read_binding(t)?;
        sealed(t, "floor anchor", |s| step(s, &binding))
    });
    match r {
        Some(Ok(())) => true,
        Some(Err(e)) => {
            anchor_frozen(e);
            false
        }
        None => false,
    }
}

/// The anchor stays with an earlier loader or kernel. Nothing is lost, so the boot still takes updates.
fn anchor_frozen(why: Error) {
    let receipt = azos_decision::record_fallback(Guard::FloorAdvisory, Verdict::Refuse, [super::isa::ISA_CODE, 2, u64::from(FLOOR_ANCHOR_INDEX)]);
    azos_records::kwarn!("[TPM] OTA floor anchor: NV index {:#010x}: the bound PCRs changed and it cannot be defined again ({:?}), receipt {}",
        FLOOR_ANCHOR_INDEX, why, receipt);
}

/// The extend index that vouches for the floors in `FLOORS.A`/`.B`. After an update of the loader or the kernel its value is
/// still read here; the volume's files are checked against it, and it is defined again, once `/fat` is mounted
/// (`azos_ota::ota_load_held_floors`). With no index the volume's floors hold alone.
fn install_floor_anchor(binding: &Binding) {
    use azos_tpm::tpm::Adopted;
    let r = tried_again(|| with(|t| {
        let found = sealed(t, "floor anchor", |s| s.chain_carried(FLOOR_ANCHOR_INDEX, binding))?;
        match found {
            None => Ok(None),
            Some(c) if c.moved => Ok(Some((true, c.fixed))),
            Some(_) => sealed(t, "floor anchor", |s| s.chain_read_adopted(FLOOR_ANCHOR_INDEX, binding))
                .map(|(_, kind)| Some((false, kind == Adopted::Undeletable))),
        }
    }));
    match r {
        Some(Ok(found)) => {
            match found {
                Some((moved, undeletable)) => {
                    ANCHOR_MOVED.store(moved, Ordering::Release);
                    anchor_here(undeletable, moved);
                }
                None => {
                    ABSENT.fetch_or(place_of(FLOOR_ANCHOR_INDEX), Ordering::AcqRel);
                }
            }
            floor_anchor::install(&ANCHOR);
        }
        Some(Err(e)) => floor_unreadable(FLOOR_ANCHOR_INDEX, e),
        None => {}
    }
}

fn anchor_here(undeletable: bool, moved: bool) {
    kprintln!("[TPM] OTA floor anchor: NV index {:#010x}{}{}", FLOOR_ANCHOR_INDEX,
        if undeletable { " (undeletable)" } else { ", ADVISORY: an owner-hierarchy index" },
        if moved { ", of an earlier loader or kernel" } else { "" });
}

fn floor_here(f: &FloorNow) {
    if f.undeletable {
        kprintln!("[TPM] OTA rollback floor: NV index {:#010x} ({}), holds epoch {}", FLOOR_INDEX,
            if f.frozen { "frozen" } else { "undeletable" }, f.level);
    } else if f.whole {
        azos_records::kwarn!(
            "[TPM] OTA rollback floor: NV index {:#010x} holds epoch {}, ADVISORY: an owner-hierarchy index, \
             which whoever can send TPM owner commands can undefine and define again at zero",
            FLOOR_INDEX, f.level
        );
        azos_decision::record_fallback(Guard::FloorAdvisory, Verdict::Refuse, [super::isa::ISA_CODE, 0, 0]);
    }
}

/// Read the floor's NV index and install it as the OTA floor's second home. The indexes are bound to the board PCRs; with no loader measurement in them there is no index, and BOOTMETA's floor holds alone, as it does after any failure. One the TPM does not have is defined, or lost, when the volume is there ([`settle_floors`]).
/// With no TPM in use it does nothing: [`missing`] has spoken.
pub(crate) fn install_floor() {
    use azos_records::kwarn;
    if !azos_limits::OTA_FLOOR_TPM_NV {
        return;
    }
    let binding = match tried_again(|| with(read_binding)) {
        Some(Ok(b)) => b,
        Some(Err(e)) => return floor_unreadable(FLOOR_INDEX, e),
        None => return,
    };
    let g = gate::floor_gate(&binding, azos_limits::KEYSTORE_TPM_CHAIN);
    if g != gate::Gate::Admit {
        let receipt = azos_decision::record_fallback(Guard::FloorUnmeasured, Verdict::Refuse,
            [super::isa::ISA_CODE, u64::from(FLOOR_INDEX), u64::from(bound_mask())]);
        kwarn!("[TPM] OTA rollback floor: PCR mask {:#08x} has {}: no NV index is defined, the volume's floor holds alone, \
                receipt {}", bound_mask(), vacuous_why(&binding, g), receipt);
        // The image declares a measured chain and this boot has none, so an index may hold a floor nobody can use now.
        if g == gate::Gate::Unmeasured {
            floor_unreadable(FLOOR_INDEX, Error::BadApproval);
        }
        return;
    }
    if cfg!(feature = "key-rotation") {
        install_key_floors(&binding);
    }
    if cfg!(feature = "boot-slots") {
        install_floor_anchor(&binding);
    }
    match tried_again(|| with(|t| read_floor(t, FLOOR_INDEX, &binding))) {
        Some(Ok(f)) => {
            floor::install(&FLOOR, f.level);
            floor_here(&f);
        }
        // `NvMismatch`: the index is not ours, such as a password index of an earlier build.
        Some(Err(e)) => floor_unreadable(FLOOR_INDEX, e),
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

fn chain_extend(index: u32, what: &str, data: &[u8; 32]) -> bool {
    match with(|t| sealed(t, what, |s| s.chain_extend(index, bound_mask(), data))) {
        Some(Ok(())) => true,
        Some(Err(e)) => {
            azos_records::kerr!("[TPM] {}: NV_Extend FAILED ({:?})", what, e);
            false
        }
        None => false,
    }
}

fn chain_value(index: u32, what: &str) -> Option<[u8; 32]> {
    with(|t| sealed(t, what, |s| s.chain_read(index)))?.ok()
}

static CHAIN: super::seclog::Hw = super::seclog::Hw {
    increment: chain_increment,
    extend: |data| chain_extend(CHAIN_INDEX, "security log", data),
    read: || chain_value(CHAIN_INDEX, "security log"),
};

/// This boot has an index for the stop state, usable or not.
static STOP_ANCHOR: AtomicBool = AtomicBool::new(false);
/// The definition [`stop_anchor`] reads is the one this boot's binding makes.
static STOP_ANCHOR_OURS: AtomicBool = AtomicBool::new(false);

/// Define or adopt the index that vouches for the stop state, under the floors' gate. An image that declares no measured
/// chain has none. With one declared, whatever keeps the index from being read starts the boot latched.
fn install_stop_anchor() {
    if !gate::stop_anchor_kept(azos_limits::STOP_STATE_TPM, azos_limits::KEYSTORE_TPM_CHAIN) {
        return;
    }
    STOP_ANCHOR.store(true, Ordering::Release);
    match stop_anchor_provision(Binding::provision) {
        Ok(_) => kprintln!("[TPM] stop state: NV index {:#010x} vouches for it", STOP_ANCHOR_INDEX),
        Err(e) => azos_records::kwarn!("[TPM] stop state: NV index {:#010x} cannot be used ({:?}): the machine starts latched",
            STOP_ANCHOR_INDEX, e),
    }
}

type Provision = fn(&Binding, &mut Tpm<Iface>, u32, Bound) -> Result<azos_tpm::tpm::Adopted, Error>;

fn stop_anchor_provision(how: Provision) -> Result<[u8; 32], Error> {
    let value = with(|t| {
        let binding = read_binding(t)?;
        if gate::floor_gate(&binding, azos_limits::KEYSTORE_TPM_CHAIN) != gate::Gate::Admit {
            return Err(Error::BadApproval);
        }
        how(&binding, t, STOP_ANCHOR_INDEX, Bound::Chain)?;
        sealed(t, "stop state", |s| s.chain_read_adopted(STOP_ANCHOR_INDEX, &binding)).map(|(value, _)| value)
    }).unwrap_or(Err(Error::NoDevice))?;
    STOP_ANCHOR_OURS.store(true, Ordering::Release);
    Ok(value)
}

/// What vouches for the recorder's stop state (`azos_actuation::logger::Anchor`).
pub(crate) fn stop_anchor() -> azos_actuation::logger::Anchor {
    use azos_actuation::logger::Anchor;
    if !STOP_ANCHOR.load(Ordering::Acquire) {
        return Anchor::None;
    }
    let ours = STOP_ANCHOR_OURS.load(Ordering::Acquire);
    ours.then(|| chain_value(STOP_ANCHOR_INDEX, "stop state")).flatten().map_or(Anchor::Lost, Anchor::Value)
}

pub(crate) fn stop_anchor_extend(data: &[u8; 32]) -> bool {
    chain_extend(STOP_ANCHOR_INDEX, "stop state", data)
}

/// The operator released a machine that started latched for a lost index: define it again under this boot's PCRs.
pub(crate) fn stop_anchor_renew() -> Option<[u8; 32]> {
    match stop_anchor_provision(Binding::renew) {
        Ok(value) => Some(value),
        Err(e) => {
            static SAID: AtomicBool = AtomicBool::new(false);
            if !SAID.swap(true, Ordering::Relaxed) {
                azos_records::kwarn!("[TPM] stop state: NV index {:#010x} cannot be defined again ({:?}): each start of this machine \
                    is latched and takes a release", STOP_ANCHOR_INDEX, e);
            }
            None
        }
    }
}

/// The task that brings the stop state's index up to the medium. It alone waits for the TPM: a stop is written, and reported
/// durable, without it.
pub(crate) fn create_stop_vouch_task() {
    if STOP_ANCHOR.load(Ordering::Acquire) {
        azos_sched::task_create("stop-vouch", stop_vouch_task, 0, azos_limits::LOG_FLUSHER_PRIORITY as u32);
    }
}

fn stop_vouch_task(_: usize) {
    use azos_actuation::logger::{stop_state_vouch, stop_state_vouch_requests, stop_state_vouch_wait, VouchStep};
    let mut tries = 0u32;
    loop {
        let seen = stop_state_vouch_requests();
        match stop_state_vouch() {
            VouchStep::Again => {}
            VouchStep::Idle => {
                tries = 0;
                stop_state_vouch_wait(seen);
            }
            VouchStep::Retry => {
                let end = azos_time::now() + (azos_time::TIMER_FREQ << tries);
                tries = (tries + 1).min(6);
                while azos_time::now() < end {
                    azos_sched::task_block(azos_sched::WaitReason::Timer(end));
                }
            }
        }
    }
}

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
