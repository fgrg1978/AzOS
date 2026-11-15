// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 RTC driver: the ring-3 host of `crates/drivers/rtc` (Kconfig
//! `DRV_RTC_PLACEMENT = ring3`). Its row grants the chip's registers, the
//! `rtc` endpoint (`READ`: serving) and the public introspection region it
//! finds the chip's handle in. It serves the `RtcChip` interface to the
//! kernel's RTC host, over the host the contract test runs. A missing chip
//! ends it (exit 1) and the component manager restarts it.

#![no_std]
#![no_main]

use azos_abi::cap::CapPerms;
use azos_devhost_api::ring3::serve;
use azos_devhost_api::rtc::RtcChipHost;
use azos_devhost_api::{DeviceHost, HostLock};
use azos_drvkit::Window;
use azos_inspect_lib::Inspector;
use azos_libsys as sys;
use azos_rtc::goldfish::Goldfish;
use azos_rtc::pl031::Pl031;
use azos_rtc::{Error, Rtc, SOURCE_MARKER};
use azos_safety_list::PlaceSpec;

const GOLDFISH: &[u8] = b"dt:google,goldfish-rtc";
const PL031: &[u8] = b"dt:arm,pl031";

/// The chip this machine has.
enum Chip {
    Goldfish(Goldfish<Window>),
    Pl031(Pl031<Window>),
}

impl Rtc for Chip {
    fn name(&self) -> &'static str {
        match self {
            Chip::Goldfish(c) => c.name(),
            Chip::Pl031(c) => c.name(),
        }
    }
    fn read(&mut self) -> Result<u64, Error> {
        match self {
            Chip::Goldfish(c) => c.read(),
            Chip::Pl031(c) => c.read(),
        }
    }
    fn set(&mut self, unix_secs: u64) -> Result<(), Error> {
        match self {
            Chip::Goldfish(c) => c.set(unix_secs),
            Chip::Pl031(c) => c.set(unix_secs),
        }
    }
}

struct Shared(sys::Lock<Option<Chip>>);

impl HostLock<Chip> for Shared {
    fn with<R>(&self, f: impl FnOnce(&mut Chip) -> R) -> R {
        let r = self.0.lock().as_mut().map(f);
        r.expect("rtc_drv: chip used before it was set up")
    }
}

type Host = RtcChipHost<Chip, Shared>;

static HOST: Host = RtcChipHost::new(Shared(sys::Lock::new(None)));

fn fail(why: &[u8]) -> ! {
    sys::print(b"[rtcdrv] FAIL: ");
    sys::println(why);
    sys::exit(1);
}

fn find_device(identity: &[u8]) -> Option<u32> {
    let m = sys::inspect_map(azos_abi::cap::SHM_INSPECT_PUBLIC).ok()?;
    // SAFETY: the mapping lives as long as the task, read-only, and the kernel
    // writes it only with aligned 64-bit stores.
    let mut tree = unsafe { Inspector::from_mapped(m, None) }.ok()?;
    tree.device(identity).map(|(handle, _)| handle)
}

/// The chip's registers, mapped from the capability the row grants.
fn window(handle: u32) -> Option<Window> {
    let dev = sys::device::open(handle).ok()?;
    let regs = sys::device::mmio_map(&dev, CapPerms::RW).ok()?;
    // SAFETY: `regs` is the chip's register window this task mapped; both
    // chips' registers lie in its first page, 4-aligned.
    Some(unsafe { Window::new(regs.as_ptr() as usize) })
}

/// The goldfish RTC if the machine has one, else the PL031.
fn open_chip() -> Option<Chip> {
    if let Some(w) = find_device(GOLDFISH).and_then(window) {
        return Some(Chip::Goldfish(Goldfish::new(w)));
    }
    let w = find_device(PL031).and_then(window)?;
    Pl031::probe(w).ok().map(Chip::Pl031)
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let Some(chip) = open_chip() else { fail(b"no RTC window the row grants answers as a chip") };
    let name = chip.name().as_bytes();
    *HOST.lock().0.lock() = Some(chip);
    if HOST.bind(None, &PlaceSpec::DEFAULT).is_err() {
        fail(b"the host refused its row");
    }
    sys::print(b"[rtcdrv] ");
    sys::print(name);
    sys::println(b": serving the RtcChip interface on endpoint.rtc");
    sys::print(b"[rtcdrv] ");
    sys::println(&SOURCE_MARKER);
    serve(&HOST, || {}, || {})
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::exit(2);
}
