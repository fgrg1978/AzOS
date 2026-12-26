// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Built-in row ceilings in 4 KiB topology pages. Static storage and the initial stack are in the ELF.

use super::*;

type Layout = (u64, u64, u64);

#[allow(dead_code, reason = "generated table: a build uses the programs its configuration names")]
mod programs {
    include!(env!("AZOS_PROGRAM_TABLE"));
    #[cfg(not(program_layouts))]
    pub const fn image_layout(_: &[u8]) -> Option<(super::Layout, u64)> {
        None
    }
    #[cfg(not(program_layouts))]
    pub const RUNTIME_LAYOUT: Option<super::Layout> = None;
    #[cfg(not(program_layouts))]
    pub const SHARED_LAYOUT: Option<super::Layout> = None;
}
#[cfg(thirdparty_images)]
#[allow(dead_code, reason = "generated table: a build uses the programs its configuration names")]
mod thirdparty {
    include!(env!("AZOS_THIRDPARTY_TABLE"));
    #[cfg(not(thirdparty_layouts))]
    pub const fn image_layout(_: &[u8]) -> Option<(super::Layout, u64)> {
        None
    }
}

// A type check (`make check`, `AZOS_TYPECHECK=1`) or a table without layouts gives a program that is not built a one-page
// stand-in; so does a host test build. A bare-metal or emitter crate that carries them names a static library that does not
// exist: it type-checks, and no build links it.
#[cfg(stand_in_unbuildable)]
#[link(name = "azos_stand_in_images_are_not_an_image", kind = "static")]
extern "C" {}

/// A program that is not built takes a one-page stand-in budget in this build.
pub const STAND_IN_IMAGES: bool = cfg!(stand_in_images);

/// This build is a type check: it carries stand-in budgets on purpose and is not an image.
pub const TYPE_CHECK: bool = cfg!(type_check);

const fn units(frames: usize) -> u32 {
    crate::memory::units_for(frames as u64, 1 << azos_limits::PAGE_SHIFT) as u32
}
/// `SHM_MAP_LOAN` costs its holder one frame a mapping.
const fn loans(n: usize) -> u32 {
    units(n)
}
const LEVELS: u32 = if cfg!(image_isa = "x86_64") { 5 } else { 3 };
const STACK_TOP: u64 = if cfg!(image_isa = "aarch64") {
    0x4000_0000
} else if cfg!(image_isa = "riscv64") && azos_limits::RISCV_DRAM_BASE != 0 {
    azos_limits::RISCV_DRAM_BASE as u64
} else {
    0x8000_0000
};

/// `((lowest address, end address, stack request), file bytes)` of a built image.
pub type BuiltImage = (Layout, u64);

/// The built image of `name` in the table of this build: the span of its segments and the size of its file.
pub const fn built_layout(name: &[u8]) -> Option<BuiltImage> {
    if let Some(layout) = programs::image_layout(name) {
        return Some(layout);
    }
    #[cfg(thirdparty_images)]
    {
        thirdparty::image_layout(name)
    }
    #[cfg(not(thirdparty_images))]
    {
        None
    }
}

/// `found`, or one page when `allowed` and nothing was found.
pub const fn image_or_stand_in(found: Option<BuiltImage>, allowed: bool) -> Option<BuiltImage> {
    match found {
        Some(_) => found,
        None if allowed => Some(((0, 1 << azos_limits::PAGE_SHIFT, 0), 0)),
        None => None,
    }
}

const fn layout(name: &[u8]) -> Option<BuiltImage> {
    image_or_stand_in(built_layout(name), STAND_IN_IMAGES)
}

const fn pages(name: &[u8], layout: BuiltImage, working_pages: u32) -> Option<u32> {
    let linux = matches!(name, b"LXTHR.ELF" | b"LXHELLO.ELF");
    let ((lo, hi, mut stack), file_bytes) = layout;
    if linux && stack > azos_limits::USER_STACK_MAX_BYTES as u64 {
        stack = azos_limits::USER_STACK_MAX_BYTES as u64;
    }
    let mut extra = 0;
    if linux && azos_limits::PERSONALITY_LINUX_RUNTIME {
        match programs::RUNTIME_LAYOUT {
            Some((lo, hi, _)) => extra += crate::memory::segment_frames(lo, hi, azos_limits::PAGE_SHIFT as u32, LEVELS),
            None if STAND_IN_IMAGES => {}
            None => return None,
        }
    }
    if linux {
        extra += (LEVELS - 1) as u64;
    } // the shared Linux vDSO's table path
    if let Some((lo, hi, _)) = programs::SHARED_LAYOUT {
        extra += crate::memory::placed_window_tables(lo, hi, azos_limits::PAGE_SHIFT as u32, LEVELS);
    }
    let max = crate::memory::program_ceiling(azos_limits::RAM_SIZE as u64 * 256, azos_limits::PROGRAM_MEM_PAGES_MAX as u64);
    crate::memory::image_budget(
        Some(((lo, hi, stack), file_bytes)),
        STACK_TOP,
        azos_limits::PAGE_SHIFT as u32,
        LEVELS,
        extra,
        working_pages,
        max,
    )
}

macro_rules! row {
    ($enabled:expr, $name:literal, $work:expr) => {{
        if $enabled {
            let name = concat!($name, ".ELF").as_bytes();
            let elf = layout(name).expect(concat!($name, ".ELF: missing built image"));
            pages(name, elf, $work)
                .expect(concat!($name, ".ELF: image or working memory exceeds the configured limits"))
        } else {
            0
        }
    }};
}

// These programs normally share the configured autorun ceiling. A shipped probe must fit it.
#[cfg(not(feature = "mem-quota-canary"))]
pub(super) const AUTORUN_PAGES: u32 = {
    let ceiling = azos_limits::AUTORUN_MEM_PAGES as u32;
    macro_rules! check {
        ($enabled:expr, $name:literal) => {
            assert!(row!($enabled, $name, 0) <= ceiling, concat!($name, ".ELF exceeds AUTORUN_MEM_PAGES"));
        };
    }
    check!(azos_limits::USERSPACE_HELLO, "HELLO");
    check!(azos_limits::USERSPACE_SYSTEST, "SYSTEST");
    check!(azos_limits::USERSPACE_LATBENCH, "LATBENCH");
    check!(azos_limits::USERSPACE_SDKTEST, "SDKTEST");
    check!(azos_limits::USERSPACE_ABITEST, "ABITEST");
    check!(azos_limits::USERSPACE_NTEST, "NTEST");
    check!(azos_limits::USERSPACE_NTFILES, "NTFILES");
    ceiling
};
#[cfg(feature = "mem-quota-canary")]
pub(super) const AUTORUN_PAGES: u32 = row!(true, "ABITEST", units(12));

const TABLES: u32 = units(LEVELS as usize - 1);
// Shared view frames belong to their creator. Each mapping can need a new table path.
const VIEW_MAP: u32 = if azos_limits::INSPECT { TABLES } else { 0 };
#[cfg(feature = "ipc-endpoint-canary")]
const IPC_WINDOW_PAGES: u32 = (256 << 10) / crate::memory::TOPOLOGY_PAGE as u32;
const BENCH_HEAP_PAGES: u32 = (2 << 20) / crate::memory::TOPOLOGY_PAGE as u32;
// The memory lanes map 2 MiB sixteen times, each time at new addresses, and an unmap gives back no page table.
const BENCH_SPAN_TABLES: u32 = units((40usize << 20).div_ceil(1 << (2 * azos_limits::PAGE_SHIFT - 3)));
// `spawn-100KiB-*` starts `TOOLBOX.ELF` with 100 KiB of arguments, which are the child's own pages.
const BENCH_ARGS_PAGES: u32 =
    if cfg!(feature = "vsbench-row") { units((100usize << 10).div_ceil(1 << azos_limits::PAGE_SHIFT) + 1) + TABLES } else { 0 };

pub(super) const GPIODRV_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_GPIODRV, "GPIODRV", 0);
pub(super) const REFLEX_MEM_PAGES: u32 = row!(REFLEX_ROW, "REFLEX", 0);
// The motor ring and receive buffer each own a page. The inference helper's
// stack is in .bss, but its two tensor pages are created at startup.
const COMPCLI_IO_PAGES: u32 = (2 + if azos_limits::USERSPACE_MLSRV { 2 } else { 0 }) * (units(1) + TABLES);
const COMPCLI_CAMERA_PAGES: u32 = if azos_limits::CAMERA_PIPELINE {
    units(azos_limits::FRAME_BYTES.div_ceil(1 << azos_limits::PAGE_SHIFT) as usize) + TABLES
} else {
    0
};
pub(super) const COMPCLI_MEM_PAGES: u32 = row!(COMPCLI_ROW, "COMPCLI", COMPCLI_IO_PAGES + COMPCLI_CAMERA_PAGES);
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const EPSRV_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_EPSRV, "EPSRV", 0);
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const VSSRV_MEM_PAGES: u32 = row!(VSSRV_ROW, "VSSRV", 0);
pub(super) const MLSRV_MEM_PAGES: u32 =
    row!(azos_limits::USERSPACE_MLSRV, "MLSRV", azos_limits::INFSRV_BLOB_KIB.div_ceil(4) as u32 + TABLES + loans(2));
pub(super) const BUZZDRV_MEM_PAGES: u32 = row!(BUZZDRV_ROW, "BUZZDRV", TABLES);
pub(super) const INADRV_MEM_PAGES: u32 = row!(INADRV_ROW, "INADRV", TABLES);
pub(super) const RNGDRV_MEM_PAGES: u32 = row!(RNGDRV_ROW, "RNGDRV", TABLES);
pub(super) const RTCDRV_MEM_PAGES: u32 = row!(RTCDRV_ROW, "RTCDRV", TABLES);
pub(super) const HIDDRV_MEM_PAGES: u32 = row!(HIDDRV_ROW, "HIDDRV", TABLES);
#[cfg(feature = "captest-row")]
pub(super) const CAPTEST_MEM_PAGES: u32 = row!(true, "CAPTEST", azos_limits::CAPTEST_WORK_PAGES as u32);
#[cfg(any(feature = "ipc-endpoint-canary", feature = "mem-locked-smoke"))]
pub(super) const UHELLO_MEM_PAGES: u32 =
    row!(cfg!(feature = "mem-locked-smoke") || azos_limits::USERSPACE_UHELLO, "UHELLO", 0);
#[cfg(feature = "mem-locked-refusal-canary")]
pub(super) const ABITEST_MEM_PAGES: u32 = row!(true, "ABITEST", azos_limits::AUTORUN_MEM_PAGES as u32);
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const ABICHILD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_ABICHILD, "ABICHILD", units(8) + 2 * VIEW_MAP);
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const NTEST_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_NTEST, "NTEST", units(8));
// The megabyte the short send offers, two sender stacks of four base pages, and a table path for each mapping.
#[cfg(feature = "ipc-endpoint-canary")]
const NTFILES_WORK_PAGES: u32 = (1 << 20) / crate::memory::TOPOLOGY_PAGE as u32 + units(8) + 3 * TABLES;
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const NTFILES_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_NTFILES, "NTFILES", NTFILES_WORK_PAGES);
#[cfg(feature = "ipc-endpoint-canary")]
pub(super) const IPCTEST_MEM_PAGES: u32 =
    row!(azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row"), "IPCTEST", IPC_WINDOW_PAGES + units(8));
pub(super) const VSBENCH_MEM_PAGES: u32 =
    row!(cfg!(feature = "vsbench-row"), "VSBENCH", BENCH_HEAP_PAGES + BENCH_SPAN_TABLES + units(8));
pub(super) const SH_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_SH, "SH", VIEW_MAP + units(12));
pub(super) const TOOLBOX_MEM_PAGES: u32 =
    row!(azos_limits::USERSPACE_TOOLBOX, "TOOLBOX", 2 * VIEW_MAP + units(2) + 4 + TABLES + BENCH_ARGS_PAGES);
pub(super) const COREUTIL_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_COREUTIL, "COREUTIL", 4 + TABLES);
pub(super) const POWER_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_POWER, "POWER", TABLES);
pub(super) const FLIGHT_MEM_PAGES: u32 = row!(FLIGHT_ROW, "FLIGHT", TABLES);
pub(super) const BEHAVIOR_MEM_PAGES: u32 = row!(BEHAVIOR_ROW, "BEHAVIOR", TABLES);
pub(super) const CONFIG_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_CONFIG, "CONFIG", TABLES);
pub(super) const OTA_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_OTA, "OTA", TABLES);
pub(super) const TRACECTL_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_TRACECTL, "TRACECTL", TABLES);
pub(super) const TERMD_MEM_PAGES: u32 =
    row!(azos_limits::USERSPACE_TERMD, "TERMD", (TERM_INPUT_RING as u32 + TERM_SCREEN_REGION as u32) * TABLES + TERM_ASKS_USB as u32 * VIEW_MAP);
pub(super) const NAMESD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_NAMESD, "NAMESD", 2 * VIEW_MAP);
pub(super) const DECISD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_DECISD, "DECISD", 2 * VIEW_MAP + TABLES);
pub(super) const MEMPRESS_MEM_PAGES: u32 = row!(
    azos_limits::USERSPACE_MEMPRESS && azos_limits::MM_RECLAIM_COMPRESS,
    "MEMPRESS",
    azos_limits::MM_PRESSURE_TEST_PAGES as u32 + VIEW_MAP
);
pub(super) const STRESS_MEM_PAGES: u32 = row!(STRESS_ROW, "STRESS", azos_limits::STRESS_WORK_PAGES as u32 + 2 * VIEW_MAP);
pub(super) const ACCEL_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_ACCEL, "ACCEL", units(16));
const WHY_HEAP_PAGES: u32 = units(
    azos_limits::WHY_WORK_BLOCKS * (azos_limits::USER_ALLOC_BLOCK_KB * 1024).div_ceil(1 << azos_limits::PAGE_SHIFT),
);
pub(super) const WHY_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_WHY, "WHY", WHY_HEAP_PAGES + VIEW_MAP);
pub(super) const RG_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_RG, "RG", azos_limits::RG_WORK_PAGES as u32);
pub(super) const FD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_FD, "FD", azos_limits::FD_WORK_PAGES as u32);
pub(super) const KIBI_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_KIBI, "KIBI", azos_limits::KIBI_WORK_PAGES as u32);
pub(super) const CAT_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_CAT, "CAT", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const TRUE_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_TRUE, "TRUE", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const FALSE_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_FALSE, "FALSE", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const PWD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_PWD, "PWD", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const BASENAME_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_BASENAME, "BASENAME", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const DIRNAME_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_DIRNAME, "DIRNAME", azos_limits::UUTILS_WORK_PAGES as u32);
pub(super) const UUTILS_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_UUTILS, "UUTILS", azos_limits::UUTILS_WORK_PAGES as u32);
// Its ring's page.
pub(super) const INSTALL_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_INSTALL, "INSTALL", units(4) + 2 * TABLES);
/// What the installer takes for one request (`azos_packages::service::REQUEST_MAX`; the host suite holds the two together):
/// the package, the rows of every staged one, a staged head and an index with their keys and signatures, the signed topology.
pub const PKGD_REQUEST_PAGES: u32 = {
    let signed = (azos_crypto::sig::KEY_LEN_MAX + azos_crypto::sig::SIG_LEN_MAX) / 1024;
    let (staged, meta) = (azos_limits::PKG_MAX_STAGED as usize, azos_limits::PKG_META_MAX_KB as usize);
    let texts = (staged + 2) * meta + azos_limits::TOPOLOGY_CAPS_MAX_KB as usize + azos_limits::TOPOLOGY_SCHED_MAX_KB as usize;
    // An index entry is 256 bytes, a pending upgrade 64, and every header together less than 1 KiB.
    let records = (azos_limits::PKG_INDEX_MAX_ENTRIES as usize).div_ceil(4) + (staged + 1).div_ceil(16) + 1;
    units(((azos_limits::PKG_MAX_KB as usize + texts + 2 * signed + records) * 1024).div_ceil(1 << azos_limits::PAGE_SHIFT))
};
/// Installer image, a request's memory with the table it can add, mapped views and TLS working heap.
pub const PKGD_MEM_PAGES: u32 =
    row!(PKGD_ROW, "PKGD", PKGD_REQUEST_PAGES + units(1) + azos_limits::PKGD_WORK_PAGES as u32 + VIEW_MAP + loans(1));
/// Package tool image and largest package object it can create.
pub const PKG_MEM_PAGES: u32 = row!(PKGD_ROW, "AZPKG", azos_limits::PKG_MAX_KB.div_ceil(4) as u32 + TABLES);
pub(super) const RPCSRV_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_RPCSRV, "RPCSRV", 2 * VIEW_MAP + TABLES + loans(1));
const VMMD_WORK_PAGES: u32 = units(3) + 9 + TABLES;
/// Monitor image and control mappings before adding guest RAM.
pub const VMMD_MEM_PAGES: u32 = row!(VMMD_ROW, "VMMD", VMMD_WORK_PAGES);
#[cfg(feature = "linux-abi-test")]
pub(super) const LXHELLO_MEM_PAGES: u32 = row!(LXHELLO_ROW, "LXHELLO", 6 + TABLES);
#[cfg(feature = "linux-threads-test")]
pub(super) const LXTHR_MEM_PAGES: u32 = row!(LXTHR_ROW, "LXTHR", azos_limits::LXTHR_WORK_PAGES as u32);
pub(super) const ZENOHD_MEM_PAGES: u32 = row!(ZENOH_GW_ROW, "ZENOHD", azos_limits::ZENOHD_WORK_PAGES as u32);
pub(super) const PTPD_MEM_PAGES: u32 =
    row!(PTPD_ROW, "PTPD", if PTPD_NICQ { PTPD_RING_UNITS + TABLES } else { 0 });
pub(super) const NTPD_MEM_PAGES: u32 = row!(NTPD_ROW, "NTPD", 0);
pub(super) const AUDIOD_MEM_PAGES: u32 = row!(AUDIOD_ROW, "AUDIOD", azos_limits::AUDIOD_WORK_PAGES as u32 + loans(3 * azos_limits::AUDIO_MAX_STREAMS as usize));
pub(super) const RPCQUIC_MEM_PAGES: u32 = row!(RPCQUIC_ROW, "RPCQUIC", azos_limits::RPCQUIC_WORK_PAGES as u32);
pub(super) const MCPD_MEM_PAGES: u32 = row!(MCP_BRIDGE_ROW, "MCPD", azos_limits::MCPD_WORK_PAGES as u32);
pub(super) const SSHD_MEM_PAGES: u32 = row!(SSHD_ROW, "SSHD", azos_limits::SSHD_WORK_PAGES as u32 + SSH_ASKS_USB as u32 * VIEW_MAP);
pub(super) const LOGIND_MEM_PAGES: u32 = row!(LOGIND_ROW, "LOGIND", VIEW_MAP);
pub(super) const ACPID_MEM_PAGES: u32 = row!(ACPID_ROW, "ACPID", azos_limits::ACPID_WORK_PAGES as u32 + TABLES);
pub(super) const LOGD_MEM_PAGES: u32 = row!(azos_limits::USERSPACE_LOGD, "LOGD", TABLES);
// The trusted page, event source, holder ring and spare ring.
pub(super) const INPUTD_MEM_PAGES: u32 = row!(INPUTD_ROW, "INPUTD", units(4) + TABLES);
// `azos_compositor::WINDOWS`: that crate is ring 3's (`tests/host/compositor-tests` compares the two).
const COMPOSITOR_LOANS: usize = 8;
const TRUSTED_PAGE_LOAN: usize = 1;
pub(super) const COMPOSITOR_MEM_PAGES: u32 =
    row!(COMPOSITOR_ROW, "COMPSRV", azos_limits::COMPOSITOR_SURFACE_PAGES as u32 + units(1) + 4 + 2 * TABLES + loans(COMPOSITOR_LOANS + TRUSTED_PAGE_LOAN));
pub(super) const EXT4D_MEM_PAGES: u32 = row!(EXT4D_ROW, "EXT4D", azos_limits::FS_EXT4_RING3_MEM_PAGES as u32);
pub(super) const AUDREF_MEM_PAGES: u32 = row!(AUDREF_ROW, "AUDREF", TABLES);
pub(super) const COMPMGR_MEM_PAGES: u32 = row!(COMPMGR_ROW, "COMPMGR", units(INSPECT_VIEW_PAGES_MAX));

pub(super) const CONSOLE_MEM_PAGES: u32 = match console_image() {
    Some(name) => {
        let elf = layout(name).expect(concat!(env!("AZOS_CONSOLE_IMAGE"), ": missing built console image"));
        pages(name, elf, VIEW_MAP)
            .expect(concat!(env!("AZOS_CONSOLE_IMAGE"), ": console image exceeds the configured limits"))
    }
    None => 0,
};

// The built-in monitor has at most one guest. Signed rows are checked against their own guest list at admission.
pub(super) const VMMD_BUILTIN_PAGES: u32 = row!(
    VMMD_ROW,
    "VMMD",
    VMMD_WORK_PAGES + if EXAMPLE_GUEST_ROW { azos_limits::HV_EXAMPLE_GUEST_MEM_MIB as u32 * 256 } else { 0 }
);
