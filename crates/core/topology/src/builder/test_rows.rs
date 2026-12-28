// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rows only a test or bench kernel carries, as data: one entry per row with its image,
//! scheduling, grants, budget and the build condition that puts it in the topology.
//! [`push`] declares the enabled rows of a slot in table order.

use super::*;
use crate::types::PersonalityId;

/// Where `fill_default_minimal` declares a row. A row is pushed after the rows before its slot,
/// so no index another row holds moves.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// After the autorun and device rows, before the board service registry rows.
    Servers,
    /// After the rows of the gate's other programs, before the user shell.
    Probe,
    /// After the rows of the programs the shell starts under a gate feature, before the children.
    Programs,
    /// After every other row, before the console program.
    Children,
}

/// How a row gets its class and priority.
#[derive(Clone, Copy)]
pub enum Sched {
    /// A class by name, and a priority.
    Fixed(&'static [u8], u8),
    /// The `autorun` row's: the program still gets its grants from that row.
    OfAutorun,
}

/// A grant added once the row is pushed, when `when` holds in this build.
#[derive(Clone, Copy)]
pub struct GatedCap {
    /// The build condition.
    pub when: bool,
    /// The grant.
    pub cap: CapSpec<'static>,
}

/// A row of a test or bench kernel.
#[derive(Clone, Copy)]
pub struct TestRow {
    /// Where the row is declared.
    pub slot: Slot,
    /// Whether this build carries it.
    pub enabled: bool,
    /// The gate feature that adds the row, or `-` when the configuration does.
    pub feature: &'static str,
    /// The personality of the row; none leaves the native one.
    pub abi: Option<PersonalityId>,
    /// Whether the shell holds the right to start the image in a build that enables the row.
    pub shell_grant: bool,
    /// Whether the row receives a directory with its start (`FS_SUBDIR_CAPS`).
    pub receives_dir: bool,
    /// The endpoints a spawner may lend it at the start, by name.
    pub receives: &'static [MaybeStr<'static>],
    /// The image, which `SYS_SPAWN_EX` looks the row up by.
    pub image: &'static [u8],
    /// Its class and priority.
    pub sched: Sched,
    /// Its grants.
    pub caps: &'static [CapSpec<'static>],
    /// Grants it holds only in some builds, added after the ones above, in order.
    pub gated: &'static [GatedCap],
    /// Frame budget in topology pages; none leaves the row unlimited.
    pub mem_pages: Option<u32>,
    /// Live instances; none leaves the one of a row without the field.
    pub instances: Option<u16>,
}


/// Live `ABICHILD.ELF` processes at once: a process tree (`tree`, an orphan and its sentinel) holds three, a spawn
/// that follows a child's exit can overlap its teardown.
#[cfg(feature = "ipc-endpoint-canary")]
const ABICHILD_INSTANCES: u16 = 8;

/// Phase A needs the parent, its heartbeat and eight clients. Leave room for children from
/// preceding phases whose teardown overlaps the next start.
#[cfg(feature = "ipc-endpoint-canary")]
const IPCTEST_INSTANCES: u16 = 16;

/// `EPSRV.ELF` claims the demo endpoint (`READ`); the `autorun` row holds `WRITE` on it. One row
/// per image: an image that serves only sometimes cannot be expressed, and a draft that let one
/// decide at runtime hung as the client, where it accepted with nobody to call it.
#[cfg(feature = "ipc-endpoint-canary")]
const EPSRV_CAPS: &[CapSpec<'static>] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_DEMO), transfer: false, actuator: false, ops: 0,
}];

/// The benchmark's server: `vsbench`'s IPC lane needs a peer that capabilities can address, and a
/// forked child holds none.
#[cfg(feature = "ipc-endpoint-canary")]
const VSSRV_CAPS: &[CapSpec<'static>] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::READ,
    target: MaybeStr::from_bytes(RESOURCE_ENDPOINT_BENCH), transfer: false, actuator: false, ops: 0,
}];

#[cfg(feature = "ipc-endpoint-canary")]
const ABICHILD_PLAIN: [CapSpec<'static>; 3] = [
    CapSpec {
        kind: CapKind::Node,
        perms: CapPerms::EXEC,
        target: MaybeStr::from_bytes(TASK_ABICHILD_IMAGE), transfer: false, actuator: false, ops: 0,
    },
    // It moves a file it opened to its parent, which only a folder that may be lent lets it do.
    ROOT_LENT,
    ENTROPY_READ,
];
/// With the introspection regions: the task list an orphan watches its adoption in.
#[cfg(feature = "ipc-endpoint-canary")]
const ABICHILD_VIEWED: [CapSpec<'static>; 6] = [
    ABICHILD_PLAIN[0],
    ABICHILD_PLAIN[1],
    ABICHILD_PLAIN[2],
    TASK_VIEW_CAP,
    INSPECT_PUBLIC_CAP,
    INSPECT_ADMIN_CAP,
];
#[cfg(feature = "ipc-endpoint-canary")]
const ABICHILD_CAPS: &[CapSpec<'static>] = if azos_limits::INSPECT && azos_limits::INSPECT_ADMIN_PAGES != 0 {
    &ABICHILD_VIEWED as &[CapSpec<'static>]
} else {
    &ABICHILD_PLAIN as &[CapSpec<'static>]
};

/// Ring-3 port I/O (`abitest`'s `check_ioports`): port 0x300, the ISA prototype card's, nothing behind it on QEMU,
/// and the DMA page register 0x80, which the kernel refuses to mint. Only where the build has a port space that
/// holds them, and only with the refusal canaries so a board topology grants no port to a test image.
#[cfg(feature = "ipc-endpoint-canary")]
const ABICHILD_GATED: &[GatedCap] = &[
    // `abichild`'s datagram echo, the other end of `abitest`'s UDP checks.
    GatedCap { when: true, cap: NET_PORT },
    GatedCap {
        when: cfg!(feature = "cap-refusal-canary") && azos_limits::X86_IOPORT_BITMAP_PORTS > 0x300,
        cap: CapSpec {
            kind: CapKind::Device,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"ioport.768.1"), transfer: false, actuator: false, ops: 0,
        },
    },
    GatedCap {
        when: cfg!(feature = "cap-refusal-canary")
            && azos_limits::X86_IOPORT_BITMAP_PORTS > 0x80
            && !azos_limits::DMA_RING3_WITHOUT_IOMMU,
        cap: CapSpec {
            kind: CapKind::Device,
            perms: CapPerms::RW,
            target: MaybeStr::from_bytes(b"ioport.128.1"), transfer: false, actuator: false, ops: 0,
        },
    },
    GatedCap {
        when: cfg!(feature = "abichild-fat-row"),
        cap: FAT_RW,
    },
];

/// Live `NTEST.ELF` children at once: a check holds at most two, and a spawn that follows a child's end can overlap
/// its teardown.
#[cfg(feature = "ipc-endpoint-canary")]
const NTEST_INSTANCES: u16 = 6;

/// One below the `autorun` row, which serves `endpoint.ntest` to the children of `NTEST.ELF`, `IPCTEST.ELF` and `ABITEST.ELF`
/// (`Topology::server_not_above_client`).
#[cfg(feature = "ipc-endpoint-canary")]
const NTEST_CHILD_PRIORITY: u8 = AUTORUN_PRIORITY + 1;

/// The badged call right on the parent's meeting point, never a grant of the row's own.
#[cfg(feature = "ipc-endpoint-canary")]
const NTEST_RECEIVES: &[MaybeStr<'static>] = &[MaybeStr::from_bytes(b"ntest")];

/// The `time` warrant of the scheduling checks' children (`SYS_SCHEDCTL`): the parent, the `autorun` row, holds none.
#[cfg(feature = "ipc-endpoint-canary")]
const NTEST_CAPS: &[CapSpec<'static>] = &[CapSpec {
    kind: CapKind::Endpoint,
    perms: CapPerms::WRITE,
    target: MaybeStr::from_bytes(RESOURCE_TIME), transfer: false, actuator: false, ops: 0,
}];

/// Kernel memory (KiB) of a row of `pages` whose frames run out first: what a row that declares none gets, and for every page
/// the most it can bring, a page table (4 KiB) or a memory object's header (its holder rows are the larger part).
pub const fn frames_first_kmem_kib(pages: u32) -> u32 {
    azos_limits::KMEM_DEFAULT_KIB as u32
        + pages / azos_limits::KMEM_DEFAULT_PAGES_DIV as u32
        + pages * (4 + azos_limits::MAX_MEMOBJ_HOLDERS as u32 / 8)
}

/// Live `NTFILES.ELF` children at once: the four tasks of the file race, and a teardown each can overlap.
#[cfg(feature = "ipc-endpoint-canary")]
const NTFILES_INSTANCES: u16 = 8;

/// The directory of the boot volume the FAT32 checks write; the test images carry it empty (`mk/images.mk`).
#[cfg(feature = "ipc-endpoint-canary")]
const NTFILES_FAT_TREE: &[u8] = b"/fat/NTEST.D";

/// What the file and stream checks need and nothing above it: no root directory, the two write trees, and the ports they listen on
/// and dial. The address is the node's own, which no row knows, so the ports alone are the limit.
#[cfg(feature = "ipc-endpoint-canary")]
const NTFILES_CAPS: &[CapSpec<'static>] = &[
    scratch(b"/tmp/ntest.d"),
    CapSpec::folder(NTFILES_FAT_TREE, DirRights::WORK),
    net_grant(b"connect>*:7340-7342+listen:7340-7341"),
];

#[cfg(any(feature = "linux-abi-test", feature = "linux-threads-test"))]
const fn budget(pages: u32) -> Option<u32> {
    if pages == 0 { None } else { Some(pages) }
}

/// Every test and bench row, in the order its slot declares them.
///
/// Servers sit one priority above their client (`Topology::server_not_above_client`). `UHELLO.ELF`
/// and `ABICHILD.ELF` take the class and priority of the `autorun` row their parent runs under, so
/// a parent that polls for them does not out-rank them; a child holds its image, a stack and the
/// pages one mode touches, and admission pays for every instance of the row. `IPCTEST.ELF` has no
/// row in a kernel that carries `vsbench-row`: the 16 instances of one and the twice counted forking
/// row of the other overflow the 128 MiB of a gate boot together.
pub const TEST_ROWS: &[TestRow] = &[
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Servers,
        enabled: EPSRV_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: &[],
        image: TASK_EPSRV_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, AUTORUN_SERVER_PRIORITY),
        caps: EPSRV_CAPS,
        gated: &[],
        mem_pages: Some(EPSRV_MEM_PAGES),
        instances: None,
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Servers,
        enabled: VSSRV_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: &[],
        image: TASK_VSSRV_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, AUTORUN_SERVER_PRIORITY),
        caps: VSSRV_CAPS,
        gated: &[],
        mem_pages: Some(VSSRV_MEM_PAGES),
        instances: None,
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Probe,
        enabled: !cfg!(feature = "mem-locked-smoke") && UHELLO_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: &[],
        image: TASK_UHELLO_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, AUTORUN_PRIORITY),
        caps: &[],
        gated: &[],
        mem_pages: Some(UHELLO_MEM_PAGES),
        instances: None,
    },
    #[cfg(feature = "linux-abi-test")]
    TestRow {
        slot: Slot::Programs,
        enabled: LXHELLO_ROW,
        feature: "linux-abi-test",
        abi: Some(PersonalityId::LINUX),
        shell_grant: true,
        receives_dir: azos_limits::FS_SUBDIR_CAPS,
        receives: &[],
        image: TASK_LXHELLO_IMAGE,
        sched: Sched::Fixed(NAME_BEST_EFFORT, TOOL_PRIORITY),
        caps: LXHELLO_CAPS,
        gated: &[],
        mem_pages: budget(LXHELLO_MEM_PAGES),
        instances: Some(LINUX_FORK_INSTANCES_TEST),
    },
    #[cfg(feature = "linux-threads-test")]
    TestRow {
        slot: Slot::Programs,
        enabled: LXTHR_ROW,
        feature: "linux-threads-test",
        abi: Some(PersonalityId::LINUX),
        shell_grant: true,
        receives_dir: azos_limits::FS_SUBDIR_CAPS,
        receives: &[],
        image: TASK_LXTHR_IMAGE,
        sched: Sched::Fixed(NAME_BEST_EFFORT, TOOL_PRIORITY),
        caps: &[LXTHR_SCRATCH, ROOT_LENT],
        gated: &[],
        mem_pages: budget(LXTHR_MEM_PAGES),
        instances: Some(LXTHR_INSTANCES),
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Children,
        enabled: ABICHILD_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: NTEST_RECEIVES,
        image: TASK_ABICHILD_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, NTEST_CHILD_PRIORITY),
        caps: ABICHILD_CAPS,
        gated: ABICHILD_GATED,
        mem_pages: Some(ABICHILD_MEM_PAGES),
        instances: Some(ABICHILD_INSTANCES),
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Children,
        enabled: azos_limits::USERSPACE_IPCTEST && !cfg!(feature = "vsbench-row"),
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: NTEST_RECEIVES,
        image: TASK_IPCTEST_IMAGE,
        sched: Sched::Fixed(NAME_BEST_EFFORT, SERVICE_PRIORITY),
        caps: &[],
        gated: &[],
        mem_pages: Some(IPCTEST_MEM_PAGES),
        instances: Some(IPCTEST_INSTANCES),
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Children,
        enabled: NTEST_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: NTEST_RECEIVES,
        image: TASK_NTEST_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, NTEST_CHILD_PRIORITY),
        caps: NTEST_CAPS,
        gated: &[],
        mem_pages: Some(NTEST_MEM_PAGES),
        instances: Some(NTEST_INSTANCES),
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Children,
        enabled: azos_limits::USERSPACE_SDKTEST && azos_limits::FS_SUBDIR_CAPS,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: true,
        receives: &[],
        image: b"SDKDIR.ELF",
        sched: Sched::OfAutorun,
        caps: &[ENTROPY_READ],
        gated: &[],
        mem_pages: Some(AUTORUN_PAGES),
        instances: None,
    },
    #[cfg(feature = "ipc-endpoint-canary")]
    TestRow {
        slot: Slot::Children,
        enabled: NTFILES_MEM_PAGES != 0,
        feature: "ipc-endpoint-canary",
        abi: None,
        shell_grant: false,
        receives_dir: false,
        receives: &[],
        image: TASK_NTFILES_IMAGE,
        sched: Sched::Fixed(NAME_SOFT_RT, NTEST_CHILD_PRIORITY),
        caps: NTFILES_CAPS,
        gated: &[],
        mem_pages: Some(NTFILES_MEM_PAGES),
        instances: Some(NTFILES_INSTANCES),
    },
];

/// Declare the enabled rows of `slot`.
pub(super) fn push(topo: &mut Topology<'static>, slot: Slot) {
    for row in TEST_ROWS.iter().filter(|r| r.enabled && r.slot == slot) {
        let (class, priority) = match row.sched {
            Sched::Fixed(class, priority) => (MaybeStr::from_bytes(class), priority),
            Sched::OfAutorun => {
                let autorun = topo
                    .find_task(&MaybeStr::from_bytes(TASK_AUTORUN))
                    .expect("default_minimal_topology: no autorun row");
                (autorun.class_name, autorun.priority)
            }
        };
        topo.push_task(MaybeStr::from_bytes(row.image), class, priority, row.caps)
            .expect("default_minimal_topology: test row push failed");
        for g in row.gated.iter().filter(|g| g.when) {
            assert!(
                topo.extend_task_caps(&MaybeStr::from_bytes(row.image), core::slice::from_ref(&g.cap)),
                "default_minimal_topology: test row grant"
            );
        }
        if let Some(pages) = row.mem_pages {
            assert!(topo.set_last_task_mem_pages(pages), "default_minimal_topology: test row memory");
            // `NTEST.ELF` counts the objects that fit by the pages it may still be charged, the one ledger it can read.
            #[cfg(feature = "ipc-endpoint-canary")]
            if row.image == TASK_NTEST_IMAGE {
                assert!(topo.set_last_task_kmem_kib(frames_first_kmem_kib(pages)), "default_minimal_topology: test row kernel memory");
            }
        }
        if let Some(n) = row.instances {
            assert!(topo.set_last_task_instances(n), "default_minimal_topology: test row instances");
        }
        #[cfg(all(feature = "sqpoll-bench", feature = "ipc-endpoint-canary"))]
        if row.image == TASK_ABICHILD_IMAGE {
            topo.set_last_task_sqpoll_idle_ms(7);
        }
        if row.receives_dir {
            assert!(topo.set_last_task_receives_dir(true), "default_minimal_topology: test row directory");
        }
        topo.set_last_task_receives(row.receives).expect("default_minimal_topology: test row receives");
        if let Some(abi) = row.abi {
            topo.set_last_task_abi(abi).expect("default_minimal_topology: a test row's personality");
        }
    }
}
