// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for `crates/core/syscall/src/handlers.rs` (2,947 lines, zero
//! host coverage before this crate).
//!
//! **WHY.** About thirty handlers validate a user pointer or a length before
//! touching kernel state, and two of them have already reset the board in
//! production: `sys_munmap` zeroing the UART's PTE (guarded today by one
//! comparison around `handlers.rs:1259`), and `sys_connect` overflowing a u16
//! from an out-of-range fd (fixed with `saturating_add`, never tested).
//!
//! **Both are now reached** (`src/mmap_guards.rs`, `src/connect_guards.rs`),
//! against the real Sv39 walker rather than a model — `shims/mm` pulls
//! `crates/core/mm/src/{addr,pmm,vmm,cow,demand}.rs` in whole and backs them with
//! a leaked, page-aligned host arena, the way `tests/host/mm-tests` already does
//! for `pmm.rs`.
//!
//! **And the munmap guard turns out not to cover the incident it cites.**
//! `USER_VA_TOP` is `0x8000_0000`; the UART is at `0x1000_0000`, below it.
//! Every MMIO window sits in VPN[2] = 0, which
//! `crates/core/sched/src/process.rs:26-40` documents as *shared* between every
//! user page table and the kernel's. `munmap_of_an_mmio_address_still_
//! reaches_the_kernels_own_page_table` reproduces the board reset out of real
//! kernel code and is deliberately written to assert the broken behaviour —
//! read its doc comment before changing it.
//!
//! **The whole file is pulled in with `include!`, real code, not a copy —
//! and `include!` rather than `#[path]` specifically so the tests can sit
//! *inside* `mod handlers` and see its private items.** Two of the targets
//! under test (`errno_for_*_err`, `cap_kind_for_driver`)
//! are private `fn`s, as is `USER_VA_TOP`, which the mmap/munmap tests read
//! rather than copy. `handlers.rs` is a single 2,947-line module with a
//! dependency footprint spanning essentially every kernel subsystem (159
//! distinct `azos_*::path` references across ipc, sched, drivers, fs,
//! net, mm, arch, robot, imu, gps, sync). Compiling
//! it means every one of those names must resolve, whether or not a given
//! test exercises it — Rust compiles the whole file as one unit, and nothing
//! here modifies it.
//!
//! Everything `handlers.rs` needs to resolve is satisfied by the `shims/`
//! crates, most of which are `todo!()` stubs matching real signatures, never
//! called from a test in this crate. Several are real production code
//! pulled in with `#[path]`, not stand-ins — see each shim's own doc comment
//! for which and why. In short:
//!
//! - `shims/arch` is the real `arch-riscv64::mmu` module (pure, no
//!   RISC-V-only dependencies).
//! - `shims/net` pulls the real `ethernet`/`arp`/`checksum`/`ip`/`ipv6`/
//!   `igmp`/`dns`/`ntp`/`seq`/`tcp`/`udp`/`socket` modules, the superset
//!   `tests/host/net-tests` already proves compiles together on a host target.
//! - `shims/ipc` pulls the real `cap`/`cap_store`/`channel`/`port`/`shm`/
//!   `gpio_cap`/`i2c_cap`/`pwm_cap`/`motor_cap`/`io_ring` modules
//!   (the same trick `tests/host/cap-tests` uses for `cap.rs`), because the error
//!   enums under test in target 1 are defined inside them.
//! - `shims/mm` is `crates/core/mm` itself — see its own doc for why a model page
//!   table was rejected, and for the one thing that *is* faked on that path
//!   (`sfence.vma` and `satp`, in `shims/arch`).
//! - `shims/sched` is the exception: `copy_from_user`/`copy_to_user` are
//!   transcribed from `crates/core/sched/src/process.rs`, not pulled, because
//!   they live inside a module of RV64 assembly. The permission decision
//!   inside them is still a call into the real `vmm::translate_user`; the
//!   shim's own doc says exactly which half is which.
//!
//! A stub body is `todo!()`, never a plausible return value: a stub that
//! quietly "succeeded" would make some other test's canary un-fireable.

// `handlers.rs` names `crate::file_ops`, so the seam has to sit at this
// crate's root and not inside `mod handlers`. It is the real module: the
// trait, the installed-implementation slot and the local `cstr_to_bytes`
// that replaced the filesystem's.
// `#[path]`, not `include!`, and the exception is deliberate: the note below
// about `include!` applies to modules nested inside an already-included
// module. `file_ops` is a real file at this crate's root, and it opens with
// `//!` inner docs, which `include!` cannot carry into a `mod` block.
// The driver class crates the compiled sources name, all served by the
// one host stand-in `syscall_test_drivers`.
extern crate syscall_test_drivers as azos_drv_actuator;
extern crate syscall_test_drivers as azos_drv_base;
extern crate syscall_test_drivers as azos_drv_block;
extern crate syscall_test_drivers as azos_drv_bus;
extern crate syscall_test_drivers as azos_drv_gpio;
extern crate syscall_test_drivers as azos_drv_irqchip;
extern crate syscall_test_drivers as azos_drv_power;
extern crate syscall_test_drivers as azos_drv_sensor;
extern crate syscall_test_drivers as azos_records;
extern crate syscall_test_drivers as azos_time;
extern crate syscall_test_drivers as azos_console;
extern crate syscall_test_drivers as azos_drv_virtio;

// `handlers.rs` takes a disk call's bounce buffer from the heap
// (`alloc::vec::Vec`), as the kernel crate does.
extern crate alloc;

#[path = "../../../../crates/core/syscall/src/file_ops.rs"]
pub mod file_ops;

// The kernel's claim of a descriptor over the real table (`fd_restart_pair`). The claim names the table's crate as the kernel does.
#[cfg(test)]
extern crate self as azos_fs;
#[cfg(test)]
#[expect(dead_code, reason = "the module is the real source file; the claim's test drives part of it")]
#[path = "../../../../crates/fs/src/fd_table.rs"]
mod fd_table;
#[cfg(test)]
pub use fd_table::{fd_claim_with, FdTable};
#[cfg(test)]
#[path = "../../../../kernel/src/boot/fd_claim.rs"]
mod fd_claim;
// abitest's check of a lent child handle, run here over the handlers (`domain_cap`).
#[cfg(test)]
#[path = "../../../../userspace/tests/abitest/src/lent_wait.rs"]
mod lent_wait;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[path = "../../../../crates/core/syscall/src/linux_place.rs"]
mod linux_place;
#[cfg(test)]
mod linux_place_tests;

// Front mmap-file: the file mapping `NODE_MMAP` (and the `munmap` / `fsync`
// hooks of `handlers.rs`) call.
#[path = "../../../../crates/core/syscall/src/file_map.rs"]
pub mod file_map;
#[path = "../../../../crates/core/syscall/src/file_lease.rs"]
pub mod file_lease;
#[path = "../../../../crates/core/syscall/src/name_lease.rs"]
pub mod name_lease;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[path = "../../../../crates/core/syscall/src/fork_regions.rs"]
mod fork_regions;

// The verified-image digest cache, the real file;
// `handlers.rs` names it as `crate::image_cache` (`sys_execpath`).
#[path = "../../../../crates/core/syscall/src/image_cache.rs"]
pub mod image_cache;

// The IPC handlers live beside `handlers.rs` in `crates/core/syscall/src/ipc_handlers.rs`,
// and `dispatch.rs` names them through `crate::ipc_handlers`, so this module
// sits at the crate root too; a test module inside `mod handlers` that calls
// them imports `crate::ipc_handlers::*`. `#[path]` for the same reason as
// `file_ops`: the file opens with `//!` inner docs.
#[path = "../../../../crates/core/syscall/src/ipc_handlers.rs"]
#[allow(dead_code, reason = "The send-descriptor guard is exercised only under cfg(test)")]
pub mod ipc_handlers;

// The kernel's io_ring op table. At the crate root, where the
// kernel's `lib.rs` declares it, because it names `crate::handlers`; `#[path]`
// for the same reason as `file_ops`.
#[path = "../../../../crates/core/syscall/src/ioring_ops.rs"]
pub mod ioring_ops;

#[path = "../../../../crates/core/syscall/src/rt_socket.rs"]
pub mod rt_socket;

#[path = "../../../../crates/core/syscall/src/ioring_sqpoll.rs"]
pub mod ioring_sqpoll;

/// The refusal sites are the real file's; the recorder is the test's own, which `ioring_sqpoll.rs` reaches through `record_refusal`.
pub mod topo_sched {
    pub const SITE_SQPOLL_SHARED_HART: u8 = 4;
    pub const SITE_SQPOLL_RT_OWNER: u8 = 8;
    static REFUSALS: std::sync::Mutex<Vec<(u8, u32)>> = std::sync::Mutex::new(Vec::new());
    pub fn record_refusal(site: u8, tid: u32) {
        REFUSALS.lock().unwrap_or_else(|e| e.into_inner()).push((site, tid));
    }
    pub fn take_refusals() -> Vec<(u8, u32)> {
        std::mem::take(&mut *REFUSALS.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

#[path = "../../../../crates/core/syscall/src/denial_record.rs"]
pub mod denial_record;

#[path = "../../../../crates/core/syscall/src/sealed_range.rs"]
mod sealed_range;

// The motor-commander table the `Motor` interface notes into,
// the real file. At the crate root, where the kernel's `lib.rs` declares it.
#[path = "../../../../crates/core/devhost/src/motor_commander.rs"]
pub mod motor_commander;

// The `LinkKey` server. At the crate root, same reason as
// the motor server: it names `crate::handlers::{E_CONTAINED, note_typed_denial}`
// too. `#[path]`, not `include!`, for the same reason as `file_ops`.
#[path = "../../../../crates/core/syscall/src/link_key.rs"]
pub mod link_key;

#[path = "../../../../crates/core/syscall/src/ipc_deadline.rs"]
pub mod ipc_deadline;
#[path = "../../../../crates/core/syscall/src/ipc_fast_gate.rs"]
pub mod ipc_fast_gate;
#[path = "../../../../crates/core/syscall/src/ipc_path_count.rs"]
pub mod ipc_path_count;
// The interfaces the kernel hosts (D6 part A): the dispatcher and the
// `Entropy` server. At the crate root, same reason as
// `link_key`: they name `crate::handlers::{E_CONTAINED, note_typed_denial_for}`.
#[path = "../../../../crates/core/syscall/src/khost.rs"]
pub mod khost;
// The device hosts' crate (`crates/core/devhost`): its files at this crate's
// root, named as the kernel's crates name them (`azos_devhost::caller`).
extern crate self as azos_devhost;
#[path = "../../../../crates/core/devhost/src/caller.rs"]
pub mod caller;
#[path = "../../../../crates/core/devhost/src/row.rs"]
pub mod row;
#[path = "../../../../crates/core/devhost/src/hosted_deadline.rs"]
pub mod hosted_deadline;
// The kernel installs the dispatcher's recorder as the device hosts' denial
// sink at boot (`kernel/src/boot/seams.rs`); here the sink is that call, and
// the real sink is `devhost_denial`, tested on its own.
#[path = "../../../../crates/core/devhost/src/denial.rs"]
pub mod devhost_denial;
#[cfg(test)]
mod devhost_denial_tests;
#[cfg(test)]
#[expect(dead_code, reason = "The uninstalled-device fixture supplies only the host's missing driver hooks")]
mod devhost_uninstalled;
pub mod denial {
    pub fn recorded(tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) -> bool {
        crate::handlers::note_typed_denial_recorded(tid, kind, e)
    }
    pub fn note(tid: u32, kind: azos_abi::cap::CapType, e: azos_caps::cap::CapError) {
        let _ = recorded(tid, kind, e);
    }
    pub fn untyped(kind: azos_abi::cap::CapType, resource: u32, need_write: bool) {
        crate::handlers::record_cap_denial(kind, resource, need_write)
    }
    pub use crate::devhost_denial::{durable_bucket, receipt};
}
#[path = "../../../../crates/core/syscall/src/entropy.rs"]
pub mod entropy;
// The clock discipline's kernel side and the `Clock` interface (the dispatcher
// and the timer tick name it).
#[path = "../../../../crates/core/syscall/src/clock.rs"]
pub mod clock;
// The `Net` interface (the resolver and the SNTP client's state).
#[path = "../../../../crates/core/devhost/src/net_host.rs"]
pub mod net_host;
// The `Display` interface (the framebuffer's connector, modes, claim and
// present).
#[path = "../../../../crates/core/devhost/src/display.rs"]
pub mod display;
// The `Sound` interface (the virtio-sound device's streams), over the model
// of the device in `shims/drivers`.
#[path = "../../../../crates/core/devhost/src/sound_host.rs"]
pub mod sound_host;
// The `Adc` interface (the board's converter), over the ADS1115 stand-in in
// `shims/drivers`.
// The batch pass is reached from `devices::pump` only with `board-io`.
#[cfg_attr(not(feature = "board-io"), expect(dead_code, reason = "The host retains ADC entry points without the board I/O dispatch"))]
#[path = "../../../../crates/core/devhost/src/adc_host.rs"]
pub mod adc_host;
// The `MemCtl` interface (volatile memory objects).
#[path = "../../../../crates/core/syscall/src/memctl.rs"]
pub mod memctl;
// The `Keys` interface (the keystore the kernel hosts).
#[path = "../../../../crates/core/syscall/src/keys.rs"]
pub mod keys;
// The kernel's check of an SSH key login's signature, which `keys` asks for.
#[path = "../../../../crates/core/syscall/src/first_user.rs"]
pub mod first_user;
#[path = "../../../../crates/core/syscall/src/login_proof.rs"]
mod login_proof;
// `SYS_SCHEDCTL`, the real file, over the scheduler shim's priorities.
#[path = "../../../../crates/core/syscall/src/schedctl.rs"]
pub mod schedctl;
// The envelope rule of the `mic` and `cam` effects.
#[path = "../../../../crates/core/devhost/src/effect.rs"]
pub mod effect;
// The write gate of an I2C or SPI device the topology marks as an actuator.
#[path = "../../../../crates/core/devhost/src/bus_actuator.rs"]
pub mod bus_actuator;
// The safe state of a periodic row whose bus output went stale.
#[path = "../../../../crates/core/devhost/src/bus_stale.rs"]
pub mod bus_stale;
// The `Volume` interface (the check of a mounted volume, by hand).
#[path = "../../../../crates/core/devhost/src/volume_host.rs"]
pub mod volume_host;
// The `Frame` interface and the frame class's pool.
#[cfg(feature = "camera")]
#[path = "../../../../crates/core/devhost/src/frame_host.rs"]
pub mod frame_host;
#[path = "../../../../crates/core/syscall/src/power.rs"]
pub mod power;
#[path = "../../../../crates/core/syscall/src/power_assert.rs"]
pub mod power_assert;
// The flight/behavior/config/OTA typed calls, the real file.
#[path = "../../../../crates/core/syscall/src/families.rs"]
pub mod families;
// D6 part A: the `Gpio`, `I2c` and `Pwm` interfaces, the real file.
#[path = "../../../../crates/core/devhost/src/devices.rs"]
pub mod devices;
// D6 part A: the `Motor` interface, the real file.
#[path = "../../../../crates/core/devhost/src/motor_host.rs"]
pub mod motor_host;
// The `Authority` interface, the real file.
#[path = "../../../../crates/core/devhost/src/authority_host.rs"]
pub mod authority_host;
#[path = "../../../../crates/core/devhost/src/sensor_host.rs"]
pub mod sensor_host;
// The stand-in for the robot crates that `use-robot` off selects (generic image).
#[cfg(not(feature = "use-robot"))]
#[path = "../../../../crates/core/devhost/src/no_robot.rs"]
pub mod no_robot;
#[path = "../../../../crates/core/devhost/src/block_host.rs"]
pub mod block_host;
// The kernel tracer's control call (632), the real file.
#[path = "../../../../crates/core/syscall/src/trace_ctl.rs"]
pub mod trace_ctl;
// Dead client: the module-token table, the real
// file, and its exit release.
#[path = "../../../../crates/core/syscall/src/module_tokens.rs"]
pub mod module_tokens;
// The pure justification `DOMAIN_MODULE_VERIFY` adds with Kconfig
// `LX_MODULE_MAP_PER_ID`, the real file.
#[path = "../../../../crates/core/syscall/src/module_map.rs"]
pub mod module_map;
// The module window (`SYS_MO_MAP` with `MAP_FIXED_NOREPLACE`), the real
// file: `handlers.rs` names `crate::module_window`.
#[path = "../../../../crates/core/syscall/src/module_window.rs"]
pub mod module_window;

#[cfg(test)]
mod motor_commander_tests {
    use crate::motor_commander::Commanders;

    /// A wheel left turning names its commander; a stop (by anyone) clears
    /// it; a refused write changes nothing; the commander's exit takes
    /// exactly the wheels it still names, once, and never a wheel another
    /// task took over.
    #[test]
    fn an_exiting_commander_takes_only_the_wheels_it_left_turning() {
        let c: Commanders<4> = Commanders::new();
        c.note(0, 40, Some(30));
        c.note(1, 40, Some(50));
        c.note(2, 40, Some(20));
        c.note(3, 40, None);
        assert_eq!(c.commander(3), 0, "a refused write named a commander");
        c.note(1, 41, Some(10));
        c.note(2, 42, Some(0));
        assert_eq!(c.commander(2), 0, "a stopped wheel still names a commander");
        assert_eq!(c.release(40), 0b0001, "wheel 0 only: 1 was taken over, 2 stopped");
        assert_eq!(c.release(40), 0, "a second exit took the wheels again");
        assert_eq!(c.commander(1), 41);
        assert_eq!(c.release(0), 0, "TID 0 names no task");
        c.note(9, 40, Some(30));
        assert_eq!(c.release(40), 0, "an out-of-range wheel was noted");
    }
}

#[cfg(test)]
mod module_tokens_tests {
    use crate::module_tokens::Tokens;

    /// A task that exits holding a token frees its slot at once: the next
    /// four tasks each get a free slot and nobody's token is evicted, and
    /// the dead task's TID, reused, cannot map with the old token. Canary
    /// `module-token-leak-canary` (no release): the dead token still holds
    /// its slot and a fourth live task evicts one of the others.
    #[test]
    fn a_dead_tasks_token_is_released_at_exit() {
        let mut t: Tokens<4> = Tokens::new();
        let dead = t.grant(10, 0x11, 3, 0);
        assert_eq!(t.release_all(10), 1, "the exiting task's token was not released");
        assert_eq!(t.live_of(10), 0);
        // Four live servers verify: with the dead token gone, all four fit.
        let mut slots = [0usize; 4];
        for (k, tid) in [20u32, 21, 22, 23].iter().enumerate() {
            slots[k] = t.grant(*tid, 0x21 + 2 * k as u32, 1, 0);
        }
        for (k, tid) in [20u32, 21, 22, 23].iter().enumerate() {
            assert_eq!(t.live_of(*tid), 1, "tid {} lost its token to an eviction", tid);
            assert_eq!(t.take(slots[k] + 1, *tid, 0x21 + 2 * k as u32), Some((1, 0)));
        }
        // A reused TID 10 never inherits the dead token.
        assert_eq!(t.take(dead + 1, 10, 0x11), None);
    }

    /// The token is one-shot and bound to its task and nonce.
    #[test]
    fn a_token_is_one_shot_and_bound_to_its_task() {
        let mut t: Tokens<4> = Tokens::new();
        let s = t.grant(7, 0x31, 2, 5) + 1;
        assert_eq!(t.take(s, 8, 0x31), None, "another task used the token");
        assert_eq!(t.take(s, 7, 0x33), None, "a wrong nonce was accepted");
        assert_eq!(t.take(0, 7, 0x31), None);
        assert_eq!(t.take(5, 7, 0x31), None);
        assert_eq!(t.take(s, 7, 0x31), Some((2, 5)), "the token lost its module row");
        assert_eq!(t.take(s, 7, 0x31), None, "the token was used twice");
        assert_eq!(t.release_all(7), 0, "a consumed token is not live");
    }
}

#[cfg(test)]
mod module_table_tests {
    use crate::module_tokens::{verdict, Verdict};

    const A: [u8; 32] = [0xa1; 32];
    const B: [u8; 32] = [0xb2; 32];
    /// The shape `tools/build/module_hashes.py` writes: `(8.3 name, SHA-256)`.
    const TABLE: &[(&str, [u8; 32])] = &[("LXBASE.KO", A), ("XZ_DEC.KO", B)];

    /// A module outside the build-time table is refused, whatever its bytes:
    /// with a digest nobody lists, with the digest of a listed module, under
    /// a name that only resembles a row's, and against an empty table. Canary
    /// `module-unlisted-canary` (a name with no row is admitted, as a second
    /// root of trust would make it): the first assertion goes red.
    #[test]
    fn a_ko_outside_the_table_is_refused() {
        assert_eq!(verdict(TABLE, b"EXTRA.KO", &[0x5a; 32]), Verdict::NoEntry, "a module outside the table was admitted");
        assert_eq!(verdict(TABLE, b"EXTRA.KO", &A), Verdict::NoEntry, "a listed module's digest admitted another name");
        for near in [&b"LXBASE"[..], b"LXBASE.K", b"LXBASE.KO\0", b"lxbase.ko", b"LXBASE.KO "] {
            assert_eq!(verdict(TABLE, near, &A), Verdict::NoEntry, "{:?} matched the LXBASE.KO row", near);
        }
        assert_eq!(verdict(&[], b"LXBASE.KO", &A), Verdict::NoEntry, "an empty table admitted a module");
    }

    /// A listed name is admitted only with its own row's digest.
    #[test]
    fn a_listed_ko_needs_its_own_digest() {
        assert_eq!(verdict(TABLE, b"LXBASE.KO", &A), Verdict::Listed);
        assert_eq!(verdict(TABLE, b"XZ_DEC.KO", &B), Verdict::Listed);
        assert_eq!(verdict(TABLE, b"XZ_DEC.KO", &A), Verdict::DigestNotInTable, "another row's digest was accepted");
        let mut flipped = B;
        flipped[31] ^= 1;
        assert_eq!(verdict(TABLE, b"XZ_DEC.KO", &flipped), Verdict::DigestNotInTable);
    }
}

#[cfg(test)]
mod module_map_tests {
    use crate::module_map::{justified, load_order, PinRefusal, Pins, Row};

    /// The shape `tools/build/module_hashes.py` writes, dependencies first: two
    /// USB leaves sharing a library over the base, a net leaf over the base, a
    /// test leaf with no dependency, and a module nobody names.
    const MAP: &[Row] = &[
        ("LXBASE.KO", "-", &[]),
        ("LIB.KO", "-", &["LXBASE.KO"]),
        ("HID_X.KO", "usb", &["LIB.KO"]),
        ("HID_Y.KO", "usb", &["LXBASE.KO"]),
        ("NET_A.KO", "net", &["LXBASE.KO"]),
        ("LXTEST.KO", "lxskel", &[]),
        ("STRAY.KO", "-", &[]),
    ];

    /// A leaf an admitted device wants, and what it needs, are admitted; a
    /// leaf nothing wants, another class's leaf, a module nobody names and a
    /// name the map does not list are not. Canary `module-unjustified-canary`
    /// (a listed module is admitted whatever the devices say): the refusals
    /// below go red.
    #[test]
    fn a_module_no_admitted_device_justifies_is_refused() {
        assert!(justified(MAP, "usb", &["HID_X.KO"], "HID_X.KO"), "the wanted leaf");
        assert!(!justified(MAP, "usb", &["HID_X.KO"], "HID_Y.KO"), "a leaf of the class no device wants was admitted");
        assert!(!justified(MAP, "usb", &[], "HID_X.KO"), "with no admitted device nothing is justified");
        assert!(!justified(MAP, "usb", &["NET_A.KO"], "NET_A.KO"), "a leaf of another class counts for this one");
        assert!(!justified(MAP, "usb", &["HID_X.KO"], "STRAY.KO"), "a module no leaf needs was admitted");
        assert!(!justified(MAP, "usb", &["HID_X.KO"], "GONE.KO"), "a name outside the map was admitted");
        assert!(!justified(MAP, "usb", &["GONE.KO"], "GONE.KO"));
        assert!(!justified(MAP, "net", &["HID_X.KO"], "HID_X.KO"), "a leaf wanted under the wrong class was admitted");
    }

    /// What a wanted leaf needs is admitted, through any number of levels,
    /// and nothing it does not need.
    #[test]
    fn what_a_wanted_leaf_needs_is_admitted_through_every_level() {
        for dep in ["LIB.KO", "LXBASE.KO"] {
            assert!(justified(MAP, "usb", &["HID_X.KO"], dep), "{dep} is a dependency of HID_X.KO");
        }
        assert!(justified(MAP, "usb", &["HID_Y.KO"], "LXBASE.KO"));
        assert!(!justified(MAP, "usb", &["HID_Y.KO"], "LIB.KO"), "HID_Y.KO does not need LIB.KO");
        assert!(justified(MAP, "usb", &["HID_X.KO", "HID_Y.KO"], "HID_Y.KO"), "two devices, two leaves");
        assert!(justified(MAP, "lxskel", &["LXTEST.KO"], "LXTEST.KO"), "a leaf with no dependency");
    }

    /// The list a server loads: dependencies first, the admitted devices' leaves
    /// only, or with no device list the whole class.
    #[test]
    fn the_load_order_is_dependencies_first_for_the_wanted_leaves_or_the_whole_class() {
        let mut out = [""; 16];
        let n = load_order(MAP, "usb", Some(&["HID_X.KO"]), &mut out).unwrap();
        assert_eq!(&out[..n], ["LXBASE.KO", "LIB.KO", "HID_X.KO"], "one leaf and what it needs");
        let n = load_order(MAP, "usb", Some(&["HID_Y.KO", "HID_X.KO"]), &mut out).unwrap();
        assert_eq!(&out[..n], ["LXBASE.KO", "LIB.KO", "HID_X.KO", "HID_Y.KO"], "map order, each once");
        assert_eq!(load_order(MAP, "usb", Some(&[]), &mut out), Some(0), "no admitted device, no module");
        let n = load_order(MAP, "usb", None, &mut out).unwrap();
        assert_eq!(&out[..n], ["LXBASE.KO", "LIB.KO", "HID_X.KO", "HID_Y.KO"], "the whole class, without STRAY.KO");
        let n = load_order(MAP, "lxskel", None, &mut out).unwrap();
        assert_eq!(&out[..n], ["LXTEST.KO"]);
    }

    /// A list that does not fit is refused whole: never the base without the
    /// leaf it is for (dependencies come first, so a cut drops the leaf). A
    /// list that fits exactly is whole. Canary `module-list-cut-canary` (the
    /// list is cut where it is full): the refusals go red.
    #[test]
    fn a_module_list_that_does_not_fit_is_refused_whole() {
        let mut three = [""; 3];
        assert_eq!(load_order(MAP, "usb", Some(&["HID_X.KO"]), &mut three), Some(3), "exactly full is whole");
        assert_eq!(three, ["LXBASE.KO", "LIB.KO", "HID_X.KO"]);
        assert_eq!(load_order(MAP, "usb", None, &mut three), None, "four modules in three places were cut");
        let mut two = [""; 2];
        assert_eq!(load_order(MAP, "usb", Some(&["HID_X.KO"]), &mut two), None, "the leaf was dropped and its base kept");
        let names: Vec<&'static str> = (0..crate::module_map::MAX_MODULES + 1).map(|i| &*Box::leak(format!("M{i}.KO").into_boxed_str())).collect();
        let big: Vec<Row> = names.iter().map(|n| (*n, "x", &[] as &[&str])).collect();
        let mut out = [""; 128];
        assert_eq!(load_order(&big, "x", None, &mut out), None, "an oversized map listed modules");
    }

    /// With the per-device option a task serves one leaf: the second is refused
    /// whatever the devices want, what the first needs stays admitted, and the
    /// pin goes with the task. Without it (`justified` alone) both load.
    /// Canary `module-pin-canary` (the pin is not kept): the refusal goes red.
    #[test]
    fn a_server_serves_one_device_and_the_pin_goes_with_the_task() {
        let both = ["HID_X.KO", "HID_Y.KO"];
        let mut pins = Pins::<4>::new();
        assert_eq!(pins.permit(7, MAP, "usb", &both, "LXBASE.KO"), Ok(()), "a dependency pins nothing");
        assert_eq!(pins.permit(7, MAP, "usb", &both, "HID_Y.KO"), Ok(()), "the first leaf");
        assert_eq!(pins.permit(7, MAP, "usb", &both, "HID_X.KO"), Err(PinRefusal::OtherLeaf), "a second leaf for one server");
        assert_eq!(pins.permit(7, MAP, "usb", &both, "LIB.KO"), Err(PinRefusal::OtherLeaf), "what only the other leaf needs");
        assert_eq!(pins.permit(7, MAP, "usb", &both, "LXBASE.KO"), Ok(()), "what the pinned leaf needs");
        assert_eq!(pins.permit(8, MAP, "usb", &both, "HID_X.KO"), Ok(()), "another server, another device");
        pins.release(7);
        assert_eq!(pins.permit(7, MAP, "usb", &both, "HID_X.KO"), Ok(()), "a task that exited left its pin behind");
        assert_eq!(pins.permit(9, MAP, "usb", &both, "STRAY.KO"), Err(PinRefusal::Unjustified), "justification still applies");
        // Without the option every wanted leaf loads: the rule is `justified` alone.
        assert!(justified(MAP, "usb", &both, "HID_X.KO") && justified(MAP, "usb", &both, "HID_Y.KO"));
    }

    /// A pin table with no free slot refuses a new leaf, never admits it, and
    /// says that it is full rather than that nothing justifies the leaf.
    #[test]
    fn a_full_pin_table_refuses_a_new_leaf() {
        let mut pins = Pins::<1>::new();
        assert_eq!(pins.permit(1, MAP, "usb", &["HID_X.KO"], "HID_X.KO"), Ok(()));
        assert_eq!(pins.permit(2, MAP, "usb", &["HID_Y.KO"], "HID_Y.KO"), Err(PinRefusal::NoPin));
        assert_eq!(pins.permit(2, MAP, "usb", &["HID_Y.KO"], "LXBASE.KO"), Ok(()));
    }

    /// A dependency cycle the build refuses must still terminate, and a map
    /// longer than the closure's table justifies nothing.
    #[test]
    fn a_cycle_ends_and_an_oversized_map_admits_nothing() {
        const CYCLE: &[Row] = &[("A.KO", "x", &["B.KO"]), ("B.KO", "-", &["A.KO"])];
        assert!(justified(CYCLE, "x", &["A.KO"], "B.KO"));
        assert!(!justified(CYCLE, "y", &["A.KO"], "B.KO"));
        let names: Vec<&'static str> = (0..crate::module_map::MAX_MODULES + 1).map(|i| &*Box::leak(format!("M{i}.KO").into_boxed_str())).collect();
        let big: Vec<Row> = names.iter().map(|n| (*n, "x", &[] as &[&str])).collect();
        assert!(!justified(&big, "x", &[names[0]], names[0]), "an oversized map admitted a module");
    }
}

// The per-task vDSO page and the native futex calls. A
// sibling of `link_key` for the same reason; `#[path]`, not `include!`.
#[path = "../../../../crates/core/syscall/src/vdso_notify.rs"]
pub mod vdso_notify;
// The launch check `SYS_SPAWN_EX` and the Linux `execve` share; names
// `crate::handlers::durable_bucket`.
#[path = "../../../../crates/core/syscall/src/exec_grant.rs"]
pub mod exec_grant;

// The ops of a device. At the crate root, same reason as `motor_cmd`: it names
// `crate::handlers`. `#[path]`, not `include!`, for the same reason as `file_ops`.
#[path = "../../../../crates/core/syscall/src/mmio.rs"]
pub mod mmio;

// The physical ranges `DEVICE_MMIO_MAP`, `SYS_RING_SETUP` and the vDSO page
// lend to the caller; names `crate::handlers::mmap_place_shared`.
#[path = "../../../../crates/core/syscall/src/phys_map.rs"]
pub mod phys_map;

// `DEVICE_IOPORT_ENABLE`, which `invoke.rs` dispatches a `ty::IOPORT` handle to.
#[path = "../../../../crates/core/syscall/src/ioport.rs"]
pub mod ioport;

// `SYS_SLEEP_UNTIL` and the kernel-context sleep helpers `handlers.rs` waits with
// (`crate::sleep::wait_until_ms`). At the crate root, where the
// kernel's `lib.rs` declares it; `#[path]`, not `include!`, for the same
// reason as `file_ops`.
// `SYS_SPAWN_EX`'s endpoint entries: the checks and the move
// (`spawn_handoff_tests`). At the crate root, where the kernel's `lib.rs`
// declares it.
#[path = "../../../../crates/core/syscall/src/spawn_handoff.rs"]
pub mod spawn_handoff;
// `SYS_CAP_INFO`'s lookup of an endpoint right by the endpoint's name
// (`named_cap_tests`).
#[path = "../../../../crates/core/syscall/src/named_cap.rs"]
pub mod named_cap;
#[path = "../../../../crates/core/syscall/src/net_cap.rs"]
pub mod net_cap;
// The pressure service's victim lookup (`CAP_INFO_VICTIM`), called by `caps.rs`.
#[path = "../../../../crates/core/syscall/src/victim_cap.rs"]
pub mod victim_cap;

#[path = "../../../../crates/core/syscall/src/sleep.rs"]
pub mod sleep;

// `SYS_INVOKE`, the real entry (`crates/core/syscall/src/invoke.rs`), with the
// real `SyscallOut` its replies travel in. The dispatcher it names its output
// type through is not compiled here, so `dispatch` re-exports the output type
// alone; the terminal server's `ushell` ops and the module ops are not reached
// by the refusals the invoke tests drive (`invoke_guards.rs`), and the stubs
// below answer a marker so a test can tell "reached the op" from a refusal.
#[path = "../../../../crates/core/syscall/src/syscall_out.rs"]
pub mod syscall_out;
pub mod dispatch {
    pub use crate::syscall_out::SyscallOut;
}
pub mod ushell {
    /// What every stub answers: a value no refusal produces.
    pub const REACHED: i64 = 777;
    pub fn sys_console_wait(_a: u64, _b: u64, _c: u64, _d: u64) -> i64 { REACHED }
    /// The waits' helpers `handlers::sys_domain_wait` sleeps with.
    pub fn ms_ticks(ms: u64) -> u64 { ms }
    pub fn park_until(_deadline: u64) {}
    pub fn stop_requested() -> bool { true }
    /// The `(caller, Domain)` the last give-up reached the supervisor's hook with.
    pub static GAVE_UP: std::sync::Mutex<Option<(u32, u32)>> = std::sync::Mutex::new(None);
    pub fn sys_sup_give_up(caller: u32, dead: u32) -> i64 {
        *GAVE_UP.lock().unwrap_or_else(|e| e.into_inner()) = Some((caller, dead));
        REACHED
    }
}
#[path = "../../../../crates/core/syscall/src/invoke.rs"]
#[allow(dead_code, reason = "The host invokes the entry and its device dispatch only under cfg(test)")]
pub mod invoke;
// The `QUEUE_NICQ_*` ops `invoke` dispatches a `ty::NIC_QUEUE` handle to.
#[path = "../../../../crates/core/syscall/src/nicq.rs"]
pub mod nicq;
// `mint` is called by `sys_spawn_ex`, which is not hosted here: the tests call it.
#[path = "../../../../crates/core/syscall/src/domain_cap.rs"]
#[allow(dead_code, reason = "The domain handle operations are exercised only under cfg(test)")]
pub mod domain_cap;
// `mint` is called by `sys_thread_create`, which is not hosted here: the tests call it.
#[path = "../../../../crates/core/syscall/src/thread_cap.rs"]
#[expect(dead_code, reason = "The harness mounts thread-capability minting without the kernel thread creator")]
pub mod thread_cap;
// `NODE_SWAP_ON` and `NODE_SWAP_OFF`: `invoke` dispatches a `ty::SWAP` handle to it and `caps` queries it.
#[path = "../../../../crates/core/syscall/src/swap_ctl.rs"]
pub mod swap_ctl;
// The handle family: `SYS_CAP_INFO` is driven directly (the dispatch is a stand-in).
#[path = "../../../../crates/core/syscall/src/caps.rs"]
#[cfg_attr(not(test), expect(dead_code, reason = "The harness drives capability queries without the full dispatch table"))]
pub mod caps;

// `handlers.rs`'s `sys_fork` names `crate::foreign_fork`. The real file
// needs the topology and the cap store; the sched shim's
// `sys_fork_impl_hooked` never runs its hook, so this is never reached.
#[cfg(feature = "personality-foreign")]
pub mod foreign_fork {
    pub(crate) fn child_setup(_parent: u32, _child: u32) -> Result<(), azos_abi::error::Status> {
        todo!("not reached: the sched shim never runs a fork's before_release hook")
    }
}

pub mod seed_row {
    pub use azos_sched::seed_row::row_of;
}

#[cfg(any(test, fuzzing))]
pub use handlers::fuzz_invoke;

#[path = "../../../../crates/core/syscall/src/exec_bounce.rs"]
mod exec_bounce;

mod handlers {
    #![expect(dead_code, unused_imports, reason = "The hosted dispatcher retains kernel helpers outside the exercised syscall paths")]
    include!("../../../../crates/core/syscall/src/handlers.rs");

    // `include!`, not `#[path]`: a `mod x;` file-module nested inside a
    // module that itself came from `include!` (not a real file) resolves
    // its directory from the *module path* (`src/handlers/`), which does
    // not exist on disk. `include!`'s path is resolved relative to the
    // physical file it appears in (`src/lib.rs` -> `src/`) regardless of
    // module nesting, so it finds these siblings directly.
    #[cfg(any(test, fuzzing))]
    mod harness {
        use super::*;
        include!("harness.rs");
    }

    #[cfg(test)]
    mod mmap_guards {
        use super::*;
        include!("mmap_guards.rs");
    }

    #[cfg(test)]
    mod uaccess_race {
        use super::*;
        include!("uaccess_race.rs");
    }

    #[cfg(test)]
    mod uaccess_copy {
        use super::*;
        include!("uaccess_copy.rs");
    }

    #[cfg(test)]
    mod uaccess_typed {
        use super::*;
        include!("uaccess_typed.rs");
    }

    #[cfg(test)]
    mod futex_shm_race {
        use super::*;
        include!("futex_shm_race.rs");
    }

    #[cfg(test)]
    mod futex_one_look {
        use super::*;
        include!("futex_one_look.rs");
    }

    #[cfg(test)]
    mod futex_under_table {
        use super::*;
        include!("futex_under_table.rs");
    }

    #[cfg(test)]
    mod uaccess_mmio {
        use super::*;
        include!("uaccess_mmio.rs");
    }

    #[cfg(test)]
    mod demand_paging {
        use super::*;
        include!("demand_paging.rs");
    }

    #[cfg(test)]
    mod budget_sites {
        use super::*;
        include!("budget_sites.rs");
    }

    #[cfg(test)]
    mod brk_heap {
        use super::*;
        include!("brk_heap.rs");
    }

    #[cfg(test)]
    mod aspace_life {
        use super::*;
        include!("aspace_life.rs");
    }

    #[cfg(test)]
    mod table_promised {
        use super::*;
        include!("table_promised.rs");
    }

    #[cfg(test)]
    mod module_window_tests {
        use super::*;
        include!("module_window_tests.rs");
    }

    #[cfg(test)]
    mod mmap_file {
        use super::*;
        include!("mmap_file.rs");
        include!("file_fault_cover.rs");
        include!("file_contain.rs");
    }

    #[cfg(test)]
    mod mmap_hint {
        use super::*;
        include!("mmap_hint.rs");
    }

    #[cfg(test)]
    mod pagecache_hooks {
        use super::*;
        include!("pagecache_hooks.rs");
    }

    #[cfg(test)]
    mod age_table {
        use super::*;
        include!("age_table.rs");
    }

    #[cfg(test)]
    mod mprotect_reclaim {
        use super::*;
        include!("mprotect_reclaim.rs");
    }

    #[cfg(test)]
    mod pte_truth {
        use super::*;
        include!("pte_truth.rs");
    }

    #[cfg(test)]
    mod fork_clone {
        use super::*;
        include!("fork_clone.rs");
    }

    #[cfg(test)]
    mod relro_seal {
        use super::*;
        include!("relro_seal.rs");
    }

    #[cfg(test)]
    mod phys_ranges {
        use super::*;
        include!("phys_ranges.rs");
    }

    #[cfg(test)]
    mod leaf_table_walkers {
        use super::*;
        include!("leaf_table_walkers.rs");
    }

    #[cfg(test)]
    mod thp_vmm {
        use super::*;
        include!("thp_vmm.rs");
    }

    #[cfg(test)]
    mod anon_runs {
        use super::*;
        include!("anon_runs.rs");
    }

    #[cfg(test)]
    mod kernel_range_unmap {
        use super::*;
        include!("kernel_range_unmap.rs");
    }

    #[cfg(test)]
    mod connect_guards {
        use super::*;
        include!("connect_guards.rs");
    }

    #[cfg(test)]
    mod errno {
        use super::*;
        include!("errno.rs");
    }

    #[cfg(any(test, fuzzing))]
    mod invoke_guards {
        use super::*;
        include!("invoke_guards.rs");
    }

    // Entry of `tests/fuzz/syscall-fuzz` and its replay.
    #[cfg(any(test, fuzzing))]
    mod fuzz_invoke_support {
        pub(super) use super::invoke_guards::{console_cap, put_desc, ring3, SCRATCH};
        pub(super) use super::harness::serial;
        pub(super) use azos_abi::cap::CapPerms;
        pub(super) use azos_abi::error::Status;
        pub(super) use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_SUBREAPER, DOMAIN_UPTIME, INVOKE_REGS, LOG_CONSOLE_WRITE};
        pub(super) use azos_abi::ipc_msg::MsgDesc;
        pub(super) use azos_abi::syscall_nr::SUBREAPER_GET;
        pub(super) const SELF: u64 = DOMAIN_SELF.to_wire();
    }
    #[cfg(any(test, fuzzing))]
    pub mod fuzz_invoke {
        use super::*;
        include!("fuzz_invoke.rs");
    }

    #[cfg(test)]
    mod fs_protocol {
        use super::*;
        include!("fs_protocol.rs");
    }

    #[cfg(test)]
    mod socket_gate {
        use super::*;
        include!("socket_gate.rs");
    }


    #[cfg(test)]
    mod raw_input_guards {
        use super::*;
        include!("raw_input_guards.rs");
    }

    #[cfg(test)]
    mod ipc_deadline_tests {
        use super::*;
        include!("ipc_deadline_tests.rs");
    }

    #[cfg(test)]
    mod receipt_page {
        use super::*;
        include!("receipt_page.rs");
    }

    #[cfg(test)]
    mod b4 {
        use super::*;
        include!("b4.rs");
    }

    #[cfg(test)]
    mod cap_denial_record {
        use super::*;
        include!("cap_denial_record.rs");
    }

    #[cfg(test)]
    mod cap_revoke {
        use super::*;
        include!("cap_revoke.rs");
    }

    #[cfg(all(test, feature = "use-robot"))]
    mod hw_cap_guards {
        use super::*;
        include!("hw_cap_guards.rs");
    }

    #[cfg(test)]
    mod block_guards {
        use super::*;
        include!("block_guards.rs");
    }

    #[cfg(test)]
    mod file_ops_seam {
        use super::*;
        include!("file_ops_seam.rs");
    }

    #[cfg(test)]
    mod authority_guards {
        use super::*;
        include!("authority_guards.rs");
    }

    #[cfg(all(test, feature = "use-robot"))]
    mod motor_guards {
        use super::*;
        include!("motor_guards.rs");
    }

    #[cfg(all(test, feature = "use-robot"))]
    mod device_guards {
        use super::*;
        include!("device_guards.rs");
    }

    #[cfg(test)]
    mod h3_hosts {
        use super::*;
        include!("h3_hosts.rs");
    }

    #[cfg(test)]
    mod khost_table {
        use super::*;
        include!("khost_table.rs");
    }

    #[cfg(test)]
    mod nicq_tests {
        use super::*;
        include!("nicq_tests.rs");
    }

    #[cfg(test)]
    mod taskinfo_layout {
        use super::*;
        include!("taskinfo_layout.rs");
    }

    #[cfg(test)]
    mod file_caps {
        use super::*;
        include!("file_caps.rs");
    }

    #[cfg(test)]
    mod handle_mask {
        use super::harness::serial;
        use azos_abi::cap::{ty, CapPerms};
        use azos_abi::syscall_nr::{CAP_INFO_LOOKUP, CAP_INFO_QUERY};
        use azos_caps::cap::targets::Port;
        use azos_caps::cap_store;
        use crate::caps;
        use crate::dispatch::SyscallOut;

        #[test]
        fn returned_handle_opens_in_domain() {
            let _g = serial();
            let a = 12501;
            let b = 12502;
            for (tid, slot) in [(a, 51), (b, 52)] {
                ipc_task_pool::shim_bind(tid, slot);
                cap_store::reset(tid);
            }
            azos_sched::set_current_task_tid(a);
            let ha = cap_store::grant::<Port>(a, CapPerms::READ, 1).unwrap().raw();
            let hb = cap_store::grant::<Port>(b, CapPerms::READ, 1).unwrap().raw();
            assert_eq!(ha, hb);
            let mut out = SyscallOut::new();
            let returned = caps::sys_cap_info(0, CAP_INFO_LOOKUP, u64::from(ty::PORT.raw()), 1, &mut out);
            assert!(returned > 0);
            let word = returned as u64;
            assert_eq!(caps::open_handle(a, word), Ok(ha));
            if azos_limits::CAP_HANDLE_MASK {
                assert_ne!(word, ha.to_wire());
                azos_sched::set_current_task_tid(b);
                assert_eq!(
                    caps::sys_cap_info(word, CAP_INFO_QUERY, 0, 0, &mut out),
                    azos_abi::error::Status::CapStale.to_syscall_ret()
                );
            }
        }

        #[test]
        fn received_handle_matches_receiver() {
            let _g = serial();
            let a = 12503;
            let b = 12504;
            for (tid, slot) in [(a, 51), (b, 52)] {
                ipc_task_pool::shim_bind(tid, slot);
                cap_store::reset(tid);
            }
            let h = cap_store::grant::<Port>(a, CapPerms::RW_DELEGATE, 1).unwrap().raw();
            let moved = cap_store::move_cap(a, b, h, Some(CapPerms::READ)).unwrap();
            let word = caps::seal_cap_desc(b, moved).handle;
            assert_eq!(caps::open_handle(b, word), Ok(moved));
            if azos_limits::CAP_HANDLE_MASK {
                assert_ne!(caps::open_handle(a, word), Ok(moved));
            }
        }
    }

    #[cfg(test)]
    mod io_run {
        use super::*;
        include!("io_run.rs");
    }

    #[cfg(test)]
    mod send_run {
        use super::*;
        include!("send_run.rs");
    }

    #[cfg(test)]
    mod endpoint_close {
        use super::*;
        include!("endpoint_close.rs");
    }

    #[cfg(test)]
    mod socket_caps {
        use super::*;
        include!("socket_caps.rs");
    }

    #[cfg(test)]
    mod net_caps {
        use super::*;
        include!("net_caps.rs");
    }

    #[cfg(test)]
    mod socket_move {
        use super::*;
        include!("socket_move.rs");
    }

    #[cfg(test)]
    mod socket_window {
        use super::*;
        include!("socket_window.rs");
    }

    #[cfg(test)]
    mod file_move {
        use super::*;
        include!("file_move.rs");
    }

    #[cfg(test)]
    mod mcast_caps {
        use super::*;
        include!("mcast_caps.rs");
    }

    #[cfg(all(test, feature = "use-robot"))]
    mod unit6_contain {
        use super::*;
        include!("unit6_contain.rs");
    }

    #[cfg(test)]
    mod image_cache_tests {
        use super::*;
        include!("image_cache_tests.rs");
    }

    #[cfg(test)]
    mod exec_bounce_pool {
        use super::*;
        include!("exec_bounce_pool.rs");
    }

    #[cfg(test)]
    mod image_frames_tests {
        use super::*;
        include!("image_frames_tests.rs");
    }

    #[cfg(test)]
    mod image_binding {
        use super::*;
        include!("image_binding.rs");
    }

    #[cfg(test)]
    mod exec_grant_tests {
        use super::*;
        include!("exec_grant_tests.rs");
    }

    #[cfg(test)]
    mod swap_ctl_tests {
        use super::*;
        include!("swap_ctl_tests.rs");
    }

    #[cfg(test)]
    mod personality_authority {
        include!("personality_authority.rs");
    }

    #[cfg(test)]
    mod fd_restart_pair {
        include!("fd_restart_pair.rs");
    }

    #[cfg(test)]
    mod relro_kept_path {
        include!("relro_kept_path.rs");
    }

    #[cfg(test)]

    #[cfg(test)]

    #[cfg(test)]
    mod typed_ipc {
        use super::*;
        include!("typed_ipc.rs");
    }

    #[cfg(test)]
    mod rights {
        use super::*;
        include!("rights.rs");
    }

    #[cfg(test)]
    mod subtree_policy {
        use super::*;
        include!("subtree_policy.rs");
    }

    #[cfg(test)]
    mod spawn_handoff_tests {
        use super::*;
        include!("spawn_handoff_tests.rs");
    }

    #[cfg(test)]
    mod named_cap_tests {
        use super::*;
        include!("named_cap_tests.rs");
    }

    #[cfg(test)]
    mod pledge {
        use super::*;
        include!("pledge.rs");
    }

    #[cfg(test)]
    mod domain_cap {
        use super::*;
        include!("domain_cap.rs");
    }

    #[cfg(test)]
    mod stop_reason {
        use super::*;
        include!("stop_reason.rs");
    }

    #[cfg(test)]
    mod thread_cap {
        use super::*;
        include!("thread_cap.rs");
    }

    #[cfg(all(test, feature = "use-robot"))]
    mod ioring_ops_guards {
        use super::*;
        include!("ioring_ops_guards.rs");

        mod ring_setup {
            include!("ring_setup.rs");
        }

        mod rt_socket {
            use super::*;
            include!("ioring_rt_socket.rs");
        }

        mod window {
            use super::*;
            include!("ioring_window.rs");
        }

        mod buf_rights {
            use super::*;
            include!("ioring_buf_rights.rs");
        }

        mod socket_window {
            use super::*;
            include!("ioring_socket_window.rs");
        }

        mod rt_blocks {
            use super::*;
            include!("ioring_rt_blocks.rs");
        }

        mod block_due {
            use super::*;
            include!("ioring_block_due.rs");
        }

        mod rt_sqpoll {
            use super::*;
            include!("ioring_rt_sqpoll.rs");
        }
    }

    #[cfg(test)]
    mod seccomp_deny_kill {
        use super::*;
        include!("seccomp_deny_kill.rs");
    }

    #[cfg(test)]
    mod link_key_guards {
        use super::*;
        include!("link_key_guards.rs");
    }

    #[cfg(test)]
    mod entropy_guards {
        use super::*;
        include!("entropy_guards.rs");
    }

    #[cfg(test)]
    mod clock_guards {
        use super::*;
        include!("clock_guards.rs");
    }

    #[cfg(test)]
    mod net_guards {
        use super::*;
        include!("net_guards.rs");
    }

    #[cfg(test)]
    mod display_guards {
        use super::*;
        include!("display_guards.rs");
    }

    #[cfg(test)]
    mod sound_guards {
        use super::*;
        include!("sound_guards.rs");
    }

    #[cfg(test)]
    mod keys_guards {
        use super::*;
        include!("keys_guards.rs");
    }

    #[cfg(test)]
    mod memctl_guards {
        use super::*;
        include!("memctl_guards.rs");
    }

    #[cfg(test)]
    mod volume_guards {
        use super::*;
        include!("volume_guards.rs");
    }

    #[cfg(all(test, feature = "camera"))]
    mod frame_guards {
        use super::*;
        include!("frame_guards.rs");
    }

    #[cfg(test)]
    mod power_guards {
        use super::*;
        include!("power_guards.rs");
    }

    #[cfg(test)]
    mod power_assert_guards {
        use super::*;
        include!("power_assert_guards.rs");
    }

    #[cfg(test)]
    mod family_guards {
        use super::*;
        include!("family_guards.rs");
    }

    #[cfg(test)]
    mod process_wait {
        use super::*;
        include!("process_wait.rs");
    }

    #[cfg(test)]
    mod exit_note {
        use super::*;
        include!("exit_note.rs");
    }

    #[cfg(test)]
    mod socket_ownership {
        use super::*;
        include!("socket_ownership.rs");
    }

    #[cfg(test)]
    mod info_forwarders {
        use super::*;
        include!("info_forwarders.rs");
    }

    #[cfg(test)]
    mod fs_stubs {
        use super::*;
        include!("fs_stubs.rs");
    }

    #[cfg(test)]
    mod mmio_map {
        use super::*;
        include!("mmio_map.rs");
    }

    // The timer interrupt's CPU-time charge (`vdso_notify.rs`).
    #[cfg(test)]
    mod vdso_tick {
        include!("vdso_tick.rs");
    }

    #[cfg(test)]
    mod vdso_cpus {
        use super::*;
        include!("vdso_cpus.rs");
    }

    // The native futex calls' edge (`vdso_notify.rs`).
    #[cfg(test)]
    mod futex_calls {
        use super::*;
        include!("futex_calls.rs");
    }

    #[cfg(test)]
    mod irq_route {
        use super::*;
        include!("irq_route.rs");
    }

    // The cold-restart supervisor.
    #[cfg(test)]
    mod driver_supervise {
        use super::*;
        include!("driver_supervise.rs");
    }

    // The tree capability mkdir/unlink/rmdir/rename/truncate need.
    #[cfg(test)]
    mod name_lease_tests {
        use super::*;
        include!("name_lease.rs");
    }

    #[cfg(test)]
    mod fs_tree_caps {
        use super::*;
        include!("fs_tree_caps.rs");
    }

    // `NODE_SUBDIR` and `Role::Dir`: a subdirectory handle minted beneath a
    // directory held, lent to a child at spawn.
    #[cfg(test)]
    mod subdir_caps {
        use super::*;
        include!("subdir_caps.rs");
    }

    // `sys_accept` waits on the counter, not on a count
    // of yields.
    #[cfg(test)]
    mod yield_waits {
        use super::*;
        include!("yield_waits.rs");
    }

    // The warrant `SYS_SCHEDCTL` checks (D6 part A).
    #[cfg(test)]
    mod time_guards {
        use super::*;
        include!("time_guards.rs");
    }

    // The `Sensor` interface the kernel hosts (D6 part A).
    #[cfg(all(test, feature = "use-robot"))]
    mod sensor_guards {
        use super::*;
        include!("sensor_guards.rs");
    }

    // The robot sensors' vDSO bind, once per build of the domain: its file is
    // the one test the suite also runs without `use-robot` (the generic image).
    #[cfg(test)]
    mod sensor_bind {
        use super::*;
        include!("sensor_bind.rs");
    }
}

// The table `dispatch.rs` builds from its arms. `dispatch.rs` itself
// is never compiled here, so the macro is pulled alone and driven on
// arms of every shape the dispatch uses.
#[cfg(test)]
#[path = "../../../../crates/core/syscall/src/syscall_table.rs"]
mod syscall_table;

#[cfg(test)]
mod dispatch_table;
