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
//! A copy of user memory takes a buffer, never an address and a length. This must not compile:
//!
//! ```compile_fail,E0308
//! let at: *mut u8 = core::ptr::null_mut();
//! let _ = azos_mm::uaccess::copy_in(0, at, 0);
//! ```
//!
//! The control, which must:
//!
//! ```no_run
//! let at: &mut [u8] = &mut [0; 8];
//! let _ = azos_mm::uaccess::copy_in(0, at, 0);
//! ```
//!
//! A chunk of slots leaves its object as a page with one owner. While a slot of the space is lent, none can be taken:
//!
//! ```compile_fail,E0502
//! use azos_mm::{anon_obj, aspace::Space};
//! fn read_after_free(space: &mut Space, pin: &mut anon_obj::Owned) -> Option<u64> {
//!     let slot = space.anon_at(0)?.1.slot(0)?;
//!     anon_obj::free_chunk(0, anon_obj::take_chunk(space, pin, 0)?);
//!     Some(slot.load(core::sync::atomic::Ordering::Relaxed))
//! }
//! ```
//!
//! And one that was freed is gone:
//!
//! ```compile_fail,E0382
//! use azos_mm::{anon_obj, aspace::Space};
//! fn free_twice(space: &mut Space, pin: &mut anon_obj::Owned) -> Option<()> {
//!     let chunk = anon_obj::take_chunk(space, pin, 0)?;
//!     anon_obj::free_chunk(0, chunk);
//!     Some(anon_obj::free_chunk(0, chunk))
//! }
//! ```
//!
//! The clearing walk cannot take storage while one of its own slot borrows is live:
//!
//! ```compile_fail,E0502
//! use azos_mm::{anon_obj, aspace::Space};
//! fn take_under_a_reader(space: &mut Space, pin: &mut anon_obj::Owned) -> Option<u64> {
//!     let word = pin.slot(0)?;
//!     anon_obj::free_chunk(0, anon_obj::take_chunk(space, pin, 0)?);
//!     Some(word.load(core::sync::atomic::Ordering::Relaxed))
//! }
//! ```
//!
//! The control for the three, which must compile:
//!
//! ```no_run
//! use azos_mm::{anon_obj, aspace::Space};
//! fn read_then_free(space: &mut Space, pin: &mut anon_obj::Owned) -> Option<u64> {
//!     let seen = space.anon_at(0)?.1.slot(0)?.load(core::sync::atomic::Ordering::Relaxed);
//!     anon_obj::free_chunk(0, anon_obj::take_chunk(space, pin, 0)?);
//!     Some(seen)
//! }
//! ```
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
//! - `shims/sched` is a stand-in: it says which task runs. The copies of that
//!   task's memory are the real `azos_mm::uaccess`.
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
#[cfg(test)]
#[macro_use]
#[path = "../../host_skip.rs"]
mod host_skip;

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

#[path = "../../../../crates/core/syscall/src/io_bounce.rs"]
pub(crate) mod io_bounce;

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
// The ring page the kernel's boot tests write as its owner (`ring_page_tests`).
#[cfg(test)]
#[path = "../../../../kernel/src/smokes/ring_page.rs"]
mod ring_page;
// The pages of x86_64's user shadow stacks and their charge (`shstk_charge`).
#[cfg(test)]
#[path = "../../../../kernel/src/entry/x86_64/ext/shstk.rs"]
mod shstk;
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
#[path = "../../../../crates/core/syscall/src/dir_gate.rs"]
mod dir_gate;
#[path = "../../../../crates/core/syscall/src/folder_ops.rs"]
mod folder_ops;
#[path = "../../../../crates/core/syscall/src/ending.rs"]
pub mod ending;
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
#[path = "../../../../crates/core/syscall/src/fork_regions.rs"]
mod fork_regions;

// The verified-image digest cache, the real file;
// `handlers.rs` names it as `crate::image_cache` (`sys_execpath`).
#[path = "../../../../crates/core/syscall/src/image_cache.rs"]
pub mod image_cache;
#[path = "../../../../crates/core/syscall/src/image_by_name.rs"]
pub mod image_by_name;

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
#[path = "../../../../crates/core/syscall/src/acting_for.rs"]
mod acting_for;
#[cfg(test)]
mod acting_for_tests;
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
#[path = "../../../../crates/core/syscall/src/device_answer.rs"]
pub mod device_answer;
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
// The way of a pin, a channel or a bus device the topology marks to the effect gate.
#[path = "../../../../crates/core/devhost/src/output_gate.rs"]
pub mod output_gate;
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
/// `kcall::call_named_badged` over the servers a test installs: `ipc_v2`, which blocks the caller, is not compiled here.
pub mod kcall {
    use azos_abi::ipc_msg::MsgDesc;

    pub enum Purpose {
        Act,
    }
    pub type Serve = fn(name: &[u8], badge: u32, msg: &mut MsgDesc) -> Result<(), i64>;
    pub static SERVE: std::sync::Mutex<Option<Serve>> = std::sync::Mutex::new(None);

    pub fn call_named_badged(name: &[u8], purpose: Purpose, badge: u32, msg: &mut MsgDesc) -> Result<(), i64> {
        let Purpose::Act = purpose;
        let serve = *SERVE.lock().unwrap_or_else(|e| e.into_inner());
        serve.map_or(Err(azos_abi::error::Status::Refused.to_syscall_ret()), |f| f(name, badge, msg))
    }
}
#[path = "../../../../crates/core/syscall/src/suspend_notice.rs"]
pub mod suspend_notice;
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
// What becomes of a host whose module text is not the signed one, the real file.
#[path = "../../../../crates/core/syscall/src/module_postreloc.rs"]
pub mod module_postreloc;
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
    use crate::module_tokens::{as_caller, holder, Holder, Tokens};
    use azos_sync::SpinLock;
    use std::cell::Cell;

    type Table = Tokens<usize, 4>;

    /// Host `n`: a Domain of one process.
    fn host(n: u32) -> Holder {
        Holder { process: n, domain: n, space: 0x9000 + n as usize }
    }

    /// A host that exits holding a token frees its slot at once: the next four
    /// hosts each get a slot, and the old token maps nothing. Canary
    /// `module-token-leak-canary` (no release): the dead token still holds its
    /// slot and a fourth live host is refused one.
    #[test]
    fn a_dead_hosts_token_is_released_at_exit() {
        let mut t = Table::new();
        let dead = t.grant(host(10), 0x11, 3, 0).unwrap();
        assert_eq!(t.release(11), 0, "another host's exit took the token");
        assert_eq!(t.release(10), 1, "the exiting host's token was not released");
        assert!(!t.holds(host(10)));
        for n in 20..24 {
            assert!(t.grant(host(n), 0x21 + 2 * n, 1, 0).is_some(), "host {n} has no slot");
        }
        assert_eq!(t.take(dead + 1, host(10), 0x11), None, "a dead token was accepted");
    }

    /// The token is one-shot and bound to its nonce.
    #[test]
    fn a_token_is_one_shot() {
        let mut t = Table::new();
        let s = t.grant(host(7), 0x31, 2, 5).unwrap() + 1;
        assert_eq!(t.take(s, host(7), 0x33), None, "a wrong nonce was accepted");
        assert_eq!(t.take(0, host(7), 0x31), None);
        assert_eq!(t.take(5, host(7), 0x31), None);
        assert_eq!(t.take(s, host(7), 0x31), Some((2, 5)), "the token lost its record");
        assert_eq!(t.take(s, host(7), 0x31), None, "the token was used twice");
        assert_eq!(t.release(7), 0, "a consumed token is not live");
    }

    /// Canary `module-receipt-cross-domain-canary`: the Domain is not compared.
    #[test]
    fn another_domain_is_refused_the_token() {
        let mut t = Table::new();
        let who = host(7);
        let s = t.grant(who, 0x31, 2, 5).unwrap() + 1;
        let other = Holder { process: 8, domain: 8, ..who };
        assert_eq!(t.take(s, other, 0x31), None, "another Domain used the token");
        assert!(!t.holds(other), "another Domain may place in the window");
        assert_eq!(t.take(s, who, 0x31), Some((2, 5)), "the refused attempt spent the token");
    }

    /// A driver swap puts the successor in the old server's Domain, in its own
    /// address space: what the old one verified is not the successor's, and
    /// each holds its own. Canary `module-receipt-any-space-canary`: the space
    /// is not compared.
    #[test]
    fn a_swapped_in_server_is_refused_the_old_ones_token() {
        let mut t = Table::new();
        let old = host(7);
        let new = Holder { process: 8, space: 0xa000, ..old };
        let s = t.grant(old, 0x41, 2, 1).unwrap() + 1;
        assert!(!t.holds(new), "the successor may place by the old server's token");
        assert_eq!(t.take(s, new, 0x41), None, "the successor used the old server's token");
        let n = t.grant(new, 0x43, 1, 0).unwrap() + 1;
        assert_eq!(t.take(s, old, 0x41), Some((2, 1)), "the successor's verify took the old server's token");
        assert_eq!(t.take(n, new, 0x43), Some((1, 0)));
    }

    /// Every slot taken: one more host is told so, and no live token is lost.
    /// Its own token a host may replace. Canary `module-receipt-evict-canary`:
    /// one is evicted, so any host can end another's load.
    #[test]
    fn a_full_table_refuses_and_evicts_nobody() {
        let mut t = Table::new();
        let slots: Vec<usize> = (1..5).map(|n| t.grant(host(n), 0x51 + 2 * n, 1, 0).unwrap()).collect();
        assert_eq!(t.grant(host(5), 0x71, 1, 0), None, "a full table took one more");
        assert_eq!(t.grant(host(2), 0x73, 9, 3), Some(slots[1]), "a host replaces its own");
        assert_eq!(t.take(slots[1] + 1, host(2), 0x73), Some((9, 3)));
        for n in [1u32, 3, 4] {
            assert_eq!(t.take(slots[n as usize - 1] + 1, host(n), 0x51 + 2 * n), Some((1, 0)), "host {n} lost its token");
        }
    }

    /// Two threads of one process: what one verifies the other may map, and
    /// both hold one token. A task in no Domain, or with no address space of
    /// its own, holds none. Canary `module-receipt-by-tid-canary`: the token is
    /// its verifier's alone.
    #[test]
    fn another_thread_of_the_host_finishes_the_load() {
        const DOMAIN: u32 = 0x1_0003;
        let (first, second) = (holder(41, 41, DOMAIN, Some(0x9000)).unwrap(), holder(42, 41, DOMAIN, Some(0x9000)).unwrap());
        let mut t = Table::new();
        let s = t.grant(first, 0x81, 2, 1).unwrap() + 1;
        assert!(t.holds(second), "the window is shut to the host's other thread");
        assert_eq!(t.take(s, second, 0x81), Some((2, 1)), "another thread of the host could not finish the load");
        let slot = t.grant(first, 0x83, 1, 0);
        assert_eq!(t.grant(second, 0x85, 1, 0), slot, "one token for each process");
        assert_eq!(holder(44, 44, 0, Some(0x9000)), None, "a task in no Domain was given a holder");
        assert_eq!(holder(44, 44, DOMAIN, None), None, "a task with no address space was given a holder");
    }

    /// Verify, then exec, in as many processes as there are slots: the new
    /// images hold nothing, not even one whose space key equals the old one's,
    /// and other hosts still get every slot. One process that goes round takes
    /// one slot. Canary `module-token-exec-canary`: each exec leaves its token.
    #[test]
    fn an_exec_frees_the_old_images_token() {
        let mut t = Table::new();
        for n in 1..5 {
            let old = host(n);
            let s = t.grant(old, 0x91 + 2 * n, 1, 0).unwrap() + 1;
            assert_eq!(t.execed(n), 1, "process {n}: the exec left a token behind");
            assert!(!t.holds(old));
            assert_eq!(t.take(s, old, 0x91 + 2 * n), None, "a space key that came round again took the old token");
        }
        for n in 11..15 {
            assert!(t.grant(host(n), 0xa1 + 2 * n, 1, 0).is_some(), "host {n} has no slot");
        }
    }

    /// The verdict takes long and names nobody: a driver swap meanwhile moves
    /// the caller to another Domain and clears its old one. What the verify
    /// stores then is the new Domain's, so the caller maps it and its exit
    /// frees it. The holder is asked with the table locked. Canary
    /// `module-holder-early-canary`: it is asked before.
    #[test]
    fn a_verify_that_meets_a_swap_leaves_nothing_behind() {
        const OWN: u32 = 0x1_0001;
        const JOINED: u32 = 0x1_0002;
        let table = SpinLock::new(Table::new());
        let domain = Cell::new(OWN);
        let locked = Cell::new(false);
        let who = || {
            locked.set(table.try_lock().is_none());
            holder(41, 41, domain.get(), Some(0x9000))
        };
        // The swap: the move, then the clearing under the lock.
        domain.set(JOINED);
        table.lock().release(41);
        let slot = as_caller(&table, &who, |t, who| t.grant(who, 0xb1, 1, 0)).flatten().unwrap();
        assert!(locked.get(), "the holder was read with the table unlocked: a swap fits between");
        assert_eq!(as_caller(&table, &who, |t, who| t.take(slot + 1, who, 0xb1)).flatten(), Some((1, 0)));
        // The other order: granted, then moved.
        domain.set(OWN);
        as_caller(&table, &who, |t, who| t.grant(who, 0xb3, 1, 0)).flatten().unwrap();
        domain.set(JOINED);
        assert_eq!(table.lock().release(41), 1, "the swap left the token in the Domain it ended");
        assert_eq!(as_caller(&table, || None, |t: &mut Table, who| t.holds(who)), None);
    }

    /// The kernel's side, read from its source (these files are not compiled
    /// here): the exec hook and the swap release, the swap after the move, and
    /// no table is locked but through `as_caller` or a release. By hand: delete
    /// either call, or lock `TOKENS` in `grant`, and it is red.
    #[test]
    fn exec_and_swap_reach_the_token_table() {
        fn code(src: &str) -> String {
            src.lines().map(|l| l.split("//").next().unwrap()).collect::<Vec<_>>().join("\n").split_whitespace().collect()
        }
        let task = code(include_str!("../../../../kernel/src/boot/sched/task.rs"));
        let exec = &task[task.find("fntask_execed(").expect("the exec hook")..];
        let exec = &exec[..exec.find("fninstall_task_hooks(").expect("the next hook")];
        assert!(exec.contains("module_host_execed(tid);"), "an exec keeps the old image's token");
        let sup = code(include_str!("../../../../kernel/src/drv_supervisor.rs"));
        let adopt = sup.find("task_adopt_domain(new,old)").expect("the move");
        let moved = sup.find("module_host_moved(new);").expect("the swap clears the old Domain");
        assert!(adopt < moved, "cleared before the move: a verify in flight still names the old Domain");
        let ops = code(include_str!("../../../../crates/core/syscall/src/module_ops.rs"));
        let table = "TOKENS.lock().";
        for (at, _) in ops.match_indices(table) {
            let next = &ops[at + table.len()..];
            assert!(["release(", "execed("].iter().any(|f| next.starts_with(f)), "{table}{}: the caller is not read under this lock", &next[..next.len().min(24)]);
        }
    }

    /// A native module's signed record comes back with the token it was granted
    /// for, whatever slot that is, and once.
    #[test]
    fn a_token_brings_back_its_own_record() {
        let mut t: Tokens<&'static str, 4> = Tokens::new();
        let a = t.grant(host(1), 0x61, 1, "INA219").unwrap() + 1;
        let b = t.grant(host(2), 0x63, 1, "BMP280").unwrap() + 1;
        assert_eq!(t.take(b, host(2), 0x63), Some((1, "BMP280")));
        assert_eq!(t.take(a, host(1), 0x61), Some((1, "INA219")));
        t.grant(host(1), 0x67, 1, "OLD").unwrap();
        let s = t.grant(host(1), 0x69, 1, "NEW").unwrap() + 1;
        assert_eq!(t.take(s, host(1), 0x69), Some((1, "NEW")), "a replaced token left its record behind");
    }
}

#[cfg(test)]
mod module_text_tests {
    use crate::module_postreloc::{outcome, Outcome, Verdict};

    /// Canary `module-tamper-eperm-canary`: an error code, so a host whose
    /// text changed under its hash goes on running.
    #[test]
    fn changed_text_ends_the_host() {
        assert_eq!(outcome(Verdict::Match), Outcome::Admit);
        assert_eq!(outcome(Verdict::Tampered), Outcome::Terminate);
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
#[path = "../../../../crates/core/syscall/src/package_files.rs"]
pub mod package_files;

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

#[cfg(all(test, feature = "ipc-endpoint-canary"))]
#[path = "../../../../crates/core/sched/src/class.rs"]
pub mod sched_class;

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
    /// What runs while a wait sleeps next. With none the caller is asked to stop.
    pub static ASLEEP: std::sync::Mutex<Option<fn()>> = std::sync::Mutex::new(None);
    pub fn park_until(_deadline: u64) {
        let run = ASLEEP.lock().unwrap_or_else(|e| e.into_inner()).take();
        run.expect("a wait that nothing ends")();
    }
    pub fn stop_requested() -> bool { ASLEEP.lock().unwrap_or_else(|e| e.into_inner()).is_none() }
    /// The console canary, never armed here.
    pub fn answer_lost(_tid: u32) -> bool { false }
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

// The capabilities of a fork's child. The sched shim's `sys_fork_impl_hooked` never runs its hook, so
// `foreign_fork_tests` calls `child_setup` itself.
#[cfg(feature = "personality-foreign")]
#[path = "../../../../crates/core/syscall/src/foreign_fork.rs"]
pub mod foreign_fork;
#[path = "../../../../crates/core/syscall/src/row_seed.rs"]
pub mod row_seed;

#[path = "../../../../crates/core/syscall/src/seed_row.rs"]
pub mod seed_row;

#[cfg(any(test, fuzzing))]
pub use handlers::fuzz_invoke;

#[path = "../../../../crates/core/syscall/src/exec_bounce.rs"]
mod exec_bounce;

// The publisher of system images, over the real sealed runs. It asks the loader for the limits of an image and the draw for its place.
#[cfg(all(test, feature = "sysimage"))]
#[path = "../../../../crates/core/sched/src/sysimage.rs"]
#[expect(dead_code, reason = "The tests publish images and start no program on them")]
mod sysimage;
#[cfg(all(test, feature = "sysimage"))]
mod sysimage_publish;
#[cfg(all(test, feature = "sysimage"))]
use sysimage_publish::{aslr_draw, process};

#[cfg(test)]
mod image_start_harness;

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
    pub(crate) mod harness {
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
    mod uaccess_errors {
        use super::*;
        include!("uaccess_errors.rs");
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
    mod uaccess_insn {
        use super::*;
        include!("uaccess_insn.rs");
    }

    #[cfg(test)]
    mod demand_paging {
        use super::*;
        include!("demand_paging.rs");
    }

    #[cfg(test)]
    mod stack_demand {
        use super::*;
        include!("stack_demand.rs");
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
    mod shstk_charge {
        include!("shstk_charge.rs");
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
    mod mmap_reuse {
        use super::*;
        include!("mmap_reuse.rs");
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
    mod swap_no_room {
        use super::*;
        include!("swap_no_room.rs");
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
    mod window_records_tests {
        use super::*;
        include!("window_records_tests.rs");
    }

    #[cfg(test)]
    mod device_window_tests {
        use super::*;
        include!("device_window_tests.rs");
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
        pub(super) use azos_abi::invoke::{DOMAIN_SELF, DOMAIN_ADOPT_ORPHANS, DOMAIN_UPTIME, INVOKE_REGS, LOG_CONSOLE_WRITE};
        pub(super) use azos_abi::ipc_msg::MsgDesc;
        pub(super) use azos_abi::syscall_nr::ADOPT_ORPHANS_GET;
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
    mod ring_page_tests {
        include!("ring_page_tests.rs");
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
    mod image_by_name_tests {
        include!("image_by_name.rs");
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
        include!("port_batch.rs");

        mod domain_bind_end {
            include!("domain_bind_end.rs");
        }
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

    #[cfg(all(test, feature = "personality-foreign"))]
    mod foreign_fork_tests {
        use super::*;
        include!("foreign_fork_tests.rs");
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
    mod session_sound {
        use super::*;
        include!("session_sound.rs");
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

        mod owner_end {
            use super::*;
            include!("ioring_owner_end.rs");
        }

        mod containment {
            use super::*;
            include!("ioring_containment.rs");
        }

        mod buf_rights {
            use super::*;
            include!("ioring_buf_rights.rs");
        }

        mod call_label {
            use super::*;
            include!("ioring_call_label.rs");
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

        mod gone_owner {
            use super::*;
            include!("ioring_gone_owner.rs");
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
    mod suspend_notice_tests {
        use super::*;
        include!("suspend_notice_tests.rs");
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
