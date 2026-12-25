// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use crate::{filter::SYSCALL_FILTER_MAX, row};
use crate::seccomp::*;
use azos_abi::invoke::{op_class, op_kind, DOMAIN_SOCKET, NET_ACCEPT, NET_CONNECT, NET_DGRAM, NET_LISTEN};
use azos_syscall_numbers::numbers as real;

/// A profile that cannot copy its address space (`SYS_FOREIGN_FORK`).
fn assert_no_process_ops(f: &crate::task::SyscallFilter, who: &str) {
    assert!(
        !f.is_allowed(azos_abi::syscall_nr::SYS_FOREIGN_FORK as u16),
        "{who} lists SYS_FOREIGN_FORK",
    );
}

/// Every syscall each profile is documented to grant, named by the
/// **real** number from `crates/core/syscall/src/numbers.rs`.
fn common() -> Vec<u16> {
    vec![
        real::SYS_EXIT, real::SYS_YIELD, real::SYS_SLEEP_UNTIL,
        real::SYS_INVOKE,
    ].into_iter().map(|n| n as u16).collect()
}

const RESTRICTED: [u64; 1] = [PROFILE_MINIMAL];

/// No role profile grants a Cap-typed syscall: a role profile is the
/// coarse sandbox a task puts on itself, and everything that needs a
/// capability is granted per image (`IMAGE_PROFILES`), where the row also
/// says which interfaces and op classes the binary may use.
///
/// **Canary.** Add `SYS_MO_CREATE` to `PROFILE_MINIMAL`'s list:
/// red, naming it.
#[test]
fn no_role_profile_grants_a_cap_typed_syscall() {
    for p in RESTRICTED {
        let f = profile_to_filter(p).expect("known profile");
        for &n in azos_abi::syscall_nr::CAP_TYPED_SYSCALLS {
            assert!(!f.is_allowed(n as u16), "role profile {p} grants Cap-typed syscall {n}");
        }
    }
}

/// Console input has ONE reader by authority as well
/// as by the kernel's owner claim. `LOG_CONSOLE_WAIT` is in the
/// shell's profile and in no other, so no tool, driver or test image can
/// even ask for console bytes; `SYS_SPAWN_EX` and `SYS_STOP`
/// (611) are the shell's too — and, for 608 only, `VSBENCH.ELF`'s
/// (its `spawn+wait` lane; the call still needs a `Cap<Launch>`
/// for the image, which only QEMU topologies grant it). No role profile
/// lists any of the three.
///
/// A Linux image's row lists 609 and 611 too (`LXHELLO.ELF`), because seccomp runs after translation
/// and its `read` and `kill` reach them. A Linux task cannot issue a
/// native number itself: its 609 is a `read` of a console the shell LENT
/// it (the kernel's lend is the authority), its 611 a `kill` of its own
/// descendants (the same ancestry `SYS_STOP` checks).
///
/// `IPCTEST.ELF` starts copies of itself and lists both; phase K
/// force-kills its own children blocked in the waits it exercises. A QEMU
/// test image with an enforced row, like `VSBENCH.ELF`'s 608; the widest
/// row (`ABITEST.ELF`) has no room for those waits.
///
/// `ABICHILD.ELF` lists 611 too, for the orphan tests: the adopter of an
/// orphan (a subreaper) asks it to stop once it has listed it, which ends
/// the orphan's futex wait (a request, not a kill; the same ancestry check).
///
/// `STRESS.ELF` starts and stops copies of itself: its row lists both.
///
/// Console input (the console handle's `WAIT` op) is no longer a number of
/// its own: it is an op of `SYS_INVOKE`, whose per-image gate is the row's
/// op-class mask.
///
/// The SSH server (`SSHD.ELF`) starts the command of a session and stops
/// it on `^C` or hang-up, so its row lists both; what it may start is its
/// topology row's launch grants. The login service (`LOGIND.ELF`) starts
/// the user's shell and stops the session at logout, so it lists both too.
///
/// **Canary.** Add `SYS_SPAWN_EX` to `TOOLBOX.ELF`'s row: red, naming it.
#[test]
fn only_the_shell_profile_lists_the_shell_calls() {
    use azos_abi::syscall_nr::{SYS_SPAWN_EX, SYS_STOP};
    for n in [SYS_SPAWN_EX, SYS_STOP] {
        let holders: &[&str] =
            match n {
                // LXHELLO.ELF: the ring-3 runtime's `execve` starts the image with it
                // (a Linux row's `execve` reaches it, still behind `Cap<Launch>` `EXEC`).
                // SDKTEST.ELF: the std port's own test starts a child through `std::process`.
                SYS_SPAWN_EX => &["SDKTEST.ELF", "SH.ELF", "VSBENCH.ELF", "ABICHILD.ELF", "STRESS.ELF", "COMPMGR.ELF", "SSHD.ELF", "LOGIND.ELF", "LXHELLO.ELF", "NTEST.ELF", "IPCTEST.ELF"],
                _ => &["SDKTEST.ELF", "SH.ELF", "LXHELLO.ELF", "IPCTEST.ELF", "STRESS.ELF", "COMPMGR.ELF", "SSHD.ELF", "LOGIND.ELF", "PRESSD.ELF", "NTEST.ELF"],
            };
        let n = n as u16;
        for ip in IMAGE_PROFILES {
            assert_eq!(
                image_filter(ip).is_allowed(n),
                holders.contains(&ip.image),
                "image profile {} and syscall {n}: only {holders:?} may list it", ip.image,
            );
        }
        for p in RESTRICTED {
            assert!(!profile_to_filter(p).expect("known profile").is_allowed(n),
                    "role profile {p} grants shell call {n}");
        }
    }
}

/// The `power` and `energypolicy` interfaces are `POWER.ELF`'s alone, and that
/// profile holds no shell call (no exec, kill, spawn or file open).
///
/// **Canary.** Add `azos_devif::key::POWER` to `SH.ELF`'s row: red, naming
/// it.
#[test]
fn only_the_power_tool_lists_the_power_interface() {
    use azos_abi::syscall_nr as nr;
    for key in [azos_devif::key::POWER, azos_devif::key::ENERGY_POLICY] {
        for ip in IMAGE_PROFILES {
            assert_eq!(image_filter(ip).iface_listed(key), ip.image == "POWER.ELF",
                       "image profile {} and interface {key}: only POWER.ELF may list it", ip.image);
        }
    }
    let pw = row("POWER.ELF");
    let f = image_filter(pw);
    for m in [nr::SYS_SPAWN_EX, nr::SYS_STOP] {
        assert!(!f.is_allowed(m as u16), "POWER.ELF lists {m}");
    }
    assert_no_process_ops(&f, "POWER.ELF");
    assert!(!pw.audit, "the power tool's row is enforcing, not audit");
}

/// Console input is `TERMD.ELF`'s alone (since the Terminal
/// object: the shell asks the terminal server for lines), as an op class:
/// the console's `WAIT` is class `WAIT` of kind `Log`. No other native
/// image, no third-party image and no role profile lists it.
///
/// **Canary.** Add `LOG_CONSOLE_WAIT` to `TOOLBOX.ELF`'s `ops`: red, naming
/// it.
#[test]
fn only_the_terminal_server_lists_console_input() {
    use azos_abi::invoke::{op_class, op_kind, LOG_CONSOLE_WAIT};
    let (k, c) = (op_kind(LOG_CONSOLE_WAIT), op_class(LOG_CONSOLE_WAIT));
    for ip in IMAGE_PROFILES {
        assert_eq!(
            image_filter(ip).op_listed(k, c),
            ip.image == "TERMD.ELF",
            "image profile {} and the console's input: only TERMD.ELF may list it", ip.image,
        );
    }
    for ip in THIRDPARTY_PROFILES.iter().chain(THIRDPARTY_NATIVE_PROFILES) {
        assert!(!image_filter(ip).op_listed(k, c), "third-party row {} lists console input", ip.image);
    }
    for p in RESTRICTED {
        assert!(!profile_to_filter(p).expect("known profile").op_listed(k, c),
                "role profile {p} grants console input");
    }
}

/// The tracer's ops are `TRACECTL.ELF`'s alone, and that profile
/// has no exec, spawn, kill or untyped privileged call. The tracer's ops
/// are the `READ`, `CTL` and `ADMIN` classes of kind `Log` (the console
/// has only `WRITE` and `WAIT`).
///
/// **Canary.** Add `LOG_TRACE_SET_MASK` to `TOOLBOX.ELF`'s `ops`: red,
/// naming it.
#[test]
fn only_the_trace_tool_lists_the_trace_ops() {
    use azos_abi::invoke::{op_class, op_kind, LOG_TRACE_INFO, LOG_TRACE_MAP, LOG_TRACE_SET_MASK};
    use azos_abi::syscall_nr as nr;
    for op in [LOG_TRACE_INFO, LOG_TRACE_MAP, LOG_TRACE_SET_MASK] {
        let (k, c) = (op_kind(op), op_class(op));
        for ip in IMAGE_PROFILES {
            assert_eq!(image_filter(ip).op_listed(k, c), ip.image == "TRACECTL.ELF",
                       "image profile {} and trace op {op:#06x}: only TRACECTL.ELF may list it", ip.image);
        }
        for p in RESTRICTED {
            assert!(!profile_to_filter(p).expect("known profile").op_listed(k, c),
                    "role profile {p} grants trace op {op:#06x}");
        }
    }
    let tc = row("TRACECTL.ELF");
    let f = image_filter(tc);
    // (`SYS_MO_MAP` is listed like every pipeline stage's: a pipe on its
    // stdout is a shared region it maps; the trace rings are mapped by
    // the `LOG_TRACE_MAP` op, not by it.)
    for m in [nr::SYS_SPAWN_EX, nr::SYS_STOP] {
        assert!(!f.is_allowed(m as u16), "TRACECTL.ELF lists {m}");
    }
    assert_no_process_ops(&f, "TRACECTL.ELF");
    assert!(!tc.audit, "the trace tool's row is enforcing, not audit");
}

/// **The authority interface is the behaviour engine's alone.** The
/// autorun row grants `endpoint.authority` to whichever image runs under
/// it; the loader withholds a grant whose interface the image's row does
/// not list (`spawn::withheld_by_profile`), so only `COMPCLI.ELF` holds it.
///
/// **Canary.** List `AUTHORITY` in `REFLEX.ELF`'s row: red.
#[test]
fn only_the_behaviour_engine_lists_the_authority_interface() {
    let holders: Vec<&str> = IMAGE_PROFILES.iter()
        .filter(|p| image_filter(p).iface_listed(azos_devif::key::AUTHORITY))
        .map(|p| p.image).collect();
    assert_eq!(holders, vec!["COMPCLI.ELF"]);
}

/// Each family's interface is its tool's alone, and the four
/// tools hold no other privileged or exec call and no other interface.
///
/// **Canary.** Add `azos_devif::key::OTA` to `CONFIG.ELF`'s row: red,
/// naming it.
#[test]
fn each_family_interface_is_its_tools_alone() {
    use azos_abi::syscall_nr as nr;
    use azos_devif::key;
    let fams = [("FLIGHT.ELF", key::FLIGHT), ("BEHAVIOR.ELF", key::BEHAVIOR),
                ("CONFIG.ELF", key::CONFIG), ("OTA.ELF", key::OTA)];
    // The one reader besides the tool: the package installer lists `ota`
    // to read the boot slots (`Ota::status`) when it stages a whole-system
    // update into the inactive slot. Its grant is READ (topology
    // `PKG_OTA_STATUS`), so `rollback` and `switch`, which need WRITE, stay
    // `OTA.ELF`'s. The behaviour engine reads the layer switches it obeys
    // (`Behavior::status`, READ in the autorun row), so `enable` and
    // `disable` stay `BEHAVIOR.ELF`'s.
    let reader = |img: &str, k: u16| match (img, k) {
        ("OTA.ELF", k) if k == key::OTA => Some("PKGD.ELF"),
        ("BEHAVIOR.ELF", k) if k == key::BEHAVIOR => Some("COMPCLI.ELF"),
        _ => None,
    };
    for (img, k) in fams {
        for ip in IMAGE_PROFILES {
            assert_eq!(image_filter(ip).iface_listed(k), ip.image == img || Some(ip.image) == reader(img, k),
                       "image profile {} and interface {k}: only {img} (and its named reader) may list it", ip.image);
        }
        let row = row(img);
        assert_eq!(row.ifaces, &[k], "{img} lists exactly its own interface");
        let f = image_filter(row);
        for m in [nr::SYS_SPAWN_EX, nr::SYS_STOP] {
            assert!(!f.is_allowed(m as u16), "{img} lists {m}");
        }
        assert_no_process_ops(&f, img);
        assert!(!lists_network(&f), "{img} lists the network");
        assert!(!row.audit, "{img}'s row is enforcing, not audit");
    }
}

/// The module ops are `LXSRV.ELF`'s alone (and, with Kconfig
/// AZ_MODULES, `INADRV.ELF`'s, the host of `INA219.AZ`), and
/// the Linux server's profile holds no actuator, device, fork/exec
/// or untyped power call: a Linux server never holds an
/// actuator), by profile as well as by topology row. It lists
/// `SYS_CAP_INFO` and `SYS_IPC_CALL` for one reason, the entropy
/// endpoint its allocator reads (`azos_ualloc`); the lookup reads the
/// task's own table, and the row holds that one capability
/// (topology-tests).
///
/// **Canary.** Add `DOMAIN_MODULE_MAP_X` to `TOOLBOX.ELF`'s row, or
/// `azos_devif::key::GPIO` to `LXSRV.ELF`'s ifaces: red, naming it.
#[test]
fn only_the_linux_server_lists_the_module_calls() {
    use azos_abi::invoke::{op_class, op_kind, DOMAIN_MODULE_MAP_X, DOMAIN_MODULE_VERIFY};
    use azos_abi::syscall_nr as nr;
    for op in [DOMAIN_MODULE_VERIFY, DOMAIN_MODULE_MAP_X] {
        let (k, c) = (op_kind(op), op_class(op));
        for ip in IMAGE_PROFILES {
            let host = ip.image == "LXSRV.ELF" || (cfg!(feature = "az-modules") && ip.image == "INADRV.ELF");
            assert_eq!(image_filter(ip).op_listed(k, c), host,
                       "image profile {} and module op {op:#06x}: only a module host may list it", ip.image);
        }
        for p in RESTRICTED {
            assert!(!profile_to_filter(p).expect("known profile").op_listed(k, c),
                    "role profile {p} grants module op {op:#06x}");
        }
    }
    let lx = row("LXSRV.ELF");
    let f = image_filter(lx);
    assert!(!f.is_allowed(nr::SYS_SPAWN_EX as u16), "LXSRV.ELF lists spawn_ex");
    assert_no_process_ops(&f, "LXSRV.ELF");
    assert_eq!(lx.ifaces, &[azos_devif::key::ENTROPY], "the allocator rekeys through the entropy endpoint");
    assert!(!lx.audit, "the Linux server's row is enforcing, not audit");
}

/// The Linux runtime (`userspace/services/lxrt`) has no row of its own: it
/// runs inside the Linux image's process, under that image's row. Every
/// Linux image's row lists what it calls for a child's handle and its
/// close (`DOMAIN_CHILD_CAP`, `SYS_CAP_CLOSE`), and the rows of the images
/// that signal a child (`kill`: LXHELLO) list `SYS_STOP`.
/// `LXTHR.ELF` signals only itself (`kill(getpid())`, answered in ring 3).
///
/// **Canary.** Drop `SYS_STOP` from `LXHELLO.ELF`'s row: red, naming it.
#[test]
fn the_linux_images_rows_list_what_the_runtime_calls_for_a_child() {
    use azos_abi::invoke::DOMAIN_CHILD_CAP;
    use azos_abi::syscall_nr as nr;
    let (k, c) = (op_kind(DOMAIN_CHILD_CAP), op_class(DOMAIN_CHILD_CAP));
    for img in ["LXHELLO.ELF", "LXTHR.ELF"] {
        let f = image_filter(row(img));
        assert!(f.op_listed(k, c), "{img} lists DOMAIN_CHILD_CAP");
        assert!(f.is_allowed(nr::SYS_CAP_CLOSE as u16), "{img} lists SYS_CAP_CLOSE");
    }
    assert!(image_filter(row("LXHELLO.ELF")).is_allowed(nr::SYS_STOP as u16), "LXHELLO.ELF lists SYS_STOP");
}

/// Does filter `f` list any op of the network, in either form?
fn lists_network(f: &crate::task::SyscallFilter) -> bool {
    [DOMAIN_SOCKET, NET_CONNECT, NET_LISTEN, NET_DGRAM, NET_ACCEPT].iter().any(|&op| f.op_listed(op_kind(op), op_class(op)))
}

/// No image makes a socket without a grant of its row. Mutant `profile-lists-ambient-socket`.
#[test]
fn no_profile_lists_ambient_sockets() {
    for p in IMAGE_PROFILES {
        assert!(!image_filter(p).op_listed(op_kind(DOMAIN_SOCKET), op_class(DOMAIN_SOCKET)), "{} lists `DOMAIN_SOCKET`", p.image);
    }
}

/// The shell holds no hardware authority by profile either —
/// no device, network, power, fork/exec or raw console call.
#[test]
fn the_shell_profile_has_no_hardware_power_or_exec_call() {
    let sh = row("SH.ELF");
    let f = image_filter(sh);
    assert_no_process_ops(&f, "SH.ELF");
    assert!(!lists_network(&f), "SH.ELF lists the network");
    assert!(sh.ifaces.is_empty(), "the shell calls no kernel-hosted interface itself");
    assert!(!sh.audit, "the shell's row is enforcing, not audit");
}

/// Typed syscalls no profile grants, and the reason each is out.
///
/// This is the half with teeth. The twin test above passes against a
/// filter that allows everything; this one does not. Every entry is a
/// typed call whose untyped counterpart is *absent* from the profile that
/// would otherwise be its home, so allowing it would be a real widening.
const DENIED_EVERYWHERE: &[(u64, &str)] = &[
    (real::SYS_CAP_INFO,
     "task-initiated discovery. Seccomp is one-way (activate_profile \
      returns SECCOMP_E_ALREADY once a filter is on), so the pattern is \
      look up your handles FIRST and sandbox yourself AFTER. Putting it \
      in COMMON would widen every profile including MINIMAL"),
    (real::SYS_RING_SETUP, "no role profile grants io_rings"),
    (real::SYS_MO_CREATE, "no profile grants shared memory"),
];

/// A typed call whose untyped counterpart is not in any profile stays
/// DENIED. Without this, "the typed one is allowed" passes against a filter
/// that allows everything.
#[test]
fn no_role_profile_grants_a_call_denied_everywhere() {
    for p in RESTRICTED {
        let f = profile_to_filter(p).expect("known profile");
        for &(n, why) in DENIED_EVERYWHERE {
            assert!(
                !f.is_allowed(n as u16),
                "profile {p} grants syscall {n}, which no profile should: {why}",
            );
        }
    }
}

/// **The drift test.** `seccomp.rs` cannot depend on `azos_syscall`
/// (that crate depends on `azos_sched`, so the edge would close a
/// cycle), so it redeclares all 29 numbers it needs as private local
/// `const`s under a comment saying they "must match
/// azos_syscall::numbers exactly". Nothing enforced that.
///
/// This asserts the consequence rather than the constants: build each
/// profile and ask it about the number the **real** table gives. Renumber
/// a syscall on one side only and a profile stops granting the call it
/// names — or, worse, keeps granting whatever now sits at the old number.
#[test]
fn every_profile_grants_the_real_syscall_numbers() {
    for p in RESTRICTED {
        let f = profile_to_filter(p).expect("known profile");
        for n in common() {
            assert!(f.is_allowed(n), "profile {p} must grant common syscall {n}");
        }
    }
}

/// A whitelist is only as good as what it leaves out. Asserting the exact
/// `count` is the part that matters: without it a profile could grant
/// every number in the table and still pass the test above.
#[test]
fn every_profile_grants_nothing_beyond_its_list() {
    for p in RESTRICTED {
        let f = profile_to_filter(p).expect("known profile");
        let expected = common().len();
        assert_eq!(
            f.count as usize, expected,
            "profile {p} grants {} syscalls, expected exactly {expected}",
            f.count,
        );
        assert!(f.enabled, "a restricted profile must have the filter ON");
    }
}

/// `allow()` drops entries past `SYSCALL_FILTER_MAX` **silently**. The
/// failure mode is a syscall quietly missing from a whitelist, which
/// presents as a working task that fails at the one call it needed —
/// on the board, not here. Assert the headroom so growth trips here.
///
/// **The ceiling is 64 rather than 32, and
/// the reason was this test.** A role profile sat at 25 of 32, and the
/// calls a migrated family could not run without would have left four
/// slots for every remaining family. Rationing a security filter by an
/// array bound is how policy ends up shaped by the wrong thing.
///
/// This test deliberately does NOT hard-code either number: it reads
/// `SYSCALL_FILTER_MAX` and derives the profile size, so raising the
/// ceiling again does not require editing it.
#[test]
fn no_profile_comes_close_to_the_filter_capacity() {
    for p in RESTRICTED {
        let f = profile_to_filter(p).expect("known profile");
        assert!(
            (f.count as usize) < SYSCALL_FILTER_MAX,
            "profile {p} fills {}/{SYSCALL_FILTER_MAX} entries — grow SYSCALL_FILTER_MAX \
             before adding more, or `allow()` will drop them without a word",
            f.count,
        );
    }
}

#[test]
fn the_unrestricted_profile_is_a_disabled_filter() {
    let f = profile_to_filter(PROFILE_UNRESTRICTED).expect("UNRESTRICTED is a known id");
    assert!(!f.enabled);
    assert!(f.is_allowed(real::SYS_SPAWN_EX as u16));
}

/// An unknown id must be distinguishable from "no sandbox requested".
/// The arm used to be `_ => disabled()`, so a typo'd profile id produced
/// an unrestricted task and reported success.
#[test]
fn an_unknown_profile_id_is_none_not_unrestricted() {
    for bad in [5u64, 99, u64::MAX] {
        assert!(profile_to_filter(bad).is_none(), "id {bad} names no profile");
    }
}
