// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// The Makefile and the files it includes, in include order (mk/*.mk).
pub(super) const MAKEFILE: &str = concat!(
    include_str!("../../../../../Makefile"),
    include_str!("../../../../../mk/vars.mk"),
    include_str!("../../../../../mk/userspace.mk"),
    include_str!("../../../../../mk/images.mk"),
    include_str!("../../../../../mk/kernel.mk"),
    include_str!("../../../../../mk/host.mk"),
    include_str!("../../../../../mk/qemu.mk"),
    include_str!("../../../../../mk/lints.mk"),
);
pub(super) const SYSCALL_NR: &str = include_str!("../../../../../crates/core/abi/src/syscall_nr.rs");
pub(super) const INVOKE_ABI: &str = include_str!("../../../../../crates/core/abi/src/invoke.rs");
pub(super) const LIBSYS: &[&str] = &[
    include_str!("../../../../../crates/core/libsys/src/lib.rs"),
    include_str!("../../../../../crates/core/libsys/src/pure.rs"),
    include_str!("../../../../../crates/core/rt-core/src/trap.rs"),
    include_str!("../../../../../crates/core/rt-core/src/checked.rs"),
    include_str!("../../../../../crates/core/libsys/src/task_page.rs"),
    include_str!("../../../../../crates/core/libsys/src/pi_word.rs"),
    // The foreign-ABI calls (`azos_lx_sys::NAME(..)`), followed as libsys's own.
    include_str!("../../../../../userspace/lib/lx-sys/src/lib.rs"),
];
/// The typed calls (`sys::MODULE::NAME(..)`): free functions whose bodies
/// name their `SYS_*` and op constants, so the scanner follows them as it
/// follows the root's, keyed `MODULE::NAME`.
pub(super) const LIBSYS_MODULES: &[(&str, &str)] = &[
    ("startup", include_str!("../../../../../crates/core/rt-core/src/startup.rs")),
    ("caps", include_str!("../../../../../crates/core/libsys/src/caps.rs")),
    ("device", include_str!("../../../../../crates/core/libsys/src/device.rs")),
    ("domain", include_str!("../../../../../crates/core/libsys/src/domain.rs")),
    ("futex", include_str!("../../../../../crates/core/rt-core/src/futex.rs")),
    ("input_map", include_str!("../../../../../crates/core/libsys/src/input_map.rs")),
    ("ipc", include_str!("../../../../../crates/core/libsys/src/ipc.rs")),
    ("fs", include_str!("../../../../../crates/core/libsys/src/fs.rs")),
    ("mem", include_str!("../../../../../crates/core/libsys/src/mem.rs")),
    ("module", include_str!("../../../../../crates/core/libsys/src/module.rs")),
    ("net", include_str!("../../../../../crates/core/libsys/src/net.rs")),
    ("pi", include_str!("../../../../../crates/core/libsys/src/pi.rs")),
    // The POSIX compatibility crate (`azos_posix_compat::NAME(..)`), keyed `posix::NAME`.
    ("posix", include_str!("../../../../../userspace/lib/posix-compat/src/lib.rs")),
    ("port", include_str!("../../../../../crates/core/libsys/src/port.rs")),
    ("ring", include_str!("../../../../../crates/core/libsys/src/ring.rs")),
    ("roles", include_str!("../../../../../crates/core/libsys/src/roles.rs")),
    ("sched", include_str!("../../../../../crates/core/libsys/src/sched.rs")),
    ("swap", include_str!("../../../../../crates/core/libsys/src/swap.rs")),
    ("thread", include_str!("../../../../../crates/core/libsys/src/thread.rs")),
    ("time", include_str!("../../../../../crates/core/libsys/src/time.rs")),
];
/// Modules with issuing code. Most are followed through LIBSYS_MODULES;
/// dev, pipe, rand and utest have explicit reach. The private lock,
/// pi_word and rv32 modules expose their API at the root.
pub(super) const TYPED_MODULES: &[&str] = &[
    "caps", "dev", "device", "domain", "fs", "futex", "input_map", "ipc", "lock", "mem", "module", "net", "pi", "pi_word", "pipe",
    "port", "posix", "rand", "ring", "roles", "rv32", "sched", "swap", "thread", "time", "utest",
];
pub(super) const NON_ISSUING_MODULES: &[&str] = &[
    "call_error", "checked", "families", "foreign_abi", "hwcap", "invoke_abi", "ipc_msg_abi", "power",
    "pure", "record", "rights", "spawn", "task_page", "targets", "trace", "trace_abi", "ty",
];
// A path can continue through an associated item of a root type.
pub(super) const ROOT_TYPE_PATHS: &[&str] = &[
    "BytesProducer", "Cap", "CapPerms", "CapRef", "Claim", "ClockId", "Lock", "MapFlags", "Move", "MsgDesc", "Name", "OpenFlags",
    "NodeKind", "Prot", "Publish", "RingSleep", "RingStats", "RingStep", "Role", "ServedError", "SharedMap", "SockAddr", "SocketKind",
    "SpawnReq", "Status", "StopReason",
];
pub(super) fn is_libsys_module(id: &str) -> bool {
    (TYPED_MODULES.contains(&id) && id != "posix") || NON_ISSUING_MODULES.contains(&id)
}

// Draw::rekey looks up the Entropy endpoint and calls entropy_read.
// init only consumes the startup slot and reads the vDSO.
pub(super) struct RandReach {
    pub syscalls: &'static [&'static str],
    pub ifaces: &'static [u16],
}
const REKEY: RandReach = RandReach {
    syscalls: &["SYS_CAP_INFO", "SYS_IPC_CALL"],
    ifaces: &[azos_devif::key::ENTROPY],
};
pub(super) const RAND_REACH: &[(&str, RandReach)] = &[
    ("fill", REKEY), ("fill_any", REKEY), ("init", RandReach { syscalls: &[], ifaces: &[] }),
];
/// Does the typed function `module::name` hand back a handle (a `Cap<T>`,
/// or a value that holds one: a `Spawned`, a `Ring`, an `IoPorts`, a
/// `NicRings`, an `IrqBinding`)? Its holder closes it on drop.
pub(super) fn typed_returns_cap(ret: &str) -> bool {
    ret.contains("Cap<")
        || ["Spawned", "Result<Ring,", "Result<IoPorts,", "Result<NicRings,", "Result<IrqBinding,"].iter().any(|h| ret.contains(h))
}
/// The return type of the typed function `module::name`, as written.
pub(super) fn typed_return(module: &str, name: &str) -> String {
    let src = LIBSYS_MODULES.iter().find(|m| m.0 == module).map(|m| lex(m.1, false)).unwrap_or_default();
    let at = [format!("pub fn {name}"), format!("pub unsafe fn {name}")].iter().find_map(|head| {
        src.match_indices(head.as_str()).map(|(i, _)| i)
            .find(|&i| matches!(src.as_bytes().get(i + head.len()), Some(b'(' | b'<')))
    })
        .unwrap_or_else(|| panic!("libsys {module}::{name} has no definition"));
    let sig = &src[at..at + src[at..].find('{').unwrap_or(0)];
    sig.rsplit_once("->").map_or("", |r| r.1).to_string()
}
/// The `Drop` bodies (`module::Type::drop`) of the types the typed
/// function `module::name` hands back: what its holder issues when it
/// lets the value go (a DMA unmap, a queue detach).
pub(super) fn typed_drops(fns: &Fns, module: &str, name: &str) -> Vec<String> {
    let ret = typed_return(module, name);
    let prefix = format!("{module}::");
    fns.keys()
        .filter_map(|k| k.strip_prefix(&prefix)?.strip_suffix("::drop").map(|t| (k, t)))
        .filter(|(_, t)| idents(&ret).iter().any(|(_, id)| id == t))
        .map(|(k, _)| k.clone())
        .collect()
}
/// The std port layer (`crates/core/stdrt`): every trap and op it issues is
/// reachable from any std program (the allocator, the console, threads,
/// the clock, `exit`), so a `RustStd` image's row carries all of them.
pub(super) const STDRT: &[&str] = &[
    include_str!("../../../../../crates/core/stdrt/src/alloc.rs"),
    include_str!("../../../../../crates/core/stdrt/src/console.rs"),
    include_str!("../../../../../crates/core/stdrt/src/futex.rs"),
    include_str!("../../../../../crates/core/stdrt/src/mem.rs"),
    include_str!("../../../../../crates/core/stdrt/src/start.rs"),
    include_str!("../../../../../crates/core/stdrt/src/sys.rs"),
    include_str!("../../../../../crates/core/stdrt/src/thread.rs"),
    include_str!("../../../../../crates/core/stdrt/src/time.rs"),
    include_str!("../../../../../crates/core/rt-core/src/futex.rs"),
    include_str!("../../../../../crates/core/rt-core/src/trap.rs"),
];
/// The std port's socket layer (`crates/core/stdrt/src/net.rs`): reachable
/// from a std program that names `std::net`, and from no other (a program
/// that opens no socket is not granted the network).
pub(super) const STDRT_NET: &[&str] = &[include_str!("../../../../../crates/core/stdrt/src/net.rs")];
/// The std port's file layer (`crates/core/stdrt/src/fs.rs`): reachable from a
/// std program that names `std::fs`, and from no other (a program that
/// touches no file is not granted the mutating file ops).
pub(super) const STDRT_FS: &[&str] = &[include_str!("../../../../../crates/core/stdrt/src/fs.rs")];
/// What `std::process::id` reaches (`crates/core/stdrt/src/identity.rs`): from a std program that names it, and from no
/// other.
pub(super) const STDRT_ID: &[&str] = &[include_str!("../../../../../crates/core/stdrt/src/identity.rs")];
/// What `std::process::Command` and its child reach (`crates/core/stdrt/src/native/process.rs`), through the typed calls it
/// compiles from libsys: from a std program that names it, and from no other. A child's own directory is `NODE_SUBDIR`.
pub(super) const STD_PROCESS: &[&str] = &["domain::launch_for", "domain::spawn", "domain::wait", "domain::stop"];
/// The images a test starts with pipes for streams and the shell does not: they carry `PIPE_STAGE_REACH` like its stages.
pub(super) const PIPE_CHILDREN: &[&str] = &["ABICHILD.ELF"];
/// The device-interface clients (`sys::dev::NAME(..)`): methods on the
/// generated stubs, which this scanner does not follow, so what each
/// public function issues is written out here and held to the source by
/// `the_dev_clients_table_names_every_public_function`.
/// What `utest::run()` issues: the console write of the TAP lines.
pub(super) const UTEST_REACH: &str = "console_write";
pub(super) const DEV_SRC: &str = include_str!("../../../../../crates/core/libsys/src/dev.rs");
pub(super) const DEV_REACH: &[(&str, &[&str])] = &[
    // The lookup of an endpoint capability by interface and badge.
    ("lookup", &["SYS_CAP_INFO"]),
    // The helpers over a request or a reply issue nothing.
    ("succeeded", &[]),
    ("value", &[]),
    ("header", &[]),
    ("reply_value", &[]),
    // The draws go over the v2 call (`dev::Ep`).
    ("entropy_read", &["SYS_IPC_CALL"]),
    // And the feed, over the same call.
    ("entropy_feed", &["SYS_IPC_CALL"]),
    // So is the companion link's Diffie-Hellman.
    ("link_dh", &["SYS_IPC_CALL"]),
    // And the companion's pinned key, from the same endpoint.
    ("companion_pk_read", &["SYS_IPC_CALL"]),
    // A signature by a kernel-held key: the call, and the one-page memory
    // object the message and the signature travel in (made, mapped, given back).
    ("keys_sign", &["SYS_IPC_CALL", "SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP"]),
    // A decision the caller took, reported for the kernel's record, the grant
    // to start a command as the user it let in, and the drop of both: the call.
    ("keys_login_report", &["SYS_IPC_CALL"]),
    // The client's signature of a login, shown to the kernel through a one-page memory object.
    ("keys_login_prove", &["SYS_IPC_CALL", "SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP"]),
    // A cookie for the server KEXINIT, and the exchange hash's input signed through a one-page memory object.
    ("keys_kex_cookie", &["SYS_IPC_CALL"]),
    ("keys_sign_kex", &["SYS_IPC_CALL", "SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP"]),
    // A transfer with an I2C device, its bytes in a one-page memory object.
    ("i2c_transfer", &["SYS_IPC_CALL", "SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP"]),
    ("keys_login_grant", &["SYS_IPC_CALL"]),
    ("keys_login_drop", &["SYS_IPC_CALL"]),
    // An administrator's answer about a USB device: the grant and the answer.
    ("keys_device_answer", &["SYS_IPC_CALL"]),
    // The grant, and the passphrase of an administrator for one order.
    ("keys_login_confirm", &["SYS_IPC_CALL"]),
    // A sensor reading and the vDSO bind go over the v2 call too (the
    // reply is a five-word sample, past the register form).
    ("sensor_read", &["SYS_IPC_CALL"]),
    ("sensor_describe", &["SYS_IPC_CALL"]),
    ("sensor_bind_vdso", &["SYS_IPC_CALL"]),
    // A camera frame: the buffer is a contiguous memory object made,
    // mapped and given back (the type's `bytes` reads it, issuing nothing);
    // the camera's calls go over the v2 call.
    ("frame_buffer", &["SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP"]),
    ("bytes", &[]),
    ("frame_buffer_bytes", &["SYS_IPC_CALL"]),
    ("frame_next", &["SYS_IPC_CALL"]),
    ("frame_close", &["SYS_IPC_CALL"]),
];

/// The POSIX pipe of a process (`sys::pipe::NAME(..)`): the bodies reach the
/// kernel through the byte pipe's doorbell trait, which this scanner does not
/// follow, so what each public function issues is written out here and held
/// to the source by `the_pipe_table_names_every_public_function`.
pub(super) const PIPE_SRC: &str = include_str!("../../../../../crates/core/libsys/src/pipe.rs");
pub(super) const PIPE_REACH: &[(&str, &[&str])] = &[
    // A region made and mapped; unmapped again when the start fails. A full record of kept regions asks which of its
    // handles are closed (`mem::keep_word`).
    ("create", &["SYS_MO_CREATE", "SYS_MO_MAP", "SYS_MO_UNMAP", "SYS_CAP_INFO"]),
    // A region received: its size read, mapped; unmapped when it is no pipe.
    ("adopt", &["MEMOBJ_ACQUIRE", "SYS_MO_MAP", "SYS_MO_UNMAP", "SYS_CAP_INFO"]),
    ("adopt_role", &["MEMOBJ_ACQUIRE", "SYS_MO_MAP", "SYS_MO_UNMAP", "SYS_CAP_INFO"]),
    // Data moves in memory; a side sleeps on the ring's event word and the
    // other wakes it, and a lock word records the caller's Domain by its label.
    ("read", &["SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "DOMAIN_LABEL"]),
    ("write", &["SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "DOMAIN_LABEL"]),
    ("try_read", &["SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "DOMAIN_LABEL"]),
    ("try_write", &["SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "DOMAIN_LABEL"]),
    ("ready", &[]),
    // The last close of an end gives it up to the kernel (which wakes the
    // peer); both closed release the region.
    ("close", &["MEMOBJ_END_DROP", "SYS_MO_UNMAP"]),
    ("region_of", &[]),
    ("capacity", &[]),
    ("claimed", &[]),
];
pub(super) const TOPOLOGY_SRC: &str = include_str!("../../../../../crates/core/topology/src/builder.rs");

/// The images the shell starts as pipeline stages: the `Cap<Launch>` grants
/// its row may hold (`SH_LAUNCHES` and the package tool's `PKG_LAUNCH` in the
/// topology builder) that have a native profile. A pipe end arrives in
/// their startup block as a region, which `startup_init` maps, and a read,
/// write or close on it sleeps, wakes and gives the end up. Their rows
/// carry what `PIPE_STAGE_REACH` lists even though no source line names
/// it; an image the shell cannot start does not get it.
///
/// **Derived, not listed**: a tool added to the shell's launch list is a
/// stage the moment it is in it, and this finds it.
pub(super) fn pipe_stages() -> Vec<String> {
    let mut out = Vec::new();
    for (start, close) in [("pub const SH_LAUNCHES: &[(&[u8], bool)] = &[", "\n];"), ("const PKG_LAUNCH: CapSpec = launch(", ");")] {
        let at = TOPOLOGY_SRC.find(start).unwrap_or_else(|| panic!("builder.rs no longer has `{start}`"));
        let rest = &TOPOLOGY_SRC[at..];
        let end = rest.find(close).expect("the end of the grant list") + close.len();
        let mut span = &rest[..end];
        while let Some(id_start) = span.find("TASK_") {
            let id_len = span[id_start..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).expect("the end of a name");
            let id = &span[id_start..id_start + id_len];
            span = &span[id_start + id_len..];
            if !id.ends_with("_IMAGE") {
                continue;
            }
            let def = format!("pub const {id}: &[u8] = b\"");
            let d = TOPOLOGY_SRC.find(&def).unwrap_or_else(|| panic!("builder.rs does not define {id}")) + def.len();
            let name = &TOPOLOGY_SRC[d..d + TOPOLOGY_SRC[d..].find('"').unwrap()];
            if IMAGE_PROFILES.iter().any(|p| p.image == name) && !out.iter().any(|o| o == name) {
                out.push(name.to_string());
            }
        }
    }
    out
}
pub(super) const PIPE_STAGE_REACH: &[&str] = &[
    "SYS_MO_MAP", "SYS_MO_UNMAP", "SYS_FUTEX_WAIT", "SYS_FUTEX_WAKE", "DOMAIN_LABEL", "MEMOBJ_ACQUIRE",
    "MEMOBJ_END_DROP",
];

/// The host keys by the name of their constant in `azos_devif::key`.
pub(super) const DEV_KEYS: &[(&str, u16)] = &[
    ("ENTROPY", azos_devif::key::ENTROPY),
    ("GPIO", azos_devif::key::GPIO),
    ("I2C", azos_devif::key::I2C),
    ("PWM", azos_devif::key::PWM),
    ("MOTOR", azos_devif::key::MOTOR),
    ("SENSOR", azos_devif::key::SENSOR),
    ("TIME", azos_devif::key::TIME),
    ("BLOCK", azos_devif::key::BLOCK),
    ("CLOCK", azos_devif::key::CLOCK),
    ("LINK_KEY", azos_devif::key::LINK_KEY),
    ("POWER", azos_devif::key::POWER),
    ("FLIGHT", azos_devif::key::FLIGHT),
    ("BEHAVIOR", azos_devif::key::BEHAVIOR),
    ("CONFIG", azos_devif::key::CONFIG),
    ("OTA", azos_devif::key::OTA),
    ("SPI", azos_devif::key::SPI),
    ("CAN", azos_devif::key::CAN),
    ("UART", azos_devif::key::UART),
    ("ADC", azos_devif::key::ADC),
    ("VM", azos_devif::key::VM),
    ("VCPU", azos_devif::key::VCPU),
    ("NET", azos_devif::key::NET),
    ("DISPLAY", azos_devif::key::DISPLAY),
    ("MEMCTL", azos_devif::key::MEMCTL),
    ("KEYS", azos_devif::key::KEYS),
    ("SOUND", azos_devif::key::SOUND),
    ("POWER_ASSERT", azos_devif::key::POWER_ASSERT),
    ("VOLUME", azos_devif::key::VOLUME),
    ("FRAME", azos_devif::key::FRAME),
    ("AUTHORITY", azos_devif::key::AUTHORITY),
    ("ENERGY_POLICY", azos_devif::key::ENERGY_POLICY),
    ("INFER", azos_devif::key::INFER),
];

/// The kernel-hosted interfaces the image's sources name (`dev::key::NAME`).
pub(super) fn derive_ifaces(image: &str) -> BTreeSet<u16> {
    let (lang, files) = sources_of(image);
    let mut out = BTreeSet::new();
    if lang == Lang::RustStd {
        // `std::alloc::System` is the hardened allocator, keyed and
        // randomized from the entropy interface (stdrt `alloc.rs`).
        out.insert(azos_devif::key::ENTROPY);
    }
    if lang != Lang::Rust && lang != Lang::RustStd {
        return out;
    }
    for &(path, src) in files {
        let code = lex(src, false);
        for (at, id) in idents(&code) {
            if libsys_module_before(&code[..at]) == Some("rand") {
                if let Some(reach) = rand_reach(path, id) {
                    out.extend(reach.ifaces.iter().copied());
                }
            }
        }
        for (at, _) in code.match_indices("dev::key::") {
            let name: String = code[at + "dev::key::".len()..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let key = DEV_KEYS
                .iter()
                .find(|k| k.0 == name)
                .unwrap_or_else(|| panic!("{path}: names `dev::key::{name}`, which DEV_KEYS does not list"))
                .1;
            out.insert(key);
        }
        // A task-served interface has no `dev::key` call: its endpoint is
        // looked up by name.
        if code.contains("lookup_endpoint(ml::INFER_ENDPOINT") {
            out.insert(azos_devif::key::INFER);
        }
        // The client of an I2C device whose endpoint its row names.
        if code.contains("I2cClient::new(") {
            out.insert(azos_devif::key::I2C);
        }
    }
    out
}
pub(super) const DISPATCH: &str = include_str!("../../../../../crates/core/syscall/src/dispatch.rs");
pub(super) const HANDLERS: &str = include_str!("../../../../../crates/core/syscall/src/handlers.rs");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Lang {
    Asm,
    Rust,
    /// A program on `std` (the SDK, `*-unknown-azos`): its own calls are
    /// followed like a `Rust` image's, and `std` adds the calls of the
    /// port layer a program can reach whatever it says (`STDRT`), and the
    /// entropy interface its allocator draws from.
    RustStd,
    /// A static Linux binary from C. It issues LINUX numbers
    /// through `lx_scN(NR_<name>, ..)`; its profile is the native numbers
    /// those calls reach through the personality
    /// (`azos_linux_abi::TABLE`).
    LinuxC,
}

macro_rules! src {
    ($p:literal) => {
        ($p, include_str!(concat!("../../../../../", $p)))
    };
}

/// Every image and the sources its `Makefile` rule compiles into it.
/// INADRV.ELF: the chip logic, a crate of its own (shared with the
/// kernel host, no syscalls), and with Kconfig AZ_MODULES the host of
/// INA219.AZ (`az.rs`), whose calls the row lists only then.
pub(super) const INADRV_COMMON: [(&str, &str); 5] = [
    src!("userspace/drivers/ina_drv/src/main.rs"),
    src!("userspace/drivers/ina_drv/src/request.rs"),
    src!("crates/drivers/ina219/src/lib.rs"),
    src!("crates/drivers/ina219/src/chip.rs"),
    src!("crates/drivers/ina219/src/board.rs"),
];
#[cfg(not(feature = "az-modules"))]
pub(super) const INADRV_SOURCES: &[(&str, &str)] = &INADRV_COMMON;
#[cfg(feature = "az-modules")]
pub(super) const INADRV_SOURCES: &[(&str, &str)] = &[
    INADRV_COMMON[0], INADRV_COMMON[1], INADRV_COMMON[2], INADRV_COMMON[3], INADRV_COMMON[4],
    src!("userspace/drivers/ina_drv/src/az.rs"),
];

pub(super) const SOURCES: &[(&str, Lang, &[(&str, &str)])] = &[
    ("HELLO.ELF", Lang::Asm, &[src!("userspace/tests/hello/hello.S")]),
    // The kernel tracer's reader.
    ("TRACECTL.ELF", Lang::Rust, &[
        src!("userspace/services/tracectl/src/main.rs"),
        src!("userspace/services/tracectl/src/capture.rs"),
        src!("userspace/services/tracectl/src/profile.rs"),
        // `profile.rs` pulls the profiler core in by #[path].
        src!("crates/core/trace/src/prof.rs"),
    ]),
    // The component manager: its loop and its supervision tree (the
    // pure half, `tree.rs`) and the table of IDL failure contracts.
    ("COMPMGR.ELF", Lang::Rust, &[
        src!("userspace/services/compmgr/src/main.rs"),
        src!("userspace/services/compmgr/src/plan.rs"),
        src!("userspace/services/compmgr/src/scratch.rs"),
        src!("userspace/services/compmgr/src/tree.rs"),
        src!("userspace/services/compmgr/src/contracts.rs"),
        src!("userspace/services/compmgr/src/request.rs"),
    ]),
    // The Decisions object's server (the pure decoder is `bin.rs`) and
    // its client tool (the command line and output are `cli.rs`).
    ("DECISD.ELF", Lang::Rust, &[
        src!("userspace/services/decisd/src/main.rs"),
        src!("userspace/services/decisd/src/bin.rs"),
        src!("userspace/lib/audit/src/lib.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/calls.rs"),
    ]),
    // The ACPI service: the loop and the machine, the pure modules beside it,
    // and the allocator it links.
    ("ACPID.ELF", Lang::Rust, &[
        src!("userspace/services/acpid/src/main.rs"),
        src!("userspace/services/acpid/src/events.rs"),
        src!("userspace/services/acpid/src/firmware.rs"),
        src!("userspace/services/acpid/src/service.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/port.rs"),
        src!("userspace/lib/ualloc/src/native.rs"),
    ]),
    // The Input object's server: the pure focus decisions and the loop.
    ("INPUTD.ELF", Lang::Rust, &[
        src!("userspace/services/inputd/src/main.rs"),
        src!("userspace/services/inputd/src/focus.rs"),
        src!("userspace/services/inputd/src/stream.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/port.rs"),
        src!("userspace/lib/srv/src/sys/doorbell.rs"),
    ]),
    // The compositor: the Compositor object's server (the windows, the
    // trusted path's timing, the surface's cut and the panels are the pure
    // modules) and the loop around the Display interface.
    ("COMPSRV.ELF", Lang::Rust, &[
        src!("userspace/services/compositor/src/main.rs"),
        src!("userspace/services/compositor/src/windows.rs"),
        src!("userspace/services/compositor/src/trust.rs"),
        src!("userspace/services/compositor/src/bands.rs"),
        src!("userspace/services/compositor/src/panel.rs"),
        // `main.rs` includes the framebuffer console's font by #[path].
        src!("crates/drivers/fb/src/font.rs"),
    ]),
    // The kernel log's sink; the ring's wire is shared with the kernel.
    ("LOGD.ELF", Lang::Rust, &[
        src!("userspace/services/logd/src/main.rs"),
        src!("userspace/services/logd/src/keep.rs"),
        src!("userspace/services/logd/src/vol.rs"),
        src!("userspace/lib/logstore/src/lib.rs"),
        src!("userspace/lib/logstore/src/batch.rs"),
        src!("userspace/lib/logstore/src/store.rs"),
        src!("userspace/lib/logstore/src/stall.rs"),
        src!("crates/drivers/console/src/klog/wire.rs"),
    ]),
    // The reference auditor: the contract's reader and logd's file ring.
    ("AUDREF.ELF", Lang::Rust, &[
        src!("userspace/services/audref/src/main.rs"),
        src!("userspace/services/audref/src/sink.rs"),
        src!("userspace/services/logd/src/vol.rs"),
        src!("userspace/lib/audit/src/lib.rs"),
        src!("userspace/lib/logstore/src/lib.rs"),
        src!("userspace/lib/logstore/src/batch.rs"),
        src!("userspace/lib/logstore/src/store.rs"),
        src!("userspace/lib/logstore/src/stall.rs"),
        src!("crates/drivers/console/src/klog/wire.rs"),
    ]),
    // The pressure service: the policy, the service around it and the program.
    ("PRESSD.ELF", Lang::Rust, &[
        src!("userspace/services/pressd/src/main.rs"),
        src!("userspace/services/pressd/src/policy.rs"),
        src!("userspace/services/pressd/src/service.rs"),
    ]),
    ("WHY.ELF", Lang::RustStd, &[
        src!("userspace/services/why/src/main.rs"),
        src!("userspace/services/why/src/cli.rs"),
        src!("userspace/services/why/src/crash.rs"),
        src!("userspace/services/why/src/woke.rs"),
        src!("crates/core/recovery/src/crashdump.rs"),
    ]),
    // The ported search and find tools: the upstream sources of the ports name
    // `std::fs`, which brings the file layer's ops into the row.
    ("RG.ELF", Lang::RustStd, &[
        src!("third_party/ports/ripgrep/crates/core/flags/config.rs"),
    ]),
    ("FD.ELF", Lang::RustStd, &[
        src!("third_party/ports/fd-find/src/filesystem.rs"),
        src!("third_party/ports/fd-find/src/dir_entry.rs"),
    ]),
    // The ported editor: it names `std::fs` (the file it edits is read and
    // saved through it), which brings the whole file layer into the row,
    // and reaches the terminal through `std::os::azos` (the port layer's
    // endpoint call). Its other sources call its own `sys` module, the
    // platform backend, not libsys: they are not listed.
    ("KIBI.ELF", Lang::RustStd, &[
        src!("third_party/ports/kibi/src/syntax.rs"),
        src!("third_party/ports/kibi/src/azos.rs"),
    ]),
    // The commands built from uutils: the program, and what the command itself names of `std`.
    ("CAT.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/cat.rs"),
        src!("third_party/patches/uu_cat/src/cat.rs"),
    ]),
    ("TRUE.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/true.rs"),
        src!("third_party/vendor/uu_true/src/true.rs"),
    ]),
    ("FALSE.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/false.rs"),
        src!("third_party/vendor/uu_false/src/false.rs"),
    ]),
    ("PWD.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/pwd.rs"),
        src!("third_party/vendor/uu_pwd/src/pwd.rs"),
    ]),
    ("BASENAME.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/basename.rs"),
        src!("third_party/vendor/uu_basename/src/basename.rs"),
    ]),
    ("DIRNAME.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/dirname.rs"),
        src!("third_party/patches/uu_dirname/src/dirname.rs"),
    ]),
    ("UUTILS.ELF", Lang::RustStd, &[
        src!("third_party/ports/uutils/src/bin/uutils.rs"),
        src!("third_party/patches/uu_cat/src/cat.rs"),
        src!("third_party/vendor/uu_true/src/true.rs"),
        src!("third_party/vendor/uu_false/src/false.rs"),
        src!("third_party/vendor/uu_pwd/src/pwd.rs"),
        src!("third_party/vendor/uu_basename/src/basename.rs"),
        src!("third_party/patches/uu_dirname/src/dirname.rs"),
    ]),
    // The Packages object's installer (the pure half is the library's)
    // and its client tool. The installer is a std program (its package
    // source dials a pinned HTTPS server with `std::net`, userspace/lib/tls).
    ("PKGD.ELF", Lang::RustStd, &[
        src!("userspace/services/pkgd/src/main.rs"),
        src!("userspace/services/pkgd/src/stage.rs"),
        src!("userspace/services/pkgd/src/snap.rs"),
        src!("userspace/services/pkgd/src/tftp.rs"),
        src!("userspace/lib/tls/src/remote.rs"),
    ]),
    ("AZPKG.ELF", Lang::Rust, &[src!("userspace/services/azpkg/src/main.rs")]),
    // The std port tested from inside (`userspace/tests/sdktest`): the allocator,
    // threads, locks, the clock, sockets. Autorun on its own volume
    // (`disk-<isa>-sdktest.img`), never part of a shipped system.
    ("SDKDIR.ELF", Lang::RustStd, &[src!("userspace/tests/sdktest/src/sdkdir.rs")]),
    ("SDKTEST.ELF", Lang::RustStd, &[
        src!("userspace/tests/sdktest/src/main.rs"),
        src!("userspace/tests/sdktest/src/image_stat.rs"),
    ]),
    ("SYSTEST.ELF", Lang::Asm, &[src!("userspace/tests/syscall_test/test.S")]),
    ("GPIODRV.ELF", Lang::Rust, &[src!("userspace/drivers/gpio_drv/src/main.rs")]),
    ("MLSRV.ELF", Lang::Rust, &[
        src!("userspace/services/infsrv/src/main.rs"),
        // Its modules that call libsys; the library half (lib.rs and what it
        // declares) makes no system call.
        src!("userspace/services/infsrv/src/bundles.rs"),
        src!("userspace/services/infsrv/src/out.rs"),
        src!("userspace/services/infsrv/src/selftest.rs"),
        src!("userspace/services/infsrv/src/sysplat.rs"),
        src!("userspace/services/infsrv/src/volume.rs"),
    ]),
    ("UHELLO.ELF", Lang::Rust, &[src!("userspace/tests/uhello/src/main.rs")]),
    ("EPSRV.ELF", Lang::Rust, &[src!("userspace/tests/epsrv/src/main.rs")]),
    ("ABICHILD.ELF", Lang::Rust, &[
        src!("userspace/tests/abichild/src/main.rs"),
        src!("userspace/tests/abichild/src/linux_fork_probe.rs"),
        src!("userspace/tests/abichild/src/riscv64.rs"),
        src!("userspace/tests/abichild/src/riscv64_linux_fork.rs"),
        src!("userspace/tests/abichild/src/aarch64.rs"),
        src!("userspace/tests/abichild/src/aarch64_linux_fork.rs"),
        src!("userspace/tests/abichild/src/x86_64.rs"),
        src!("userspace/tests/abichild/src/x86_64_linux_fork.rs"),
        src!("userspace/tests/abichild/src/shared.rs"),
        src!("userspace/tests/abichild/src/riscv64_vregs.rs"),
        src!("userspace/tests/abichild/src/linux_fork_notes.rs"),
        src!("userspace/tests/abichild/src/notes.rs"),
    ]),
    ("VSSRV.ELF", Lang::Rust, &[
        src!("userspace/bench/vssrv/src/main.rs"),
        // Both pulled in with `#[path]` from `vsbench`: the wire protocol
        // and the loop, so the two halves cannot drift.
        src!("userspace/bench/vsbench/src/ipc_proto.rs"),
        src!("userspace/bench/vsbench/src/serve.rs"),
        // `ipc-roundtrip-port`'s server: the runtime on a port.
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/port.rs"),
    ]),
    ("REFLEX.ELF", Lang::Rust, &[
        src!("userspace/services/reflex/src/main.rs"),
        src!("userspace/services/reflex/src/decide.rs"),
        src!("userspace/services/companion_client/src/stopask.rs"),
    ]),
    ("COMPCLI.ELF", Lang::Rust, &[
        src!("userspace/services/companion_client/src/main.rs"),
        src!("userspace/services/companion_client/src/stopask.rs"),
        // The forward-secret link client session.
        src!("userspace/services/companion_client/src/link.rs"),
        src!("userspace/services/companion_client/src/behave.rs"),
        src!("crates/domains/robot/behavior/src/containment.rs"),
        src!("userspace/services/companion_client/src/ml.rs"),
        src!("userspace/services/companion_client/src/mlcall.rs"),
        src!("userspace/services/companion_client/src/camera.rs"),
        src!("userspace/services/companion_client/src/wire.rs"),
    ]),
    ("CAPTEST.ELF", Lang::Rust, &[
        src!("userspace/tests/captest/src/main.rs"),
        // The ABI cases shared with the micro kernel's captest; they
        // issue their calls through `main.rs`'s `RingThree`.
        src!("userspace/tests/captest/src/abi_cases.rs"),
        src!("userspace/tests/captest/src/filemap.rs"),
        src!("userspace/tests/captest/src/no_network.rs"),
        src!("userspace/tests/captest/src/verdict.rs"),
        src!("userspace/tests/captest/src/riscv64.rs"),
        src!("userspace/tests/captest/src/aarch64.rs"),
        src!("userspace/tests/captest/src/x86_64.rs"),
    ]),
    ("LATBENCH.ELF", Lang::Rust, &[src!("userspace/bench/latbench/src/main.rs")]),
    ("ABITEST.ELF", Lang::Rust, &[
        src!("userspace/tests/abitest/src/main.rs"),
        src!("userspace/tests/abitest/src/caps.rs"),
        src!("userspace/tests/abitest/src/file.rs"),
        src!("userspace/tests/abitest/src/fpu.rs"),
        src!("userspace/tests/abitest/src/riscv64.rs"),
        src!("userspace/tests/abitest/src/riscv64_fregs.rs"),
        src!("userspace/tests/abitest/src/riscv64_vector.rs"),
        src!("userspace/tests/abitest/src/aarch64.rs"),
        src!("userspace/tests/abitest/src/x86_64.rs"),
        src!("userspace/tests/abitest/src/io.rs"),
        src!("userspace/tests/abitest/src/lent_wait.rs"),
        src!("userspace/tests/abitest/src/memory.rs"),
        src!("userspace/tests/abitest/src/net.rs"),
        src!("userspace/tests/abitest/src/process.rs"),
        src!("userspace/tests/abitest/src/ring_checks.rs"),
        src!("userspace/tests/abitest/src/syscall_entry.rs"),
        src!("userspace/tests/abitest/src/sysret.rs"),
        src!("userspace/tests/abitest/src/threads.rs"),
        src!("userspace/tests/abitest/src/vdso.rs"),
        src!("userspace/tests/abitest/src/verdict.rs"),
        src!("crates/core/recovery/src/crashdump.rs"),
        // Pulled in with `#[path]` from `abichild`: the process-tree
        // helpers and the child spawner.
        src!("userspace/tests/abichild/src/shared.rs"),
        src!("userspace/tests/abichild/src/riscv64_vregs.rs"),
        src!("userspace/tests/abichild/src/linux_fork_notes.rs"),
        src!("userspace/tests/abichild/src/notes.rs"),
    ]),
    ("NTEST.ELF", Lang::Rust, &[
        src!("userspace/tests/ntest/src/main.rs"),
        // The frame, the crate's library: no `mod` line of the entry names it.
        src!("userspace/tests/ntest/src/lib.rs"),
        src!("userspace/tests/ntest/src/start.rs"),
        src!("userspace/tests/ntest/src/caps.rs"),
        src!("userspace/tests/ntest/src/dirs.rs"),
        src!("userspace/tests/ntest/src/exhaust.rs"),
        src!("userspace/tests/ntest/src/files.rs"),
        src!("userspace/tests/ntest/src/ipc.rs"),
        src!("userspace/tests/ntest/src/memory.rs"),
        src!("userspace/tests/ntest/src/sched.rs"),
    ]),
    // The frame without `start.rs`: this image starts no other.
    ("NTFILES.ELF", Lang::Rust, &[
        src!("userspace/tests/ntest/src/bin/ntfiles/main.rs"),
        src!("userspace/tests/ntest/src/lib.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/cut.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/fill.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/full.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/names.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/race.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/record.rs"),
        src!("userspace/tests/ntest/src/bin/ntfiles/tcp.rs"),
    ]),
    ("IPCTEST.ELF", Lang::Rust, &[
        src!("userspace/tests/ipctest/src/main.rs"),
        src!("userspace/tests/ipctest/src/group.rs"),
        src!("userspace/tests/ipctest/src/peers.rs"),
        src!("userspace/tests/ipctest/src/revoke.rs"),
        src!("userspace/tests/ipctest/src/runner.rs"),
        src!("userspace/tests/ipctest/src/window.rs"),
        src!("userspace/tests/ipctest/src/write_notice.rs"),
    ]),
    ("MEMPRESS.ELF", Lang::Rust, &[src!("userspace/tests/mempress/src/main.rs")]),
    ("STRESS.ELF", Lang::Rust, &[
        src!("userspace/tests/stress/src/main.rs"),
        src!("userspace/tests/stress/src/calls.rs"),
        src!("userspace/tests/stress/src/filed.rs"),
        src!("userspace/tests/stress/src/lent.rs"),
        src!("userspace/tests/stress/src/life.rs"),
        src!("userspace/tests/stress/src/map.rs"),
        src!("userspace/tests/stress/src/plan.rs"),
        src!("userspace/tests/stress/src/ring.rs"),
    ]),
    // The image carries the `--features azos` build (`Makefile`,
    // `$(VSBENCH_ELF)`), so `abi_linux.rs` is not part of it.
    ("VSBENCH.ELF", Lang::Rust, &[
        src!("userspace/bench/vsbench/src/main.rs"),
        src!("userspace/bench/vsbench/src/fault_cost.rs"),
        src!("userspace/bench/vsbench/src/abi_azos.rs"),
        src!("userspace/bench/vsbench/src/bench_core.rs"),
        src!("userspace/bench/vsbench/src/domains.rs"),
        src!("userspace/bench/vsbench/src/ioring.rs"),
        src!("userspace/bench/vsbench/src/ipc.rs"),
        src!("userspace/bench/vsbench/src/mem.rs"),
        src!("userspace/bench/vsbench/src/idle.rs"),
        src!("userspace/bench/vsbench/src/periodic.rs"),
        src!("userspace/bench/vsbench/src/net.rs"),
        src!("userspace/bench/vsbench/src/proc.rs"),
        src!("userspace/bench/vsbench/src/scale.rs"),
        src!("userspace/bench/vsbench/src/sched.rs"),
        src!("userspace/bench/vsbench/src/sched_stats.rs"),
        src!("userspace/bench/vsbench/src/shell.rs"),
        src!("userspace/bench/vsbench/src/threads.rs"),
        src!("userspace/bench/vsbench/src/vdso.rs"),
        // The wire protocol, pulled in with `#[path]`. The server LOOP is
        // NOT part of this image — see `ipc_proto.rs`.
        src!("userspace/bench/vsbench/src/ipc_proto.rs"),
    ]),
    ("BUZZDRV.ELF", Lang::Rust, &[
        src!("userspace/drivers/buzz_drv/src/main.rs"),
        // The endpoint loop, shared with every ring-3 host.
        src!("crates/core/devhost-api/src/ring3.rs"),
        // The chip logic, a crate of its own
        // (shared with the kernel host): no syscalls.
        src!("crates/drivers/buzzer/src/lib.rs"),
    ]),
    ("INADRV.ELF", Lang::Rust, INADRV_SOURCES),
    ("RTCDRV.ELF", Lang::Rust, &[
        src!("userspace/drivers/rtc_drv/src/main.rs"),
        // The host both placements share, and the endpoint loop of a
        // ring-3 one; the chip logic is a crate of its own: no syscalls.
        src!("crates/core/devhost-api/src/ring3.rs"),
        src!("crates/drivers/rtc/src/lib.rs"),
    ]),
    ("RNGDRV.ELF", Lang::Rust, &[
        src!("userspace/drivers/rng_drv/src/main.rs"),
        // The device logic, shared with nothing that makes a syscall.
        src!("crates/drivers/virtio-rng/src/lib.rs"),
        src!("crates/drivers/virtio-rng/src/mmio.rs"),
        src!("crates/drivers/virtio-rng/src/pci.rs"),
        src!("crates/drivers/virtio-pci/src/transport.rs"),
    ]),
    ("ACCEL.ELF", Lang::Rust, &[
        src!("userspace/tests/accel/src/main.rs"),
        // The contract and the software backend make no syscalls.
        src!("crates/core/accel/src/serve.rs"),
    ]),
    ("HIDDRV.ELF", Lang::Rust, &[
        src!("userspace/drivers/hid_drv/src/main.rs"),
        // The class logic and the boundary, shared with the kernel placement:
        // no syscalls.
        src!("crates/drivers/usb-hid/src/driver.rs"),
    ]),
    // The user shell. Its modules other than
    // `main.rs` are pure (no syscalls), listed so a call added to one of
    // them is still derived.
    ("SH.ELF", Lang::Rust, &[
        src!("userspace/services/sh/src/main.rs"),
        src!("userspace/services/sh/src/parse.rs"),
        src!("userspace/services/sh/src/path.rs"),
        src!("userspace/services/sh/src/req.rs"),
        src!("userspace/services/sh/src/jail.rs"),
        src!("userspace/services/sh/src/jobs.rs"),
        src!("userspace/services/sh/src/limit.rs"),
        src!("userspace/services/sh/src/ident.rs"),
        src!("userspace/services/sh/src/usage.rs"),
    ]),
    // The Terminal object's server: the loop, and the pure modules (the
    // editor, the discipline, the interface's implementation).
    ("TERMD.ELF", Lang::Rust, &[
        src!("userspace/services/termd/src/main.rs"),
        src!("userspace/services/termd/src/edit.rs"),
        src!("userspace/services/termd/src/disc.rs"),
        src!("userspace/services/termd/src/service.rs"),
        src!("userspace/services/termd/src/keys.rs"),
        src!("userspace/services/termd/src/mouse.rs"),
        src!("userspace/services/termd/src/input.rs"),
        src!("userspace/services/termd/src/secure.rs"),
    ]),
    // The login service: the loop that binds it to the system, and its
    // logic (no syscalls).
    ("LOGIND.ELF", Lang::Rust, &[
        src!("userspace/services/logind/src/main.rs"),
        src!("userspace/services/logind/src/daemon.rs"),
    ]),
    // The Names object's server: the loop and the interface's
    // implementation.
    ("NAMESD.ELF", Lang::Rust, &[
        src!("userspace/services/namesd/src/main.rs"),
        src!("userspace/services/namesd/src/service.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/calls.rs"),
    ]),
    // The RPC server: the loop and the host it runs the engine on (the
    // engine, `userspace/lib/rpc`, issues no call of its own).
    ("RPCSRV.ELF", Lang::Rust, &[src!("userspace/services/rpcsrv/src/main.rs")]),
    // The relay of the QUIC link: a std program that names `std::net` (the
    // stack's UDP sockets) and links the QUIC state machine and its TLS, none
    // of which issues a call of its own.
    ("RPCQUIC.ELF", Lang::RustStd, &[
        src!("userspace/services/rpcquic/src/main.rs"),
        src!("userspace/lib/quic/src/relay.rs"),
        src!("userspace/lib/quic/src/pump.rs"),
        src!("userspace/lib/quic/src/crypto.rs"),
        src!("userspace/lib/quic/src/suite.rs"),
        src!("userspace/lib/quic/src/identity.rs"),
    ]),
    // The Zenoh gateway: its loop, and the allocator it links.
    ("ZENOHD.ELF", Lang::Rust, &[
        src!("userspace/services/zenohd/src/main.rs"),
        src!("userspace/lib/rpc/src/endpoint.rs"),
        src!("userspace/lib/rpc/src/stream/socket.rs"),
        src!("userspace/services/zenohd/src/gw.rs"),
        src!("userspace/services/zenohd/src/route.rs"),
        src!("userspace/lib/ualloc/src/native.rs"),
    ]),
    // The audio server: its loop and the runtime it serves its calls on,
    // and the mixer and the decisions beside it (which issue no call of
    // their own).
    ("AUDIOD.ELF", Lang::Rust, &[
        src!("userspace/services/audiod/src/main.rs"),
        src!("userspace/services/audiod/src/budget.rs"),
        src!("userspace/services/audiod/src/mixer.rs"),
        src!("userspace/services/audiod/src/server.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/port.rs"),
    ]),
    // The PTP daemon: its loop, its NIC queue (the rings, the attach, the
    // kick, the wait), and the engine, codec and helpers beside it (which
    // issue no call of their own).
    ("PTPD.ELF", Lang::Rust, &[
        src!("userspace/services/ptpd/src/main.rs"),
        src!("userspace/services/ptpd/src/masters.rs"),
        src!("userspace/services/ptpd/src/queue.rs"),
        src!("userspace/services/ptpd/src/row.rs"),
        src!("userspace/services/ptpd/src/bmc.rs"),
        src!("userspace/services/ptpd/src/l2.rs"),
        src!("userspace/services/ptpd/src/link.rs"),
        src!("userspace/services/ptpd/src/port.rs"),
        src!("userspace/services/ptpd/src/wire.rs"),
    ]),
    // The NTP daemon: its loop and the codec, selection and server table beside it (which issue no call of their own).
    ("NTPD.ELF", Lang::Rust, &[
        src!("userspace/services/ntpd/src/main.rs"),
        src!("userspace/services/ntpd/src/pace.rs"),
        src!("userspace/services/ntpd/src/select.rs"),
        src!("userspace/services/ntpd/src/servers.rs"),
        src!("userspace/services/ntpd/src/wire.rs"),
    ]),
    // The MCP bridge: its loop, the engine and the rules it pulls in, and the
    // allocator it links.
    ("MCPD.ELF", Lang::Rust, &[
        src!("userspace/services/mcpd/src/main.rs"),
        src!("userspace/lib/rpc/src/endpoint.rs"),
        src!("userspace/lib/rpc/src/stream/socket.rs"),
        src!("userspace/services/mcpd/src/bridge.rs"),
        src!("userspace/services/mcpd/src/catalog.rs"),
        src!("userspace/services/mcpd/src/receipt.rs"),
        src!("userspace/services/mcpd/src/turns.rs"),
        src!("userspace/services/mcpd/src/warrant.rs"),
        src!("userspace/lib/ualloc/src/native.rs"),
    ]),
    // The SSH server: its loop and the pure modules beside it (the protocol
    // engine, the session), the line discipline and the shell's path and
    // request modules it includes, and the allocator it links.
    ("SSHD.ELF", Lang::RustStd, &[
        src!("userspace/services/sshd/src/main.rs"),
        src!("userspace/services/sshd/src/auth.rs"),
        src!("userspace/services/sshd/src/policy.rs"),
        src!("userspace/services/sshd/src/server.rs"),
        src!("userspace/services/sshd/src/session.rs"),
        src!("userspace/services/termd/src/disc.rs"),
        src!("userspace/services/termd/src/edit.rs"),
        src!("userspace/services/sh/src/path.rs"),
        src!("userspace/services/sh/src/req.rs"),
        src!("userspace/lib/ualloc/src/native.rs"),
    ]),
    ("TOOLBOX.ELF", Lang::Rust, &[src!("userspace/services/toolbox/src/main.rs"), src!("userspace/services/toolbox/src/beep.rs"), src!("userspace/services/toolbox/src/clock_cmd.rs"), src!("userspace/services/toolbox/src/fsck.rs"), src!("userspace/services/toolbox/src/host.rs"), src!("userspace/services/toolbox/src/log_view.rs"), src!("userspace/services/toolbox/src/metrics_view.rs"), src!("userspace/services/toolbox/src/ntp.rs"), src!("userspace/services/toolbox/src/ps_view.rs"), src!("userspace/services/toolbox/src/sensor_view.rs"), src!("userspace/services/toolbox/src/sound.rs"), src!("userspace/services/toolbox/src/swap.rs"), src!("userspace/services/toolbox/src/vm.rs"), src!("crates/drivers/console/src/klog/wire.rs"), src!("userspace/services/toolbox/src/input.rs"), src!("userspace/services/toolbox/src/window.rs")]),
    ("COREUTIL.ELF", Lang::Rust, &[
        src!("userspace/services/coreutil/src/main.rs"),
        src!("userspace/services/coreutil/src/native.rs"),
    ]),
    ("EXT4D.ELF", Lang::Rust, &[
        src!("userspace/services/ext4d/src/main.rs"),
        src!("userspace/services/ext4d/src/gather.rs"),
        src!("userspace/services/ext4d/src/lane.rs"),
        src!("userspace/services/ext4d/src/service.rs"),
        src!("userspace/lib/srv/src/lib.rs"),
        src!("userspace/lib/srv/src/sys/mod.rs"),
        src!("userspace/lib/srv/src/sys/calls.rs"),
    ]),
    ("INSTALL.ELF", Lang::Rust, &[
        src!("userspace/services/install/src/main.rs"),
        src!("userspace/lib/install/src/lib.rs"),
        src!("userspace/lib/install/src/flow.rs"),
        src!("userspace/lib/install/src/gpt.rs"),
    ]),
    ("POWER.ELF", Lang::Rust, &[
        src!("userspace/services/power/src/main.rs"),
        src!("userspace/services/power/src/lines.rs"),
        src!("userspace/services/power/src/orders.rs"),
        src!("userspace/services/power/src/policy.rs"),
        src!("userspace/services/power/src/devices.rs"),
        src!("userspace/services/power/src/battery.rs"),
        src!("userspace/services/power/src/degrade.rs"),
    ]),
    // One binary each of the family-tools crate, with the shared
    // module every one of them pulls in by `#[path]`.
    ("FLIGHT.ELF", Lang::Rust, &[
        src!("userspace/services/famtools/src/bin/flight.rs"),
        src!("userspace/services/famtools/src/common.rs"),
    ]),
    ("BEHAVIOR.ELF", Lang::Rust, &[
        src!("userspace/services/famtools/src/bin/behavior.rs"),
        src!("userspace/services/famtools/src/common.rs"),
    ]),
    ("CONFIG.ELF", Lang::Rust, &[
        src!("userspace/services/famtools/src/bin/config.rs"),
        src!("userspace/services/famtools/src/common.rs"),
    ]),
    ("OTA.ELF", Lang::Rust, &[
        src!("userspace/services/famtools/src/bin/ota.rs"),
        src!("userspace/services/famtools/src/common.rs"),
    ]),
    // Hypervisor H1: the virtual-machine monitor.
    ("VMMD.ELF", Lang::Rust, &[
        src!("userspace/services/vmmd/src/main.rs"),
        src!("userspace/services/vmmd/src/blk.rs"),
        src!("userspace/services/vmmd/src/console.rs"),
        src!("userspace/services/vmmd/src/ctl.rs"),
        src!("userspace/services/vmmd/src/dtb.rs"),
        src!("userspace/services/vmmd/src/guest.rs"),
        src!("userspace/services/vmmd/src/life.rs"),
        src!("userspace/services/vmmd/src/loader.rs"),
        src!("userspace/services/vmmd/src/mmio.rs"),
        src!("userspace/services/vmmd/src/model.rs"),
        src!("userspace/services/vmmd/src/net.rs"),
        src!("userspace/services/vmmd/src/pvh.rs"),
        src!("userspace/services/vmmd/src/ringlink.rs"),
        src!("userspace/services/vmmd/src/store.rs"),
        src!("userspace/services/vmmd/src/trap.rs"),
        src!("userspace/services/vmmd/src/virtq.rs"),
        // The trap rings' wire form, the kernel's file that vmmd includes.
        src!("crates/core/hv/src/trapwire.rs"),
    ]),
    // The Linux personality's test binary.
    ("LXHELLO.ELF", Lang::LinuxC, &[src!("userspace/tests/lxhello/lxhello.c")]),
];

/// Modules a binary declares that its image does not compile.
pub(super) const MODULES_NOT_IN_THE_IMAGE: &[(&str, &str, &str)] = &[
    ("VSBENCH.ELF", "abi_linux", "`#[cfg(feature = \"linux\")]`; the image is the azos build"),
    ("VSBENCH.ELF", "cgroup", "a module of `abi_linux`"),
    #[cfg(not(feature = "az-modules"))]
    ("INADRV.ELF", "az", "`#[cfg(feature = \"az\")]`: the host of INA219.AZ, built only with Kconfig AZ_MODULES"),
];

/// Syscalls a binary's source names that the binary never issues.
///
/// Static derivation cannot see that a wrapper refuses its argument before
/// the `ecall`. Each row is left OUT of the profile, with the reason. None
/// today: the one that was (a `mkdir` of an unterminated path) is an op of
/// the domain now, and its class is used by the binary's real calls too.
pub(super) const NEVER_ISSUED: &[(&str, &str, &str)] = &[
];

/// Calls a binary issues ON PURPOSE to see the FILTER refuse them. Named in
/// its source, left out of its profile, and asserted refused.
pub(super) const REFUSAL_PROBES: &[(&str, &str, &str)] = &[
    ("UHELLO.ELF", "SYS_IPC_CALL",
     "the runtime proof that a call outside a profile is refused, through the native \
      entries' IPC branch (Chain E cut 7): killed (exit 159) filtered, a negative answer \
      and `FAILED:` unfiltered; `userspace: minimal Rust ELF` and abitest assert it"),
];

/// Numbers a binary issues raw, on purpose, to watch the DISPATCHER refuse
/// them; no `SYS_*` constant names them. Left out of the row, whose audit
/// mode lets them through to the arm under test and records them
/// (`SAFETY_SECCOMP_AUDIT`). Both probes accept any negative return, and the
/// filter's own refusal is also `-1`, so a row that refused them would pass
/// the probe while testing something else.
pub(super) const AUDITED_PROBES: &[(&str, u16, &str)] = &[
    ("CAPTEST.ELF", 116, "an unassigned number, issued as `raw_syscall3(116, ..)`"),
    ("ABITEST.ELF", 999, "an unclaimed number, issued to watch the default arm refuse it"),
];

/// Live calls an audit-mode image issues raw, outside its row, to watch
/// the real arm refuse wrong arguments (the user
/// shell's calls, which only SH.ELF's row may list —
/// `only_the_shell_profile_lists_the_shell_calls`). Unlike
/// `AUDITED_PROBES` these numbers ARE assigned: the probe reaches the
/// call's own arm, which is the point.
pub(super) const AUDITED_LIVE_CALLS: &[(&str, u16, &str)] = &[
    ("ABITEST.ELF", 5, "SYS_SPAWN_EX with a bad version and no launch grant"),
    ("ABITEST.ELF", 9, "SYS_STOP on self and on a non-descendant"),
];

/// Ops an audit-mode image invokes on purpose outside its row, to watch
/// the real op refuse wrong arguments (the op counterpart of
/// `AUDITED_LIVE_CALLS`): the profile's audit mode lets them through and
/// records them.
pub(super) const AUDITED_OPS: &[(&str, u16, &str)] = &[
    ("ABITEST.ELF", azos_abi::invoke::LOG_CONSOLE_WAIT, "the console wait with w3 != 0"),
    ("CAPTEST.ELF", azos_abi::invoke::DOMAIN_SOCKET, "a socket asked without a grant"),
    // Not audit rows: the std file layer names the mutators, which these read-only tools
    // never call; their rows leave the class out, so a call to one is killed.
    ("KIBI.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from an editor that writes in place"),
    ("RG.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a read-only tool"),
    ("FD.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a read-only tool"),
    ("CAT.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a read-only tool"),
    ("UUTILS.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a read-only tool"),
    ("SDKDIR.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a child that only reads its lent directory"),
    ("PWD.ELF", azos_abi::invoke::NODE_RENAMEAT, "the std file layer's mutators, withheld from a tool that opens nothing"),
    ("PWD.ELF", azos_abi::invoke::NODE_OPENAT, "the std file layer's open, withheld from a tool that opens nothing"),
];

/// Ops an image reaches only as io_ring entries, which the scanner (it
/// follows `sys::NAME(..)` calls) does not see: `(image, op, the source
/// text that submits the entry)`. The kernel runs the entry only while
/// the row lists the op's class, and the source text must still be there.
pub(super) const RING_ENTRY_OPS: &[(&str, u16, &str)] = &[
    ("COMPCLI.ELF", azos_abi::invoke::MEMOBJ_ACQUIRE, "ring.register("),
];
