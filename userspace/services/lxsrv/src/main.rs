// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `LXSRV.ELF`: the Linux driver server skeleton.
//!
//! In the finished layer one such process runs per driver class, hosting
//! unmodified Linux modules over the `crates/drivers/lx/` base. It links **no
//! Linux object**; of `crates/drivers/lx/` it links only `lx_emul`, the
//! project's own Rust, so this image stays "Apache-2.0 OR GPL-2.0-only".
//! First it runs `lx_emul`'s cooperative loop on its own stacks and clock
//! ([`tasks`]), then the whole module path:
//!
//! 1. read `/fat/LXTEST.KO` (a relocatable object compiled from this
//!    project's own C, `userspace/tests/lxmod/lxtest.c`);
//! 2. check its `.modinfo` (GPL-compatible licence tag, exact `vermagic`);
//! 3. `DOMAIN_MODULE_VERIFY`: the kernel hashes the file bytes against the
//!    digest table built into the kernel image and grants a one-shot token;
//! 4. lay the module out in two anonymous regions (text, data) at the
//!    addresses the module window gives them (Kconfig `LX_MODULE_WINDOW_*`,
//!    mapped exactly there with `MapFlags::EXACT` while the verify token
//!    is live), resolve its imports against this server's export table and
//!    relocate it (`crates/core/lx-loader`);
//! 5. `DOMAIN_MODULE_MAP_X`: the kernel flips the text region read-write to
//!    read-execute (never both);
//! 6. call the module's `lxtest_init` and compare its result with the value
//!    computed here independently, then idle.
//!
//! Around the real path it probes the token rules the kernel must enforce: a
//! forged token, a range larger than the verified module, and a token used
//! twice are each refused. Every outcome prints one `[LXSRV]` line the gate
//! rows key on.
//!
//! Stage L1 adds the first Linux modules, built by Linux's own
//! Kbuild from the pinned tree (`make lx-kbuild`, in a container): when the
//! volume carries them, the server loads `LXBASE.KO` (the GPL glue in
//! `crates/drivers/lx/glue`, resolved against this server's host ABI) and then the
//! unmodified upstream `XZ_DEC.KO` (resolved against `LXBASE.KO`'s
//! `__ksymtab`, as the Linux loader resolves against exports), each through
//! the same verify/map-X path, and makes `xz_dec` decompress `XZTEST.XZ`.
//! This image still links no Linux object: the GPL code exists only inside
//! those `.ko` files, mapped at run time (`tools/lint/lx_license_lint.py`).
//!
//! The modules it loads are its arguments: the kernel works out, from the devices
//! the bus admitted, the leaves of this server's class and what they depend on,
//! in dependency order, and the component manager passes the list
//! (`NAME.KO:<text slot>:<data slot>` with Kconfig `LX_MODULE_MAP_PER_ID`, so a
//! module sits at the same address whatever else is loaded). A module's
//! imports resolve against the exports of the modules its `depends=` names,
//! then the host ABI. The server never chooses: asking the kernel to verify a
//! module that no admitted device justifies is refused, and `probe_unlisted`
//! shows it. Unload is the server's exit.

//! Its topology row (`lx-server` kernels only) grants one capability, READ on
//! the kernel entropy pool, which keys and randomizes its allocator
//! (`azos_ualloc`, Kconfig `USER_ALLOC_*`): a Linux server never holds an
//! actuator, and the skeleton needs nothing else.

#![no_std]
#![no_main]

// Its per-ISA tables and instructions have a branch for each of these; on any
// other ISA the build stops here instead of losing one.
#[cfg(not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("lxsrv: no counter or module ISA for this ISA (riscv64, aarch64, x86_64)");

use core::cell::UnsafeCell;
use azos_libsys as sys;

mod tasks;
use azos_lx_loader::{admit, Error, Isa, Layout, Module, Placement, Window};
use azos_ualloc::UserAlloc;

/// `vermagic` this server accepts (the test module's `.modinfo`). A Linux
/// module's is the kernel release string; L1 sets it from the pinned tag.
const VERMAGIC: &[u8] = b"azos-lx0";
const MODULE_PATH: &[u8] = b"/fat/LXTEST.KO\0";
const MODULE_NAME: &[u8] = b"LXTEST.KO";
/// The module file buffer. 64 KiB is the topology row's budget for it; the
/// test module is about 3 KiB.
const KO_MAX: usize = 64 * 1024;
const PAGE: u64 = 1 << azos_limits::PAGE_SHIFT;

struct Buf(UnsafeCell<[u8; KO_MAX]>);
// SAFETY: single-threaded process; the buffer is only touched from `run`.
unsafe impl Sync for Buf {}
static KO: Buf = Buf(UnsafeCell::new([0; KO_MAX]));

// ── the server's exports (what the module imports) ──────────────────────────

fn mix(acc: u64, v: u64) -> u64 {
    acc.rotate_left(5) ^ v.wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// Exported to the module: print a NUL-terminated string from its .rodata.
#[no_mangle]
pub extern "C" fn lx_test_log(msg: *const u8) {
    let mut line = [0u8; 96];
    let pre = b"[LXSRV] module says: ";
    line[..pre.len()].copy_from_slice(pre);
    let mut n = pre.len();
    // SAFETY: the module passes pointers into its own relocated .rodata,
    // NUL-terminated; the read is bounded by the line buffer.
    unsafe {
        let mut p = msg;
        while n < line.len() && *p != 0 {
            line[n] = *p;
            n += 1;
            p = p.add(1);
        }
    }
    sys::println(&line[..n]);
}

/// Exported to the module: the mixing step both sides compute.
#[no_mangle]
pub extern "C" fn lx_test_mix(acc: u64, v: u64) -> u64 {
    mix(acc, v)
}

/// The export table the loader resolves imports against. Sorted by name;
/// L1 replaces it with the generated `EXPORT_SYMBOL` table of the base.
fn export(name: &[u8]) -> Option<u64> {
    match name {
        b"lx_test_log" => Some(lx_test_log as extern "C" fn(*const u8) as usize as u64),
        b"lx_test_mix" => Some(lx_test_mix as extern "C" fn(u64, u64) -> u64 as usize as u64),
        _ => None,
    }
}

/// `lxtest_init`'s result, recomputed from `lxtest.c`'s definition. A
/// relocation that lands on the wrong address changes the module's answer.
fn expected_init() -> u64 {
    fn step(x: u64) -> u64 {
        let mut acc = x;
        for _ in 0..5 {
            acc = if acc & 1 != 0 { acc.wrapping_mul(3).wrapping_add(1) } else { acc >> 1 };
        }
        acc
    }
    let mut counter = 7u64;
    let mut acc = mix(0x4c58, counter);
    counter += 1;
    for i in 0..4u64 {
        acc = mix(acc, step(acc.wrapping_add(i)));
    }
    acc = mix(acc, b'l' as u64); // strings[1][0]
    mix(acc, counter)
}

// ── output ──────────────────────────────────────────────────────────────────

fn line(parts: &[&[u8]]) {
    let mut b = [0u8; 256];
    let mut n = 0;
    let mut cut = false;
    for p in parts {
        let take = p.len().min(b.len() - n);
        cut |= take < p.len();
        b[n..n + take].copy_from_slice(&p[..take]);
        n += take;
    }
    // A cut line says so: a silently truncated number reads as a wrong one
    // ("counter hz 1000000000" printed as "10000000").
    if cut {
        b[n - 3..n].copy_from_slice(b"...");
    }
    sys::println(&b[..n]);
}

fn hex(v: u64, out: &mut [u8; 18]) -> &[u8] {
    out[0] = b'0';
    out[1] = b'x';
    for i in 0..16 {
        let d = ((v >> (60 - 4 * i)) & 0xf) as u8;
        out[2 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
    }
    &out[..]
}

fn dec(v: i64, out: &mut [u8; 21]) -> &[u8] {
    let neg = v < 0;
    let mut u = v.unsigned_abs();
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    if neg {
        i -= 1;
        out[i] = b'-';
    }
    &out[i..]
}

fn idle() -> ! {
    loop {
        sys::sleep(1000);
    }
}

fn mmap_pages(bytes: u64) -> Option<u64> {
    let len = bytes.div_ceil(PAGE).max(1) * PAGE;
    sys::mem::map_anon(len as usize, sys::Prot::READ_WRITE).ok().map(|p| p.as_ptr() as u64)
}

struct Win(UnsafeCell<Option<Window>>);
// SAFETY: single-threaded process; only `plan_module` touches it.
unsafe impl Sync for Win {}
static WINDOW: Win = Win(UnsafeCell::new(None));

/// Where the module window puts a module's text and data (Kconfig
/// `LX_MODULE_WINDOW_*`). With a `slot` (Kconfig `LX_MODULE_MAP_PER_ID`: the
/// text and data base the kernel's map gave the module) it is that slot, the
/// same whatever else is loaded; without one the next free place. Planned
/// BEFORE the kernel is asked to verify the module, and a free place is taken
/// whatever the verdict: the build hashed every module at the address its
/// position in the load order gives it (`MODULE_POSTRELOC`), so a refused or
/// absent module must not shift the ones after it.
fn plan_module(l: &Layout, slot: Option<(u64, u64)>) -> Option<Placement> {
    // SAFETY: see `Win`.
    let w = unsafe { &mut *WINDOW.0.get() };
    let w = match w {
        Some(w) => w,
        None => w.insert(Window::new(azos_limits::LX_MODULE_WINDOW_BASE as u64, azos_limits::LX_MODULE_WINDOW_SIZE as u64, PAGE).ok()?),
    };
    match slot {
        // The slot's lengths are bounded by the data base and the window's end:
        // the module must fit before its data and inside the window.
        Some((text, data)) => {
            let end = azos_limits::LX_MODULE_WINDOW_BASE as u64 + azos_limits::LX_MODULE_WINDOW_SIZE as u64;
            w.place_in(&Placement { text_base: text, text_len: data.saturating_sub(text), data_base: data, data_len: end.saturating_sub(data) }, l).ok()
        }
        None => w.place(l).ok(),
    }
}

/// Map the regions of a planned placement at their exact addresses
/// (`mem::map_anon_at`). The kernel honours the exact
/// placement only while this task holds the module's verify token, so call it
/// after `DOMAIN_MODULE_VERIFY`.
fn map_module(p: &Placement) -> bool {
    [(p.text_base, p.text_len), (p.data_base, p.data_len)]
        .iter()
        .all(|&(at, len)| {
            len == 0
                || core::ptr::NonNull::new(at as usize as *mut u8).is_some_and(|p| {
                    sys::mem::map_anon_at(p, len as usize, sys::Prot::READ_WRITE, sys::MapFlags::NONE) == Ok(p)
                })
        })
}

// ── the module list the kernel hands the server ─────────────────────────────

/// Modules a server is handed at most (Kconfig `LX_MODULES_PER_SERVER`, the
/// kernel's and the manager's limit too).
const MAX_LIST: usize = azos_limits::LX_MODULES_PER_SERVER;
/// A volume name (`NAME1234.KO`).
const NAME_MAX: usize = 12;
/// Modules one module may depend on (`depends=`): the others of the list.
const MAX_DEPS: usize = MAX_LIST - 1;

/// One module of the list: its volume name and, with Kconfig
/// `LX_MODULE_MAP_PER_ID`, its slot (text and data base).
#[derive(Clone, Copy)]
struct Listed {
    name: [u8; NAME_MAX],
    len: usize,
    slot: Option<(u64, u64)>,
}

impl Listed {
    const EMPTY: Listed = Listed { name: [0; NAME_MAX], len: 0, slot: None };

    fn name(&self) -> &[u8] {
        &self.name[..self.len]
    }
}

fn hex_pages(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 8 {
        return None;
    }
    s.iter().try_fold(0u64, |a, &c| Some(a << 4 | (c as char).to_digit(16)? as u64))
}

/// `NAME.KO` or `NAME.KO:<text>:<data>` (slots in pages from the window base,
/// hex): the form `module_ops::class_list` writes.
fn parse_listed(tok: &[u8]) -> Option<Listed> {
    let mut it = tok.split(|&c| c == b':');
    let name = it.next().filter(|n| !n.is_empty() && n.len() <= NAME_MAX)?;
    let slot = match (it.next(), it.next(), it.next()) {
        (None, ..) => None,
        (Some(t), Some(d), None) => {
            let base = azos_limits::LX_MODULE_WINDOW_BASE as u64;
            Some((base + (hex_pages(t)? << azos_limits::PAGE_SHIFT), base + (hex_pages(d)? << azos_limits::PAGE_SHIFT)))
        }
        _ => return None,
    };
    let mut l = Listed { name: [0; NAME_MAX], len: name.len(), slot };
    l.name[..name.len()].copy_from_slice(name);
    Some(l)
}

/// The modules the kernel says this server loads, in load order: its
/// arguments after the program's name. A list with a token that is not a
/// module, or longer than [`MAX_LIST`], is refused whole (a FAIL, and nothing
/// loads): dependencies come first, so part of it is a base without its leaf.
fn read_list(out: &mut [Listed; MAX_LIST]) -> usize {
    let mut n = 0;
    for i in 1..sys::argc() {
        let Some(tok) = sys::arg(i) else { break };
        match parse_listed(tok) {
            Some(l) if n < MAX_LIST => {
                out[n] = l;
                n += 1;
            }
            Some(_) => {
                line(&[b"[LXSRV] FAIL: the module list is longer than LX_MODULES_PER_SERVER: none loaded"]);
                return 0;
            }
            None => {
                line(&[b"[LXSRV] FAIL: module list entry '", tok, b"' is not a module: none loaded"]);
                return 0;
            }
        }
    }
    n
}

// ── the module path ─────────────────────────────────────────────────────────

fn read_module(buf: &mut [u8]) -> Option<usize> {
    read_file(MODULE_PATH, buf)
}

// ── Linux modules built by Kbuild ──────────────────────────────

/// The Linux release the modules must be built from: the Linux tree's pinned
/// tag (.gitmodules), passed by the Makefile. The rest of `vermagic` is fixed by
/// `tools/build/lx_kbuild/common.config` (`SMP`, the default preemption model) and
/// the ISA, so a module built from another tree or config is refused.
const LX_RELEASE: &[u8] = match option_env!("LX_LINUX_RELEASE") {
    Some(v) => v.as_bytes(),
    None => b"unset",
};
#[cfg(target_arch = "riscv64")]
const LX_ARCH: &[u8] = b"riscv";
#[cfg(target_arch = "aarch64")]
const LX_ARCH: &[u8] = b"aarch64";
/// x86_64 defines no `MODULE_ARCH_VERMAGIC` (`arch/x86/include/asm/module.h`),
/// so `include/linux/vermagic.h`'s default, empty, ends its string.
#[cfg(target_arch = "x86_64")]
const LX_ARCH: &[u8] = b"";

/// The server's allocator (`azos_ualloc`, Kconfig `USER_ALLOC_*`): size-class
/// blocks, checksummed chunk headers, guard pages and, per the SECURITY
/// posture, a quarantine and randomized placement. It is the global allocator
/// and the one behind `lxh_alloc`/`lxh_free`: a module that frees a pointer it
/// was not given, frees one twice or writes past its block takes a recorded
/// fault in this process, not a silent corruption of a neighbour.
#[global_allocator]
static ALLOC: UserAlloc = UserAlloc::new();

/// Host ABI: `size` bytes aligned to `align` (a power of two), zeroed, or NULL.
#[no_mangle]
pub extern "C" fn lxh_alloc(size: usize, align: usize) -> *mut u8 {
    let p = ALLOC.malloc(size, align);
    if !p.is_null() {
        // SAFETY: `size` bytes the allocator just handed out.
        unsafe { core::ptr::write_bytes(p, 0, size) };
    }
    p
}

/// Host ABI: release a block `lxh_alloc` returned.
#[no_mangle]
pub extern "C" fn lxh_free(p: *const u8) {
    ALLOC.free(p as *mut u8);
}

/// Host ABI: the kernel's vDSO hwcap word (`azos_abi::vdso::HWCAP_*`, numbered
/// per ISA from 0: the running ISA's table gives its meaning).
#[no_mangle]
pub extern "C" fn lxh_hwcap() -> u64 {
    sys::vdso_hwcap()
}

extern "C" {
    fn memcpy(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memmove(d: *mut u8, s: *const u8, n: usize) -> *mut u8;
    fn memset(d: *mut u8, c: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

/// The major of the lx host ABI ([`host_abi`]).
pub const HOST_ABI_VERSION: u32 = 1;
/// Its minor: the symbols added since the major.
pub const HOST_ABI_MINOR: u32 = 0;

/// The host ABI (`crates/drivers/lx/HOST_ABI`): all a module may import from this
/// server. Linux symbols come from `LXBASE.KO`'s exports, never from here.
fn host_abi(name: &[u8]) -> Option<u64> {
    Some(match name {
        b"lxh_alloc" => lxh_alloc as extern "C" fn(usize, usize) -> *mut u8 as usize as u64,
        b"lxh_free" => lxh_free as extern "C" fn(*const u8) as usize as u64,
        b"lxh_hwcap" => lxh_hwcap as extern "C" fn() -> u64 as usize as u64,
        b"memcmp" => memcmp as unsafe extern "C" fn(*const u8, *const u8, usize) -> i32 as usize as u64,
        b"memcpy" => memcpy as unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8 as usize as u64,
        b"memmove" => memmove as unsafe extern "C" fn(*mut u8, *const u8, usize) -> *mut u8 as usize as u64,
        b"memset" => memset as unsafe extern "C" fn(*mut u8, i32, usize) -> *mut u8 as usize as u64,
        _ => return None,
    })
}

/// A file from `/fat`, copied into its own mapping (never unmapped, hence
/// `'static`), so a loaded module can keep borrowing its object bytes.
fn read_static(path: &[u8]) -> Option<&'static [u8]> {
    // SAFETY: `KO` is only touched from this thread, and the LXTEST path
    // that used it before is finished.
    let ko: &mut [u8; KO_MAX] = unsafe { &mut *KO.0.get() };
    let len = read_file(path, ko)?;
    let at = mmap_pages(len as u64)?;
    // SAFETY: freshly mapped, `len` bytes, read-write, never unmapped.
    let dst = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, len) };
    dst.copy_from_slice(&ko[..len]);
    Some(dst)
}

fn read_file(path: &[u8], buf: &mut [u8]) -> Option<usize> {
    let file = sys::fs::open_root(path, sys::OpenFlags::READ).ok()?;
    let mut n = 0;
    while n < buf.len() {
        let Ok(r @ 1..) = sys::fs::read(file.as_ref(), &mut buf[n..]) else { break };
        n += r;
    }
    Some(n)
}

/// The counter both sides of the Linux comparison read (riscv `time`, 10 MHz
/// on QEMU virt; aarch64 `cntvct_el0`), the one `userspace/bench/latbench`
/// uses. Under `-icount shift=0` one virtual ns is one instruction.
fn counter() -> u64 {
    let t: u64;
    #[cfg(target_arch = "riscv64")]
    // SAFETY: reads the time CSR, which AzOS exposes to U-mode.
    unsafe { core::arch::asm!("rdtime {}", out(reg) t, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: reads the virtual counter, readable at EL0 on AzOS.
    unsafe { core::arch::asm!("isb", "mrs {}, cntvct_el0", out(reg) t, options(nomem, nostack)) };
    // x86_64: the TSC in the kernel clock's ticks, the conversion the vDSO
    // publishes (libsys `uptime`, read in ring 3).
    #[cfg(target_arch = "x86_64")]
    { t = sys::uptime() as u64; }
    t
}

/// Calibration: a loop of exactly 2 x 4,000,000 instructions (decrement and
/// branch). Under -icount its ticks show what the machine adds around a
/// running task (timer interrupts, the scheduler, other tasks).
fn calibrate() -> u64 {
    let t0 = counter();
    #[cfg(target_arch = "riscv64")]
    // SAFETY: a register-only loop.
    unsafe { core::arch::asm!("li {n}, 4000000", "2:", "addi {n}, {n}, -1", "bnez {n}, 2b", n = out(reg) _, options(nomem, nostack)) };
    #[cfg(target_arch = "aarch64")]
    // SAFETY: a register-only loop.
    unsafe { core::arch::asm!("movz {n}, #0x3d, lsl #16", "movk {n}, #0x0900", "2:", "subs {n}, {n}, #1", "b.ne 2b", n = out(reg) _, options(nomem, nostack)) };
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a register-only loop.
    unsafe { core::arch::asm!("mov {n:e}, 4000000", "2:", "dec {n}", "jnz 2b", n = out(reg) _, options(nomem, nostack)) };
    counter() - t0
}

fn counter_hz() -> u64 {
    // riscv64: the `time` CSR's frequency is the device tree's
    // timebase-frequency, which the kernel publishes in the vDSO.
    #[cfg(target_arch = "riscv64")]
    return sys::vdso_timebase_hz();
    #[cfg(target_arch = "aarch64")]
    {
        let f: u64;
        // SAFETY: CNTFRQ_EL0 is readable wherever CNTVCT_EL0 is.
        unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
        f
    }
    // x86_64: the kernel clock's rate, which `counter` counts in.
    #[cfg(target_arch = "x86_64")]
    return sys::vdso_timebase_hz();
}

/// A Linux module loaded and mapped: the object (for its tables), its
/// data region (where its relocated `__ksymtab` lives) and the name it was
/// loaded under, which a later module's `depends=` names.
struct LxModule {
    name: Listed,
    loaded: azos_lx_loader::Loaded<'static>,
    data: &'static [u8],
}

impl LxModule {
    fn export(&self, name: &[u8]) -> Option<u64> {
        self.loaded.export(self.data, name)
    }
}

/// The volume name a `depends=` entry names (`xz_dec` is `XZ_DEC.KO`).
fn dependency_name(dep: &[u8], out: &mut [u8; NAME_MAX]) -> Option<usize> {
    const EXT: &[u8] = b".KO";
    if dep.is_empty() || dep.len() + EXT.len() > NAME_MAX {
        return None;
    }
    for (o, &c) in out.iter_mut().zip(dep) {
        *o = if c == b'-' { b'_' } else { c.to_ascii_uppercase() };
    }
    out[dep.len()..dep.len() + EXT.len()].copy_from_slice(EXT);
    Some(dep.len() + EXT.len())
}

/// Read, admit, verify, place, resolve, relocate and map the module `listed`.
/// An import resolves against the exports of the modules its `depends=` names,
/// which must be in `loaded`, then the host ABI. Prints one `[LX] module` line
/// on success, one `FAIL`/`REFUSED` line otherwise.
fn lx_load(listed: &Listed, loaded: &[Option<LxModule>]) -> Option<LxModule> {
    let name = listed.name();
    let mut path = [0u8; 6 + NAME_MAX];
    path[..5].copy_from_slice(b"/fat/");
    path[5..5 + name.len()].copy_from_slice(name);
    let path = &path[..6 + name.len()];
    let mut d = [0u8; 21];
    let Some(file) = read_static(path) else {
        line(&[b"[LX] module ", name, b" FAIL: not readable"]);
        return None;
    };
    let mut vm = [0u8; 64];
    let mut n = 0;
    for p in [LX_RELEASE, b" SMP preempt ", LX_ARCH] {
        vm[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    let vermagic = &vm[..n];
    // Timed from here (the file is in memory, as for Linux `init_module`).
    let t0 = counter();
    let Ok(m) = Module::parse(file, Isa::native()) else {
        line(&[b"[LX] module ", name, b" FAIL: not a relocatable object for this ISA"]);
        return None;
    };
    if admit(&m, vermagic).is_err() {
        line(&[b"[LX] module ", name, b" REFUSED: licence or vermagic (want '", vermagic, b"', module has '",
               m.modinfo(b"vermagic").unwrap_or(b"?"), b"')"]);
        return None;
    }
    let t_admit = counter();
    let layout = m.layout().ok()?;
    let Some(placed) = plan_module(&layout, listed.slot) else {
        line(&[b"[LX] module ", name, b" FAIL: no room for the regions in the module window"]);
        return None;
    };
    // The modules this one needs, found among those already loaded.
    let mut needs: [Option<&LxModule>; MAX_DEPS] = [None; MAX_DEPS];
    let mut n_needs = 0;
    for dep in m.modinfo(b"depends").unwrap_or(b"").split(|&c| c == b',').filter(|d| !d.is_empty()) {
        let mut want = [0u8; NAME_MAX];
        let found = dependency_name(dep, &mut want).and_then(|l| loaded.iter().flatten().find(|x| x.name.name() == &want[..l]));
        match found {
            Some(x) if n_needs < MAX_DEPS => {
                needs[n_needs] = Some(x);
                n_needs += 1;
            }
            _ => {
                line(&[b"[LX] module ", name, b" FAIL: it depends on '", dep, b"', which is not loaded"]);
                return None;
            }
        }
    }
    let token = sys::module_verify(file, name);
    if token <= 0 {
        line(&[b"[LX] module ", name, b" verify REFUSED by the kernel: rc ", dec(token as i64, &mut d)]);
        return None;
    }
    let t_verify = counter();
    if !map_module(&placed) {
        line(&[b"[LX] module ", name, b" FAIL: the module window refused the regions"]);
        return None;
    }
    let (tb, tl, db, dl) = (placed.text_base, placed.text_len, placed.data_base, placed.data_len);
    // SAFETY: both regions were just mapped read-write for this process,
    // with these lengths, and are never unmapped.
    let text = unsafe { core::slice::from_raw_parts_mut(tb as *mut u8, tl as usize) };
    let data = unsafe { core::slice::from_raw_parts_mut(db as *mut u8, dl as usize) };
    // First touch of the fresh mappings, timed apart: demand paging is the
    // kernel's cost, not the loader's.
    let t_map0 = counter();
    for pg in text.chunks_mut(PAGE as usize).chain(data.chunks_mut(PAGE as usize)) {
        // SAFETY: a byte inside a mapping this function owns.
        unsafe { core::ptr::write_volatile(pg.as_mut_ptr(), 0) };
    }
    let t_touch = counter();
    let mut missing: &[u8] = b"";
    let loaded = match m.load(text, tb, data, db, &mut |s: &[u8]| {
        let r = needs[..n_needs].iter().flatten().find_map(|x| x.export(s)).or_else(|| host_abi(s));
        if r.is_none() && missing.is_empty() {
            // SAFETY: `s` borrows the module file, which is 'static.
            missing = unsafe { core::slice::from_raw_parts(s.as_ptr(), s.len()) };
        }
        r
    }) {
        Ok(l) => l,
        Err(Error::Privileged(sec, off, insn)) => {
            line(&[b"[LX] module ", name, b" REFUSED: privileged instruction ", hex(insn as u64, &mut [0u8; 18]),
                   b" at ", sec, b"+", hex(off, &mut [0u8; 18])]);
            return None;
        }
        Err(_) => {
            line(&[b"[LX] module ", name, b" FAIL: relocation refused; first unresolved import: '", missing, b"'"]);
            return None;
        }
    };
    let t_reloc = counter();
    let r = sys::module_map_x(token as u64, tb, tl);
    if r != 0 {
        line(&[b"[LX] module ", name, b" FAIL: map_x refused, rc ", dec(r as i64, &mut d)]);
        return None;
    }
    // The module's init (`module_init`, aliased `init_module` by Linux's
    // headers), as Linux's loader runs it: a non-zero return refuses the
    // module.
    if let Some(init) = loaded.symbol(b"init_module") {
        // SAFETY: the relocated, kernel-verified, read-execute
        // `int init_module(void)` of this module.
        let f: extern "C" fn() -> i32 = unsafe { core::mem::transmute(init as usize) };
        let rc = f();
        if rc != 0 {
            line(&[b"[LX] module ", name, b" FAIL: init returned ", dec(rc as i64, &mut d)]);
            return None;
        }
    }
    let t_map = counter();
    let mut dd = [[0u8; 21]; 7];
    let [d0, d1, d2, d3, d4, d5, d6] = &mut dd;
    line(&[b"[LX] timing ", name, b": parse+admit ", dec((t_admit - t0) as i64, d0), b", verify ",
           dec((t_verify - t_admit) as i64, d1), b", mmap ", dec((t_map0 - t_verify) as i64, d5),
           b", first touch ", dec((t_touch - t_map0) as i64, d6), b", place+relocate ", dec((t_reloc - t_touch) as i64, d2),
           b", map_x+init ", dec((t_map - t_reloc) as i64, d3), b", total ", dec((t_map - t0) as i64, d4), b" ticks"]);
    let data: &'static [u8] = data;
    let imports = m.for_each_import(|_| {}).unwrap_or(0);
    let exports = loaded.for_each_export(data, |_, _| {}).unwrap_or(0);
    line(&[b"[LX] module ", name, b" license=", m.modinfo(b"license").unwrap_or(b"?"), b" vermagic='", vermagic,
           b"' imports ", dec(imports as i64, &mut d), b" exports ", dec(exports as i64, &mut [0u8; 21]),
           b": kernel-verified, mapped RX"]);
    Some(LxModule { name: *listed, loaded, data })
}

/// The plaintext of `XZTEST.XZ`, regenerated here independently of the
/// build (`tools/build/lx_kbuild/xz_fixture.py` is the other copy): words picked
/// by xorshift64, each followed by a newline or a space.
const XZ_PATTERN_SIZE: usize = 49152;
const XZ_WORDS: [&[u8]; 16] = [b"azos", b"linux", b"module", b"driver", b"server", b"ring", b"three", b"xz",
                                b"decode", b"stream", b"block", b"page", b"token", b"verify", b"map", b"exec"];

fn xz_pattern_eq(out: &[u8]) -> bool {
    let mut x: u64 = 0x4C58_585A_5445_5354;
    let mut i = 0;
    while i < XZ_PATTERN_SIZE {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let sep = if (x >> 56) & 7 == 0 { b'\n' } else { b' ' };
        for &b in XZ_WORDS[(x >> 60) as usize].iter().chain(core::iter::once(&sep)) {
            if i == XZ_PATTERN_SIZE {
                break;
            }
            if out.get(i) != Some(&b) {
                return false;
            }
            i += 1;
        }
    }
    out.len() == XZ_PATTERN_SIZE
}

/// `struct xz_buf` (`include/linux/xz.h`, 0BSD).
#[repr(C)]
struct XzBuf {
    input: *const u8,
    in_pos: usize,
    in_size: usize,
    out: *mut u8,
    out_pos: usize,
    out_size: usize,
}
const XZ_SINGLE: u32 = 0;
const XZ_STREAM_END: u32 = 1;

/// The module the loader self-test (`run`) is about.
const TEST_MODULE: &[u8] = b"LXTEST.KO";

/// A module the volume carries that no device justifies when the kernel's list
/// leaves it out: the server asks the kernel to verify it anyway, as a
/// compromised server would, and prints the verdict. A kernel that judges by
/// the admitted devices (Kconfig `LX_MODULE_MAP_PER_ID`) refuses it.
const UNLISTED_PROBE: &[u8] = b"XZ_DEC.KO";

fn probe_unlisted(list: &[Listed]) {
    if list.iter().any(|l| l.name() == UNLISTED_PROBE) {
        return;
    }
    let mut path = [0u8; 6 + NAME_MAX];
    path[..5].copy_from_slice(b"/fat/");
    path[5..5 + UNLISTED_PROBE.len()].copy_from_slice(UNLISTED_PROBE);
    let Some(file) = read_static(&path[..6 + UNLISTED_PROBE.len()]) else { return };
    let rc = sys::module_verify(file, UNLISTED_PROBE);
    line(&[b"[LXSRV] probe unlisted module ", UNLISTED_PROBE, b": rc ", dec(rc as i64, &mut [0u8; 21])]);
}

/// The modules `run_linux` loaded, in list order. About 2 KiB a module: a local
/// of that size overflows the server's stack, so it lives in the server's data.
static MODS: sys::Lock<[Option<LxModule>; MAX_LIST]> = sys::Lock::new([const { None }; MAX_LIST]);

/// Load every listed module but the test one, in the kernel's order (what a
/// module needs comes before it); a module that fails stops the ones that
/// depend on it and nothing else. Then the decompression test, when the base and
/// `XZ_DEC.KO` are both up.
fn run_linux(list: &[Listed]) {
    let mut mods = MODS.lock();
    let mut wanted = 0;
    for (i, l) in list.iter().enumerate().filter(|(_, l)| l.name() != TEST_MODULE) {
        wanted += 1;
        let (done, rest) = mods.split_at_mut(i);
        rest[0] = lx_load(l, done);
    }
    if wanted == 0 {
        line(&[b"[LX] no Kbuild modules in the kernel's list (make lx-kbuild): Linux path skipped"]);
        return;
    }
    let find = |n: &[u8]| mods.iter().flatten().find(|m| m.name.name() == n);
    if let Some(base) = find(b"LXBASE.KO") {
        let mut h = [0u8; 18];
        // SAFETY: `lxbase_crc32_impl` is an exported `int` in the base's
        // data region, written only by its init, which has returned.
        let imp = base.export(b"lxbase_crc32_impl").map(|a| unsafe { core::ptr::read_volatile(a as *const i32) });
        let what: &[u8] = match imp {
            Some(1) => b"arm64 CRC32 instructions",
            Some(2) => b"riscv64 Zbc carry-less multiply",
            Some(0) => b"slice-by-8 tables (fallback)",
            _ => b"unknown",
        };
        line(&[b"[LX] vdso hwcap ", hex(sys::vdso_hwcap(), &mut h), b"; lxbase crc32_le: ", what]);
    }
    if let (Some(base), Some(xz)) = (find(b"LXBASE.KO"), find(b"XZ_DEC.KO")) {
        xz_selftest(base, xz);
    }
}

fn xz_selftest(base: &LxModule, xz: &LxModule) {
    let (Some(init), Some(run), Some(end)) = (xz.export(b"xz_dec_init"), xz.export(b"xz_dec_run"), xz.export(b"xz_dec_end")) else {
        line(&[b"[LX] XZ_DEC.KO FAIL: xz_dec_init/run/end not exported"]);
        return;
    };
    // SAFETY: the three addresses are the relocated, kernel-verified,
    // read-execute exports of xz_dec.ko with the prototypes of
    // include/linux/xz.h.
    let (init, run, end): (extern "C" fn(u32, u32) -> *mut u8, extern "C" fn(*mut u8, *mut XzBuf) -> u32, extern "C" fn(*mut u8)) =
        unsafe { (core::mem::transmute(init as usize), core::mem::transmute(run as usize), core::mem::transmute(end as usize)) };
    let Some(input) = read_static(b"/fat/XZTEST.XZ\0") else {
        line(&[b"[LX] XZ_DEC.KO FAIL: no /fat/XZTEST.XZ"]);
        return;
    };
    let Some(out_at) = mmap_pages(XZ_PATTERN_SIZE as u64 + PAGE) else { return };
    let out_cap = XZ_PATTERN_SIZE + PAGE as usize;
    // One decode of `src` into the output mapping: (xz_ret, bytes out).
    let decode = |src: &[u8]| -> (u32, usize) {
        let s = init(XZ_SINGLE, 0);
        if s.is_null() {
            return (u32::MAX, 0);
        }
        let mut b = XzBuf { input: src.as_ptr(), in_pos: 0, in_size: src.len(), out: out_at as *mut u8, out_pos: 0, out_size: out_cap };
        let ret = run(s, &mut b);
        end(s);
        (ret, b.out_pos)
    };
    let t0 = counter();
    let (ret, n) = decode(input);
    let t_decode = counter() - t0;
    // A second, warm decode: the first one also pays the first-touch page
    // faults of the output mapping and the allocator's blocks (demand paging);
    // Linux's vmalloc/kmalloc memory is populated when it is allocated.
    let t0 = counter();
    let (ret2, n2) = decode(input);
    let t_warm = counter() - t0;
    let warm_ok = ret2 == ret && n2 == n;
    // The request floor a client pays before any driver work: one trapping
    // syscall (DOMAIN_UPTIME), 1000 times; Linux's twin is getppid x1000.
    let t1 = counter();
    for _ in 0..1000 {
        sys::uptime_ecall();
    }
    let t_sys = counter() - t1;
    // crc32_le alone over the decoded 48 KiB: the part of the decode that is
    // lxbase's, not xz_dec's (lxbench.ko times Linux's the same way).
    let t_crc = match base.export(b"crc32_le") {
        Some(f) => {
            // SAFETY: lxbase's exported `u32 crc32_le(u32, const void *, size_t)`.
            let f: extern "C" fn(u32, *const u8, usize) -> u32 = unsafe { core::mem::transmute(f as usize) };
            let t0 = counter();
            let c = f(!0, out_at as *const u8, n.min(out_cap));
            let t = counter() - t0;
            core::hint::black_box(c);
            t
        }
        None => 0,
    };
    let t_cal = calibrate();
    let mut dt = [[0u8; 21]; 6];
    let [e0, e1, e2, e3, e4, e5] = &mut dt;
    line(&[b"[LX] timing xz decode (init+run+end) cold ", dec(t_decode as i64, e0), b", warm ", dec(t_warm as i64, e3),
           b" ticks; crc32_le 48K ", dec(t_crc as i64, e5),
           b" ticks; uptime syscall x1000 ", dec(t_sys as i64, e1), b" ticks; 8M-instruction loop ", dec(t_cal as i64, e4),
           b" ticks; counter hz ", dec(counter_hz() as i64, e2)]);
    // SAFETY: `out_at` maps `out_cap` bytes; `n <= out_cap` (xz_buf contract).
    let out = unsafe { core::slice::from_raw_parts(out_at as *const u8, n.min(out_cap)) };
    let same = ret == XZ_STREAM_END && xz_pattern_eq(out);
    // The negative probe: one flipped bit in the middle of the compressed
    // payload must not decode (the stream's CRC32, computed by LXBASE.KO's
    // crc32_le, or LZMA2 itself, catches it).
    let bad_ret = match mmap_pages(input.len() as u64) {
        Some(at) => {
            // SAFETY: freshly mapped, `input.len()` bytes.
            let bad = unsafe { core::slice::from_raw_parts_mut(at as *mut u8, input.len()) };
            bad.copy_from_slice(input);
            bad[input.len() / 2] ^= 0x10;
            decode(bad).0
        }
        None => u32::MAX,
    };
    // A free of a pointer the allocator did not hand out never returns (it is
    // a fault), so a balanced count is the whole check.
    let h = ALLOC.stats();
    let ok = same && warm_ok && (2..=8).contains(&bad_ret) && h.allocs > 0 && h.allocs == h.frees;
    let mut d = [[0u8; 21]; 6];
    let [d0, d1, d2, d3, d4, d5] = &mut d;
    line(&[b"[LX] xz_dec.ko decompressed XZTEST.XZ: ", dec(input.len() as i64, d0), b" -> ", dec(n as i64, d1),
           b" bytes, ret ", dec(ret as i64, d2), if same { b", equal to the pattern" } else { b", NOT the pattern" },
           b"; corrupted copy ret ", dec(bad_ret as i64, d3), b"; kmalloc/kfree ", dec(h.allocs as i64, d4), b"/",
           dec(h.frees as i64, d5), if ok { b": PASS" } else { b": FAIL" }]);
}

fn run(test: &Listed) {
    // SAFETY: `KO` is used only here, and this process is single-threaded.
    let ko: &mut [u8; KO_MAX] = unsafe { &mut *KO.0.get() };
    let Some(len) = read_module(ko) else {
        line(&[b"[LXSRV] no /fat/LXTEST.KO on the volume: idle"]);
        return;
    };
    let file = &ko[..len];
    let (mut h, mut d) = ([0u8; 18], [0u8; 21]);
    let isa = Isa::native();
    let module = match Module::parse(file, isa) {
        Ok(m) => m,
        Err(_) => {
            line(&[b"[LXSRV] module LXTEST.KO FAIL: not a relocatable object for this ISA"]);
            return;
        }
    };
    if admit(&module, VERMAGIC).is_err() {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: licence or vermagic refused"]);
        return;
    }
    let license = module.modinfo(b"license").unwrap_or(b"?");
    let imports = module.for_each_import(|_| {}).unwrap_or(0);
    line(&[b"[LXSRV] module LXTEST.KO: ", dec(len as i64, &mut d), b" bytes, license=", license,
           b", imports ", dec(imports as i64, &mut [0u8; 21])]);

    // Probe 1: a token the kernel never issued.
    let probe = mmap_pages(PAGE).unwrap_or(0);
    let r = sys::module_map_x(0x0000_0001_4c58_0001, probe, PAGE);
    line(&[b"[LXSRV] probe forged token: rc ", dec(r as i64, &mut d)]);
    let forged_ok = r < 0;

    let Ok(layout) = module.layout() else {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: layout"]);
        return;
    };
    let Some(placed) = plan_module(&layout, test.slot) else {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: no room for the regions in the module window"]);
        return;
    };

    // The kernel's verdict on the file bytes. The tamper row keys on this.
    let token = sys::module_verify(file, MODULE_NAME);
    if token <= 0 {
        line(&[b"[LXSRV] module LXTEST.KO verify REFUSED by the kernel: rc ", dec(token as i64, &mut d)]);
        return;
    }
    if !map_module(&placed) {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: the module window refused the regions"]);
        return;
    }
    let (text_base, text_len, data_base, data_len) = (placed.text_base, placed.text_len, placed.data_base, placed.data_len);
    // SAFETY: both regions were just mapped read-write for this process,
    // with these lengths, and nothing else refers to them.
    let text = unsafe { core::slice::from_raw_parts_mut(text_base as *mut u8, text_len as usize) };
    let data = unsafe { core::slice::from_raw_parts_mut(data_base as *mut u8, data_len as usize) };
    let loaded = match module.load(text, text_base, data, data_base, &mut export) {
        Ok(l) => l,
        Err(_) => {
            line(&[b"[LXSRV] module LXTEST.KO FAIL: relocation refused"]);
            return;
        }
    };

    // Probe 2: more pages than the verified module may make executable. The
    // token is consumed by the attempt, so verify again for the real call.
    let r = sys::module_map_x(token as u64, text_base, text_len + 64 * PAGE);
    line(&[b"[LXSRV] probe oversized range: rc ", dec(r as i64, &mut d)]);
    let oversized_ok = r < 0;
    let token = sys::module_verify(file, MODULE_NAME);
    if token <= 0 {
        line(&[b"[LXSRV] module LXTEST.KO verify REFUSED by the kernel: rc ", dec(token as i64, &mut d)]);
        return;
    }
    let r = sys::module_map_x(token as u64, text_base, text_len);
    if r != 0 {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: map_x refused, rc ", dec(r as i64, &mut d)]);
        return;
    }
    // Probe 3: the same token twice.
    let r = sys::module_map_x(token as u64, text_base, text_len);
    line(&[b"[LXSRV] probe token reuse: rc ", dec(r as i64, &mut d)]);
    let reuse_ok = r < 0;

    let Some(init) = loaded.symbol(b"lxtest_init") else {
        line(&[b"[LXSRV] module LXTEST.KO FAIL: no lxtest_init"]);
        return;
    };
    // SAFETY: `init` is the relocated, kernel-verified, now read-execute
    // entry of a C function `u64 lxtest_init(void)`.
    let f: extern "C" fn() -> u64 = unsafe { core::mem::transmute(init as usize) };
    let got = f();
    let want = expected_init();
    let (mut h2, mut h3) = ([0u8; 18], [0u8; 18]);
    let verdict: &[u8] = if got == want && forged_ok && oversized_ok && reuse_ok { b"PASS" } else { b"FAIL" };
    line(&[b"[LXSRV] module lxtest init=", hex(got, &mut h), b" expected=", hex(want, &mut h2),
           b" at ", hex(init, &mut h3), b" probes forged/oversized/reuse refused: ", verdict]);
}

#[no_mangle]
pub extern "C" fn _start(_a0: usize, a1: usize) -> ! {
    sys::startup_init(a1);
    tasks::run_scene();
    line(&[b"[LXSRV] up: Linux driver server skeleton, no Linux object linked"]);
    let mut list = [Listed::EMPTY; MAX_LIST];
    let n = read_list(&mut list);
    let list = &list[..n];
    if list.is_empty() {
        line(&[b"[LXSRV] the kernel listed no module for this server: idle"]);
        idle()
    }
    match list.iter().find(|l| l.name() == TEST_MODULE) {
        Some(test) => run(test),
        None => line(&[b"[LXSRV] LXTEST.KO is not in the kernel's list: loader self-test not run"]),
    }
    run_linux(list);
    probe_unlisted(list);
    line(&[b"[LXSRV] idle"]);
    idle()
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    sys::println(b"[LXSRV] FAIL: panic");
    sys::exit(70);
}
