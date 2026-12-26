// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who has the console: the ring-3 user shell (`SH.ELF`), or the in-kernel shell as recovery.
//!
//! `Pending` until the user shell takes input, then `UserUp`. `Restarting` after it died and will be started again. `Recovery` once the kernel shell has the console for good.
//! Input is `CONSOLE_RX`, claimed once. The user shell claims it on its first `LOG_CONSOLE_WAIT`, recovery here before its first `readline`. A second claim is refused, so the two never both read.
//! The kernel shell tries at once in safe mode, with `CONSOLE_PROGRAM_NONE`, when the topology does not start the program, or when the volume does not carry it. The program is `CONSOLE_PROGRAM` (`SH.ELF` by default), or `init=` with secure boot off.
//! It tries again after an exit [`restart_expected`] does not restart (`restart = no`, or `on-failure` and exit 0), and when input is not taken within `SH_START_TIMEOUT_S` of boot or of the last death. The manager's budget is its own. The kernel only waits.
//! A program that cannot be read is a required one that is missing: no recovery console, a record, and the boot is not confirmed.
//! `CONSOLE_LOCKDOWN`, or `RECOVERY_CONSOLE=n`, does not create the kernel shell (`kernel_main`). A start held for want of a seed has its own, which only a person's yes gives (`boot::seed_hold`).

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use azos_console::console_rx::{recovery_may_take, Claim, ConsoleImage, RX_OWNER_KERNEL, RX_OWNER_NONE};
use azos_records::kprintln;
use azos_time::{now, TIMER_FREQ};
use azos_console::uart::CONSOLE_RX;

const PENDING: u8 = 0;
const USER_UP: u8 = 1;
const RESTARTING: u8 = 2;
const RECOVERY: u8 = 3;

static MODE: AtomicU8 = AtomicU8::new(PENDING);

/// The console program could not be read, and none has run since.
static UNREADABLE: AtomicBool = AtomicBool::new(false);

/// `row`'s image cannot be read: put it on record, the console program's once.
pub(crate) fn note_unreadable(row: &[u8]) {
    if console_path().is_some_and(|c| c.name() == row) && UNREADABLE.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::boot::refuse_unreadable(row);
}

/// A boot whose console program cannot be read is not confirmed, whatever its row says.
#[cfg(feature = "boot-slots")]
pub(crate) fn boot_hold() -> Option<azos_ota::BootHold<'static>> {
    UNREADABLE.load(Ordering::Acquire).then_some(azos_ota::BootHold { component: "console program", why: "cannot be read" })
}

/// When the component manager last started the console program, in timebase ticks. 0 means not yet.
/// The start timeout runs from here as well as from boot, so a slow boot does not hand the console over while the image is still loading.
static STARTED_AT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A `SYS_SPAWN_EX` of the console program starts the timeout (`azos_syscall::ushell::set_spawn_ex_hook`).
pub(crate) fn note_spawn_ex(image: &[u8], tid: u32) {
    if is_console_path(image) {
        STARTED_AT.store(now(), Ordering::Release);
    }
    if azos_sched::scheduler::is_managed(tid) {
        crate::drv_supervisor::manager_child_started(tid);
    }
}

/// `Some(args)` when the component manager starts the console program. It gets the console the kernel loader gave it before the manager existed: argv and descriptors 0-2 for a Linux program, input claimed and lent, and the same startup block for a native one with arguments.
/// `args` is `CONSOLE_ARGS`, or the image name alone when that is empty. `None` for any other spawn.
/// Gate canary `console-spawn-canary`: the console program is started as any other row, with no argv and no console (the row that waits for its console fails).
pub(crate) fn console_start(image: &[u8], caller: u32) -> Option<&'static [u8]> {
    if cfg!(feature = "console-spawn-canary") || !is_console_path(image) {
        return None;
    }
    let manager = azos_sched::task_row(caller).is_some_and(|r| {
        let l = r.name.iter().position(|&b| b == 0).unwrap_or(r.name.len());
        &r.name[..l] == azos_topology::builder::TASK_COMPMGR_IMAGE
    });
    manager.then(|| match console_path() {
        Some(c) if c.overridden => b"" as &[u8],
        _ => azos_limits::CONSOLE_ARGS.as_bytes(),
    })
}

/// "/fat/" plus an 8.3 name.
const PATH_MAX: usize = 5 + 12;

/// The console program's image: `/fat/` plus its topology row's name.
#[derive(Clone, Copy)]
pub(crate) struct ConsolePath {
    buf: [u8; PATH_MAX],
    len: u8,
    /// From `init=` on the kernel command line, not from Kconfig.
    pub(crate) overridden: bool,
}

impl ConsolePath {
    const fn new(path: &[u8], overridden: bool) -> Option<Self> {
        if path.len() <= 5 || path.len() > PATH_MAX {
            return None;
        }
        let mut buf = [0u8; PATH_MAX];
        let mut i = 0;
        while i < path.len() {
            buf[i] = path[i];
            i += 1;
        }
        Some(Self { buf, len: path.len() as u8, overridden })
    }
    pub(crate) fn path(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
    /// `NAME.ELF`, the topology row's name.
    pub(crate) fn name(&self) -> &[u8] {
        &self.path()[5..]
    }
    fn shown(&self) -> &str {
        core::str::from_utf8(self.path()).unwrap_or("?")
    }
}

/// Kconfig's console program (`CONSOLE_PATH`), or `None` for `CONSOLE_PROGRAM_NONE`. No other shape gets past the `azos_limits` build script.
const CONFIGURED: Option<ConsolePath> = ConsolePath::new(azos_limits::CONSOLE_PATH.as_bytes(), false);

pub(crate) fn configured_row() -> &'static [u8] {
    match &CONFIGURED {
        Some(_) => azos_limits::CONSOLE_PATH.as_bytes().split_at(5).1,
        None => b"",
    }
}

/// `init=` from the kernel command line, when it was honoured.
static INIT: azos_sync::SpinLock<Option<ConsolePath>> = azos_sync::SpinLock::new(None);

/// This boot's console program: `init=` when it was honoured, otherwise Kconfig's. `None` if there is none.
pub(crate) fn console_path() -> Option<ConsolePath> {
    (*INIT.lock()).or(CONFIGURED)
}

/// Read `/chosen/bootargs` once, before any ring-3 program starts.
/// Honour `init=/fat/NAME.ELF` only with secure boot off and `KERNEL_CMDLINE_INIT`.
pub(crate) fn read_cmdline(dtb_ptr: usize) {
    if !cfg!(feature = "fw-device-tree") || dtb_ptr == 0 {
        return;
    }
    let mut line = [0u8; azos_limits::KERNEL_CMDLINE_MAX as usize];
    let n = match unsafe {
        azos_dtb::dtb_bootargs(azos_mm::addr::phys_to_virt(dtb_ptr) as *const u8, &mut line)
    } {
        Some(n) => n,
        None => return,
    };
    let line = &line[..n];
    if !line.is_empty() {
        kprintln!("[CMDLINE] {}", core::str::from_utf8(line).unwrap_or("(not UTF-8)"));
    }
    let Some(init) = line.split(|&b| b == b' ').find_map(|w| w.strip_prefix(b"init=")) else {
        return;
    };
    let shown = core::str::from_utf8(init).unwrap_or("?");
    // A build that is not a development one keeps the configured console program, whether or not the A/B slots check the image.
    if (cfg!(feature = "secure-boot-enforced") || !azos_limits::BUILD_TYPE_DEV) && !cfg!(feature = "cmdline-init-canary") {
        azos_records::kwarn!("[CONSOLE] init={} ignored: {}", shown,
            if cfg!(feature = "secure-boot-enforced") { "secure boot is on" } else { "not a development build" });
        return;
    }
    if !azos_limits::KERNEL_CMDLINE_INIT {
        azos_records::kwarn!("[CONSOLE] init={} ignored: KERNEL_CMDLINE_INIT is off", shown);
        return;
    }
    let name_ok = init.strip_prefix(b"/fat/").is_some_and(|n| {
        n.ends_with(b".ELF") && !n.contains(&b'/') && n.len() <= PATH_MAX - 5
    });
    match ConsolePath::new(init, true).filter(|_| name_ok) {
        Some(p) => {
            *INIT.lock() = Some(p);
            kprintln!("[CONSOLE] init={}: the console program of this boot (secure boot off)", shown);
        }
        None => azos_records::kwarn!("[CONSOLE] init={} ignored: not an 8.3 image directly under /fat", shown),
    }
}

pub(crate) fn is_console_path(image: &[u8]) -> bool {
    console_path().is_some_and(|c| c.path() == image)
}

fn console_row_starts(c: &ConsolePath) -> bool {
    azos_topology::get().is_some_and(|t| {
        t.find_task(&azos_topology::MaybeStr::from_bytes(c.name()))
            .is_some_and(|r| r.start)
    })
}

/// What the volume's directory says of the console program.
fn listed_image(c: &ConsolePath) -> ConsoleImage {
    match crate::boot::on_volume(c.path()) {
        Ok(true) => ConsoleImage::Present,
        Ok(false) => ConsoleImage::Absent,
        Err(_) => ConsoleImage::Unreadable,
    }
}

/// Read the image to its end. Only for a program that did not come up: a sector that fails keeps it from starting too.
fn read_image(c: &ConsolePath) -> ConsoleImage {
    let listed = listed_image(c);
    if listed != ConsoleImage::Present {
        return listed;
    }
    let mut fds = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fds, c.path(), azos_fs::O_RDONLY);
    if fd < 0 {
        return ConsoleImage::Unreadable;
    }
    let mut buf = [0u8; 512];
    let end = loop {
        let n = azos_fs::vfs_read(&mut fds, fd, buf.as_mut_ptr(), buf.len());
        if n <= 0 {
            break n;
        }
    };
    azos_fs::vfs_close(&mut fds, fd);
    if end < 0 { ConsoleImage::Unreadable } else { ConsoleImage::Present }
}

/// Why the kernel shell takes the console at boot, or `None` when the user shell is expected. The flag means the console program is to blame.
fn recovery_reason_at_boot() -> Option<(bool, &'static str)> {
    let Some(c) = console_path() else {
        return Some((false, "no console program (CONSOLE_PROGRAM_NONE)"));
    };
    if !crate::boot::safe_set::admits_row(c.name()) {
        Some((false, "safe mode"))
    } else if !console_row_starts(&c) {
        Some((true, "the topology does not start it"))
    } else {
        let image = listed_image(&c);
        if image == ConsoleImage::Unreadable {
            note_unreadable(c.name());
        }
        recovery_may_take(image, false).then_some((true, "it is not on this volume"))
    }
}

/// The line printed when the console program gave up. Safe mode, and a build with no console program, never print it.
fn gave_up(why: core::fmt::Arguments<'_>) {
    let c = console_path();
    let name = c.as_ref().map_or("(none)", ConsolePath::shown);
    azos_records::kwarn!("[CONSOLE] console program {} gave up: recovery console ({})", name, why);
}

/// Will the component manager start the console program again after `tid` ended with `code`? Always, never, or (`on-failure`) when `code` is not 0.
/// A restart the manager's budget refuses is not known here. The start timeout (`SH_START_TIMEOUT_S`, from the exit) hands the console over then.
pub(crate) fn restart_expected(tid: u32, code: i32) -> bool {
    use azos_topology::RestartPolicy;
    let Some(row) = azos_sched::task_row(tid) else { return false };
    let l = row.name.iter().position(|&b| b == 0).unwrap_or(row.name.len());
    match azos_topology::get().map(|t| t.restart_of(&row.name[..l])) {
        Some(RestartPolicy::Always) => true,
        Some(RestartPolicy::No) => false,
        _ => code != 0,
    }
}

/// Whether the component manager will start `tid` again.
/// The child's mark (`scheduler::set_managed`, at its spawn) says it is the manager's: the parent's slot may be freed before this hook runs.
/// Named endpoints stay for the successor (`azos_ipc::task_release_all_supervised`), as they did for a kernel-supervisor restart.
/// The slot and generation stay, so a capability another task holds (the name server's lend of `term`, the shell's call right) stays valid, and the successor claims it with the row's `READ` grant.
/// Freed, the terminal server's restart would leave the name server lending an endpoint that is gone, and a shell behind it is refused (`[namesd] REFUSED lookup ... (not-held)`).
/// A restart the budget refuses is not known here: the endpoint stays unclaimed, which is what a call answers when its server has not started.
pub(crate) fn manager_restarts(tid: u32, code: i32) -> bool {
    use azos_sched::supervisor::{manager_child_holds, SupRestart};
    use azos_topology::RestartPolicy;
    let restart = azos_sched::task_row(tid)
        .and_then(|row| {
            let l = row.name.iter().position(|&b| b == 0).unwrap_or(row.name.len());
            azos_topology::get().map(|t| t.restart_of(&row.name[..l]))
        })
        .map_or(SupRestart::OnFailure, |p| match p {
            RestartPolicy::Always => SupRestart::Always,
            RestartPolicy::No => SupRestart::No,
            RestartPolicy::OnFailure => SupRestart::OnFailure,
        });
    manager_child_holds(azos_sched::scheduler::is_managed(tid), restart, code)
}

/// The user shell released console input on exit. `restarting` means the kernel supervisor or the component manager will start it again.
pub(crate) fn user_shell_exited(tid: u32, restarting: bool) {
    if restarting {
        MODE.store(RESTARTING, Ordering::Release);
        // The start timeout runs from the death as well as from the boot.
        STARTED_AT.store(now(), Ordering::Release);
        kprintln!("[CONSOLE] user shell tid={} exited: restarting", tid);
    } else {
        MODE.store(RECOVERY, Ordering::Release);
        gave_up(format_args!("tid={} ended and its row does not restart it", tid));
    }
}

/// Take input for the console of a held start, while no program runs that could. No line gives it orders, only the keyboards that a
/// person needs to open it. `false`: input is taken.
pub(crate) fn take_for_held_start() -> bool {
    azos_console::uart::rx_line_off();
    MODE.store(RECOVERY, Ordering::Release);
    !matches!(CONSOLE_RX.claim(RX_OWNER_KERNEL), Claim::Busy(_))
}

/// What was typed before the yes is no order.
pub(crate) fn forget_typed() {
    while azos_console::uart::can_read() {
        azos_console::uart::getc();
    }
}

/// Returns when the recovery console owns input. Does not return while a user shell does.
pub(crate) fn wait_for_recovery() {
    let timeout = azos_limits::SH_START_TIMEOUT_S as u64 * TIMER_FREQ;
    match recovery_reason_at_boot() {
        Some((program_failed, why)) => {
            MODE.store(RECOVERY, Ordering::Release);
            if program_failed {
                gave_up(format_args!("{}", why));
            } else {
                azos_records::kwarn!("[CONSOLE] recovery console: {}", why);
            }
        }
        None if UNREADABLE.load(Ordering::Acquire) => {}
        None => kprintln!("[CONSOLE] user shell pending (recovery console after {} s without it)",
                          azos_limits::SH_START_TIMEOUT_S),
    }
    let mut since = now();
    loop {
        let owner = CONSOLE_RX.owner();
        let mode = MODE.load(Ordering::Acquire);
        since = since.max(STARTED_AT.load(Ordering::Acquire));
        if mode == RECOVERY {
            match CONSOLE_RX.claim(RX_OWNER_KERNEL) {
                Claim::Got | Claim::Already => return,
                // A user shell holds input: it is alive, so it is up.
                Claim::Busy(_) => {}
            }
        }
        if owner != RX_OWNER_NONE && owner != RX_OWNER_KERNEL {
            if mode != USER_UP {
                MODE.store(USER_UP, Ordering::Release);
                UNREADABLE.store(false, Ordering::Release);
                kprintln!("[CONSOLE] user shell tid={} has the console", owner);
            }
            since = now();
        } else if mode != RECOVERY && now().saturating_sub(since) > timeout {
            if let Some(c) = console_path().filter(|c| !recovery_may_take(read_image(c), true)) {
                note_unreadable(c.name());
                // Asked again after another timeout.
                since = now();
                continue;
            }
            MODE.store(RECOVERY, Ordering::Release);
            gave_up(format_args!("it did not take the console within {} s", azos_limits::SH_START_TIMEOUT_S));
            continue;
        }
        azos_syscall::sleep::sleep_ms(100);
    }
}
