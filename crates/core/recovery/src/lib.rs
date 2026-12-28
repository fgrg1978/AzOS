// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Recovery console: a kernel-task UART shell for when ring 3 cannot start, not the user shell.
//! `wcet` and `bench` are typed by hand and omitted from `help`. `reboot` and `shutdown` need WRITE on `power`.

mod authority;
/// The answers for the commands an image was built without.
pub mod unbuilt;
/// What the console of a held start may be told to do.
pub mod held_orders;
/// Earlier faults the crash entry names.
pub mod taint;
#[cfg(feature = "boot-slots")]
mod ota;
#[cfg(feature = "key-rotation")]
mod keys;
#[cfg(feature = "key-rotation")]
pub use keys::key_rotation_record;
#[cfg(feature = "boot-slots")]
pub use ota::ota_recv_task_entry;
#[cfg(feature = "boot-slots")]
use ota::cmd_ota;
use azos_common::cell::TryCell;
use azos_common::envelope::{setting_held, StopSetting};
/// The config/OTA bodies, shared with ring 3.
pub mod families;
/// Minidump of a ring-3 task a fault killed. `why crash` reads what the trap path writes.
pub mod crashdump;
pub mod coredump;
/// Bounded formatting of the panic message for the crash-log entry.
pub mod panicmsg;
// The table is shared with the ring-3 typed calls.
use azos_caps::authority_policy;

const MAX_LINE:  usize = 256;
const MAX_ARGS:  usize = 8;

/// Park a listening loop for ~10 ms. A bare `task_yield()` spins when nothing outranks the caller and starves lower-priority tasks.
/// Bulk transfers do not use this.
#[cfg(feature = "boot-slots")]
fn listen_poll_sleep() {
    let dl = azos_time::now()
        + azos_time::TIMER_FREQ / 100;
    azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
}

fn readline(buf: &mut [u8; MAX_LINE]) -> usize {
    /// Idle UART poll, 50 Hz: at most 20 ms before the first byte. Once `can_read()` the FIFO is drained without sleeping.
    const UART_POLL_INTERVAL: u64 = azos_time::TIMER_FREQ / 50;
    let mut pos = 0usize;
    loop {
        // Sleep between polls. A bare `task_yield()` returns at once when nothing outranks this task and starves lower priorities.
        loop {
            if azos_console::uart::can_read() { break; }
            // RX IRQ: park on a 1 s timer so a missed wake is bounded. Arm, then re-test `can_read`: a byte in between is caught.
            // A wake before `Blocked` is consumed by `block_current`. riscv64's PLIC is the same.
            if azos_console::uart::rx_wake_wired() {
                azos_console::uart::rx_waiter_arm(azos_sched::current_task_tid());
                if azos_console::uart::can_read() {
                    azos_console::uart::rx_waiter_disarm();
                    break;
                }
                let dl = azos_time::now() + azos_time::TIMER_FREQ;
                azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
                azos_console::uart::rx_waiter_disarm();
                continue;
            }
            let dl = azos_time::now() + UART_POLL_INTERVAL;
            azos_sched::task_block(azos_sched::WaitReason::Timer(dl));
        }
        let c = azos_console::uart::getc();
        match c {
            b'\r' | b'\n' => {
                azos_console::uart::putc_locked(b'\n');
                break;
            }
            0x08 | 0x7F => {
                if pos > 0 {
                    pos -= 1;
                    azos_console::uart::puts_locked("\x08 \x08");
                }
            }
            0x20..=0x7E => {
                if pos < MAX_LINE - 1 {
                    buf[pos] = c;
                    pos += 1;
                    azos_console::uart::putc_locked(c);
                }
            }
            _ => {}
        }
    }
    pos
}

fn parse_args<'a>(line: &'a [u8], args: &mut [&'a [u8]; MAX_ARGS]) -> usize {
    let mut argc = 0;
    let mut start = 0;
    let mut in_word = false;

    for i in 0..line.len() {
        let b = line[i];
        if b == b' ' || b == b'\t' {
            if in_word {
                if argc < MAX_ARGS { args[argc] = &line[start..i]; argc += 1; }
                in_word = false;
            }
        } else {
            if !in_word { start = i; in_word = true; }
        }
    }
    if in_word && argc < MAX_ARGS {
        args[argc] = &line[start..line.len()];
        argc += 1;
    }
    argc
}

fn cmd_help() {
    azos_records::kconsoleln!("Available commands (recovery console):");
    azos_records::kconsoleln!("  help              - this message");
    azos_records::kconsoleln!("  mem               - memory info");
    azos_records::kconsoleln!("  uptime            - system uptime ticks");
    #[cfg(feature = "driver-swap")]
    azos_records::kconsoleln!("  swap <image>      - live update of a supervised server (successor from its row, endpoints handed over)");
    azos_records::kconsoleln!("  security          - security overview");
    azos_records::kconsoleln!("  estop             - e-stop latch / safe mode");
    azos_records::kconsoleln!("  ls [path]         - list directory");
    azos_records::kconsoleln!("  cat <path>        - print file");
    azos_records::kconsoleln!("  crash [log|clear] - crash log");
    azos_records::kconsoleln!("  why [id]          - explain a decision: its rule, numbers and provenance (no id: the latest)");
    #[cfg(feature = "boot-slots")]
    azos_records::kconsoleln!("  ota [status|verify|rollback|recv <port>|install <image> <signature>] - firmware slots");
    azos_records::kconsoleln!("  config [list|get|set|save|defaults] - persistent config");
    azos_records::kconsoleln!("  ifconfig          - network interface info");
    azos_records::kconsoleln!("  dhcp              - DHCP client (acquire IP)");
    azos_records::kconsoleln!("  shutdown          - shutdown system");
    azos_records::kconsoleln!("  reboot            - reboot system");
    azos_records::kconsoleln!("This console is part of the kernel: ls and cat read every file of every mounted volume.");
}

fn held_help() {
    for line in held_orders::HELP {
        azos_records::kconsoleln!("{}", line);
    }
}

/// Live update of the supervised server. Successor from the same signed row; endpoints handed over without a drain.
/// A driver-server task is refused (it needs Level 2).
#[cfg(feature = "driver-swap")]
fn cmd_swap(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc < 2 {
        azos_records::kconsoleln!("[SWAP] usage: swap <image path>");
        return;
    }
    let Some((slot, _)) = azos_sched::supervisor::sup_find_image(args[1]) else {
        azos_records::kconsoleln!("[SWAP] no supervised image of that path");
        return;
    };
    if azos_sched::supervisor::sup_request_swap(slot) {
        azos_records::kconsoleln!("[SWAP] requested for supervisor entry {}", slot);
    } else {
        azos_records::kconsoleln!("[SWAP] refused: not a serving spawned image, or a swap is under way");
    }
}

fn cmd_mem() {
    let free  = azos_mm::pmm::free_pages();
    let total = azos_mm::pmm::total_pages();
    let used  = azos_mm::pmm::used_pages();
    azos_records::kconsoleln!("[MEM] Total: {} pages ({} KiB)", total, total * 4);
    azos_records::kconsoleln!("[MEM] Used:  {} pages ({} KiB)", used,  used  * 4);
    azos_records::kconsoleln!("[MEM] Free:  {} pages ({} KiB)", free,  free  * 4);
}


fn cmd_uptime() {
    let ticks = azos_time::now();
    azos_records::kconsoleln!("[UPTIME] {} ticks (~{} ms)", ticks,
        ticks / (azos_time::TIMER_FREQ / 1000));
}

/// Whether the e-stop latch or safe mode is holding the actuator chokepoints. Release is ring 3's `estop` authority, not this console's.
fn cmd_estop() {
    let active = azos_actuation::estop::estop_is_active();
    azos_records::kconsoleln!("[ESTOP] {}",
        if active { "ACTIVE (e-stop latched or safe mode)" } else { "clear" });
}


fn cmd_ls(args: &[&[u8]; MAX_ARGS], argc: usize) {
    let path: &[u8] = if argc >= 2 { args[1] } else { b"/" };

    let is_fat = path == b"/fat" || path.starts_with(b"/fat/");
    if is_fat {
        azos_records::kconsole!("[FS] ls ");
        azos_console::uart::write_locked(path);
        azos_records::kconsoleln!(" (FAT32):");
        let whole = azos_fs::fat32_ls_root(|name, size, is_dir| {
            if is_dir {
                azos_records::kconsole!("  [DIR]  ");
                azos_console::uart::write_locked(name);
                azos_records::kconsoleln!();
            } else {
                azos_records::kconsole!("  [FILE] ");
                azos_console::uart::write_locked(name);
                azos_records::kconsoleln!("  ({} B)", size);
            }
        });
        if !whole { azos_records::kconsoleln!("[FS] read error: the listing is not complete"); }
        return;
    }

    let mut ent = azos_fs::DirEnt::new();
    if azos_fs::vfs_readdir(path, 0, &mut ent).is_err() {
        azos_records::kconsole!("[FS] Not found: ");
        azos_console::uart::write_locked(path);
        azos_records::kconsoleln!();
        return;
    }
    azos_records::kconsole!("[FS] ls ");
    azos_console::uart::write_locked(path);
    azos_records::kconsoleln!(":");
    let mut cookie = 0u64;
    loop {
        match azos_fs::vfs_readdir(path, cookie, &mut ent) {
            Ok(Some(next)) => cookie = next,
            Ok(None) => break,
            Err(e) => {
                azos_records::kconsoleln!("[FS] {:?}: the listing is not complete", e);
                break;
            }
        }
        azos_records::kconsole!("  {} ", if ent.is_dir { "[DIR] " } else { "[FILE]" });
        azos_console::uart::write_locked(ent.name());
        azos_records::kconsoleln!();
    }
}

fn cmd_cat(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc < 2 {
        azos_records::kconsoleln!("Usage: cat <path>");
        return;
    }
    let path = args[1];
    let mut fd_table = azos_fs::ScratchFds::new();
    let fd = azos_fs::vfs_open(&mut fd_table, path, azos_fs::O_RDONLY);
    if fd < 0 {
        azos_records::kconsole!("[FS] Cannot open: ");
        azos_console::uart::write_locked(path);
        azos_records::kconsoleln!();
        return;
    }
    let mut buf = [0u8; 256];
    loop {
        let n = azos_fs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), 256);
        if n < 0 { azos_records::kconsoleln!("[FS] read error"); }
        if n <= 0 { break; }
        azos_console::uart::write_locked(&buf[..n as usize]);
    }
    azos_fs::vfs_close(&mut fd_table, fd);
    azos_console::uart::putc_locked(b'\n');
}

fn cmd_security() {
    azos_records::kconsoleln!("[SEC] ========================================");
    azos_records::kconsoleln!("[SEC]  Phase 16: Security overview");
    azos_records::kconsoleln!("[SEC] ========================================");

    // aarch64 has no `satp` to read; report that instead of a RISC-V CSR.
    #[cfg(target_arch = "riscv64")]
    {
        let satp = azos_arch::cpu::read_satp();
        if satp != 0 {
            azos_records::kconsoleln!("[SEC]  Sv39 paging:     ACTIVE  (satp={:#x})", satp);
        } else {
            azos_records::kconsoleln!("[SEC]  Sv39 paging:     DISABLED");
        }
    }
    #[cfg(not(target_arch = "riscv64"))]
    azos_records::kconsoleln!("[SEC]  VMSAv8-64 paging: (TTBR0_EL1 read not wired up yet)");

    if azos_sched::stack_guard_pages_active() {
        azos_records::kconsoleln!("[SEC]  Kernel stacks:   guard pages (an overflow faults)");
    } else {
        let (ok, total) = azos_sched::stack_canary_check();
        azos_records::kconsoleln!("[SEC]  Kernel stacks:   {}/{} canaries intact", ok, total);
    }

    azos_actuation::providers::security_report();

    azos_records::kconsoleln!("[SEC]  System watchdog: RUNNING (sys-wdt task, ~500 ms)");

    azos_records::kconsoleln!("[SEC] ========================================");
}

/// The file text of one command at a time. A command on another console is told so.
static SCRATCH: TryCell<[u8; 2048]> = TryCell::new([0; 2048]);

fn cmd_crash(args: &[&[u8]; MAX_ARGS], argc: usize) {
    let sub: &[u8] = if argc >= 2 { args[1] } else { b"log" };

    if sub == b"log" {
        let Some(mut buf) = SCRATCH.try_lock() else {
            azos_records::kconsoleln!("[CRASH] busy: another console command is reading or writing a file");
            return;
        };
        let mut fd_table = azos_fs::ScratchFds::new();
        let fd = azos_fs::vfs_open(&mut fd_table, b"/fat/CRASH.LOG",
                                        azos_fs::O_RDONLY);
        if fd < 0 {
            azos_records::kconsoleln!("[CRASH] No crash log found");
            return;
        }
        let n = azos_fs::vfs_read(&mut fd_table, fd, buf.as_mut_ptr(), buf.len());
        azos_fs::vfs_close(&mut fd_table, fd);
        if n <= 0 {
            azos_records::kconsoleln!("[CRASH] Crash log {}", if n < 0 { "could not be read" } else { "empty" });
            return;
        }
        azos_records::kconsoleln!("[CRASH] === /fat/CRASH.LOG ({} bytes) ===", n);
        azos_console::uart::write_locked(&buf[..n as usize]);
        azos_records::kconsoleln!("[CRASH] === end ===");
    } else if sub == b"clear" {
        match azos_fs::vfs_unlink(b"/fat/CRASH.LOG") {
            Ok(()) => azos_records::kconsoleln!("[CRASH] Crash log cleared"),
            Err(e) => azos_records::kconsoleln!("[CRASH] Crash log not cleared: {:?}", e),
        }
    } else {
        azos_records::kconsoleln!("Usage: crash [log|clear]");
    }
}

/// One record, written in one piece so its lines are not interleaved.
struct ChainBuf {
    b: [u8; 1024],
    n: usize,
}

impl core::fmt::Write for ChainBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let s = s.as_bytes();
        let room = self.b.len() - self.n;
        let k = s.len().min(room);
        self.b[self.n..self.n + k].copy_from_slice(&s[..k]);
        self.n += k;
        if k < s.len() { Err(core::fmt::Error) } else { Ok(()) }
    }
}

/// Decimal `u64`. `None` for empty, a sign, a non-digit or an overflow.
fn parse_u64(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((c - b'0') as u64)?;
    }
    Some(v)
}

/// How many decisions `why` with no id lists.
const WHY_LIST: usize = 12;

/// `why [<id>]`. An id prints that chain; none prints the latest few.
/// Holds `DECISION_REFUSALS_DURABLE` and, when built, `DECISION_RECORDS_DEV`. Ids restart at a reset.
fn cmd_why(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if !(azos_decision::DURABLE || azos_decision::ON) {
        azos_records::kconsoleln!("[WHY] decision records are not built in (DECISION_REFUSALS_DURABLE=n, DECISION_RECORDS_DEV=n)");
        return;
    }
    let mut out = ChainBuf { b: [0; 1024], n: 0 };
    if argc < 2 {
        let total = azos_decision::total();
        let f = azos_decision::Filter { after: total.saturating_sub(WHY_LIST as u64), ..azos_decision::Filter::ANY };
        let mut ids = [0u64; WHY_LIST];
        let n = azos_decision::query(&f, &mut ids);
        if n == 0 {
            azos_records::kconsoleln!("[WHY] no decision held ({} since boot)", total);
            return;
        }
        azos_records::kconsoleln!("[WHY] latest {} of {} decisions since boot (why <id> for the chain):", n, total);
        for &id in &ids[..n] {
            out.n = 0;
            if let Some(p) = azos_decision::lookup(id) {
                let _ = p.write_line(&mut out);
                azos_console::uart::write_locked(&out.b[..out.n]);
            }
        }
        return;
    }
    let Some(id) = parse_u64(args[1]) else {
        azos_records::kconsoleln!("Usage: why [id]");
        return;
    };
    match azos_decision::lookup(id) {
        None => azos_records::kconsoleln!(
            "[WHY] decision {} is not held ({} since boot; the journal keeps {})",
            id,
            azos_decision::total(),
            azos_decision::JOURNAL_ENTRIES
        ),
        Some(p) => {
            let _ = p.write_chain(&mut out);
            azos_console::uart::write_locked(&out.b[..out.n]);
        }
    }
}

/// Actuators at rest, or a refusal in the air.
fn power_down_begin() -> bool {
    let ok = azos_actuation::power_down::begin();
    if !ok {
        azos_records::kconsoleln!("[RECOVERY] refused: the vehicle is armed for flight");
    }
    ok
}

/// Orderly power-off. Needs WRITE on `power` (`CMD_SHUTDOWN`); a refusal records the denial and returns to the prompt.
fn cmd_shutdown() {
    if !authority::check_power_row(authority_policy::CMD_SHUTDOWN) {
        return;
    }
    if !power_down_begin() {
        return;
    }
    azos_records::kconsoleln!("[RECOVERY] System shutdown...");
    // Orderly: void this boot's unconfirmed mark rather than count a crash.
    #[cfg(feature = "boot-slots")]
    let _ = azos_ota::ota_void_unconfirmed_boot();
    // The line above may be deferred (ring 3 owns the console): flush first.
    azos_console::uart::console_flush_for_reboot();
    // Same wrapper as `sys_shutdown`: not a behavior change on RISC-V.
    use azos_arch::Boot;
    azos_wdt::wdt_going_down(true);
    azos_arch::ARCH.shutdown()
}

/// Orderly reboot. Same authority as [`cmd_shutdown`] (`CMD_REBOOT`).
fn cmd_reboot() {
    if !authority::check_power_row(authority_policy::CMD_REBOOT) {
        return;
    }
    if !power_down_begin() {
        return;
    }
    azos_records::kconsoleln!("[RECOVERY] System reboot...");
    #[cfg(feature = "boot-slots")]
    let _ = azos_ota::ota_void_unconfirmed_boot();
    azos_console::uart::console_flush_for_reboot();
    use azos_arch::Boot;
    azos_wdt::wdt_going_down(false);
    azos_arch::ARCH.reboot()
}

/// Decimal digits to a saturating `u32`, stopping at the first non-digit.
/// `overflow-checks = true` and `panic = "abort"`, so an unguarded `v * 10 + d` aborts the kernel.
#[cfg(feature = "boot-slots")]
fn parse_u32_sat(s: &[u8]) -> u32 {
    let mut v = 0u32;
    for &b in s {
        if b < b'0' || b > b'9' { break; }
        v = v.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    v
}

#[cfg(feature = "boot-slots")]
fn parse_u16(s: &[u8]) -> u16 { parse_u32_sat(s).min(65535) as u16 }

/// Apply config atomics to net, sched, the extensions and the watchdog.
pub(crate) fn apply_config_to_subsystems() {
    use core::sync::atomic::Ordering;

    // Any key applies the whole table: on a live machine the address and the tick rate stay as they are.
    if !azos_actuation::fault_stop::live() {
        apply_network_and_tick();
    }

    azos_actuation::providers::config_changed();

    // `wdt_init` re-programs the hardware timer.
    azos_wdt::wdt_init(azos_actuation::watchdog::armed_timeout_ms(
        azos_config::CFG_WATCHDOG_MS.load(Ordering::Relaxed)));
}

fn apply_network_and_tick() {
    use core::sync::atomic::Ordering;

    let ip   = azos_config::unpack_ip(
        azos_config::CFG_NET_IP.load(Ordering::Relaxed));
    let mask = azos_config::unpack_ip(
        azos_config::CFG_NET_MASK.load(Ordering::Relaxed));
    let gw   = azos_config::unpack_ip(
        azos_config::CFG_NET_GATEWAY.load(Ordering::Relaxed));
    if azos_config::CFG_NET_DHCP.load(Ordering::Relaxed) == 0 {
        azos_net::dhcp::forget();
    }
    azos_net::dhcp::configured_address(ip, mask, gw, azos_config::cfg_net_ip_stands_in());

    let hz = azos_config::cfg_get_u32(b"sched_hz", azos_time::sched_hz_get() as u32);
    if hz >= 10 {
        azos_time::sched_hz_set(hz as u64);
    }
}

/// `config list|get|set|save|defaults`. Same bodies as ring 3 (`families`).
fn cmd_config(args: &[&[u8]; MAX_ARGS], argc: usize) {
    let sub: &[u8] = if argc >= 2 { args[1] } else { b"list" };

    if sub == b"list" {
        let count = azos_config::cfg_count();
        azos_records::kconsoleln!("[CFG] {} entries:", count);
        for i in 0..count {
            if let Some((k, v)) = azos_config::cfg_iter(i) {
                azos_console::uart::write_locked(&k);
                azos_console::uart::putc_locked(b'=');
                azos_console::uart::write_locked(&v);
                azos_records::kconsoleln!();
            }
        }
        return;
    }

    if sub == b"get" {
        if argc < 3 {
            azos_records::kconsoleln!("Usage: config get <key>");
            return;
        }
        let key = args[2];
        match azos_config::cfg_get(key) {
            None => {
                azos_records::kconsole!("[CFG] not found: ");
                azos_console::uart::write_locked(key);
                azos_records::kconsoleln!();
            }
            Some(v) => {
                azos_console::uart::write_locked(key);
                azos_console::uart::putc_locked(b'=');
                azos_console::uart::write_locked(&v);
                azos_records::kconsoleln!();
            }
        }
        return;
    }

    if sub == b"set" {
        if argc < 4 {
            azos_records::kconsoleln!("Usage: config set <key> <val>");
            return;
        }
        let key = args[2];
        let val = args[3];
        if !authority::check_power_row(authority_policy::CMD_CONFIG_SET) {
            return;
        }
        if families::config_set(key, val) == 0 {
            azos_records::kconsoleln!("[CFG] set OK");
        } else {
            azos_records::kconsoleln!(
                "[CFG] FAILED: key>{} or val>{} bytes, or table full ({})",
                azos_config::MAX_KEY, azos_config::MAX_VAL,
                azos_config::MAX_ENTRIES);
        }
        return;
    }

    if sub == b"save" {
        let Some(mut buf) = SCRATCH.try_lock() else {
            azos_records::kconsoleln!("[CFG] busy: another console command is reading or writing a file");
            return;
        };
        let n = azos_config::cfg_serialize(&mut buf[..1024]);
        if n == 0 {
            azos_records::kconsoleln!("[CFG] nothing to save");
            return;
        }
        let mut fd_table = azos_fs::ScratchFds::new();
        let fd = azos_fs::vfs_open(&mut fd_table, b"/fat/CONFIG.INI",
            azos_fs::O_WRONLY | azos_fs::O_CREAT | azos_fs::O_TRUNC);
        if fd < 0 {
            azos_records::kconsoleln!("[CFG] cannot open /fat/CONFIG.INI for write");
            return;
        }
        let written = azos_fs::vfs_write(&mut fd_table, fd, buf.as_ptr(), n);
        azos_fs::vfs_close(&mut fd_table, fd);
        // A close queues under FAT32's write-back cache. "saved" means on the medium.
        let _ = azos_fs::fat32_sync();
        azos_records::kconsoleln!("[CFG] saved {} bytes to /fat/CONFIG.INI", written);
        return;
    }

    // In memory only; `config save` persists.
    if sub == b"defaults" {
        if setting_held(StopSetting::ConfigDefaults) {
            azos_records::kconsoleln!("[CFG] refused: the machine is live, and a person's stop depends on these settings (press the stop first)");
            return;
        }
        families::write_config(azos_config::cfg_defaults);
        azos_config::cfg_apply();
        apply_config_to_subsystems();
        azos_records::kconsoleln!("[CFG] factory defaults applied ({} entries)",
            azos_config::cfg_count());
        return;
    }

    azos_records::kconsoleln!(
        "Usage: config [list|get <key>|set <k> <v>|save|defaults]");
}

fn cmd_ifconfig() {
    azos_net::net_info();
}

fn cmd_dhcp() {
    if azos_net::net_address_held() {
        azos_records::kconsoleln!("[DHCP] refused: the machine is live, and the signed stop comes in by this address (press the stop first)");
        return;
    }
    azos_records::kconsoleln!("[DHCP] Starting DHCP discovery...");
    let ok = azos_net::dhcp::dhcp_start(azos_sched::task_yield);
    if ok {
        azos_records::kconsoleln!("[DHCP] Bound successfully");
    } else {
        azos_records::kconsoleln!("[DHCP] Failed to obtain IP");
    }
}

// `wcet` and `bench` are typed by hand, with no gate row.

fn cmd_wcet(args: &[&[u8]; MAX_ARGS], argc: usize) {
    if argc >= 2 && args[1] == b"reset" {
        azos_wcet::wcet_reset_all();
        azos_records::kconsoleln!("[WCET] Statistics reset.");
        return;
    }
    if argc >= 2 && args[1] == b"jitter" {
        azos_wcet::jitter_report();
        return;
    }
    if argc >= 2 && args[1] == b"check" {
        let viols = azos_wcet::wcet_check_bounds();
        if viols == 0 {
            azos_records::kconsoleln!("[WCET] All bounds satisfied.");
        }
        return;
    }
    if argc >= 2 && args[1] == b"stop" {
        azos_sched::rt::report_stop_times();
        return;
    }
    azos_wcet::wcet_report();
}

/// Recovery console entry. Never returns.
pub fn recovery_run() -> ! {
    run(false)
}

/// The console of a start that was held without a seed, once a person at the machine opened it: the orders of [`held_orders`] alone.
pub fn recovery_run_held() -> ! {
    run(true)
}

fn run(held: bool) -> ! {
    azos_records::kconsoleln!();
    azos_records::kconsoleln!("AzOS shell — type 'help' for commands");
    azos_records::kconsoleln!();

    // Before any command. Commenting this out is the RED canary for the `reboot` / `shutdown` authority gate.
    authority::seed_console_authority(held);

    let mut line_buf = [0u8; MAX_LINE];

    loop {
        azos_console::uart::puts_locked(azos_limits::PRESET_PROMPT);

        let len = readline(&mut line_buf);
        azos_net::net_poll();

        if len > 0 {
            let mut args: [&[u8]; MAX_ARGS] = [b""; MAX_ARGS];
            let argc = parse_args(&line_buf[..len], &mut args);

            if argc > 0 {
                let cmd = args[0];
                if held && !held_orders::allows(&args[..argc]) {
                    azos_records::kconsoleln!("[RECOVERY] not in a start without random numbers. What there is:");
                    held_help();
                }
                else if let Some(why) = unbuilt::answer(cmd) {
                    azos_records::kconsoleln!("[RECOVERY] {}", why);
                }
                else if cmd == b"help"     { if held { held_help(); } else { cmd_help(); } }
                else if cmd == b"mem"      { cmd_mem(); }
                else if cmd == b"uptime"   { cmd_uptime(); }
                else if cmd == b"swap" {
                    #[cfg(feature = "driver-swap")]
                    cmd_swap(&args, argc);
                }
                else if cmd == b"security" { cmd_security(); }
                else if cmd == b"estop"    { cmd_estop(); }
                else if cmd == b"ls"       { cmd_ls(&args, argc); }
                else if cmd == b"cat"      { cmd_cat(&args, argc); }
                else if cmd == b"crash"    { cmd_crash(&args, argc); }
                else if cmd == b"why"      { cmd_why(&args, argc); }
                else if cmd == b"ota" {
                    #[cfg(feature = "boot-slots")]
                    cmd_ota(&args, argc);
                }
                else if cmd == b"config"   { cmd_config(&args, argc); }
                else if cmd == b"ifconfig" { cmd_ifconfig(); }
                else if cmd == b"dhcp"     { cmd_dhcp(); }
                else if cmd == b"wcet"     { cmd_wcet(&args, argc); }
                else if cmd == b"shutdown" { cmd_shutdown(); }
                else if cmd == b"reboot"   { cmd_reboot(); }
                else if let Some(c) = azos_actuation::providers::recovery_command(cmd) { (c.run)(&args[..argc]); }
                else if cmd == b"bench" {
                    azos_records::kconsoleln!(
                        "[RECOVERY] 'bench' needs the Robot domain (USE_ROBOT); this image was built without it");
                }
                else {
                    azos_records::kconsole!("[RECOVERY] Unknown: ");
                    azos_console::uart::write_locked(cmd);
                    azos_records::kconsoleln!(" (type 'help')");
                }
            }
        }

        for b in line_buf.iter_mut() { *b = 0; }
    }
}
