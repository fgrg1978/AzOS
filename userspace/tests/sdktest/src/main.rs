// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The SDKTEST.ELF row uses `entropy` to rekey the process generator and `net` for sockets. Naming one net op grants its invoke class.
//! The gate runs this via disk-<isa>-sdktest.img autorun and expects TAP with `# 0 failed`.
#![feature(random)]
#![forbid(unsafe_code)]
#![cfg_attr(target_os = "azos", feature(cfg_overflow_checks))]

#[cfg(target_os = "azos")]
const _: () = assert!(cfg!(overflow_checks), "ring-3 images require overflow checks");

use azos_libsys as azos;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};

fn main() -> std::process::ExitCode {
    if std::env::args().nth(1).as_deref() == Some("lent-dir") {
        return std::process::ExitCode::from(if lent_dir_child() { 0 } else { 1 });
    }
    println!("[sdktest] std on AzOS");
    std::process::ExitCode::from(azos::utest::run())
}

/// Hold allocations from one byte through sizes above the allocator's size classes and verify their contents stay independent.
#[azos::test]
fn alloc_sizes() -> Result<(), &'static str> {
    let mut held: Vec<Vec<u8>> = Vec::new();
    for (i, n) in [1usize, 2, 7, 8, 15, 16, 17, 100, 511, 512, 1000, 4095, 4096, 5000, 20_000, 70_000].iter().enumerate() {
        held.push(vec![i as u8 + 1; *n]);
    }
    for (i, v) in held.iter().enumerate() {
        if v.iter().any(|&b| b != i as u8 + 1) {
            return Err("a block changed under another allocation");
        }
    }
    Ok(())
}

#[repr(align(64))]
struct Line64([u8; 64]);

#[repr(align(4096))]
struct Page([u8; 8]);

#[azos::test]
fn alloc_alignment() -> Result<(), &'static str> {
    let a = Box::new(Line64([1; 64]));
    let b = Box::new(Page([2; 8]));
    if a.0[0] != 1 || b.0[0] != 2 {
        return Err("the boxes' contents");
    }
    if (&*a as *const Line64 as usize) % 64 != 0 {
        return Err("64-byte alignment");
    }
    if (&*b as *const Page as usize) % 4096 != 0 {
        return Err("page alignment");
    }
    Ok(())
}

#[azos::test]
fn realloc_keeps_the_contents() -> Result<(), &'static str> {
    let mut v: Vec<u32> = Vec::new();
    for i in 0..50_000u32 {
        v.push(i.wrapping_mul(2_654_435_761));
    }
    for (i, x) in v.iter().enumerate() {
        if *x != (i as u32).wrapping_mul(2_654_435_761) {
            return Err("a grown vector lost an element");
        }
    }
    Ok(())
}

#[azos::test]
fn threads_join_with_their_results() -> Result<(), &'static str> {
    let count = Arc::new(AtomicUsize::new(0));
    let hs: Vec<_> = (0..4usize)
        .map(|k| {
            let count = count.clone();
            thread::spawn(move || {
                for _ in 0..1000 {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                k * 10
            })
        })
        .collect();
    let mut sum = 0;
    for h in hs {
        sum += h.join().map_err(|_| "a thread panicked")?;
    }
    if count.load(Ordering::Relaxed) != 4000 || sum != 60 {
        return Err("lost increments or results");
    }
    Ok(())
}

#[azos::test]
fn scoped_threads_borrow_the_stack() -> Result<(), &'static str> {
    let mut data = [0u32; 8];
    thread::scope(|s| {
        for (i, chunk) in data.chunks_mut(2).enumerate() {
            s.spawn(move || {
                for x in chunk {
                    *x = i as u32 + 1;
                }
            });
        }
    });
    if data != [1, 1, 2, 2, 3, 3, 4, 4] {
        return Err("a scoped thread's writes did not arrive");
    }
    Ok(())
}

static DROPS: AtomicUsize = AtomicUsize::new(0);

struct Counted;

impl Drop for Counted {
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    static TL: Counted = const { Counted };
    static TL_VALUE: std::cell::Cell<u32> = const { std::cell::Cell::new(7) };
}

#[azos::test]
fn thread_locals_are_per_thread_and_dropped_at_exit() -> Result<(), &'static str> {
    TL_VALUE.set(1);
    let before = DROPS.load(Ordering::SeqCst);
    let seen = thread::spawn(|| {
        TL.with(|_| ());
        TL_VALUE.with(|v| {
            let first = v.get();
            v.set(99);
            first
        })
    })
    .join()
    .map_err(|_| "the thread panicked")?;
    if seen != 7 {
        return Err("a new thread saw another thread's thread-local");
    }
    if TL_VALUE.get() != 1 {
        return Err("a thread's write reached the main thread's thread-local");
    }
    if DROPS.load(Ordering::SeqCst) != before + 1 {
        return Err("the thread-local was not dropped at the thread's exit");
    }
    Ok(())
}

#[azos::test]
fn mutex_and_condvar_hand_over() -> Result<(), &'static str> {
    // Even and odd values give the threads alternating turns.
    let pair = Arc::new((Mutex::new(0u32), Condvar::new()));
    let p2 = pair.clone();
    let h = thread::spawn(move || {
        let (m, cv) = &*p2;
        for _ in 0..100 {
            let mut g = m.lock().unwrap();
            while *g % 2 != 1 {
                g = cv.wait(g).unwrap();
            }
            *g += 1;
            cv.notify_all();
        }
    });
    let (m, cv) = &*pair;
    for _ in 0..100 {
        let mut g = m.lock().unwrap();
        while *g % 2 != 0 {
            g = cv.wait(g).unwrap();
        }
        *g += 1;
        cv.notify_all();
    }
    h.join().map_err(|_| "the peer panicked")?;
    if *m.lock().unwrap() != 200 {
        return Err("a turn was lost");
    }
    Ok(())
}

static CELL: OnceLock<u32> = OnceLock::new();

#[azos::test]
fn once_and_rwlock() -> Result<(), &'static str> {
    let hs: Vec<_> = (1..=4u32).map(|k| thread::spawn(move || *CELL.get_or_init(|| k))).collect();
    let vals: Vec<u32> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    if vals.iter().any(|v| *v != vals[0]) {
        return Err("a OnceLock ran two initialisers");
    }
    let l = Arc::new(RwLock::new(0u32));
    let w = {
        let l = l.clone();
        thread::spawn(move || {
            for _ in 0..100 {
                *l.write().unwrap() += 1;
            }
        })
    };
    for _ in 0..100 {
        let _ = *l.read().unwrap();
    }
    w.join().map_err(|_| "the writer panicked")?;
    if *l.read().unwrap() != 100 {
        return Err("a write was lost");
    }
    Ok(())
}

/// The calls this thread has made, as of a timer interrupt after the last one: the page is written there, so this spins until its CPU time moves. It makes no call itself.
fn calls_made(page: &azos::TaskPage) -> Result<u64, &'static str> {
    let was = page.counters().cpu_time;
    (0..1u32 << 26)
        .map(|_| page.counters())
        .find(|c| c.cpu_time != was)
        .map(|c| c.syscalls)
        .ok_or("no timer interrupt found this thread running")
}

/// Taking and dropping a lock nobody else wants enters the kernel in neither runtime. The yield shows that the kernel counts.
#[azos::test]
fn free_locks_make_no_call() -> Result<(), &'static str> {
    static NATIVE: azos::Lock<u32> = azos::Lock::new(0);
    let page = azos::vdso_task_map().map_err(|_| "the task page does not map")?;
    let (mutex, rw, once) = (Mutex::new(0u32), RwLock::new(0u32), OnceLock::new());
    let before = calls_made(&page)?;
    thread::yield_now();
    let counted = calls_made(&page)?;
    if counted != before + 1 {
        return Err("the kernel does not count one call as one (DOMAIN_ENTRY_COUNTERS)");
    }
    for i in 0..10_000u32 {
        *mutex.lock().unwrap() += 1;
        *rw.write().unwrap() += 1;
        *NATIVE.lock() += *rw.read().unwrap() - i;
        once.get_or_init(|| i);
    }
    if calls_made(&page)? != counted {
        return Err("a lock without contention entered the kernel");
    }
    if (*mutex.lock().unwrap(), *NATIVE.lock(), once.get()) != (10_000, 10_000, Some(&0)) {
        return Err("a lock lost an update");
    }
    Ok(())
}

#[azos::test]
fn a_channel_carries_a_stream() -> Result<(), &'static str> {
    let (tx, rx) = mpsc::channel::<u32>();
    let h = thread::spawn(move || {
        for i in 0..1000u32 {
            tx.send(i).unwrap();
        }
    });
    let sum: u32 = rx.iter().sum();
    h.join().map_err(|_| "the sender panicked")?;
    if sum != 999 * 1000 / 2 {
        return Err("the sum of the stream");
    }
    Ok(())
}

#[azos::test]
fn the_clock_is_monotonic_and_sleep_waits() -> Result<(), &'static str> {
    let a = Instant::now();
    let b = Instant::now();
    if b < a {
        return Err("the clock went backwards");
    }
    thread::sleep(Duration::from_millis(20));
    let waited = a.elapsed();
    if waited < Duration::from_millis(20) {
        return Err("sleep returned early");
    }
    if waited > Duration::from_secs(2) {
        return Err("sleep took a hundred times as long");
    }
    Ok(())
}

#[azos::test]
fn std_random_draws_are_fresh() -> Result<(), &'static str> {
    let first = std::random::random::<u128>(..);
    let next = std::random::random::<u128>(..);
    if first == next {
        return Err("std::random repeated a 128-bit draw");
    }
    Ok(())
}

#[azos::test]
fn a_hash_map_works() -> Result<(), &'static str> {
    let mut m = HashMap::new();
    for i in 0..1000u32 {
        m.insert(i, i * 3);
    }
    if (0..1000u32).any(|i| m.get(&i) != Some(&(i * 3))) || m.len() != 1000 {
        return Err("a map lost an entry");
    }
    Ok(())
}

#[azos::test]
fn the_environment_is_this_process_s_own() -> Result<(), &'static str> {
    std::env::set_var("SDKTEST_VAR", "one");
    if std::env::var("SDKTEST_VAR").as_deref() != Ok("one") {
        return Err("set_var");
    }
    std::env::remove_var("SDKTEST_VAR");
    if std::env::var_os("SDKTEST_VAR").is_some() {
        return Err("remove_var");
    }
    if std::env::current_dir().is_err() {
        return Err("current_dir");
    }
    Ok(())
}

#[azos::test]
fn standard_streams_write() -> Result<(), &'static str> {
    use std::io::Write;
    println!("[sdktest] stdout line");
    eprintln!("[sdktest] stderr line");
    std::io::stdout().flush().map_err(|_| "flush")?;
    Ok(())
}

/// The process id is one number for every thread, and the CPU count comes with no system call.
#[azos::test]
fn process_id_and_parallelism() -> Result<(), &'static str> {
    let id = std::process::id();
    if id == 0 || thread::spawn(std::process::id).join().ok() != Some(id) {
        return Err("no process id, or not the same in a thread");
    }
    match thread::available_parallelism() {
        Ok(n) if n.get() <= 8 => Ok(()),
        _ => Err("available_parallelism"),
    }
}

/// Test stat, directory listing and open through the kernel. The row grants the root read-only, so a refusal is a failure.
/// Invalid open options must be rejected before any kernel call.
#[azos::test]
fn fs_reaches_the_kernel_and_holds_its_edges() -> Result<(), &'static str> {
    use std::io::{ErrorKind::{InvalidInput, Unsupported}, Read};
    match std::fs::OpenOptions::new().write(true).create_new(true).open("/fat/X") {
        Err(e) if e.kind() == Unsupported => {}
        _ => return Err("create_new is not Unsupported"),
    }
    match std::fs::OpenOptions::new().open("/fat/X") {
        Err(e) if e.kind() == InvalidInput => {}
        _ => return Err("no access mode is not InvalidInput"),
    }
    match std::fs::OpenOptions::new().read(true).truncate(true).open("/fat/X") {
        Err(e) if e.kind() == InvalidInput => {}
        _ => return Err("truncate without write is not InvalidInput"),
    }
    match std::fs::File::open("/fat/SDKTEST.ELF") {
        Ok(mut f) => {
            let mut magic = [0u8; 4];
            f.read_exact(&mut magic).map_err(|_| "read")?;
            if &magic != b"\x7fELF" {
                return Err("the first bytes are not an ELF header");
            }
            match f.metadata() {
                Err(e) if e.kind() == Unsupported => {}
                _ => return Err("a handle answers a stat"),
            }
            let listed = std::fs::read_dir("/fat").map_err(|_| "read_dir")?.filter_map(Result::ok).any(|e| e.file_name() == "SDKTEST.ELF");
            if !listed {
                return Err("SDKTEST.ELF is not in /fat");
            }
            if std::fs::metadata("/fat/SDKTEST.ELF").map_err(|_| "stat")?.len() == 0 {
                return Err("an empty image");
            }
        }
        Err(_) => return Err("the read-only root was refused"),
    }
    Ok(())
}

/// `std::io::pipe` within one process: what goes in comes out, the end of the last writer is the end of the stream, and with no reader a write fails.
#[azos::test]
fn io_pipe_round_trip() -> Result<(), &'static str> {
    use std::io::{ErrorKind, Read, Write};
    let (mut reader, mut writer) = std::io::pipe().map_err(|_| "pipe")?;
    let mut second = writer.try_clone().map_err(|_| "clone of the write end")?;
    writer.write_all(b"one ").map_err(|_| "write")?;
    drop(writer);
    second.write_all(b"two").map_err(|_| "write through the clone")?;
    drop(second);
    let mut got = String::new();
    reader.read_to_string(&mut got).map_err(|_| "read to the end")?;
    if got != "one two" {
        return Err("the bytes read are not the bytes written");
    }
    let (reader, mut writer) = std::io::pipe().map_err(|_| "second pipe")?;
    drop(reader);
    match writer.write(b"x") {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        _ => Err("a write nobody can read is not BrokenPipe"),
    }
}

const CHILD: &str = "/fat/ABICHILD.ELF";

/// `std::process` against a child of another image: its streams over pipes, its code, a poll that does not sleep, a stop, and the refusal of an environment.
/// Without the launch grant (a kernel built without `ipc-endpoint-canary`) the start is refused, and the log says which of the two ran.
#[azos::test]
fn process_spawn_wait_kill() -> Result<(), &'static str> {
    use std::io::{ErrorKind, Write};
    use std::process::{Command, Stdio};

    let refused = Command::new(CHILD).arg("exit").env("A", "1").spawn().err().map(|e| e.kind());
    if refused != Some(ErrorKind::Unsupported) {
        return Err("a child was asked to take an environment and the start was not refused");
    }
    if azos::caps::launch(b"ABICHILD.ELF").is_err() {
        let e = Command::new(CHILD).stdin(Stdio::null()).spawn().err().map(|e| e.kind());
        println!("[sdktest] process: no launch grant");
        return if e == Some(ErrorKind::PermissionDenied) { Ok(()) } else { Err("a start without a grant is not PermissionDenied") };
    }

    let mut relay = Command::new(CHILD)
        .args(["relay", "7"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "spawn relay")?;
    relay.stdin.as_mut().ok_or("no stdin")?.write_all(b"through the child").map_err(|_| "write to the child")?;
    let out = relay.wait_with_output().map_err(|_| "wait_with_output")?;
    if out.stdout != b"through the child" || !out.stderr.is_empty() {
        return Err("the child's output is not what it was given");
    }
    if out.status.code() != Some(7) || out.status.success() {
        return Err("the child's exit code");
    }

    let mut napper = Command::new(CHILD).args(["nap", "60000"]).stdin(Stdio::null()).spawn().map_err(|_| "spawn nap")?;
    let t0 = Instant::now();
    if !matches!(napper.try_wait(), Ok(None)) || t0.elapsed() > Duration::from_secs(5) {
        return Err("try_wait on a running child");
    }
    napper.kill().map_err(|_| "kill")?;
    let status = napper.wait().map_err(|_| "wait after kill")?;
    if status.code().is_some() || status.success() || t0.elapsed() > Duration::from_secs(30) {
        return Err("a stopped child has an exit code, or ran its nap out");
    }
    if !matches!(napper.try_wait(), Ok(Some(again)) if again == status) || napper.kill().is_err() {
        return Err("a reaped child answers otherwise the second time");
    }
    println!("[sdktest] process: spawn, pipe, wait, kill");
    Ok(())
}

/// Exercise ephemeral ports, UDP timeout and nonblocking behavior, and listener port exclusivity without a peer.
/// Replace the DNS and IPv6 `Unsupported` assertions with direct tests when those features land.
#[azos::test]
fn net_edges_and_udp_timeouts() -> Result<(), &'static str> {
    use std::io::ErrorKind::{AddrInUse, InvalidInput, Unsupported, WouldBlock};
    use std::net::{TcpListener, UdpSocket};

    let u = UdpSocket::bind("0.0.0.0:0").map_err(|_| "udp bind")?;
    if u.local_addr().map_err(|_| "local_addr")?.port() < 49152 {
        return Err("bind to port 0 gave a port outside the ephemeral range");
    }
    let mut buf = [0u8; 16];
    u.set_nonblocking(true).map_err(|_| "nonblocking")?;
    if u.recv_from(&mut buf).err().map(|e| e.kind()) != Some(WouldBlock) {
        return Err("a nonblocking receive with nothing queued is not WouldBlock");
    }
    u.set_nonblocking(false).map_err(|_| "blocking")?;
    if u.set_read_timeout(Some(Duration::ZERO)).err().map(|e| e.kind()) != Some(InvalidInput) {
        return Err("a zero read timeout is not refused");
    }
    u.set_read_timeout(Some(Duration::from_millis(30))).map_err(|_| "set_read_timeout")?;
    if u.read_timeout().ok().flatten() != Some(Duration::from_millis(30)) {
        return Err("the read timeout does not read back");
    }
    let t0 = Instant::now();
    if u.recv_from(&mut buf).err().map(|e| e.kind()) != Some(WouldBlock) {
        return Err("a receive that timed out is not WouldBlock");
    }
    let waited = t0.elapsed();
    if waited < Duration::from_millis(30) || waited > Duration::from_millis(500) {
        return Err("the read timeout waited the wrong time");
    }
    if UdpSocket::bind("[::]:0").err().map(|e| e.kind()) != Some(Unsupported) {
        return Err("UDP over IPv6 is offered now: test it");
    }
    let l = TcpListener::bind("0.0.0.0:0").map_err(|_| "tcp listen")?;
    let port = l.local_addr().map_err(|_| "listener local_addr")?.port();
    if port < 49152 {
        return Err("listen on port 0 gave a port outside the ephemeral range");
    }
    l.set_nonblocking(true).map_err(|_| "listener nonblocking")?;
    if l.accept().err().map(|e| e.kind()) != Some(WouldBlock) {
        return Err("a nonblocking accept with nobody waiting is not WouldBlock");
    }
    if TcpListener::bind(("0.0.0.0", port)).err().map(|e| e.kind()) != Some(AddrInUse) {
        return Err("a second listener on a taken port is not AddrInUse");
    }
    if TcpListener::bind("[::]:0").err().map(|e| e.kind()) != Some(Unsupported) {
        return Err("a TCP listener over IPv6 is offered now: test it");
    }
    if std::net::ToSocketAddrs::to_socket_addrs(&("no-such-host.invalid", 80)).err().map(|e| e.kind()) != Some(Unsupported) {
        return Err("name lookup is offered now: test it");
    }
    Ok(())
}

fn lent_dir_child() -> bool {
    let Some(dir) = azos::fs::startup_dir() else { return false };
    if azos::arg(1) != Some(&b"lent-dir"[..]) || azos::fs::root().ok().map(|d| d.raw()) != Some(dir.raw()) {
        return false;
    }
    let Ok(native) = azos::fs::open_root(b"/CONFIG.INI\0", azos::OpenFlags::READ) else { return false };
    let mut native_bytes = [0; 16];
    let Ok(n) = azos::fs::read_at(native.as_ref(), 0, &mut native_bytes) else { return false };
    use std::io::Read;
    let mut std_bytes = [0; 16];
    let Ok(mut file) = std::fs::File::open("/CONFIG.INI") else { return false };
    if n == 0 || n > std_bytes.len() || file.read_exact(&mut std_bytes[..n]).is_err() || native_bytes[..n] != std_bytes[..n] {
        return false;
    }
    if std::env::args().nth(2).as_deref() == Some("pipe") {
        use std::io::Write;
        let mut out = std::io::stdout();
        if out.write_all(b"std ").is_err() || out.flush().is_err() { return false; }
        if azos::roles::write_all(azos::Role::Out, b"native").is_err() { return false; }
    }
    true
}

#[azos::test]
fn std_sees_lent_directory() -> Result<(), &'static str> {
    if azos::caps::launch(b"SDKTEST.ELF").is_err() { return Ok(()) }
    use std::process::{Command, Stdio};
    let out = Command::new("/fat/SDKTEST.ELF")
        .args(["lent-dir", "pipe"])
        .current_dir("/fat")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn().map_err(|_| "spawn")?
        .wait_with_output().map_err(|_| "wait")?;
    if !out.status.success() || out.stdout != b"std native" {
        return Err("lent directory, arguments or pipe missing in the child");
    }
    println!("[sdktest] lent directory visible");
    Ok(())
}
