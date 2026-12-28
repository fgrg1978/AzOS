// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `SYS_SPAWN_EX` and `LOG_CONSOLE_WAIT`. Every wait is a `Timer` with a short ceiling, woken early by a TID wake, and re-tested after. A wake that lands first is stamped, so the block returns at once. The ceiling bounds a lost wake.

use azos_abi::cap::ty;
use azos_abi::error::Status;
use azos_abi::ushell::{
    startup_size, Move, role_set, Role, RoleEntry, SpawnReq, CONSOLE_WAIT_FOREVER,
    SPAWN_F_CONSOLE_IN, SPAWN_F_DIE_WITH_PARENT,
    SPAWN_F_USER, ROLE_NONE,
};
use azos_time::{now, TIMER_FREQ};
use azos_sched::WaitReason;

use crate::name_lease::NameAndPath;

/// The buffer of a spawn's [`NameAndPath`] with the image's normal absolute path.
const IMAGE_PATH: usize = 1;

/// `SAFETY_EXEC_REFUSED` action code for a `SYS_SPAWN_EX` refused because the
/// caller holds no `Cap<Launch>` for the image. 4 is "no topology row"
/// (`crate::spawn::SPAWN_REFUSED_ACTION_NO_ROW`).
pub const SPAWN_REFUSED_ACTION_NO_LAUNCH: u8 = crate::exec_grant::ACTION_NO_LAUNCH;

/// Console bytes one `LOG_CONSOLE_WAIT` returns at most: the RX ring's size.
const CONSOLE_CHUNK: usize = 256;

/// Runtime canary `console-answer-lost` (set by the kernel at boot). Read only in a `canary-runtime` build.
static ANSWER_LOST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the runtime canary `console-answer-lost`.
pub fn canary_answer_lost() {
    ANSWER_LOST.store(true, core::sync::atomic::Ordering::Relaxed);
}

/// Whether the canary keeps what task `tid` writes off the console: every task but the one that reads it,
/// which draws the prompt and the typed line, so a script still runs to its end.
pub(crate) fn answer_lost(tid: u32) -> bool {
    cfg!(feature = "canary-runtime")
        && ANSWER_LOST.load(core::sync::atomic::Ordering::Relaxed)
        && azos_console::uart::CONSOLE_RX.owner() != tid
}

fn err(e: Status) -> i64 {
    e.to_syscall_ret()
}

pub(crate) fn ms_ticks(ms: u64) -> u64 {
    (TIMER_FREQ / 1000).max(1).saturating_mul(ms)
}

/// Block until a TID wake or `deadline` (ticks), whichever first.
pub(crate) fn park_until(deadline: u64) {
    azos_sched::task_block(WaitReason::Timer(deadline));
}

pub(crate) use crate::sleep::stop_requested;

/// `LOG_CONSOLE_WAIT`: see `azos_abi::syscall_nr::LOG_CONSOLE_WAIT`.
pub fn sys_console_wait(buf: u64, len: u64, timeout_ns: u64, a3: u64) -> i64 {
    use azos_console::console_rx::Claim;
    use azos_console::uart;
    if a3 != 0 {
        return err(Status::Invalid);
    }
    let me = azos_sched::current_task_tid();
    let mut want = (len as usize).min(CONSOLE_CHUNK);
    if want > 0 {
        // Before the input is consumed: a failed copy would lose it.
        if let Err(e) = azos_sched::UserSlice::<u8>::new(buf, want).prepare_write() {
            return e.to_syscall_ret();
        }
        match uart::CONSOLE_RX.claim(me) {
            Claim::Busy(_) => return err(Status::Busy),
            // A nudge left for the owner before this one is not for it.
            Claim::Got => {
                uart::rx_nudge_take();
            }
            Claim::Already => {}
        }
    }
    // Input lent to the foreground Linux job is its own; the owner
    // reads none of it (one reader of the ring at a time) and waits only for
    // exit notices and stop requests until the lend ends with that job.
    if uart::CONSOLE_RX.lendee() != 0 {
        want = 0;
    }
    let deadline = if timeout_ns == CONSOLE_WAIT_FOREVER {
        u64::MAX
    } else {
        now().saturating_add(azos_abi::time::ns_to_ticks_ceil(timeout_ns, TIMER_FREQ))
    };
    let input_wait = azos_sched::hung::ON && want != 0 && timeout_ns == CONSOLE_WAIT_FOREVER;
    if input_wait {
        uart::INPUT_READER.store(me, core::sync::atomic::Ordering::Release);
    }
    azos_sched::scheduler::set_current_waits_child(true);
    let rc = loop {
        if stop_requested() || azos_sched::scheduler::has_exit_note(me) {
            break err(Status::Interrupted);
        }
        if want > 0 && uart::can_read() {
            let mut k = [0u8; CONSOLE_CHUNK];
            let n = uart::rx_read(&mut k[..want]);
            if n > 0 {
                let written = azos_sched::UserSlice::<u8>::new(buf, n).write_from(&k[..n]);
                break crate::handlers::after_effect(written).map_or_else(|e| e, |()| n as i64);
            }
        }
        // The input event ring has something for the reader (it announced it
        // sleeps there too): return with no bytes, the caller looks at it.
        if uart::rx_nudge_take() {
            break 0;
        }
        let t = now();
        if t >= deadline {
            break 0;
        }
        // Parked on the RX interrupt when it is wired (a 1 s ceiling bounds a
        // lost wake), else polled every 20 ms, as the kernel's `readline` is.
        let wired = want > 0 && uart::rx_wake_wired();
        let step = if want == 0 || wired { ms_ticks(1000) } else { ms_ticks(20) };
        if wired {
            uart::rx_waiter_arm(me);
            if uart::can_read() || uart::rx_nudged() {
                uart::rx_waiter_disarm();
                continue;
            }
        }
        park_until(deadline.min(t.saturating_add(step)));
        if wired {
            uart::rx_waiter_disarm();
        }
    };
    if input_wait {
        let _ = uart::INPUT_READER.compare_exchange(me, 0, core::sync::atomic::Ordering::AcqRel, core::sync::atomic::Ordering::Relaxed);
    }
    azos_sched::scheduler::set_current_waits_child(false);
    rc
}



azos_common::ro_hook! {
    /// Called after every `SYS_SPAWN_EX` that started a task, with the path as
    /// typed and the new TID (installed by the kernel at boot; `crates/core/syscall`
    /// cannot name `console_mode`, hence a hook).
    static SPAWN_EX_HOOK: fn(&[u8], u32);
}

/// Install the `SYS_SPAWN_EX` start hook. Called once at boot.
pub fn set_spawn_ex_hook(f: fn(&[u8], u32)) {
    SPAWN_EX_HOOK.set(f);
}

azos_common::ro_hook! {
    /// `DOMAIN_SUP_GIVE_UP` (caller, the dead task's Domain): the kernel's supervisor
    /// releases what it holds for the component manager's row and records the
    /// give-up (installed by the kernel at boot).
    static SUP_GIVE_UP_HOOK: fn(u32, u32) -> i64;
}

/// Install the `DOMAIN_SUP_GIVE_UP` hook. Called once at boot.
pub fn set_sup_give_up_hook(f: fn(u32, u32) -> i64) {
    SUP_GIVE_UP_HOOK.set(f);
}

/// `DOMAIN_SUP_GIVE_UP`: `caller` gives up the row whose task ran in the
/// Domain `dead` (the key of the handle it named,
/// `crate::domain_cap::give_up`). The hook checks the kernel's own record that
/// `caller` spawned that task.
pub(crate) fn sys_sup_give_up(caller: u32, dead: u32) -> i64 {
    match SUP_GIVE_UP_HOOK.get() {
        Some(f) => f(caller, dead),
        None => Status::NotFound.to_syscall_ret(),
    }
}

/// Asked before every `SYS_SPAWN_EX` with the path as typed and the caller's
/// TID: `Some(args)` when the spawn starts the console program for the
/// component manager, and what its arguments are (see [`sys_spawn_ex`]).
/// Installed by the kernel at boot (`console_mode::console_start`).
static CONSOLE_START_HOOK: azos_sync::SpinLock<Option<fn(&[u8], u32) -> Option<&'static [u8]>>> =
    azos_sync::SpinLock::new(None);

/// Install the console-program hook. Called once at boot.
pub fn set_console_start_hook(f: fn(&[u8], u32) -> Option<&'static [u8]>) {
    *CONSOLE_START_HOOK.lock() = Some(f);
}


/// `SYS_SPAWN_EX`: see `azos_abi::syscall_nr::SYS_SPAWN_EX`.
///
/// **The console program.** When the kernel's hook says the caller (the
/// component manager) is starting the console program, the child gets what a
/// terminal's program needs, whatever the request says: a Linux row (`abi =
/// "linux"`) gets the initial stack with the hook's
/// arguments, the console lent (`Role::Console`, with `SPAWN_F_CONSOLE_IN`
/// in the block: descriptors 0-2 on the console) and working directory
/// `/fat`, and console input claimed for it and lent to it (its reads go
/// through the line discipline, `^C` is SIGINT to it and its children; its
/// exit releases input, which is what tells the console mode it is gone); a
/// native row claims input itself (`LOG_CONSOLE_WAIT`), and with arguments
/// also gets the startup block carrying them and the console lent.
pub fn sys_spawn_ex(launch: u64, req_ptr: u64, path_ptr: u64) -> i64 {
    let me = azos_sched::current_task_tid();
    // The authority first: a word that is no launch grant is refused before
    // anything of the caller's is read.
    let grant = match crate::exec_grant::launch_grant(me, launch) {
        Ok(g) => g,
        Err(e) => return e,
    };
    if path_ptr == 0 {
        return err(Status::Fault);
    }
    let mut paths = NameAndPath::empty();
    if let Err(e) = paths.copy(path_ptr) {
        return e;
    }
    // The spelling the file system reads; the one typed is what the console program and the hooks are told.
    if let Err(e) = paths.join_absolute(IMAGE_PATH) {
        return e;
    }
    // The image is read under this path, and both spellings are told after it.
    paths.give_back(0);
    let (typed, image_path) = (paths.name(), paths.get(IMAGE_PATH));

    // On the heap, as the plan's lists: this frame is under the ELF load and every fault it takes.
    let mut moves = match crate::spawn_handoff::filled(Move::default()) {
        Ok(m) => m,
        Err(e) => return err(e),
    };
    let bytes;
    let (req, argv, pers) = if req_ptr == 0 {
        (SpawnReq { version: azos_abi::ushell::SPAWN_REQ_VERSION, ..SpawnReq::default() }, &[][..], &[][..])
    } else {
        bytes = match crate::spawn_handoff::copy_request(|dst| {
            azos_sched::UserSlice::<u8>::new(req_ptr, dst.len()).read_into(dst).map_err(azos_sched::UserError::status)
        }) {
            Ok(b) => b,
            Err(e) => return err(e),
        };
        match crate::spawn_handoff::decode_request(&bytes, &mut moves) {
            Ok(parts) => parts,
            Err(e) => return err(e),
        }
    };
    let domain_out = if req.flags & azos_abi::ushell::SPAWN_F_DOMAIN_CAP != 0 {
        let Some(at) = req_ptr.checked_add(azos_abi::ushell::SPAWN_REQ_DOMAIN_CAP_OFFSET as u64) else { return err(Status::Fault) };
        let out = azos_sched::UserPtr::<u64>::new(at);
        if let Err(e) = out.write(&0) { return e.to_syscall_ret(); }
        Some(out)
    } else {
        None
    };

    // The lend list, validated whole before anything moves: each distinct
    // handle once, a File descriptor, a Pipe end or a pipe's region (shared,
    // not moved), rights kept or lowered; or an endpoint call capability
    // (`crate::spawn_handoff`), whose row check waits for the child's row.
    let console_args = {
        let hook = *CONSOLE_START_HOOK.lock();
        hook.and_then(|f| f(typed, me))
    };
    let mut console_buf;
    let console_block = if let Some(args) = console_args {
        let size = args.len().max(typed.len()).saturating_add(1).min(azos_limits::SPAWN_ARGS_MAX - pers.len());
        let Some(buf) = azos_sched::spawn::SpawnBuffer::new(size) else { return err(Status::NoMemory) };
        console_buf = buf;
        let Some(pair) = azos_abi::ushell::console_argv(typed, args, &mut console_buf) else {
            return err(Status::Invalid);
        };
        if !crate::spawn_handoff::pointers_fit(pair.1) { return err(Status::Invalid); }
        Some((&console_buf[..pair.0], pair.1 as u32))
    } else { None };
    let mut roles = match crate::spawn_handoff::filled(RoleEntry::default()) {
        Ok(r) => r,
        Err(e) => return err(e),
    };
    let mut plan =match crate::spawn_handoff::plan(me, &moves[..req.nmoves as usize]) {
        Ok(p) => p,
        Err(e) => return err(e),
    };

    let flags = req.flags;
    // Console login: a session spawn spends the one-shot grant the `keys`
    // interface's `login` op armed for the caller, before anything is
    // loaded. A spawn that fails later has still spent it: a credential starts
    // at most one attempt at a session.
    let session = if flags & SPAWN_F_USER != 0 {
        match crate::exec_grant::take_session(me) {
            Ok(grant) => Some(grant),
            Err(_) => {
                azos_records::kwarn!("[SPAWN] REFUSED: tid={} asked for a user session and holds no login grant", me);
                return err(Status::Denied);
            }
        }
    } else {
        None
    };
    let refusal = core::cell::Cell::new(0i64);
    let domain_cap = core::cell::Cell::new(azos_abi::cap::CAP_NULL);
    let lend = flags & azos_abi::ushell::SPAWN_F_DOMAIN_LEND != 0;
    let rc = crate::spawn::spawn_path_ex(
        image_path,
        azos_sched::row_gate::Seat::Own,
        &mut |image: &str, digest: &[u8; 32]| {
            // The launch grant the caller named is checked against the
            // image the BYTES are, not the path typed.
            // The refusal is the `exec-grant` record (under the console
            // lockdown this is how a privileged tool is refused).
            let asked = crate::exec_grant::Asked { image, digest, argv, argc: req.argc, flags };
            let refused = match crate::exec_grant::admit_spawn(me, grant, session, &asked) {
                Ok(_) => return true,
                Err(r) => r,
            };
            azos_records::kwarn!(
                "[SPAWN] REFUSED: tid={} for {}: {}{}", me, image, refused.why(),
                if refused.receipt != 0 { " (exec-grant record)" } else { "" },
            );
            refusal.set(err(Status::Denied));
            false
        },
        &mut |child| {
            let ctid = child.tid();
            if req.page_limit != 0 {
                if let Err(e) = crate::domain_cap::limit_spawned(me, ctid, req.page_limit) {
                    azos_records::kwarn!("[SPAWN] REFUSED: tid={} may not hold tid={} to {} pages", me, ctid, req.page_limit);
                    refusal.set(err(e));
                    return false;
                }
            }
            // The session's Domain is the user's before it runs one
            // instruction; every Domain beneath it inherits the root.
            if let Some(login) = session {
                let dom = azos_sched::domain_of_tid(ctid);
                if !azos_sched::domain::begin_login(dom, login.root, login.origin) {
                    refusal.set(err(Status::Denied));
                    return false;
                }
                crate::exec_grant::begin_session(azos_topology::get(), ctid, login.origin);
            }
            let child_row = crate::seed_row::row_of(ctid);
            let handed = match crate::domain_cap::handed(lend, crate::seed_row::row_of(me), child_row, || crate::exec_grant::launch_lends(me, launch)) {
                Ok(rights) => rights,
                Err(e) => {
                    azos_records::kwarn!("[SPAWN] REFUSED: tid={} may not lend the Domain of tid={}, a child of another row", me, ctid);
                    refusal.set(err(e));
                    return false;
                }
            };
            // An endpoint goes only into a row that receives it: asked of
            // every entry before anything moves.
            if let Err(e) = plan.decide_rows(child_row) {
                azos_records::kwarn!("[SPAWN] REFUSED: tid={} hands tid={} an endpoint its row does not receive", me, ctid);
                refusal.set(err(e));
                return false;
            }
            // The console program (see above): a Linux or hosted child, or a
            // native one with arguments.
            let console = console_block
                .as_ref()
                .filter(|_| child.is_linux() || child.is_hosted() || console_args.is_some_and(|a| !a.is_empty()));
            let (argv, argc) = match console {
                Some(&args) => args,
                None => (argv, req.argc),
            };
            #[cfg(feature = "personality-linux")]
            if child.is_linux() && !crate::linux::valid_spawn_input(argv, argc, pers, &moves[..req.nmoves as usize]) {
                refusal.set(err(Status::Invalid));
                return false;
            }
            if let Err(e) = plan.place_files() {
                refusal.set(err(e));
                return false;
            }
            // Moves, the endpoints last. A failure undoes what already moved.
            let (order, norder) = plan.order();
            for &i in &order[..norder] {
                let mv = plan.moving[i];
                let mut why = Status::TableFull;
                let ok = match mv.transfer(me, ctid) {
                    Ok(h) => {
                        plan.moving[i].moved = h;
                        match mv.kind {
                            // The child holds a reference to the region from
                            // now on: the caller may release its own the
                            // moment this returns, before the child has run
                            // to map it, and the region must outlive that.
                            // And, if the region is a pipe, the ends its roles
                            // name, counted here, in the same step: nothing
                            // the child does or suffers can leave them
                            // uncounted or counted twice.
                            ty::SHM => crate::spawn_handoff::region_to_child(ctid, mv.resource, mv.ends).map_err(|e| why = e).is_ok(),
                            _ => true,
                        }
                    }
                    Err(_) => false,
                };
                if !ok {
                    plan.undo(me, ctid);
                    refusal.set(err(why));
                    return false;
                }
            }
            plan.startup_roles(&mut roles);
            // The console program is lent the console whatever the request
            // said; a list that left no slot for it is refused, not started
            // with its output going nowhere.
            if console.is_some() && !role_set(&mut roles, RoleEntry::new(Role::Console, 0)) {
                plan.undo(me, ctid);
                refusal.set(err(Status::Invalid));
                return false;
            }
            let nroles = roles.iter().take_while(|r| r.role != ROLE_NONE).count();
            let roles = &roles[..nroles];
            // The block's flags: those of the request a child reads, and console input for the
            // console program, which the kernel lends it below (a Linux
            // child reads the console as `In` when input is lent and no
            // handle took the role: `azos_linux_abi::startup`).
            let block_flags = flags & azos_abi::ushell::STARTUP_F_KNOWN | if console.is_some() { SPAWN_F_CONSOLE_IN } else { 0 };
            // Three kinds of child. One hosted by the ring-3 runtime gets the
            // startup block a native child gets (its roles and working
            // directory, the runtime keeps them) below the initial stack a
            // Linux binary reads. One under the in-kernel personality has its
            // descriptors and working directory put in the personality's
            // table. A native one gets the startup block alone.
            let st = crate::personality::Startup {
                argv, argc, pers, console: console.is_some(), flags: block_flags, roles,
            };
            let wrote = crate::personality::exec_layout(child.personality(), child, Some(&st), &[])
                .unwrap_or_else(|| write_startup(child, argv, argc, pers, block_flags, roles));
            if !wrote {
                plan.undo(me, ctid);
                refusal.set(err(Status::NoMemory));
                return false;
            }
            if flags & SPAWN_F_DIE_WITH_PARENT != 0 {
                azos_sched::scheduler::set_die_with_parent(ctid);
            }
            // A child of the component manager is marked as such on itself:
            // its exit decides from the mark whether its named endpoints are
            // held for the manager's restart.
            if spawned_by_manager(me) {
                azos_sched::scheduler::set_managed(ctid, me);
            }
            // The child's Domain handle, last: nothing above can refuse after
            // it is minted, so a spawn refused late mints nothing.
            if flags & azos_abi::ushell::SPAWN_F_DOMAIN_CAP != 0 {
                match crate::domain_cap::mint(me, ctid, handed) {
                    Some(h) => domain_cap.set(h),
                    None => {
                        plan.undo(me, ctid);
                        refusal.set(err(Status::TableFull));
                        return false;
                    }
                }
            }
            if let Some(out) = domain_out {
                if let Err(e) = out.write(&crate::caps::seal_handle(me, domain_cap.get())) {
                    plan.undo(me, ctid);
                    refusal.set(e.to_syscall_ret());
                    return false;
                }
            }
            // The console program, Linux: it reads the console, so console
            // input is claimed for it and lent to it before it runs.
            if console.is_some() && child.is_linux() {
                let _ = azos_console::uart::CONSOLE_RX.claim(ctid);
                let _ = azos_console::uart::CONSOLE_RX.lend(ctid, ctid);
            }
            // The foreground Linux job reads the console the caller
            // owns, for its life (a native child has no console read).
            #[cfg(feature = "personality-linux")]
            if flags & SPAWN_F_CONSOLE_IN != 0 && child.is_linux() {
                if let Some(owner) = console_lender(me) {
                    let _ = azos_console::uart::CONSOLE_RX.lend(owner, ctid);
                }
            }
            true
        },
    );
    let close_domain = || {
        let h = domain_cap.get();
        if !h.is_null() {
            if let Some(out) = domain_out { let _ = out.write(&0); }
            let _ = crate::domain_cap::close(h);
        }
    };
    // The words the spawner has for what moved and came back are stale.
    let told = plan.tell_back(me, &moves[..req.nmoves as usize], |i, word| {
        crate::spawn_handoff::moves_at(&req).is_some_and(|at| {
            let at = at + i * core::mem::size_of::<Move>() + core::mem::offset_of!(Move, handle);
            azos_sched::UserPtr::<u64>::new(req_ptr + at as u64).write(&word).is_ok()
        })
    });
    let failed = |e: i64| if told { e } else { err(Status::Fault) };
    match rc {
        crate::spawn::SpawnEx::Started(tid) => {
            if let Some(f) = SPAWN_EX_HOOK.get() {
                f(typed, tid as u32);
            }
            tid as i64
        }
        crate::spawn::SpawnEx::Refused => {
            close_domain();
            crate::handlers::record_exec_refused(SPAWN_REFUSED_ACTION_NO_LAUNCH, 0);
            failed(refusal.get())
        }
        crate::spawn::SpawnEx::Aborted => {
            close_domain();
            failed(refusal.get())
        }
        crate::spawn::SpawnEx::Failed(e) => {
            close_domain();
            failed(e)
        }
    }
}

pub(crate) fn write_startup(
    child: &mut azos_sched::spawn::SpawnPrepared, argv: &[u8], argc: u32, pers: &[u8],
    flags: u32, roles: &[RoleEntry],
) -> bool {
    let Some(size) = startup_size(roles.len(), argv.len(), pers.len()) else { return false };
    let startup = crate::spawn_handoff::ChildStartup { argv, argc, pers, flags, roles, vdso: child.vdso_base() as u64 };
    let tid = child.tid();
    child.write_startup(size, &mut |base, out| startup.write(tid, base, out))
}

/// Who may lend console input on `me`'s behalf: the input owner itself, or a
/// CLIENT of the owner, a task that holds an unbadged call capability
/// (`WRITE`) on an endpoint the owner serves (a badged one is a job's, lent by
/// the owner: `spawn_handoff::holds_client_right`). The Terminal object's shape: the terminal
/// server owns input, and the shell, its one client through `endpoint.term`,
/// starts the foreground Linux job that the server's input is lent to. The
/// authority is the capability (the `endpoint.term` call right the name
/// server lent it, from the shell's signed `imports`), not a
/// task id; the lend itself is still the owner's, one at a time
/// ([`azos_console::console_rx::RxOwner::lend`]), and it ends with the job.
/// Returns the OWNER's id (what `lend` checks), `None` if `me` is neither.
#[cfg(feature = "personality-linux")]
fn console_lender(me: u32) -> Option<u32> {
    let owner = azos_console::uart::CONSOLE_RX.owner();
    if owner == azos_console::console_rx::RX_OWNER_NONE || owner == azos_console::console_rx::RX_OWNER_KERNEL {
        return None;
    }
    if owner == me {
        return Some(owner);
    }
    // The owner's own client only: a job holding the badged copy the owner
    // lent it is not one.
    crate::spawn_handoff::holds_client_right(me, owner).then_some(owner)
}

/// Is `tid` the component manager (the task of its topology row)?
fn spawned_by_manager(tid: u32) -> bool {
    azos_sched::task_row(tid).is_some_and(|r| {
        let l = r.name.iter().position(|&b| b == 0).unwrap_or(r.name.len());
        &r.name[..l] == azos_topology::builder::TASK_COMPMGR_IMAGE
    })
}
