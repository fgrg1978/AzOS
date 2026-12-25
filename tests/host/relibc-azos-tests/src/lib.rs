// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `pure.rs` of the relibc `azos` platform, pulled in with `#[path]` so it is the code that ships in `libc.a`. Kernel calls (`fs.rs`, `proc.rs`, `mem.rs`) need a boot and are out of reach here.
//! Each property is checked by a function that takes the implementation, and a
//! canary: a deliberately wrong implementation of the same function that the check must reject.

extern crate alloc;

#[allow(dead_code, reason = "The libc conversion helpers are exercised only under cfg(test)")]
#[path = "../../../../userspace/lib/relibc-azos/overlay/src/platform/azos/pure.rs"]
mod pure;

#[cfg(test)]
mod tests {
    use super::pure::*;
    use alloc::vec::Vec;
    use azos_abi::error::Status;

    type Norm = fn(&[u8], &[u8], usize) -> Result<Vec<u8>, PathError>;

    /// What `normalize` must answer, from a plain stack of components.
    fn reference(base: &str, path: &str) -> String {
        let mut stack: Vec<&str> = Vec::new();
        let start = if path.starts_with('/') { "" } else { base };
        for part in start.split('/').chain(path.split('/')) {
            match part {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                p => stack.push(p),
            }
        }
        if stack.is_empty() { "/".into() } else { alloc::format!("/{}", stack.join("/")) }
    }

    const CASES: &[(&str, &str)] = &[
        ("/", "a"),
        ("/x/y", "a/b"),
        ("/x/y", "../a"),
        ("/x/y", "../../../a"),
        ("/x", "a/../.."),
        ("/x", "/abs/./path//with///slashes/"),
        ("/x", "/a/../../.."),
        ("/x", "."),
        ("/x", ".."),
        ("/x/y", "./."),
        ("/", "/"),
        ("/x", "a/b/../../../../../c"),
        ("/dir with space", "f g"),
    ];

    fn check_normalize(f: Norm) -> Result<(), alloc::string::String> {
        for (base, path) in CASES {
            let got = f(base.as_bytes(), path.as_bytes(), 256).map_err(|e| alloc::format!("{base} + {path}: {e:?}"))?;
            let want = reference(base, path);
            let mut want_b = want.clone().into_bytes();
            want_b.push(0);
            if got != want_b {
                return Err(alloc::format!("{base} + {path}: got {:?}, want {want}", core::str::from_utf8(&got)));
            }
        }
        Ok(())
    }

    #[test]
    fn normalize_matches_a_component_stack() {
        check_normalize(normalize).unwrap();
    }

    #[test]
    fn normalize_canary_a_dotdot_that_climbs_is_caught() {
        fn never_pops(base: &[u8], path: &[u8], max: usize) -> Result<Vec<u8>, PathError> {
            let mut out = Vec::new();
            for chunk in [if path.first() == Some(&b'/') { &b""[..] } else { base }, path] {
                for c in chunk.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".") {
                    out.push(b'/');
                    out.extend_from_slice(c);
                }
            }
            if out.is_empty() {
                out.push(b'/');
            }
            out.push(0);
            let _ = max;
            Ok(out)
        }
        assert!(check_normalize(never_pops).is_err());
    }

    #[test]
    fn dotdot_never_leaves_the_root() {
        for p in ["..", "../..", "/..", "/a/../..", "a/../../../.."] {
            assert_eq!(normalize(b"/x", p.as_bytes(), 256).unwrap(), b"/\0", "{p}");
        }
    }

    #[test]
    fn normalize_refuses_the_empty_path_and_the_long_one() {
        assert_eq!(normalize(b"/", b"", 256), Err(PathError::Empty));
        // `max` counts the NUL: a path of max-1 bytes fits, max bytes does not.
        let fits = alloc::format!("/{}", "a".repeat(254));
        let long = alloc::format!("/{}", "a".repeat(255));
        assert_eq!(fits.len(), 255);
        assert!(normalize(b"/", fits.as_bytes(), 256).is_ok());
        assert_eq!(normalize(b"/", long.as_bytes(), 256), Err(PathError::TooLong));
        // The base counts too.
        assert_eq!(normalize(long[..250].as_bytes(), b"bbbbbbbb", 256), Err(PathError::TooLong));
    }

    // POSIX's own definitions, over a wait status.
    fn wifexited(s: i32) -> bool {
        s & 0x7f == 0
    }
    fn wexitstatus(s: i32) -> i32 {
        (s >> 8) & 0xff
    }
    fn wifsignaled(s: i32) -> bool {
        ((s & 0x7f) + 1) as i8 >> 1 > 0
    }
    fn wtermsig(s: i32) -> i32 {
        s & 0x7f
    }

    #[test]
    fn wait_status_reports_exits_and_kernel_kills_as_posix_does() {
        use azos_abi::exit_note::{BreachKind, ExitNote, FaultKind, LimitKind};
        use azos_abi::ushell::StopReason;
        for code in [0, 1, 3, 42, 127, 130, 255] {
            let s = wait_status(code);
            assert!(wifexited(s) && !wifsignaled(s), "exit {code}");
            assert_eq!(wexitstatus(s), code);
        }
        let kills = [
            (ExitNote::Faulted(FaultKind::Access), 11),
            (ExitNote::Faulted(FaultKind::Instruction), 4),
            (ExitNote::Faulted(FaultKind::Alignment), 7),
            (ExitNote::Faulted(FaultKind::Debug), 5),
            (ExitNote::Faulted(FaultKind::Arithmetic), 8),
            (ExitNote::Faulted(FaultKind::ShadowStack), 11),
            (ExitNote::Faulted(FaultKind::TagCheck), 11),
            (ExitNote::Faulted(FaultKind::PointerAuth), 4),
            (ExitNote::Faulted(FaultKind::HardwareError), 7),
            (ExitNote::Faulted(FaultKind::LandingPad), if cfg!(target_arch = "aarch64") { 4 } else { 11 }),
            (ExitNote::Limit(LimitKind::Pages), 9),
            (ExitNote::Breach { kind: BreachKind::Syscall, what: 64 }, 31),
            (ExitNote::Stopped { forced: true, reason: StopReason::SUPERVISOR }, 9),
            (ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR }, 15),
            (ExitNote::Stopped { forced: false, reason: StopReason::OPERATOR.with_tag(2) }, 2),
        ];
        for (note, sig) in kills {
            let s = wait_status(note.code());
            assert!(wifsignaled(s) && !wifexited(s), "{note:?}");
            assert_eq!(wtermsig(s), sig, "{note:?}");
        }
        // A native exit code is 16 bits; the status keeps its low 8.
        assert_eq!(wexitstatus(wait_status(ExitNote::exited(0x1_0107).code())), 7);
    }

    /// A note of a later ABI is a death, never a success. Mutation: answer `None` for it, and a crash reads as exit 0.
    #[test]
    fn unnamed_note_is_no_exit() {
        use azos_abi::exit_note::ExitNote;
        for (word, sig) in [(2u32 << 28 | 7 << 16, 11), (2 << 28 | 68 << 16, 11), (2 << 28 | 129 << 16, 7), (4 << 28 | 9 << 16, 9), (7 << 28, 9), (15 << 28 | 1, 9)] {
            let c = word as i32;
            assert!(matches!(ExitNote::from_code(c), ExitNote::Other(_)), "{word:#x} has a name now: take another");
            let s = wait_status(c);
            assert!(wifsignaled(s) && !wifexited(s) && wtermsig(s) == sig, "{word:#x}");
        }
    }

    type Step = fn(Result<u32, Status>, bool) -> WaitStep;

    /// `waitpid` over the domain wait: a pid is a reap, `TimedOut` is "not yet" (0 under `WNOHANG`, ask again otherwise), and any other status is a failure whose errno is the status table's, never a pid.
    fn check_wait_step(step: Step) -> Result<(), &'static str> {
        let (not_child, interrupted, running) = (Err(Status::NotChild), Err(Status::Interrupted), Err(Status::TimedOut));
        if step(Ok(42), false) != WaitStep::Reaped(42) || step(Ok(42), true) != WaitStep::Reaped(42) {
            return Err("a task is a reap");
        }
        if step(running, true) != WaitStep::NotYet || step(running, false) != WaitStep::Again {
            return Err("TimedOut is not yet");
        }
        if step(Err(Status::Refused), false) != WaitStep::Fail(Status::Refused) {
            return Err("a refusal is not a child still running");
        }
        let errno = |s| match s {
            WaitStep::Fail(s) => Some(errno_of(s)),
            _ => None,
        };
        if errno(step(not_child, false)) != Some(10) || errno(step(not_child, true)) != Some(10) {
            return Err("no child is ECHILD, with WNOHANG too");
        }
        if errno(step(interrupted, false)) != Some(4) {
            return Err("a stop request is EINTR");
        }
        Ok(())
    }

    #[test]
    fn waitpid_reads_the_domain_wait() {
        assert_eq!(check_wait_step(wait_step), Ok(()));
        // Canary: every refusal read as "not yet" polls forever on a
        // pid that is nobody's child.
        fn polls_on_everything(reaped: Result<u32, Status>, nohang: bool) -> WaitStep {
            match reaped {
                Ok(task) => WaitStep::Reaped(task),
                Err(_) if nohang => WaitStep::NotYet,
                Err(_) => WaitStep::Again,
            }
        }
        assert!(check_wait_step(polls_on_everything).is_err());
    }

    /// The pid a child gives itself is the one its parent got from the spawn and gets from a wait for any child: positive,
    /// and another for each slot. A child nobody here spawned keeps its task id.
    #[test]
    fn pid_labels_both_sides() {
        use super::pure::{pid_of, reaped_pid, Child};
        let label = 3u64 << 32 | 0x9000_0041;
        assert_eq!(pid_of(label), 0x1000_0041);
        assert_ne!(pid_of(label + 1), pid_of(label));
        assert_eq!(pid_of(0x8000_0000), i32::MAX);
        let kids = [Child { pid: 7, task: 40, handle: 1 }, Child { pid: pid_of(label), task: 41, handle: 2 }];
        assert_eq!((reaped_pid(&kids, 41), reaped_pid(&kids, 40), reaped_pid(&kids, 99)), (pid_of(label), 7, 99));
    }

    #[test]
    fn dirent_records_round_trip_and_pack() {
        let names: [&[u8]; 4] = [b"A", b"HELLO.TXT", b"a-name-of-twenty-chars", b"x"];
        let mut buf = alloc::vec![0xAAu8; 512];
        let mut at = 0;
        for (i, n) in names.iter().enumerate() {
            let rl = dirent_reclen(n.len());
            assert_eq!(rl % 8, 0);
            assert!(rl >= D_NAME + n.len() + 1);
            write_dirent(&mut buf[at..at + rl], i as u64, i == 1, n);
            at += rl;
        }
        let mut at = 0;
        for (i, n) in names.iter().enumerate() {
            let (rl, off) = read_dirent(&buf[at..]).unwrap();
            assert_eq!(rl as usize, dirent_reclen(n.len()));
            assert_eq!(off, i as u64 + 1, "d_off is the index of the next entry");
            let rec = &buf[at..at + rl as usize];
            assert_eq!(rec[D_TYPE], if i == 1 { DT_DIR } else { DT_REG });
            assert_eq!(&rec[D_NAME..D_NAME + n.len()], *n);
            assert!(rec[D_NAME + n.len()..].iter().all(|&b| b == 0), "name is NUL-padded");
            at += rl as usize;
        }
        assert_eq!(read_dirent(&buf[..D_RECLEN + 1]), None, "a short buffer is not a record");
    }

    type Pack = fn(&[DirEntry], u64, &mut [u8]) -> Result<usize, BufferTooSmall>;

    fn snapshot() -> Vec<DirEntry> {
        [(&b"A"[..], false), (b"SUB", true), (b"HELLO.TXT", false)]
            .iter()
            .map(|&(n, d)| DirEntry { name: n.into(), is_dir: d })
            .collect()
    }

    /// Resume at `first`, stop at the end or at the last whole record that fits, and refuse a buffer that holds not even one.
    fn check_pack(f: Pack) -> Result<(), alloc::string::String> {
        let e = snapshot();
        let mut buf = alloc::vec![0u8; 512];
        let all = f(&e, 0, &mut buf).map_err(|_| "full buffer refused")?;
        let (rl0, off0) = read_dirent(&buf).ok_or("no first record")?;
        if off0 != 1 || rl0 as usize != dirent_reclen(1) {
            return Err(alloc::format!("first record: reclen {rl0}, d_off {off0}"));
        }
        let want = dirent_reclen(1) + dirent_reclen(3) + dirent_reclen(9);
        if all != want {
            return Err(alloc::format!("all entries: {all} bytes, want {want}"));
        }
        let rest = f(&e, 1, &mut buf).map_err(|_| "resume refused")?;
        let (_, off) = read_dirent(&buf).ok_or("no record after resume")?;
        if rest != want - dirent_reclen(1) || off != 2 || buf[D_NAME..D_NAME + 3] != *b"SUB" {
            return Err(alloc::format!("resume at 1: {rest} bytes, d_off {off}"));
        }
        if f(&e, 3, &mut buf) != Ok(0) || f(&e, u64::MAX, &mut buf) != Ok(0) {
            return Err("past the end is not 0".into());
        }
        let two = dirent_reclen(1) + dirent_reclen(3);
        if f(&e, 0, &mut buf[..two + 4]) != Ok(two) {
            return Err("a partial buffer must end on a whole record".into());
        }
        if f(&e, 0, &mut buf[..dirent_reclen(1) - 1]) != Err(BufferTooSmall) {
            return Err("a buffer under one record must be refused".into());
        }
        Ok(())
    }

    #[test]
    fn pack_dirents_serves_the_snapshot_by_index() {
        check_pack(pack_dirents).unwrap();
    }

    #[test]
    fn pack_dirents_canary_ignoring_the_resume_index_is_caught() {
        fn from_zero(e: &[DirEntry], _first: u64, buf: &mut [u8]) -> Result<usize, BufferTooSmall> {
            pack_dirents(e, 0, buf)
        }
        assert!(check_pack(from_zero).is_err(), "a pack that always restarts must fail the check");
    }

    #[test]
    fn cstr_blob_counts_and_bounds() {
        let (b, n) = cstr_blob([&b"ls"[..], b"-l", b""].into_iter(), 16, 1024).unwrap();
        assert_eq!((b.as_slice(), n), (&b"ls\0-l\0\0"[..], 3));
        assert_eq!(cstr_blob(core::iter::empty(), 16, 1024).unwrap(), (Vec::new(), 0));
        let many = alloc::vec![&b"a"[..]; 17];
        assert_eq!(cstr_blob(many.iter().copied(), 16, 1024), Err(TooBig));
        assert!(cstr_blob(many[..16].iter().copied(), 16, 1024).is_ok());
        // 1024 bytes with their NULs fit, 1025 do not.
        let s = alloc::vec![b'x'; 511];
        assert!(cstr_blob([&s[..], &s[..]].into_iter(), 16, 1024).is_ok());
        let t = alloc::vec![b'x'; 512];
        assert_eq!(cstr_blob([&t[..], &s[..]].into_iter(), 16, 1024), Err(TooBig));
        assert_eq!(cstr_blob([&b"a\0b"[..]].into_iter(), 16, 1024), Err(TooBig));
    }

    #[test]
    fn futex_timeout_is_relative_and_never_zero() {
        assert_eq!(futex_timeout(1_500, 1_000), Some(500));
        // A deadline that has passed, or is now: a timeout, because 0 means "no limit".
        assert_eq!(futex_timeout(1_000, 1_000), None);
        assert_eq!(futex_timeout(999, 1_000), None);
        assert_eq!(futex_timeout(0, u64::MAX), None);
        assert_eq!(futex_timeout(u64::MAX, 0), Some(u64::MAX));
    }

    /// Both compatibility boundaries translate every native status identically.
    #[test]
    fn errno_views_agree() {
        use azos_linux_abi::{errno, errno_from_native};
        for s in Status::ALL {
            assert_eq!(i64::from(errno_of(s)), -errno_from_native(s.to_syscall_ret(), errno::EPERM), "{s:?}");
        }
        assert_eq!(errno_of(Status::Refused), 1);
    }

    /// Every native status takes the errno of the personality's table, which relibc no longer copies.
    #[test]
    fn errno_is_the_status_table() {
        for (s, errno) in azos_linux_abi::STATUS_ERRNO {
            assert_eq!(i64::from(errno_of(s)), errno, "{s:?}");
        }
        assert_eq!(azos_linux_abi::STATUS_ERRNO.len(), Status::ALL.len());
    }

    /// A call's error whose number names no status is `EIO`, not the errno of that same number.
    /// **Canary.** Answer `Refused` for it in `From` (`azos_abi::call_error`): `EPERM`.
    #[test]
    fn unknown_status_is_eio() {
        use azos_abi::call_error::{FsError, IoError};
        use azos_linux_abi::{errno, errno_from_native};
        for w in (Status::LAST as isize + 1..=Status::RESERVED_MAX as isize).chain([65_535, isize::MAX]).map(|w| -w).chain([isize::MIN]) {
            assert_eq!(errno_of(IoError::from_word(w).into()), 5, "{w}");
            assert_eq!(i64::from(errno_of(FsError::from_word(w).into())), -errno_from_native(w as i64, errno::EPERM), "{w}");
        }
    }

    /// A read at the end of a stream is a clean end (0), as the personality's.
    #[test]
    fn a_read_at_the_end_of_a_stream_is_a_clean_end() {
        assert_eq!(read_count(Err(Status::Eof)), Ok(0));
        assert_eq!(read_count(Ok(5)), Ok(5));
        assert_eq!(read_count(Err(Status::Io)), Err(5));
        assert_eq!(azos_linux_abi::read_from_native(Status::Eof.to_syscall_ret(), 5), 0);
    }
}

/// The lend list a C child's descriptors ask for: where the C runtime's
/// numbers become roles (and back, in `fdtab::init_stdio`).
#[cfg(test)]
mod child_roles {
    use crate::pure::{child_fd, ChildFd, CHILD_FDS};
    use azos_abi::ushell::Role;

    #[test]
    fn child_moves_count_the_directory_and_console() {
        use azos_abi::{error::Status, ushell::Move};
        let mut moves = crate::pure::ChildMoves::new();
        moves.push(Move::handle(Role::Dir, 1)).unwrap();
        for fd in 1..azos_limits::SPAWN_MOVES_MAX {
            moves.push(Move::handle(azos_linux_abi::startup::role_of(fd).unwrap(), 1)).unwrap();
        }
        assert_eq!(moves.push(Move::console()), Err(Status::TableFull));
        assert_eq!(moves.as_slice().len(), azos_limits::SPAWN_MOVES_MAX);
    }

    /// **Canary.** Mapping descriptor 0 with the console to `Console` instead of `ConsoleIn` hands a reading child only the write streams, and the first assertion goes red.
    #[test]
    fn descriptors_map_to_startup_roles() {
        assert_eq!(child_fd(0, true), Some(ChildFd::ConsoleIn));
        assert_eq!(child_fd(1, true), Some(ChildFd::Console));
        assert_eq!(child_fd(2, true), Some(ChildFd::Console));
        assert_eq!(child_fd(5, true), Some(ChildFd::Console));
        assert_eq!(child_fd(0, false), Some(ChildFd::Role(Role::In)));
        assert_eq!(child_fd(1, false), Some(ChildFd::Role(Role::Out)));
        assert_eq!(child_fd(2, false), Some(ChildFd::Role(Role::Log)));
        assert_eq!(child_fd(3, false), Some(ChildFd::Role(Role::Grant(0))));
        assert_eq!(child_fd(CHILD_FDS - 1, false), Some(ChildFd::Role(Role::Grant(azos_abi::ushell::ROLE_GRANTS - 1))));
        assert_eq!(child_fd(CHILD_FDS, false), None, "past the last grant nothing is handed over");
        for fd in 0..CHILD_FDS {
            let Some(ChildFd::Role(r)) = child_fd(fd, false) else { panic!("fd {fd}") };
            assert_eq!(azos_linux_abi::startup::fd_of(r), Some(fd), "the runtime numbers it back");
        }
    }
}

#[cfg(test)]
use azos_crng::user as rand;
#[cfg(test)]
#[path = "../../../../userspace/lib/relibc-azos/overlay/src/platform/azos/random.rs"]
mod random;

#[cfg(test)]
mod getrandom_tests {
    use super::{rand::Error, random::getrandom};
    use azos_linux_abi::{
        errno::{EAGAIN, EINVAL, EPERM},
        random::{GRND_INSECURE, GRND_NONBLOCK, GRND_RANDOM},
    };

    #[test]
    fn weak_seed_respects_policy() {
        for fail_closed in [false, true] {
            for flags in [0, GRND_RANDOM, GRND_INSECURE] {
                for nonblock in [0, GRND_NONBLOCK] {
                    let mut buf = [0; 31];
                    let result = getrandom(
                        &mut buf,
                        flags | nonblock,
                        fail_closed,
                        |_| Err(Error::NotSeeded),
                        |out| {
                            out.fill(0x5a);
                            Ok(false)
                        },
                    );
                    if flags == GRND_INSECURE && !fail_closed {
                        assert_eq!(result, Ok(buf.len()));
                        assert_eq!(buf, [0x5a; 31]);
                    } else {
                        assert_eq!(result, Err(EAGAIN as i32));
                        assert_eq!(buf, [0; 31]);
                    }
                }
            }
        }
    }

    #[test]
    fn fill_returns_exact_count() {
        let mut buf = [0xa5; 302];
        let result = getrandom(
            &mut buf[1..301],
            GRND_RANDOM,
            false,
            |out| {
                out.fill(0x42);
                Ok(())
            },
            |_| unreachable!(),
        );
        assert_eq!(result, Ok(300));
        assert_eq!(&buf[1..301], &[0x42; 300]);
        assert_eq!((buf[0], buf[301]), (0xa5, 0xa5));
    }

    #[test]
    fn probe_propagates_draw_errors() {
        for len in [0, 8] {
            let mut buf = [0; 8];
            let out = &mut buf[..len];
            for (error, errno) in [(Error::Busy, EAGAIN), (Error::NotSeeded, EAGAIN), (Error::NoKey, EPERM)] {
                for flags in [0, GRND_INSECURE] {
                    assert_eq!(
                        getrandom(out, flags, false, |_| Err(error), |_| Err(error)),
                        Err(errno as i32)
                    );
                }
            }
            assert_eq!(getrandom(out, 0, true, |_| Ok(()), |_| unreachable!()), Ok(len));
        }
    }

    #[test]
    fn invalid_flags_skip_draw() {
        for flags in [
            8,
            1 << 31,
            GRND_RANDOM | GRND_INSECURE,
            GRND_RANDOM | GRND_INSECURE | GRND_NONBLOCK,
        ] {
            for len in [0, 1] {
                assert_eq!(
                    getrandom(&mut [0; 1][..len], flags, false, |_| unreachable!(), |_| unreachable!()),
                    Err(EINVAL as i32),
                );
            }
        }
    }
}

#[cfg(test)]
mod access_tests {
    use super::pure::{access_granted, access_rights};
    use azos_abi::cap::CapPerms;
    use azos_linux_abi::errno::{EACCES, EINVAL};

    type Access = fn(i32, CapPerms) -> Result<(), i32>;

    fn shipped(mode: i32, rights: CapPerms) -> Result<(), i32> {
        access_granted(access_rights(mode)?, rights)
    }

    /// Every mode of `access` against every pair of rights a node reports.
    fn check(access: Access) -> bool {
        let (none, r, w, rw) = (CapPerms::NONE, CapPerms::READ, CapPerms::WRITE, CapPerms::RW);
        // The rights that satisfy modes 0..=7 (R_OK 4, W_OK 2, X_OK 1).
        let enough: [&[CapPerms]; 8] = [
            &[none, r, w, rw], &[r, rw], &[w, rw], &[rw], &[r, rw], &[r, rw], &[rw], &[rw],
        ];
        let modes = (0..8).all(|mode| {
            [none, r, w, rw].iter().all(|&rights| {
                let want = if enough[mode as usize].contains(&rights) { Ok(()) } else { Err(EACCES as i32) };
                access(mode, rights) == want
            })
        });
        let unknown = [8, 1 << 30, -1].iter().all(|&mode| access(mode, rw) == Err(EINVAL as i32));
        modes && unknown
    }

    #[test]
    fn access_asks_the_nodes_rights() {
        assert!(check(shipped));
    }

    /// Existence alone, writing forgotten, and unknown bits let through.
    #[test]
    fn wrong_access_answers_are_caught() {
        let wrong: [Access; 3] = [
            |_, _| Ok(()),
            |mode, rights| shipped(mode & !2, rights),
            |mode, rights| shipped(mode & 7, rights),
        ];
        for (i, access) in wrong.into_iter().enumerate() {
            assert!(!check(access), "wrong implementation {i} passed");
        }
    }
}
