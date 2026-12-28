// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `azos_linux_abi`: what the personality writes into a Linux task, read back as static musl reads it.

#[cfg(test)]
mod tests {
    use azos_linux_abi::*;

    /// Canary: answering `1` (CPU 0) always turns the pinned and four-CPU asserts red.
    #[test]
    fn affinity_mask_is_the_pin_or_the_online_prefix() {
        assert_eq!(cpu_set::<1>(-1, 4), [0b1111]);
        assert_eq!(cpu_set::<1>(2, 4), [0b100]);
        assert_eq!(cpu_set::<1>(-1, 1), [1]);
        assert_eq!(cpu_set::<2>(-1, 70), [u64::MAX, 0b11_1111]);
        assert_eq!(cpu_set::<2>(65, 70), [0, 0b10]);
        assert_eq!(cpu_set::<1>(64, 70), [0], "a bit past the mask is dropped");
    }

    fn u64_at(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    /// Reads the stack back as musl's `_start_c` does: argc, argv, envp, then auxv pairs to AT_NULL.
    #[test]
    fn initial_stack_reads_back_as_musl_reads_it() {
        let base = 0x7fff_0000u64;
        let mut buf = [0u8; 1024];
        let aux = ImageAux { phdr: 0x10040, phent: 56, phnum: 4, entry: 0x10100, pagesz: 4096, sysinfo_ehdr: 0 };
        const EXPECTED: [u8; 16] = *b"ELF\0random\xFFbytes";
        let random = random::at_random(true, Some(|out| {
            out.copy_from_slice(&EXPECTED);
            true
        })).expect("seeded draw");
        let sp = layout_initial_stack(&mut buf, base, b"lxhello\0one\0", 2, b"PATH=/fat\0", 1, &random, &aux)
            .expect("fits");
        assert_eq!(sp % 16, 0, "sp is 16-byte aligned at _start");
        let at = |addr: u64| (addr - base) as usize;
        let cstr = |addr: u64| {
            let s = &buf[at(addr)..];
            &s[..s.iter().position(|&b| b == 0).unwrap()]
        };
        let mut p = at(sp);
        assert_eq!(u64_at(&buf, p), 2);
        p += 8;
        assert_eq!(cstr(u64_at(&buf, p)), b"lxhello");
        assert_eq!(cstr(u64_at(&buf, p + 8)), b"one");
        assert_eq!(u64_at(&buf, p + 16), 0);
        p += 24;
        assert_eq!(cstr(u64_at(&buf, p)), b"PATH=/fat");
        assert_eq!(u64_at(&buf, p + 8), 0);
        p += 16;
        let mut seen = std::collections::HashMap::new();
        loop {
            let (k, v) = (u64_at(&buf, p), u64_at(&buf, p + 8));
            p += 16;
            if k == at::NULL {
                break;
            }
            seen.insert(k, v);
        }
        assert_eq!(seen[&at::PHDR], 0x10040);
        assert_eq!(seen[&at::PHNUM], 4);
        assert_eq!(seen[&at::PHENT], 56);
        assert_eq!(seen[&at::PAGESZ], 4096);
        assert_eq!(seen[&at::ENTRY], 0x10100);
        assert_eq!(seen[&at::SECURE], 0);
        let r = seen[&at::RANDOM];
        assert_eq!(&buf[at(r)..at(r) + 16], &EXPECTED);
        assert_eq!(cstr(seen[&at::EXECFN]), b"lxhello");
        // Everything the block names lies inside the buffer, above sp.
        assert!(p <= at(r), "pointer block does not run into the random bytes");
    }

    #[test]
    fn at_random_source_policy() {
        fn unseeded(out: &mut [u8]) -> bool {
            out.copy_from_slice(b"unseeded\0output!");
            false
        }
        assert_eq!(random::at_random(false, Some(unseeded)), Some(*b"unseeded\0output!"));
        assert_eq!(random::at_random(true, Some(unseeded)), None);
        for require_seeded in [false, true] {
            assert_eq!(random::at_random(require_seeded, None), None);
        }
    }

    /// No `AT_PHDR` unless a `PT_LOAD` maps the headers: musl would read unmapped memory through it.
    #[test]
    fn at_phdr_is_left_out_when_it_is_zero() {
        let mut buf = [0u8; 512];
        let aux = ImageAux { phdr: 0, phent: 56, phnum: 1, entry: 0x10000, pagesz: 4096, sysinfo_ehdr: 0 };
        let sp = layout_initial_stack(&mut buf, 0x1000, b"a\0", 1, b"", 0, &[0; 16], &aux).unwrap();
        let mut p = (sp - 0x1000) as usize + 8 + 16 + 8;
        loop {
            let k = u64_at(&buf, p);
            assert_ne!(k, at::PHDR);
            if k == at::NULL {
                break;
            }
            p += 16;
        }
    }

    #[test]
    fn initial_stack_refuses_a_bad_blob_or_too_little_room() {
        let aux = ImageAux::default();
        let mut buf = [0u8; 1024];
        assert!(layout_initial_stack(&mut buf, 0x1000, b"a\0b", 2, b"", 0, &[0; 16], &aux).is_none());
        assert!(layout_initial_stack(&mut buf, 0x1000, b"a\0", 2, b"", 0, &[0; 16], &aux).is_none());
        assert!(layout_initial_stack(&mut buf, 0x1008, b"a\0", 1, b"", 0, &[0; 16], &aux).is_none());
        let mut small = [0u8; 64];
        assert!(layout_initial_stack(&mut small, 0x1000, b"a\0", 1, b"", 0, &[0; 16], &aux).is_none());
    }

    fn elf_with(phoff: u64, loads: &[(u32, u64, u64, u64)]) -> Vec<u8> {
        let mut e = vec![0u8; 4096];
        e[0..4].copy_from_slice(b"\x7fELF");
        e[4] = 2;
        e[5] = 1;
        e[24..32].copy_from_slice(&0x10100u64.to_le_bytes());
        e[32..40].copy_from_slice(&phoff.to_le_bytes());
        e[54..56].copy_from_slice(&56u16.to_le_bytes());
        e[56..58].copy_from_slice(&(loads.len() as u16).to_le_bytes());
        for (i, &(t, off, va, filesz)) in loads.iter().enumerate() {
            let at = phoff as usize + i * 56;
            e[at..at + 4].copy_from_slice(&t.to_le_bytes());
            e[at + 8..at + 16].copy_from_slice(&off.to_le_bytes());
            e[at + 16..at + 24].copy_from_slice(&va.to_le_bytes());
            e[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
        }
        e
    }

    #[test]
    fn at_phdr_comes_from_the_load_segment_that_maps_the_headers() {
        // Headers at file offset 64, inside a PT_LOAD of offset 0 at 0x10000.
        let e = elf_with(64, &[(1, 0, 0x10000, 0x800), (1, 0x1000, 0x11000, 0x100)]);
        let a = image_aux(&e, 4096).unwrap();
        assert_eq!(a.phdr, 0x10040);
        assert_eq!((a.phnum, a.phent, a.entry), (2, 56, 0x10100));
        // Headers outside every PT_LOAD: 0, never a guess.
        let e = elf_with(64, &[(1, 0x1000, 0x11000, 0x100)]);
        assert_eq!(image_aux(&e, 4096).unwrap().phdr, 0);
        // A PT_PHDR alone does not count: nothing maps it.
        let e = elf_with(64, &[(6, 64, 0x10040, 112), (1, 0x1000, 0x11000, 0x100)]);
        assert_eq!(image_aux(&e, 4096).unwrap().phdr, 0);
    }

    #[test]
    fn stat_layout_matches_the_asm_generic_offsets() {
        let s = Stat { dev: 1, ino: 2, mode: mode::S_IFREG | 0o644, nlink: 1, size: 1234, blksize: 512,
            blocks: 3, atime: 10, mtime: 11, ctime: 12, rdev: 0 };
        let b = s.to_bytes();
        assert_eq!(b.len(), 128);
        assert_eq!(u64_at(&b, 8), 2);
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), mode::S_IFREG | 0o644);
        assert_eq!(u64_at(&b, 48), 1234);
        assert_eq!(u64_at(&b, 64), 3);
        assert_eq!(u64_at(&b, 88), 11);
    }

    /// Read is `r--r--r--`, write the owner's `w`, a readable directory searchable; one link, no owner;
    /// at the asm-generic offsets.
    #[test]
    fn stat_layout() {
        use azos_abi::cap::CapPerms;
        use azos_abi::fs::{NodeKind, Stat as N};
        let want = [
            (NodeKind::File, CapPerms::READ, mode::S_IFREG | 0o444),
            (NodeKind::File, CapPerms::RW, mode::S_IFREG | 0o644),
            (NodeKind::Dir, CapPerms::READ, mode::S_IFDIR | 0o555),
            (NodeKind::Dir, CapPerms::RW, mode::S_IFDIR | 0o755),
            (NodeKind::Stream, CapPerms::RW, mode::S_IFCHR | 0o644),
            (NodeKind::File, CapPerms::NONE, mode::S_IFREG),
        ];
        for (kind, rights, m) in want {
            let n = N { size: 1025, kind, rights, atime: 10, mtime: 11, ctime: 12 };
            let b = Stat::from_native(&n, 1, 2).to_bytes();
            assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), m, "{kind:?} {rights:?}");
            assert_eq!(u32::from_le_bytes(b[20..24].try_into().unwrap()), 1, "one link");
            assert_eq!(&b[24..32], &[0; 8], "no owner");
            assert_eq!((u64_at(&b, 0), u64_at(&b, 8)), (1, 2));
            assert_eq!((u64_at(&b, 48), u64_at(&b, 64)), (1025, 3), "size and its 512-byte blocks");
            assert_eq!((u64_at(&b, 72), u64_at(&b, 88), u64_at(&b, 104)), (10, 11, 12));
        }
    }

    #[test]
    fn dirent64_records_are_8_aligned_and_nul_terminated() {
        let mut b = [0xffu8; 64];
        let n = encode_dirent64(&mut b, 5, 1, DT_REG, b"HELLO.TXT").unwrap();
        assert_eq!(n, 32); // 19 + 9 + 1 = 29 -> 32
        assert_eq!(u16::from_le_bytes([b[16], b[17]]) as usize, n);
        assert_eq!(b[18], DT_REG);
        assert_eq!(&b[19..28], b"HELLO.TXT");
        assert_eq!(b[28], 0);
        let mut tiny = [0u8; 16];
        assert!(encode_dirent64(&mut tiny, 1, 1, DT_DIR, b"X").is_none());
    }

    #[test]
    fn open_flags_differ_per_isa_only_where_musl_says() {
        // O_DIRECTORY: 0o200000 generic, 0o40000 aarch64.
        let rv = open_flags(0o200000, Arch::Riscv64).unwrap();
        assert!(rv.directory);
        let arm = open_flags(0o40000, Arch::Aarch64).unwrap();
        assert!(arm.directory);
        // On riscv64 0o40000 is O_DIRECT, which the personality refuses.
        assert!(open_flags(0o40000, Arch::Riscv64).is_none());
        let w = open_flags(1 | oflag::O_CREAT | oflag::O_TRUNC | oflag::O_CLOEXEC, Arch::Riscv64).unwrap();
        use azos_abi::fs::OpenFlags as F;
        assert_eq!(w.native, F::WRITE | F::CREATE | F::TRUNCATE);
        assert!(open_flags(3, Arch::Riscv64).is_none());
        assert!(open_flags(oflag::O_CREAT | oflag::O_EXCL, Arch::Aarch64).is_none());
    }

    /// `O_CLOEXEC`, `O_NONBLOCK` and `O_DIRECTORY` reach no native bit.
    /// **Canary** `append-maps-to-truncate-canary`: `O_APPEND` as `TRUNCATE` wipes an appending writer's file.
    #[test]
    fn append_maps_to_append() {
        use azos_abi::fs::OpenFlags as F;
        for arch in [Arch::Riscv64, Arch::Aarch64] {
            for (mode, access) in [(0, F::READ), (1, F::WRITE), (2, F::READ_WRITE)] {
                for bits in 0..8u64 {
                    let pick = |i: u64, linux: u64| if bits & 1 << i != 0 { linux } else { 0 };
                    let linux = mode | pick(0, oflag::O_CREAT) | pick(1, oflag::O_TRUNC) | pick(2, oflag::O_APPEND);
                    let extra = oflag::O_CLOEXEC | oflag::O_NONBLOCK | oflag::o_directory(arch);
                    let req = open_flags(linux | extra, arch).expect("a flag word the personality takes");
                    let mut want = access;
                    for (i, b) in [(0, F::CREATE), (1, F::TRUNCATE), (2, F::APPEND)] {
                        if bits & 1 << i != 0 {
                            want = want | b;
                        }
                    }
                    assert_eq!(req.native, want, "{arch:?} {linux:#o}");
                    assert_eq!(req.native.contains(F::APPEND), linux & oflag::O_APPEND != 0, "O_APPEND <-> APPEND");
                    assert_eq!(req.native.contains(F::TRUNCATE), linux & oflag::O_TRUNC != 0, "O_TRUNC <-> TRUNCATE");
                    assert_eq!(req.native.perms().is_some(), true, "every Linux access mode asks for an access bit");
                }
            }
        }
    }

    #[test]
    fn native_errnos_map_to_linux_ones() {
        use azos_abi::error::Status as N;
        assert_eq!(errno_from_native(5, errno::EIO), 5);
        assert_eq!(errno_from_native(-1, errno::ENOENT), -errno::ENOENT);
        assert_eq!(errno_from_native(-(N::Denied as i64), errno::EIO), -errno::EACCES);
        assert_eq!(errno_from_native(-(N::CapStale as i64), errno::EIO), -errno::EBADF);
        assert_eq!(errno_from_native(-(N::CapPerms as i64), errno::EIO), -errno::EACCES);
        assert_eq!(errno_from_native(-(N::NotOwner as i64), errno::EIO), -errno::EPERM);
        assert_eq!(errno_from_native(-(N::NotFound as i64), errno::EIO), -errno::ENOENT);
        assert_eq!(errno_from_native(-(N::TimedOut as i64), errno::EIO), -errno::ETIMEDOUT);
        assert_eq!(errno_from_native(-(N::Deadlock as i64), errno::EIO), -errno::EDEADLK);
    }

    /// `mmap` documents `ENOMEM` for every limit, so a spent budget and a full object table are that, and the rest is the table's.
    #[test]
    fn mapping_past_limit_is_enomem() {
        use azos_abi::error::Status as N;
        for (native, want) in [(N::Quota, errno::ENOMEM), (N::TableFull, errno::ENOMEM), (N::NoMemory, errno::ENOMEM),
                               (N::Refused, errno::ENOMEM), (N::Exists, errno::EEXIST), (N::Invalid, errno::EINVAL)] {
            assert_eq!(azos_linux_abi::map_from_native(native.to_syscall_ret()), -want, "{native:?}");
        }
        assert_eq!(azos_linux_abi::map_from_native(0x4000_0000), 0x4000_0000);
    }

    /// Linux has one answer for a user copy that fails: no frame, no quota or a failed read-back is not `ENOMEM`, `EDQUOT` or `EIO`.
    /// Mutant: `lx-copy-errno-leaks`.
    #[test]
    fn a_failed_copy_is_efault() {
        use azos_abi::error::Status as N;
        for native in [N::Fault, N::NoMemory, N::Quota, N::Io, N::Interrupted, N::Refused] {
            assert_eq!(azos_linux_abi::copy_from_native(native.to_syscall_ret()), -errno::EFAULT, "{native:?}");
        }
        assert_eq!(azos_linux_abi::copy_from_native(N::Again.to_syscall_ret()), -errno::EAGAIN);
        assert_eq!(azos_linux_abi::copy_from_native(7), 7);
    }

    /// Every native status has a real Linux errno (1..=133), and `errno_from_native` agrees with the table.
    #[test]
    fn every_native_status_maps_to_a_linux_errno() {
        use azos_abi::error::Status as N;
        for (i, s) in N::ALL.into_iter().enumerate() {
            assert_eq!(STATUS_ERRNO[i].0, s);
            let e = errno_of_status(s);
            assert!((1..=133).contains(&e), "{s:?} -> {e}");
            if s != N::Refused {
                assert_eq!(errno_from_native(s.to_syscall_ret(), 0), -e, "{s:?}");
            }
        }
    }

    /// The native numbers overlap Linux's, so a word naming no native status is `EIO`, never passed through.
    #[test]
    fn an_unmapped_native_word_is_refused_not_passed_through() {
        use azos_abi::error::Status as N;
        for w in (N::LAST as i64 + 1..=N::RESERVED_MAX as i64).chain([N::RESERVED_MAX as i64 + 1, 65_535, 1 << 20, i64::MAX]) {
            assert_eq!(errno_from_native(-w, errno::ENOENT), -errno::EIO, "-{w}");
        }
        assert_eq!(errno_from_native(i64::MIN, errno::ENOENT), -errno::EIO);
    }

    #[test]
    fn a_read_at_the_end_of_a_stream_is_a_clean_end() {
        use azos_abi::error::Status as N;
        assert_eq!(read_from_native(N::Eof.to_syscall_ret(), errno::EIO), 0);
        assert_eq!(read_from_native(7, errno::EIO), 7);
        assert_eq!(read_from_native(-1, errno::EPERM), -errno::EPERM);
        assert_eq!(read_from_native(N::Io.to_syscall_ret(), errno::EPERM), -errno::EIO);
        assert_eq!(errno_from_native(N::Eof.to_syscall_ret(), errno::EPERM), -errno::EIO, "outside a read, EIO");
    }

    /// A revoked endpoint is `EBADF`, not `EPIPE`, so the program gets no SIGPIPE.
    #[test]
    fn the_reviewed_rows_hold() {
        use azos_abi::error::Status as N;
        for (s, e) in [
            (N::Auth, errno::EPERM),
            (N::Admission, errno::EAGAIN),
            (N::Revoked, errno::EBADF),
            (N::PeerDied, errno::EPIPE),
            (N::MessageTooLong, errno::EMSGSIZE),
            (N::Medium, errno::EIO),
            (N::DataCheck, errno::EIO),
            (N::IsaFeature, errno::ENOSYS),
            (N::Contained, errno::EPERM),
            (N::CrossDevice, 18),
            (N::FileTooLarge, 27),
            (N::LinkLoop, 40),
            (N::PeerReset, 104),
            (N::Unreachable, 113),
            (N::TooDeep, errno::EMFILE),
            (N::NotRecoverable, 131),
            (N::PeerLost, 110),
        ] {
            assert_eq!(errno_of_status(s), e, "{s:?}");
        }
    }

    /// The native numbering may move without the errnos moving, so no status may map to its own number by chance.
    #[test]
    fn the_table_does_not_follow_the_numbers() {
        use azos_abi::error::Status as N;
        let same = N::ALL.iter().filter(|&&s| s != N::Refused && errno_of_status(s) == s as i64).count();
        assert!(same * 4 < N::ALL.len(), "{same} statuses map to their own number");
    }

    #[test]
    fn the_table_has_one_row_per_number() {
        let mut seen = std::collections::HashSet::new();
        for &Syscall { nr: n, name, .. } in TABLE {
            assert!(seen.insert(n), "{name} ({n}) listed twice");
            assert_eq!(number_of(name), Some(n));
        }
        // The numbers the personality's first stage needs, plus a static shell's.
        for n in [nr::READ, nr::WRITE, nr::OPENAT, nr::CLOSE, nr::FSTAT, nr::LSEEK, nr::MMAP,
                  nr::MUNMAP, nr::BRK, nr::EXIT_GROUP, nr::WAIT4, nr::PIPE2, nr::DUP3,
                  nr::GETDENTS64, nr::IOCTL, nr::RT_SIGACTION, nr::RT_SIGPROCMASK, nr::UNAME,
                  nr::GETPID, nr::CLOCK_GETTIME, nr::NANOSLEEP] {
            assert!(native_reach(n).is_some(), "{n} not answered");
        }
        // The canary of the numbering split: 17 is getcwd here, not a native call number.
        assert_eq!(native_reach(nr::GETCWD), Some(&[][..]));
    }

    #[test]
    fn sigaction_layout_has_a_restorer_only_on_aarch64() {
        let s = KSigaction { handler: 0x1234, flags: 0x0400_0000, restorer: 0x5678, mask: 1 << 1 };
        let rv = s.to_bytes(Arch::Riscv64);
        assert_eq!(u64_at(&rv, 16), 2);
        let back = KSigaction::from_bytes(&rv[..24], Arch::Riscv64).unwrap();
        assert_eq!((back.handler, back.mask, back.restorer), (0x1234, 2, 0));
        let arm = s.to_bytes(Arch::Aarch64);
        assert_eq!(u64_at(&arm, 16), 0x5678);
        assert_eq!(KSigaction::from_bytes(&arm, Arch::Aarch64).unwrap(), s);
        assert!(KSigaction::from_bytes(&arm[..24], Arch::Aarch64).is_none());
    }

    #[test]
    fn paths_join_lexically() {
        let mut o = [0u8; 64];
        let n = join_path(b"/fat", b"X.TXT", &mut o).unwrap();
        assert_eq!(&o[..n], b"/fat/X.TXT");
        let n = join_path(b"/fat/sub", b"../Y", &mut o).unwrap();
        assert_eq!(&o[..n], b"/fat/Y");
        let n = join_path(b"/fat", b"/tmp/./a", &mut o).unwrap();
        assert_eq!(&o[..n], b"/tmp/a");
        let n = join_path(b"/", b"..", &mut o).unwrap();
        assert_eq!(&o[..n], b"/");
        let n = join_path(b"/fat", b".", &mut o).unwrap();
        assert_eq!(&o[..n], b"/fat");
        assert!(join_path(b"/fat", b"", &mut o).is_none());
        let mut tiny = [0u8; 4];
        assert!(join_path(b"/fat", b"LONGNAME", &mut tiny).is_none());
    }

    #[test]
    fn timespecs_round_trip_and_refuse_bad_nanoseconds() {
        let b = timespec_bytes(3_000_000_007);
        assert_eq!(timespec_ns(&b), Some(3_000_000_007));
        let mut bad = timespec_bytes(0);
        bad[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
        assert_eq!(timespec_ns(&bad), None);
        assert_eq!(exit_status::wait_status(3), 0x300);
        assert_eq!(exit_status::wait_status(130), 130 << 8);
    }

    #[test]
    fn utsname_and_tty_layouts() {
        let u = utsname_bytes(Arch::Aarch64, b"azos");
        assert_eq!(&u[0..5], b"Linux");
        assert_eq!(&u[65..70], b"azos\0");
        assert_eq!(&u[4 * 65..4 * 65 + 7], b"aarch64");
        let w = winsize_bytes(24, 80);
        assert_eq!(u16::from_le_bytes([w[2], w[3]]), 80);
        let t = termios_bytes();
        assert_eq!(t[17], 3, "VINTR is ^C");
    }

    // ── Signal frames, default actions, the line discipline ────────

    use azos_linux_abi::signal as sg;

    fn ctx_with() -> sg::Context {
        let mut gpr = [0u64; 32];
        for (i, g) in gpr.iter_mut().enumerate() {
            *g = 0x1000 + i as u64;
        }
        sg::Context { gpr, pc: 0x40_1234, pstate: 0x6000_0000 }
    }

    fn bytes(w: &[u64]) -> Vec<u8> {
        w.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    /// Offsets measured with `zig cc` for riscv64/aarch64-linux-musl, the toolchain `LXTHR.ELF` is built with.
    #[test]
    fn frame_layout_is_musls() {
        assert_eq!(sg::SIGINFO_SIZE, 128);
        assert_eq!(sg::UC_SIGMASK, 40);
        assert_eq!(sg::UC_MCONTEXT, 176);
        assert_eq!(sg::RV_UC_SIZE, 960);
        assert_eq!(sg::RV_MC_FP, 256);
        assert_eq!(sg::A64_UC_SIZE, 4560);
        assert_eq!(sg::A64_MC_PC, 264);
        assert_eq!(sg::A64_MC_RESERVED, 288);
        assert_eq!(sg::frame_size(Arch::Riscv64), 128 + 960);
        assert_eq!(sg::frame_size(Arch::Aarch64), 128 + 4560 + 16);
        assert_eq!(sg::frame_words(Arch::Riscv64) * 8, 128 + 176 + 256 + 264, "through fcsr");
        assert_eq!(sg::head_words(Arch::Riscv64) * 8, 128 + 176 + 256, "through __gregs");
        assert_eq!(sg::frame_words(Arch::Aarch64) * 8, 128 + 176 + 288 + 528 + 8, "through the null record");
        assert_eq!(sg::head_words(Arch::Aarch64) * 8, 128 + 176 + 288 + 8, "through the first record head");
        assert!(sg::frame_words(Arch::Aarch64) <= sg::FRAME_WORDS_MAX);
        assert_eq!(sg::a64_frame_record_word() * 8, 128 + 4560);
        assert_eq!(sg::fp_words(Arch::Riscv64).start * 8, 128 + 176 + 256);
        assert_eq!(sg::fp_words(Arch::Riscv64).len(), 33);
        assert_eq!(sg::fp_words(Arch::Aarch64).start * 8, 128 + 176 + 288 + 8, "after the record head");
        assert_eq!(sg::fp_words(Arch::Aarch64).len(), 65);
        for a in [Arch::Riscv64, Arch::Aarch64] {
            let b = sg::frame_base(a, 0x7fff_f00c);
            assert_eq!(b % 16, 0);
            assert!(b + sg::frame_size(a) as u64 <= 0x7fff_f00c);
        }
    }

    /// On riscv64 `__gregs[0]` is pc and `__gregs[n]` is xn.
    #[test]
    fn frame_reads_back_where_musl_looks() {
        let info = sg::Info { signo: 10, code: sg::si::USER, pid: 42, status: 0 };
        let c = ctx_with();
        let mask = 0x8000_0000_0000_0201u64;
        let mut w = vec![0xAAAA_AAAA_AAAA_AAAAu64; 1024];
        assert_eq!(sg::write_frame(Arch::Riscv64, &mut w, &c, mask, &info, false), Some(sg::head_words(Arch::Riscv64)));
        let n = sg::head_words(Arch::Riscv64);
        assert!(w[..n].iter().all(|&x| x != 0xAAAA_AAAA_AAAA_AAAA), "every word copied out is written");
        assert!(w[n..].iter().all(|&x| x == 0xAAAA_AAAA_AAAA_AAAA), "nothing past the head without FP");
        assert_eq!(w[16] & sg::RV_UC_FP, 0, "uc_flags: no FP");
        let b = bytes(&w);
        assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 42);
        let uc = 128;
        assert_eq!(u64_at(&b, uc + 40), mask);
        assert_eq!(u64_at(&b, uc + 176), c.pc, "__gregs[0] is the pc");
        assert_eq!(u64_at(&b, uc + 176 + 8 * 10), c.gpr[10], "__gregs[10] is a0");
        let mut w = vec![0xAAAA_AAAA_AAAA_AAAAu64; 1024];
        assert_eq!(sg::write_frame(Arch::Riscv64, &mut w, &c, mask, &info, true), Some(sg::frame_words(Arch::Riscv64)));
        assert_eq!(w[16] & sg::RV_UC_FP, sg::RV_UC_FP, "uc_flags: FP follows");
        assert!(w[sg::fp_words(Arch::Riscv64)].iter().all(|&x| x == 0xAAAA_AAAA_AAAA_AAAA), "FP words are the caller's");

        let mut w = vec![0xAAAA_AAAA_AAAA_AAAAu64; 1024];
        assert_eq!(sg::write_frame(Arch::Aarch64, &mut w, &c, mask, &info, true), Some(sg::frame_words(Arch::Aarch64)));
        let b = bytes(&w);
        let mc = uc + 176;
        assert_eq!(u64_at(&b, mc + 8 + 8 * 30), c.gpr[30], "regs[30]");
        assert_eq!(u64_at(&b, mc + 256), c.gpr[31], "sp");
        assert_eq!(u64_at(&b, mc + 264), c.pc);
        assert_eq!(u64_at(&b, mc + 272), c.pstate);
        let r = mc + 288;
        assert_eq!(u32::from_le_bytes(b[r..r + 4].try_into().unwrap()), 0x4650_8001, "FPSIMD_MAGIC");
        assert_eq!(u32::from_le_bytes(b[r + 4..r + 8].try_into().unwrap()), 528);
        assert_eq!(u64_at(&b, r + 528), 0, "a null record ends the list");
        assert!(sg::read_frame(Arch::Aarch64, &w).unwrap().2, "the record is read back");
        w[r / 8] = 0;
        assert!(!sg::read_frame(Arch::Aarch64, &w).unwrap().2, "a broken record head is not read");
        let mut w = vec![0xAAAA_AAAA_AAAA_AAAAu64; 1024];
        assert_eq!(sg::write_frame(Arch::Aarch64, &mut w, &c, mask, &info, false), Some(sg::head_words(Arch::Aarch64)));
        assert_eq!(w[r / 8], 0, "without FP the first record is the null one");
        assert!(w[..sg::head_words(Arch::Aarch64)].iter().all(|&x| x != 0xAAAA_AAAA_AAAA_AAAA));
    }

    /// A frame read back is the context written, on both ISAs; the mask
    /// never comes back with SIGKILL/SIGSTOP blocked.
    #[test]
    fn frame_round_trips() {
        for a in [Arch::Riscv64, Arch::Aarch64] {
            let c = ctx_with();
            let mask = u64::MAX;
            let mut w = vec![0u64; sg::frame_words(a)];
            assert!(sg::write_frame(a, &mut w, &c, mask, &sg::Info::default(), true).is_some());
            let (r, m, fp) = sg::read_frame(a, &w).expect("reads");
            assert!(fp);
            let from = if a == Arch::Riscv64 { 1 } else { 0 };
            assert_eq!(&r.gpr[from..], &c.gpr[from..], "{a:?}");
            assert_eq!(r.pc, c.pc);
            assert_eq!(m, mask & !sg::UNBLOCKABLE);
            assert!(sg::read_frame(a, &w[..sg::head_words(a) - 1]).is_none(), "a short frame is refused");
        }
    }

    /// A frame naming EL1 or masking interrupts is not obeyed.
    /// **Canary:** dropping `& A64_PSTATE_USER_MASK` in `read_frame` is red.
    #[test]
    fn pstate_from_a_frame_is_flags_only() {
        let mut c = ctx_with();
        c.pstate = 0xF000_0000 | 0x3c5; // NZCV + DAIF masked + EL1h
        let mut w = vec![0u64; sg::frame_words(Arch::Aarch64)];
        assert!(sg::write_frame(Arch::Aarch64, &mut w, &c, 0, &sg::Info::default(), false).is_some());
        assert_eq!(sg::read_frame(Arch::Aarch64, &w).unwrap().0.pstate, 0xF000_0000);
    }

    /// The riscv64 trampoline is `li a7, 139; ecall`.
    #[test]
    fn rv_trampoline_encodes_rt_sigreturn() {
        let [li, ecall] = sg::RV_SIGRETURN_CODE;
        assert_eq!(li & 0x7f, 0x13, "OP-IMM");
        assert_eq!((li >> 7) & 0x1f, 17, "rd = a7");
        assert_eq!((li >> 15) & 0x1f, 0, "rs1 = zero");
        assert_eq!(li >> 20, nr::RT_SIGRETURN as u32);
        assert_eq!(ecall, 0x73);
    }

    /// Linux's defaults, with stop and continue discarded (no job control).
    #[test]
    fn default_actions() {
        use sg::DefaultAction::*;
        for s in [1u64, 2, 3, 9, 11, 13, 14, 15, 10, 12, 31, 34, 64] {
            assert_eq!(sg::default_action(s), Terminate, "signal {s}");
        }
        for s in [17u64, 23, 28] {
            assert_eq!(sg::default_action(s), Ignore, "signal {s}");
        }
        for s in [18u64, 19, 20, 21, 22] {
            assert_eq!(sg::default_action(s), StopIgnored, "signal {s}");
        }
        assert_eq!(sg::bit(1), 1);
        assert_eq!(sg::bit(64), 1 << 63);
        assert_eq!(sg::bit(0), 0);
        assert_eq!(sg::bit(65), 0);
    }

    fn feed_all(ld: &mut sg::LineDisc, bytes: &[u8], echo: &mut Vec<u8>) -> Vec<sg::Feed> {
        bytes.iter().map(|&c| ld.feed(c, &mut |e: &[u8]| echo.extend_from_slice(e))).collect()
    }

    /// A line is handed out once complete; CR is NL; DEL and ^U edit; echo
    /// shows what was typed; a short read leaves the rest of the line.
    #[test]
    fn line_discipline_cooks_a_line() {
        let mut ld = sg::LineDisc::new();
        let mut echo = Vec::new();
        let mut out = [0u8; 64];
        feed_all(&mut ld, b"ls", &mut echo);
        assert_eq!(ld.take(&mut out), None, "no line yet");
        feed_all(&mut ld, b"x\x7f /fat\r", &mut echo);
        assert_eq!(ld.take(&mut out), Some(8));
        assert_eq!(&out[..8], b"ls /fat\n");
        assert_eq!(echo, b"lsx\x08 \x08 /fat\n");
        feed_all(&mut ld, b"junk\x15echo hi\n", &mut echo);
        let mut two = [0u8; 4];
        assert_eq!(ld.take(&mut two), Some(4));
        assert_eq!(&two, b"echo");
        assert_eq!(ld.take(&mut out), Some(4));
        assert_eq!(&out[..4], b" hi\n");
        assert_eq!(ld.take(&mut out), None);
    }

    /// ^D on an empty line is end of file (once); after text it ends the
    /// line without a byte. ^C drops the partial line and asks for SIGINT.
    #[test]
    fn line_discipline_eof_and_interrupt() {
        let mut ld = sg::LineDisc::new();
        let mut echo = Vec::new();
        let mut out = [0u8; 64];
        feed_all(&mut ld, b"\x04", &mut echo);
        assert_eq!(ld.take(&mut out), Some(0));
        assert_eq!(ld.take(&mut out), None);
        feed_all(&mut ld, b"ab\x04", &mut echo);
        assert_eq!(ld.take(&mut out), Some(2));
        let f = feed_all(&mut ld, b"half\x03", &mut echo);
        assert_eq!(*f.last().unwrap(), sg::Feed::Signal(2));
        assert_eq!(ld.take(&mut out), None, "the partial line is gone");
        feed_all(&mut ld, b"ok\r", &mut echo);
        assert_eq!(ld.take(&mut out), Some(3));
        assert_eq!(&out[..3], b"ok\n");
    }

    /// A full line still ends at its newline: a reader is never stuck.
    #[test]
    fn line_discipline_full_line_still_ends() {
        let mut ld = sg::LineDisc::new();
        let mut echo = Vec::new();
        let long = vec![b'a'; sg::LINE_MAX + 50];
        feed_all(&mut ld, &long, &mut echo);
        feed_all(&mut ld, b"\r", &mut echo);
        let mut out = vec![0u8; 1024];
        let n = ld.take(&mut out).expect("a line");
        assert_eq!(n, sg::LINE_MAX);
        assert_eq!(out[n - 1], b'\n');
    }

    /// The signal calls a Linux image reaches: `kill`/`tkill`/`tgkill` the
    /// native stop call (its ancestry), `read` the console input call.
    #[test]
    fn signal_calls_reach_the_stop_call() {
        use azos_abi::syscall_nr as k;
        for n in [nr::KILL, nr::TKILL, nr::TGKILL] {
            assert_eq!(native_reach(n), Some(&[k::SYS_STOP as u16][..]));
        }
        for n in [nr::RT_SIGRETURN, nr::RT_SIGPENDING, nr::SIGALTSTACK] {
            assert_eq!(native_reach(n), Some(&[][..]));
        }
        assert!(native_reach(nr::READ).unwrap().contains(&(k::SYS_INVOKE as u16)));
    }

    /// An exit with code 128 + n stays `WIFEXITED`: only a signal reads as `WIFSIGNALED`.
    #[test]
    fn wait_status_tells_killed_from_exited() {
        let wifexited = |s: i32| s & 0x7f == 0;
        let wexitstatus = |s: i32| (s >> 8) & 0xff;
        let wifsignaled = |s: i32| ((s & 0x7f) + 1) as i8 >> 1 > 0;
        let wtermsig = |s: i32| s & 0x7f;
        let k = wait_status_signalled(15);
        assert!(wifsignaled(k) && !wifexited(k) && wtermsig(k) == 15);
        let e = exit_status::wait_status(128 + 15);
        assert!(wifexited(e) && !wifsignaled(e) && wexitstatus(e) == 143);
        assert!(wifexited(exit_status::wait_status(0)) && wexitstatus(exit_status::wait_status(0)) == 0);
    }
}

#[cfg(test)]
mod wait4_codes {
    use azos_abi::exit_note::{code, BreachKind, ExitNote, FaultKind, LimitKind};
    use azos_abi::ushell::StopReason;
    use azos_linux_abi::exit_status::{landing_pad_signal, shell_code, signal_of, wait_status};
    use azos_linux_abi::Arch;

    fn wtermsig(s: i32) -> Option<i32> {
        (((s & 0x7f) + 1) as i8 >> 1 > 0).then_some(s & 0x7f)
    }

    /// **Canary.** `faulted-reads-as-exited-canary` (in `azos_abi`): the fault reads as an exit, red.
    #[test]
    fn notes_read_as_the_linux_codes() {
        let forced = ExitNote::Stopped { forced: true, reason: StopReason::SUPERVISOR };
        let breach = ExitNote::Breach { kind: BreachKind::Syscall, what: 64 };
        let bti = landing_pad_signal(Arch::native()) == 4;
        for (c, shell, sig) in [
            (code::FAULT_ACCESS, 139, 11),
            (code::FAULT_INSTRUCTION, 132, 4),
            (code::FAULT_ALIGNMENT, 135, 7),
            (code::FAULT_DEBUG, 133, 5),
            (code::FAULT_KERNEL, 134, 6),
            (ExitNote::Faulted(FaultKind::Arithmetic).code(), 136, 8),
            (ExitNote::Faulted(FaultKind::ShadowStack).code(), 139, 11),
            (ExitNote::Faulted(FaultKind::TagCheck).code(), 139, 11),
            (ExitNote::Faulted(FaultKind::PointerAuth).code(), 132, 4),
            (ExitNote::Faulted(FaultKind::HardwareError).code(), 135, 7),
            (ExitNote::Faulted(FaultKind::LandingPad).code(), if bti { 132 } else { 139 }, if bti { 4 } else { 11 }),
            (forced.code(), 137, 9),
            (code::LIMIT_PAGES, 137, 9),
            (breach.code(), 159, 31),
        ] {
            assert_eq!(shell_code(c), shell, "{c:#x}");
            assert_eq!(wtermsig(wait_status(c)), Some(sig), "{c:#x}");
        }
        assert_eq!(signal_of(ExitNote::Limit(LimitKind::Pages)), Some(9));
        assert_eq!(landing_pad_signal(Some(Arch::Aarch64)), 4);
        assert_eq!(landing_pad_signal(Some(Arch::Riscv64)), 11);
        assert_eq!(landing_pad_signal(None), 11, "x86_64 #CP from a missed ENDBR64 is SIGSEGV");
        assert_eq!(signal_of(ExitNote::Faulted(FaultKind::Access)), Some(11));
        for c in [0, 3, 255] {
            assert_eq!(shell_code(c), c);
            assert_eq!(wait_status(c), c << 8);
        }
        assert_eq!(shell_code(ExitNote::exited(0x1_0105).code()), 5, "8 bits of a 16-bit code");
    }

    /// A note of a later ABI is a death, never a success. Mutation: answer `None` for it, and a crash reads as exit 0.
    #[test]
    fn unnamed_note_is_no_exit() {
        for (word, sig) in [(2u32 << 28 | 7 << 16, 11), (2 << 28 | 68 << 16, 11), (2 << 28 | 129 << 16, 7), (4 << 28 | 9 << 16, 9), (7 << 28, 9), (15 << 28 | 1, 9)] {
            let c = word as i32;
            assert!(matches!(ExitNote::from_code(c), ExitNote::Other(_)), "{word:#x} has a name now: take another");
            assert_eq!((shell_code(c), wtermsig(wait_status(c))), (128 + sig, Some(sig)), "{word:#x}");
        }
    }

    #[test]
    fn a_stop_reads_as_its_signal() {
        let asked = |r| ExitNote::Stopped { forced: false, reason: r }.code();
        assert_eq!(wtermsig(wait_status(asked(StopReason::OPERATOR))), Some(15));
        assert_eq!(wtermsig(wait_status(asked(StopReason::OPERATOR.with_tag(2)))), Some(2));
        assert_eq!(shell_code(asked(StopReason::OPERATOR.with_tag(2))), 130);
    }
}

#[cfg(test)]
mod stop_mapping {
    use azos_abi::ushell::{StopReason, KILL_FORCE, KILL_REQUEST};
    use azos_linux_abi::sig::{SIGINT, SIGKILL, SIGTERM};
    use azos_linux_abi::stop::{how_of, reason_of, signal_of};

    #[test]
    fn a_signal_maps_to_one_stop_and_back() {
        assert_eq!((how_of(SIGTERM), reason_of(SIGTERM)), (KILL_REQUEST, StopReason::OPERATOR));
        assert_eq!((how_of(SIGKILL), reason_of(SIGKILL)), (KILL_FORCE, StopReason::OPERATOR));
        assert_eq!((how_of(SIGINT), reason_of(SIGINT)), (KILL_REQUEST, StopReason::OPERATOR.with_tag(2)));
        for sig in 1..=64u64 {
            let r = reason_of(sig);
            assert!(StopReason::from_word(u64::from(r.word())).is_some(), "{sig}: a word SYS_STOP takes");
            assert_eq!(u64::from(signal_of(r, how_of(sig) == KILL_FORCE)), sig, "{sig} comes back");
        }
    }

    #[test]
    fn a_native_reason_reads_as_term_or_kill() {
        for r in [StopReason::SUPERVISOR, StopReason::SHUTDOWN, StopReason::PARENT_ENDED, StopReason::TEST] {
            assert_eq!(u64::from(signal_of(r, false)), SIGTERM);
            assert_eq!(u64::from(signal_of(r, true)), SIGKILL);
        }
    }
}

#[cfg(test)]
mod robust_list {
    use azos_linux_abi::robust::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Mem {
        bytes: BTreeMap<u64, u8>,
        woken: Vec<u64>,
        /// One CAS on this word sees FUTEX_WAITERS set first (a racing waiter).
        race_waiter_on: Option<u64>,
        /// What the PI futex hook answers (`None`: PI futexes off).
        pi_hook: Option<bool>,
        pi_calls: Vec<u64>,
    }
    impl Mem {
        fn put64(&mut self, a: u64, v: u64) {
            for (i, b) in v.to_le_bytes().iter().enumerate() {
                self.bytes.insert(a + i as u64, *b);
            }
        }
        fn put32(&mut self, a: u64, v: u32) {
            for (i, b) in v.to_le_bytes().iter().enumerate() {
                self.bytes.insert(a + i as u64, *b);
            }
        }
        fn get32(&self, a: u64) -> Option<u32> {
            let mut b = [0u8; 4];
            for (i, x) in b.iter_mut().enumerate() {
                *x = *self.bytes.get(&(a + i as u64))?;
            }
            Some(u32::from_le_bytes(b))
        }
    }
    impl RobustMem for Mem {
        fn read_u64(&mut self, a: u64) -> Option<u64> {
            let mut b = [0u8; 8];
            for (i, x) in b.iter_mut().enumerate() {
                *x = *self.bytes.get(&(a.checked_add(i as u64)?))?;
            }
            Some(u64::from_le_bytes(b))
        }
        fn read_u32(&mut self, a: u64) -> Option<u32> {
            self.get32(a)
        }
        fn cas_u32(&mut self, a: u64, old: u32, new: u32) -> Result<(), Option<u32>> {
            let cur = self.get32(a).ok_or(None)?;
            if self.race_waiter_on == Some(a) {
                self.race_waiter_on = None;
                self.put32(a, cur | FUTEX_WAITERS);
                return Err(Some(cur | FUTEX_WAITERS));
            }
            if cur != old {
                return Err(Some(cur));
            }
            self.put32(a, new);
            Ok(())
        }
        fn wake_one(&mut self, a: u64) {
            self.woken.push(a);
        }
        fn pi_owner_died(&mut self, a: u64) -> Option<bool> {
            self.pi_calls.push(a);
            self.pi_hook
        }
    }

    const HEAD: u64 = 0x1000;
    const TID: u32 = 42;
    /// Lock word at entry + OFF (musl's `_m_lock` sits before `_m_next`).
    const OFF: i64 = -8;

    /// head -> entries... -> head, pending as given; word of entry e at e-8.
    fn list(m: &mut Mem, entries: &[u64], pending: u64) {
        let mut prev = HEAD;
        for &e in entries {
            m.put64(prev, e);
            prev = e;
        }
        m.put64(prev, HEAD);
        m.put64(HEAD + 8, OFF as u64);
        m.put64(HEAD + 16, pending);
    }

    /// Whose lock an unreadable word is, the kernel knows for a PI word: the hook is asked. A plain word is left alone.
    /// Mutant `robust-pi-unread-skipped`.
    #[test]
    fn unreadable_pi_word_asks_hook() {
        let mut m = Mem { pi_hook: Some(true), ..Default::default() };
        let (plain, pi) = (0x2000u64, 0x3000u64);
        m.put64(HEAD, plain);
        m.put64(HEAD + 8, OFF as u64);
        m.put64(HEAD + 16, 0);
        m.put64(plain, pi | 1);
        m.put64(pi, HEAD);
        let w = exit_robust_list(&mut m, HEAD, TID, 16);
        assert_eq!(m.pi_calls, [pi.wrapping_add(OFF as u64)], "only the PI word is asked about");
        assert_eq!((w.entries, w.owner_died, w.woken), (2, 1, 1));
        assert!(m.woken.is_empty());
    }

    /// The PI futex code owns a held PI word: the walk neither writes nor wakes it. With the hook off the walk
    /// marks the word itself and wakes nobody, as no PI sleeper can exist.
    #[test]
    fn a_held_pi_word_is_handed_to_the_pi_futex_code() {
        let mut m = Mem { pi_hook: Some(true), ..Default::default() };
        // head -> 0x2008 (PI) -> 0x3008 (PI) -> head; bit 0 marks PI.
        list(&mut m, &[0x2008, 0x3008], 0);
        m.put64(HEAD, 0x2008 | 1);
        m.put64(0x2008, 0x3008 | 1);
        m.put32(0x2000, TID | FUTEX_WAITERS);
        m.put32(0x3000, 77 | FUTEX_WAITERS);
        let w = exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.pi_calls, vec![0x2000]);
        assert_eq!(m.get32(0x2000), Some(TID | FUTEX_WAITERS), "the hook owns the write");
        assert_eq!(m.get32(0x3000), Some(77 | FUTEX_WAITERS));
        assert!(m.woken.is_empty());
        assert_eq!((w.entries, w.owner_died, w.woken), (2, 1, 1));

        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0);
        m.put64(HEAD, 0x2008 | 1);
        m.put32(0x2000, TID | FUTEX_WAITERS);
        let w = exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.pi_calls, vec![0x2000]);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED | FUTEX_WAITERS));
        assert!(m.woken.is_empty());
        assert_eq!((w.entries, w.owner_died, w.woken), (1, 1, 0));
    }

    #[test]
    fn a_held_contended_word_becomes_owner_died_and_wakes_one() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0);
        m.put32(0x2000, TID | FUTEX_WAITERS);
        let w = exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED | FUTEX_WAITERS));
        assert_eq!(m.woken, vec![0x2000]);
        assert_eq!((w.entries, w.owner_died, w.woken), (1, 1, 1));
    }

    #[test]
    fn an_uncontended_word_is_marked_and_wakes_nobody() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0);
        m.put32(0x2000, TID);
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED));
        assert!(m.woken.is_empty());
    }

    #[test]
    fn a_word_another_thread_holds_is_left_alone() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008, 0x3008], 0);
        m.put32(0x2000, 7 | FUTEX_WAITERS);
        m.put32(0x3000, TID);
        let w = exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(7 | FUTEX_WAITERS));
        assert_eq!(m.get32(0x3000), Some(FUTEX_OWNER_DIED));
        assert_eq!(w.owner_died, 1);
    }

    #[test]
    fn a_waiter_racing_the_cas_is_seen_and_woken() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0);
        m.put32(0x2000, TID);
        m.race_waiter_on = Some(0x2000);
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED | FUTEX_WAITERS));
        assert_eq!(m.woken, vec![0x2000]);
    }

    #[test]
    fn a_cyclic_list_ends_at_the_limit_and_the_pending_word_is_still_handled() {
        let mut m = Mem::default();
        // head -> A -> A -> A ... never back to head.
        m.put64(HEAD, 0x2008);
        m.put64(0x2008, 0x2008);
        m.put64(HEAD + 8, OFF as u64);
        m.put64(HEAD + 16, 0x4008);
        m.put32(0x2000, TID);
        m.put32(0x4000, TID | FUTEX_WAITERS);
        let w = exit_robust_list(&mut m, HEAD, TID, 16);
        assert_eq!(w.entries, 16 + 1, "the limit, then the pending entry");
        assert_eq!(w.owner_died, 2, "the cycled word once, then the pending one");
        assert_eq!(m.get32(0x4000), Some(FUTEX_OWNER_DIED | FUTEX_WAITERS));
    }

    #[test]
    fn the_pending_entry_is_not_handled_twice_when_it_is_also_listed() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0x2008);
        m.put32(0x2000, TID | FUTEX_WAITERS);
        let w = exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(w.entries, 1);
        assert_eq!(m.woken, vec![0x2000]);
    }

    #[test]
    fn a_pending_word_left_zero_still_wakes_one() {
        let mut m = Mem::default();
        list(&mut m, &[], 0x5008);
        m.put32(0x5000, 0);
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x5000), Some(0));
        assert_eq!(m.woken, vec![0x5000]);
    }

    #[test]
    fn an_unreadable_next_stops_the_walk_without_the_pending_word() {
        let mut m = Mem::default();
        m.put64(HEAD, 0x2008);
        m.put64(HEAD + 8, OFF as u64);
        m.put64(HEAD + 16, 0x4008);
        m.put32(0x2000, TID);
        m.put32(0x4000, TID);
        // 0x2008 (the entry's own `next`) is not mapped.
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED), "the entry itself is handled");
        assert_eq!(m.get32(0x4000), Some(TID), "Linux returns before the pending word");
    }

    #[test]
    fn an_unreadable_or_absent_head_does_nothing() {
        let mut m = Mem::default();
        assert_eq!(exit_robust_list(&mut m, 0, TID, 2048), Walked::default());
        assert_eq!(exit_robust_list(&mut m, HEAD, TID, 2048), Walked::default());
    }

    #[test]
    fn the_pi_bit_is_masked_and_a_pi_word_wakes_nobody() {
        let mut m = Mem::default();
        list(&mut m, &[0x2008 | 1], 0);
        m.put32(0x2000, TID | FUTEX_WAITERS);
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2000), Some(FUTEX_OWNER_DIED | FUTEX_WAITERS));
        assert!(m.woken.is_empty());
    }

    #[test]
    fn an_unaligned_word_or_a_tid_wider_than_the_mask_is_refused() {
        let mut m = Mem::default();
        list(&mut m, &[0x2009], 0);
        m.put32(0x2001, TID);
        exit_robust_list(&mut m, HEAD, TID, 2048);
        assert_eq!(m.get32(0x2001), Some(TID));
        let mut m = Mem::default();
        list(&mut m, &[0x2008], 0);
        m.put32(0x2000, 5);
        assert_eq!(exit_robust_list(&mut m, HEAD, (1 << 30) | 5, 2048), Walked::default());
    }
}

#[cfg(test)]
mod iov_walk {
    use azos_linux_abi::errno as le;
    use azos_linux_abi::iov::*;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct Mem {
        bytes: BTreeMap<u64, u8>,
    }
    impl Mem {
        fn put(&mut self, at: u64, b: &[u8]) {
            for (i, &x) in b.iter().enumerate() {
                self.bytes.insert(at + i as u64, x);
            }
        }
        /// An iovec array at `at` naming `segs` (base, len).
        fn iovs(&mut self, at: u64, segs: &[(u64, u64)]) {
            for (i, &(b, l)) in segs.iter().enumerate() {
                self.put(at + 16 * i as u64, &b.to_le_bytes());
                self.put(at + 16 * i as u64 + 8, &l.to_le_bytes());
            }
        }
        /// `len` writable zero bytes at `at`.
        fn room(&mut self, at: u64, len: usize) {
            self.put(at, &vec![0; len]);
        }
        fn get(&self, at: u64, len: usize) -> Vec<u8> {
            (0..len as u64).map(|i| self.bytes[&(at + i)]).collect()
        }
    }
    impl IovMem for Mem {
        fn word(&mut self, addr: u64) -> Option<u64> {
            let mut w = [0u8; 8];
            for (i, b) in w.iter_mut().enumerate() {
                *b = *self.bytes.get(&(addr + i as u64))?;
            }
            Some(u64::from_le_bytes(w))
        }
        fn copy_in(&mut self, dst: &mut [u8], base: u64) -> bool {
            for (i, d) in dst.iter_mut().enumerate() {
                match self.bytes.get(&(base + i as u64)) {
                    Some(&b) => *d = b,
                    None => return false,
                }
            }
            true
        }
        fn copy_out(&mut self, base: u64, src: &[u8]) -> bool {
            if !self.writable(base, src.len()) {
                return false;
            }
            self.put(base, src);
            true
        }
        fn writable(&mut self, base: u64, len: usize) -> bool {
            (0..len as u64).all(|i| self.bytes.contains_key(&(base + i)))
        }
    }

    const IOV_A: u64 = 0x1000;
    const IOV_B: u64 = 0x2000;

    /// One writer's memory: three segments "<tag>1-" "<tag>2-" "<tag>3\n".
    fn writer(tag: u8, data_at: u64, iov_at: u64) -> Mem {
        let mut m = Mem::default();
        let segs: Vec<Vec<u8>> = (1..=3u8)
            .map(|k| vec![tag, b'0' + k, if k == 3 { b'\n' } else { b'-' }])
            .collect();
        let mut table = Vec::new();
        for (i, s) in segs.iter().enumerate() {
            let at = data_at + 0x100 * i as u64;
            m.put(at, s);
            table.push((at, s.len() as u64));
        }
        m.iovs(iov_at, &table);
        m
    }

    /// Writer B re-enters from inside A's first transfer. The canary `writev-per-segment-canary`
    /// (one write per segment) lets B in after "A1-".
    #[test]
    fn a_writev_is_one_transfer_no_other_writer_between_its_segments() {
        let stream = std::cell::RefCell::new(Vec::<u8>::new());
        let mut b_ran = false;
        let mut a = writer(b'A', 0x10_000, IOV_A);
        let mut buf_a = [0u8; 4096];
        let r = writev(&mut a, IOV_A, 3, &mut buf_a, |bytes| {
            stream.borrow_mut().extend_from_slice(bytes);
            if !b_ran {
                b_ran = true;
                let mut b = writer(b'B', 0x20_000, IOV_B);
                let mut buf_b = [0u8; 4096];
                let rb = writev(&mut b, IOV_B, 3, &mut buf_b, |bb| {
                    stream.borrow_mut().extend_from_slice(bb);
                    bb.len() as i64
                });
                assert_eq!(rb, 9);
            }
            bytes.len() as i64
        });
        assert_eq!(r, 9);
        let s = String::from_utf8(stream.into_inner()).unwrap();
        assert!(s == "A1-A2-A3\nB1-B2-B3\n", "segments interleaved: {s:?}");
    }

    #[test]
    fn writev_checks_every_entry_before_the_transfer() {
        let mut m = writer(b'A', 0x10_000, IOV_A);
        let mut buf = [0u8; 64];
        let mut calls = 0;
        // More than UIO_MAXIOV entries.
        assert_eq!(writev(&mut m, IOV_A, UIO_MAXIOV + 1, &mut buf, |_| { calls += 1; 0 }), -le::EINVAL);
        // A length negative as ssize_t in the LAST entry, after the gather
        // filled the buffer: still EINVAL, nothing written.
        m.iovs(IOV_A + 3 * 16, &[(0x10_000, u64::MAX)]);
        assert_eq!(writev(&mut m, IOV_A, 4, &mut buf[..3], |_| { calls += 1; 0 }), -le::EINVAL);
        // The array itself unreadable.
        assert_eq!(writev(&mut m, 0xdead_0000, 1, &mut buf, |_| { calls += 1; 0 }), -le::EFAULT);
        assert_eq!(calls, 0);
        // No entries, or only empty ones: 0, no write.
        m.iovs(IOV_B, &[(0x10_000, 0), (0, 0)]);
        assert_eq!(writev(&mut m, IOV_B, 2, &mut buf, |_| { calls += 1; 0 }), 0);
        assert_eq!(writev(&mut m, IOV_B, 0, &mut buf, |_| { calls += 1; 0 }), 0);
        assert_eq!(calls, 0);
    }

    #[test]
    fn writev_cut_at_the_bounce_and_short_at_a_faulting_segment() {
        let mut m = writer(b'A', 0x10_000, IOV_A);
        let mut got = Vec::new();
        let mut buf = [0u8; 7];
        // 9 bytes into a 7-byte bounce: one write of the first 7.
        assert_eq!(writev(&mut m, IOV_A, 3, &mut buf, |b| { got.push(b.to_vec()); b.len() as i64 }), 7);
        assert_eq!(got, vec![b"A1-A2-A".to_vec()]);
        // Segment 2 unmapped: what came before it, in one write.
        m.iovs(IOV_A + 16, &[(0xbad_0000, 3)]);
        got.clear();
        let mut buf = [0u8; 64];
        assert_eq!(writev(&mut m, IOV_A, 3, &mut buf, |b| { got.push(b.to_vec()); b.len() as i64 }), 3);
        assert_eq!(got, vec![b"A1-".to_vec()]);
        // Segment 1 unmapped: EFAULT, nothing written.
        m.iovs(IOV_A, &[(0xbad_0000, 3)]);
        got.clear();
        assert_eq!(writev(&mut m, IOV_A, 3, &mut buf, |b| { got.push(b.to_vec()); 0 }), -le::EFAULT);
        assert!(got.is_empty());
    }

    #[test]
    fn readv_is_one_read_scattered_in_order() {
        let mut m = Mem::default();
        m.room(0x30_000, 2);
        m.room(0x31_000, 0);
        m.room(0x32_000, 5);
        m.iovs(IOV_A, &[(0x30_000, 2), (0x31_000, 0), (0x32_000, 5)]);
        let mut buf = [0u8; 4096];
        let mut reads = Vec::new();
        let r = readv(&mut m, IOV_A, 3, &mut buf, |b| {
            reads.push(b.len());
            b[..6].copy_from_slice(b"hello\n");
            6
        });
        assert_eq!(r, 6);
        assert_eq!(reads, vec![7], "one read, of the segments' total");
        assert_eq!(m.get(0x30_000, 2), b"he");
        assert_eq!(m.get(0x32_000, 5), b"llo\n\0");
    }

    #[test]
    fn readv_checks_destinations_before_the_destructive_read() {
        let mut m = Mem::default();
        m.room(0x30_000, 4);
        let mut buf = [0u8; 64];
        let mut reads = 0;
        // First destination unmapped: EFAULT, the read never happens.
        m.iovs(IOV_A, &[(0xbad_0000, 4), (0x30_000, 4)]);
        assert_eq!(readv(&mut m, IOV_A, 2, &mut buf, |_| { reads += 1; 4 }), -le::EFAULT);
        assert_eq!(reads, 0);
        // Second unmapped: the read is cut to the first (nothing consumed
        // that could not be delivered).
        m.iovs(IOV_A, &[(0x30_000, 4), (0xbad_0000, 4)]);
        let r = readv(&mut m, IOV_A, 2, &mut buf, |b| {
            reads += 1;
            assert_eq!(b.len(), 4);
            b.copy_from_slice(b"abcd");
            4
        });
        assert_eq!((r, reads), (4, 1));
        assert_eq!(m.get(0x30_000, 4), b"abcd");
        // A read error passes through.
        m.iovs(IOV_A, &[(0x30_000, 4)]);
        assert_eq!(readv(&mut m, IOV_A, 1, &mut buf, |_| -le::EAGAIN), -le::EAGAIN);
    }
}

#[cfg(test)]
mod clock_ids {
    use azos_abi::time::ClockId;
    use azos_linux_abi::clock;

    #[test]
    fn the_linux_numbers_are_linuxs() {
        assert_eq!(
            [clock::REALTIME, clock::MONOTONIC, clock::MONOTONIC_RAW, clock::REALTIME_COARSE, clock::MONOTONIC_COARSE, clock::BOOTTIME, clock::TAI],
            [0, 1, 4, 5, 6, 7, 11]
        );
    }

    /// **Canary.** TAI and BOOTTIME read on MONO would ignore the leap offset and the suspend time.
    #[test]
    fn each_served_linux_clock_maps_to_a_native_one() {
        assert_eq!(clock::to_native(clock::TAI), Some(ClockId::TAI));
        assert_eq!(clock::to_native(clock::BOOTTIME), Some(ClockId::BOOT));
        assert_eq!(clock::to_native(clock::REALTIME), Some(ClockId::REAL));
        assert_eq!(clock::to_native(clock::REALTIME_COARSE), Some(ClockId::REAL));
        for m in [clock::MONOTONIC, clock::MONOTONIC_RAW, clock::MONOTONIC_COARSE] {
            assert_eq!(clock::to_native(m), Some(ClockId::MONO));
        }
        for none in [2, 3, 8, 9, 10, 12, 100, u64::MAX] {
            assert_eq!(clock::to_native(none), None, "{none}");
        }
    }
}

#[cfg(test)]
mod file_mmap_args {
    /// Canaries (by hand): dropping any of the three refusals or the flag mask turns its row red;
    /// their order does not discriminate (each refusal has the same answer).
    #[test]
    fn a_file_mmap_refuses_fixed_exec_and_empty_and_passes_only_the_sharing_flags() {
        use azos_abi::mem::{MapFlags as M, Prot as P};
        use azos_linux_abi::mman::*;
        let einval = Err(-azos_linux_abi::errno::EINVAL);
        assert_eq!(file_map_flags(4096, PROT_READ, MAP_SHARED | MAP_FIXED), einval, "MAP_FIXED");
        assert_eq!(file_map_flags(4096, PROT_READ | PROT_EXEC, MAP_PRIVATE), Err(-azos_linux_abi::errno::EACCES), "W^X");
        assert_eq!(file_map_flags(0, PROT_EXEC, MAP_PRIVATE), einval, "empty before W^X");
        assert_eq!(file_map_flags(0, PROT_READ, MAP_SHARED), einval, "empty");
        assert_eq!(file_map_flags(4096, PROT_READ, MAP_SHARED), Ok((P::READ, M::SHARED)));
        assert_eq!(file_map_flags(4096, PROT_READ | PROT_WRITE, MAP_PRIVATE), Ok((P::READ_WRITE, M::PRIVATE)));
        // Hints the personality does not honour are dropped, not refused.
        assert_eq!(file_map_flags(1, PROT_WRITE, MAP_SHARED | MAP_POPULATE | MAP_LOCKED), Ok((P::WRITE, M::SHARED)));
        // Neither flag, or both, reach the kernel as they are, to be refused there.
        assert_eq!(file_map_flags(1, PROT_READ, 0), Ok((P::READ, M::NONE)));
        assert_eq!(file_map_flags(1, PROT_READ, MAP_SHARED | MAP_PRIVATE), Ok((P::READ, M::SHARED | M::PRIVATE)));
        // The kernel places a file mapping: no exact placement either.
        assert_eq!(file_map_flags(4096, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE), einval, "NOREPLACE");
    }

    /// The native call takes no hint, so a plain `mmap` address is dropped and only `MAP_FIXED_NOREPLACE` places.
    /// **Canary.** `hint-kept-canary`: a hint becomes an exact placement.
    #[test]
    fn an_anonymous_mmap_drops_the_hint_and_places_noreplace_exactly() {
        use azos_abi::mem::MapFlags as M;
        use azos_linux_abi::mman::anon_place;
        assert_eq!(anon_place(0, M::NONE), Ok(None));
        assert_eq!(anon_place(0x7000_0000, M::NONE), Ok(None), "a hint is dropped");
        assert_eq!(anon_place(0x7000_0000, M::POPULATE | M::LOCKED), Ok(None));
        assert_eq!(anon_place(0x7000_0000, M::EXACT), Ok(Some(0x7000_0000)));
        assert_eq!(anon_place(0, M::EXACT), Err(-azos_linux_abi::errno::EINVAL));
    }

    /// Canaries (by hand): testing `MAP_FIXED` alone turns the FIXED|NOREPLACE row red; dropping
    /// `MAP_FIXED_NOREPLACE` from the mask, both NOREPLACE rows.
    #[test]
    fn an_anonymous_mmap_refuses_replacing_fixed_and_passes_noreplace() {
        use azos_abi::mem::{MapFlags as M, Prot as P};
        use azos_linux_abi::mman::*;
        let einval = Err(-azos_linux_abi::errno::EINVAL);
        let anon = MAP_PRIVATE | MAP_ANONYMOUS;
        assert_eq!(anon_map_flags(4096, PROT_READ, anon | MAP_FIXED), einval, "MAP_FIXED");
        assert_eq!(anon_map_flags(4096, PROT_READ | PROT_EXEC, anon), Err(-azos_linux_abi::errno::EACCES), "W^X");
        assert_eq!(anon_map_flags(4096, PROT_EXEC | 8, anon), einval, "an undefined bit beside exec");
        assert_eq!(anon_map_flags(0, PROT_READ, anon), einval, "empty");
        assert_eq!(anon_map_flags(4096, PROT_READ, anon), Ok((P::READ, M::NONE)));
        assert_eq!(anon_map_flags(4096, PROT_READ, anon | MAP_FIXED_NOREPLACE), Ok((P::READ, M::EXACT)));
        assert_eq!(
            anon_map_flags(4096, PROT_READ, anon | MAP_FIXED | MAP_FIXED_NOREPLACE),
            Ok((P::READ, M::EXACT)),
            "NOREPLACE overrides FIXED"
        );
        assert_eq!(anon_map_flags(1, PROT_WRITE, anon | MAP_POPULATE | MAP_LOCKED), Ok((P::WRITE, M::POPULATE | M::LOCKED)));
        assert_eq!(anon_map_flags(1, 0, anon), Ok((P::NONE, M::NONE)), "PROT_NONE reserves");
        assert_eq!(anon_map_flags(1, 8, anon), einval, "a protection bit Linux does not define");
    }

    /// `PROT_EXEC` is `-EACCES` (W^X) and an undefined bit `-EINVAL`.
    #[test]
    fn mprotect_takes_read_and_write_and_refuses_exec() {
        use azos_abi::mem::Prot as P;
        use azos_linux_abi::mman::*;
        assert_eq!(mprotect_prot(0), Ok(P::NONE));
        assert_eq!(mprotect_prot(PROT_READ), Ok(P::READ));
        assert_eq!(mprotect_prot(PROT_WRITE), Ok(P::WRITE));
        assert_eq!(mprotect_prot(PROT_READ | PROT_WRITE), Ok(P::READ_WRITE));
        assert_eq!(mprotect_prot(PROT_READ | PROT_EXEC), Err(-azos_linux_abi::errno::EACCES));
        assert_eq!(mprotect_prot(8), Err(-azos_linux_abi::errno::EINVAL));
    }
}

#[cfg(test)]
mod x86_64_face {
    //! Canaries (by hand): `REG_ARGS[3]` = 1 (`rcx`, not `r10`), unshuffled `stat_from_generic`, `OPENAT` untranslated,
    //! `CLONE` without the `tls`/`ctid` swap, `READ` -> `g::WRITE`, `LSEEK` translated but in `X86_GAP`: each row red.
    use azos_linux_abi as lx;
    use azos_linux_abi::x86_64::{self as x86, nr, Post};

    fn call(num: u64, a: [u64; 6]) -> x86::Call {
        x86::translate(num, a).unwrap_or_else(|| panic!("x86-64 call {num} is not translated"))
    }

    /// The x86-64 numbers the runtime answers, as `musl arch/x86_64/bits/syscall.h.in`
    /// numbers them: this is the whole translated set.
    const ANSWERED: &[u64] = &[
        0, 1, 2, 3, 4, 5, 6, 7, 9, 11, 12, 13, 14, 16, 19, 20, 22, 24, 32, 33, 35, 39, 56, 57, 58, 60, 61, 63, 72,
        79, 80, 95, 102, 104, 107, 108, 110, 127, 131, 157, 158, 186, 204, 217, 218, 228, 231, 257, 262, 271, 292, 293,
    ];

    #[test]
    fn the_translated_set_is_exactly_the_answered_set() {
        let got: Vec<u64> = (0..1024u64).filter(|&n| x86::translate(n, [0; 6]).is_some()).collect();
        assert_eq!(got, ANSWERED, "a number added or dropped without the runtime's say-so");
        // The numbers are musl's, spot-checked by name.
        assert_eq!((nr::READ, nr::WRITE, nr::OPEN, nr::CLOSE), (0, 1, 2, 3));
        assert_eq!((nr::OPENAT, nr::NEWFSTATAT, nr::PIPE2, nr::DUP3), (257, 262, 293, 292));
        assert_eq!((nr::CLOCK_GETTIME, nr::GETDENTS64, nr::EXIT_GROUP, nr::FORK), (228, 217, 231, 57));
        // arch_prctl has no asm-generic number: the runtime answers it itself.
        assert_eq!(x86::translate(nr::ARCH_PRCTL, [0x1002, 7, 0, 0, 0, 0]).map(|c| (c.num, c.args[1], c.post)),
                   Some((nr::ARCH_PRCTL, 7, x86::Post::ArchPrctl)));
    }

    /// (name, musl's x86-64 number, the asm-generic call reached), kept apart from `translate` so a wrong or
    /// dropped arm is red.
    const SAME_ARGS: &[(&str, u64, u64)] = &[
        ("read", 0, lx::nr::READ), ("write", 1, lx::nr::WRITE), ("close", 3, lx::nr::CLOSE),
        ("mmap", 9, lx::nr::MMAP), ("munmap", 11, lx::nr::MUNMAP), ("brk", 12, lx::nr::BRK),
        ("rt_sigprocmask", 14, lx::nr::RT_SIGPROCMASK), ("ioctl", 16, lx::nr::IOCTL),
        ("readv", 19, lx::nr::READV), ("writev", 20, lx::nr::WRITEV), ("sched_yield", 24, lx::nr::SCHED_YIELD),
        ("dup", 32, lx::nr::DUP), ("nanosleep", 35, lx::nr::NANOSLEEP), ("getpid", 39, lx::nr::GETPID),
        ("exit", 60, lx::nr::EXIT), ("wait4", 61, lx::nr::WAIT4), ("fcntl", 72, lx::nr::FCNTL),
        ("getcwd", 79, lx::nr::GETCWD), ("chdir", 80, lx::nr::CHDIR), ("umask", 95, lx::nr::UMASK),
        ("getuid", 102, lx::nr::GETUID), ("getgid", 104, lx::nr::GETGID), ("geteuid", 107, lx::nr::GETEUID),
        ("getegid", 108, lx::nr::GETEGID), ("getppid", 110, lx::nr::GETPPID),
        ("rt_sigpending", 127, lx::nr::RT_SIGPENDING), ("sigaltstack", 131, lx::nr::SIGALTSTACK),
        ("prctl", 157, lx::nr::PRCTL), ("gettid", 186, lx::nr::GETTID),
        ("sched_getaffinity", 204, lx::nr::SCHED_GETAFFINITY), ("getdents64", 217, lx::nr::GETDENTS64),
        ("set_tid_address", 218, lx::nr::SET_TID_ADDRESS), ("clock_gettime", 228, lx::nr::CLOCK_GETTIME),
        ("exit_group", 231, lx::nr::EXIT_GROUP), ("openat", 257, lx::nr::OPENAT), ("ppoll", 271, lx::nr::PPOLL),
        ("dup3", 292, lx::nr::DUP3), ("pipe2", 293, lx::nr::PIPE2),
    ];

    // Generic calls whose x86-64 numbers still return ENOSYS.
    const X86_GAP: &[(&str, u64, u64)] = &[
        ("lseek", 8, lx::nr::LSEEK), ("mprotect", 10, lx::nr::MPROTECT),
        ("execve", 59, lx::nr::EXECVE), ("futex", 202, lx::nr::FUTEX),
        ("kill", 62, lx::nr::KILL), ("tkill", 200, lx::nr::TKILL), ("tgkill", 234, lx::nr::TGKILL),
    ];

    const X86_SIGNAL_FRAME_GAP: (&str, u64, u64) = ("rt_sigreturn", 15, lx::nr::RT_SIGRETURN);

    #[test]
    fn x86_forwards_full_width_args() {
        let args = [
            0x0001_0000_0011, 0x0002_0000_0022, 0x0003_0000_0033,
            0x0004_0000_0044, 0x0005_0000_0055, 0x0006_0000_0066,
        ];
        for &(name, x86_nr, generic) in SAME_ARGS {
            let c = call(x86_nr, args);
            assert_eq!((c.num, c.args, c.post), (generic, args, x86::Post::None), "`{name}` ({x86_nr}) must reach the generic call with its arguments");
        }
    }

    #[test]
    fn x86_accounts_for_runtime_calls() {
        use std::collections::BTreeSet;

        let mut accounted: BTreeSet<_> = ANSWERED.iter().map(|&n| call(n, [0; 6]))
            // arch_prctl is an x86-64 runtime operation with no generic counterpart.
            .filter(|c| c.post != Post::ArchPrctl).map(|c| c.num).collect();
        for &(name, x86_nr, generic) in X86_GAP.iter().chain([&X86_SIGNAL_FRAME_GAP]) {
            assert!(x86::translate(x86_nr, [0; 6]).is_none(), "`{name}` ({x86_nr}) is now translated");
            assert!(accounted.insert(generic), "`{name}` already has an x86-64 translation or exception");
        }
        let expected = lx::TABLE.iter().filter(|e| !super::table_drift::KERNEL_ONLY.contains(&e.nr))
            .map(|e| e.nr).collect();
        assert_eq!(accounted, expected, "each generic runtime call needs an x86-64 translation or an explicit exception");
    }

    #[test]
    fn the_arguments_are_rdi_rsi_rdx_r10_r8_r9_and_never_the_clobbered_registers() {
        // ForeignFrame x86_64 order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15.
        assert_eq!(x86::REG_ARGS, [7, 6, 2, 10, 8, 9]);
        assert_eq!((x86::REG_NUMBER, x86::REG_RESULT), (0, 0));
        // `syscall` overwrites rcx (the return address) and r11 (rflags).
        assert!(!x86::REG_ARGS.contains(&1) && !x86::REG_ARGS.contains(&11));
    }

    #[test]
    fn poll_is_a_ppoll_with_the_timeout_in_milliseconds() {
        // poll(fds, nfds, ms): the generic ppoll without a timespec; the
        // register carries an `int`, so only its low 32 bits count.
        let c = call(nr::POLL, [0x1000, 3, 0xdead_ffff_ffff, 7, 8, 9]);
        assert_eq!((c.num, c.args[..3].to_vec(), c.post), (lx::nr::PPOLL, vec![0x1000, 3, 0], Post::PollMs(0xffff_ffff)));
        // ppoll keeps its arguments (its number differs: 271 here, 73 there).
        let c = call(nr::PPOLL, [0x1000, 3, 0x2000, 0, 8, 9]);
        assert_eq!((c.num, c.args, c.post), (lx::nr::PPOLL, [0x1000, 3, 0x2000, 0, 8, 9], Post::None));
    }

    #[test]
    fn the_older_calls_become_the_generic_ones() {
        let a = [0x1000, 0x42, 0o644, 7, 8, 9];
        // open(path, flags, mode) is openat(AT_FDCWD, path, flags, mode).
        let c = call(nr::OPEN, a);
        assert_eq!((c.num, c.args, c.post), (lx::nr::OPENAT, [lx::AT_FDCWD, 0x1000, 0x42, 0o644, 0, 0], Post::None));
        // pipe(fds) is pipe2(fds, 0).
        let c = call(nr::PIPE, a);
        assert_eq!((c.num, c.args[..2].to_vec()), (lx::nr::PIPE2, vec![0x1000, 0]));
        // dup2(old, new) is dup3(old, new, 0); onto itself it is a validity check.
        let c = call(nr::DUP2, [3, 5, 0, 0, 0, 0]);
        assert_eq!((c.num, c.args[..3].to_vec(), c.post), (lx::nr::DUP3, vec![3, 5, 0], Post::None));
        let c = call(nr::DUP2, [4, 4, 0, 0, 0, 0]);
        assert_eq!((c.num, c.args[..2].to_vec(), c.post), (lx::nr::FCNTL, vec![4, 1], Post::DupSame(4)));
        // fork and vfork are clone with the exit signal (and, for vfork, the shared-memory shape the runtime serves as a fork).
        let c = call(nr::FORK, a);
        assert_eq!((c.num, c.args[0], c.args[1]), (lx::nr::CLONE, lx::sig::SIGCHLD, 0));
        let c = call(nr::VFORK, a);
        assert_eq!(c.args[0], lx::clone::CLONE_VM | lx::clone::CLONE_VFORK | lx::sig::SIGCHLD);
    }

    #[test]
    fn clone_swaps_the_last_two_arguments() {
        // x86-64: clone(flags, stack, ptid, ctid, tls); generic: (flags, stack, ptid, tls, ctid).
        let c = call(nr::CLONE, [1, 2, 3, 4, 5, 6]);
        assert_eq!((c.num, c.args), (lx::nr::CLONE, [1, 2, 3, 5, 4, 6]));
    }

    #[test]
    fn the_stat_family_names_where_the_struct_goes() {
        assert_eq!(call(nr::STAT, [0x10, 0x20, 0, 0, 0, 0]).post, Post::Stat(0x20));
        let l = call(nr::LSTAT, [0x10, 0x20, 0, 0, 0, 0]);
        assert_eq!((l.num, l.args[3], l.post), (lx::nr::NEWFSTATAT, lx::AT_SYMLINK_NOFOLLOW, Post::Stat(0x20)));
        assert_eq!(call(nr::FSTAT, [3, 0x30, 0, 0, 0, 0]).post, Post::Stat(0x30));
        assert_eq!(call(nr::NEWFSTATAT, [lx::AT_FDCWD, 0x10, 0x40, 0, 0, 0]).post, Post::Stat(0x40));
    }

    #[test]
    fn struct_stat_reads_back_at_musl_x86_64_offsets() {
        let st = lx::Stat {
            dev: 0x1122, ino: 0x3344, mode: lx::mode::S_IFREG | 0o644, nlink: 3, size: 123456, blksize: 4096,
            blocks: 242, atime: 1000, mtime: 2000, ctime: 3000, rdev: 0x55,
        };
        let g = st.to_bytes();
        let x = x86::stat_from_generic(&g);
        assert_eq!(x.len(), 144, "sizeof(struct stat) on x86_64");
        let u64_at = |at: usize| u64::from_le_bytes(x[at..at + 8].try_into().unwrap());
        let u32_at = |at: usize| u32::from_le_bytes(x[at..at + 4].try_into().unwrap());
        // st_dev@0 st_ino@8 st_nlink@16 (unsigned long) st_mode@24 st_uid@28 st_gid@32
        // st_rdev@40 st_size@48 st_blksize@56 (long) st_blocks@64 st_atim@72 st_mtim@88 st_ctim@104.
        assert_eq!(u64_at(0), 0x1122);
        assert_eq!(u64_at(8), 0x3344);
        assert_eq!(u64_at(16), 3, "nlink is 64 bits wide here");
        assert_eq!(u32_at(24), lx::mode::S_IFREG | 0o644);
        assert_eq!((u32_at(28), u32_at(32)), (0, 0));
        assert_eq!(u64_at(40), 0x55);
        assert_eq!(u64_at(48), 123456);
        assert_eq!(u64_at(56), 4096, "blksize is 64 bits wide here");
        assert_eq!(u64_at(64), 242);
        assert_eq!((u64_at(72), u64_at(88), u64_at(104)), (1000, 2000, 3000));
        assert!(x[36..40].iter().chain(&x[120..]).all(|&b| b == 0), "padding and the unused words are zero");
    }

    #[test]
    fn uname_says_x86_64_and_nothing_else_changes() {
        let u = x86::utsname_bytes(b"azos");
        let field = |i: usize| {
            let f = &u[i * 65..(i + 1) * 65];
            f[..f.iter().position(|&b| b == 0).unwrap()].to_vec()
        };
        assert_eq!(field(0), b"Linux");
        assert_eq!(field(1), b"azos");
        assert_eq!(field(4), b"x86_64");
        let rv = lx::utsname_bytes(lx::Arch::Riscv64, b"azos");
        assert_eq!(u[..4 * 65], rv[..4 * 65]);
        assert_eq!(u[5 * 65..], rv[5 * 65..]);
    }

    /// lxhello expects the `X86_GAP` calls refused. Canary (by hand): `XNR_pipe` 22 -> 59 turns the number row red;
    /// `lseek` translated, the refusal row.
    #[test]
    fn the_x86_64_lxhello_issues_the_numbers_the_runtime_translates() {
        let src = include_str!("../../../../userspace/tests/lxhello/lxhello_x86_64.c");
        let table: &[(&str, u64)] = &[
            ("read", nr::READ), ("write", nr::WRITE), ("open", nr::OPEN), ("close", nr::CLOSE),
            ("stat", nr::STAT), ("fstat", nr::FSTAT), ("lstat", nr::LSTAT), ("lseek", nr::LSEEK),
            ("mmap", nr::MMAP), ("munmap", nr::MUNMAP), ("brk", nr::BRK), ("rt_sigaction", nr::RT_SIGACTION),
            ("rt_sigprocmask", nr::RT_SIGPROCMASK), ("ioctl", nr::IOCTL), ("writev", nr::WRITEV),
            ("pipe", nr::PIPE), ("dup", nr::DUP), ("dup2", nr::DUP2), ("nanosleep", nr::NANOSLEEP),
            ("getpid", nr::GETPID), ("fork", nr::FORK), ("wait4", nr::WAIT4), ("uname", nr::UNAME),
            ("fcntl", nr::FCNTL), ("getcwd", nr::GETCWD), ("umask", nr::UMASK), ("getppid", nr::GETPPID),
            ("arch_prctl", nr::ARCH_PRCTL), ("gettid", nr::GETTID), ("getdents64", nr::GETDENTS64),
            ("set_tid_address", nr::SET_TID_ADDRESS), ("clock_gettime", nr::CLOCK_GETTIME),
            ("exit_group", nr::EXIT_GROUP), ("openat", nr::OPENAT), ("newfstatat", nr::NEWFSTATAT),
            ("getrandom", nr::GETRANDOM),
        ];
        let mut defined = std::collections::BTreeSet::new();
        for l in src.lines() {
            let Some(rest) = l.trim().strip_prefix("#define XNR_") else { continue };
            let mut it = rest.split_whitespace();
            let (name, n) = (it.next().unwrap(), it.next().unwrap());
            let n: u64 = n.parse().unwrap_or_else(|_| panic!("XNR_{name}: {n} is not a number"));
            let want = table.iter().find(|t| t.0 == name).unwrap_or_else(|| panic!("XNR_{name} is not in the test's table")).1;
            assert_eq!(n, want, "XNR_{name} is not the x86-64 number of `{name}`");
            defined.insert(name.to_string());
        }
        let mut used = std::collections::BTreeSet::new();
        let mut raw = std::collections::BTreeSet::new();
        for (i, _) in src.match_indices("xsc") {
            let rest = src[i + 3..].trim_start_matches(|c: char| c.is_ascii_digit());
            let Some(rest) = rest.strip_prefix('(') else { continue };
            let arg = rest.split([',', ')']).next().unwrap().trim();
            if let Some(name) = arg.strip_prefix("XNR_") {
                assert!(defined.contains(name), "the program calls XNR_{name}, which it does not define");
                used.insert(name);
            } else if let Ok(n) = arg.parse::<u64>() {
                raw.insert(n);
            }
        }
        assert!(used.len() >= 25, "found only {used:?}: the scan is broken");
        // stage_rt expects both of these calls to fail with ENOSYS.
        assert!(used.contains("lseek"));
        assert_eq!(raw, [1000].into_iter().collect());
        for name in used {
            let n = table.iter().find(|t| t.0 == name).unwrap().1;
            // The kernel answers getrandom on the Linux trap; it is never reflected to the runtime.
            let answered = n == nr::GETRANDOM || x86::translate(n, [0; 6]).is_some();
            assert_eq!(answered, name != "lseek", "`{name}` ({n}): guest expectation disagrees with translation");
        }
        for n in raw {
            assert!(x86::translate(n, [0; 6]).is_none(), "guest expects raw syscall {n} to be refused");
        }
    }
}

#[cfg(test)]
mod native_table {
    use azos_linux_abi::{linux_task_runs, Arch};

    /// x86_64's Linux ABI is not asm-generic, so the in-kernel table must never serve it riscv64's numbers.
    /// Canary `x86-in-kernel-table-canary` (x86_64 takes riscv64's layouts): red.
    #[test]
    fn x86_64_has_no_in_kernel_table() {
        let x86 = Arch::of_target(true, false, false);
        assert_eq!(x86, None, "bare-metal x86_64 has no asm-generic layouts");
        assert!(!linux_task_runs(true, false, x86), "a Linux row on x86_64 needs the ring-3 runtime");
        assert!(linux_task_runs(true, true, x86), "the ring-3 runtime hosts it on x86_64");
    }

    /// The ISAs that have the table keep their own layouts, the host keeps
    /// riscv64's, and without the personality nothing runs.
    #[test]
    fn riscv64_and_aarch64_keep_their_table() {
        let rv = Arch::of_target(true, true, false);
        let a64 = Arch::of_target(true, false, true);
        assert_eq!(rv, Some(Arch::Riscv64));
        assert_eq!(a64, Some(Arch::Aarch64));
        assert_eq!(Arch::of_target(false, false, false), Some(Arch::Riscv64));
        assert_eq!(Arch::native(), Some(Arch::Riscv64), "the host");
        for n in [rv, a64] {
            assert!(linux_task_runs(true, false, n));
            assert!(!linux_task_runs(false, false, n));
            assert!(!linux_task_runs(false, true, n));
        }
    }
}

#[cfg(test)]
mod stat_and_sigreturn_bounds {
    use azos_linux_abi::signal as sg;
    use azos_linux_abi::*;

    /// A ring-3 server may answer any size, and `overflow-checks` is on: it must saturate, not abort the kernel.
    /// **Canary.** `stat-size-wrap-canary` (plain cast, unchecked sum): the sum overflows, red.
    #[test]
    fn a_huge_size_does_not_overflow_stat() {
        assert_eq!(size_word(u64::MAX), i64::MAX);
        assert_eq!(size_word(7), 7);
        assert_eq!(blocks_512(i64::MAX), i64::MAX / 512);
        assert_eq!(blocks_512(i64::MAX - 100), i64::MAX / 512);
        assert_eq!(blocks_512(0), 0);
        assert_eq!(blocks_512(1), 1);
        assert_eq!(blocks_512(512), 1);
        assert_eq!(blocks_512(513), 2);
        assert_eq!(blocks_512(-5), 0, "a negative size has no blocks");
        let st = Stat { size: size_word(u64::MAX), blocks: blocks_512(size_word(u64::MAX)), ..Stat::default() };
        assert_eq!(st.to_bytes().len(), STAT_SIZE);
    }

    /// **Canary.** `sigreturn-pc-unbounded-canary`: every `pc` is accepted.
    #[test]
    fn a_frame_with_a_kernel_pc_is_not_restored() {
        const TOP: u64 = 0x40_0000_0000;
        for a in [Arch::Riscv64, Arch::Aarch64] {
            let mut c = sg::Context { gpr: [0; 32], pc: 0, pstate: 0 };
            let mut w = vec![0u64; sg::frame_words(a)];
            c.pc = TOP - 4;
            assert!(sg::write_frame(a, &mut w, &c, 0, &sg::Info::default(), false).is_some());
            assert!(sg::read_frame_below(a, &w, TOP).is_some(), "{a:?}: a user pc comes back");
            c.pc = TOP;
            assert!(sg::write_frame(a, &mut w, &c, 0, &sg::Info::default(), false).is_some());
            assert!(sg::read_frame_below(a, &w, TOP).is_none(), "{a:?}: the end of user space is refused");
            c.pc = 0xffff_ffc0_0000_0000;
            assert!(sg::write_frame(a, &mut w, &c, 0, &sg::Info::default(), false).is_some());
            assert!(sg::read_frame_below(a, &w, TOP).is_none(), "{a:?}: a kernel address is refused");
        }
    }
}

/// The table is the one source of the Linux calls; these fail when what derives from it drifts.
/// `UPDATE_LINUX_SYSCALLS_DOC=1` rewrites the document.
#[cfg(test)]
mod table_drift {
    use azos_linux_abi::*;
    use std::collections::BTreeSet;

    const DOC: &str = "../../../Documentation/linux-syscalls.md";
    pub(super) const KERNEL_ONLY: &[u64] = &[nr::RT_SIGSUSPEND, nr::SET_ROBUST_LIST, nr::GETRANDOM];

    pub fn render() -> String {
        let mut rows: Vec<&Syscall> = TABLE.iter().collect();
        rows.sort_by_key(|e| e.nr);
        let mut s = String::new();
        s.push_str("<!-- Generated from crates/core/linux-abi/src/table.rs by tests/host/linux-abi-tests (table_drift::the_document_is_the_table); do not edit by hand. -->\n\n");
        s.push_str("# Linux calls the personality answers\n\n");
        s.push_str("One row per Linux call (asm-generic numbers, riscv64 and aarch64; the x86-64 face translates to these). A call not listed answers `-ENOSYS` and is counted per number (`azos_linux_abi::tally`), so the next call to add is the one a real binary asked for.\n\n");
        s.push_str("Class: `needed` is answered in full for what the measured binaries ask of it; `deferred` is answered in a reduced shape and waits for the tally; `never` is refused by design.\n\n");
        s.push_str("| Number | Call | Class | Native calls reached | Note |\n|---:|---|---|---|---|\n");
        for e in rows {
            let native = if e.native_names.is_empty() { "none".to_string() } else { e.native_names.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(", ") };
            s.push_str(&format!("| {} | `{}` | {} | {} | {} |\n", e.nr, e.name, e.class.name(), native, e.note));
        }
        s
    }

    #[test]
    fn the_document_is_the_table() {
        let want = render();
        if std::env::var_os("UPDATE_LINUX_SYSCALLS_DOC").is_some() {
            std::fs::write(DOC, &want).unwrap();
        }
        let have = std::fs::read_to_string(DOC).unwrap_or_else(|e| panic!("{DOC}: {e}"));
        assert!(have == want, "Documentation/linux-syscalls.md is not the table: UPDATE_LINUX_SYSCALLS_DOC=1 cargo test --release the_document_is_the_table");
    }

    #[test]
    fn every_native_name_is_its_number() {
        for e in TABLE {
            assert_eq!(e.native.len(), e.native_names.len(), "{}", e.name);
            assert!(e.class != Class::Never, "{}: a call refused by design is not in the table", e.name);
        }
    }

    /// Nothing is reached that the table, and so every seccomp profile, does not list.
    /// **Canary (by hand).** Changing a `reach(..)` argument or a `native` list: red.
    #[test]
    fn the_handlers_reach_what_the_table_lists() {
        let src: String = std::fs::read_to_string("../../../crates/core/syscall/src/linux.rs").expect("linux.rs");
        // The native numbers the table lists and no `reach(..)` asks for.
        let unreached: &[(&str, &str, &str)] = &[
            ("exit", "SYS_THREAD_EXIT", "a thread's exit is the runtime's; the in-kernel table asks for SYS_EXIT"),
            ("ppoll", "SYS_SLEEP_UNTIL", "answered by the ring-3 runtime only"),
            ("clone", "SYS_CAP_CLOSE", "the failed child's descriptors are closed after the fork, no reach"),
            ("execve", "SYS_CAP_CLOSE", "the close-on-exec descriptors close through sys_close's own reach"),
            ("execve", "SYS_SPAWN_EX", "the exec hands the image to the scheduler, no native entry"),
            ("execve", "SYS_MO_MAP", "the runtime maps scratch for large contiguous requests"),
            ("execve", "SYS_MO_UNMAP", "the runtime releases its exec scratch"),
            ("execve", "SYS_CAP_INFO", "the ring-3 runtime finds the image's launch grant; the in-kernel exec names it itself"),
        ];
        let mut checked = 0;
        for e in TABLE {
            let mut reached: BTreeSet<String> = BTreeSet::new();
            for h in e.handlers {
                let text = match h.strip_prefix("arm:") {
                    Some(arm) => {
                        let at = src.find(&format!("        nr::{arm} =>")).unwrap_or_else(|| panic!("{}: arm {arm} moved", e.name));
                        let rest = &src[at + 8..];
                        let end = at + 8 + rest.find("\n        nr::").into_iter().chain(rest.find("\n        _ =>")).min().unwrap_or(rest.len());
                        src[at..end].to_string()
                    }
                    None => {
                        let at = src.find(&format!("fn {h}(")).unwrap_or_else(|| panic!("{}: fn {h} moved", e.name));
                        let end = src[at..].find("\n}\n").map_or(src.len(), |x| at + x);
                        src[at..end].to_string()
                    }
                };
                for part in text.split("reach(k::").skip(1) {
                    let n: String = part.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    reached.insert(n);
                }
            }
            let listed: BTreeSet<String> = e.native_names.iter().map(|s| s.to_string()).collect();
            let extra: Vec<_> = reached.difference(&listed).collect();
            assert!(extra.is_empty(), "{}: linux.rs reaches {extra:?}, which the table does not list", e.name);
            for n in listed.difference(&reached) {
                assert!(
                    unreached.iter().any(|u| u.0 == e.name && u.1 == n),
                    "{}: the table lists {n}, which no handler reaches (add the reach or name it in `unreached`)", e.name
                );
            }
            checked += 1;
        }
        assert_eq!(checked, TABLE.len());
    }

    /// **Canary (by hand).** A `reach(k::SYS_YIELD)` added to any other handler: red.
    #[test]
    fn every_reach_belongs_to_a_row_that_lists_it() {
        let src = std::fs::read_to_string("../../../crates/core/syscall/src/linux.rs").expect("linux.rs");
        let mut found = 0;
        for (at, _) in src.match_indices("reach(k::") {
            let head = &src[..at];
            // Comments and the definition's own doc do not count.
            let line_start = head.rfind('\n').map_or(0, |i| i + 1);
            if src[line_start..at].trim_start().starts_with("//") {
                continue;
            }
            let f_at = head.rfind("\nfn ").or_else(|| head.rfind("\npub fn ")).expect("inside a function");
            let tail = &head[f_at + 1..];
            let tail = tail.strip_prefix("pub ").unwrap_or(tail);
            let fname: String = tail["fn ".len()..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            let x: String = src[at + "reach(k::".len()..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
            let owner = if fname == "dispatch_slow" {
                let arm_at = head.rfind("\n        nr::").expect("an arm");
                let arm: String = head[arm_at + "\n        nr::".len()..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                format!("arm:{arm}")
            } else {
                fname
            };
            let ok = TABLE.iter().any(|e| e.handlers.contains(&owner.as_str()) && e.native_names.contains(&x.as_str()));
            assert!(ok, "reach(k::{x}) in `{owner}`: no row names that handler with {x} in its native list");
            found += 1;
        }
        assert!(found > 20, "the scan found only {found} reach calls");
    }

    #[test]
    fn the_runtime_answers_the_tables_numbers() {
        let rt = include_str!("../../../../userspace/lib/linux_rt/src/lib.rs");
        let (_, dispatch) = rt.split_once("    pub fn dispatch(").unwrap();
        let (dispatch, _) = dispatch.split_once("\n    }").unwrap();
        let (_, call) = rt.split_once("    fn call(").unwrap();
        let (call, _) = call.split_once("\n    }").unwrap();
        let frame_calls = dispatch.lines()
            .filter_map(|line| line.trim().strip_prefix("if num == nr::"))
            .map(|tail| tail.split_whitespace().next().unwrap());
        let match_calls = call.lines()
            .filter_map(|line| line.trim().strip_prefix("nr::"))
            .flat_map(|tail| tail.split("nr::"))
            .map(|head| head.split_whitespace().next().unwrap());
        let actual: BTreeSet<_> = frame_calls.chain(match_calls).map(str::to_ascii_lowercase).collect();
        let expected = TABLE.iter().filter(|e| !KERNEL_ONLY.contains(&e.nr))
            .map(|e| e.name.to_string()).collect();
        assert_eq!(actual, expected);
    }
}

#[cfg(test)]
mod unanswered_tally {
    use azos_linux_abi::tally::*;

    /// **Canary.** `tally-unrecorded-canary`: nothing is counted.
    #[test]
    fn the_tally_counts_each_number() {
        let t = Tally::new();
        assert_eq!(t.record(435), 1);
        assert_eq!(t.record(435), 2);
        assert_eq!(t.record(440), 1);
        assert_eq!(t.count(435), 2);
        assert_eq!(t.count(1), 0);
        t.record(10_000);
        t.record(u64::MAX);
        assert_eq!(t.count(NUMBERS as u64 - 1), 2, "numbers past the end share the last slot");
        let mut seen = Vec::new();
        t.for_each(|n, c| seen.push((n, c)));
        assert_eq!(seen, vec![(435, 2), (440, 1), (NUMBERS as u64 - 1, 2)]);
        let lines: Vec<u32> = (1..=40).filter(|&c| worth_a_line(c)).collect();
        assert_eq!(lines, vec![1, 2, 4, 8, 16, 32]);
    }

}

/// The Linux personality's `socket(2)` translation (`azos_linux_abi::net`).
#[cfg(test)]
mod net {
    /// Canaries `socket-proto-ignored-canary` (a stream over UDP becomes TCP) and
    /// `sockaddr-flowinfo-ignored-canary` (flow information dropped, not refused).
    #[test]
    fn socket_kinds() {
        use azos_abi::net::{SockAddr, SocketKind};
        use azos_linux_abi::{errno, net::*};
        for (d, t, p, k) in [
            (AF_INET, SOCK_STREAM, IPPROTO_IP, SocketKind::TCP4),
            (AF_INET, SOCK_STREAM, IPPROTO_TCP, SocketKind::TCP4),
            (AF_INET, SOCK_DGRAM, IPPROTO_UDP, SocketKind::UDP4),
            (AF_INET6, SOCK_STREAM, IPPROTO_IP, SocketKind::TCP6),
            (AF_INET6, SOCK_DGRAM, IPPROTO_IP, SocketKind::UDP6),
            (AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_IP, SocketKind::TCP4),
            (AF_PACKET, SOCK_RAW, 0x0300, SocketKind::RAW),
        ] {
            assert_eq!(socket_kind(d, t, p), Ok(k), "socket({d}, {t:#x}, {p})");
        }
        assert_eq!(socket_kind(AF_INET, SOCK_STREAM, IPPROTO_UDP), Err(errno::EPROTONOSUPPORT));
        assert_eq!(socket_kind(AF_INET, SOCK_DGRAM, IPPROTO_TCP), Err(errno::EPROTONOSUPPORT));
        assert_eq!(socket_kind(AF_INET, SOCK_RAW, IPPROTO_IP), Err(errno::EINVAL));
        assert_eq!(socket_kind(AF_INET, SOCK_STREAM | 0x100, IPPROTO_IP), Err(errno::EINVAL));
        assert_eq!(socket_kind(AF_PACKET, SOCK_DGRAM, 0), Err(errno::EINVAL));
        assert_eq!(socket_kind(1, SOCK_STREAM, 0), Err(errno::EAFNOSUPPORT), "AF_UNIX");

        let mut sin = [0u8; SOCKADDR_IN_LEN];
        sin[0..2].copy_from_slice(&(AF_INET as u16).to_le_bytes());
        sin[2..4].copy_from_slice(&8080u16.to_be_bytes());
        sin[4..8].copy_from_slice(&[10, 0, 2, 15]);
        let a = sockaddr_from_linux(&sin).unwrap();
        assert_eq!(a, SockAddr::v4([10, 0, 2, 15], 8080));
        let mut out = [0u8; SOCKADDR_IN6_LEN];
        assert_eq!(sockaddr_to_linux(&a, &mut out), SOCKADDR_IN_LEN);
        assert_eq!(&out[..SOCKADDR_IN_LEN], &sin);

        let ip6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xAB, 0xCD];
        let mut sin6 = [0u8; SOCKADDR_IN6_LEN];
        sin6[0..2].copy_from_slice(&(AF_INET6 as u16).to_le_bytes());
        sin6[2..4].copy_from_slice(&443u16.to_be_bytes());
        sin6[8..24].copy_from_slice(&ip6);
        sin6[24..28].copy_from_slice(&5u32.to_ne_bytes());
        let b = sockaddr_from_linux(&sin6).unwrap();
        assert_eq!(b, SockAddr::v6_scoped(ip6, 443, 5), "sin6_scope_id is the scope id");
        assert_eq!(sockaddr_to_linux(&b, &mut out), SOCKADDR_IN6_LEN);
        assert_eq!(out, sin6);
        assert_eq!(sockaddr_from_linux(&sin6[..SOCKADDR_IN6_LEN - 1]), Err(errno::EINVAL));
        let mut flow = sin6;
        flow[7] = 1;
        assert_eq!(sockaddr_from_linux(&flow), Err(errno::EINVAL), "flow information has no native word");
        assert_eq!(sockaddr_from_linux(&sin[..SOCKADDR_IN_LEN - 1]), Err(errno::EINVAL));
        sin[0] = 1;
        assert_eq!(sockaddr_from_linux(&sin), Err(errno::EAFNOSUPPORT));
    }
}

/// Both personalities build their descriptor tables from `azos_linux_abi::startup`.
#[cfg(test)]
mod startup_fds {
    use azos_abi::ushell::{Role, RoleEntry, SPAWN_F_CONSOLE_IN};
    use azos_linux_abi::startup::{fd_of, fds_from_roles, role_of, FdSource};

    #[test]
    fn role_number_round_trips() {
        assert_eq!([Role::In, Role::Out, Role::Log].map(fd_of), [Some(0), Some(1), Some(2)]);
        assert_eq!(fd_of(Role::Console), None);
        assert_eq!(fd_of(Role::Dir), None, "a directory is no descriptor");
        assert_eq!(fd_of(Role::Grant(4)), Some(7));
        for fd in 0..11 {
            assert_eq!(role_of(fd).and_then(fd_of), Some(fd));
        }
        assert_eq!(role_of(3 + azos_abi::ushell::ROLE_GRANTS as usize), None);
    }

    /// Mutants `move-list-grows`, `move-list-counts-refused`.
    #[test]
    fn move_list_stops_at_capacity() {
        use azos_abi::error::Status;
        use azos_abi::ushell::Move;
        let mut moves = azos_linux_abi::startup::MoveList::<4>::new();
        assert!(moves.as_slice().is_empty());
        for handle in 1..=4 {
            assert_eq!(moves.push(Move::handle(Role::Grant(handle as u8), handle)), Ok(()));
        }
        for _ in 0..2 {
            assert_eq!(moves.push(Move::console()), Err(Status::TableFull));
            assert_eq!(moves.as_slice().iter().map(|m| m.handle).collect::<Vec<_>>(), [1, 2, 3, 4], "the refused one changed the list");
        }
    }

    mod lx_spawn_carries_the_cwd_subtree_only {
        use super::*;

        #[test]
        fn cwd_authority() {
            use azos_abi::cap::DirRights;
            use azos_linux_abi::startup::{cwd_move, CwdDir};
            let resolve = |_: &[u8]| Ok::<_, ()>(CwdDir { handle: 1, rights: DirRights::VIEW, relative: b"fat/work\0" });
            let m = cwd_move(b"/fat/work\0", resolve, |dir| {
                assert_eq!(dir.relative, b"fat/work\0");
                assert_eq!((dir.handle, dir.rights), (1, DirRights::VIEW));
                Ok((17, DirRights::WORK))
            }).unwrap().unwrap();
            assert_eq!(m.role(), Some(Role::Dir));
            assert_eq!(m.handle, 17);
            assert_eq!(m.perms, DirRights::WORK.bits(), "the rights of the handle that travels");
            assert!(!m.same_rights());
            let here = |_: &[u8]| Ok::<_, ()>(CwdDir { handle: 5, rights: DirRights::VIEW, relative: b"" });
            let m = cwd_move(b"/fat/work\0", here, |_| panic!("the inherited directory is minted again")).unwrap().unwrap();
            assert_eq!((m.handle, m.perms), (5, DirRights::VIEW.bits()));
            assert_eq!(cwd_move::<()>(b"/\0", |_| panic!("root resolved"), |_| panic!("root lent")), Ok(None));
            assert_eq!(cwd_move(b"/fat/work\0", resolve, |_| Err(())), Err(()));
        }
    }

    #[test]
    fn linux_string_page_limit() {
        use azos_linux_abi::startup::string_count;
        for page in [4096, 16384, 65536] {
            let mut s = vec![b'x'; 32 * page];
            assert_eq!(string_count(&s, page), None);
            *s.last_mut().unwrap() = 0;
            assert_eq!(string_count(&s, page), Some(1));
            s.push(0);
            assert_eq!(string_count(&s, page), Some(2));
            s[32 * page - 1] = b'x';
            assert_eq!(string_count(&s, page), None);
        }
    }

    mod three_hundred_args_and_an_overflowing_count {
        use super::*;

        #[test]
        fn linux_stack_counts() {
            use azos_linux_abi::{initial_stack_size, layout_initial_stack};
            let args = b"a\0".repeat(300);
            let env = b"HOME=/fat\0";
            let size = initial_stack_size(300, 1, args.len() + env.len()).unwrap();
            let mut out = vec![0; size];
            let base = 0x10000;
            let sp = layout_initial_stack(&mut out, base, &args, 300, env, 1, &[19; 16], &Default::default()).unwrap();
            let word = |n: usize| {
                let at = (sp - base) as usize + n * 8;
                u64::from_le_bytes(out[at..at + 8].try_into().unwrap())
            };
            assert_eq!(word(0), 300);
            assert_eq!(word(300) - word(1), 598);
            assert_eq!(word(301), 0);
            let at = (word(302) - base) as usize;
            assert_eq!(&out[at..at + env.len()], env);
            assert_eq!(word(303), 0);
            assert!(initial_stack_size(usize::MAX / 8 + 1, 0, 0).is_none());
        }
    }

    /// The fd follows the role, not its slot.
    /// **Canary.** `role-index-as-fd-canary` (`azos_abi`): `Out` at slot 0 is not found; fd 1 falls to the console.
    #[test]
    fn the_roles_number_as_linux_reads_them() {
        let mut roles = [RoleEntry::default(); 8];
        roles[0] = RoleEntry::new(Role::Out, 0x20);
        roles[1] = RoleEntry::new(Role::Console, 0);
        roles[2] = RoleEntry::new(Role::Grant(4), 0x70);
        roles[5] = RoleEntry::new(Role::In, 0x10);
        roles[6] = RoleEntry::new(Role::Grant(12), 0x90);
        let fds = fds_from_roles(&roles, 0);
        assert_eq!(fds[0], FdSource::Handle(0x10));
        assert_eq!(fds[1], FdSource::Handle(0x20), "a lent Out is not the console");
        assert_eq!(fds[2], FdSource::Console, "the console, lent, takes the Log no handle took");
        assert_eq!(fds[7], FdSource::Handle(0x70));
        assert_eq!(fds[15], FdSource::Handle(0x90));
        assert!(fds[3..7].iter().all(|f| *f == FdSource::Closed));
        // Console input lent, no `In`: 0 is the console; without the console
        // role, 1 and 2 stay closed.
        let mut roles = [RoleEntry::default(); 8];
        roles[0] = RoleEntry::new(Role::Out, 0x20);
        let fds = fds_from_roles(&roles, SPAWN_F_CONSOLE_IN);
        assert_eq!((fds[0], fds[1], fds[2]), (FdSource::Console, FdSource::Handle(0x20), FdSource::Closed));
        // The console program: the console lent and input lent, 0..=2 the console.
        let mut roles = [RoleEntry::default(); 8];
        roles[0] = RoleEntry::new(Role::Console, 0);
        let fds = fds_from_roles(&roles, SPAWN_F_CONSOLE_IN);
        assert!(fds[..3].iter().all(|f| *f == FdSource::Console));
        assert!(fds[3..].iter().all(|f| *f == FdSource::Closed));
        // Nothing lent, nothing flagged: everything closed.
        assert!(fds_from_roles(&[RoleEntry::default(); 8], 0).iter().all(|f| *f == FdSource::Closed));
    }
}

#[cfg(test)]
mod thread_ids {
    /// The native ABI has no thread id, so the personality numbers `clone`d threads by the stack they run on.
    /// **Canary** `gettid-is-pid-canary`: every thread answered as the first, red.
    #[test]
    fn a_thread_is_named_by_the_stack_it_runs_on() {
        use azos_linux_abi::tid::ThreadIds;
        const PID: i32 = 40;
        let first_top = 0x7fff_0000u64;
        let mut t = ThreadIds::<4>::new();
        assert_eq!(t.of_sp(PID, first_top, first_top - 0x200), PID, "only the first thread");
        let a = t.add(PID, 0x4000_0000).expect("a slot");
        let b = t.add(PID, 0x8000_0000).expect("a slot");
        assert_eq!((a, b), (PID + 1, PID + 2));
        assert_ne!(a, PID);
        assert_eq!(t.of_sp(PID, first_top, 0x4000_0000 - 0x80), a, "on a's stack");
        assert_eq!(t.of_sp(PID, first_top, 0x8000_0000 - 0x80), b, "on b's stack, above the first thread's");
        assert_eq!(t.of_sp(PID, first_top, first_top - 0x80), PID, "the first thread, between the two");
        assert_eq!(t.of_sp(PID, first_top, 0x9000_0000), PID, "above every stack: nobody's but the process's");
        t.set_handle(PID, a, 0x2400_0007);
        assert!(t.contains(PID, a) && t.contains(PID, b));
        assert!(!t.contains(PID, PID) && !t.contains(PID, PID + 3), "the first thread and a free slot are not clone's");
        assert_eq!(t.remove(PID, a), Some(0x2400_0007), "its handle, for the runtime to close");
        assert_eq!(t.remove(PID, a), None, "once");
        assert_eq!(t.of_sp(PID, first_top, 0x4000_0000 - 0x80), PID, "a's stack is no thread's now");
        assert_eq!(t.add(PID, 0x5000_0000), Some(a), "the id is free again");
        assert_eq!(t.add(PID, 0), None, "a thread has a stack");
        assert_eq!(t.add(PID, 0x6000_0000), Some(PID + 3));
        assert_eq!(t.add(PID, 0x6100_0000), Some(PID + 4));
        assert_eq!(t.add(PID, 0x6200_0000), None, "full");
        t.clear();
        assert!(!t.contains(PID, b));
    }
}
