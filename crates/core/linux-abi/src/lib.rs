// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pure half of the Linux personality: no kernel state.
//! Paired with `crates/core/syscall/src/linux.rs`. A task with `abi = "linux"` traps with Linux syscall numbers in `a7` / `x8`.
//! riscv64 and aarch64 share the asm-generic table. Numbers and layouts are musl's (MIT: `arch/generic/bits/syscall.h.in`, `arch/*/bits/*.h`), not Linux uapi.
//! Seccomp runs after translation, so a Linux image's profile lists the native numbers [`native_reach`] reports for its calls.
#![no_std]
#![forbid(unsafe_code)]


/// ISA a layout is for. The asm-generic syscall table is shared. A few layouts and flag values are not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    Riscv64,
    Aarch64,
}

impl Arch {
    /// Asm-generic layouts of the ISA this crate is compiled for. `None` on x86_64: that ABI is not asm-generic (only [`x86_64`] speaks it), so the in-kernel table cannot translate it.
    /// On the host this is riscv64. Host tests pass the ISA themselves.
    pub const fn native() -> Option<Self> {
        Self::of_target(
            cfg!(any(target_os = "none", target_os = "azos")),
            cfg!(target_arch = "riscv64"),
            cfg!(target_arch = "aarch64"),
        )
    }

    /// [`Self::native`] for a target's cfgs. `bare_metal` is `target_os = "none"` (the kernel) or `"azos"` (a ring-3 image).
    pub const fn of_target(bare_metal: bool, riscv64: bool, aarch64: bool) -> Option<Self> {
        if !bare_metal {
            Some(Arch::Riscv64)
        } else if aarch64 {
            Some(Arch::Aarch64)
        } else if riscv64 || cfg!(feature = "x86-in-kernel-table-canary") {
            Some(Arch::Riscv64)
        } else {
            None
        }
    }
}

/// Whether this kernel can run a Linux task. The personality is on (Kconfig `PERSONALITY_LINUX`), and the task is hosted by the ring-3 runtime (`runtime`, Kconfig `PERSONALITY_LINUX_RUNTIME`) or translated by the in-kernel table (`native`, [`Arch::native`], which needs that ISA's asm-generic layouts).
/// Otherwise a Linux-row spawn is refused. It is never translated with another ISA's layouts.
pub const fn linux_task_runs(abi: bool, runtime: bool, native: Option<Arch>) -> bool {
    abi && (runtime || native.is_some())
}

mod table;
pub use table::{native_reach, nr, number_of, Class, Syscall, TABLE};
pub mod tally;
pub mod net;

/// Linux errno values (the generic table).
pub mod errno {
    pub const EPERM: i64 = 1;
    pub const ENOENT: i64 = 2;
    pub const ESRCH: i64 = 3;
    pub const EINTR: i64 = 4;
    pub const EIO: i64 = 5;
    pub const E2BIG: i64 = 7;
    pub const EBADF: i64 = 9;
    pub const ECHILD: i64 = 10;
    pub const EAGAIN: i64 = 11;
    pub const ENOMEM: i64 = 12;
    pub const EACCES: i64 = 13;
    pub const EFAULT: i64 = 14;
    pub const EBUSY: i64 = 16;
    pub const EEXIST: i64 = 17;
    pub const ENOTDIR: i64 = 20;
    pub const EISDIR: i64 = 21;
    pub const EINVAL: i64 = 22;
    pub const EMFILE: i64 = 24;
    pub const ENOTTY: i64 = 25;
    pub const ENOSPC: i64 = 28;
    pub const ESPIPE: i64 = 29;
    pub const EROFS: i64 = 30;
    pub const EPIPE: i64 = 32;
    pub const ERANGE: i64 = 34;
    pub const ENAMETOOLONG: i64 = 36;
    pub const ENOSYS: i64 = 38;
    pub const ENOTEMPTY: i64 = 39;
    pub const EDEADLK: i64 = 35;
    pub const ENOEXEC: i64 = 8;
    pub const ENODEV: i64 = 19;
    pub const EMSGSIZE: i64 = 90;
    pub const EDQUOT: i64 = 122;
    pub const ETIMEDOUT: i64 = 110;
    pub const ECANCELED: i64 = 125;
    pub const EPROTONOSUPPORT: i64 = 93;
    pub const EAFNOSUPPORT: i64 = 97;
    pub const EXDEV: i64 = 18;
    pub const EFBIG: i64 = 27;
    pub const ELOOP: i64 = 40;
    pub const ECONNRESET: i64 = 104;
    pub const EHOSTUNREACH: i64 = 113;
    pub const ENOTRECOVERABLE: i64 = 131;
}

/// Linux errno of every native [`Status::ALL`](azos_abi::error::Status::ALL), in that order. The length matches `ALL`. The assertion below fails the build until a new status has a row.
/// `Refused` is the generic refusal. [`errno_from_native`] uses the caller's errno, or `EPERM` when the caller has none. An unresolved capability, or an endpoint destroyed under the call, is a bad descriptor. A missing right or a topology refusal is `EACCES`. A safety, containment or integrity refusal is `EPERM`. A serving task that died is `EPIPE`, and raises `SIGPIPE`, the same as a broken pipe. A refusal a retry can clear is `EAGAIN`. End of stream is a clean end on a call that has one ([`read_from_native`]). A result a Linux program has no name for is `EIO`.
pub const STATUS_ERRNO: [(azos_abi::error::Status, i64); azos_abi::error::Status::ALL.len()] = {
    use azos_abi::error::Status as N;
    use errno::*;
    [
        (N::Refused, EPERM),
        (N::Invalid, EINVAL),
        (N::Fault, EFAULT),
        (N::Unsupported, ENOSYS),
        (N::NoMemory, ENOMEM),
        (N::Again, EAGAIN),
        (N::Busy, EBUSY),
        (N::Interrupted, EINTR),
        (N::TimedOut, ETIMEDOUT),
        (N::Canceled, ECANCELED),
        (N::Deadline, ETIMEDOUT),
        (N::Deadlock, EDEADLK),
        (N::Quota, EDQUOT),
        (N::AbiVersion, ENOEXEC),
        (N::BadHandle, EBADF),
        (N::CapKind, EBADF),
        (N::CapPerms, EACCES),
        (N::CapStale, EBADF),
        (N::Revoked, EBADF),
        (N::TableFull, EMFILE),
        (N::Denied, EACCES),
        (N::NotOwner, EPERM),
        (N::NotFound, ENOENT),
        (N::Exists, EEXIST),
        (N::NotDir, ENOTDIR),
        (N::IsDir, EISDIR),
        (N::NotEmpty, ENOTEMPTY),
        (N::NameTooLong, ENAMETOOLONG),
        (N::NoSpace, ENOSPC),
        (N::ReadOnly, EROFS),
        (N::Io, EIO),
        (N::NoDevice, ENODEV),
        (N::BrokenPipe, EPIPE),
        (N::Eof, EIO),
        (N::Purged, EIO),
        (N::NoTask, ESRCH),
        (N::NotChild, ECHILD),
        (N::PeerDied, EPIPE),
        (N::NoSenders, EPIPE),
        (N::Over, EIO),
        (N::MsgForm, EIO),
        (N::RtProxy, EIO),
        (N::Admission, EAGAIN),
        (N::Topology, EACCES),
        (N::Safety, EPERM),
        (N::Auth, EPERM),
        (N::Replay, EPERM),
        (N::Signature, EPERM),
        (N::Rollback, EPERM),
        (N::MessageTooLong, EMSGSIZE),
        (N::Medium, EIO),
        (N::DataCheck, EIO),
        (N::IsaFeature, ENOSYS),
        (N::Contained, EPERM),
        (N::CrossDevice, EXDEV),
        (N::FileTooLarge, EFBIG),
        (N::LinkLoop, ELOOP),
        (N::PeerReset, ECONNRESET),
        (N::Unreachable, EHOSTUNREACH),
        (N::TooDeep, EMFILE),
        (N::NotRecoverable, ENOTRECOVERABLE),
        (N::PeerLost, ETIMEDOUT),
    ]
};

const _: () = {
    let all = azos_abi::error::Status::ALL;
    let mut i = 0;
    while i < all.len() {
        assert!(STATUS_ERRNO[i].0 as i64 == all[i] as i64, "STATUS_ERRNO is not in Status::ALL order");
        i += 1;
    }
};

/// The Linux errno of a native status.
#[inline]
pub const fn errno_of_status(s: azos_abi::error::Status) -> i64 {
    STATUS_ERRNO[s.index()].1
}

/// A native return as a Linux one. Non-negative values pass through. Native `-1`, the generic refusal, becomes `-generic`. The caller picks the meaning: `ENOENT` for an open, `EIO` for a read.
/// Every other status uses its [`STATUS_ERRNO`] row. A negative word that is not a status becomes `-EIO`. It is not passed through.
pub fn errno_from_native(ret: i64, generic: i64) -> i64 {
    if ret >= 0 {
        return ret;
    }
    if ret == -1 {
        return -generic;
    }
    match azos_abi::error::Status::from_syscall_ret(ret) {
        Some(s) => -errno_of_status(s),
        None if cfg!(feature = "errno-passthrough-canary") => ret,
        None => -errno::EIO,
    }
}

/// A native mapping call as `mmap` answers it. The manual page has `ENOMEM` for every limit: a spent budget and a full table
/// of memory objects too, not the `EDQUOT` and `EMFILE` of [`STATUS_ERRNO`].
pub fn map_from_native(ret: i64) -> i64 {
    use azos_abi::error::Status as N;
    match N::from_syscall_ret(ret) {
        Some(N::Quota | N::TableFull) => -errno::ENOMEM,
        _ => errno_from_native(ret, errno::ENOMEM),
    }
}

/// A native answer whose only failure is a user copy's, as Linux answers it: `EFAULT`, whatever kept the page out (no frame, a
/// failed read-back, a stop). `Again`, a futex word that did not match, is the one other answer.
pub fn copy_from_native(ret: i64) -> i64 {
    use azos_abi::error::Status as N;
    match N::from_syscall_ret(ret) {
        _ if ret >= 0 => ret,
        Some(N::Again) => -errno::EAGAIN,
        _ => -errno::EFAULT,
    }
}

/// A native read as a Linux read. `Eof` is a clean end, 0. Anything else goes through [`errno_from_native`].
pub fn read_from_native(ret: i64, generic: i64) -> i64 {
    if ret == azos_abi::error::Status::Eof.to_syscall_ret() {
        return 0;
    }
    errno_from_native(ret, generic)
}

/// Open flags (`openat`'s `flags`).
pub mod oflag {
    pub const O_ACCMODE: u64 = 0o3;
    pub const O_CREAT: u64 = 0o100;
    pub const O_EXCL: u64 = 0o200;
    pub const O_NOCTTY: u64 = 0o400;
    pub const O_TRUNC: u64 = 0o1000;
    pub const O_APPEND: u64 = 0o2000;
    pub const O_NONBLOCK: u64 = 0o4000;
    pub const O_CLOEXEC: u64 = 0o2000000;
    /// `O_DIRECTORY` differs: 0o200000 on asm-generic (riscv64), 0o40000 on aarch64 (musl `arch/aarch64/bits/fcntl.h`).
    pub const fn o_directory(arch: super::Arch) -> u64 {
        match arch {
            super::Arch::Riscv64 => 0o200000,
            super::Arch::Aarch64 => 0o40000,
        }
    }
    /// `O_LARGEFILE`: implied on a 64-bit kernel, accepted and ignored.
    pub const fn o_largefile(arch: super::Arch) -> u64 {
        match arch {
            super::Arch::Riscv64 => 0o100000,
            super::Arch::Aarch64 => 0o400000,
        }
    }
    /// `O_NOFOLLOW`: FAT32 has no symbolic links, so it is always honoured.
    pub const fn o_nofollow(arch: super::Arch) -> u64 {
        match arch {
            super::Arch::Riscv64 => 0o400000,
            super::Arch::Aarch64 => 0o100000,
        }
    }
}

/// What an `openat` asks for, in the native vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenReq {
    /// The native open's flags.
    pub native: azos_abi::fs::OpenFlags,
    /// `O_DIRECTORY`: only a directory may be opened.
    pub directory: bool,
    /// `O_NONBLOCK` (kept on the descriptor; only pipes honour it).
    pub nonblock: bool,
}

/// Linux open flags as native ones. `None` when the native open cannot honour a flag: `O_EXCL` would be silently ignored, and access mode 3 is not a mode. The caller returns `-EINVAL`.
/// Canary `append-maps-to-truncate-canary`: `O_APPEND` becomes `TRUNCATE`, so an appending writer wipes the file.
pub fn open_flags(flags: u64, arch: Arch) -> Option<OpenReq> {
    use azos_abi::fs::OpenFlags as F;
    use oflag::*;
    let known = O_ACCMODE | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND | O_NONBLOCK
        | O_CLOEXEC | o_directory(arch) | o_largefile(arch) | o_nofollow(arch);
    if flags & !known != 0 || flags & O_ACCMODE == 3 || flags & O_EXCL != 0 {
        return None;
    }
    let append = if cfg!(feature = "append-maps-to-truncate-canary") { F::TRUNCATE } else { F::APPEND };
    let mut native = match flags & O_ACCMODE {
        0 => F::READ,
        1 => F::WRITE,
        _ => F::READ_WRITE,
    };
    for (linux, bit) in [(O_CREAT, F::CREATE), (O_TRUNC, F::TRUNCATE), (O_APPEND, append)] {
        if flags & linux != 0 {
            native = native | bit;
        }
    }
    Some(OpenReq {
        native,
        directory: flags & o_directory(arch) != 0,
        nonblock: flags & O_NONBLOCK != 0,
    })
}

/// File type bits of `st_mode`.
pub mod mode {
    pub const S_IFIFO: u32 = 0o010000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFREG: u32 = 0o100000;
    pub const S_IFMT: u32 = 0o170000;
}

/// `linux_dirent64::d_type` for a directory.
pub const DT_DIR: u8 = 4;
/// `linux_dirent64::d_type` for a regular file.
pub const DT_REG: u8 = 8;

/// The fields of `struct stat` the personality fills.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u32,
    pub size: i64,
    pub blksize: i32,
    pub blocks: i64,
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
    pub rdev: u64,
}

/// `sizeof(struct stat)` on riscv64 and aarch64 (asm-generic layout).
pub const STAT_SIZE: usize = 128;

/// A filesystem size as `st_size`, saturated. A huge value from a ring-3 server must not overflow the arithmetic that follows.
/// Canary `stat-size-wrap-canary`: the plain cast and the unchecked sum.
pub fn size_word(size: u64) -> i64 {
    if cfg!(feature = "stat-size-wrap-canary") {
        return size as i64;
    }
    i64::try_from(size).unwrap_or(i64::MAX)
}

/// `st_blocks`: the 512-byte blocks of `size`, rounded up. Never negative and never an overflow.
pub fn blocks_512(size: i64) -> i64 {
    if cfg!(feature = "stat-size-wrap-canary") {
        return (size + 511) / 512;
    }
    size.max(0).saturating_add(511) / 512
}

/// `st_mode` of a native record. Type bits come from `kind`. Permission bits come from `rights`, and owner, group, and other all get the same bits. There are no users.
/// `READ` is `r`. `WRITE` is the owner's `w`. A directory that can be read can be searched (`x`).
pub fn mode_of(kind: azos_abi::fs::NodeKind, rights: azos_abi::cap::CapPerms) -> u32 {
    use azos_abi::cap::CapPerms;
    use azos_abi::fs::NodeKind;
    let read = rights.contains(CapPerms::READ);
    let ty = match kind {
        NodeKind::File => mode::S_IFREG,
        NodeKind::Dir => mode::S_IFDIR,
        NodeKind::Stream => mode::S_IFCHR,
        // A kind the personality has no Linux type for carries no type bits.
        _ => 0,
    };
    let r = if read { 0o444 } else { 0 };
    let w = if rights.contains(CapPerms::WRITE) { 0o200 } else { 0 };
    let x = if read && kind == NodeKind::Dir { 0o111 } else { 0 };
    ty | r | w | x
}

impl Stat {
    /// `struct stat` for native record `n` (`NODE_STATAT`), inode `ino` on device `dev`. One link, no owner, size saturated, blocks in 512-byte units.
    pub fn from_native(n: &azos_abi::fs::Stat, dev: u64, ino: u64) -> Stat {
        let size = size_word(n.size);
        Stat {
            dev,
            ino,
            mode: mode_of(n.kind, n.rights),
            nlink: 1,
            size,
            blksize: 512,
            blocks: blocks_512(size),
            atime: n.atime as i64,
            mtime: n.mtime as i64,
            ctime: n.ctime as i64,
            rdev: 0,
        }
    }

    /// Asm-generic `struct stat` (musl `arch/{riscv64,aarch64}/bits/stat.h`): dev@0 ino@8 mode@16 nlink@20 uid@24 gid@28 rdev@32 size@48 blksize@56 blocks@64 atime@72 mtime@88 ctime@104, nanoseconds after each time.
    pub fn to_bytes(&self) -> [u8; STAT_SIZE] {
        let mut b = [0u8; STAT_SIZE];
        b[0..8].copy_from_slice(&self.dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.ino.to_le_bytes());
        b[16..20].copy_from_slice(&self.mode.to_le_bytes());
        b[20..24].copy_from_slice(&self.nlink.to_le_bytes());
        // uid and gid stay 0. This kernel has no users.
        b[32..40].copy_from_slice(&self.rdev.to_le_bytes());
        b[48..56].copy_from_slice(&self.size.to_le_bytes());
        b[56..60].copy_from_slice(&self.blksize.to_le_bytes());
        b[64..72].copy_from_slice(&self.blocks.to_le_bytes());
        b[72..80].copy_from_slice(&self.atime.to_le_bytes());
        b[88..96].copy_from_slice(&self.mtime.to_le_bytes());
        b[104..112].copy_from_slice(&self.ctime.to_le_bytes());
        b
    }
}

/// Write one `linux_dirent64` at the start of `out`: d_ino u64, d_off i64, d_reclen u16, d_type u8, the name and its NUL, padded to 8 bytes.
/// Returns the record length, or `None` if it does not fit.
pub fn encode_dirent64(out: &mut [u8], ino: u64, off: i64, d_type: u8, name: &[u8]) -> Option<usize> {
    let reclen = (19 + name.len() + 1 + 7) & !7;
    if reclen > out.len() || reclen > u16::MAX as usize {
        return None;
    }
    out[..reclen].fill(0);
    out[0..8].copy_from_slice(&ino.to_le_bytes());
    out[8..16].copy_from_slice(&off.to_le_bytes());
    out[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
    out[18] = d_type;
    out[19..19 + name.len()].copy_from_slice(name);
    Some(reclen)
}

/// ioctl requests (asm-generic `ioctls.h`, as musl spells them).
pub mod ioctl {
    pub const TCGETS: u64 = 0x5401;
    pub const TCSETS: u64 = 0x5402;
    pub const TCSETSW: u64 = 0x5403;
    pub const TCSETSF: u64 = 0x5404;
    pub const TIOCGPGRP: u64 = 0x540F;
    pub const TIOCSPGRP: u64 = 0x5410;
    pub const TIOCGWINSZ: u64 = 0x5413;
    pub const TIOCSWINSZ: u64 = 0x5414;
}

/// Console `struct winsize`: rows, cols, then two zeros. The console has no size probe. The shell takes COLUMNS and LINES as 80 and 24, and this is that answer.
pub fn winsize_bytes(rows: u16, cols: u16) -> [u8; 8] {
    let mut b = [0u8; 8];
    b[0..2].copy_from_slice(&rows.to_le_bytes());
    b[2..4].copy_from_slice(&cols.to_le_bytes());
    b
}

/// Bytes of the kernel `struct termios` that `TCGETS` writes: four flag words, `c_line`, `c_cc[19]`. musl's own `struct termios` is larger. The kernel writes only this prefix.
pub const TERMIOS_SIZE: usize = 36;

/// Termios the personality reports for the console. Cooked, so a program can act on it: `ICANON | ECHO | ISIG`, `ICRNL`, `OPOST | ONLCR`, `B115200 | CS8 | CREAD`, and the usual control characters.
/// `TCSETS*` is accepted and changes nothing. The native shell owns the line discipline.
pub fn termios_bytes() -> [u8; TERMIOS_SIZE] {
    const ICRNL: u32 = 0o400;
    const OPOST: u32 = 0o1;
    const ONLCR: u32 = 0o4;
    const B115200: u32 = 0o010002;
    const CS8: u32 = 0o60;
    const CREAD: u32 = 0o200;
    const ISIG: u32 = 0o1;
    const ICANON: u32 = 0o2;
    const ECHO: u32 = 0o10;
    let mut b = [0u8; TERMIOS_SIZE];
    b[0..4].copy_from_slice(&ICRNL.to_le_bytes());
    b[4..8].copy_from_slice(&(OPOST | ONLCR).to_le_bytes());
    b[8..12].copy_from_slice(&(B115200 | CS8 | CREAD).to_le_bytes());
    b[12..16].copy_from_slice(&(ISIG | ICANON | ECHO).to_le_bytes());
    // c_line stays 0. c_cc: VINTR ^C, VQUIT ^\, VERASE DEL, VKILL ^U, VEOF ^D, VTIME 0, VMIN 1.
    let cc = &mut b[17..36];
    cc[0] = 3;
    cc[1] = 0x1c;
    cc[2] = 0x7f;
    cc[3] = 0x15;
    cc[4] = 4;
    cc[5] = 0;
    cc[6] = 1;
    b
}

/// `sizeof(struct utsname)`: six 65-byte fields.
pub const UTSNAME_SIZE: usize = 390;

/// A thread's CPU set, as `sched_getaffinity` writes it. Bit `n` of word `n / 64` is CPU `n`. A `pin` of `-1` means none, so the set is every CPU the scheduler walks (`online` is that prefix). Any other pin is that one CPU.
/// Bits past `WORDS * 64` are dropped.
pub fn cpu_set<const WORDS: usize>(pin: i8, online: usize) -> [u64; WORDS] {
    let mut set = [0u64; WORDS];
    let cpus = match usize::try_from(pin) {
        Ok(p) => p..p + 1,
        Err(_) => 0..online,
    };
    for c in cpus.filter(|&c| c < WORDS * 64) {
        set[c / 64] |= 1 << (c % 64);
    }
    set
}

/// `struct utsname`: sysname, nodename, release, version, machine, domainname. `release` is shaped like a Linux version because musl parses it. The string names this personality, not a Linux kernel.
pub fn utsname_bytes(arch: Arch, nodename: &[u8]) -> [u8; UTSNAME_SIZE] {
    let mut b = [0u8; UTSNAME_SIZE];
    let mut put = |field: usize, s: &[u8]| {
        let n = s.len().min(64);
        b[field * 65..field * 65 + n].copy_from_slice(&s[..n]);
    };
    put(0, b"Linux");
    put(1, nodename);
    put(2, b"6.1.0-azos-personality");
    put(3, b"#1 AzOS");
    put(4, match arch {
        Arch::Riscv64 => b"riscv64".as_slice(),
        Arch::Aarch64 => b"aarch64".as_slice(),
    });
    put(5, b"(none)");
    b
}

/// Signal delivery frames, default actions, and the console line discipline.
pub mod signal;

/// Signals as native stops (`SYS_STOP`'s how and reason), and back.
pub mod stop;

/// The descriptors 0..=7 of a Linux task from the roles its spawn lent.
pub mod startup;

/// A native exit note as Linux sees it: the signal, `128 + n`, the wait status.
pub mod exit_status;

/// The robust futex list walked at a thread's exit.
pub mod robust;

/// Entropy for Linux process startup and `getrandom(2)`.
pub mod random;

/// `readv`/`writev` as one transfer each: the iovec walk.
pub mod iov;

/// Linux thread ids, the personality's own (the native ABI numbers no thread).
pub mod tid;

/// The Linux vDSO object: its shape and its place in the address space.
pub mod vdso;

/// The ring-3 runtime's x86-64 face: call numbers, argument registers, and the result layouts that differ from the asm-generic ones.
pub mod x86_64;

/// Signal numbers and `rt_sigprocmask` operations. These signals exist only inside the Linux compartment.
pub mod sig {
    pub const SIGINT: u64 = 2;
    pub const SIGKILL: u64 = 9;
    pub const SIGPIPE: u64 = 13;
    pub const SIGTERM: u64 = 15;
    pub const SIGCHLD: u64 = 17;
    pub const SIGSTOP: u64 = 19;
    /// Highest signal number (`_NSIG - 1`).
    pub const NSIG_MAX: u64 = 64;
    pub const SIG_BLOCK: u64 = 0;
    pub const SIG_UNBLOCK: u64 = 1;
    pub const SIG_SETMASK: u64 = 2;
    /// `SIG_DFL` / `SIG_IGN` as handler values.
    pub const SIG_DFL: u64 = 0;
    pub const SIG_IGN: u64 = 1;
}

/// Kernel `struct sigaction` for `rt_sigaction`: handler, flags, restorer, and a 64-bit mask. aarch64 has `SA_RESTORER`. riscv64 does not, so that word is absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KSigaction {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl KSigaction {
    /// Bytes of the structure on `arch`.
    pub const fn size(arch: Arch) -> usize {
        match arch {
            Arch::Riscv64 => 24,
            Arch::Aarch64 => 32,
        }
    }

    pub fn to_bytes(&self, arch: Arch) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&self.handler.to_le_bytes());
        b[8..16].copy_from_slice(&self.flags.to_le_bytes());
        match arch {
            Arch::Riscv64 => b[16..24].copy_from_slice(&self.mask.to_le_bytes()),
            Arch::Aarch64 => {
                b[16..24].copy_from_slice(&self.restorer.to_le_bytes());
                b[24..32].copy_from_slice(&self.mask.to_le_bytes());
            }
        }
        b
    }

    pub fn from_bytes(b: &[u8], arch: Arch) -> Option<Self> {
        if b.len() < Self::size(arch) {
            return None;
        }
        let u = |at: usize| {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[at..at + 8]);
            u64::from_le_bytes(w)
        };
        Some(match arch {
            Arch::Riscv64 => Self { handler: u(0), flags: u(8), restorer: 0, mask: u(16) },
            Arch::Aarch64 => Self { handler: u(0), flags: u(8), restorer: u(16), mask: u(24) },
        })
    }
}

/// Linux wait status of a child killed by signal `sig`: `WIFSIGNALED`, `WTERMSIG` = `sig`, no core dump.
pub const fn wait_status_signalled(sig: u32) -> i32 {
    (sig & 0x7f) as i32
}

/// The `clockid_t` numbers `clock_gettime` answers; every user decodes them with [`clock::to_native`] alone.
pub mod clock {
    use azos_abi::time::ClockId;

    /// `CLOCK_REALTIME`: wall-clock time.
    pub const REALTIME: u64 = 0;
    /// `CLOCK_MONOTONIC`.
    pub const MONOTONIC: u64 = 1;
    /// `CLOCK_MONOTONIC_RAW` (the same clock: the counter is not slewed).
    pub const MONOTONIC_RAW: u64 = 4;
    /// `CLOCK_REALTIME_COARSE` (read like `REALTIME`).
    pub const REALTIME_COARSE: u64 = 5;
    /// `CLOCK_MONOTONIC_COARSE` (read like `MONOTONIC`).
    pub const MONOTONIC_COARSE: u64 = 6;
    /// `CLOCK_BOOTTIME`: monotonic including suspend.
    pub const BOOTTIME: u64 = 7;
    /// `CLOCK_TAI`: International Atomic Time.
    pub const TAI: u64 = 11;

    /// The native clock a `clockid_t` names; `None` for a number that is not served (the CPU-time clocks, an unknown id).
    pub const fn to_native(id: u64) -> Option<ClockId> {
        Some(match id {
            REALTIME | REALTIME_COARSE => ClockId::REAL,
            MONOTONIC | MONOTONIC_RAW | MONOTONIC_COARSE => ClockId::MONO,
            BOOTTIME => ClockId::BOOT,
            TAI => ClockId::TAI,
            _ => return None,
        })
    }
}

/// `struct timespec` as 16 bytes.
pub fn timespec_bytes(ns: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[0..8].copy_from_slice(&((ns / 1_000_000_000) as i64).to_le_bytes());
    b[8..16].copy_from_slice(&((ns % 1_000_000_000) as i64).to_le_bytes());
    b
}

/// A `struct timespec` read back as nanoseconds. `None` if `tv_nsec` is out of range or a field is negative (`-EINVAL`).
pub fn timespec_ns(b: &[u8; 16]) -> Option<u64> {
    let mut s = [0u8; 8];
    s.copy_from_slice(&b[0..8]);
    let sec = i64::from_le_bytes(s);
    s.copy_from_slice(&b[8..16]);
    let nsec = i64::from_le_bytes(s);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return None;
    }
    Some((sec as u64).saturating_mul(1_000_000_000).saturating_add(nsec as u64))
}

/// `poll` / `ppoll`: `struct pollfd` and the event bits, asm-generic and x86-64 alike.
pub mod poll {
    pub const POLLIN: u16 = 0x001;
    pub const POLLOUT: u16 = 0x004;
    pub const POLLERR: u16 = 0x008;
    pub const POLLHUP: u16 = 0x010;
    pub const POLLNVAL: u16 = 0x020;
    /// Bytes of one `struct pollfd`: `int fd; short events; short revents`.
    pub const POLLFD_BYTES: usize = 8;
    /// Most descriptors one call may name. Linux's `RLIMIT_NOFILE` bound, here a fixed one.
    pub const NFDS_MAX: u64 = 1024;
    /// `(fd, events)` of the record `b`.
    pub fn parse(b: &[u8; POLLFD_BYTES]) -> (i32, u16) {
        (i32::from_le_bytes([b[0], b[1], b[2], b[3]]), u16::from_le_bytes([b[4], b[5]]))
    }
}

// Image facts and the initial stack belong to the loader, for every image. They live in `azos_image` and are re-exported here.
pub use azos_image::{at, image_aux, layout_initial_stack, ImageAux, initial_stack_size};

/// `clone` flags the personality looks at.
pub mod clone {
    /// The exit signal in the low byte.
    pub const CSIGNAL: u64 = 0xff;
    pub const CLONE_VM: u64 = 0x100;
    pub const CLONE_FS: u64 = 0x200;
    pub const CLONE_FILES: u64 = 0x400;
    pub const CLONE_SIGHAND: u64 = 0x800;
    pub const CLONE_VFORK: u64 = 0x4000;
    pub const CLONE_THREAD: u64 = 0x10000;
    pub const CLONE_SYSVSEM: u64 = 0x40000;
    pub const CLONE_SETTLS: u64 = 0x80000;
    pub const CLONE_PARENT_SETTID: u64 = 0x100000;
    pub const CLONE_CHILD_CLEARTID: u64 = 0x200000;
    pub const CLONE_DETACHED: u64 = 0x400000;
    pub const CLONE_CHILD_SETTID: u64 = 0x1000000;
}

/// `futex` operations.
pub mod futex {
    pub const FUTEX_WAIT: u64 = 0;
    pub const FUTEX_WAKE: u64 = 1;
    pub const FUTEX_REQUEUE: u64 = 3;
    pub const FUTEX_CMP_REQUEUE: u64 = 4;
    pub const FUTEX_WAIT_BITSET: u64 = 9;
    pub const FUTEX_WAKE_BITSET: u64 = 10;
    pub const FUTEX_PRIVATE_FLAG: u64 = 128;
    pub const FUTEX_CLOCK_REALTIME: u64 = 256;
    pub const FUTEX_BITSET_MATCH_ANY: u64 = 0xffff_ffff;
    /// Priority-inheritance operations (Kconfig `FUTEX_PI`).
    pub const FUTEX_LOCK_PI: u64 = 6;
    pub const FUTEX_UNLOCK_PI: u64 = 7;
    pub const FUTEX_TRYLOCK_PI: u64 = 8;
    pub const FUTEX_WAIT_REQUEUE_PI: u64 = 11;
    pub const FUTEX_CMP_REQUEUE_PI: u64 = 12;
    /// As `FUTEX_LOCK_PI`, but the timeout is on `CLOCK_MONOTONIC` unless `FUTEX_CLOCK_REALTIME` is given.
    pub const FUTEX_LOCK_PI2: u64 = 13;
}

/// `fcntl` commands.
pub mod fcntl {
    pub const F_DUPFD: u64 = 0;
    pub const F_GETFD: u64 = 1;
    pub const F_SETFD: u64 = 2;
    pub const F_GETFL: u64 = 3;
    pub const F_SETFL: u64 = 4;
    pub const F_DUPFD_CLOEXEC: u64 = 1030;
    pub const FD_CLOEXEC: u64 = 1;
}

/// `AT_FDCWD` as the 64-bit register value.
pub const AT_FDCWD: u64 = (-100i64) as u64;
/// `newfstatat` flag: operate on `dirfd` itself when the path is empty.
pub const AT_EMPTY_PATH: u64 = 0x1000;
/// `newfstatat` flag: do not follow a final symbolic link (always true here).
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;

/// mmap constants and their native translation.
pub mod mman {
    use azos_abi::mem::{MapFlags, Prot};

    pub const PROT_READ: u64 = 1;
    pub const PROT_WRITE: u64 = 2;
    pub const PROT_EXEC: u64 = 4;
    pub const MAP_SHARED: u64 = 1;
    pub const MAP_PRIVATE: u64 = 2;
    pub const MAP_FIXED: u64 = 0x10;
    pub const MAP_ANONYMOUS: u64 = 0x20;
    pub const MAP_LOCKED: u64 = 0x2000;
    pub const MAP_POPULATE: u64 = 0x8000;
    pub const MAP_FIXED_NOREPLACE: u64 = 0x10_0000;

    /// Native protection of `prot`: read and write only. `None` for `PROT_EXEC` (W^X) and any bit Linux does not define.
    pub fn native_prot(prot: u64) -> Option<Prot> {
        if prot & !(PROT_READ | PROT_WRITE) != 0 {
            return None;
        }
        let r = if prot & PROT_READ != 0 { Prot::READ } else { Prot::NONE };
        Some(if prot & PROT_WRITE != 0 { r | Prot::WRITE } else { r })
    }

    /// Protection for `mprotect` and `mmap`. `PROT_EXEC` is `-EACCES`, the answer Linux gives a mapping its W^X policy (`PR_SET_MDWE`, a security module) refuses: user pages have no writable-then-executable path. A noexec mount's `-EPERM` is another case. An undefined bit is `-EINVAL`.
    pub fn mprotect_prot(p: u64) -> Result<Prot, i64> {
        if p & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
            return Err(-crate::errno::EINVAL);
        }
        if p & PROT_EXEC != 0 {
            return Err(-crate::errno::EACCES);
        }
        native_prot(p).ok_or(-crate::errno::EINVAL)
    }

    /// What an anonymous private `mmap` passes on, or an errno when we refuse before the call. `-EINVAL`: plain `MAP_FIXED`, a zero length or an undefined protection bit. `-EACCES`: an executable mapping (W^X). The address hint travels in its own argument. The flags that do go across are the pre-commit bits and `MAP_FIXED_NOREPLACE` (`MapFlags::EXACT`).
    /// `MAP_FIXED` replaces whatever already occupies the range. A stray address could unmap the stack, the heap, the vDSO, or the runtime's pages, and nothing in this tree asks for it. `MAP_FIXED_NOREPLACE`, alone or overriding `MAP_FIXED` as Linux does, places exactly and cannot clobber: the address, or `-EEXIST`.
    pub fn anon_map_flags(len: u64, prot: u64, flags: u64) -> Result<(Prot, MapFlags), i64> {
        let fixed = flags & MAP_FIXED != 0 && flags & MAP_FIXED_NOREPLACE == 0;
        if fixed || len == 0 {
            return Err(-crate::errno::EINVAL);
        }
        let p = mprotect_prot(prot)?;
        let mut f = MapFlags::NONE;
        for (linux, bit) in [(MAP_POPULATE, MapFlags::POPULATE), (MAP_LOCKED, MapFlags::LOCKED), (MAP_FIXED_NOREPLACE, MapFlags::EXACT)] {
            if flags & linux != 0 {
                f = f | bit;
            }
        }
        Ok((p, f))
    }

    /// Where the native call places an anonymous mapping [`anon_map_flags`] accepted. `None` lets the kernel choose. Linux treats the address as a hint, and the native call takes no hint. `MapFlags::EXACT` passes the address. An exact placement at 0 is `-EINVAL`.
    pub fn anon_place(addr: u64, flags: MapFlags) -> Result<Option<u64>, i64> {
        if !flags.contains(MapFlags::EXACT) {
            return Ok(if cfg!(feature = "hint-kept-canary") && addr != 0 { Some(addr) } else { None });
        }
        if addr == 0 {
            return Err(-crate::errno::EINVAL);
        }
        Ok(Some(addr))
    }

    /// What a file-backed `mmap` passes to the kernel's `NODE_MMAP`, or an errno when we refuse first. `-EINVAL`: `MAP_FIXED` and `MAP_FIXED_NOREPLACE` (the kernel places a file mapping), a zero length or an undefined protection bit. `-EACCES`: an executable mapping (W^X).
    /// Only `MAP_SHARED` and `MAP_PRIVATE` are forwarded. The kernel wants exactly one of them.
    pub fn file_map_flags(len: u64, prot: u64, flags: u64) -> Result<(Prot, MapFlags), i64> {
        if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 || len == 0 {
            return Err(-crate::errno::EINVAL);
        }
        let p = mprotect_prot(prot)?;
        let mut f = MapFlags::NONE;
        for (linux, bit) in [(MAP_SHARED, MapFlags::SHARED), (MAP_PRIVATE, MapFlags::PRIVATE)] {
            if flags & linux != 0 {
                f = f | bit;
            }
        }
        Ok((p, f))
    }
}

/// Join `path` onto the working directory `cwd` and write it to `out`. `cwd` is absolute, with no trailing `/` except for `/` itself. `.` and `..` resolve lexically. FAT32 has no symbolic links, so that resolution is exact.
/// The length written, or `None` if `path` is empty or the result does not fit.
pub fn join_path(cwd: &[u8], path: &[u8], out: &mut [u8]) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    let mut n = 0usize;
    let push_comp = |out: &mut [u8], n: &mut usize, comp: &[u8]| -> Option<()> {
        if comp.is_empty() || comp == b"." {
            return Some(());
        }
        if comp == b".." {
            while *n > 0 && out[*n - 1] != b'/' {
                *n -= 1;
            }
            if *n > 0 {
                *n -= 1;
            }
            return Some(());
        }
        if *n + 1 + comp.len() > out.len() {
            return None;
        }
        out[*n] = b'/';
        out[*n + 1..*n + 1 + comp.len()].copy_from_slice(comp);
        *n += 1 + comp.len();
        Some(())
    };
    if path[0] != b'/' {
        for comp in cwd.split(|&b| b == b'/') {
            push_comp(out, &mut n, comp)?;
        }
    }
    for comp in path.split(|&b| b == b'/') {
        push_comp(out, &mut n, comp)?;
    }
    if n == 0 {
        if out.is_empty() {
            return None;
        }
        out[0] = b'/';
        n = 1;
    }
    Some(n)
}
