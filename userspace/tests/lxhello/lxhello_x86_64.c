// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Exercise the hosted Linux ABI as static x86-64 musl uses it, including the 144-byte kernel stat layout.
// The host ABI test checks each XNR_ against the runtime's syscall table.

typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

#define XNR_read           0
#define XNR_write          1
#define XNR_open           2
#define XNR_close          3
#define XNR_stat           4
#define XNR_fstat          5
#define XNR_lstat          6
#define XNR_lseek          8
#define XNR_mmap           9
#define XNR_munmap         11
#define XNR_brk            12
#define XNR_rt_sigaction   13
#define XNR_rt_sigprocmask 14
#define XNR_ioctl          16
#define XNR_writev         20
#define XNR_pipe           22
#define XNR_dup            32
#define XNR_dup2           33
#define XNR_nanosleep      35
#define XNR_getpid         39
#define XNR_fork           57
#define XNR_wait4          61
#define XNR_getrandom       318
#define GRND_INSECURE      4
#define XNR_uname          63
#define XNR_fcntl          72
#define XNR_getcwd         79
#define XNR_umask          95
#define XNR_getppid        110
#define XNR_arch_prctl     158
#define XNR_gettid         186
#define XNR_getdents64     217
#define XNR_set_tid_address 218
#define XNR_clock_gettime  228
#define XNR_exit_group     231
#define XNR_openat         257
#define XNR_newfstatat     262

#define AT_FDCWD   (-100L)
#define O_RDONLY   0
#define O_WRONLY   1
#define O_CREAT    0100
#define O_TRUNC    01000
#define O_DIRECTORY 0200000

#define EPERM  1
#define ENOENT 2
#define EBADF  9
#define ECHILD 10
#define EACCES 13
#define ENOTTY 25
#define ENOSYS 38

// `syscall`: rax holds the number and result, rdi rsi rdx r10 r8 r9 the arguments; rcx and r11 are overwritten.
static i64 xsc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

#define xsc0(n)                   xsc6((n), 0, 0, 0, 0, 0, 0)
#define xsc1(n, a)                xsc6((n), (i64)(a), 0, 0, 0, 0, 0)
#define xsc2(n, a, b)             xsc6((n), (i64)(a), (i64)(b), 0, 0, 0, 0)
#define xsc3(n, a, b, c)          xsc6((n), (i64)(a), (i64)(b), (i64)(c), 0, 0, 0)
#define xsc4(n, a, b, c, d)       xsc6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), 0, 0)

// Freestanding struct copies and zeroed arrays may require these functions.
void *memset(void *d, int c, unsigned long n);
void *memcpy(void *d, const void *s, unsigned long n);
void *memset(void *d, int c, unsigned long n)
{
    volatile u8 *p = d;
    while (n--) *p++ = (u8)c;
    return d;
}
void *memcpy(void *d, const void *s, unsigned long n)
{
    volatile u8 *p = d;
    const u8 *q = s;
    while (n--) *p++ = *q++;
    return d;
}


static int seq(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int mem_eq(const void *a, const void *b, u64 n)
{
    const u8 *x = a, *y = b;
    for (u64 i = 0; i < n; i++) if (x[i] != y[i]) return 0;
    return 1;
}

// One write keeps a line together against other writers.
static char line[256];
static u64 llen;

static void put(const char *s) { while (*s && llen < sizeof line - 1) line[llen++] = *s++; }

static void putn(i64 v)
{
    char b[24];
    int i = 0;
    u64 u = v < 0 ? (u64)(-v) : (u64)v;
    if (v < 0) put("-");
    do { b[i++] = (char)('0' + u % 10); u /= 10; } while (u);
    while (i) { char c[2] = { b[--i], 0 }; put(c); }
}

static void flush(void)
{
    line[llen++] = '\n';
    xsc3(XNR_write, 1, line, llen);
    llen = 0;
}

static int failures;

static void check(const char *what, int ok, const char *detail, i64 v)
{
    put("lx: "); put(what);
    if (ok) {
        put(" ok");
    } else {
        failures++;
        put(" FAIL "); put(detail); put(" "); putn(v);
    }
    flush();
}

#define AT_SYSINFO_EHDR 33
#define VDSO_GETRANDOM "__vdso_getrandom"

// The vDSO the kernel names in AT_SYSINFO_EHDR: the address of `want` from its dynamic section (DT_HASH, DT_STRTAB, DT_SYMTAB), or 0.
static u64 vdso_symbol(u64 base, const char *want)
{
    if (*(u32 *)base != 0x464c457f) return 0;
    u64 phoff = *(u64 *)(base + 32), bias = 0, dyn = 0;
    u16 phentsize = *(u16 *)(base + 54), phnum = *(u16 *)(base + 56);
    int have_load = 0;
    for (u16 i = 0; i < phnum; i++) {
        u64 ph = base + phoff + (u64)i * phentsize;
        if (*(u32 *)ph == 1 && !have_load) { bias = base - *(u64 *)(ph + 16); have_load = 1; }
        if (*(u32 *)ph == 2) dyn = bias + *(u64 *)(ph + 16);
    }
    u64 hash = 0, strtab = 0, symtab = 0;
    for (u64 *d = (u64 *)dyn; dyn && d[0] != 0; d += 2) {
        if (d[0] == 4) hash = bias + d[1];
        if (d[0] == 5) strtab = bias + d[1];
        if (d[0] == 6) symtab = bias + d[1];
    }
    if (!hash || !strtab || !symtab) return 0;
    for (u32 i = 0, n = ((u32 *)hash)[1]; i < n; i++) {
        u64 sym = symtab + (u64)i * 24;
        const char *name = (const char *)(strtab + *(u32 *)sym);
        u64 k = 0;
        while (want[k] && name[k] == want[k]) k++;
        if (!want[k] && !name[k] && *(u64 *)(sym + 8)) return bias + *(u64 *)(sym + 8);
    }
    return 0;
}

// What a C library does with the vDSO's `getrandom`: look it up by its ISA's name, call it, and take the syscall where it
// answers -ENOSYS. This vDSO has no state to seed from (it never traps), so it must say so and write nothing.
static void check_vdso(u64 sysinfo)
{
    typedef i64 (*getrandom_fn)(void *, u64, u32, void *, u64);
    u64 at = sysinfo ? vdso_symbol(sysinfo, VDSO_GETRANDOM) : 0;
    u8 buf[32] = {0}, zero[32] = {0};
    i64 none = -1, flags = -1;
    if (at) {
        none = ((getrandom_fn)at)(buf, sizeof buf, 0, 0, 0);
        flags = ((getrandom_fn)at)(buf, sizeof buf, 8, 0, 0);
    }
    check("vdso getrandom", at != 0 && none == -38 /* ENOSYS */ && flags == -22 /* EINVAL */ && mem_eq(buf, zero, 32),
          "symbol/fallback/flags", at ? none : 0);
}

struct timespec { i64 sec, nsec; };

static i64 mono_ns(void)
{
    struct timespec t;
    if (xsc2(XNR_clock_gettime, 1, &t) != 0) return -1;
    return t.sec * 1000000000L + t.nsec;
}

static char big[2048] __attribute__((aligned(8)));

// x86-64 `struct stat` (musl `arch/x86_64/bits/stat.h`): 144 bytes.
struct xstat {
    u64 dev, ino, nlink;
    u32 mode, uid, gid, pad0;
    u64 rdev;
    i64 size, blksize, blocks;
    struct timespec atim, mtim, ctim;
    i64 unused[3];
};
_Static_assert(sizeof(struct xstat) == 144, "struct stat on x86_64");


#define AT_NULL   0
#define AT_PAGESZ 6
#define AT_RANDOM 25

// The Linux initial stack holds argc, argv and envp, followed by the auxiliary vector.
static void stage_stack(i64 *sp)
{
    i64 argc = sp[0];
    u64 *p = (u64 *)(sp + 1 + argc + 1);
    while (*p) p++;
    p++;
    u64 pagesz = 0, random = 0, sysinfo = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PAGESZ) pagesz = p[1];
        if (p[0] == AT_RANDOM) random = p[1];
        if (p[0] == AT_SYSINFO_EHDR) sysinfo = p[1];
    }
    int rnd = 0;
    for (int i = 0; random && i < 16; i++) rnd |= ((u8 *)random)[i];
    check("auxv", pagesz == 4096 && rnd != 0, "pagesz", (i64)pagesz);
    u8 first[32] = {0}, second[32] = {0};
    i64 random_n1 = xsc3(XNR_getrandom, first, sizeof first, GRND_INSECURE);
    i64 random_n2 = xsc3(XNR_getrandom, second, sizeof second, GRND_INSECURE);
    check("getrandom", random_n1 == 32 && random_n2 == 32 && !mem_eq(first, second, 32)
          && xsc3(XNR_getrandom, 0, 1, GRND_INSECURE) == -14 /* EFAULT */
          && xsc3(XNR_getrandom, 0, 0, 8) == -22 /* EINVAL */, "count", random_n1);
    check_vdso(sysinfo);
    check("stack aligned", ((u64)sp & 15) == 0, "sp", (i64)sp);
}

// Fork limits child authority to its row and preserves shared file offsets.
// Reap the child using the Linux wait-status encoding.
static void stage_fork(void)
{
    // The child writes "a" before the parent writes "b". Reading "ab" proves the inherited open file offset is shared.
    i64 sf = xsc4(XNR_open, (i64)"/tmp/LXHELLO/LXFORK", O_WRONLY | O_CREAT | O_TRUNC, 0644, 0);
    i64 pid = sf >= 0 ? xsc0(XNR_fork) : -1;
    if (pid == 0) {
        xsc1(XNR_exit_group, xsc3(XNR_write, sf, "a", 1) == 1 ? 0 : 1);
    }
    int st = 0;
    if (pid > 0) xsc4(XNR_wait4, pid, &st, 0, 0);
    i64 wb = sf >= 0 ? xsc3(XNR_write, sf, "b", 1) : -1;
    if (sf >= 0) xsc1(XNR_close, sf);
    i64 rf = xsc3(XNR_open, (i64)"/tmp/LXHELLO/LXFORK", O_RDONLY, 0);
    i64 rn = rf >= 0 ? xsc3(XNR_read, rf, big, 8) : -1;
    if (rf >= 0) xsc1(XNR_close, rf);
    big[rn > 0 ? rn : 0] = 0;
    put("lx: inherited file reads ["); put(big); put("]"); flush();
    check("fork shares the file offset", sf >= 0 && pid > 0 && wb == 1 && rn == 2 && mem_eq(big, "ab", 2), "bytes", rn);

    // The first fork records the template after seeding the row's grants.
    // The second fork tests that the cached template still gives the child only its row's authority.
    i64 ppid = xsc0(XNR_getpid);
    pid = xsc0(XNR_fork);
    if (pid == 0) {
        int code = 0;
        if (xsc0(XNR_getppid) != ppid) code |= 1;
        if (xsc0(XNR_getpid) == ppid) code |= 4;
        i64 r = xsc4(XNR_openat, AT_FDCWD, "/fat/LXDENY2.TXT", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (r != -EACCES) code |= 2;
        xsc1(XNR_exit_group, 40 + code);
    }
    st = 0;
    i64 w = xsc4(XNR_wait4, pid, &st, 0, 0);
    put("lx: fork child status "); putn((st >> 8) & 0xff); flush();
    int cst = (st >> 8) & 0xff;
    check("fork+wait4", pid > 0 && w == pid && (st & 0x7f) == 0, "pid", pid);
    check("fork child ids", cst >= 40 && ((cst - 40) & 5) == 0, "child status", cst);
    check("fork child holds only its row", cst >= 40 && ((cst - 40) & 2) == 0, "child status", cst);
}

// Keep the lx: markers and final failure count expected by the hosted-runtime gate.
static void stage_rt(i64 *sp)
{
    stage_stack(sp);
    i64 pid = xsc0(XNR_getpid);
    check("rt: getpid", pid > 0 && xsc1(XNR_set_tid_address, 0) == pid && xsc0(XNR_gettid) == pid, "pid", pid);

    static char uts[390];
    i64 r = xsc1(XNR_uname, uts);
    check("rt: uname", r == 0 && seq(uts, "Linux") && seq(uts + 4 * 65, "x86_64"), "rc", r);

    r = xsc2(XNR_getcwd, big, sizeof big);
    check("rt: getcwd", r > 0 && big[0] == '/', "rc", r);

    i64 u0 = xsc1(XNR_umask, 077);
    i64 u1 = xsc1(XNR_umask, u0);
    check("rt: umask", u0 == 022 && u1 == 077, "umask", u0);

    i64 t0 = mono_ns();
    struct timespec d = { 0, 20 * 1000000L };
    r = xsc2(XNR_nanosleep, &d, 0);
    i64 t1 = mono_ns();
    check("rt: nanosleep", r == 0 && t0 > 0 && t1 - t0 >= 20 * 1000000L, "elapsed ns", t1 - t0);

    u64 cur = (u64)xsc1(XNR_brk, 0);
    u64 want = cur + 8192;
    u64 got = (u64)xsc1(XNR_brk, want);
    if (got == want) { ((volatile u8 *)cur)[0] = 1; ((volatile u8 *)cur)[8191] = 2; }
    check("rt: brk", cur != 0 && got == want, "got", (i64)got);

    // The fourth syscall argument, the mmap flags, is in r10.
    u64 m = (u64)xsc6(XNR_mmap, 0, 16384, 3, 0x22, -1, 0);
    int mok = (i64)m > 0;
    if (mok) { ((volatile u8 *)m)[0] = 7; ((volatile u8 *)m)[16383] = 9; mok = ((volatile u8 *)m)[16383] == 9; }
    check("rt: mmap", mok && xsc2(XNR_munmap, m, 16384) == 0, "addr", (i64)m);

    u16 ws[4] = { 0 };
    u32 tio[9] = { 0 };
    r = xsc3(XNR_ioctl, 1, 0x5413, ws);
    i64 r2 = xsc3(XNR_ioctl, 1, 0x5401, tio);
    check("rt: ioctl tty", r == 0 && ws[0] > 0 && ws[1] > 0 && r2 == 0 && (tio[3] & 2), "rc", r);

    // The x86-64 kernel sigaction fields are handler, flags, restorer and mask, in that order.
    u64 act[4] = { 1, 0x04000000 /* SA_RESTORER */, 0x1234, 0x8 }, old[4] = { 0 };
    r = xsc4(XNR_rt_sigaction, 2, act, 0, 8);
    r2 = xsc4(XNR_rt_sigaction, 2, 0, old, 8);
    u64 set = 1UL << (17 - 1), oldset = 0;
    i64 r3 = xsc4(XNR_rt_sigprocmask, 0, &set, 0, 8);
    i64 r4 = xsc4(XNR_rt_sigprocmask, 0, 0, &oldset, 8);
    check("rt: signal state", r == 0 && r2 == 0 && old[0] == 1 && old[2] == 0x1234 && old[3] == 0x8 && r3 == 0 && r4 == 0 && oldset == set,
          "rc", r);

    // An open descriptor duplicated onto itself must return the same descriptor.
    int fds[2] = { -1, -1 };
    r = xsc1(XNR_pipe, fds);
    i64 w = -1, n = -1;
    r2 = -1;
    r3 = -1;
    if (r == 0) {
        r2 = xsc2(XNR_dup2, fds[1], 9);
        r3 = xsc2(XNR_dup2, 9, 9);
        xsc1(XNR_close, fds[1]);
        w = xsc3(XNR_write, 9, "pipe-bytes", 10);
        n = xsc3(XNR_read, fds[0], big, 64);
        xsc1(XNR_close, 9);
        xsc1(XNR_close, fds[0]);
    }
    check("rt: pipe", r == 0 && r2 == 9 && r3 == 9 && w == 10 && n == 10 && mem_eq(big, "pipe-bytes", 10), "read", n);
    check("rt: close twice", xsc1(XNR_close, 9) == -EBADF, "rc", xsc1(XNR_close, 9));
    check("rt: dup2 onto itself, not open", xsc2(XNR_dup2, 9, 9) == -EBADF, "rc", xsc2(XNR_dup2, 9, 9));

    i64 fd = xsc3(XNR_open, (i64)"/fat/LXHELLO.ELF", O_RDONLY, 0);
    struct xstat st;
    i64 size = -1;
    n = -1;
    memset(&st, 0xAA, sizeof st);
    if (fd >= 0) {
        xsc2(XNR_fstat, fd, &st);
        size = st.size;
        n = xsc3(XNR_read, fd, big, 4);
    }
    check("rt: file", fd >= 0 && size > 4096 && n == 4 && mem_eq(big, "\177ELF", 4) && (st.mode & 0170000) == 0100000
          && st.nlink >= 1 && st.unused[2] == 0, "fd/size", fd < 0 ? fd : size);
    check("rt: ioctl on a file", fd < 0 || xsc3(XNR_ioctl, fd, 0x5413, ws) == -ENOTTY, "fd", fd);
    if (fd >= 0) xsc1(XNR_close, fd);

    memset(&st, 0, sizeof st);
    r = xsc2(XNR_stat, (i64)"/fat/LXHELLO.ELF", &st);
    check("rt: stat", r == 0 && st.size == size && (st.mode & 0170000) == 0100000, "rc", r);
    memset(&st, 0, sizeof st);
    r = xsc2(XNR_lstat, (i64)"/fat/LXHELLO.ELF", &st);
    check("rt: lstat", r == 0 && st.size == size, "rc", r);
    memset(&st, 0, sizeof st);
    r = xsc4(XNR_newfstatat, AT_FDCWD, (i64)"/fat/LXHELLO.ELF", &st, 0);
    check("rt: newfstatat", r == 0 && st.size == size, "rc", r);
    memset(&st, 0, sizeof st);
    r = xsc2(XNR_stat, (i64)"/fat", &st);
    check("rt: stat a directory", r == 0 && (st.mode & 0170000) == 0040000, "rc", r);
    check("rt: missing file", xsc3(XNR_open, (i64)"/fat/NOSUCH.TXT", O_RDONLY, 0) == -ENOENT, "", 0);

    i64 dfd = xsc4(XNR_openat, AT_FDCWD, (i64)"/fat", O_RDONLY | O_DIRECTORY, 0);
    int found = 0, entries = 0;
    for (;;) {
        n = xsc3(XNR_getdents64, dfd, big, sizeof big);
        if (n <= 0) break;
        for (i64 off = 0; off < n;) {
            u16 reclen = *(u16 *)(big + off + 16);
            const char *name = big + off + 19;
            entries++;
            if (seq(name, "LXHELLO.ELF")) found = 1;
            off += reclen;
        }
    }
    check("rt: getdents64", dfd >= 0 && found && n == 0, "entries", entries);
    if (dfd >= 0) xsc1(XNR_close, dfd);

    struct { const char *b; u64 n; } iov[2] = { { "lx: writev ", 11 }, { "ok\n", 3 } };
    r = xsc3(XNR_writev, 1, iov, 2);
    if (r != 14) check("rt: writev", 0, "rc", r);

    check("rt: wait4", xsc4(XNR_wait4, -1, 0, 0, 0) == -ECHILD, "", 0);
    check("rt: fcntl", xsc2(XNR_fcntl, 1, 1) >= 0, "", 0);

    r = xsc3(XNR_open, (i64)"/fat/LXDENY.TXT", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    check("rt: create outside caps refused", r == -EACCES, "rc", r);
    if (r >= 0) xsc1(XNR_close, r);

    // The hosted runtime must return -ENOSYS for unimplemented and unknown syscalls. x86-64 lseek is syscall 8.
    check("rt: unanswered call", xsc3(XNR_lseek, 3, 0, 0) == -ENOSYS && xsc0(1000) == -ENOSYS, "rc", xsc0(1000));

    // ARCH_SET_FS resumes on a thread with the new base because ring 3 cannot write it directly.
    // Read it through %fs and ARCH_GET_FS. Fork must preserve it.
    static u64 tls_block[2] = { 0, 0x6c78746c73ULL };
    tls_block[0] = (u64)tls_block; // the TCB's self-pointer, as musl's
    u64 base = 0, at_fs = 0;
    r = xsc2(XNR_arch_prctl, 0x1002, tls_block);
    if (r == 0) __asm__ volatile("movq %%fs:8, %0" : "=r"(at_fs));
    i64 g = xsc2(XNR_arch_prctl, 0x1003, &base);
    check("rt: arch_prctl sets the FS base", r == 0 && g == 0 && base == (u64)tls_block && at_fs == tls_block[1], "rc", r);
    r = xsc2(XNR_arch_prctl, 0x1002, 1UL << 47);
    check("rt: arch_prctl refuses a non-canonical base", r == -EPERM, "rc", r);

    stage_fork();

    put("lx: rt done failures="); putn(failures); flush();
    xsc1(XNR_exit_group, failures ? 1 : 0);
}

// The runner pipes or redirects descriptor 0 and redirects descriptor 1.
// Check the supplied working directory, stdin descriptor kind, and redirected bytes.
static void stage_spawn(void)
{
    i64 r = xsc2(XNR_getcwd, big, sizeof big);
    put("lx: spawn cwd="); put(r > 0 ? big : "?"); flush();

    struct xstat st;
    r = xsc2(XNR_fstat, 0, &st);
    u32 kind = st.mode & 0170000;
    put("lx: spawn stdin kind=");
    put(r != 0 ? "none" : kind == 0010000 ? "fifo" : kind == 0100000 ? "file" : kind == 0020000 ? "tty" : "other");
    flush();

    char got[64];
    i64 n = 0;
    for (;;) {
        i64 k = xsc3(XNR_read, 0, got + n, sizeof got - 1 - n);
        if (k <= 0) break;
        n += k;
        if (n >= (i64)sizeof got - 1) break;
    }
    while (n > 0 && got[n - 1] == '\n') n--;
    got[n] = 0;
    put("lx: spawn stdin=["); put(got); put("]"); flush();
    put("lx: spawn done"); flush();
    xsc1(XNR_exit_group, 0);
}

static void run(i64 *sp)
{
    i64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    if (argc == 2 && seq(argv[1], "rt")) {
        stage_rt(sp);
    }
    if (argc == 2 && seq(argv[1], "spawn")) {
        stage_spawn();
    }
    put("lx: usage: lxhello rt | spawn"); flush();
    xsc1(XNR_exit_group, 2);
}

// The entry point: rsp holds argc, 16-byte aligned; hand it to C.
__asm__(".globl _start\n"
        "_start:\n"
        "  mov %rsp, %rdi\n"
        "  and $-16, %rsp\n"
        "  call lx_start_c\n"
        "  ud2\n");

void lx_start_c(i64 *sp) __attribute__((used, noreturn));
void lx_start_c(i64 *sp)
{
    run(sp);
    for (;;) xsc1(XNR_exit_group, 2);
}
