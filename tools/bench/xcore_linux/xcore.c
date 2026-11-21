// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/*
 * Linux twin of the AzOS in-kernel cross-CPU microbenchmarks
 * (kernel/src/smokes/kbench.rs, Kconfig KTEST_BENCH): the same shapes with
 * pthreads pinned by sched_setaffinity, one line per scenario in the same
 * format: `# xcore <what>: min <ns> median <ns> p99 <ns> max <ns> ns/op`.
 *
 *   ipc call+reply        pipe pair ping-pong, one process, two threads
 *   N clients, N endpoints  N such pairs on N CPUs
 *   N clients, 1 endpoint   N clients on one shared request pipe, one server
 *   port events            eventfd write+read batches, one shared / one per CPU
 *   wake to run            futex wake of a parked thread, same CPU / other CPU
 *   spin lock              pthread_spin_lock alone / contended (user-space
 *                          analogue: Linux's kernel lock is not callable)
 *   record claim           fetch_add slot claim + 32-byte store, alone /
 *                          contended (the shape of the decision ring)
 *
 * Not like-for-like with the kernel lines: those are kernel tasks calling the
 * primitives directly (no trap, no copy-in); a line here pays the syscalls
 * (4 per call+reply, 2 per event pair, 1 per wake).
 *
 * Build: cc -O2 -pthread xcore.c -o xcore  (zig cc -target <isa>-linux-musl
 * cross-builds it). Run on an otherwise idle machine with at least 2 CPUs;
 * XCORE_CPUS=n caps the CPUs used (default min(4, online)).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/futex.h>
#include <sys/eventfd.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define MAX_T 4
#define SAMPLES 192
#define WARMUP 16
#define BATCH_OP 32
#define PORT_BATCH 8

/* spin-wait helper that compiles on every ISA */
#if defined(__x86_64__)
#define cpu_relax() __asm__ volatile("pause")
#elif defined(__aarch64__)
#define cpu_relax() __asm__ volatile("yield")
#else
#define cpu_relax() __asm__ volatile("" ::: "memory")
#endif

static uint64_t ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

static void pin(int cpu) {
    cpu_set_t s;
    CPU_ZERO(&s);
    CPU_SET(cpu, &s);
    if (sched_setaffinity(0, sizeof s, &s) != 0) {
        perror("sched_setaffinity");
        exit(1);
    }
}

static uint64_t samples[MAX_T][SAMPLES];
static uint64_t poll_samples[MAX_T][SAMPLES];
static uint64_t t_start[MAX_T], t_end[MAX_T];
static atomic_int ready, go, done;

static int cmp(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void line_of(uint64_t (*from)[SAMPLES], const char *what, int tasks, int batch) {
    static uint64_t v[MAX_T * SAMPLES];
    int n = 0;
    for (int t = 0; t < tasks; t++)
        for (int s = 0; s < SAMPLES; s++)
            if (from[t][s]) v[n++] = from[t][s];
    if (!n) {
        printf("# xcore %s: no sample\n", what);
        return;
    }
    qsort(v, n, sizeof v[0], cmp);
    uint64_t lo = UINT64_MAX, hi = 0;
    for (int t = 0; t < tasks; t++) {
        if (t_start[t] && t_start[t] < lo) lo = t_start[t];
        if (t_end[t] > hi) hi = t_end[t];
    }
    uint64_t per_ms = hi > lo ? (uint64_t)n * batch * 1000000ull / (hi - lo) : 0;
    printf("# xcore %s: min %.1f median %.1f p99 %.1f max %.1f ns/op (tasks %d, batch %d, %d samples, %llu ops/ms aggregate)\n",
           what, (double)v[0] / batch, (double)v[n / 2] / batch, (double)v[n * 99 / 100] / batch,
           (double)v[n - 1] / batch, tasks, batch, n, (unsigned long long)per_ms);
    fflush(stdout);
}

static void line(const char *what, int tasks, int batch) {
    line_of(samples, what, tasks, batch);
}

static void reset(void) {
    memset(samples, 0, sizeof samples);
    memset(poll_samples, 0, sizeof poll_samples);
    memset(t_start, 0, sizeof t_start);
    memset(t_end, 0, sizeof t_end);
    atomic_store(&ready, 0);
    atomic_store(&go, 0);
    atomic_store(&done, 0);
}

static void gate(void) {
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&go)) cpu_relax();
}

static void run(int tasks, void *(*f)(void *)) {
    pthread_t th[MAX_T];
    reset();
    long args[MAX_T];
    for (int t = 0; t < tasks; t++) {
        args[t] = t;
        pthread_create(&th[t], NULL, f, &args[t]);
    }
    while (atomic_load(&ready) < tasks) cpu_relax();
    atomic_store(&go, 1);
    for (int t = 0; t < tasks; t++) pthread_join(th[t], NULL);
}

static int ncpu;

/* ---- ipc: pipe pairs ---------------------------------------------------- */
static int req[MAX_T][2], rep[MAX_T][2];
static int shared_req[2];
static int server_cpu[MAX_T];
static int client_cpu[MAX_T];
static int n_servers, one_endpoint;

static void *pipe_server(void *p) {
    long me = *(long *)p;
    pin(server_cpu[me]);
    atomic_fetch_add(&ready, 1);
    uint64_t m[2];
    int rfd = one_endpoint ? shared_req[0] : req[me][0];
    for (;;) {
        if (read(rfd, m, sizeof m) != sizeof m) return NULL;
        if (m[0] == ~0ull) return NULL;
        m[1] += 1;
        if (write(rep[m[0]][1], m, sizeof m) != sizeof m) return NULL;
    }
}

static void *pipe_client(void *p) {
    long me = *(long *)p;
    pin(client_cpu[me]);
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&go)) cpu_relax();
    int wfd = one_endpoint ? shared_req[1] : req[me][1];
    t_start[me] = ns();
    for (int n = 0; n < WARMUP + SAMPLES; n++) {
        uint64_t m[2] = {(uint64_t)me, 0x1000 + n}, r[2];
        uint64_t t0 = ns();
        if (write(wfd, m, sizeof m) != sizeof m || read(rep[me][0], r, sizeof r) != sizeof r || r[1] != m[1] + 1) {
            fprintf(stderr, "bad answer\n");
            exit(1);
        }
        uint64_t dt = ns() - t0;
        if (n >= WARMUP) samples[me][n - WARMUP] = dt ? dt : 1;
    }
    t_end[me] = ns();
    atomic_fetch_add(&done, 1);
    return NULL;
}

static void ipc_scenario(const char *what, int clients, int servers, int one_ep) {
    pthread_t sv[MAX_T], cl[MAX_T];
    long a[MAX_T];
    reset();
    one_endpoint = one_ep;
    n_servers = servers;
    for (int i = 0; i < MAX_T; i++) {
        if (pipe(req[i]) || pipe(rep[i])) exit(1);
    }
    if (pipe(shared_req)) exit(1);
    for (int i = 0; i < servers; i++) { a[i] = i; pthread_create(&sv[i], NULL, pipe_server, &a[i]); }
    long b[MAX_T];
    for (int i = 0; i < clients; i++) { b[i] = i; pthread_create(&cl[i], NULL, pipe_client, &b[i]); }
    while (atomic_load(&ready) < clients + servers) cpu_relax();
    atomic_store(&go, 1);
    for (int i = 0; i < clients; i++) pthread_join(cl[i], NULL);
    uint64_t stop[2] = {~0ull, 0};
    for (int i = 0; i < servers; i++) {
        if (write(one_ep ? shared_req[1] : req[i][1], stop, sizeof stop) != sizeof stop) exit(1);
        pthread_join(sv[i], NULL);
    }
    for (int i = 0; i < MAX_T; i++) { close(req[i][0]); close(req[i][1]); close(rep[i][0]); close(rep[i][1]); }
    close(shared_req[0]); close(shared_req[1]);
    line(what, clients, 1);
}

/* ---- eventfd events ----------------------------------------------------- */
static int efd[MAX_T];

static void *event_producer(void *p) {
    long me = *(long *)p;
    pin(me);
    gate();
    int fd = efd[me];
    t_start[me] = ns();
    for (int s = 0; s < SAMPLES; s++) {
        uint64_t one = 1, got, t0 = ns();
        for (int i = 0; i < PORT_BATCH; i++)
            if (write(fd, &one, sizeof one) != sizeof one) exit(1);
        uint64_t t1 = ns();
        for (int i = 0; i < PORT_BATCH; i++)
            if (read(fd, &got, sizeof got) < 0 && errno != EAGAIN) exit(1);
        samples[me][s] = t1 - t0;
        poll_samples[me][s] = ns() - t1;
    }
    t_end[me] = ns();
    atomic_fetch_add(&done, 1);
    return NULL;
}

static void event_scenario(const char *what, int tasks, int shared) {
    char buf[96];
    for (int t = 0; t < tasks; t++) efd[t] = (shared && t) ? efd[0] : eventfd(0, EFD_NONBLOCK);
    run(tasks, event_producer);
    for (int t = 0; t < tasks; t++) if (!(shared && t)) close(efd[t]);
    snprintf(buf, sizeof buf, "%s write", what);
    line(buf, tasks, PORT_BATCH);
    snprintf(buf, sizeof buf, "%s read", what);
    line_of(poll_samples, buf, tasks, PORT_BATCH);
}

/* ---- wake --------------------------------------------------------------- */
static _Atomic uint32_t fword;
static atomic_ullong ran;
static atomic_int wstop;
static int waiter_cpu;

static long futex(_Atomic uint32_t *w, int op, uint32_t v) {
    return syscall(SYS_futex, w, op, v, NULL, NULL, 0);
}

static void *wake_waiter(void *p) {
    (void)p;
    pin(waiter_cpu);
    atomic_fetch_add(&ready, 1);
    while (!atomic_load(&wstop)) {
        while (atomic_load(&fword) == 0 && !atomic_load(&wstop)) futex(&fword, FUTEX_WAIT_PRIVATE, 0);
        atomic_store(&ran, ns());
        atomic_store(&fword, 0);
    }
    return NULL;
}

static void wake_scenario(const char *what, int here, int there, int pause_ms) {
    pthread_t w;
    reset();
    wstop = 0;
    fword = 0;
    waiter_cpu = there;
    pthread_create(&w, NULL, wake_waiter, NULL);
    pin(here);
    while (atomic_load(&ready) < 1) cpu_relax();
    for (int s = 0; s < SAMPLES; s++) {
        struct timespec p = {0, pause_ms * 1000000L + 200000L};
        nanosleep(&p, NULL);
        atomic_store(&ran, 0);
        uint64_t t0 = ns();
        atomic_store(&fword, 1);
        futex(&fword, FUTEX_WAKE_PRIVATE, 1);
        /* On one CPU the waiter can only run when the waker gives it up. */
        while (!atomic_load(&ran)) { if (here == there) sched_yield(); else cpu_relax(); }
        samples[0][s] = atomic_load(&ran) - t0;
    }
    wstop = 1;
    atomic_store(&fword, 1);
    futex(&fword, FUTEX_WAKE_PRIVATE, 1);
    pthread_join(w, NULL);
    line(what, 1, 1);
}

/* ---- lock and record ---------------------------------------------------- */
static pthread_spinlock_t slock;
static uint64_t guarded;
static _Atomic uint64_t claim;
static struct { uint64_t w[4]; } ring[1024];

static void *spin_worker(void *p) {
    long me = *(long *)p;
    pin(me);
    gate();
    t_start[me] = ns();
    for (int s = 0; s < SAMPLES; s++) {
        uint64_t t0 = ns();
        for (int i = 0; i < BATCH_OP; i++) {
            pthread_spin_lock(&slock);
            guarded += i;
            pthread_spin_unlock(&slock);
        }
        samples[me][s] = ns() - t0;
    }
    t_end[me] = ns();
    atomic_fetch_add(&done, 1);
    return NULL;
}

static void *record_worker(void *p) {
    long me = *(long *)p;
    pin(me);
    gate();
    t_start[me] = ns();
    for (int s = 0; s < SAMPLES; s++) {
        uint64_t t0 = ns();
        for (int i = 0; i < BATCH_OP; i++) {
            uint64_t k = atomic_fetch_add(&claim, 1) % 1024;
            ring[k].w[0] = i;
            ring[k].w[1] = me;
            ring[k].w[2] = k;
            ring[k].w[3] = ~k;
        }
        samples[me][s] = ns() - t0;
    }
    t_end[me] = ns();
    atomic_fetch_add(&done, 1);
    return NULL;
}

int main(void) {
    ncpu = (int)sysconf(_SC_NPROCESSORS_ONLN);
    const char *cap = getenv("XCORE_CPUS");
    int n = ncpu < MAX_T ? ncpu : MAX_T;
    if (cap && atoi(cap) > 0 && atoi(cap) < n) n = atoi(cap);
    if (n < 2) {
        printf("# xcore: needs two CPUs\n");
        return 0;
    }
    printf("# xcore: %d CPUs used of %d online\n", n, ncpu);
    pthread_spin_init(&slock, 0);

    client_cpu[0] = 0; server_cpu[0] = 0;
    ipc_scenario("ipc call+reply, client and server on one CPU", 1, 1, 0);
    client_cpu[0] = 0; server_cpu[0] = 1;
    ipc_scenario("ipc call+reply, client and server on two CPUs", 1, 1, 0);
    for (int i = 0; i < n; i++) { client_cpu[i] = i; server_cpu[i] = (i + 1) % n; }
    ipc_scenario("ipc call+reply, N clients on N CPUs, N endpoints", n, n, 0);
    server_cpu[0] = 0;
    ipc_scenario("ipc call+reply, N clients on N CPUs, 1 endpoint", n, 1, 1);

    event_scenario("eventfd, 1 producer", 1, 0);
    event_scenario("eventfd, N producers on one fd", n, 1);
    event_scenario("eventfd, N producers on N fds", n, 0);

    wake_scenario("wake to run, waiter on the waker's CPU", 0, 0, 0);
    wake_scenario("wake to run, waiter on an idle CPU", 0, 1, 3);

    run(1, spin_worker); line("spin lock+unlock (user), 1 CPU", 1, BATCH_OP);
    run(2, spin_worker); line("spin lock+unlock (user), 2 CPUs on one lock", 2, BATCH_OP);
    run(n, spin_worker); line("spin lock+unlock (user), N CPUs on one lock", n, BATCH_OP);
    run(1, record_worker); line("record claim+store, 1 CPU", 1, BATCH_OP);
    run(n, record_worker); line("record claim+store, N CPUs on one ring", n, BATCH_OP);
    return 0;
}
