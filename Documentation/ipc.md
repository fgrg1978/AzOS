# IPC, shared memory and rings

This document describes how tasks talk to each other and to the kernel's
services: endpoints and calls, derived capabilities, memory objects, the ring
primitives built on shared memory, the POSIX byte pipe, the futex, event ports
and the io_ring. Numbers and layouts of the calls themselves are in
[abi.md](abi.md); the typed interface layer that most services use on top of
endpoints is in [idl.md](idl.md).

Contents:

- [Endpoints](#endpoints)
- [The call family](#the-call-family)
- [Derived capabilities and caveats](#derived-capabilities-and-caveats)
- [Memory objects](#memory-objects)
- [Rings](#rings)
- [POSIX byte pipe](#posix-byte-pipe)
- [Futex](#futex)
- [Event ports](#event-ports)
- [io_ring](#io_ring)

## Endpoints

An endpoint is the name a client is given instead of a task id. Holding a
`Cap<Endpoint>` with `WRITE` is the right to send a request to whatever
service listens on it; holding nothing is the right to send nothing. A call
resolves the handle in the caller's own capability table, queues the request
on that endpoint and wakes the task that serves it.

| | Task-hosted endpoint | Kernel-hosted endpoint |
|---|---|---|
| Served by | a ring-3 task | the kernel, for an interface it implements |
| Created by | `DOMAIN_CREATE_ENDPOINT` on `DOMAIN_SELF`, or by the topology at admission | the kernel, one per interface, owned by the host key |
| Call needs | `WRITE` on the handle | any non-empty right; the op class is checked per op inside the call |
| Badge | stamped when a capability is derived (`SYS_CAP_DERIVE`, `ENDPOINT_DERIVE`) | names the resource (a pin, a bus address, a partition); only the kernel stamps it, so deriving from one is refused |

An endpoint records its owner as a single word. For a kernel-hosted endpoint
the owner is `KERNEL_HOST_BASE` (`0xFFFF_0000`) plus a host key in `1..0xFFF0`
(`kernel_host`, `host_key`); no task id falls in that range. The host keys and
interface ids of the kernel-hosted interfaces are in `azos_devif::IFACES`
(see [idl.md](idl.md#interface-ids-and-the-registry)). A task finds a
capability it already holds with `SYS_CAP_INFO` (`CAP_INFO_LOOKUP`; for a
kernel-hosted endpoint the resource is `host_key << 32 | badge`). A request to
a kernel-hosted endpoint may carry capability entries only for the interfaces
whose ops take one (`Uart`, `Adc`, `Vm`, `Display`, `MemCtl`, `Keys`, `Sound`, `Frame`;
`khost::takes_caps`, read from the interface's table row, which takes it from
the IDL's `<Name>Idl::TAKES_CAPS`); the entries stay in the caller's table and
the kernel resolves them there. Every other kernel-hosted interface refuses such a
request. The image profile lists the kernel-hosted interfaces a program may
call, and an unlisted one is handled like an unlisted syscall.

An endpoint that is not yet served (a named endpoint that no server has
claimed) refuses calls. If the serving task dies, or the endpoint is destroyed,
while a call is queued or in service, the caller completes with `PeerDied` or
`Revoked`. A caller's priority is donated to the serving task for the length
of an exchange. Each task has at most one call in flight.

Limits: endpoints in the machine (Kconfig `IPC_ENDPOINTS`), endpoints per
task (`IPC_ENDPOINTS_PER_TASK`), names of at most `ENDPOINT_NAME_MAX` (24)
bytes, compared whole. An endpoint created under a name starting with
`PROXY_NAME_PREFIX` (`rpc-`) is a proxy: the local face of a service on
another node. A real-time task that calls a proxy is refused with
`RtProxy` before the call is queued.

A server can bind an endpoint it serves to an event port with
`PORT_SRC_ENDPOINT` to be told when no sender capability is left ([Event ports](#event-ports)).

Source: `crates/core/ipc/src/endpoint.rs`, `crates/core/ipc/src/ep_queue.rs`,
`crates/core/ipc/src/fastcall.rs`, `crates/core/devif/src/lib.rs`,
`crates/core/syscall/src/khost.rs`.

## The call family

One family of five calls. Each has two forms: the **register form** moves up to
four words in registers and carries no capability of its own, no deadline and no
label; the **descriptor form** carries a [`MsgDesc`](abi.md#the-message-descriptor):
up to `IPC_MSG_INLINE_WORDS` inline words, `IPC_MSG_MAX_CAPS` capability
entries, a deadline and a label. `a1 == 0` (the accept's `a0 == 0`) selects the
register form. `a0`..`a6` below name argument and output positions; the
registers they map to on each ISA are in the table in
[abi.md](abi.md#entering-the-kernel).

| Call | Register form | Descriptor form |
|---|---|---|
| `SYS_IPC_CALL` | `a0` `Cap<Endpoint>` (`WRITE`), `a1 = 0`, `a2`..`a5` request words. Result: `a0` reply word 0, `a1`..`a3` reply words 1 to 3, or a negative code | `a0` `Cap<Endpoint>` (`WRITE`), `a1` `*mut MsgDesc`. Result: 0 when answered (the answer is written over `*a1`) |
| `SYS_IPC_ACCEPT` | `a0 = 0`. Result: `a0` handle of the exchange, `a1` caller's task id, `a2`..`a5` request words, `a6` the server's handle of the capability the call moved (a sentinel when none); `-1` when nothing arrived | `a0` `*mut MsgDesc`, `a1` flags (`IPC_ACCEPT_F_POLL`: never block, `Again` when nothing is queued). `MSG_MORE` in the written flags: another call is queued for this server. Result: the call's handle (the reply warrant's name, `>= 0`), `-1` when nothing arrived, `Fault` (the call stays accepted: answer or delegate it by the returned handle) |
| `SYS_IPC_REPLY` | `a0` handle, `a1 = 0`, `a2`..`a5` reply words. Result: 0 delivered, `Over` stale handle, `-1` other refusal | `a0` handle, `a1` `*const MsgDesc`. Result: 0 |
| `SYS_IPC_REPLY_ACCEPT` | `a0` handle from the previous accept, `a2`..`a5` reply words; `a1` is not read. Result: as the register-form accept; `Over` stale, `NotOwner` other refusal of the reply (nothing accepted) | none |
| `SYS_IPC_REPLY_DELEGATE` | `a0` call handle, `a1` the `Cap<Thread>` (`WRITE`) `SYS_THREAD_CREATE` gave for a thread of the caller's own process. Result: 0 | the same |

`SYS_IPC_REPLY_ACCEPT` is the server side of a request loop: it answers
the exchange in hand and then blocks for the next request on the caller's own
endpoints in one trap. The accept blocks for up to eight wakes before it
returns `-1`. The IPC fast path (Kconfig `IPC_FASTPATH`) takes only the
register form of `SYS_IPC_CALL` and `SYS_IPC_REPLY_ACCEPT`. It hands the
hart to the parked peer without a pick when the scheduler's direct-switch rule
allows it (Documentation/scheduler.md, "Direct switch"): a reservation held by a
third task, such as the per-hart irq thread's, does not refuse the hand-off; a
caller or server that holds a reservation, or runs as a reservation's proxy, takes
the ordinary switch so the reservation is charged (ktest
`ipc_fastpath_switches_directly_beside_a_reservation`, canary `ipc-direct-resv`).

A call blocks until it is answered. Capability entries move to the other side
all or nothing, before the answer is published. A descriptor-form server
receives the words, its own handles for the moved capabilities, the badge of
the capability the call came through (`MSG_BADGED` set), the deadline, the
clock id and the label. A register-form accept names four words and one
capability: it takes a descriptor-form call that fits them (at most four
words, at most one capability, no deadline, no label bit of its own; the badge
is not reported) and refuses any other with `MsgForm`. The register-form call
carries no badge, so one made through a badged endpoint capability is refused
with `MsgForm` before anything is queued: a badged capability calls in the
descriptor form.

While containment is armed, the capability resolve of a call on a task-hosted
endpoint is refused, so a contained task cannot open new service requests; a
call on a kernel-hosted endpoint still resolves, and the op class that acts is
refused inside the call.

Errors of `SYS_IPC_CALL`:

| Code | Meaning |
|---|---|
| `PeerDied`, `Revoked` | the call completed without an answer |
| `MsgForm` | the server took the call with a register-form accept and the call carried more than it names; the server sees nothing and every capability the call carried is back in the caller's table |
| `Invalid` | a descriptor the kernel refuses: unknown version, counts above its limits, a mode other than MOVE/DUP, flag bits other than `MSG_KEEP`, a reserved label bit, or a `clock_id` other than `ClockId::MONO` |
| `Deadline` | the descriptor's deadline is at or before now, or, for a call a server makes while it works on a call with a deadline, the deadline of that call is; refused before queueing, nothing moved |
| `Admission` | the server's scheduling context cannot meet the deadline, or a server asked a deadline later than the call it works on; the descriptor read back holds a receipt and a counter-offer ([Deadline chains](#deadline-chains)). Refused before queueing, nothing moved |
| `RtProxy` | the caller is a real-time task and the endpoint is a proxy |
| `Fault` | the descriptor is unreadable |
| `-1` | the capability or a transfer is refused (one code on purpose, so the refusal does not reveal which); also when the wait ran out and the call was withdrawn |

The descriptor-form `SYS_IPC_REPLY` answers once, as the holder of the call's
reply warrant. To a register-form call only the first four words travel and no
capability may (`Invalid`). It returns `NotOwner` when the caller holds no
warrant of an unanswered call, `Over` when the call ended between that check and the
answer (the moved capabilities go back), and `-1` for a refused transfer.
`SYS_IPC_REPLY_DELEGATE` moves the warrant so that only the thread the handle
names may answer; it returns `Over` when the call is over, `NotOwner` when the
caller does not hold the warrant, and `CapStale` when `a1` is no live Thread
handle of the caller: a task id is not one, and a handle to a thread that
ended is stale. A Thread handle carries no `DUP` or `TRANSFER`, so it never
leaves its process.

Source: `crates/core/abi/src/syscall_nr.rs`, `crates/core/abi/src/ipc_msg.rs`,
`crates/core/syscall/src/dispatch.rs`, `crates/core/syscall/src/ipc_v2.rs`, `crates/core/syscall/src/thread_cap.rs`,
`crates/core/ipc/src/fastcall.rs`, `crates/core/ipc/src/ep_queue.rs`.

### Measuring the call family

vsbench prices the descriptor-form call beside the register form
(`userspace/bench/vsbench`, lane filter `ipc` and `chain`; instructions per operation
under `-icount shift=0,sleep=off` at one hart, the bench-minimal kernel of the robot
cell, `tools/bench/vsbench_aarch64.sh` for both ISAs; before = the lanes' commit, after
= this series):

| Lane | riscv64 before | riscv64 after | aarch64 before | aarch64 after |
|---|---:|---:|---:|---:|
| `syscall-floor` (control) | 305 | 305 | 262 | 262 |
| `ipc-roundtrip` (register form, `SYS_IPC_REPLY_ACCEPT`) | 3,412 | 3,412 | 3,081 | 3,081 |
| `ipc-call-v2` (`MsgDesc`, no deadline; descriptor accept, `SYS_IPC_REPLY`) | 12,748 | 12,830 (+82) | 10,742 | 10,792 (+50) |
| `ipc-call-v2-dl` (the same, a deadline 1 ms ahead, a server with a call budget) | 13,082 | 13,320 (+238) | 11,020 | 11,199 (+179) |

The register-form lane is bit-identical on both: the fast path (`fastpath.rs`,
`ep_queue::fast_call`, `fast_reply`) is not touched, and a call with a deadline never
takes it. The descriptor-form deltas are unprofiled. x86_64 was not measured.
Linux has no call that carries a deadline; the pair is `SCHED_DEADLINE` on a pipe
ping-pong: its `ipc-call-v2` and `ipc-call-v2-dl` lanes carry the same labels
(`tools/bench/chain_linux.sh`, not run by the AzOS gate). `ipc-chain-3` prints that the
three-server chain has no number on AzOS (it needs two more server images); the chain is
measured by the `ipc_chain_demonstrator` ktest and, as processes and pipes on both
sides, by `pipe-chain-3` and Linux's `chain-late`. The `ipc-roundtrip-port` lane does not
finish on riscv64 on this configuration with or without these changes; the
descriptor-form lanes run before it. The sched-rt smoke rows (`band/edf/cbs/admit/ring3`)
pass with `IPC_CALL_BUDGET_ENFORCE` on and off under `-icount` at one hart (riscv64): the
EDF and CBS jobs miss nothing in either, the worst response differs by 0.3 % at most.

The same lane on a kernel with its daemons (`vsbench_compare.sh` product column; aarch64
built from the same configuration without `bench-minimal`), against the bench-minimal
kernel and a Linux 6.12 pipe ping-pong in the same QEMU, before and after the
direct-switch rule stopped refusing for a third task's reservation:

| `ipc-roundtrip` | riscv64 before | riscv64 after | aarch64 before | aarch64 after |
|---|---:|---:|---:|---:|
| bench-minimal kernel | 3,442 | 3,445 | 3,101 | 3,105 |
| kernel with its daemons | 10,581 | 4,003 | 9,419 | 3,615 |
| Linux pipe round trip | 10,260 | 10,263 | 8,437 | 8,430 |

Before, every hand-off of the loaded kernel was refused (the per-hart irq thread's
reservation) and ran the full pick twice per round trip; after, every hand-off in the
window switches directly. x86_64 has no irq thread and was not measured.

## Deadline chains

A call can carry an absolute deadline (`MsgDesc::deadline`, on `ClockId::MONO`).
A server that is asked for work on a deadline, and needs another server for
part of it, is the middle of a chain. The kernel makes three promises about the
chain; each is checked before anything is queued or moved, so a refusal costs
the caller nothing but the answer.

**Admission at every hop.** The server's scheduling context decides whether it
can finish in the time left: a server with its own reservation by its relative
deadline, a passive server (one with a per-call budget, `call_budget_us` of its
topology row) by that budget against the budget the caller's reservation has
left. A refused call returns `Admission` with a receipt (the id of the
`call-admission` decision record, which `why` resolves) and a counter-offer in
the descriptor it reads back: word 0 the receipt, word 1 the kind of the offer,
word 2 its value, and `deadline` the deadline offered. A caller that takes the
offer copies it into its request and calls again.

A kernel task that calls a ring-3 server and waits at most `W` carries the deadline
`post + W`, so the time left at admission is always below `W`: a server whose
reservation has a relative deadline of `W` or more is refused every such call. A
reservation an in-kernel caller waits for therefore declares at most `W / 2`
(`azos_topology::builder::proxy_server_deadline_us`; the INA219 host takes it from
`PROXY_REPLY_TIMEOUT_MS`), and a build whose wait cannot hold the reservation's
budget fails.

| Kind | Offer |
|---:|---|
| 1 | a later deadline, absolute nanoseconds |
| 2 | a budget the caller must lend, microseconds |
| 3 | the ceiling of the call the caller is working on, absolute nanoseconds |

**One deadline for the whole chain.** A task that accepts a call with a deadline
(with the descriptor form of the accept; the register form refuses such a call)
works under that call's reply warrant until it answers, and the kernel keeps a
*ceiling* for the warrant: the deadline of the call. A call the task makes
meanwhile is held to it:

* with no deadline it takes the ceiling, so the next server reads the first
  caller's deadline in the descriptor it accepts, and the call lends the first
  caller's reservation on (the wait graph's call edge), so the chain is
  scheduled by the one deadline;
* with a deadline at or before the ceiling it keeps its own: a server may be
  tighter than the call it works on;
* with a later one it is refused, `Admission` with kind 3 and the ceiling as the
  offer. A server that takes the offer calls again; one that cannot answers
  its own caller with its own `Admission`, carrying the receipt it was given, so
  the chain ends at the first hop that cannot finish;
* if the ceiling itself is at or before now, the call is `Deadline`: the
  chain is over for this hop and no offer could fit.

A server forgetting to pass the deadline on is therefore safe, and one that
inflates it is refused. The rule needs to know which warrant a task works
under. A task that holds live warrants with a deadline (a server that accepted
a second call before answering the first holds two) is held to the earliest of
their ceilings; one that holds none is treated as the first caller of a chain:
its own deadline, as before. Another task, such as the io_ring poller, may read
which warrants a task holds while it accepts or answers: the reader rescans the
call records and writes its result back only if the task's hold word is unchanged,
and every write but a release advances a generation in that word, so a record
answered and reused meanwhile does not pass for the one it read. The generation
has 23 bits and the held count saturates at 255, after which only a rescan lowers it.

**What the caller learns afterwards.** A call with a deadline waits on the
deadline's timer and is withdrawn there (`Deadline`) unless an answer is already
published, so a reply that comes after the withdrawal reaches nobody. The rest of
the promise is admission, the reservation's throttling and a signal at the
answer. An answer published after the ceiling of its call but before the woken
caller settles (a descriptor-form `SYS_IPC_REPLY`) carries `MSG_LATE` in the
flags of the descriptor the caller reads, and the kernel writes one
`call-admission` record with verdict Admit, kind 4 (late) and the numbers ceiling, instant and server, so `why` can explain
a late answer. What a late answer is worth is the caller's business: a control
loop drops the sample, a file server ignores the flag. A server cannot set the
flag; a register-form reply, which carries no deadline, never has it.

**A server's budget per call is enforced.** A passive server (no reservation;
`call_budget_us` in its topology row) runs on its caller's reservation while it
works on a call with a deadline (proxy execution, [scheduler.md](scheduler.md)).
Admission only checks that the budget fits; Kconfig `IPC_CALL_BUDGET_ENFORCE`
makes the scheduler hold the server to it. Each run of the server on the
caller's reservation is added to the call's total, the one-shot timer is armed
for the sooner of the reservation's budget and the call's, and when the call has
used its budget:

* the donation stops: the server runs at its own priority from then on, and the
  reservation's remaining budget stays with its holder, who is not throttled
  for work the server chose to do;
* the server gets a `PORT_EVENT_CALL_NOTICE` on its endpoint with code
  `CALL_NOTICE_BUDGET`, and one `call-admission` record (verdict Admit, kind 2,
  numbers budget and time spent in microseconds, server) is written.

The holder stays blocked until the answer, its call's deadline, the cancel or
`PeerDied`: what the kernel keeps is the holder's budget, not its deadline. An
answer published after the ceiling, before the holder settles, carries `MSG_LATE`. The protection of a root
against a server that hoards is therefore the server's row (the budget it
declares, and `on_failure`), the notice and the record, and the bound: a server
cannot drain more than the one call's budget from a reservation.

A server that dies holding the warrant completes the call `PeerDied` as
before, and the ceiling dies with the call record; a thread the warrant is
delegated to works under it from then on, and the thread that gave it away no
longer does.

**A deadline over a batch of entries.** An `OP_CALL` entry cannot carry a deadline
of its own (the entry has no free 8 bytes), so the page does: `DEADLINE` is
written before `sq_tail` and read once per pass, and every `OP_CALL` entry of the
pass carries it in the descriptor its interface reads, held to the ceiling its
owner works under as a `SYS_IPC_CALL` is (`DEADLINE` 0 takes the ceiling), also
when the poller runs the pass; a pass the owner submits also carries its label and
spends a declassify warrant on the endpoint, one the poller runs neither. The
kernel never refuses an entry for it: an interface that is an effect holds it to what is left of the
deadline (below), so the effect gate refuses what no longer fits and a stop lands.
A refusal that has a receipt leaves it in the entry's window (word 0 the record
id, word 1 its kind, word 2 its value, `CALL_REFUSED_WORDS`); one with none leaves
the window as ring 3 wrote it. Nothing is summed over the batch and the kernel
keeps no batch state: how many of N entries fit is read off the completions in
user space, "k of N" (without `SQE_F_LINK` every entry is answered; with it the
chain stops at the first refusal and the rest complete `Canceled`). For effects
a client can ask before it submits: the dry run of the effect gate (the
speculation interface's, where a build provides it) gives the gate's real answer
for each of N effects with nothing changed. The ring serves kernel-hosted
endpoints only, as `OP_CALL` always did. With `IPC_DEADLINE_CHAIN` off the word is
ignored.

**The effect gate sees the chain's deadline.** A kernel-hosted op runs on its
caller's stack. When the call carries a deadline, the one it was made with or
the ceiling it inherits, the effect it causes is held to the sooner of the op's
own `#[deadline_ns]` and what is left of the call's
(`azos_abi::ipc_msg::effect_deadline_ns`; a call with nothing left is held to 1
ns, never to "none"). The gate is unchanged: an effect whose placement and
commit no longer fit is refused with `Rule::EffectDeadline` and the numbers
`[effect, the deadline it was held to, needed]`, so the end-to-end contract
reaches the wheel. A stop is never refused: a stop under an expired ceiling
still lands. A call to a kernel-hosted interface, and the kernel's own call by name, is never refused by the chain (`Deadline` and `Admission` are for task-served endpoints): it carries the deadline, even a passed one, to the gate.

The ceiling and the warrant a task works under are kernel state in `.bss`
(`crates/core/ipc/src/ep_queue.rs`), valid by the generation of the call
record, so a call that ends in any way leaves nothing to clean up. Kconfig
`IPC_DEADLINE_CHAIN` switches the rule off. A register-form call made by a task
that holds a ceiling is held to it like a descriptor-form call (`Admission`,
`Deadline`, the wait ends at the ceiling) and its server must take it with the
descriptor-form accept; a register-form reply carries no deadline.

## Derived capabilities and caveats

A capability can be narrowed and lent without giving up the original.

- `SYS_CAP_DERIVE` mints a child of a held endpoint capability (needs `DUP`) with a
  subset of the rights, a non-zero badge and an expiry; the child sits in the
  warrant tree under its source, so `SYS_CAP_REVOKE` on the source revokes it.
  `SYS_CAP_REVOKE` revokes every descendant (in any task they were lent or moved
  to) and returns a replacement handle for the source.
- The `ENDPOINT_DERIVE` op ([abi.md](abi.md#op-tables)) does the same and
  attaches up to `CAVEATS_MAX` (4) caveats. Caveats are append-only and the copy
  carries its source's, so it is never less restricted than the capability it
  came from.
- A DUP entry in a message derives a child for the receiver with explicit rights
  and an expiry, never later than the sender's.

Caveat kinds (`azos_caps::cap::caveat`):

| Kind | Value | Argument | Effect |
|---|---:|---|---|
| `EXPIRY` | 1 | monotonic deadline in ns | a use at or after it is `Revoked` |
| `QUOTA` | 2 | uses left | each passing use takes one; at 0 the capability is `Revoked` |
| `NODE` | 3 | node | reserved; a capability that carries one refuses every use |
| `OP_MASK` | 4 | mask of op classes (bit n = class n); on a kernel-hosted endpoint, of IDL ops (bit n = op n) | the capability may be invoked only with those classes (ops) |
| `RECEIPT` | 5 | device (bits 0..16), receipt kind (16..24), `max_age_ms` (24..56) | a use is valid only while the recorder's newest receipt of that kind for that device is at most `max_age_ms` old and no later receipt of the contrary kind contradicts it |
| `DECLASSIFY` | 6 | label bits (`LABEL_*`) | a one-shot warrant to take those bits off one message's label; only a task whose principal is a user may mint one; it is moved, never copied, and the call that presents it spends it |

Source: `crates/core/caps/src/cap.rs` (`caveat`, `CAVEATS_MAX`),
`crates/core/abi/src/invoke.rs` (`ENDPOINT_DERIVE`, `EndpointDerive`),
`crates/core/abi/src/syscall_nr.rs`.

## Memory objects

A memory object (MemObj) is the one kernel object for memory that is named,
charged, transferred or shared. It is named by a `Cap<Shm>`.

| Kind | Raw | Frames | Created by | Charged |
|---|---:|---|---|---|
| `Anon` | 0 | one zeroed frame per page | ring 3 (`SYS_MO_CREATE`) or the kernel | yes |
| `Contig` | 2 | physically contiguous zeroed run, one bus address for a device | ring 3 (`SYS_MO_CREATE`) or the kernel | yes |
| `Paged` | 3 | file pages, filled on demand: a file's page cache | the kernel only | no (system memory) |

A region has at most `MAX_MEMOBJ_PAGES` (64) pages and at most
`MAX_MEMOBJ_HOLDERS` (Kconfig, 8) tasks may hold a reference to it at once; a further
holder is refused at the acquire. Frames of `Anon` and `Contig` objects are
charged to the Domain of the task that holds the owning reference and given
back when the last reference goes.

**Creating.** `SYS_MO_CREATE(a0 = pages, a1 = creation word)`:

| Bits | Field |
|---|---|
| 1..0 | access mode: 0 read-only, 1 read-write |
| 15..8 | kind: `SHM_KIND_ANON` (0) or `SHM_KIND_CONTIG` (2); `Paged` is the kernel's. A `Contig` object takes no `SHM_ATTR_SWAPPABLE`, no `SHM_ATTR_VOLATILE` and no clone, and fails with `NoMemory` when no run of that length is free |
| 23..16 | attributes: `SHM_ATTR_SWAPPABLE` (1, `Anon` only, not with `SHM_ATTR_VOLATILE`): the owner's Domain may compress and swap the object's pages under pressure and any mapper's fault brings them back, but the kernel does not read the object by address (see [memory.md](memory.md), *Swappable objects*); `SHM_ATTR_NO_KERNEL_MAP` (2); `SHM_ATTR_VOLATILE` (4, `Anon` only): the owner may make the object droppable under memory pressure (`MemCtl`, see [memory.md](memory.md)) |
| 24 | `SHM_CREATE_CLONE`: copy-on-write snapshot of the object the capability in bits 63..32 names (`READ`); `a0` is then 0 or the source's page count |
| 63..32 | the source capability when bit 24 is set, else 0 |

Any other bit is `Invalid`. It returns the new `Cap<Shm>` handle, or
`NoMemory`, `Invalid` or `TableFull`.

**Mapping.** `SYS_MO_MAP` with a handle maps the region with its own access
mode and returns the base address. It needs `READ` and `MAP`, and `WRITE` for a
writable region. The mapping is a record of the caller's address space (placed
in the mmap area, whatever the task, so its break stays; its frames are
mapped at once) and is booked in the region, one per task and region
(`Busy` for a second); `munmap` refuses it (`Invalid`), and the caller's
space ending takes it back without freeing a frame of the region. With `SHM_MAP_OP_PROTECT` in `a1` it instead changes
the protection of the caller's mapping, never past what the map allowed
(`SHM_MAP_PROT_WRITE` makes it writable again). With handle 0 it maps anonymous
memory: `a2` length, `a3` protection (`azos_abi::mem::Prot`: `READ`, `WRITE`;
it has no execute bit and any other bit is `Invalid`, so writable and executable
never coexist). `SYS_MO_UNMAP` removes
the mapping and revokes the capability, giving back every reference the caller
held.

**Transferring.** A buffer travels to another task through an endpoint:

- **MOVE.** A `CAP_MODE_MOVE` entry hands the sender's reference, its charge (when it
  holds the owning reference) and its ownership to the receiver and removes the
  sender's mapping. The receiver's Domain is charged first, all or nothing.
- **SHARE.** A `CAP_MODE_DUP` entry needs `DUP` and
  `TRANSFER` on the sender's capability and derives an attenuated child. The
  receiver takes its own reference; its map is bounded by the rights it got and
  the sender keeps its handle and mapping.

**Invoke ops** on a `Cap<Shm>`: `MEMOBJ_ACQUIRE` takes a reference and reads
the geometry; `MEMOBJ_END_DROP` gives up a pipe end ([POSIX byte pipe](#posix-byte-pipe));
`MEMOBJ_RESTORE` takes a reference and brings a swappable object's pages back
(the setup-phase call of a real-time mapper, [memory.md](memory.md#swappable-objects)).

A clone shares frames with its source through the frame reference count until
a write mapping or an explicit break gives the clone its own. A paged object
is a window of one file; its clean pages are droppable and its dirty pages are
written back before they go.

Source: `crates/core/mm/src/memobj.rs`, `crates/core/abi/src/syscall_nr.rs`,
`crates/core/abi/src/invoke.rs`.

## Rings

`crates/core/rings` holds the one single-producer single-consumer index
protocol and the shapes built on it. The crate has no kernel dependency.

| Shape | What it is |
|---|---|
| `Queue<T, N, D>` | In-process SPSC ring, typed slot, compile-time capacity (a power of two). Every item is consumed exactly once. Full policy `Full::Backpressure` (the item comes back) or `Full::DropNewest` (dropped and counted, `Queue::dropped`). |
| `Log<T, N, D>` | One writer, sequence-numbered slots, overwrite-oldest, any number of readers each with a private cursor. A reader that falls behind gets `Next::Overrun(lost)` and jumps to the oldest retained item. `Log<T, 1>` is a latest-value cell: the writer never blocks and a reader retries while a store is in progress. |
| `region::SpscRing` | SPSC ring over a shared mapping, one `u64` per slot. |
| `region::SpscSlots<W>` | the same with `W` words per slot. |
| `region::SpscBytes` | fixed-size byte slots with a 16-byte `SlotInfo` header (`len` u32, `seq` u32, `acq_ns` u64) and a variable-length payload; produced by a `BytesProducer` that never blocks; the newest item is dropped when full. |
| `region::SpscStream` | byte ring: the indices count bytes, a producer publishes any number of bytes with one head store. |
| `region::trace` | the kernel tracer's per-CPU record rings, each record carrying its own sequence stamp. |

`Writer`, `Producer` and `Consumer` are handed out once per ring (a second
request returns `None`) and are neither `Clone` nor `Copy`: one writer is a
property of the type. A `Doorbell` is called after the head moves; a `Queue`
rings it only when its consumer announced that it may be asleep.

**Region layout.** A shared ring is a header at a 64-byte-aligned base, then
the slots; both sides compile the same module, so the layout is a contract.

| Offset | Word |
|---:|---|
| `RING_HEAD` 0 | producer index (free-running `u32`) |
| `RING_TAIL` 64 | consumer index (free-running `u32`) |
| `RING_CONS_WAIT` 128 | consumer-asleep flag |
| `RING_PROD_WAIT` 192 | producer-asleep flag |
| `RING_SLOTS` 256 | first slot |

Each word has a cache line to itself. Fill is `head - tail` (wrapping); the
capacity is a power of two no larger than 2^31. For byte-slot rings the head's
line also holds `RING_DROPS` (8), `RING_WAKES` (12), `RING_GEOM_CAP` (16) and
`RING_GEOM_SLOT_BYTES` (20).

**No kernel entry unless a side must sleep.** The index functions return what
the caller must do next: `RingStep::Done`, `DoneWake { addr }` (the other side
announced it may be asleep: issue `SYS_FUTEX_WAKE` on `addr`) or `Blocked`
(full for a push, empty for a pop); and `RingSleep::Retry` (the index moved
while announcing) or `Wait { addr, expected }` (`SYS_FUTEX_WAIT`). Lost
wakeups are closed twice: in ring 3 by a Dekker handshake (a sleeper stores its
flag, fences and re-reads the index; a waker stores the index, fences and reads
the flag), and in the kernel because the futex compares the index word with the
value the sleeper last saw under the same lock the wake takes.

**Trace region.** A header (`HDR_MAGIC` "KTR1", version `major.minor` (a reader takes any minor of its major, refuses another major), record size 32,
rings, entries, policy, timestamp source and rate, compiled classes, runtime
mask) followed by one ring per CPU (at most `TRACE_MAX_CPUS` = 64). Each ring
has a tail word the consumer writes, a drops word the producer writes, and
32-byte records `{ ts u64, seq u32, event u16, cpu u8, flags u8, args [u32; 4] }`.
A record is published by its own `seq`; there is no shared head or doorbell,
and the reader polls. Policy `POLICY_DROP` refuses the newest record when full;
`POLICY_OVERWRITE` never refuses and the reader counts records overwritten under
it as lost. The producer treats everything the reader can write as untrusted.
The fourth argument of the IPC call and reply events is the flow id of the request chain (0: none; written 0 until a minter exists).

`azos_channel::Channel<T>` (`crates/core/channel`) is a `Log` of one slot plus a
timestamp, with a publisher that masks preemption around a store.

Source: `crates/core/rings/src/lib.rs`, `crates/core/rings/src/queue.rs`,
`crates/core/rings/src/log.rs`, `crates/core/rings/src/region/mod.rs`,
`crates/core/rings/src/region/bytes.rs`, `crates/core/rings/src/region/stream.rs`,
`crates/core/rings/src/region/trace.rs`, `crates/core/channel/src/lib.rs`.

## POSIX byte pipe

A pipe is an `SpscStream` byte ring in a `Cap<Shm>` region both ends map, a
header of end counts and sleep events, and the futex as the doorbell. Data moves
with no kernel entry unless a side has to sleep or the other side said it may be
asleep. `BytePipe::init` starts a pipe in a fresh region (capacity a power of
two of at least `PIPE_BUF`); `BytePipe::open` attaches to one; `read` and
`write` take a `Sys` (the futex wait, wake and process id) and a `nonblock` flag.

| Behaviour | Mechanism |
|---|---|
| EOF on the last writer's close | the region counts writer ends (`BytePipe::writers`); a read of an empty pipe with none left returns `Ok(0)` after one more look at the ring |
| `BrokenPipe` with no reader | a write with no reader end returns `PipeError::Broken`; a writer asleep on a full ring is woken by the last reader's close |
| `O_NONBLOCK` | an argument of each call (a property of the open file description, not of the region): `PipeError::WouldBlock` where a blocking call would sleep |
| atomic small writes | a write of at most `PIPE_BUF` (4096) bytes goes in whole or not at all, under the writer lock |
| interrupted sleep | `PipeError::Interrupted` on a stop request |

Header words (beyond the four ring words): magic `"BPIP"` at 4, capacity at 8,
writer count at 12, reader count at 16, read event at 20, write event at 24,
writer lock at 32, reader lock at 36. Several processes may hold one end, so
writers take a lock word around the part of a call that touches the head, and
readers one around the tail; a lock word holds the owner's process id above two
flag bits (locked, waiters).

The kernel keeps who holds which end, per holding process, and is the only
writer of the two count words: the creator starts with one of each, a spawn move
list and a fork hand ends over (`Header::add_end`), a process gives an end up
with `MEMOBJ_END_DROP` (`Header::drop_end`), and a process's death gives up what
it still holds and opens a lock word it died owning (`Header::recover_locks`).
Programs only load the counts. A reader sleeps on the event word, which the
futex compares, so a state that changes no ring index (the last writer leaving)
still wakes it.

Source: `crates/core/bytepipe/src/lib.rs`, `crates/core/rings/src/region/stream.rs`.

## Futex

`SYS_FUTEX_WAIT(addr, expected, timeout_ns)` blocks while the aligned 32-bit
word at `addr` holds `expected`, until a wake, the relative timeout (0 means
none) or a stop. `SYS_FUTEX_WAKE(addr, n)` wakes at most `n` waiters on the word
and returns how many.

| Result | Meaning |
|---|---|
| 0 | woken |
| `Again` | the word differs from `expected` |
| `TimedOut` | the timeout expired |
| `Interrupted` | a stop request |
| `Fault` | the word is not readable |
| `Invalid` | misaligned |

A word is keyed in the futex table (`crates/core/sched/src/futex_table.rs`) one
of two ways. `Key::Shared` is `(object id, offset)` for a word inside a mapped
`Cap<Shm>` region, so tasks that map the region at different addresses meet on
it (the two sides of a shared ring); no physical address is ever a key.
`Key::Private` is `(process id, address)` for any other word, so only the
threads of one process meet on it. The wait reads the word and files its row
under the table lock, and a wake takes the same lock, so a wake cannot be lost.
The io_ring's `OP_NOTIFY_WAIT` completes on a change of a shared word.

The native surface is these two calls. The Linux personality additionally
supports requeue futex operations over the same table.

### Priority-inheriting words

With an operation in the high half of `a1`, the same calls run the PI word
protocol: `FUTEX_OP_PI_LOCK` and `FUTEX_OP_PI_TRYLOCK` on `SYS_FUTEX_WAIT`,
`FUTEX_OP_PI_UNLOCK` on `SYS_FUTEX_WAKE`. The word is `name | FUTEX_WAITERS |
FUTEX_OWNER_DIED`, 0 free. A waiter sleeps on the wait graph and the owner runs
at least at the waiter's attribute until it lets go; the release hands the word
to the top waiter.

The name is the owner's slot in its process's thread table and the generation
the slot had when the thread took it (`crates/core/sync/src/pi_names.rs`). The
kernel looks a name up in the caller's process only, so a word can name a
thread of that process or nobody, never a task of another one. A name of no
live thread (unknown, of a thread that left, or of a slot another thread took
since) boosts nothing and answers `CapStale`, unless the word carries
`FUTEX_OWNER_DIED`. Ring 3 never builds a name: the kernel writes the caller's
when it takes a free word for it, so a thread learns its own with one trylock on
a word of its own (`azos_libsys::pi::PiSelf::learn`). `azos_libsys::pi::PiLock`
then takes and lets go of a free word with a compare-exchange and enters the
kernel only on contention. A word of a shm region is `Invalid`: another process
may write it.

A personality runtime whose program writes its own thread ids into PI words
(the hosted Linux runtime) names each of its threads with `FUTEX_OP_PI_NAME` on
`SYS_FUTEX_WAKE` and passes `FUTEX_PI_FOREIGN` in the low half of `a1`: the
kernel then reads and writes those ids, looked for among the caller's process's
threads. The in-kernel Linux personality's words hold its TIDs, also of the
caller's process only (`ESRCH` otherwise).

Source: `crates/core/abi/src/syscall_nr.rs`, `crates/core/sched/src/futex.rs`,
`crates/core/sched/src/futex_table.rs`, `crates/core/sync/src/pi_futex.rs`.

## Event ports

An event port multiplexes several sources into one wait. `DOMAIN_CREATE_PORT`
makes a `Cap<Port>`; `PORT_BIND` adds a source; `SYS_PORT_WAIT` or `PORT_POLL`
takes an event; `PORT_DESTROY` frees the port.

`PORT_BIND` words: `w0` the source type, or-ed with `PORT_BIND_F_REMOVE`
(`0x100`) to remove; `w1` the source's capability (for a timer, its deadline);
`w2` the event key; `w3` a doorbell's word offset or an interrupt line's CPU
(0 for every other source).
The port handle needs `WRITE`.

| Source | `PORT_SRC_*` | Bound with | Event type |
|---|---:|---|---|
| io_ring | 1 | a `Cap<IoRing>` with `READ` | `PORT_EVENT_RING` (2) |
| timer | 2 | an absolute deadline in ns; one-shot; binding a key already armed re-arms it | `PORT_EVENT_TIMER` (4) |
| endpoint notices | 3 | a `Cap<Endpoint>` with `READ`, held by the serving task; only with Kconfig `IPC_PORT_NOTICES` (a bind is `Invalid` otherwise) | `PORT_EVENT_NO_SENDERS` (5), `PORT_EVENT_SOURCE_GONE` (6), `PORT_EVENT_CALL_NOTICE` (8) |
| memory pressure | 4 | `DOMAIN_SELF` (the caller's own Domain); one port per Domain, a second bind replaces the first; remove takes the port and key | `PORT_EVENT_PRESSURE` (7) |
| interrupt line | 7 | a `ty::IRQ` handle with `READ`, `w3` the CPU (`DEVICE_IRQ_CPU_ANY`: the kernel chooses); mask-until-ACK (`DEVICE_IRQ_ACK`); an `msi.<k>` slot replies its message in `a1`..`a3`; the image's profile must list the line's op class (`DRIVER` of a `Device`) too; remove unbinds the caller's line and posts `PORT_EVENT_SOURCE_GONE` (`Revoked`) | `PORT_EVENT_IRQ` (3) |
| queued calls | 5 | a `Cap<Endpoint>` with `READ`, held by the serving task (`Refused` otherwise); one port per endpoint | `PORT_EVENT_CALLS` (9) |
| doorbell | 6 | a `Cap<Shm>` with `READ`, `w3` the byte offset of a 4-aligned word in the region; only with Kconfig `FUTEX_SHARED` | `PORT_EVENT_DOORBELL` (10) |
| child Domain's end | 8 | a `ty::DOMAIN` handle with `READ` to a live Domain; only with Kconfig `DOMAIN_DEATH_NOTICE` (a bind is `Invalid` otherwise); a revoked handle takes the binding | `PORT_EVENT_SOURCE_GONE` (6), code `PeerDied`, the exit code as `source_id`, once, when the last member ends |
| revocation notices | 9 | taken for a later front (`CAP_REVOKE_NOTICES`); a bind is `Invalid` | none yet |

Events from rings are edge-triggered and coalesced: one event stands for at
least one completion since the last event, so the receiver drains the
completion queue after each. A timer is evaluated lazily by every poll and wait
against the caller's clock. Interrupt events queue on the port's bounded queue
(`PORT_MAX_SOURCES` deep; a delivery that finds it full is dropped, counted
and still wakes). A dropped interrupt event is ACKed at the controller, so its
line fires again once the owner has drained the queue (a line of a throttled
owner stays held until the replenishment). The kernel does so eight times in
a row at most: a line whose owner does not drain stays masked and in service
after that, and the owner's own ACK gives it back. Queued events and table sources alternate when both are ready, so a
storm on one class does not starve the other. A port holds at most
`PORT_MAX_SOURCES` sources (Kconfig `MAX_PORT_SOURCES`, default 16). The
no-senders event is level at bind: binding an endpoint that has no sender
reports one at once. `PORT_EVENT_SOURCE_GONE` is delivered once when a bound
source is destroyed or its owner dies, and frees the source's slot.
`PORT_EVENT_CALL_NOTICE` tells the serving task that a call it holds ended for
its caller: `source_id` the low 32 bits of the call's handle, code `Canceled`
(the caller withdrew, was killed or exited) or `TimedOut` (the reservation the
caller lent ran out while the server, running on it as a passive server, worked
on the call). It rides the bounded queue, as an interrupt's event does, and a
full queue drops it: the call is already over.
The calls source is reported by the call that finds the endpoint's queue
empty (and at bind when one is queued already), once: the server takes calls
with the poll accept until `MSG_MORE` is clear or the accept answers `Again`
(a caller withdrew), so a call queued behind the one announced is not lost and
none is waited for. The doorbell is rung by these wakes of its word:
`SYS_FUTEX_WAKE`, the Linux `FUTEX_WAKE` and the wake half of its requeue, a
kernel producer's wake of a shared ring, a shm pipe's and a kernel pipe's (an
exiting thread's clear-tid and robust wakes ring none): a
consumer announces its sleep on the ring's index word as for a futex wait, then
waits on the port; a push between the two marks the source pending and the
wait returns at once. One port wait therefore covers a server's calls, its
interrupt lines, its timers and the shared rings it consumes: the ring-3
server runtime, `userspace/lib/srv` (`azos_srv`), is that loop with a typed
handler per kind of source. A server with no source but its calls runs the
same handlers sleeping in the blocking accept instead (`Server::calls_only`),
so the IPC fast path's hand-off still reaches it. A server on a port is never
parked in the accept, so that hand-off does not reach it: a lone call costs the
port's wake, the poll accept and the reply (two kernel entries more than the
parked server's reply-and-accept, and the port lock), while a burst costs the
accept and the reply per call. vsbench prices it: `ipc-roundtrip-port` against
`ipc-roundtrip` (Linux: `epoll_wait` before each `read` against the plain
`read`). An accept that also wakes on port events would keep the hand-off, but
the fast path resumes a parked server past the accept's own exit, where its
port registration would be left behind, so it is not offered.
The pressure source has no slot: the Domain keeps the port's reference, and the
reclaim task queues one event per change of the Domain's frame-budget level
(`source_id` 0 normal, 1 warning from the high watermark, 2 critical at the
limit) before it compresses any of the Domain's pages; a first warning gives the
program one poll to give memory back. It exists only with Kconfig
`MM_RECLAIM_COMPRESS` (a bind is `Invalid` otherwise).

**The 16-byte event:**

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | key, as bound |
| 8 | 1 | source type (`PORT_EVENT_*`) |
| 9 | 1 | CPU (`PORT_EVENT_CPU_OFFSET`): for `PORT_EVENT_IRQ`, the CPU the line is routed to; 0 for every other event |
| 10 | 2 | code (`PORT_EVENT_CODE_OFFSET`): a positive status code for a notice (`NoSenders`, `Revoked`, `PeerDied`), 0 for an ordinary event |
| 12 | 4 | source id |

`SYS_PORT_WAIT(a0 = port handle with READ, a1 = 16-byte buffer, a2 = deadline)`
takes the deadline as absolute nanoseconds (`u64::MAX` none; an instant already
passed polls). It returns 16 with the event written, 0 when the deadline passed
with nothing ready, or a negative code: `Invalid` (null buffer), the handle's
`CapStale` / `CapKind` / `CapPerms`, `Fault` (checked before anything is
dequeued; a write that still faults puts the event back at the head of the
port's queue, and when that queue is full the newest queued event is dropped,
as an arrival at a full queue is), `CapStale` if the port is destroyed during the wait, `TableFull` when
the port has its maximum number of waiters, `Busy` when the scheduler refused
to block. `PORT_POLL` is the non-blocking form (`Again` when empty).

Every port carries a generation stamped at create from its slot, so a reference
to a destroyed port, or to its index after another port took it, answers stale
and touches nothing. A waiter registers with the port under the same hold as its
empty poll, so an event between the poll and the block is not lost.

Source: `crates/core/ipc/src/port.rs`, `crates/core/abi/src/syscall_nr.rs`,
`crates/core/abi/src/invoke.rs`, `crates/core/syscall/src/ipc_handlers.rs`.

## io_ring

An io_ring is a submission queue and a completion queue in one 4 KiB page the
kernel and one task share. `SYS_RING_SETUP(a0 = out_ptr)` allocates the ring,
mints a `Cap<IoRing>`, writes the ring page's user address to `*a0` and maps the
page read-write and never executable; `SYS_CAP_CLOSE` unmaps it. The task fills
submission entries, advances `sq_tail`, and calls `SYS_RING_ENTER(a0 = handle)`
(needs `WRITE`), which returns the number of entries processed.

**Page layout** (`azos_abi::io_ring`, asserted against the kernel's struct):

| Offset | Size | Field |
|---:|---:|---|
| `HEADER` 0 | 8 | the version header (`IO_RING_VERSION`, 1.0, size `RING_LAYOUT_SIZE` 3624), one word written at setup; `libsys::ring::setup` refuses a page whose header `azos_abi::version::check` refuses (`RingError::Abi`) |
| `SQ_HEAD` 8 | 4 | kernel consumes from here |
| `SQ_TAIL` 12 | 4 | ring 3 produces to here |
| `SQ_ENTRIES` 16 | 32 x 32 | submission queue (`SQ_SIZE` = 32 entries) |
| `CQ_HEAD` 1040 | 4 | ring 3 consumes from here |
| `CQ_TAIL` 1044 | 4 | kernel produces to here |
| `CQ_ENTRIES` 1048 | 32 x 16 | completion queue (`CQ_SIZE` = 32 entries) |
| `DATA` 1560 | 2048 | shared data buffer (`DATA_SIZE`) |
| `SQ_FLAGS` 3608 | 4 | `SQ_F_SQPOLL` (1): a poller runs the ring; `SQ_F_NEED_WAKEUP` (2): the poller parked, publish `sq_tail` then kick |
| `DEADLINE` 3616 | 8 | the absolute deadline (`ClockId::MONO` nanoseconds, 0 = none) the entries of a pass are held to; ring 3 writes it (`Ring::set_deadline`) before it publishes `sq_tail`, the kernel reads it once per pass |

**Submission entry (32 bytes):** `opcode` u16 at 0, `flags` u16 at 2,
`param0` u32 at 4, `param1` u32 at 8, `param2` u32 at 12, `addr` u16 at 16,
`reg` u16 at 18, `user_data` u64 at 24. `param0` is a handle, a badge or a
scalar; `param1` is an offset into the data buffer or a scalar; `param2` is a
length or a count; `addr` and `reg` carry a sector number (block opcodes) or a
registered buffer's slot (`reg`). `SQE_F_LINK` (bit 0 of `flags`) links the
next entry: it runs only if this one completed in the same pass and succeeded,
otherwise it completes with `Canceled` and `CQE_F_REFUSED` without running.
`SQE_F_FIXED` (bit 1) names a registered buffer instead of a data-buffer window:
`reg` is the buffer's slot, `param1` the offset inside it and `param2` the length
(see below); only `OP_NET_SEND`, `OP_NET_RECV`, `OP_FILE_READ` and `OP_FILE_WRITE`
take it, any other opcode refuses it with `Invalid`.

**Completion entry (16 bytes):** `user_data` u64 at 0 (copied from the
submission), `result` i32 at 8 (bytes, or a negative code), `flags` u32 at 12:

| Flag | Meaning |
|---|---|
| `CQE_F_REFUSED` (1) | the kernel refused the entry; `result` is `-Status`. Clear when the operation ran: `result` is then the operation's own answer, so a refusal is never mistaken for one. |
| `CQE_F_QUEUED` (2) | accepted onto a queue (the write-back cache, a NIC transmit ring) or completed by the device without a flush behind it (a block write); not yet durable or on the wire. Set only with a positive result. |
| `CQE_F_DURABLE` (4) | an `OP_FSYNC` completed at a flush point. Set only with result 0. |

**Opcodes:**

| Opcode | Value | Meaning |
|---|---:|---|
| `OP_NOP` | 0 | completes with 0 |
| `OP_NET_SEND` | 8 | queue a send on a socket handle (`WRITE`); completes `CQE_F_QUEUED` with the bytes taken: a stream takes up to the connection's MSS, a datagram longer than the link carries is refused (`-1`), never cut |
| `OP_NET_RECV` | 9 | receive from a socket handle (`READ`) without waiting: the byte count, `Again` with nothing queued on a datagram socket (`0` there is an empty datagram; on a stream `0` is nothing queued), `-1` for a socket that cannot receive, `Invalid` for a zero-length window, `Eof` once a stream has ended |
| `OP_BUF_REGISTER` | 10 | pin a range of a `MemObj` this task maps as registered buffer `reg`: `param0` a `Cap<Shm>` handle (`READ \| WRITE \| MAP`), `param1` the byte offset, `param2` the length |
| `OP_BUF_UNREGISTER` | 11 | give back the pin of registered buffer `reg` |
| `OP_FILE_READ` | 12 | `NODE_READ` on a file handle into a data buffer window; completes from the io_ring worker, never in the submit (Kconfig `IORING_ASYNC`) |
| `OP_FILE_WRITE` | 13 | `NODE_WRITE` on a file handle from a data buffer window; completes `CQE_F_QUEUED` from the io_ring worker |
| `OP_CALL` | 14 | an IDL call on a kernel-hosted endpoint (below) |
| `OP_TIMER` | 16 | complete at an absolute deadline; 1 if already passed, otherwise parked and completes with 0 in the first pass at or after it |
| `OP_NOTIFY_WAIT` | 17 | complete when a futex word in a `Cap<Shm>` region changes (1 if it already differs) |
| `OP_SQPOLL_START` | 18 | start a kernel poller that consumes the queue without a syscall; allowed only when the owner's topology row declares `sqpoll_idle_ms`, else `Refused`. The poller runs at the owner's base priority in the fair range; a real-time owner gets none (`NoMemory`, recorded as a refused class, site `SITE_SQPOLL_RT_OWNER`) and keeps submitting |
| `OP_FSYNC` | 19 | make the writes queued before it durable; completes with `CQE_F_DURABLE` after the flush, never by waiting in the submit |
| `OP_BLOCK_READ` | 20 | read sectors of a partition into the data buffer; `param0` is the `block` endpoint's badge (partition `n` is `n + 1`), `param2` a multiple of 512. Queued on the block request layer and parked; the bytes land in the window when the completion is posted. A real-time owner's entry, and one a real-time thread runs for its process, is refused `RtProxy` at the submit with an `rt-block-io` record, in every build: the worker is fair |
| `OP_BLOCK_WRITE` | 21 | write sectors of a partition from the data buffer (copied at the submit). Queued and parked; completes `CQE_F_QUEUED` (completed by the device with no flush behind it, not yet durable). Refused for a real-time owner as `OP_BLOCK_READ` is |

**Registered buffers.** The data buffer of the ring page is 2 KiB, and every
entry that moves bytes through a user pointer pays to validate that range and
to bounce through a kernel buffer. `OP_BUF_REGISTER` does that once: the kernel
takes a reference on a `MemObj` the task already maps (it does not take an
object table slot, `MAX_MEMOBJS` is not touched), checks the range lies in one
physically contiguous run of the object's frames and that no clone shares one,
and keeps the direct-map address under a slot (`IORING_MAX_REGBUFS` per ring).
An entry with `SQE_F_FIXED` then names slot, offset and length, and the kernel
reads or fills the frames in place; the owner reads the same bytes through its
own mapping. Every use of a slot is refused `Busy` once its owner no longer
maps the object (released, or moved to another task, whose memory the frames
now are), and a receive or a file read into a buffer also once a clone has come
to share a frame of the object. The pin is given back by
`OP_BUF_UNREGISTER`, the ring's destruction or its owner's exit. Registration
is gated, like any entry, by the owner's seccomp profile (it stands for
`MEMOBJ_ACQUIRE`) and its Domain's pledge mask. The block opcodes do not take
the flag (their `reg` is half of a sector number).

**IDL calls (`OP_CALL`).** A device is an endpoint, and the ring has one entry
for every interface rather than an opcode per device: `param0` is the
`Cap<Endpoint>` handle, `param1` the byte offset of the call's message window in
the data buffer (a multiple of 8; `CALL_WINDOW`, 64 bytes, must fit) and
`param2` the request's word count (1 to `CALL_WORDS`, 8), the IDL header
(`azos_idl::header`: interface, level, op) first, then the arguments in the
IDL's wire form. The kernel copies the words once and decides the entry as it
decides `SYS_IPC_CALL` on an endpoint it hosts, in the same order: the owner's
profile for `SYS_IPC_CALL` and its pledge mask, the handle resolved in the
owner's table (a refusal recorded against the owner), the capability's op mask,
the owner's profile listing the interface, then the interface's own dispatch,
which checks the op's class against the capability's rights. The reply is
written over the window, status first, then the return value, zeros past it;
the completion's `result` is the reply's status (`0` served, else the IDL error
status). A pass under a `DEADLINE` holds every `OP_CALL` entry to it; see [Deadline chains](#deadline-chains). An answer of the interface, a `DENIED` or a halt rule's `REFUSED`
included, is a served reply (`flags` 0); `CQE_F_REFUSED` means the interface was
never reached, and the window is left as ring 3 wrote it. A pass serves a
device only when its backing driver declares that the op cannot sleep
(`khost::ring_served`): the motors and the PWM channels (register writes), a
GPIO pin on a controller whose `may_sleep` is false (the board's), the I2C
interface and the power monitor (an I2C part, or a ring-3 host's reply) only on
a build whose bus completes a transfer without sleeping
(`i2c::transfer_may_sleep`: not on the DesignWare or K1 controllers, which
sleep up to `I2C_XFER_TIMEOUT_US` per transaction) and a kernel host, and the
sensors that are streams, copies of the newest sample their task published
(the IMU, encoders, odometry, rangefinders, battery, GPS, digital lines). Such
an op is bounded by its own work, not free: it may run inline in a real-time
submitter and in the SQ poller. Every other device and interface (the ADC,
which waits in the ADS1115's queue; the clock, power, network and volume
interfaces) and a
task-hosted endpoint is refused `Unsupported`: the client makes the typed call. `libsys::ring::Ring::call`
and `reply` write and read the window; `libsys::dev::reply_value` decodes it.

**Authorization.** Each entry is checked, in order, against the ring owner's
seccomp profile for the call the opcode stands for, the owner's Domain pledge
mask for the same call, the capability the owner must hold, and, for a write,
containment; it then runs through the same function its typed call runs. A
refused entry completes with `CQE_F_REFUSED` and one of, in the order checked:
`Unsupported` (an opcode this kernel does not execute), `Refused` (seccomp, for
the call), `Denied` (the pledge mask), `Unsupported` (a file entry on a kernel
without a file service) or `Invalid` (an argument rejected before the capability
check reads it), `CapPerms` (a capability the owner does not hold, or an op its
mask omits), `Again` (a write refused by containment), or the typed call's own
code. An `OP_CALL` learns its server only from the endpoint capability, so its
`Unsupported` (a task-hosted endpoint) and its `Refused` (seccomp for the
interface) come after that check. At most `RING_SQ_SIZE` entries run per
submit, and never one whose completion the CQ has no room for: `SYS_RING_ENTER`
returns `Busy` when an entry is pending and the CQ is full, with nothing run
and `sq_head` still naming that entry. Without a poller a pass is a submit; a
parked timer completes on the owner's next `SYS_RING_ENTER`. The number of rings
is bounded by Kconfig `MAX_IO_RINGS`.

**Data entries are queued (Kconfig `IORING_ASYNC`, default on).** A submit does
no file system or device work. A block entry becomes a request of the block
request layer (`crates/drivers/block/src/queue.rs`) and parks on the ring like a
timer or an fsync, counting against `IORING_MAX_PARKED`; a file entry is run, in
SQ order, by the io_ring worker (`ioring-wk`). The worker starts the queued
requests, sleeps for the oldest, and posts the completion through the CQ and the
ring's port, so a completion does not wait for the owner's next
`SYS_RING_ENTER`. The kernel owns the request's buffer: a write's bytes are
copied out of the data window at the submit and a read's are copied in when the
completion is posted, so the device never sees the shared page and a ring
destroyed with requests in flight leaves them to the worker. A block entry the
request layer cannot take (a board whose disk is not behind it, a full queue, a
run longer than one device command, no free parked slot) runs on the synchronous
path in a task that may block, and on the worker's otherwise. A network send is
unchanged: it already queues on the socket and the NIC and never waits.

An io_ring can be bound to an event port (`PORT_SRC_RING`) so that a completion
wakes a waiter.

Source: `crates/core/abi/src/io_ring.rs`, `crates/core/ipc/src/io_ring.rs`,
`crates/core/syscall/src/ioring_ops.rs`, `crates/core/syscall/src/ipc_handlers.rs`.
