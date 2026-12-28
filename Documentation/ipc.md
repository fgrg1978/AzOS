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

A create that is followed by a refused grant (a full capability table) destroys
the object it drew, for an endpoint, a port or an io_ring alike, and only that
incarnation: each pool counts the wraps of every slot (its epoch), and the
rollback names the epoch it drew under. A slot that was freed, wrapped and drawn
again under the same generation by another task is left alone.

A capability for an endpoint found by name is granted with the capability table
locked, and only if that endpoint is still live in the epoch it was found in. A
destroy and wrap sweep walks every table under the same lock, so no capability
lands behind it. A server claim made on the found endpoint is given back by the
same rule when the grant is refused.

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
claimed) refuses calls, except a descriptor-form call with a deadline to the
endpoint of a dormant lazy row (Kconfig `LAZY_START`): it wakes the row and
waits for its server until the deadline (`Deadline`) or a stop (`Interrupted`).
Without a deadline, and in the register form, the call is refused and wakes
nothing. If the serving task dies, or the endpoint is destroyed,
while a call is queued or in service, the caller completes with `PeerDied` or
`Revoked`. When the serving task replaces its image (`execve`), the calls it had
accepted complete with `PeerDied`, and the queued ones wait for the new image.
Every task-served call lends the caller's priority and, to a
passive server, its reservation within the caller's budget, with deadline
admission additionally applied when the call carries a deadline. Each task
has at most one call in flight.

Limits: endpoints in the machine (Kconfig `IPC_ENDPOINTS`), endpoints per
Domain, shared by its threads (`IPC_ENDPOINTS_PER_TASK`), names of at most `ENDPOINT_NAME_MAX` (24)
bytes, compared whole. A destroyed endpoint's slot is free again after a grace
period: a task that creates an endpoint while every free slot waits for one sleeps
until a slot is back, and is told the table is full only for a pool of live
endpoints or a grace period longer than `RCU_STALL_TIMEOUT_MS`. The wait is the same for
a real-time task, so one creates its endpoints before its periodic work starts. An endpoint created under a name starting with
`PROXY_NAME_PREFIX` (`rpc-`) is a proxy: the local face of a service on
another node. A real-time task that calls a proxy is refused with
`RtProxy` before the call is queued.

### Server groups

The task that creates an endpoint serves it. Other tasks of its Domain can
join its server group (`ENDPOINT_JOIN`) and leave it (`ENDPOINT_LEAVE`); both
answer the number of tasks that serve the endpoint. A task joins with a
capability that carries `READ`, the right to receive, and whose `OP_MASK`
holds the serve class; the same applies to leaving. The handle the creation gives
has no mask, so it names no class of the endpoint's own: the creator makes a serve
capability from it with `ENDPOINT_DERIVE`, `READ` and an `OP_MASK` that holds the
class. The group is bounded by
`IPC_GROUP_MAX`, which counts every member, also one blocked in a call it
makes; at 1 an endpoint has only its owner and the group costs nothing.

A join is refused when nobody serves the endpoint, when a live update of its
server is open (a group is not handed over), when the task is in another
Domain (a call moves its capabilities into the owner's table, which the
members share) and when the group is full. The owner does not leave: it
destroys the endpoint. A member with calls in service answers them before it
leaves. The group ends with its owner: a new owner of the endpoint starts
alone, and a task that exits leaves every group it joined.

Every member accepts: a queued call goes to the member whose accept takes it,
which holds its reply warrant and answers it (the owner does not answer what a
member took, and a task outside the group takes nothing). A member that exits
completes the calls it had in service with `PeerDied`; delegating a warrant
between two members is not a delegation to a task outside the group.

A call to an endpoint with a group picks one member. The most urgent member
parked in its accept is woken for it and the caller lends its priority to that
member; members of equal urgency take turns. With none parked the call is queued
for a running member, and every member that is not parked is stamped, so one
that is about to sleep looks at the queue again. Every member's ready bit is
set, so a member that gets to its accept first takes the oldest call, not only
the ones named for it, and a call never waits behind a busy member while another
one is in its accept. The caller's priority follows the call to the member that
took it. A parked member is claimed by the wake that takes it from its sleep:
callers that arrive together wake different members. A pick, a wake and a
retarget touch at most `IPC_GROUP_MAX` members. The fast path, which hands the
call to a parked owner without queueing it, is not used on an endpoint with a
group.

When a member leaves or exits, the calls queued for it are the owner's, with
the priority they lend, and the remaining members are woken for them. A group
left with no member is an ordinary endpoint again. When the owner exits or
closes its last `READ` and members remain, the first member becomes the owner:
the endpoint, its capabilities and its queued calls stay, the calls the old
owner had in service end `PeerDied`, and its event-port binding ends with its
server. With no member the endpoint ends as it does for a single server.

The right to be a member is the Domain's, as the capability table is: a group
lasts while the table of the owner's Domain holds a serve capability to the
endpoint, one with `READ`, not expired or revoked, whose `OP_MASK` names the
serve class. When the last one clears (a delete, a revoke, a move to another
Domain, an exec that drops it) every member leaves at once: the calls queued for
them are the owner's, the calls they had in service end `Revoked`, and the
endpoint is an ordinary one. A member is woken out of its accept, takes no call, and its next
`SYS_IPC_ACCEPT` answers `Revoked` once, also when it polls. A join whose capability clears while it completes is undone the same
way. The owner needs no serve capability. The root capability of an endpoint
(the one its creator holds, `READ` and `DUP`) is the only unmasked capability
that may derive a copy whose mask names the serve class. A capability that reaches
its deadline ends the group in the same way, used or not, unless the table holds another
one that lasts longer. The kernel's capability sweeping task is woken for the first
deadline and does it, so the end comes as late as that task waits for a CPU
(it runs outside the real-time set where there is one).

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

`MsgDesc::origin` tells a server whose row says `sees_origin` which launch a call
acts for, through any number of servers that made it for another (`MSG_FOR`), and
`request` is the caller's number for it. Neither grants anything. `label_wide` must be
zero today (see [the message descriptor](abi.md#the-message-descriptor)).

| Call | Register form | Descriptor form |
|---|---|---|
| `SYS_IPC_CALL` | `a0` `Cap<Endpoint>` (`WRITE`), `a1 = 0`, `a2`..`a5` request words. Result: `a0` 0 when answered, with the reply words in `a1`..`a4`, or a negative code | `a0` `Cap<Endpoint>` (`WRITE`), `a1` `*mut MsgDesc`. Result: 0 when answered (the answer is written over `*a1`) |
| `SYS_IPC_ACCEPT` | `a0 = 0`. Result: `a0` handle of the exchange, `a1` the word of the endpoint the call came through, `a2`..`a5` request words, `a6` the server's handle of the capability the call moved (a sentinel when none); `-1` when nothing arrived | `a0` `*mut MsgDesc`, `a1` flags (`IPC_ACCEPT_F_POLL`: never block, `Again` when nothing is queued). `MSG_MORE` in the written flags: another call is queued for this server. Result: the call's handle (the reply warrant's name, `>= 0`), `-1` when nothing arrived, `Fault` (the call stays accepted, its handle is lost and the capabilities it moved are closed) |
| `SYS_IPC_REPLY` | `a0` handle, `a1 = 0`, `a2`..`a5` reply words. Result: 0 delivered, `Over` stale handle, `-1` other refusal | `a0` handle, `a1` `*mut MsgDesc`. Result: 0 |
| `SYS_IPC_REPLY_ACCEPT` | `a0` handle from the previous accept, `a1 = 0`, `a2`..`a5` reply words. Result: as the register-form accept; `Over` stale, `NotOwner` other refusal of the reply (nothing accepted) | none |
| `SYS_IPC_REPLY_DELEGATE` | `a0` call handle, `a1` the `Cap<Thread>` (`WRITE`) `SYS_THREAD_CREATE` gave for a thread of the caller's own process. Result: 0 | the same |

`SYS_IPC_REPLY_ACCEPT` is the server side of a request loop: it answers
the exchange in hand and then blocks for the next request on the caller's own
endpoints in one trap. The accept blocks for up to `IPC_CALL_WAKE_RETRIES` wakes (Kconfig, default 8) before it
returns `-1`. The IPC fast path (Kconfig `IPC_FASTPATH`) takes only the
register form of `SYS_IPC_CALL` and `SYS_IPC_REPLY_ACCEPT`. It hands the
hart to the parked peer without a pick when the scheduler's direct-switch rule
allows it (Documentation/scheduler.md, "Direct switch"): a reservation held by a
third task, such as the per-hart irq thread's, does not refuse the hand-off; a
caller or server that holds a reservation, or runs as a reservation's proxy, takes
the ordinary switch so the reservation is charged (ktest
`ipc_fastpath_switches_directly_beside_a_reservation`, canary `ipc-direct-resv`).

A descriptor-form `SYS_IPC_CALL` is handed to a server parked in its accept the
same way when a register-form accept could take it: at most four words, no
capability, no deadline (its own or an inherited ceiling) and no label of its
own. Such a call runs the descriptor call's own checks, once, in the same code as
the queued call (authority on the endpoint capability, the deadline and its
admission, the label and badge, the lent priority); only the delivery differs:
the call is written into the parked server's accept instead of the queue. Any
other descriptor call is queued as before. The caller leaves no resume point:
its answer is a descriptor, written into its memory when it runs again
(ktest `ipc_typed_call_takes_the_fast_path`, canary `ipc-typed-fast-skip-canary`).

An accept is the task's, not an endpoint's: it takes a call queued on any
endpoint the task serves, as a group member too. It names the endpoint each call came
through, in `a1` of the register form and in `MsgDesc.endpoint`, and never the caller's task id. A task that
serves several endpoints reads the word of each at start
(`azos_libsys::served_endpoint`, or `CAP_INFO_QUERY` on the handle it serves
with) and picks the interface by it: the header in word 0 is the caller's own
claim, and a caller holds the endpoint it called and no other. `INADRV.ELF`
serves `PowerMon` on `endpoint.powermon` and `DevicePower` on
`endpoint.pm-monitor-ina` this way. A server that tells its clients apart badges the
capabilities they hold and takes the descriptor form.

In both forms `a0` is the kernel's status alone. A reply word may hold any
value, and no word a server sends reads as a refusal of the kernel's (ktest
`ipc_reply_word_not_status`).

A call blocks until it is answered. A call with no deadline has no timeout: an
answer, the death of the server, the destruction of the endpoint or a kill ends
it, and the kernel gives it up (`-1`) only after `IPC_CALL_WAKE_RETRIES` wakes
that brought no answer. A call with a deadline waits at most until it and then
returns `Deadline`, the call withdrawn. Capability entries move to the other side
all or nothing, before the answer is published. A descriptor-form server
receives the words, its own handles for the moved capabilities, the endpoint and
the badge of the capability the call came through (`MSG_BADGED` set), the deadline, the
clock id and the label. A register-form accept names four words and one
capability: it takes a descriptor-form call that fits them (at most four
words, at most one capability, no deadline, no label bit of its own; the badge
is not reported) and refuses any other with `MsgForm`. The register-form call
carries no badge, so one made through a badged endpoint capability is refused
with `MsgForm` before anything is queued: a badged capability calls in the
descriptor form.

A descriptor-form accept declares the most capabilities the server takes with
the message, in `n_caps` of the descriptor it passes. A call that moves more is
refused with `MsgForm`, at the accept if it was already queued and before
anything moves while the declaration of the server's last accept stands, so a
caller cannot leave capabilities in the table of a server that did not ask for
them. `libsys::ipc::accept_msg` declares none; a server of an interface whose
ops take capabilities declares `<Name>Idl::REQ_CAPS_MAX` (`accept_msg_taking`,
or `Handler::TAKES` in the service loop) and closes the ones a refused request
brought. A thread that never accepted with a descriptor has declared nothing
and takes any.

A caller declares in `reply_caps` of its descriptor how many capabilities it
takes with the reply, 0 by default. A reply that moves more is refused to the
server with `MsgForm` before anything moves, so a server cannot leave
capabilities in the table of a caller that asked for none; the call stays open
and the server may answer again without them. The count is also the consent to pay: a memory object the reply moves is taken for
the caller in the same step, as a map would take it, and when the caller may not borrow or own it the reply is refused to the
server with `Quota`: nothing moved, the server keeps the capability, the object and its mapping, and the call stays open. A
caller that never maps what it asked for spends its own account, not the server's. A client the IDL generates declares
what its method returns.
The count also bounds the open files of a reply; a file lands under the caller's descriptor quota.

While containment is armed, the capability resolve of a call on a task-hosted
endpoint is refused, so a contained task cannot open new service requests; a
call on a kernel-hosted endpoint still resolves, and the op class that acts is
refused inside the call.

Errors of `SYS_IPC_CALL`:

| Code | Meaning |
|---|---|
| `PeerDied`, `Revoked` | the call completed without an answer |
| `MsgForm` | the server took the call with a register-form accept and the call carried more than it names, or the call moves more capabilities than the server's accept declared; the server sees nothing and every capability the call carried is back in the caller's table |
| `Invalid` | a descriptor the kernel refuses: unknown version, counts above its limits, a mode other than MOVE/DUP, flag bits other than `MSG_KEEP`, a reserved label bit, or a `clock_id` other than `ClockId::MONO` |
| `Deadline` | the descriptor's deadline or an enforced chain ceiling is at or before now; refused before queueing, nothing moved. Also a timed wait that reached its deadline before an answer: the call is withdrawn, and the capabilities it carried are back in the caller's table if it was still queued |
| `Admission` | the server's scheduling context cannot meet the deadline, or the requested deadline exceeds an enforced chain ceiling; the descriptor read back holds a receipt and a counter-offer ([Deadline chains](#deadline-chains)). Refused before queueing, nothing moved |
| `RtProxy` | the caller is a real-time task and the endpoint is a proxy |
| `Fault` | the descriptor is unreadable, or the answer could not be written back into it: the call has run, whatever kept the page out, and is not to be repeated |
| `CapStale`, `CapPerms`, `TableFull` | a capability entry is stale, lacks the required rights, or cannot fit in the receiving table |
| `-1` | the endpoint capability is refused or a call with no deadline was given up after `IPC_CALL_WAKE_RETRIES` wakes with no answer |

A capability that comes back after a failed call comes back under a new handle: the
word it was sent as stays stale, as after any move. The kernel writes the new handle
over the entry's `handle` in the caller's descriptor, and leaves the rest as sent. It
has the rights and the deadline the entry asked for. An entry the kernel did not
rewrite did not come back: its word still names a capability only when the call was
refused before anything moved, or when the entry was a copy. When the kernel cannot
write the descriptor it closes the capabilities only that write would have named and
answers `Fault`: a table holds no capability its owner was not told of. A reply refused
after its capabilities moved, and a spawn refused after its move list did, follow the
same rule. The register form (`SYS_IPC_REPLY_ACCEPT` included) and
`SYS_IPC_REPLY_DELEGATE` move no capability of the server.

The descriptor-form `SYS_IPC_REPLY` answers once, as the holder of the call's
reply warrant. To a register-form call only the first four words travel and no
capability may (`Invalid`). It returns `NotOwner` when the caller holds no
warrant of an unanswered call, `Over` when the call ended between that check and the
answer (the moved capabilities come back under new handles, written over their
entries), and `Fault` when the descriptor cannot be written then. Capability
entries can fail with `CapStale`, `CapPerms` or `TableFull`, as in a call.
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
left. A refused call returns `Admission` with a receipt (the caller's Domain's
number for the `call-admission` decision record, never the record's own id;
`why` resolves it, [abi.md](abi.md#receipts)) and a counter-offer in
the descriptor it reads back: word 0 the receipt, word 1 the kind of the offer,
word 2 its value, and `deadline` the deadline offered. A caller that takes the
offer copies it into its request and calls again.

In this document *admission* is this check of a call on the kernel's IPC path,
recorded as `call-admission` (verdict Refuse for a refused call, Admit for a late
answer or a spent per-call budget). It is not the accelerator's admission, the
`accel-admission` record of a Domain's device memory and time share
(`crates/core/accel/src/ledger.rs`) and of the inference server's `Broker`
(`userspace/services/infsrv/src/broker.rs`, [accelerators.md](accelerators.md#admission)),
nor the topology's admission, at which task-hosted endpoints are created ([Endpoints](#endpoints)).

A kernel task that calls a ring-3 server and waits at most `W` carries the deadline
`post + W`, so the time left at admission is always below `W`: a server whose
reservation has a relative deadline of `W` or more is refused every such call. A
reservation an in-kernel caller waits for therefore declares at most `W / 2`
(`azos_topology::builder::proxy_server_deadline_us`; the INA219 host takes it from
`PROXY_REPLY_TIMEOUT_MS`). Topology admission checks the server's runtime and
deadline against this wait on each kernel-proxy or reserved-caller edge.

| Kind | Offer |
|---:|---|
| 1 | a later deadline, absolute nanoseconds |
| 2 | a budget the caller must lend, microseconds |
| 3 | the ceiling of the call the caller is working on, absolute nanoseconds |

**One deadline for the whole chain (`IPC_DEADLINE_CHAIN`).** With this option
enabled, a task that accepts a call with a deadline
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
which warrants a task holds while it accepts or answers. The task's hold word names
the warrant with the earliest ceiling: taking a warrant keeps the earlier of the two,
and answering the named one through the descriptor form names the next earliest from
the call records, so a read is one word and one record whatever the number of warrants.
A call that ended another way (a withdrawn caller, a register-form reply) leaves the
word naming an answered record: the reader then rescans the call records and writes its
result back only if the hold word is unchanged. Every write but a release advances a
generation in that word, so a record answered and reused meanwhile does not pass for
the one it read. The generation has 23 bits and the held count saturates at 255, after
which only a rescan lowers it.

**A caller that leaves does not release its server.** A call withdrawn while its
server works on it (the deadline, a cancel, the caller's exit) leaves the server's slot the ceiling
of that call, tied to the server's task: the lowest if several were withdrawn.
A call the server makes meanwhile is held to it as to a live warrant: past the
ceiling it is `Deadline` with the same record, and a call to a kernel-hosted
interface carries it to the effect gate, which refuses an effect that no longer
fits and lands a stop. It ends when the server answers the withdrawn call, takes
its next call or exits; it never rises and never passes to another task. Only the
ceiling is kept, stored before the record is freed: the call's record is free and a late answer is dropped.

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
when the poller runs the pass. The interface and the effect gate judge the entry on
the label its owner had when it published it ([effects.md](effects.md)), whoever
runs the pass; only a pass the owner submits spends a declassify warrant on the
endpoint. The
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
ignored. A block, file or network entry may complete with `Deadline` in a pass whose
word is set: a program that sets it handles that status and a late completion alike.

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
record, so a call that ends in any way leaves nothing to clean up, except the
ceiling a withdrawn, served call leaves its server (up to four per task slot in
`crates/core/ipc/src/ep_queue/retained.rs`: the server works under the lowest,
the least urgent are forgotten past four, and answering or being refused on a
call ends only that call's ceiling; the next accept, or the server's exit, ends
all of them, and an exited server keeps none). Kconfig
`IPC_DEADLINE_CHAIN` switches the rule off. A register-form call made by a task
that holds a ceiling is held to it like a descriptor-form call (`Admission`,
`Deadline`, the wait ends at the ceiling) and its server must take it with the
descriptor-form accept; a register-form reply carries no deadline.

## Derived capabilities and caveats

A capability can be narrowed and lent without giving up the original.

- `SYS_CAP_DERIVE` mints a child of a held endpoint or Domain capability (needs `DUP`) with a
  subset of the rights, a non-zero badge and an expiry; the child sits in the
  warrant tree under its source, so `SYS_CAP_REVOKE` on the source revokes it.
  `SYS_CAP_REVOKE` revokes every descendant (in any task they were lent or moved
  to) and returns a replacement handle for the source.
- The `ENDPOINT_DERIVE` op ([abi.md](abi.md#op-tables)) does the same and
  attaches up to `CAVEATS_PER_DERIVE_MAX` (4) caveats, with at most `CAVEATS_MAX` (8) along the chain. Caveats are append-only and the copy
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

A region has at most `MM_MEMOBJ_MAX_PAGES` pages. Its holder table has one row
per Domain that references or maps it, up to `MAX_MEMOBJ_HOLDERS` (default 8
on Embedded and 16 elsewhere). An acquire needing a new row when the table
is full is refused. Frames of `Anon` and `Contig` objects are
charged to the Domain that made the region and given
back when the last reference goes. A Domain that uses another's region counts it in its account of borrowed memory
([memory.md](memory.md#memobj-and-budget-limits-contract)).

**Creating.** `SYS_MO_CREATE(a0 = pages, a1 = creation word, a2 = clone source)`:

| Bits | Field |
|---|---|
| 1..0 | access mode: 0 read-only, 1 read-write |
| 15..8 | kind: `SHM_KIND_ANON` (0) or `SHM_KIND_CONTIG` (2); `Paged` is the kernel's. A `Contig` object takes no `SHM_ATTR_SWAPPABLE`, no `SHM_ATTR_VOLATILE` and no clone, and fails with `NoMemory` when no run of that length is free |
| 23..16 | attributes: `SHM_ATTR_SWAPPABLE` (1, `Anon` only, not with `SHM_ATTR_VOLATILE`): the owner's Domain may compress and swap the object's pages under pressure and any mapper's fault brings them back, but the kernel does not read the object by address (see [memory.md](memory.md), *Swappable objects*); `SHM_ATTR_NO_KERNEL_MAP` (2); `SHM_ATTR_VOLATILE` (4, `Anon` only): the owner may make the object droppable under memory pressure (`MemCtl`, see [memory.md](memory.md)); `SHM_ATTR_RETAIN` (16) is reserved and refused as `Invalid`; `SHM_ATTR_SECRET` (8) is reserved like it: once served it is `Invalid` with `SHM_ATTR_SWAPPABLE`, `SHM_ATTR_VOLATILE`, a `Contig` kind or a clone |
| 24 | `SHM_CREATE_CLONE`: copy-on-write snapshot of the object the capability in `a2` names (`READ`); `a0` is then 0 or the source's page count |
| 27..25 | block class (`SHM_CLASS_*`: 0 base page, 1 64 KiB, 2 2 MiB, 3 1 GiB): reserved, any value but 0 is `Invalid`. Once served, 4..7 stay `Invalid`, a class the platform cannot serve is `Invalid` (not `NoMemory`), a clone takes class 0 or its source's, and `a0` stays a count of base pages that is a multiple of the block |

Any other bit is `Invalid`, and so is an `a2` without bit 24. It returns the new `Cap<Shm>` handle, or a
refusal that says whose limit it met: `Quota`, the caller's Domain (its share of objects, its page budget, its
kernel memory); `TableFull`, the machine's object table or the caller's handle table; `NoMemory`, no free page, or
no contiguous run of that length; `Invalid`, the words; `Denied`, a policy on the size.

**Mapping.** `SYS_MO_MAP` with a handle maps the region with its own access
mode and returns the base address. It needs `READ` and `MAP`, and `WRITE` for a
writable region. The mapping is a record of the caller's address space (placed
in the mmap area, whatever the task, so its break stays; its frames are
mapped at once) and is booked in the region, one per task and region
(`Busy` for a second); `munmap` refuses it (`Invalid`), and the caller's
space ending takes it back without freeing a frame of the region.

With `SHM_MAP_LOAN` in `a1` the mapping is a **loan**: memory another Domain
lent and can take back (a revoke of its own handle reaches every copy, also one
that was moved). When it does, the mapping stays and reads as zeros, then as
what the holder writes there; the lender sees none of it. A page of a swappable
object that cannot be brought back reads as zeros in the same way. A plain mapping
goes with the object, and the next touch ends the task. A server maps a client's
memory only as a loan (`azos_libsys::mem::borrow`), learns of the loss from
`SYS_CAP_INFO` on the handle, and ends that client's session. A loan costs its
holder one page and its address ends by `munmap`, held or lost.

A mapping, plain or loan, never outlives the authority it stands on: when the
last handle the caller holds to the object goes (`SYS_CAP_CLOSE`, a move, a
revoke), or the handles left lack a right the mapping uses, the access goes with
it, on every CPU, with the references and the pipe ends. A loan then reads as
zeros. So a revoke, which follows handles, leaves no access behind, and a server
keeps the handle of what it borrows for as long as it reads it.

With `SHM_MAP_OP_PROTECT` in `a1` it instead changes
the protection of the caller's mapping, never past what the map allowed
(`SHM_MAP_PROT_WRITE` makes it writable again). With handle 0 it maps anonymous
memory: `a2` length, `a3` protection (`azos_abi::mem::Prot`: `READ`, `WRITE`;
it has no execute bit and any other bit is `Invalid`, so writable and executable
never coexist). `SYS_MO_UNMAP` removes
the mapping and revokes the capability, giving back every reference the caller
held.

**Transferring.** A buffer travels to another task through an endpoint:

- **MOVE.** A `CAP_MODE_MOVE` entry hands the sender's reference to the receiver and removes the
  sender's mapping. In a call the receiver is charged nothing until it maps the region or takes a reference
  on it (in a reply it asked, and is charged at once); it then owns what the sender owned, and the sender stops paying. A sender that ends before that takes the
  region with it: a program that hands over a result waits for the answer before it exits. A server that keeps regions of
  many clients mapped asks `MEMOBJ_DESCRIBE` first and keeps a share for each client: the account is one for all of them.
- **SHARE.** A `CAP_MODE_DUP` entry needs `DUP` and
  `TRANSFER` on the sender's capability and derives an attenuated child. The
  receiver takes its own reference; its map is bounded by the rights it got and
  the sender keeps its handle and mapping.

**Invoke ops** on a `Cap<Shm>`: `MEMOBJ_DESCRIBE` reads the geometry and what using the region costs, and takes nothing;
`MEMOBJ_ACQUIRE` takes a reference and reads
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
| `Log<T, N, D>` | One writer, sequence-numbered slots, overwrite-oldest, any number of readers each with a private cursor. A reader that falls behind gets `Next::Overrun(lost)` and jumps to the oldest retained item. `Log<T, 1>` is a latest-value cell: the writer never blocks and a reader retries while a store is in progress. Reading the next item never waits. The latest item of a one-slot log is waited for while it is stored, so publishing there takes a guard that masks preemption (`NoPreempt`); a ring-3 writer uses two slots. |
| `region::SharedMap` | shared memory mapped for a lifetime. `from_mapping`, unsafe, is the one way in from an address; `mem::Mapped::shared` and `mem::Loan::shared` give one safely. Every ring below is cut from it and checks its alignment, its capacity and its length once, when it is made. |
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
`write` take a `Sys` (the futex wait, wake and the caller's Domain) and a `nonblock` flag.

| Behaviour | Mechanism |
|---|---|
| EOF on the last writer's close | the region counts writer ends (`BytePipe::writers`); a read of an empty pipe with none left returns `Ok(0)` after one more look at the ring |
| `BrokenPipe` with no reader | a write with no reader end returns `PipeError::Broken`; a writer asleep on a full ring is woken by the last reader's close |
| `O_NONBLOCK` | an argument of each call (a property of the open file description, not of the region): `PipeError::WouldBlock` where a blocking call would sleep, and after one wait for a lock another holder keeps |
| atomic small writes | a write of at most `PIPE_BUF` (4096) bytes goes in whole or not at all, under the writer lock |
| interrupted sleep | `PipeError::Interrupted` on a stop request |

Header words (beyond the four ring words): magic `"BPIP"` at 4, capacity at 8,
writer count at 12, reader count at 16, read event at 20, write event at 24,
writer lock at 32, reader lock at 36. Several processes may hold one end, so
writers take a lock word around the part of a call that touches the head, and
readers one around the tail; a lock word holds the owner's Domain (`owner_of` its label) above two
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
word at `addr` holds `expected`, until a wake, the relative timeout or a stop.
A timeout of 0 does not wait (`TimedOut` when the word matches), and
`WAIT_FOREVER` (`u64::MAX`, the value `DOMAIN_WAIT` uses) has no limit. `SYS_FUTEX_WAKE(addr, n)` wakes at most `n` waiters on the word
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

The native surface is these two calls.

### Priority-inheriting words

With an operation in the high half of `a1`, the same calls run the PI word
protocol: `FUTEX_OP_PI_LOCK` and `FUTEX_OP_PI_TRYLOCK` on `SYS_FUTEX_WAIT`,
`FUTEX_OP_PI_UNLOCK` on `SYS_FUTEX_WAKE`. The word is `name | FUTEX_WAITERS |
FUTEX_OWNER_DIED`, 0 free. A waiter sleeps on the wait graph and the owner runs
at least at the waiter's attribute until it lets go; the release hands the word
to the top waiter.

The name is the owner's slot in its process's thread table and the generation
the slot had when the thread took it, counted per slot and per process
(`crates/core/sync/src/pi_names.rs`). The
kernel looks a name up in the caller's process only, so a word can name a
thread of that process or nobody, never a task of another one. A name of no
live thread boosts nothing. A name the process issued to a thread that ended is
a dead owner: the next locker takes the word with `FUTEX_OWNER_DIED` set, and
the waiter that sleeps when its owner exits wakes owning the word with the bit
set, with no list to register; so is a name of a slot another thread took
since. A name the process never issued, or one only another process's thread
holds, answers `CapStale` unless the word carries `FUTEX_OWNER_DIED`; the
answer never depends on another process. `PiLock::lock` returns `Ok` on a
takeover and `PiLock::owner_died` tells. The new owner repairs the state the
lock protects and clears the bit with `PiLock::mark_consistent`. If it unlocks
with the bit set, nobody can trust that state: the word becomes
`0x7FFF_FFFF`, a name no thread is given with the bit, and every sleeper and
every later lock answers `NotRecoverable`. The sleepers are woken one by one,
each by the one before it, so the unlock costs the same with any number of
them. Ring 3 never builds a name: the kernel writes the caller's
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

### Requeue and the PI condition variable

`FUTEX_OP_REQUEUE` on `SYS_FUTEX_WAKE` wakes some waiters of a word and moves
others to a second word, so a broadcast wakes one thread instead of all of them
(Kconfig `FUTEX_REQUEUE`). It always compares the first word with a value, which
the Linux `FUTEX_REQUEUE` form does not, and answers the woken and the moved
counts apart.

A condition variable whose mutex is a PI word uses two operations on the
condition word (Kconfig `FUTEX_PI`): `FUTEX_OP_PI_WAIT_REQUEUE` on
`SYS_FUTEX_WAIT` sleeps until a signal and returns owning the mutex, and
`FUTEX_OP_PI_REQUEUE` on `SYS_FUTEX_WAKE` is the signal, made with the mutex
held. The top waiter wakes owning the mutex if it was free; the others wait for
it unwoken, so the holder runs at the highest of them and its release hands the
mutex to the top. `azos_libsys::pi::PiCondvar` keeps a count of waiters and
makes no call for a signal nobody waits for. The mutex is a native PI word of
the process: a word of a shm region is `Invalid`, as for the lock. Linux
`FUTEX_WAIT_REQUEUE_PI` and `FUTEX_CMP_REQUEUE_PI` run the same table code with
the Linux personality's names.

Source: `crates/core/abi/src/syscall_nr.rs`, `crates/core/sched/src/futex.rs`,
`crates/core/sched/src/futex_table.rs`, `crates/core/sync/src/pi_futex.rs`,
`crates/core/libsys/src/pi.rs`.

## Event ports

An event port multiplexes several sources into one wait. `DOMAIN_CREATE_PORT`
makes a `Cap<Port>` (`w0` its mobility class, `w1` its flags: `PORT_CREATE_F_ACK_ON_WAIT`,
a wait that acknowledges the interrupt lines the port delivered to that thread, is
the one served, and any other bit is `Invalid`); `PORT_BIND` adds a source; `SYS_PORT_WAIT` or `PORT_POLL`
takes an event; `PORT_DESTROY` frees the port.

A later kernel adds event types by adding numbers, and a program skips a type it does not know and waits again: an
unknown event is neither an error nor a reason to stop (the server runtime hands it to `Handler::other`). The key is the
program's own word, except that keys with bit 63 (`azos_abi::reserved::PORT_KEY_LIBRARY`) are the runtime library's:
libsys refuses a program's bind or unbind of one with `Denied`.

One task may own half of the `MAX_PORTS` ports. The last `PORT_RESERVED_SLOTS`
places are for a program that owns none: when only these are free, one that has a
port is refused (`TableFull`). The processes of a Domain and the copies its forks
made count as one program, and the kernel's own ports may take them.

`DOMAIN_CREATE_PORT` takes the port's flags in `w1`; `PORT_CREATE_F_ACK_ON_WAIT`
is the one served, any other bit is `Invalid`. On such a port a thread's next
`SYS_PORT_WAIT` acknowledges the wired interrupt lines whose events that thread
took from the port (by a wait or a `PORT_POLL`), so a handler's loop is one
syscall per interrupt. The acknowledgement is `DEVICE_IRQ_ACK`'s: it runs in
the hold that checks the binding, a line whose handler's budget is spent stays
masked until the replenishment, and a line bound again since the event was
taken is not acknowledged, nor is a line another thread took. A handler that
waits before it has served the device re-arms the line too soon; one that
wants to decide when stays on a port without the flag and acknowledges
itself. A message-signalled slot has no mask and is unaffected.

`PORT_BIND` words: `w0` the source type, or-ed with `PORT_BIND_F_REMOVE`
(`0x100`) to remove; `w1` the source's capability (for a timer, its deadline);
`w2` the event key; `w3` a doorbell's word offset, an interrupt line's CPU, a
message's vector and CPU or a timer's interval (0 for every other source). A bind flag other than
`PORT_BIND_F_REMOVE` is `Invalid` (a timer's own bits apart, below);
`PORT_BIND_F_SHARE` (`0x200`, a binder's events of a coalescing kind not merged
with another binder's) is reserved. A source type the kernel does not serve
is `Unsupported`. A remove takes `w2`, or `w1` for an
interrupt line; every other word but `w0` is 0 (`Invalid` otherwise).
The port handle needs `WRITE`.

| Source | `PORT_SRC_*` | Bound with | Event type |
|---|---:|---|---|
| io_ring | 1 | a `Cap<IoRing>` with `READ` | `PORT_EVENT_RING` (2) |
| timer | 2 | the first absolute deadline in ns on the clock the type word names (`w1`), `w3` the interval in ns (0: once); binding a key already armed re-arms it; see below | `PORT_EVENT_TIMER` (4), `PORT_EVENT_TIMER_CANCELLED` (18) |
| endpoint notices | 3 | a `Cap<Endpoint>` with `READ`, held by the serving task; only with Kconfig `IPC_PORT_NOTICES` (a bind is `Unsupported` otherwise) | `PORT_EVENT_NO_SENDERS` (5), `PORT_EVENT_SOURCE_GONE` (6), `PORT_EVENT_CALL_NOTICE` (8) |
| memory pressure | 4 | `DOMAIN_SELF` (the caller's own Domain), or a `ty::DOMAIN` handle with `READ` (that Domain's pressure is reported to the caller's port, its observer: one observer per Domain, a bind while another live port observes is `Busy`); only with Kconfig `MM_RECLAIM_COMPRESS` or `SCHED_PSI`; one own port per Domain, a second bind replaces the first; remove takes the port and key | `PORT_EVENT_PRESSURE` (7): `source_id` the new level (0, 1, 2), one event per level change; the code the stalled share of the window in per mille (`0..=1000`, "some"), 0 until measured. With Kconfig `SCHED_PSI` the same binding also hears `PORT_EVENT_PRESSURE_CPU` (14): `source_id` the level of the Domain's CPU pressure (0, 1, 2), the code the share of the window in per mille. The own port also gets `PORT_EVENT_TRIM` (19) when a holder of the Domain's capability sends `DOMAIN_TRIM`: `source_id` the pages wanted, `code` the wait in ms |
| interrupt line | 7 | a `ty::IRQ` handle with `READ`, `w3` the CPU (`DEVICE_IRQ_CPU_ANY`: the kernel chooses); a wired bind returns its ACK handle in the primary 64-bit result (`DEVICE_IRQ_ACK`); the image's profile must list the line's op class (`DRIVER` of a `Device`) too; remove unbinds the caller's line and posts `PORT_EVENT_SOURCE_GONE` (`Revoked`) | `PORT_EVENT_IRQ` (3) |
| message of a PCI function | 13 | the function's `ty::MMIO` handle with `WRITE`, by the process that mapped its registers; `w3` the MSI-X vector in the high half and the CPU in the low one (all ones: the kernel chooses). The kernel writes the message in the function's table and answers the binding's handle, as for a line: no source tells ring 3 the address or data. `Quota` past the vectors the function's `[device.NAME]` row grants (`irq.vectors`, one without it); `Unsupported` where the platform does not hold a function to the messages routed for it; the image's profile must list `DRIVER` of a `Device`; remove takes the handle and the vector | `PORT_EVENT_IRQ` (3), acknowledged with `DEVICE_IRQ_ACK`; `PORT_EVENT_SOURCE_GONE` when the kernel resets the function (`Revoked`: bind again) or it left the bus (`NoDevice`), as a line's |
| queued calls | 5 | a `Cap<Endpoint>` with `READ`, held by the serving task (`Refused` otherwise); one port per endpoint | `PORT_EVENT_CALLS` (9) |
| doorbell | 6 | a `Cap<Shm>` with `READ`, `w3` the byte offset of a 4-aligned word in the region; only with Kconfig `FUTEX_SHARED` | `PORT_EVENT_DOORBELL` (10) |
| child Domain's end | 8 | a `ty::DOMAIN` handle with `READ` and op class `WAIT` to a live Domain; only with Kconfig `DOMAIN_DEATH_NOTICE` (a bind is `Unsupported` otherwise); a revoked handle takes the binding | `PORT_EVENT_SOURCE_GONE` (6), code `PeerDied`, the exit code as `source_id`, once, when the last member ends; a Domain whose last member joins another one (a live update's successor, `task_adopt_domain`) ends then, with exit code 0, and a bind after that end is refused like any bind to an ended Domain. A bind that meets the end is told it the same way, or is `CapStale` when the Domain had ended and its exit code is no longer kept |
| revocation notices | 9 | taken for a later front (`CAP_REVOKE_NOTICES`); a bind is `Unsupported` | none yet |
| stop request | 10 | taken for a later front: a stop request to the calling Domain itself; a bind is `Unsupported` | none yet |
| memory object | 12 | a `Cap<Shm>` with `READ`; a revoked handle takes the binding | `PORT_EVENT_OBJECT` (12): a hardware error took contents of the object, `source_id` its handle, the code how many pages. An access to one ends its task with `Faulted(HardwareError)`, so let the object go and make another |
| lazy start | 11 | the component manager alone, source word 0; only with Kconfig `LAZY_START`; remove takes the binding | `PORT_EVENT_LAZY` (11): `source_id` the topology row, once per dormant period of each endpoint (see [services.md](services.md)) |

A timer's type word carries, above the source byte, the kind of the clock its
deadline is on (`PORT_TIMER_CLOCK_SHIFT`: `ClockId::KIND_MONO` when 0,
`KIND_REAL`, `KIND_BOOT`; another kind is `Unsupported`) and
`PORT_TIMER_F_CANCEL_ON_STEP`. A bit of these on another source, or on a remove,
is `Invalid`, and so is an interval above 0 and below Kconfig
`PORT_TIMER_MIN_INTERVAL_US`. A periodic timer is armed in the kernel: it fires at
`first + k * interval` whatever the time its events were taken at, and an event
stands for every period since the last was taken, its code the count (65535 at
most); the caller that keeps up pays one wait per period, and one that
falls behind reads one event. The deadline is converted to the monotonic clock
when the timer is bound. A step of the wall clock converts it again for a `REAL`
timer, which keeps its wall-clock deadline; bound with
`PORT_TIMER_F_CANCEL_ON_STEP` it ends instead with one
`PORT_EVENT_TIMER_CANCELLED` event (code 0) and is gone until a new bind. A step
made while the bind runs counts too: the bind reads the clocks again once the
timer is armed (`port_arm_timer_on`). A timer on `MONO` is not affected by a step. A slew moves no deadline.
A `BOOT` timer's deadline is converted when it is bound.

Events from rings are edge-triggered and coalesced: one event stands for at
least one completion since the last event, so the receiver drains the
completion queue after each. A timer is evaluated lazily by every poll and wait
against the caller's clock.

A producer bound to the port by an entry of the source table never finds the
port full. Binding reserves the entry for the binder: interrupt lines, the lazy
start, a VM monitor's trap page and the display's frame events, and the
bind answers `Full` when the table has no room, when the binder holds its quota
(a quarter of the table, at least one) of a port it does not own, or when
the binders other than the owner together already leave the owner only that
quota. Each post marks the entry pending and raises its count, saturating at
`u16::MAX`, so a burst the owner has not drained is one event. For the sources
that coalesce (io_ring, calls, doorbell, interrupt line, lazy start, VM ring,
frame events) the event's `code` is that count, at least 1; the `source_id` of
a frame event is the last frame's number and the CPU of an interrupt event the
last delivery's. A lazy-start event is one per dormant row, `source_id` the
row. A reserved entry is freed by the binder's unbind and by the binder's exit; the
owner's exit frees the port with its entries. When the binding ends the entry
becomes its `PORT_EVENT_SOURCE_GONE`, which no full queue can lose.

The port's bounded queue (`PORT_MAX_SOURCES` deep) carries only the one-off
notices the kernel raises: a producer that finds it full gets `Full` and the
drop is counted. A moved message-signalled vector is such a notice (an
interrupt event with code 0). An interrupt's line stays masked from its
delivery to the owner's ACK. Queued events and table sources alternate when
both are ready, so a storm on one class does not starve the other.

The port counts what the queue dropped, and once the queue and the sources are
drained the reader gets one `PORT_EVENT_OVERFLOW` (15) whose code is that count
(saturating at 65535, source id and key 0); events dropped from then on are
counted for the next one. A reader that must not lose a notice rereads the
state its events announce when it gets it.

A port carries `PORT_MAX_SOURCES` source entries (Kconfig `MAX_PORT_SOURCES`,
default 16) and takes chunks of 16 more from a machine pool (Kconfig
`PORT_SOURCE_CHUNKS`) as it binds, up to `PORT_SOURCES_MAX` sources (default by
hardware class). A bind past the ceiling, with the pool empty, or that its
binder's Domain cannot pay for is `Full` and takes nothing; an entry past the
port's own is charged to the Domain that binds it, and given back when the entry
goes. One Domain takes at most `PORT_DOMAIN_CHUNKS` chunks of the pool, a quarter of it by default, and the binds the kernel makes for itself another such share, so none can empty it for the rest. A post never takes memory. A source with something to report joins a list
of ready sources when its first post arrives and a take removes the first, so a
take costs the same with one source bound or thousands; timers are kept in
deadline order, so a wait finds the next deadline without a scan. A source is
named by a 16-bit index (`PortLink::slot`). The no-senders event is level at bind: binding an endpoint that has no sender
reports one at once. `PORT_EVENT_SOURCE_GONE` is delivered once when a bound
source is destroyed or its owner dies, and frees the source's slot.
`PORT_EVENT_CALL_NOTICE` tells the serving task that a call it holds ended for
its caller: `source_id` the call's handle, code `Canceled`
(the caller withdrew, was killed or exited) or `TimedOut` (the reservation the
caller lent ran out while the server, running on it as a passive server, worked
on the call). It rides the bounded queue, as an interrupt's event does, and a
full queue drops it: the call is already over.
A call hands its caller's class to the server through the wait graph; an event
posted to a port has no blocked caller. A post lends the task that serves the
port the urgency of its publisher, priority only: the source keeps the most
urgent urgency posted and not yet taken, the waiters the post wakes hold it
from the post and the task that takes the event holds it from the take, until
it waits on the port again or one fair slice passes. Never a deadline or a
bandwidth, never above what the scheduler holds back for that server, and
nothing from a fair publisher. The publisher is named by the post, never read
from the poster's arguments or an entry of a ring:
- a lazy-start request, a doorbell, and the notice of a call its caller
  withdrew: the task that posts, which runs in task context;
- the completion of a ring: the ring's owner, by its own class and priority,
  and not the task that ran the pass (the worker, the poller);
- the notice that a call's budget ran out: the caller of the call, from the
  pick or the tick, where nothing is lent; the urgency stays with that
  notice in the queue and the take of that notice holds it;
- the notice that no sender is left, and an event of an interrupt: nobody. A
  post from an interrupt handler lends nothing.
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
`MM_RECLAIM_COMPRESS` (a bind is `Unsupported` otherwise).

**The 24-byte event** (`PORT_WAIT_EVENT_BYTES`):

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | key, as bound |
| 8 | 1 | source type (`PORT_EVENT_*`) |
| 9 | 1 | CPU (`PORT_EVENT_CPU_OFFSET`): for `PORT_EVENT_IRQ`, the CPU the line is routed to; 0 for every other event |
| 10 | 2 | code (`PORT_EVENT_CODE_OFFSET`), whose meaning is the event type's: see below |
| 12 | 4 | 0 |
| 16 | 8 | source id (`PORT_EVENT_SOURCE_OFFSET`): the whole handle word of a source bound by a handle |

The code has one meaning per event type (`azos_abi::syscall_nr::port_event_code`):

| Code | Event types |
|---|---|
| a status: why the notice was sent | `PORT_EVENT_NO_SENDERS`, `PORT_EVENT_SOURCE_GONE`, `PORT_EVENT_CALL_NOTICE` |
| a count: how many posts of the source the event stands for, saturating at 65535; 0 is at least one, not counted | `PORT_EVENT_RING`, `PORT_EVENT_IRQ`, `PORT_EVENT_TIMER`, `PORT_EVENT_CALLS`, `PORT_EVENT_DOORBELL`, `PORT_EVENT_LAZY`, `PORT_EVENT_OBJECT`, `PORT_EVENT_IRQ_MOVED`, `PORT_EVENT_FRAME`; for `PORT_EVENT_OVERFLOW` the events dropped |
| per mille of the window | `PORT_EVENT_PRESSURE`, `PORT_EVENT_PRESSURE_FULL`, `PORT_EVENT_PRESSURE_CPU` |

A condition that needs another meaning is another event type. A message-signalled
interrupt whose vector moved to another CPU is `PORT_EVENT_IRQ_MOVED` (16), with the
new CPU. Only the kernel binds such an interrupt, so no program receives it. A wired
line that moves stays bound. A frame handed to the display (`Display::vsync`) is
`PORT_EVENT_FRAME` (17), `source_id` its number. A timer ended by a step of the wall
clock is `PORT_EVENT_TIMER_CANCELLED` (18), whose code is a count of 0. A request to give
memory back (`DOMAIN_TRIM`) is `PORT_EVENT_TRIM` (19): `source_id` the pages wanted, `code`
the wait in milliseconds.

`SYS_PORT_WAIT(a0 = port handle with READ, a1 = 24-byte buffer, a2 = deadline)`
takes the deadline as absolute nanoseconds (`u64::MAX` none; an instant already
passed polls). It returns 24 with the event written, 0 when the deadline passed
with nothing ready, or a negative code: `Invalid` (null buffer), the handle's
`CapStale` / `CapKind` / `CapPerms`, `Fault` (checked before anything is
dequeued; a write that still faults puts the event back at the head of the
port's queue, and when that queue is full the newest queued event is dropped
and counted for the overflow event, as an arrival at a full queue is), `CapStale` if the port is destroyed during the wait, `TableFull` when
the port has its maximum number of waiters, `Busy` when the scheduler refused
to block. `a3` is reserved for the number of events the buffer holds: 0 is one event
and anything else is `Invalid`. The result is the bytes written, so a kernel that
serves the count answers 16 per event taken. `PORT_POLL` is the non-blocking form
(`Again` when empty).

Every port carries a generation stamped at create from its slot, so a reference
to a destroyed port, or to its index after another port took it, answers stale
and touches nothing. A waiter registers with the port under the same hold as its
empty poll, so an event between the poll and the block is not lost.

Source: `crates/core/ipc/src/port.rs`, `crates/core/abi/src/syscall_nr.rs`,
`crates/core/abi/src/invoke.rs`, `crates/core/syscall/src/ipc_handlers.rs`.

## io_ring

An io_ring is a submission queue and a completion queue in shared memory.
The default ring fits in one 4 KiB page the kernel and one task share. `SYS_RING_SETUP(a0 = out_ptr, a1 = 0, a2 = entries)` allocates the ring,
mints a `Cap<IoRing>`, writes the ring page's user address to `*a0` and maps the
page read-write and never executable; `SYS_CAP_CLOSE` unmaps it. The task fills
submission entries, advances `sq_tail`, and calls `SYS_RING_ENTER(a0 = handle)`
(needs `WRITE`), which returns the number of entries processed.

**Size.** `a2` 0 asks for the default, 32 entries in each queue. A power of two
up to Kconfig `IORING_SQ_MAX` asks for a larger submission queue, with twice as
many completions (`libsys::ring::setup_sized`); any other value is `Invalid`.
The size is the ring's for life. A larger ring is one physically contiguous run
of pages, charged to its creator like the single page: the first page stays as
below, except that its three arrays (`SQ_ENTRIES`, `CQ_ENTRIES`, `CQ_HANDLES`)
are unused and the real ones follow it, where `GEOMETRY` says. The kernel lays
the ring out from its own copy of the size, never from the page. A single-page
ring comes from the allocator's ring zone; a larger one is an ordinary run.

**Page layout** (`azos_abi::io_ring`, asserted against the kernel's struct):

| Offset | Size | Field |
|---:|---:|---|
| `HEADER` 0 | 8 | the version header (`IO_RING_VERSION`, 1.8, size `RING_LAYOUT_SIZE` 3952), one word written at setup; `libsys::ring::setup` refuses a page whose header `azos_abi::version::check` refuses (`RingError::Abi`) |
| `SQ_HEAD` 8 | 4 | kernel consumes from here |
| `SQ_TAIL` 12 | 4 | ring 3 produces to here |
| `SQ_ENTRIES` 16 | 32 x 32 | submission queue (`SQ_SIZE` = 32 entries) |
| `CQ_HEAD` 1040 | 4 | ring 3 consumes from here |
| `CQ_TAIL` 1044 | 4 | kernel produces to here |
| `CQ_ENTRIES` 1048 | 32 x 16 | completion queue (`CQ_SIZE` = 32 entries) |
| `DATA` 1560 | 2048 | shared data buffer (`DATA_SIZE`) |
| `SQ_FLAGS` 3608 | 4 | `SQ_F_SQPOLL` (1): a poller runs the ring; `SQ_F_NEED_WAKEUP` (2): the poller parked, publish `sq_tail` then kick |
| `DEADLINE` 3616 | 8 | the absolute deadline (`ClockId::MONO` nanoseconds, 0 = none) the entries of a pass are held to; ring 3 writes it (`Ring::set_deadline`) before it publishes `sq_tail`, the kernel reads it once per pass |
| `GEOMETRY` 3624 | 48 | the page's `Geometry`, written by the kernel at setup before the header: where each part of the page starts and how many entries it has; ring 3 uses these and not the constants |
| `TAIL` 3672 | 24 | `RingTail` (minor 1): `batch_seq` (u64, 3672), `principal_tag` (u64, 3680), `replay` (u32, 3688, bit 0) and a reserved u32; ring 3 writes them, all zero today, and a pass over a page that holds anything else is refused `Invalid` with nothing consumed |
| `CQ_HANDLES` 3696 | 32 x 8 | the handle word a completion gives (`CQE_F_HANDLE`), in the slot of its entry |

**Submission entry (32 bytes):** `opcode` u16 at 0, `flags` u16 at 2,
`param0` u32 at 4, `param1` u32 at 8, `param2` u32 at 12, `addr` u16 at 16,
`reg` u16 at 18, `param3` u32 at 20, `user_data` u64 at 24. An entry that names
a capability carries its 64-bit handle word, the low half in `param0` and the
high half in `param3`; a word the owner's table cannot hold is `CapStale`, never
cut down. In the other opcodes `param0` is a badge or a scalar and `param3` is
the high half of a block entry's sector, or zero; `param1` is an offset into the data buffer or a scalar; `param2` is a
length or a count; `addr` and `reg` carry a sector number (block opcodes) or a
registered buffer's slot (`reg`). `SQE_F_LINK` (bit 0 of `flags`) links the
next entry: it runs only if this one completed in the same pass and succeeded,
otherwise it completes with `Canceled` and `CQE_F_REFUSED` without running.
`SQE_F_FIXED` (bit 1) names a registered buffer instead of a data-buffer window:
`reg` is the buffer's slot, `param1` the offset inside it and `param2` the length
(see below); only `OP_NET_SEND`, `OP_NET_RECV`, `OP_FILE_READ`, `OP_FILE_WRITE`,
`OP_BLOCK_READ` and `OP_BLOCK_WRITE` take it, any other opcode refuses it with `Invalid`. `SQE_F_SLOT` (bit 2) names a capability
by its place in the list of a restricted ring (see below). `SQE_F_MULTISHOT` (bit 3) is reserved: an entry that carries a flag outside `SQE_F_KNOWN` is refused with `Invalid`.

**Completion entry (16 bytes):** `user_data` u64 at 0 (copied from the
submission), `result` i32 at 8 (bytes, or a negative code), `flags` u32 at 12:

| Flag | Meaning |
|---|---|
| `CQE_F_REFUSED` (1) | the kernel refused the entry; `result` is `-Status`. Clear when the operation ran: `result` is then the operation's own answer, so a refusal is never mistaken for one. |
| `CQE_F_QUEUED` (2) | accepted onto a queue (the write-back cache, a NIC transmit ring) or completed by the device without a flush behind it (a block write); not yet durable or on the wire. Set only with a positive result. |
| `CQE_F_DURABLE` (4) | an `OP_FSYNC` completed at a flush point. Set only with result 0. |
| `CQE_F_HANDLE` (8) | the entry minted a capability for the ring's owner (`OP_NET_ACCEPT`): its handle word is in this slot of `CQ_HANDLES`, read before `cq_head` passes the entry, and `result` is 0. |
| `CQE_F_MORE` (16), `CQE_F_BUFFER` (32) | reserved: more completions of the submission follow (multishot); the entry used a provided buffer and bits 31..16 are its index. No kernel sets them. |

**Opcodes:**

| Opcode | Value | Meaning |
|---|---:|---|
| `OP_NOP` | 0 | completes with 0 |
| `OP_NET_SEND` | 8 | queue a send on a socket handle (`WRITE`); completes `CQE_F_QUEUED` with the bytes taken: a stream takes up to the connection's MSS, a datagram longer than the link carries is refused (`MessageTooLong`), never cut |
| `OP_NET_RECV` | 9 | receive from a socket handle (`READ`) without waiting: the byte count, `Again` with nothing queued on a datagram socket (`0` there is an empty datagram; on a stream `0` is nothing queued), `-1` for a socket that cannot receive, `Invalid` for a zero-length window, `Eof` once a stream has ended |
| `OP_BUF_REGISTER` | 10 | (Kconfig `IORING_REGBUFS`, else `Unsupported`) pin a range of a `MemObj` this task maps as registered buffer `reg`: `param0` a `Cap<Shm>` handle (`READ \| WRITE \| MAP`), `param1` the byte offset, `param2` the length |
| `OP_BUF_UNREGISTER` | 11 | give back the pin of registered buffer `reg` |
| `OP_FILE_READ` | 12 | `NODE_READ` on a file handle into a data buffer window; `addr` is where in the data buffer the 8-byte place word is (`fs::Place`, as `NODE_READ` takes it); completes from the io_ring worker, never in the submit (Kconfig `IORING_ASYNC`) |
| `OP_FILE_WRITE` | 13 | `NODE_WRITE` on a file handle from a data buffer window, its place word at `addr`; completes `CQE_F_QUEUED` from the io_ring worker |
| `OP_CALL` | 14 | an IDL call on a kernel-hosted endpoint (below) |
| `OP_TIMER` | 16 | complete at an absolute deadline (`param0`, `param1`); 1 if already passed, otherwise parked and completes with 0 in the first pass at or after it. `param2` names the clock (bits 0..8, `ClockId` kind; 0 is monotonic) and bit 8 cancels on a step of the wall clock; `param3` is an interval in microseconds. A `REAL` or `BOOT` deadline is converted again at every look, so a step or a sleep moves it; with cancel on step a `REAL` timer ends `Canceled` when the step generation changed since it parked. With an interval the entry stays parked after each completion, which carries `CQE_F_MORE` and the number of periods it stands for, on the grid `first + k * interval`; `OP_CANCEL` by its tag ends it. An interval is refused on a linked entry and below `PORT_TIMER_MIN_INTERVAL_US`; a clock the kernel does not serve is `Unsupported`. A step reaches a parked entry at its next look (a submit or a pass of the poller), not at the step |
| `OP_NOTIFY_WAIT` | 17 | complete when a futex word in a `Cap<Shm>` region changes (1 if it already differs) |
| `OP_SQPOLL_START` | 18 | (Kconfig `IORING_SQPOLL`, else `Unsupported`) start a kernel poller that consumes the queue without a syscall; allowed only when the owner's topology row declares `sqpoll_idle_ms`, else `Refused`. The poller runs at the owner's base priority in the fair range and follows it; a real-time owner gets none (`NoMemory`, recorded as a refused class, site `SITE_SQPOLL_RT_OWNER`) and keeps submitting |
| `OP_FSYNC` | 19 | make the writes queued before it durable; completes with `CQE_F_DURABLE` after the flush, never by waiting in the submit |
| `OP_BLOCK_READ` | 20 | read sectors of a partition into the data buffer (or a registered buffer, `SQE_F_FIXED`); `param0` is the `block` endpoint's badge (partition `n` is `n + 1`), `param2` a multiple of 512, the first sector 64 bits (`addr`, `reg`, `param3`, low to high; ring minor 2). Queued on the block request layer and parked; the bytes land in the window when the completion is posted. A run the device failed completes `Io`, `Medium`, `DataCheck`, `TimedOut` (the device's budget), `Deadline` (with `CQE_F_REFUSED`: the pass's `DEADLINE` word went by before the request started, so it never does), `NoDevice` or `Unsupported`, and the window is untouched. Every pass checks the threads of the owner's process before issuing raw block I/O. A live RT thread or one that left real-time service with pending entries causes the shared entry to complete with `RtProxy` and an `rt-block-io` record naming that thread |
| `OP_BLOCK_WRITE` | 21 | write sectors of a partition from the data buffer (copied when a pass takes the entry, which may be the worker's, after the submit). Queued and parked; completes `CQE_F_QUEUED` (completed by the device with no flush behind it, not yet durable), or a failure as `OP_BLOCK_READ`. Uses the same RT check as `OP_BLOCK_READ` |
| `OP_NET_CONNECT` | 22 | start the handshake of a socket handle (`WRITE`) to the peer of an `azos_abi::net::ConnectReq` at `param1` in the data buffer (`param2` its length); completes when it ends: 0 connected, `TimedOut` at the request's deadline, `-1` refused or reset. A datagram socket only fixes its peer and completes at once |
| `OP_NET_ACCEPT` | 23 | take one connection from a listening socket handle (`READ`, `param0`); completes when one is there, with `CQE_F_HANDLE` and the new `Cap<Socket>` (`READ \| WRITE \| DELEGATE`, the ring owner's) in `result`; `TableFull` with `CQE_F_REFUSED` when the table is full, the connection then closed |
| `OP_CANCEL` | 24 | withdraw the parked timers, notify waits, accepts and waits for a child whose `user_data` is the 64-bit tag in `param0` (low) and `param1` (high): each completes `Canceled` with `CQE_F_REFUSED`, this entry with how many it withdrew (0 when none is parked under the tag; `Busy` when the tag names only a flush, a block request or a started connect, which keep running). Needs no authority. |
| `OP_DOMAIN_WAIT` | 25 | reap a child when it ends: `param0` the child's `Cap<Domain>` (`READ`, class `WAIT`), as `DOMAIN_WAIT` on that handle. Completes with the child's `ExitNote::code()`, at once if it has ended, else when it does; the exit wakes the io_ring worker, which posts it with no further `SYS_RING_ENTER` (without the worker, Kconfig `IORING_WORKER`, the next pass does). One entry per child, so one enter waits for many. The handle is resolved at every look: revoked meanwhile, the entry completes `CapStale` and the child's notice stays for its parent. `NotChild` when the Domain holds no child of the owner or it was reaped. |
| `OP_BUF_PROVIDE` | 26 | reserved: hand the kernel a group of buffers that completions pick from, named by index (`CQE_F_BUFFER`), never by address. Refused as an unknown opcode until served; opcodes 27 to 31 are refused alike. |

**Registered buffers** (Kconfig `IORING_REGBUFS`, enabled by default on the server preset). The data buffer of the ring page is 2 KiB, and every
entry that moves bytes through a user pointer pays to validate that range and
to bounce through a kernel buffer. `OP_BUF_REGISTER` does that once: the kernel
takes a reference on a `MemObj` the task already maps (it does not take an
object table slot, `MAX_MEMOBJS` is not touched), checks the range lies in one
physically contiguous run of the object's frames and that no clone shares one,
and keeps the direct-map address under a slot (`IORING_MAX_REGBUFS` per ring).
An entry with `SQE_F_FIXED` then names slot, offset and length, and the kernel
copies from or to the frames through the direct map; the owner reads the same
bytes through its own mapping. Every use of a slot is refused `Busy` once its owner no longer
maps the object (released, or moved to another task, whose memory the frames
now are), and a receive or a file read into a buffer also once a clone has come
to share a frame of the object. While the pin lives the object counts for the ring's owner, in the account it was in, though the
owner unmapped or released it (`memobj_buffer_pin`). The pin is given back by
`OP_BUF_UNREGISTER`, the ring's destruction or its owner's exit. Registration
is gated, like any entry, by the owner's seccomp profile (it stands for
`MEMOBJ_ACQUIRE`) and its Domain's pledge mask. A block entry with the flag
(ring minor 9) gives `reg` to the slot, so its first sector is `addr` and
`param3`, low to high: 48 bits, `FIXED_BLOCK_SECTORS`, 128 PiB of 512-byte
sectors into the partition; a run past that takes the data buffer. Its run is
bounded by the buffer instead of the 2 KiB data buffer. The parked entry keeps
the slot and the pin it was queued with: a read whose slot was given back, or
registered again, before the device answered completes `Busy` with
`CQE_F_REFUSED` and nothing is written; a write's bytes were taken when it was
queued, so it completes as the device answers.

**Bytes ring 3 can rewrite.** The data buffer and the registered buffers stay
writable by ring 3 while a pass runs. The kernel never holds a Rust reference to
them: a hook gets a `SharedWindow`, a bounded range it can only copy from or to,
by relaxed atomic words, and whose lifetime ends with the hook's call. An entry's
bytes are read from the window once, so what was checked is what is used. The
head of the submission queue is the kernel's own word; `sq_head` in the page is
only published. A `cq_head` moved past the tail reads as a full queue. A socket
or file entry makes a second copy, from the kernel's bounce buffer to the
socket or the page.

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
containment; it then runs through the same function its typed call runs. The
first two are asked in one place, once per entry, before the opcode's own
handling and for every opcode that has a gate row; an opcode without a row asks
nothing and is refused `Unsupported`. This admission of IPC entries is a different
mechanism from the accelerator Ledger and the inference broker. A
refused entry completes with `CQE_F_REFUSED` and one of, in the order checked:
`Refused` (an opcode the ring gave up), `Unsupported` (an opcode this kernel does not execute), `Refused` (seccomp, for
the call), `Denied` (the pledge mask), `Unsupported` (a file entry on a kernel
without a file service) or `Invalid` (an argument rejected before the capability
check reads it), `CapPerms` (a capability the owner does not hold, or an op its
mask omits), `Contained` (a write refused by containment), or the typed call's own
code. An `OP_CALL` learns its server only from the endpoint capability, so its
`Unsupported` (a task-hosted endpoint) and its `Refused` (seccomp for the
interface) come after that check. At most as many entries as the submission queue holds run per
submit, and never one whose completion the CQ has no room for: `SYS_RING_ENTER`
returns `Busy` when an entry is pending and the CQ is full, with nothing run
and `sq_head` still naming that entry. A submit that meets another pass on the
ring (the worker's, posting a completion, or another thread's) answers 0 and the
worker runs what was submitted once that pass ends, and nothing published after it;
without Kconfig `IORING_WORKER` it is `Busy` and is made again. It is `Busy` too when
the CQ is full, as the worker could run nothing. A pass, the worker's too, stops where
the CQ fills and at a linked entry that waits, and the kernel does not come back for
the rest: after reading completions the owner enters again while `sq_head` is behind
`sq_tail`. Without a poller a pass is a submit; a
parked timer completes on the owner's next `SYS_RING_ENTER`. The number of rings
is bounded by Kconfig `MAX_IO_RINGS`; one task may own half of them, and the last
`IORING_RESERVED_SLOTS` are for a program that owns none, as with ports. Both
refusals are `TableFull`.

**Restricting a ring.** Whoever can write the ring page can queue any entry, and
the kernel runs it with the owner's capabilities. `QUEUE_RING_RESTRICT` on the
ring's handle lets the owner cut down what that reaches, for the ring's life:

- a mask of opcodes. Each call keeps only the opcodes both masks have, so none
  comes back. An opcode outside it is refused before anything is asked;
- a list of handles, given once (at most Kconfig `IORING_MAX_SLOTS`). From then
  on an entry names a capability only by its index in the list, with
  `SQE_F_SLOT`: `param0` is the index and `param3` 0. On a block entry the index
  is of a `block` endpoint's handle, and that handle's badge is the partition. An
  entry that names a capability any other way is refused. An index past the
  list, or the flag on a ring without one, is `Invalid`.

The mask and the list are the kernel's, not on the page. The list holds handle
words, resolved in the owner's table at every use, so closing or revoking a
listed handle ends its use through the ring. A socket an `OP_NET_ACCEPT` mints is
not on the list: the program uses it by its typed calls, or on another ring.

A refused entry completes `Refused` with `CQE_F_REFUSED` and is recorded as a
denial of the ring's owner. The test is made where an entry is run, by every
pass: the owner's submit, the SQ poller's and the worker's, so an entry queued or
handed over before the call meets it too. The call itself is `Busy`, with nothing
changed, while a pass runs or an entry is parked, and for a list also while a
buffer is registered (its index would go on reaching an object off the list): when
it answers 0, nothing outside the restriction runs any more. Only the process that made the ring may
ask, and it may while contained. What an entry does with a listed handle (the
bytes, an offset) is still the page's to say. `libsys::ring::restrict` and
`restrict_to` make the call; after the second the entry builders queue a
handle's index by themselves.

**Data entries are queued (`IORING_ASYNC`, on by default with `IORING_WORKER`).** With this
option off, a submit allowed to block can run disk work synchronously. With
it on, a queueable block entry becomes a request of the block
request layer (`crates/drivers/block/src/queue.rs`) and parks on the ring like a
timer or an fsync, counting against `IORING_MAX_PARKED` (one slot more than that is a
block entry's alone, so waits that never end do not keep a ring from its disk); a file entry is run, in
SQ order, by the io_ring worker (`ioring-wk`). The worker starts the queued
requests, sleeps for the oldest, and posts the completion through the CQ and the
ring's port, so a completion does not wait for the owner's next
`SYS_RING_ENTER`. The kernel owns the request's buffer: a write's bytes are
copied out of the data window at the submit and a read's are copied in when the
completion is posted, so the device never sees the shared page and a ring
destroyed with requests in flight leaves them to the worker.

A block entry that finds the queue full, or no free parked slot, waits its turn:
the submit hands it, and what is behind it, to the worker. The worker does not
wait for the device on its account. It leaves the entry at the head of its ring,
runs the other rings, and tries it again each time a request ends, or another
submitter to a disk that was full gives its slot back; rings that
wait for the same queue take turns, and until the last of them has its slot a
submit hands its block entries over too, so none is overtaken. The entry's
capability, the containment and the pass's `DEADLINE` are asked at every try, and
a ring that is closed takes its waiting entries with it. The worker runs an entry
itself, waiting for the device, only when the layer never takes the run (a board
whose disk is not behind it, a run longer than one device command) or when the
write-back cache still holds what a read asks for. A network send is
unchanged: it already queues on the socket and the NIC and never waits.

**A revoke and a parked entry.** An entry is admitted when it is taken from the
queue. A parked entry that still has something to be given asks again at every
look: a notify wait, an accept and a connect whose capability was revoked in the
meantime complete refused (`CapStale`, `CQE_F_REFUSED`), give no handle and
cancel the entry linked behind them; a connection that waits stays for whoever
may still accept it, and a handshake that had started is the socket's, not
undone. A block entry asks once, at the submit: the kernel has copied the bytes
of a write and holds the request, so it completes with what the device did, as a
synchronous read or write that was running does. A timer and a flush name no
capability. The ring's owner knows that nothing more reaches a partition once
its block entries have completed. Who revoked the capability from another process
sees no such answer: its ring is not theirs to read.

**When the device starts it.** A block entry reached after the pass's `DEADLINE`
completes refused with `Deadline`, and nothing is started. A queued request
carries a start-by time to the block queue: the ceiling of the call the ring's
owner is serving, if any. A request the device did not start by then completes
with `Deadline`. The page's own `DEADLINE` gives no place in the queue unless
Kconfig `IORING_BLOCK_OWN_DEADLINE` is on (default: only with static
separation), because the owner writes it: a near one would start its requests
before those of other Domains.

**Whose urgency the kernel's tasks run at.** The worker takes the ring of the
most urgent owner first (its own class and base priority; the lowest slot among
equals). After as many entries of a ring as the smallest ring holds (32) it
chooses again, so a long queue keeps it from a more urgent owner for one such
turn; rings of equal urgency take turns. A sweep runs of each ring what it owed
when the sweep came to it, and what is submitted later waits for the next one.
From the hand-off to the end of
the ring's pass it is lent the owner's urgency, as any asynchronous lend: for
one fair slice at most, and never into the real-time band. A real-time owner's
file entry therefore still waits behind real-time tasks on the worker's hart.
The SQ poller takes its owner's base priority anew at each pass. When the owner
becomes real-time the poller runs what is already published, clears
`SQ_F_SQPOLL`, leaves `SQ_F_NEED_WAKEUP` set and ends (one record, as for a
refused start); ring 3 enters after each publish from then on.

Closing a ring retires its handle and unmaps the owner's pages. A worker
already serving a batch retains the pages and buffer pins until its pass ends.

An io_ring can be bound to an event port (`PORT_SRC_RING`) so that a completion
wakes a waiter.

Source: `crates/core/abi/src/io_ring.rs`, `crates/core/ipc/src/io_ring.rs` and its modules,
`crates/core/syscall/src/ioring_ops.rs`, `crates/core/syscall/src/ipc_handlers.rs`.
