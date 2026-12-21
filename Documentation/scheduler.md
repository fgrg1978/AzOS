# Scheduler

The scheduler lives in `crates/core/sched` (crate `azos_sched`). It dispatches tasks over per-CPU ready queues, in five classes with a fixed precedence. This document describes the classes, the scheduling context, priority inheritance, CPU placement, and the module layout. Related documents: [time.md](time.md) for clocks and timers, [energy.md](energy.md) for idle states, frequency and placement by energy.

## Priorities and the ready queues

Every task has a priority number in `0..32`; a lower number is more urgent. Each CPU owns one ready queue per priority (32 FIFO lists) and a bitmap of the non-empty ones, guarded by that CPU's lock. A remote CPU may enqueue on the queue it does not own. With `SCHED_REMOTE_WAKE_DEFER` it tries the owner's lock once; if the lock is held (or earlier deferred wakes are pending) the task goes on the owner's lock-free deferred-wake list and the owner queues it when it takes the doorbell IPI, so no CPU spins with interrupts masked on another CPU's lock.

| Constant | Value | Meaning |
|---|---|---|
| `NUM_PRIORITIES` | 32 | priority levels |
| `RT_PRIORITY_THRESHOLD` | 12 | levels `0..12` are the real-time band |
| `DEFAULT_PRIORITY` | 16 | the fair level that weighs as nice 0 |
| `IDLE_PRIORITY` | 31 | the idle task's level |

Levels `12..31` are fair levels. Priority is the only per-task knob the dispatcher reads for the band and the fair class; the class itself is derived from priority and from whether the task holds a reservation (see [Dispatch classes](#dispatch-classes)).

Source: `crates/core/sched/src/task.rs` (constants), `crates/core/sched/src/scheduler/mod.rs` (`PerCpuSched`, `CPU_LOCKS`, `cpu_enqueue_locked`, `cpu_dequeue`, `enqueue_remote_aware`), `crates/core/sched/Kconfig.sched`.

## Dispatch classes

`sc::Class` is the dispatch class. The discriminant is the precedence rank; a runnable task of a lower rank takes the CPU from one of a higher rank.

| Rank | `Class` | Who is in it |
|---|---|---|
| 0 | `Stop` | a per-CPU stop task, and the kernel safety loops |
| 1 | `Dl` | tasks holding an admitted EDF + CBS reservation |
| 2 | `Rt` | fixed-priority band, priority `< RT_PRIORITY_THRESHOLD` |
| 3 | `Fair` | every other task, scheduled by EEVDF |
| 4 | `Idle` | the per-CPU idle task |

`sc::classify(prio, reserved, stop, rt_threshold, idle_prio)` maps a task to its class: stop first, then deadline if reserved, then idle if `prio >= idle_prio`, then `Rt` if `prio < rt_threshold`, else `Fair`. `classes::class_for` applies it with the build's configuration. The class is written where its inputs change (slot creation, base-priority changes, reservation admission and release), not on the switch path.

Classes can be compiled out with `SCHED_CLASS_DL` and `SCHED_CLASS_RT`. `SCHED_CLASS_STOP`, `SCHED_CLASS_FAIR` and `SCHED_CLASS_IDLE` are not optional (`classes.rs` asserts them). Without `SCHED_CLASS_RT`, band levels are scheduled as fair levels. `SCHED_DEFAULT` selects the class of a task created without a class request (by priority, fair, or RT).

Two class vocabularies exist and are separate types:

* `sc::Class` (this section) decides which queue the CPU is taken from.
* `class::SchedClass` (`SafetyCritical`, `HardRT`, `SoftRT`, `BestEffort`, `Idle`, `Interactive`) names the `[class.<name>]` sections of a signed topology; `SchedClass::from_name` parses them; the interactive class is declared as `session` (the interactive shell's row in the built-in topology; a signed topology of a deployment gets it only by declaring `[class.session]`; see [effects.md](effects.md)). The principal belongs to a topology class, so the shell needs a class name of its own. A task in `session` is dispatched as a fair task like `best_effort`, runs at the latency QoS tier (`SchedClass::qos_hint`, applied by `classes::on_row_class` where the row's class is written: slot creation and row application; the task may say otherwise with `SCHEDCTL`'s QoS hint afterwards), and reports `interactive` in `task_class_raw` and in the kernel's log lines, never `best_effort`. The tier decides the task's timer slack and its energy QoS domains; the fair queue's weight is not changed by it. Each task carries one as a raw byte (`Task::sched_class_raw`, `task_class_raw`), set from its topology row and read by admission checks, for example the refusal of a real-time caller on a proxy endpoint (`crates/core/syscall/src/ipc_deadline.rs`); the dispatcher does not use it.

The dispatcher (`do_schedule`) takes its pick from `classes::pick`: the walk of `sc::walk` over a `ClassSet` of five `ClassStep` implementations (`StopClass`, `DlClass`, `RtClass`, `FairClass`, `IdleClass`, each with a `pick_next`), unrolled at compile time and run under the CPU's run-queue lock. The running task competes in its own class and outranks every later class; a class whose budget throttles it takes it out of the competition. `scheduler/wake/preempt.rs` holds the wake-time rule across classes (`must_preempt`, `local_resched`): a task woken onto the waking CPU that outranks the one it runs sets `need_resched`.

Source: `crates/core/sched-core/src/sc.rs`, `crates/core/sched/src/classes.rs`, `crates/core/sched/src/class.rs`, `crates/core/sched/src/scheduler/mod.rs` (`do_schedule`, `cpu_dequeue`), `crates/core/sched/Kconfig.sched` (`SCHED_CLASS_*`, `SCHED_DEFAULT_*`).

## Scheduling context

A task runs on a scheduling context (SC): `classes::SC[slot]`, one `SchedContext` per task slot. Its layout is frozen: `SC_SIZE` is 64 bytes on a 64-bit target (40 on a 32-bit one) and a compile-time assertion fails the build if a field is added. Every field is an atomic, because the wait-graph walk, admission and the inspection tools read it while the owner writes it.

| Field | Meaning |
|---|---|
| `budget_us`, `period_us`, `deadline_us` | reservation parameters (0 = none; deadline 0 = the period) |
| `prio_or_weight` | RT/DL: the level; set with the class by `set_class` |
| `class`, `flags` | `Class` discriminant; `SC_FLAG_TIMER_SLACK` |
| `qos_id` | the task's QoS hint (`QOS_DEFAULT`..`QOS_BACKGROUND`) |
| `blocked_on` | address of the `PiWaiters` the task waits on (0 = none); written only by the wait graph |
| `on_cpu` | CPU the SC runs on, `NO_CPU` if none; written at every switch |
| `irq` | how many interrupt lines this SC serves (`irq_attach` / `irq_detach`) |
| `c_lo_us`, `c_hi_us`, `criticality`, `cluster` | reserved: nothing in the tree writes them |

The SC belongs to its task. The tree does not transfer budget from one SC to another; what a waiting client lends a server is priority (see [Priority donation and the wait graph](#priority-donation-and-the-wait-graph)).

### QoS hints and timer slack

`SYS_SCHEDCTL` with `SCHEDCTL_HINT_QOS` records a QoS hint (0..=3) in the caller's SC; it grants nothing and needs no capability. The timer-sleeper heap reads it: `sc::timer_slack_us` returns how long a timer armed by a task may fire after its deadline. Only the fair class has slack; stop, deadline, real-time and idle tasks get 0 whatever their hint, row or mode. `SlackMode` is `Off`, `Rows` (only a task whose topology row says `timer_slack = true`, recorded in `SC_FLAG_TIMER_SLACK`) or `All`. The heap arms a slack-tolerant sleeper at an instant it already wakes for, inside `[deadline, deadline + slack]` (`TimerHeap::coalesce_target`). Kconfig: `QOS_TIMER_TOLERANCE` (off: `Off`), `QOS_TIMER_TOLERANCE_ROWS_ONLY` (`Rows` instead of `All`; the default of the robot, industrial and automotive presets).

Source: `crates/core/sched-core/src/sc.rs`, `crates/core/sched/src/timer_heap.rs`, `crates/core/sched/src/timer_sleepers.rs`, `crates/core/abi/src/syscall_nr.rs` (`SCHEDCTL_HINT_QOS`, `QOS_*`), `crates/core/syscall/src/schedctl.rs`.

## Stop class

The stop class holds the kernel safety loops marked with `rt::exempt_from_band_cap(idx)`. They declare no budget, are outside the response-time analysis of the band, and their SC is `Class::Stop`.

In the dispatch the exempt loops are the stop class: `rt_core::stop_pick` keeps a running exempt loop, or takes a queued one past any running task, ahead of every reservation and band task; between two exempt loops the more urgent level wins. Stop work runs to completion: a running exempt loop is displaced only by a more urgent queued one (`rt_core::stop_preempts`).

Source: `crates/core/sched/src/classes.rs` (`StopClass`, `class_for`), `crates/core/sched/src/rt.rs` (`exempt_from_band_cap`), `crates/core/sched-core/src/rt_core.rs` (`stop_pick`, `stop_preempts`).

## Deadline class: EDF with CBS

A task holds a reservation `(runtime, period, deadline)` admitted by `rt::reserve`. Time is in microseconds at the interface and counter ticks inside. Each hart keeps its reservations in a set of up to `rt::SET_CAP` (16) entries and schedules them by earliest absolute deadline. Every eligible reservation ranks ahead of every band level (`rt_core::dl_rank` returns 0), so deadline order is across the whole hart; `edf_before` compares a rank and then the deadline.

### Constant bandwidth server

`rt_core::Cbs` is the per-task server:

* **Release rule.** When a task that blocked becomes runnable at `now`, it keeps its `(budget, deadline)` only if the deadline is ahead and the budget left fits the reserved density up to it (`budget / (deadline - now) <= q / d`); otherwise a new server period starts: `deadline = now + d`, full budget (`Cbs::release`).
* **Charge.** Run time is charged against the budget (`Cbs::charge`).
* **Overrun** (`Cbs::exhaust`). A *hard* server is throttled until its deadline and skipped by the pick; a *soft* server has its deadline postponed by one period and its budget refilled, and keeps competing. Overruns are counted.
* **Replenishment** (`Cbs::replenish_if_due`). A throttled server whose deadline has come gets a full budget and the next period.

### Admission

`rt::reserve(idx, Reservation)` admits at run time, on the first hart of the request's CPU mask (narrowed to the task's pin, or to the calling hart for an unpinned caller) that has room. It pins the task to that hart. The level test is the same code the boot admission of topology rows applies (`azos_topology::deadline`), so a set admitted at boot is admitted here.

| Check | Rule |
|---|---|
| shape | `q` and `t` non-zero, `q <= d <= t` (`rt_core::density_ppm`) |
| density | the hart's summed density `ceil(q * 1e6 / min(d, t))` plus the new one stays `<= 1e6` ppm (`rt_core::fits`) |
| band cap | a band task's reservations and declarations on one hart sum to at most `RT_BAND_CAP_PCT` of it |
| levels | only under fixed priority between levels (the `sched-dl-in-level` canary): reservations at different levels pass `levels_check` (`azos_abi::rt_levels`), shared with the boot check. The default dispatch is EDF across levels, where the density sum is the whole test |
| set | the hart's set has a free slot; the task holds no reservation yet |

A refusal is `rt_core::Refusal`; `Refusal::status` gives the syscall result.

| `Refusal` | Status | Cause |
|---|---|---|
| `Malformed` | `Invalid` | zero `q` or `t`, `q > d`, `d > t` |
| `NoRoom`, `BandCap`, `Busy`, `Levels`, `Unschedulable` | `Busy` | no hart fits, band cap, already reserved or set full, level test, the response-time analysis |
| `ClassOff` | `Unsupported` | `SCHED_CLASS_DL` is off (as `SYS_SCHEDCTL` answers for a class compiled out) |
| `Envelope` | `Denied` | the Domain's `rt_time` envelope row holds a reservation of this density (reason 7, `envelope`; below) |

A run-time refusal is printed and, but for `Envelope`, written as a `Rule::DeadlineAdmission` decision record (`rt_core::refusal_numbers`). With Kconfig `EFFECT_WRITE_AHEAD`, `rt::reserve` first asks the effect gate whether the task's Domain may take a reservation of this density (the `rt_time` row of its scheduler class, [effects.md](effects.md)); a refusal there is `Refusal::Envelope` (`Denied`, reason 7, `envelope`) and the gate's own `Rule::EnvelopeRtTime` record instead of the `DeadlineAdmission` one (`rt_receipt::held_by_row`, `rt_receipt::record_refusal`). With the `energy` feature, admission publishes `rt::ADMITTED_PPM[cpu]`, which the energy governor reads (see [energy.md](energy.md)).

### Entry points

`SYS_SCHEDCTL` (`sys_schedctl`) moves the calling task to a class (a handle that names another task than the caller is `Refused`): `SCHEDCTL_CLASS_DL` takes a runtime and a period (the relative deadline is the period), `SCHEDCTL_CLASS_RT` takes a priority, a budget and a period (the declaration above), and `SCHEDCTL_CLASS_FAIR` a priority. DL and RT require a warrant with `WRITE` on a `time` endpoint, checked first; a refusal is recorded. Fair needs the same warrant only for a priority more favoured than the caller's current base priority; it cannot leave the band or a reservation (`Busy`); its priority must be a fair level (`Invalid` otherwise). Topology `deadline` rows reach `reserve` from the spawn path (`crates/core/syscall/src/spawn.rs`). With `IRQ_THREADED`, binding an interrupt line requires the binder to hold a hard reservation (see `crates/core/sched/Kconfig.sched`).

Source: `crates/core/sched-core/src/rt_core.rs`, `crates/core/sched/src/rt.rs`, `crates/core/abi/src/rt_levels.rs`, `crates/core/topology/src/deadline.rs`, `crates/core/syscall/src/schedctl.rs`, `crates/core/abi/src/syscall_nr.rs` (`SYS_SCHEDCTL`), `crates/core/sched/Kconfig.sched`.

## Real-time class: the band

Priorities `0..12` form the band. Dispatch inside it is strict priority, FIFO within a level, with no time slicing; a ready task of a more urgent level preempts (`rt_core`, and `must_preempt` at wake-up). The band always runs before fair and idle work: nothing throttles it while a fair task is ready. What bounds it is admission and a budget per task.

A task from ring 3 enters the band through `SYS_SCHEDCTL` with a declared budget and period (`rt::declare`; the relative deadline is the period). The kernel books it on one hart when two tests pass, and refuses it otherwise with a decision record, fail-closed: the densities of the hart's declared tasks and band reservations stay within `RT_BAND_CAP_PCT` (`BandCap`), and a response-time analysis over every declared task, every reservation and the tick says each still meets its period (`Unschedulable`, `rt_core::rta_ok`). The analysis charges each higher-priority task `budget` per release in the window and adds `LOCK_MAX_HOLD_US` of blocking and release jitter; the tick counts as a reservation of `RT_TICK_COST_US` every `1 / SCHED_HZ`, and the IRQ thread enters as the reservation it is. A reservation is admitted under the same analysis, so declared tasks and reservations fit together on a hart. When no hart takes a request and any hart failed the analysis, the refusal is `Unschedulable`, even if another hart also failed the density test. The analysis walks on a copy of the hart's sets taken under the admission lock and outside it (`admit_fit`); a copy another admission outdated is taken again up to `ADMIT_RACES` times, then the request is refused with `Busy` (cause `admission-raced`): never admitted on a stale view. The walk is capped at `RTA_ROUNDS` rounds per task and a walk that has not settled is refused, so a schedulable set with a very large period against a very small interferer period can be refused too: fail closed.

The blocking term is one lock hold per task (`LOCK_MAX_HOLD_US`; its default is 100 us, 50 on embedded and 200 on server hardware classes). There is no term for contention on a global kernel lock between harts, and the hold bound is checked only by lockdep, where it fails a ktest run with `LOCKDEP_HOLD_ENFORCE` (default y except in a dev build) and is a note without it. So an admitted task meets its period only as far as those two assumptions hold; admission alone is not a proof against contended global locks.

What the analysis does not charge: Stop-class loops, band threads the kernel creates (undeclared), interrupt handlers other than the tick, and a task blocking on a ring-3 server or on a user lock. A declared task that waits on any of them can miss its period without any declared task overrunning.

Each declared task owns a budget per period (`rt_core::Budget`): `budget` ticks of run time in each period of `period` ticks, the periods tiling time from the declaration, whole again at every boundary; there is no carry-over. A task that runs more than its budget inside one period is recorded (`Rule::RtOverrun`) and demoted, alone, to the fair priority it had before; the other tasks of the band are untouched. The enforcement matches the analysis exactly for a task whose jobs are released on the period grid; a job released off the grid and delayed across a boundary can be charged to two periods, and then the task is demoted though it kept its declaration, which fails safe (it keeps running as a fair task and the demotion is recorded). A task that straddles a boundary on purpose can take its budget at the end of one period and again at the start of the next, one extra budget in a window of about two budgets, which the analysis does not charge. A task that runs from the call that declared it is charged from that call. Charging does not stop until the demotion lands, so an overrun found while another is waiting for the pick is kept (`DueSet`), and a task taken out by exit or withdraw is no longer charged.

A demoted task cannot declare again for `RELATCH_PERIODS` periods of its own, or until it exits; the call is refused with `Busy` and only the first refusal is written. The demotion is one decision record from the pick; its console line is written the next time a thread declares, withdraws or reads the counters, so the pick, which runs with interrupts masked, never writes the console. The priority change is the one step that cannot wait: the pick that follows must see a fair task.

The enforcement instant is armed with `timebase::arm_if_earlier`, which only writes the comparator when the instant is earlier than what the hart already has programmed. The kernel's own band threads (the safety loops of the stop class) are part of the image: they declare nothing, are not throttled and stay outside the analysis, as does the time of interrupt handlers other than the tick.

A task that holds a reservation or a declared budget pins its memory against reclaim at any priority, as a task in the band does.

Known gap: a declared RT caller of a ring-3 server is served at the fair floor (priority 12), not in the band, so a lower RT task can delay the server; the donation does not yet lift the donee into the band.

Source: `crates/core/sched-core/src/rt_core.rs` (`Budget`, `rta_response`), `crates/core/sched/src/rt.rs` (`declare`, `admit_fit`, `flush_demote`, `pick`, `tick`), `crates/core/time/src/lib.rs` (`arm_if_earlier`), `crates/core/sched/Kconfig.sched` (`RT_BAND_CAP_PCT`, `RT_TICK_COST_US`).

## Fair class: EEVDF

Every task outside the band and idle is a fair task, scheduled by Earliest Eligible Virtual Deadline First. The arithmetic is `eevdf_core.rs` (no scheduler state); `fairq.rs` stores the per-task numbers and walks the ready lists.

* **Weight.** The priority maps to a weight through Linux's nice table (`WEIGHTS`, 1.25 times per level, 1024 at nice 0); `DEFAULT_PRIORITY` is nice 0 (`weight_of_prio`).
* **Virtual time.** A task's virtual runtime advances `dt * 1024 / weight` while it runs (`vdelta`). Its virtual deadline is `vruntime + slice * 1024 / weight` (`vslice`).
* **Pick.** With `V` the weighted mean of the virtual runtimes on the queue (the running task included), a task is eligible when `vruntime <= V`. The pick is the eligible task with the earliest virtual deadline (`choose`). A short slice means an early deadline, not a larger share.
* **Slice.** `FAIR_SLICE_US`. The timer tick is the preemption point.
* **Peer wait.** When two nice-0 tasks are the only runnable tasks on a hart and picks occur every tick, a peer placed beside the runner first runs within `peer_wait_bound` (two lag limits plus one tick). The aarch64 boot smoke allows extra time for other boot tasks and checks for peer progress before yielding.
* **Sleep and wake.** A sleeper keeps its lag (`lag_on_sleep`), clamped to two slices or one tick (whichever is longer), and rejoins at the mean adjusted by it (`place_wake`).
* **Queue.** The queue is the fair levels' ready lists; the order is kept beside them in a per-hart tree (`eevdf_tree.rs`), and the pick is `Tree::pick`, O(log ready fair tasks).
* **Hook.** `fairq::qos_override` is the place where the SC's `qos_id` would choose weight and slice; it returns `None`.

Source: `crates/core/sched/src/eevdf_core.rs`, `crates/core/sched/src/eevdf_tree.rs`, `crates/core/sched/src/fairq.rs`, `crates/core/sched/Kconfig.sched` (`FAIR_SLICE_US`).

## Idle class

Each CPU has an idle task at `IDLE_PRIORITY`. `IdleClass::pick` peeks the idle level and the class never preempts. The idle task enters a low-power state through the architecture's idle seam; see [energy.md](energy.md).

Source: `crates/core/sched/src/classes.rs` (`IdleClass`), `kernel/src/tasks/system.rs` (`idle_task`).

## Wake placement and wake preemption

**Placement.** A woken task goes to its pinned CPU if it has one (`cpu_affinity >= 0`). Otherwise `find_best_cpu` scores each online CPU with a `CpuLoad` of its resident tasks that outrank the one being placed and picks the lowest `(rt_blocking, blocking, total)` (`pick_cpu_by_load`). With `SCHED_O1_PLACEMENT` the score is read from a per-CPU, per-priority histogram of resident tasks (`resident_histogram`, kept current at every write to a field the score depends on), O(priorities) instead of a scan of every task slot. For a synchronous IPC hand-off, `ipc_wake_target_cpu` can co-locate the woken task with its waker (`SCHED_IPC_AFFINITY`) unless a resident outranks it. With `SCHED_EAS` the fair class is placed by energy first (see [Energy-aware placement](#energy-aware-placement)).

**Doorbell.** An enqueue on another CPU rings that CPU's scheduler doorbell (a software IPI); the target runs `schedule()` on its own state.

**Wake preemption.** A task made ready on the calling CPU is compared with the task that CPU runs, so it does not wait for the next tick. `wake_enqueue_preempting` queues and then calls `wake_preempt_check`, which asks `preempt::local_resched`; a positive answer sets the CPU's need-resched. The candidate competes in the class of its SC label; the running task in the class the pick gives it, its label when that is DL or stop and otherwise the class of its priority level (`classes::level_class`). `preempt::must_preempt` is the rule:

| Candidate vs running | Preempts when |
|---|---|
| different classes | the candidate's class has the lower rank |
| both `Stop` | never |
| both `Rt` | the candidate's priority number is strictly smaller |
| both `Dl` | the candidate's absolute deadline is earlier; if a deadline is unreadable, yes (the target decides on its own tick) |
| both `Fair` | never here; EEVDF decides on the tick |
| both `Idle`, or candidate `Idle` | never |
| nothing real running | any non-idle candidate |

A synchronous IPC hand-off does not run the check: its waker blocks right after.

**Direct switch.** With `SCHED_IPC_AFFINITY` the synchronous hand-off switches to the woken task on the caller's hart without a pick when `ipc_direct::refusal` finds no reason: nothing but idle is queued, neither task is idle, the woken task is not pinned elsewhere, both share a core-scheduling claim, and no real-time state concerns the pair (`rt::holds_direct_switch`). That state is a band task on either side, the band clock running or exhausted, and on a hart with reservations: one being charged, a timeout or budget stop not yet delivered, or a reservation held by either task or running the woken task as its proxy. A reservation held by a third task, such as an irq thread's, does not refuse. The caller's hart is read with interrupts masked and stays masked from the claim to the switch, so the claim and the switch act on the hart the caller runs on.

Source: `crates/core/sched/src/scheduler/wake.rs` (`wake_enqueue_preempting`, `wake_preempt_check`, `wake_target_cpu`), `crates/core/sched/src/scheduler/wake/preempt.rs`, `crates/core/sched/src/scheduler/mod.rs` (`find_best_cpu`, `ring_doorbell`), `crates/core/sched/src/task.rs` (`CpuLoad`, `pick_cpu_by_load`), `crates/core/sched/src/resident_histogram.rs`, `crates/core/sched/Kconfig.sched` (`SCHED_O1_PLACEMENT`, `SCHED_IPC_AFFINITY`, `SCHED_REMOTE_WAKE_DEFER`).

## Priority donation and the wait graph

Two priority-inheritance mechanisms coexist. The wait graph is always built in; counted donation remains for the clients that have not moved onto it.

### Wait graph

`azos_sync::waitgraph` is one inheritance core for every object a task blocks on while another task owns it. A task blocks on at most one object (`SchedContext::blocked_on`). Each object embeds a `PiWaiters`: its owner and its waiters ordered by `PiAttr`, most urgent first. The effective attribute of a task is the most urgent of its base attribute and the top waiter of every object it owns. The owner runs on its own SC, boosted to that attribute.

`PiAttr` orders `Stop > Dl > Rt > Fair > Idle`; inside `Dl` the earlier absolute deadline wins, inside `Rt` the lower priority number. A boosted owner inherits a deadline donor's absolute deadline in the graph. Fair and idle donors boost nothing.

| `EdgeKind` | Client |
|---|---|
| `Mutex` | `azos_sync::kmutex::Mutex` |
| `FutexPi` | PI futexes (`pi_futex.rs`, `FUTEX_PI`) |
| `IpcCall` | a fast-IPC call blocked on its server (`azos_ipc::fastcall`) |
| `Claim` | a FAT32 claim held by its owner during device I/O |

A thread group's address-space lock (`group::mm_lock`) is one kernel mutex per group slot, taken by the outermost guard and re-entrant for its holder, so a waiter sleeps and lends its priority instead of yielding. When the outermost guard drops it runs the file unpins that `pager::release_range` left due (`memobj_paged_unpins_due`), because a file's last unpin can sleep and no mm lock may be held across it.

**Walk.** A block, unblock, release or attribute change walks the chain from the affected owner: recompute its effective attribute; if it changed and the owner is itself blocked, re-sort it in that object's waiters and continue at that object's owner. The walk stops when nothing changes, at a task that is not blocked, or after `PI_MAX_DEPTH` steps (Kconfig, default 16).

**Deadlock refusal.** If the walk reaches the task that started it, or an object it already visited, the block is undone and returns `WaitError::Deadlock` (`Deadlock` to the caller). A `wait-cycle` decision record (`Rule::WaitCycle`) is written after the undo. A recursive acquire returns `WaitError::SelfOwned`.

**Depth refusal.** The same check, before any boost, counts the owners ahead of the waiter. More than `PI_MAX_DEPTH` (a cycle that long included): a PI futex lock or an IPC call is undone and returns `WaitError::Deadlock`, with a `wait-depth` refusal record (`Rule::WaitDepth`). A kernel mutex or a claim cannot fail: it waits on, boosting stops at the bound, the walk counts the cut (`WalkStats::depth_capped`) and a `wait-depth` admit record is written. A chain that grows from its top after a wait was admitted is only counted, by the next walk that runs out of steps.

**Scheduler side.** `classes::ClassPi` implements `SchedPi` over the classes and is registered at boot (`waitgraph::register_sched`). `base_attr` reads the SC class and the task's base priority (a DL task's deadline is read on the reservation's own hart). `pi_prio` turns the effective attribute into a priority number: `Stop` and `Dl` run at level 0, `Rt` at its own level, fair and idle do not boost. The boost is installed as a floor (`PI_PRIO[slot]`), and the live priority becomes `min(base, lent, floor)`. A ring-3 owner's boost is held at `RT_PRIORITY_THRESHOLD` or less urgent (`graph_floored`). `ClassPiInline` serves the lock-free fast-IPC path, which uses a per-slot quiet key (`quiet_key`) to skip the walk when the call boosts nothing. Exit clears the task's graph state (`classes::on_task_exit`).

### Proxy execution and the budget per call

A reservation whose holder is blocked in a call with a deadline is run by the task at the end of the chain of calls (`rt::proxy_of`, depth `PI_MAX_DEPTH`), when that task holds no reservation of its own: a passive server runs on its caller's reservation, ordered by the caller's deadline and charged to the caller's slot (the dispatch tail books it). It must be on the reservation's hart (the IPC wake places it there). A reservation that runs out under a proxy throttles as the holder would, and the server gets a timeout notice.

A server that declares a budget per call (`call_budget_us` of its topology row) is also metered per call with Kconfig `IPC_CALL_BUDGET_ENFORCE` (`rt_core::CallMeter`: a word per server slot, keyed by the call's handle). The dispatch tail adds each run of the proxy to the call's total, `arm` sets the one-shot timer to the sooner of the reservation's budget and the call's, and when the call has used its budget `proxy_of` skips the server: it runs at its own priority, the holder's reservation keeps what is left, and the server is told with `CALL_NOTICE_BUDGET` and a decision record ([ipc.md](ipc.md#deadline-chains)).

### Counted donation

Counted donation (`boost_step`, `return_step`, `boost_locked` in `crates/core/sched/src/donation.rs`; `boost_ready_task`, `restore_ready_task` in `scheduler/donation.rs`) gives a waiting donor's live priority to its target, once, and undoes it once when the wait ends; the target's priority moves only towards more urgent (`boost_step`), and the count rises on every donation so several donors can share one target. It is not transitive: nothing follows the target's own waits. A target already as urgent as the donation is not boosted, which is what stops an A-waits-on-B-waits-on-A loop. A ring-3 target is held at `RT_PRIORITY_THRESHOLD` at the most urgent (`floored`).

A lend (`lend_ready_task`, `unlend_ready_task`: a client waiting on a kernel call task) is a counted donation whose priority is also kept in the target's lent set (`donation::Lenders`, a count per priority level, written under the donation lock that masks interrupts). The lent set is part of the target's base, so while every counted donation is a lend, each return settles the target on the most urgent lend that remains (`settle_locked`). A boost of unknown priority (`boost_ready_task`) keeps the target at least that urgent until its own return.

| Client | Mechanism |
|---|---|
| fast IPC call | wait graph (`Edge::lend`) |
| kernel mutex, PI futex | wait graph |

Source: `crates/core/sync/src/waitgraph.rs`, `crates/core/sched-core/src/pi_attr.rs`, `crates/core/sync/src/kmutex.rs`, `crates/core/sync/src/pi_futex.rs`, `crates/core/sched/src/classes.rs` (`ClassPi`, `ClassPiInline`, `pi_prio`, `graph_floored`), `crates/core/sched/src/donation.rs`, `crates/core/sched/src/scheduler/donation.rs`, `crates/core/ipc/src/fastcall.rs`, `kernel/src/boot/sync/mod.rs` (`register_sched`), `crates/fs/src/fat32.rs`, `crates/core/sync/Kconfig.sync` (`PI_MAX_DEPTH`, `FUTEX_PI`).

## CPU topology

`topo` answers "who is near this CPU?" once, at boot, for the balancer, energy-aware placement and core scheduling. Each firmware source reduces to one `CpuRaw` per CPU (opaque labels, equal when two CPUs share a level); `topo::build` turns the labels into masks with one rule for every source, and `topo::install` publishes them in atomics.

| `Level` | CPUs that | When the source is silent |
|---|---|---|
| `Smt` | are hardware threads of one core | the CPU alone |
| `Cluster` | share a cluster, module or tile | the core |
| `Llc` | share the last-level cache | the node |
| `Node` | share a memory node | the package |
| `Package` | sit in one socket | every CPU |

| `Source` | Origin |
|---|---|
| `Dt` | device tree `/cpus/cpu-map` and `capacity-dmips-mhz` |
| `Pptt` | ACPI PPTT |
| `Cpuid` | CPUID extended-topology and cache leaves, decoded by `CpuidShape` |
| `None` | no description: each CPU alone at the inner levels, one package |

Each level is a superset of the one before. Where a firmware describes levels that do not nest, groups are merged until they do and `Topology::irregular` reports it. Capacity is normalised so the largest CPU is `CAPACITY_SCALE` (1024); unless every CPU states it, all are 1024. `topo::mask(level, cpu)` and `topo::capacity(cpu)` read the installed topology. CPU ids are at most `topo::MAX_CPUS` (64).

Source: `crates/core/sched/src/topo.rs`, `kernel/src/boot/smp.rs`.

## Load balancing

With `SCHED_BALANCE`, queued fair tasks move between CPUs so that none idles while another has fair work waiting. The policy is pure (`scheduler/balance.rs`); the queue side is `fairq.rs`.

* **Pull** (`balance::pull`). A CPU about to idle walks the topology levels nearest first (`Llc`, `Node`, `Package`), takes from the busiest CPU of the first level with a gap, and stops at the first level that gave a task.
* **Push** (`balance::push`). A CPU with fair work queued hands one task to the least loaded CPU, with the same walk, at most once per `SCHED_BALANCE_INTERVAL_MS`, from the tick.
* **Gain test** (`balance::improves`). A move of weight `w` across `hop` levels requires `scaled(dst) + w * (1 + hop) < scaled(src)`, where `scaled` is load over capacity. Passes reach a fixed point and a moved task does not bounce back.
* **What may move.** Only queued, ready fair tasks that are not pinned, not a reservation, not mid-switch. Not a participant, as sender or receiver: an `isolcpus` CPU (`fairq::set_isolated_cpus`) and a CPU with real-time state (`fairq::rt_cpu`: a band task, an exhausted band window, an admitted reservation).
* **Bounds.** `SCHED_BALANCE_MOVES` tasks and `SCHED_BALANCE_SCAN` queue entries per pass. A sender whose lock is held is skipped (`Take::Busy`).

Source: `crates/core/sched/src/scheduler/balance.rs`, `crates/core/sched/src/fairq.rs` (`balance_idle`, `set_isolated_cpus`, `rt_cpu`), `kernel/src/boot/topology.rs`, `crates/core/sched/Kconfig.sched`.

## Energy-aware placement

On CPUs that differ in capacity, a woken fair task can be placed where the energy model says it adds the least energy. It applies when all of the following hold: `SCHED_EAS` is built in, a model is installed, the topology's energy mode is not `performance`, and the model is asymmetric (`energy::install` sets the gate). It never applies to real-time or deadline tasks or pinned tasks. The candidates are the online CPUs that are neither isolated nor hold real-time state, minus the CPUs the power policy parked, restricted to the domains the task's QoS class is mapped to. `EnergyModel::eas_pick` chooses among them; when it answers `Overutilised` (a candidate CPU's utilisation reaches `EAS_FIT_PCT` percent of its domain's fastest-OPP capacity, or the task fits none of them), `find_best_cpu` decides. Otherwise it compares, per performance domain, the CPU with the most spare capacity and the CPU the task last ran on, by the energy the task adds at the OPP the domain would need, and moves the task off its last CPU only for a saving of more than 1/16 of its cost there. The model, the policy and the mode are described in [energy.md](energy.md).

Source: `crates/core/sched/src/scheduler/wake.rs` (`wake_target_cpu`, `eas_wake_cpu`), `crates/core/sched/src/energy.rs` (`eas_active`, `eas_place`), `crates/core/energy/src/model.rs` (`eas_pick`, `EAS_FIT_PCT`), `crates/core/sched/Kconfig.sched` (`SCHED_EAS`).

## Core scheduling

With `SCHED_CORE`, the hardware threads of one core (the `Smt` mask, more than one CPU) run tasks of one Domain at a time. Each hart publishes the claim it is committed to (`topo::Claim`: the task's Domain key, strong for band and reservation tasks, idle compatible with everything). `CoreSched::admit` lets a hart take a claim only if every sibling's claim is the same Domain or idle; otherwise it answers `Admit::Refuse` with the siblings to ring. `topo::core_pick` filters a pick through that rule: a refused candidate is stashed, the next best is drawn (up to `SCHED_CORE_SCAN`), and with nothing that fits the running task keeps the CPU if compatible, else the CPU idles.

Real-time keeps priority: a strong claim displaces the siblings' fair tasks at once and is never displaced by a fair one. A fair candidate refused for `SCHED_CORE_PATIENCE_US` displaces its siblings the same way. The IPC direct switch is allowed on a core-scheduled hart only between tasks with the same claim (`core_direct_ok`). A hart with no SMT sibling is not affected.

Source: `crates/core/sched/src/topo.rs` (`Claim`, `Admit`, `CoreSched`, `core_pick`), `crates/core/sched/src/scheduler/mod.rs` (`core_smt`, `core_claim_of`, `core_direct_ok`), `crates/core/sched/Kconfig.sched` (`SCHED_CORE*`).

## Tickless busy CPUs (`NOHZ_FULL`)

A CPU of the topology's `[sched] isolcpus` that runs exactly one real-time task, with nothing else ready, can stop its periodic tick. The decision is taken at the tick itself, when the timer is re-armed:

* `nohz::lone_rt` requires: the CPU is isolated, the running task is in the band, no other level but idle is ready, and no wake is pending on its deferred list.
* `nohz::observe` stops the tick at the second consecutive tick that sees the same lone task (`LONE_TICKS_TO_STOP` is 2), because a task's first entry to user mode does not leave RCU's quiescent state as a trap return does.
* `nohz::stop_bound` sets how far out a stopped tick sleeps: `NOHZ_FULL_RESIDUAL_MS`, cut to hart 0's watchdog keepalive when armed and to the idle-poll bound while kernel work that only the tick observes is pending. The comparator is programmed at the earlier of that and the nearest timer deadline; timer sleepers and real-time enforcement instants are never rounded to it.
* The tick returns on an enqueue on the CPU (`timebase::tick_restart`), on a switch off the task, or when the stopped tick's own interrupt finds the CPU no longer alone.
* An isolated CPU's user mode is an extended quiescent state for RCU (`azos_sync::qsbr::set_tickless_cpus`), so no grace period waits for a tick it does not take.

Source: `crates/core/time/src/nohz.rs`, `crates/core/time/src/lib.rs` (`set_tick_stop_hook`, `tick_stopped`, `tick_restart`), `crates/core/sched/src/scheduler/mod.rs` (`nohz_publish`, `nohz_tick_hook`), `crates/core/sync/src/qsbr.rs`, `crates/core/sched/Kconfig.sched` (`NOHZ_FULL`, `NOHZ_FULL_RESIDUAL_MS`).

## Timer sleepers

A task that sleeps on a timer is armed in an indexed min-heap (`timer_heap::TimerHeap`) on the CPU it blocks on, with one entry per task slot; each CPU has its own heap and lock (`SCHED_TIMER_HEAP_PER_CPU`; off, one heap for the machine). That CPU's tick pops the due entries, at most `SCHED_TIMER_WAKE_BATCH` per hold of the heap lock (`wake_expired_timers`), and `nearest_timer_deadline` feeds the tickless comparator. Entries are not removed when a sleeper is woken another way; the top entry is validated against the live task (`peek_live`) when it is reached. See [time.md](time.md) for the clocks the deadlines are read on.

Source: `crates/core/sched/src/timer_heap.rs`, `crates/core/sched/src/timer_sleepers.rs`, `crates/core/sched/src/wait.rs`, `crates/core/sched/Kconfig.sched` (`SCHED_TIMER_HEAP_PER_CPU`, `SCHED_TIMER_WAKE_BATCH`).

## Module layout

The crate root (`lib.rs`) declares the model modules and re-exports the API. The dispatcher is `scheduler/`; several of its children are real files elsewhere in `src/`, pulled in with `#[path]` so they can reach the ready queues without widening their visibility.

| Module | File | Role |
|---|---|---|
| `class` | `src/class.rs` | topology class names (`SchedClass`) |
| `sc` | `../sched-core/src/sc.rs` (`azos_sched_core`, shared with `micro/`) | `Class`, `SchedContext`, `ClassStep`, `ClassSet`, the precedence `walk` (pure) |
| `eevdf_core` | `src/eevdf_core.rs` | EEVDF arithmetic (pure) |
| `rt_core` | `../sched-core/src/rt_core.rs` (`azos_sched_core`) | band admission, task budgets, EDF + CBS arithmetic (pure) |
| `rt_receipt` | `src/rt_receipt.rs` | writes the decision record of a refused reservation |
| `topo` | `src/topo.rs` | CPU topology and core scheduling policy (pure) |
| `donation`, `timer_heap`, `ready_list`, `wake_list` | `src/*.rs` | donation rule, timer heap, ready-queue and deferred-wake lists |
| `scheduler` | `src/scheduler/mod.rs` | dispatcher: pool, per-CPU queues, `do_schedule`, placement, doorbells |
| `scheduler::wake` | `src/scheduler/wake.rs` | block and wake paths, placement, reaper, timer sweep |
| `scheduler::wake::preempt` | `src/scheduler/wake/preempt.rs` | wake-up preemption rule (pure) |
| `scheduler::wake::attrib` | `src/scheduler/wake/attrib.rs` | wake attribution ring (`metrics/wake/`, Kconfig `WAKE_RING_ENTRIES`) |
| `scheduler::ipc_fast` | `src/scheduler/ipc_fast.rs` | fast-IPC hand-off and direct switch |
| `scheduler::lifecycle` | `src/scheduler/lifecycle.rs` | init, task creation, exit, wait, tick entry (`schedule`) |
| `scheduler::budget` | `src/scheduler/budget.rs` | task-state queries, frame budget, census |
| `scheduler::donation` | `src/scheduler/donation.rs` | donation cell, boost and restore, donation entry points |
| `scheduler::balance` | `src/scheduler/balance.rs` | load-balancing policy (pure) |
| `scheduler::rt` | `src/rt.rs` | band admission, task budgets and EDF + CBS on the dispatch path |
| `scheduler::classes` | `src/classes.rs` | class implementations, SC table, wait-graph hooks |
| `scheduler::fairq` | `src/fairq.rs` | fair class queue over EEVDF |
| `scheduler::energy` | `src/energy.rs` | utilisation signals, installed model, policy (feature `energy`) |
| `scheduler::timer_sleepers` | `src/timer_sleepers.rs` | per-CPU timer-sleeper heaps |
| `scheduler::resident_histogram` | `src/resident_histogram.rs` | per-CPU, per-priority resident counts for wake placement |
| `scheduler::ipc_direct` | `src/ipc_direct.rs` | eligibility rule of the fast-IPC same-hart direct switch (pure) |
| `scheduler::tid_alloc`, `scheduler::slot_bitmap` | `src/tid_alloc.rs`, `src/slot_bitmap.rs` | TID candidate search, task-slot bitmap (pure) |
| `scheduler::lifecycle::{exit_note, stop_policy, signal}` | `src/exit_note.rs`, `src/stop_policy.rs`, `src/signal_state.rs` | exit bookkeeping, who may stop whom (`SYS_STOP`), per-task signal words |
| `smp`, `wait`, `process`, `group`, `futex`, `futex_table`, `domain`, `spawn`, `task`, `asid` | `src/*.rs` | secondary CPU start and liveness, block API, processes, threads and futexes, task control block, address-space ids |
| `spawn_policy`, `filter`, `seccomp` | `src/*.rs` | `SYS_SPAWN_EX` decisions before a task exists, task-policy types, syscall filter profiles |
| `driver`, `supervisor` | `src/*.rs` | driver registry with heartbeat and crash bookkeeping, cold restart of what the kernel keeps up (the component manager, the ML service, kernel hosts) |
| `qos`, `timeprot`, `fp`, `pac`, `foreign` | `src/*.rs` | resource-partition tag at switch (Ssqosid, MPAM, RDT CLOS), time protection between opted-in Domains (flush, pad, record; arch calls in `asid.rs`), riscv64 F/D state of Linux tasks, aarch64 per-process PAC keys, foreign-ABI entry and reflect |
| `swcensus`, `prof`, `cpuid_probe`, `percpu_audit` | `src/*.rs` | switch instruction census (`SWITCH_CENSUS`), fork/exit/wait phase profile (`fork-profile`), hart-id cross-check (`cpuid-probe`), per-hart read audit (`ktest`) |

Only the dispatcher's own state (`TASKS`, `PER_CPU`, the locks) lives in `scheduler/mod.rs`; children reach it through `use super::*`.

Source: `crates/core/sched/src/lib.rs`, `crates/core/sched/src/scheduler/mod.rs`.
