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

`sc::Class` is the dispatch class. The discriminant is the precedence rank; a runnable task of a lower rank takes the CPU from one of a higher rank. The ktest `sched_class_order_live` wakes one task of each of the first four classes at one instant on one CPU and reads the order they run in.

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
| `budget_us`, `period_us`, `deadline_us` | reservation parameters (0 = none; a reservation always stores its deadline). A task without a reservation may hold a budget with period 0: the per-call budget of its topology row (`set_call_budget`) |
| `prio_or_weight` | RT/DL: the level; set with the class by `set_class` |
| `class`, `flags` | `Class` discriminant; `SC_FLAG_TIMER_SLACK` |
| `qos_id` | the task's QoS hint (`QOS_DEFAULT`..`QOS_BACKGROUND`) |
| `blocked_on` | address of the `PiWaiters` the task waits on (0 = none); written only by the wait graph |
| `on_cpu` | CPU the SC runs on, `NO_CPU` if none; written at every switch |
| `irq` | how many interrupt lines this SC serves (`irq_attach` / `irq_detach`) |
| `c_lo_us`, `c_hi_us`, `criticality`, `cluster` | reserved: nothing in the tree writes them |

The SC belongs to its task. The tree does not transfer budget from one SC to another; what a waiting client lends a server is priority (see [Priority donation and the wait graph](#priority-donation-and-the-wait-graph)).

### QoS hints and timer slack

`SYS_SCHEDCTL` with `SCHEDCTL_HINT_QOS` records a QoS hint (0..=3) in the caller's SC; it grants nothing and needs no capability. It picks the fair slice (see [Fair class: EEVDF](#fair-class-eevdf)). The timer-sleeper heap reads it too: `sc::timer_slack_us` returns how long a timer armed by a task may fire after its deadline. Only the fair class has slack; stop, deadline, real-time and idle tasks get 0 whatever their hint, row or mode. `SlackMode` is `Off`, `Rows` (only a task whose topology row says `timer_slack = true`, recorded in `SC_FLAG_TIMER_SLACK`) or `All`. The heap arms a slack-tolerant sleeper at an instant it already wakes for, inside `[deadline, deadline + slack]` (`TimerHeap::coalesce_target`). Kconfig: `QOS_TIMER_TOLERANCE` (off: `Off`), `QOS_TIMER_TOLERANCE_ROWS_ONLY` (`Rows` instead of `All`; the default of the robot, industrial and automotive presets). `QOS_SLACK_DEFAULT_US` (the tier of a task that set no hint) is 50 us on the desktop and server presets and 0 elsewhere; the tolerance is on by default for the server preset too.

The timer interrupt pops due Stop, DL and RT sleepers before any ordinary sleeper. The tickless comparator uses the earliest deadline across both heaps.

Source: `crates/core/sched-core/src/sc.rs`, `crates/core/sched/src/timer_heap.rs`, `crates/core/sched/src/timer_sleepers.rs`, `crates/core/abi/src/syscall_nr.rs` (`SCHEDCTL_HINT_QOS`, `QOS_*`), `crates/core/syscall/src/schedctl.rs`.

## Stop class

The stop class holds the kernel safety loops marked with `rt::exempt_from_band_cap(idx)`. They declare no budget, are outside the response-time analysis of the band, and their SC is `Class::Stop`.

A build with the `wcet` feature reports the shortest observed start-to-start interval and the longest observed on-CPU iteration for each safety loop, in timebase ticks. The recovery console's `wcet stop` command and the boot benchmark report these samples. CPU time includes interrupts during a running slice and excludes time switched out. The kill switch can wake on a GPIO edge and containment on a level change, so their timer settings give no minimum arrival interval.

On a hart that holds real-time state (a reservation, a declared task, or a charge or demotion still pending: `rt::active`) the exempt loops are the stop class of the dispatch: `rt_core::stop_pick` keeps a running exempt loop, or takes a queued one past any running task, ahead of every reservation and band task; between two exempt loops the more urgent level wins, a tie keeps the running one. On a hart without that state the stop step passes and an exempt loop is dispatched as a band task, by its priority level.

Each CPU counts the exempt loops queued in its band lists (`stop_loops.rs`), so a pick or a tick with none queued walks no list, however many band tasks are ready; with one queued, the lists are walked by level until it is found.

A running exempt loop is displaced only at a pick, by a more urgent queued one. The real-time tick asks for a pick when an exempt loop is queued behind a task that is not one (`rt_core::stop_preempts`), never between two exempt loops, and neither does a wake (see [Wake placement and wake preemption](#wake-placement-and-wake-preemption)).

Source: `crates/core/sched/src/classes.rs` (`StopClass`, `class_for`), `crates/core/sched/src/rt.rs` (`exempt_from_band_cap`), `crates/core/sched/src/stop_loops.rs` (`StopLoops`), `crates/core/sched-core/src/rt_core.rs` (`stop_pick`, `stop_preempts`).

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
| core class | with `SCHED_ASYM_CPUS` on CPUs that differ: the request names its CPUs (a mask, a pin, or the calling task itself) and they are of one core class (`rt_core::single_class`) |
| density | the hart's summed density `ceil(q * 1e6 / min(d, t))`, its declared band tasks included, plus the new one stays within `RT_DL_CAP_PCT` of the hart (default 95 %; `rt_core::fits`) |
| band cap | a band task's reservations and declarations on one hart sum to at most `RT_BAND_CAP_PCT` of it |
| levels | only under fixed priority between levels (the `sched-dl-in-level` canary): reservations at different levels pass `levels_check` (`azos_abi::rt_levels`), shared with the boot check. The default dispatch is EDF across levels, where the density sum is the whole test |
| response time | every declared task of the hart still meets its period (see [Real-time class](#real-time-class-the-band)) |
| set | the hart's set has a free slot; the task holds neither a reservation nor a declaration and is not running on another hart |

Admission writes only terms (runtime, period, deadline, level, density), before it publishes the slot, and any CPU may copy them (`rt/terms.rs`, over the cell of `whole.rs`, whose copy is refused while the words are being replaced). The running budget is made from the terms by the CPU that spends it and no other CPU touches it: that CPU looks at its slots again at its next dispatch step after a change, and a slot booked again starts with a new budget. A task that another CPU books while it runs is charged from the next tick of its CPU, at most one tick period later; a tick stopped for a lone task (`NOHZ_FULL`) is started again for it. What other CPUs may ask (used up, overruns, current deadline) that CPU publishes as single words.

**What a booking that ended still counts for.** A thread may use its whole budget at the start of a period and then exit, withdraw or be demoted. Its share stays booked, on its hart and in its Domain's sum, until the thread would have run as much at its rate: the zero-lag time, `deadline - budget_left * d / q` for a reservation and `period_start + used * period / budget` for a declaration, never past the end of that period. Only the CPU that has the booking knows how much was used, so a booking ended from another CPU counts as all used: a reservation until its deadline, a declaration for one whole period from the instant it ends. Either way it is over at most one period after the booking ended. So a relay of threads runs no more than one thread may book. A thread that ran below its rate leaves nothing, whatever period it named. Until then the run it had is also one more interference in the response-time test. A request that fits but for this is refused with `RunAhead` (`Busy`); one period of the thread that left later, this no longer stands in its way. A program that ends and is started again meets this only if it had used its budget faster than its rate and there is no room on its harts for both (its Domain is a new one, which owes nothing): `SYS_SPAWN_EX` then answers `Again`, and both supervisors (`SupTable::respawn_waits`, `Tree::wait_for_share` of the component manager) ask again without spending a restart or a cooldown, for one cooldown at most.

The room for this is fixed (`rt/owed.rs`): `DEBTS` entries per hart and `OWERS` Domains, none of them a slot of the hart's set. When a hart's entries are full two become one with both shares, for as long as keeps the time owed the same; when the Domains' are, the one that owes least is forgotten there and still counted on its hart. No timer ends an entry: admission skips one that is over. `rt::hart_load`, `rt::ADMITTED_PPM` and what reads them (energy, balancing, taking a CPU offline) count the bookings in force alone. Linux keeps the bandwidth of a `SCHED_DEADLINE` task that ended to the same instant, with one timer per task and no sum per group of tasks.

A refusal is `rt_core::Refusal`; `Refusal::status` gives the syscall result.

| `Refusal` | Status | Cause |
|---|---|---|
| `Malformed` | `Invalid` | zero `q` or `t`, `q > d`, `d > t`; for a declaration also `q = t` or a level outside the band |
| `NoRoom`, `BandCap`, `Busy`, `Levels`, `CoreClass`, `Unschedulable` | `Busy` | no hart fits, band cap, already booked, set full, running elsewhere or a copy outdated too often, level test, core class, the response-time analysis |
| `RunAhead` | `Busy` | it fits but for what threads that are gone ran ahead of their rate (reason 10, `run-ahead`; above) |
| `ClassOff` | `Unsupported` | `SCHED_CLASS_DL` is off (as `SYS_SCHEDCTL` answers for a class compiled out) |
| `Envelope` | `Denied` | the Domain's `rt_time` envelope row holds what the Domain would have booked with this one (reason 7, `envelope`; below) |

A run-time refusal is printed and, but for `Envelope`, written as a `Rule::DeadlineAdmission` decision record (`rt_core::refusal_numbers`). With Kconfig `EFFECT_WRITE_AHEAD`, `rt::reserve` first asks the effect gate whether the task's Domain may take a reservation of this density beside what its threads have booked and what those that are gone still count for (the `rt_time` row of its scheduler class, [effects.md](effects.md)). The row answers the same on every hart, so a request is asked for once and one the row holds moves the task nowhere; a refusal there is `Refusal::Envelope` (`Denied`, reason 7, `envelope`) and the gate's own `Rule::EnvelopeRtTime` record instead of the `DeadlineAdmission` one (`rt_receipt::held_by_row`, `rt_receipt::record_refusal`). A request the row holds only for threads that are gone is `RunAhead`, with the `DeadlineAdmission` record alone. With the `energy` feature, admission publishes `rt::ADMITTED_PPM[cpu]`, which the energy governor reads (see [energy.md](energy.md)).

### Entry points

`SYS_SCHEDCTL` (`sys_schedctl`) moves the calling task to a class (a handle that names another task than the caller is `Refused`): `SCHEDCTL_CLASS_DL` takes a runtime and a period in nanoseconds (the relative deadline is the period; a time that is not a whole number of microseconds is `Invalid`), `SCHEDCTL_CLASS_RT` takes a priority, a budget and a period (the declaration above), and `SCHEDCTL_CLASS_FAIR` a priority. DL and RT require a warrant with `WRITE` on a `time` endpoint, checked first; a refusal is recorded. Fair needs the same warrant only for a priority more favoured than the caller's current base priority; it cannot leave the band or a reservation (`Busy`); its priority must be a fair level (`Invalid` otherwise). A thread whose row gave it a real-time class leaves that class with the change, and its memory is no longer pinned by it ([memory.md](memory.md)); its QoS hint stays. Topology `deadline` rows reach `reserve` from the spawn path (`crates/core/syscall/src/spawn.rs`). With `IRQ_THREADED`, binding an interrupt line requires the binder to hold a hard reservation (see `crates/core/sched/Kconfig.sched`).

Source: `crates/core/sched-core/src/rt_core.rs`, `crates/core/sched/src/rt.rs`, `crates/core/sched/src/rt/admit.rs`, `crates/core/sched/src/rt/declare.rs`, `crates/core/sched/src/rt/owed.rs`, `crates/core/sched/src/rt/row.rs`, `crates/core/sched/src/rt/terms.rs`, `crates/core/sched/src/whole.rs`, `crates/core/abi/src/rt_levels.rs`, `crates/core/topology/src/deadline.rs`, `crates/core/syscall/src/schedctl.rs`, `crates/core/abi/src/syscall_nr.rs` (`SYS_SCHEDCTL`), `crates/core/sched/Kconfig.sched`.

## Real-time class: the band

Priorities `0..12` form the band. Dispatch inside it is strict priority, FIFO within a level, with no time slicing: the tick never yields to a task of the same level, but a pick made for another reason takes a queued one of the running task's level. A ready task of a more urgent level preempts (`rt_core`, and `must_preempt` at wake-up). The band always runs before fair and idle work: nothing throttles it while a fair task is ready. What bounds it is admission and a budget per task.

A task from ring 3 enters the band through `SYS_SCHEDCTL` with a declared budget and period (`rt::declare`; the relative deadline is the period). Ring 3 names no hart: a caller of `SYS_SCHEDCTL` is booked on the hart it runs on if that has room, and else the kernel takes it to one that has and books it there (`rt/roam.rs`), so `Busy` for want of room says that no hart it may use had any. A thread already pinned stays where it is; the harts of `isolcpus` are left out, and where CPUs differ so are those of another core class. A task is booked only on the hart it runs on: it moves first, and loses nothing if another request takes the room meanwhile, for then the next hart is tried. The kernel books it when two tests pass, and refuses it otherwise with a decision record, fail-closed: the densities of the hart's declared tasks and band reservations stay within `RT_BAND_CAP_PCT` (`BandCap`), and a response-time analysis over every declared task, every reservation and the tick says each still meets its period (`Unschedulable`, `rt_core::rta_ok`). The analysis charges each higher-priority task `budget` per release in the window and adds `LOCK_MAX_HOLD_US` of blocking and release jitter; the tick counts as a reservation of `RT_TICK_COST_US` every `1 / SCHED_HZ`, and the IRQ thread enters as the reservation it is. A reservation is admitted under the same analysis, so declared tasks and reservations fit together on a hart. When no hart takes a request and any hart failed the analysis, the refusal is `Unschedulable`, even if another hart also failed the density test. The analysis walks on a copy of the hart's sets taken under the admission lock and outside it (`admit_fit`); a copy another admission outdated is taken again up to `ADMIT_RACES` times, then the request is refused with `Busy` (cause `admission-raced`): never admitted on a stale view. The walk is capped at `RTA_ROUNDS` rounds per task and a walk that has not settled is refused, so a schedulable set with a very large period against a very small interferer period can be refused too: fail closed.

The blocking term is one lock hold per task (`LOCK_MAX_HOLD_US`; its default is 100 us, 50 on embedded and 200 on server hardware classes). There is no term for contention on a global kernel lock between harts, and the hold bound is checked only by lockdep, where it fails a ktest run with `LOCKDEP_HOLD_ENFORCE` (default y except in a dev build) and is a note without it. So an admitted task meets its period only as far as those two assumptions hold; admission alone is not a proof against contended global locks.

What the analysis does not charge: Stop-class loops, band threads the kernel creates (undeclared), interrupt handlers other than the tick, a task blocking on a ring-3 server that is awake on another CPU, and a task blocking on a user lock. A declared task that waits on any of them can miss its period without any declared task overrunning.

Each declared task owns a budget per period (`rt_core::Budget`): `budget` ticks of run time in each period of `period` ticks, the periods tiling time from the declaration, whole again at every boundary; there is no carry-over. A task that runs more than its budget inside one period is recorded (`Rule::RtOverrun`) and demoted, alone, to the fair priority it had before; the other tasks of the band are untouched. The enforcement matches the analysis exactly for a task whose jobs are released on the period grid; a job released off the grid and delayed across a boundary can be charged to two periods, and then the task is demoted though it kept its declaration, which fails safe (it keeps running as a fair task and the demotion is recorded). A task that straddles a boundary on purpose can take its budget at the end of one period and again at the start of the next, one extra budget in a window of about two budgets, which the analysis does not charge. A task that runs from the call that declared it is charged from that call. Charging does not stop until the demotion lands, so an overrun found while another is waiting for the pick is kept (`DueSet`), and a task taken out by exit or withdraw is no longer charged.

A demoted task cannot declare again for `RELATCH_PERIODS` periods of its own, or until it exits; the call is refused with `Busy` and only the first refusal is written. The demotion is one decision record from the pick; its console line is written the next time a thread declares, withdraws or reads the counters, so the pick, which runs with interrupts masked, never writes the console. The priority change is the one step that cannot wait: the pick that follows must see a fair task.

The enforcement instant is armed with `timebase::arm_if_earlier`, which only writes the comparator when the instant is earlier than what the hart already has programmed. The kernel's own band threads (the safety loops of the stop class) are part of the image: they declare nothing, are not throttled and stay outside the analysis, as does the time of interrupt handlers other than the tick.

A task that holds a reservation or a declared budget pins its memory against reclaim at any priority, as a task in the band does.

A ring-3 server a declared task waits on (its call, or a chain of calls) is lent the caller's level when it runs or is queued on the caller's CPU, or sleeps and may run there, and what it runs there is charged to the caller's budget, as if the caller ran (bandwidth inheritance, `rt/lend.rs`). The payer is chosen when the wait graph changes and is kept with the lend: its CPU, its budget and its level. Of several callers the most urgent one that pays there is the payer, and a more urgent waiter with no budget on that CPU takes nothing away. While the lend stands the server wakes on the payer's CPU. The tick, the pick and the switch of that CPU charge the payer, also when the lend reaches a server that already runs, and they end a lend whose payer is booked no more or waits on the server no more. An overrun demotes the caller, and its demotion ends the lend: that is the bound. A caller that wakes while its server still runs, because the call's deadline passed or it was told to stop, takes the CPU at once though both have one level, and so does a server in the middle of the chain; a second caller whose budget is not the one spent waits its turn. A caller pays for servers up to `LEND_DEPTH` (4) calls away. A server further down its chain stays at the fair floor and the caller waits for it there; the call itself is not refused before `PI_MAX_DEPTH`. The first such call of a caller writes a `wait-depth` admit record with the caller and the first server left out. One search follows as many waits as a CPU full of declared callers has (16 callers, 4 calls each), the CPU of the current payer first. When that is spent, the best payer found so far pays, or nobody, so a server can miss a lend but never runs in the band unpaid. A server that is awake on another CPU, one that a lend finds there after all, and one whose waiters hold no declared budget stay at the fair floor (priority 12): a band level never buys band time nobody pays for. A kernel server takes the caller's level uncharged.

Source: `crates/core/sched-core/src/rt_core.rs` (`Budget`, `rta_response`), `crates/core/sched/src/rt/declare.rs` (`declare`), `crates/core/sched/src/rt/roam.rs`, `crates/core/sched/src/rt/admit.rs` (`admit_fit`), `crates/core/sched/src/rt.rs` (`flush_demote`, `step_band`, `tick`), `crates/core/time/src/lib.rs` (`arm_if_earlier`), `crates/core/sched/Kconfig.sched` (`RT_BAND_CAP_PCT`, `RT_TICK_COST_US`).

## Fair class: EEVDF

Every task outside the band and idle is a fair task, scheduled by Earliest Eligible Virtual Deadline First. The arithmetic is `eevdf_core.rs` (no scheduler state); `fairq.rs` stores the per-task numbers and walks the ready lists.

* **Weight.** The priority maps to a weight through Linux's nice table (`WEIGHTS`, 1.25 times per level, 1024 at nice 0); `DEFAULT_PRIORITY` is nice 0 (`weight_of_prio`).
* **Virtual time.** A task's virtual runtime advances `dt * 1024 / weight` while it runs (`vdelta`). Its virtual deadline is `vruntime + slice * 1024 / weight` (`vslice`).
* **Pick.** With `V` the weighted mean of the virtual runtimes on the queue (the running task included), a task is eligible when `vruntime <= V`. The pick is the eligible task with the earliest virtual deadline (`choose`). A short slice means an early deadline, not a larger share.
* **Slice.** `FAIR_SLICE_US`. The timer tick is the preemption point, and with `SCHED_FAIR_WAKE_PREEMPT` so is the wake of a task that wins `fair_wake_preempts` (see Wake preemption).
* **Slice end.** With `SCHED_FAIR_SLICE_TIMER` a dispatch of a fair task with another fair task queued programs the timer for the point its virtual runtime reaches its deadline (`slice_left`, `slice_end`), so two fair tasks alternate by the slice and not by the tick (`SCHED_HZ` stays). The instant is folded into the real-time enforcement arm (`rt::on_switch_prio`): one comparator write per dispatch, only when earlier than what is programmed. A task alone arms nothing. The interrupt runs the tick's decision and the running task keeps the CPU when it says so. Runtime canary `slice-timer-off`.
* **Peer wait.** When two nice-0 tasks are the only runnable tasks on a hart and picks occur every tick, a peer placed beside the runner first runs within `peer_wait_bound` (two lag limits plus one tick). The aarch64 boot smoke allows extra time for other boot tasks and checks for peer progress before yielding.
* **Sleep and wake.** A sleeper keeps its lag (`lag_on_sleep`), clamped to two slices or one tick (whichever is longer), and rejoins at the mean adjusted by it (`place_wake`).
* **Queue.** The queue is the fair levels' ready lists; the order is kept beside them in a per-hart tree (`eevdf_tree.rs`), and the pick is `Tree::pick`, O(log ready fair tasks).
* **QoS hint.** The SC's `qos_id` picks the slice (`eevdf_core::hinted`): `FAIR_SLICE_US` with no hint, `FAIR_SLICE_LATENCY_US`, `FAIR_SLICE_THROUGHPUT_US` or `FAIR_SLICE_BACKGROUND_US`. It never touches the weight, which comes from the priority and needs a warrant to improve, so a task asks for latency without getting more CPU. Runtime canary `qos-hint-weighs`.

Source: `crates/core/sched/src/eevdf_core.rs`, `crates/core/sched/src/eevdf_tree.rs`, `crates/core/sched/src/fairq.rs`, `crates/core/sched/Kconfig.sched` (`FAIR_SLICE_US`, `SCHED_FAIR_WAKE_PREEMPT`).

### CPU shares of Domains

A topology row's `cpu_weight` (Kconfig `SCHED_DOMAIN_SHARE`) gives the row's Domain one share of each CPU, whatever number of tasks it runs; 100 weighs as one task of the default priority. `domain::set_cpu_weight` takes a slot for it (`cpu_share`, at most `SCHED_DOMAIN_SHARE_MAX`), a Domain created beneath it that declares none runs in the same slot, and the slot is free again with the last of them.

* **One level.** On each CPU a slot is a group: one entity of the CPU's EEVDF tree with the group's weight, and a tree of the group's own tasks (`eevdf_groups::Groups`). A task that wakes or sleeps in a group whose other tasks wait touches only the group's tree. The pick is the pick of the CPU's tree and then of the group that won.
* **The running group** is off the tree, as a running task is: it counts in the mean and is a candidate. `Groups::settle` moves the mark, before every pick and in `fairq::on_switch`, which every dispatch passes, so the direct IPC hand-off is seen too. A group that empties keeps its lag and rejoins by it, as a task does.
* **Wake, tick and slice end.** Two tasks of one group are compared by their own numbers, two of different groups by the groups' (`Groups::beats`). The slice end is the earlier of the task's and its group's.
* **Outside.** Tasks of Domains with no share compete in the CPU's tree one by one. So does a task somebody waits for (a wait-graph floor on it), so the waiter is not held to the holder's share. Real-time and deadline tasks are not grouped.
* **An exec gains no CPU.** A Linux `execve` leaves the Domain in the share it runs in (`domain::narrow_share`). The new row's weight and ceiling lower a share the Domain owns and never raise it; a share it inherited is left for one of its own only for a lower ceiling. A row's full share comes with a spawn. This holds for the process, not for the processes it forks: under a shared ceiling, each child that execs into a row with a lower one leaves for a share of its own, as a spawn of that row would give it. The launch grant and the row's `instances` bound how many.
* **Per CPU.** Nothing is shared between CPUs: a Domain that runs on eight CPUs weighs on each. Balancing moves tasks by their own weight.

**Ceiling.** `cpu_max_us` in `cpu_period_us` is a hard constant-bandwidth server for the Domain with its deadline equal to its period (`domain_cbs::Pool`), over all CPUs.

* Each CPU draws `SCHED_DOMAIN_CAP_SLICE_US` at a time (`domain_cbs::Slice`) and gives back what it has not used when the Domain has nothing to run there. A slice left when the period ends is worth nothing in the next, and what ran past a slice is owed from the next budget.
* With no budget the group is held back on that CPU: one entity leaves the tree, its tasks stay queued, and the CPU's timer is programmed for the server's deadline. The running task leaves even if only idle remains (`fairq::out_of_budget`), and a CPU with nothing but held tasks still pulls work from the others.
* A Domain that wakes with budget left over from an idle stretch starts a new period if keeping the old deadline would let it run two budgets back to back.
* A task somebody outside waits for is not held back: in the wait graph a fair task under a ceiling counts as the least urgent, so any waiter at all lends it a level, and `fairq::regroup` moves it, also when it was held back before the waiter came. What it runs meanwhile is owed by its Domain. The end of the wait gives the level back, so the task keeps the CPU from there until it has woken the waiter: an IPC reply (`fastcall::reply_waking`, `reply_warrant_waking`, and `reply_then_accept` when it takes a next call) wakes the answered caller with preemption off, as a kernel mutex's release does.
* The ceiling is for the fair class only. Real-time and deadline tasks have their own admission and the topology refuses the keys on their rows. A reservation held at a fair level runs as a deadline task: its run is not billed to its Domain's group or ceiling, and it arms no ceiling instant.

Runtime canaries `domain-share-flat`, `domain-cap-off`, `domain-cap-bills-reservation`, `domain-cap-holds-owner`. Source: `crates/core/sched/src/eevdf_groups.rs`, `crates/core/sched/src/domain_cbs.rs`, `crates/core/sched/src/cpu_share.rs`, `crates/core/sched/src/domain.rs` (`set_cpu_weight`, `narrow_share`, `share_of`), `crates/core/sched/src/fairq.rs`, `crates/core/syscall/src/families.rs` (`install_policy`).

## Idle class

Each CPU has an idle task at `IDLE_PRIORITY`. `IdleClass::pick` peeks the idle level and the class never preempts. The idle task enters a low-power state through the architecture's idle seam; see [energy.md](energy.md).

**Waking an idle CPU without an interrupt.** `scheduler::idle_enter` is the idle task's wait. With `SCHED_IDLE_MONITOR_WAIT` (default) and an idle state that another CPU's store can end (`Cpu::idle_watches`), the CPU swaps `WATCHING` into its own word and waits on it with `Cpu::cpu_idle_on`. A waker, after its enqueue or its push onto the deferred list, exchanges `WATCHING` for `ASKED` and skips the doorbell; on any other value it rings. The CPU swaps `AWAKE` back when the wait ends and at the entry of every `do_schedule` pass, before the pick, so a CPU that an interrupt sent to another task is never taken for a watching one; finding `ASKED` it drains its deferred list. A state entered through the firmware is entered with the word at `AWAKE`. A CPU whose waits end at once 32 times in a row with nobody asking goes back to `cpu_idle` and the doorbell for good. `SCHED_IDLE_POLL_US` (default 0) polls the same word for that long before each wait, on every ISA. Runtime canary `idle-word-ignored`.

Source: `crates/core/sched/src/classes.rs` (`IdleClass`), `crates/core/sched/src/idle_word.rs`, `crates/core/sched/src/scheduler/idle.rs`, `kernel/src/tasks/system.rs` (`idle_task`).

## Wake placement and wake preemption

**Placement.** A woken task goes to its pinned CPU if it has one (`cpu_affinity >= 0`). A fair task goes near the CPU it last ran on (`fairq::wake_cpu`, the rule is `wake_place::fair_wake`): to that CPU when it is idle; else to the first idle CPU of its last-level cache, looking on from it so that no CPU is favoured by its number; else to the least loaded of the CPUs looked at, itself on a tie. The load is the weight of what runs or waits there, so a task asleep does not count. At most `SCHED_WAKE_SCAN` CPUs are looked at, whatever the machine has. A CPU with real-time work in hand is the last choice, and when every CPU looked at has some, the rule below decides over all of them, as it does with `SCHED_WAKE_SCAN` 0, on CPUs that differ in capacity, for a real-time or deadline task and for a new task.

That rule is `find_best_cpu`. It scores each online CPU with a `CpuLoad` of its resident tasks that outrank the one being placed and picks the lowest `(rt_blocking, blocking, total)` (`pick_cpu_by_load`); with `SCHED_ASYM_CPUS` a tie goes to the CPU of larger capacity (`pick_cpu_biggest_of_free`). With `SCHED_O1_PLACEMENT` the score is read from a per-CPU, per-priority histogram of resident tasks (`resident_histogram`, kept current at every write to a field the score depends on), O(priorities) instead of a scan of every task slot. For a synchronous IPC hand-off, `ipc_wake_target_cpu` can co-locate the woken task with its waker (`SCHED_IPC_AFFINITY`) unless a resident outranks it. With `SCHED_EAS` the fair class is placed by energy first (see [Energy-aware placement](#energy-aware-placement)).

**Doorbell.** An enqueue on another CPU rings that CPU's scheduler doorbell (a software IPI); the target runs `schedule()` on its own state. Three enqueues ring nothing:

* A fair task that does not take the CPU from the running fair one (`fair_wake_preempts`, asked by the waker under the target's queue lock), while the end of that one's slice is programmed on the target's timer: the slice-end interrupt runs the same rule. Each CPU says so with a flag (`doorbell::Cover`), lowered before the queue-lock section of every pick and raised after the timer write of the dispatch; the waker reads it under the same lock, so either the pick sees the new task or the waker sees the flag down and rings. A real-time or deadline task, a CPU whose tick may stop (`NOHZ_FULL`), a hart that shares a core under `SCHED_CORE` and a build without `SCHED_FAIR_SLICE_TIMER` or `SCHED_FAIR_WAKE_PREEMPT` always ring.
* A push onto a deferred list (`SCHED_REMOTE_WAKE_DEFER`) that is not empty: `wake_list::push` tells the waker that found it empty, which rings with interrupts masked since the push, and the drain takes every entry with one swap.
* An enqueue on an idle CPU that watches its word (`idle_word::IdleWord`, see [Idle class](#idle-class)): the waker's store ends the wait.

`WakeCounts::ipis_sent` and `ipis_skipped` count both outcomes.

**Wake preemption.** A task made ready on the calling CPU is compared with the task that CPU runs, so it does not wait for the next tick. `wake_enqueue_preempting` queues and then calls `wake_preempt_check`, which asks `preempt::local_resched`; a positive answer sets the CPU's need-resched. The candidate competes in the class of its SC label; the running task in the class the pick gives it, its label when that is DL or stop and otherwise the class of its priority level (`classes::level_class`). `preempt::must_preempt` is the rule:

| Candidate vs running | Preempts when |
|---|---|
| different classes | the candidate's class has the lower rank |
| both `Stop` | never |
| both `Rt` | the candidate's priority number is strictly smaller |
| both `Dl` | the candidate's absolute deadline is earlier; if a deadline is unreadable, yes (the target decides on its own tick) |
| both `Fair` | `eevdf_core::fair_wake_preempts` says so (below); never when `SCHED_FAIR_WAKE_PREEMPT` is off, and then EEVDF decides on the tick |
| both `Idle`, or candidate `Idle` | never |
| nothing real running | any non-idle candidate |

A synchronous IPC hand-off does not run the check: its waker blocks right after.

**Fair against fair.** With `SCHED_FAIR_WAKE_PREEMPT`, `fairq::wake_preempts` charges the runner up to now and asks `fair_wake_preempts` with the mean over the queue and the runner, under the CPU's queue lock: the woken task takes the CPU when it is eligible and the runner is not, or when its virtual deadline is earlier. A runner keeps the CPU until its virtual runtime passes the deadline it was picked with (`Slot::prot`, set at the switch-in), unless the woken task has a shorter slice. The tick asks the same function in place of the plain pick, so a doorbell wake from another CPU, which reaches the target's tick through the reschedule interrupt, is held by the same protection. Off, the tick takes the earliest eligible deadline with no protection and a wake waits for it.

**Direct switch.** With `SCHED_IPC_AFFINITY` the synchronous hand-off switches to the woken task on the caller's hart without a pick when `ipc_direct::refusal` finds no reason: nothing but idle is queued, neither task is idle, the woken task is not pinned elsewhere, both share a core-scheduling claim, and no real-time state concerns the pair (`rt::holds_direct_switch`). That state is a band task on either side, the band clock running or exhausted, and on a hart with reservations: one being charged, a timeout or budget stop not yet delivered, or a reservation held by either task or running the woken task as its proxy. A reservation held by a third task, such as an irq thread's, does not refuse. The caller's hart is read with interrupts masked and stays masked from the claim to the switch, so the claim and the switch act on the hart the caller runs on.

Source: `crates/core/sched/src/scheduler/wake.rs` (`wake_enqueue_preempting`, `wake_preempt_check`, `wake_target_cpu`), `crates/core/sched/src/scheduler/wake/preempt.rs`, `crates/core/sched/src/scheduler/mod.rs` (`find_best_cpu`, `ring_doorbell`), `crates/core/sched/src/doorbell.rs`, `crates/core/sched/src/wake_place.rs`, `crates/core/sched/src/task.rs` (`CpuLoad`, `pick_cpu_by_load`), `crates/core/sched/src/resident_histogram.rs`, `crates/core/sched/Kconfig.sched` (`SCHED_O1_PLACEMENT`, `SCHED_IPC_AFFINITY`, `SCHED_REMOTE_WAKE_DEFER`).

## Priority donation and the wait graph

One priority-inheritance mechanism: the wait graph, always built in.

### Wait graph

`azos_sync::waitgraph` is one inheritance core for every object a task blocks on while another task owns it. A task blocks on at most one object (`SchedContext::blocked_on`). Each object embeds a `PiWaiters`: its owner and its waiters ordered by `PiAttr`, most urgent first. The effective attribute of a task is the most urgent of its base attribute and the top waiter of every object it owns. The owner runs on its own SC, boosted to that attribute.

`PiAttr` orders `Stop > Dl > Rt > Fair > Idle`; inside `Dl` the earlier absolute deadline wins, inside `Rt` the lower priority number. A boosted owner inherits a deadline donor's absolute deadline in the graph. Fair and idle donors boost nothing.

| `EdgeKind` | Client |
|---|---|
| `Mutex` | `azos_sync::kmutex::Mutex` |
| `FutexPi` | PI futexes (`pi_futex.rs`, `FUTEX_PI`) |
| `IpcCall` | a fast-IPC call blocked on its server (`azos_ipc::fastcall`) |
| `Claim` | a FAT32 claim held by its owner during device I/O |
| `CallTask` | a kernel client waiting for a call-task worker (`lend_edge`, `unlend_edge`) |

A thread group's address-space lock (`group::mm_lock`) is one kernel mutex per group slot, taken by the outermost guard and re-entrant for its holder, so a waiter sleeps and lends its priority instead of yielding. When the outermost guard drops it runs the file unpins that `pager::release_range` left due (`memobj_paged_unpins_due`), because a file's last unpin can sleep and no mm lock may be held across it.

**Walk.** A block, unblock, release or attribute change walks the chain from the affected owner: recompute its effective attribute; if it changed and the owner is itself blocked, re-sort it in that object's waiters and continue at that object's owner. The walk stops when nothing changes, at a task that is not blocked, or after `PI_MAX_DEPTH` steps (Kconfig, default 16). It asks who pays for band time (`rt/lend.rs`) for the first `LEND_ASKS` tasks only: the one it starts at and the `LEND_DEPTH` (4) below.

**Deadlock refusal.** If the walk reaches the task that started it, or an object it already visited, the block is undone and returns `WaitError::Deadlock` (`Deadlock` to the caller). A `wait-cycle` decision record (`Rule::WaitCycle`) is written after the undo. A recursive acquire returns `WaitError::SelfOwned`.

**One wait at a time.** A task waits on one object. A second wait of a task that is already queued is refused before anything is linked, in constant time, with `WaitError::Queued` and a `wait-cycle` record whose `links` is 0. A PI futex or an IPC call then goes on without the edge or answers `Invalid`; a kernel mutex sleeps on its word without lending its priority, and a lend to a call task is refused before anything is posted to it.

**The end of a call.** The edge of an IPC call is dropped by whoever ends the call, before the answer or the code is published and under the endpoint's queue lock (queue lock, then graph lock). A caller that is awake for another reason collects without a lock as soon as the answer shows and may call again at once, so an edge dropped later could be its next call's.

**The wake of a release.** The boost ends with the release, so the releasing task may lose the CPU at that instant, held back by its Domain's ceiling or behind more urgent work. A kernel mutex, a claim, a PI futex and an exec's hand-over keep preemption off from the release until the waiters are woken, so nobody sleeps on a free lock until the former owner's next turn. Runtime canary `kmutex-late-wake`: the switch comes between the two.

**Depth refusal.** The same check, before any boost, counts the owners ahead of the waiter. More than `PI_MAX_DEPTH` (a cycle that long included): a PI futex lock or an IPC call is undone and returns `WaitError::Deadlock`, with a `wait-depth` refusal record (`Rule::WaitDepth`). A kernel mutex or a claim cannot fail: it waits on, boosting stops at the bound, the walk counts the cut (`WalkStats::depth_capped`) and a `wait-depth` admit record is written. A chain that grows from its top after a wait was admitted is only counted, by the next walk that runs out of steps.

**Owner death without the word.** The robust walk of an exiting thread hands a PI word to its top waiter by writing it. When the word cannot be reached (no frame for its page), the kernel's own state hands the lock over, and the heir writes its name and `FUTEX_OWNER_DIED` once it runs. An heir that cannot reach the word either answers `NoMemory` and the lock goes to the waiter behind it. A process's first thread that ends before the others gives up every PI futex it holds before it waits for them, and owns none from then on: a thread that locks a word which still names it takes the lock with `FUTEX_OWNER_DIED` set (native words) or reads `NoTask` (Linux words no robust list named).

**Owner death in native PI words.** A native owner name carries the generation of its slot in the process, and the process keeps the last generation it issued in each slot for as long as it lives, so a thread's end is known from its name and no list is registered. The heir of an owner that exits with waiters wakes owning the word with `FUTEX_OWNER_DIED` set. A locker that finds a name its process issued to a thread that ended takes the word over with the bit set, keeping `FUTEX_WAITERS`; a name the process never issued, and a name of another process's thread, is refused (`CapStale`), and the answer reads the caller's process only. The new owner checks `PiLock::owner_died` after `lock`, repairs the state the lock protects and clears the bit with `PiLock::mark_consistent`. An owner that unlocks with the bit set, or that never looked at it, closes the lock for good: every sleeper and every later locker gets `NotRecoverable`, never a state that may be half-written. Words of the Linux personality and of a hosted runtime keep the Linux protocol: only a walked robust list marks them.

**Scheduler side.** `classes::ClassPi` implements `SchedPi` over the classes and is registered at boot (`waitgraph::register_sched`). `base_attr` reads the SC class and the task's base priority (a DL task's deadline is read on the reservation's own hart). `pi_prio` turns the effective attribute into a priority number: `Stop` and `Dl` run at level 0, `Rt` at its own level, fair and idle do not boost. The boost is installed as a floor (`PI_PRIO[slot]`), and the live priority becomes `min(base, floor)`, written by one function under the slot's lock (`donation::settle_locked`). The lock order is the graph's lock (`lock_irqsave`), then the slot lock, then `CPU_LOCKS`; lockdep sees the first and the last at their call sites. A ring-3 owner's boost is held at `RT_PRIORITY_THRESHOLD` or less urgent (`graph_floored`). `ClassPiInline` serves the lock-free fast-IPC path, which uses a per-slot quiet key (`quiet_key`) to skip the walk when the call boosts nothing. Exit clears the task's graph state (`classes::on_task_exit`).

### Asynchronous lend

A publisher that does not wait for its server (a message put on a port, a ring entry, a lazy request) lends the server its urgency with `azos_sched::async_lend(server, source, publisher, port_ceiling, bound_ns)`. The lend is an edge of the wait graph with no blocked waiter: it counts in the server's effective attribute, combined by maximum with what the objects the server owns give, and it takes part in no cycle check because it cannot block. A server that then waits on a kernel mutex or a PI futex passes the lent attribute to the owner, bounded by `PI_MAX_DEPTH`; only the source ends the lend.

It lends priority and nothing else: no deadline, no bandwidth, and the time the server runs under it is charged to its own budget. The level is the publisher's, held back by `port_ceiling` (the priority number the port's warrant lets through) and by the server's floor (`classes::async_floor`, the first level outside the real-time band). A server with no declared band is never lent a level inside the band, so the analysis of the admitted tasks stands; a server inside the band was admitted at its own level and is lent nothing. A fair publisher lends nothing. The rule is `pi_attr::async_level`; `classes::graph_floored` still holds a ring-3 server at `RT_PRIORITY_THRESHOLD`.

A server inside the band gets no lend, and no inversion follows from it. A task that waits for the server's answer is on a synchronous edge (`IpcCall`), and that edge raises the server to the waiter's level as before. A publisher that does not wait is not blocked: its request is served at the server's declared level inside the server's own budget, which is the case the admission analysis of the tasks around it was made for. The delay of the request is bounded by the server's analysed response time, and by one period when its budget runs out. When the publisher later waits for the result, the synchronous edge starts there and the remaining delay is no longer than that bound.

The lend ends when the server is back on its source (`async_unlend`) or after `bound_ns` (`0`, or a bound longer than one fair slice, is one fair slice: `pi_attr::lend_bound_ns`), whichever is first: every hart's tick ends the lends past their bound (`waitgraph::async_expire`). A source lends to one server, a renewal keeps the first bound and the more urgent attribute, and the table holds Kconfig `ASYNC_LEND_EDGES` lends (8 on embedded classes, 64 by default, 128 on servers): a full table refuses, and the publisher lends nothing. An exiting server drops its lends. Runtime canaries `async-lend-unbounded`, `async-lend-above-ceiling` and `async-lend-into-rt-band` each take one rule out.

A port reaches the lend through three hooks boot gives the IPC layer (`azos_ipc::lend::set_hooks`), in `crates/core/sched/src/port_lend.rs`. `publisher` returns 0 inside an interrupt handler (`isr_depth`: the task it interrupted is not the publisher), else reads the caller's class and live priority from its slot atomics, with no lock, and returns an urgency, `1 + priority number`: `Stop` and `Dl` are 1, `Rt` is one more than its priority, fair and idle are 0 and lend nothing (`pi_attr::port_urge`). `lend` turns the urgency back into `Rt` at that priority (`pi_attr::port_attr`), so a deadline publisher lends level 0 and never its deadline or its bandwidth, and calls `async_lend` with a port ceiling of 0: a port has no warrant level, and the server's floor is the ceiling. No lend outlives a slice without the server waiting again. `unlend` is `async_unlend`. A full table or a gone server lends nothing.

### Proxy execution and the budget per call

A reservation whose holder is blocked in a call with a deadline is run by the task at the end of the chain of calls (`rt::proxy_of`, depth `PI_MAX_DEPTH`), when that task holds no reservation of its own: a passive server runs on its caller's reservation, ordered by the caller's deadline and charged to the caller's slot (the dispatch tail books it). It must be on the reservation's hart (the IPC wake places it there). A reservation that runs out under a proxy throttles as the holder would, and the server gets a timeout notice.

A server that declares a budget per call (`call_budget_us` of its topology row) is also metered per call with Kconfig `IPC_CALL_BUDGET_ENFORCE` (`rt_core::CallMeter`: a word per server slot, keyed by the call's handle). The dispatch tail adds each run of the proxy to the call's total, `arm` sets the one-shot timer to the sooner of the reservation's budget and the call's, and when the call has used its budget `proxy_of` skips the server: it runs at its own priority, the holder's reservation keeps what is left, and the server is told with `CALL_NOTICE_BUDGET` and a decision record ([ipc.md](ipc.md#deadline-chains)).

Source: `crates/core/sync/src/waitgraph.rs` (`async_lend`, `async_unlend`, `async_expire`), `crates/core/sched-core/src/pi_attr.rs` (`async_level`, `lend_bound_ns`, `port_urge`, `port_attr`), `crates/core/sched/src/port_lend.rs`, `crates/core/sync/src/kmutex.rs`, `crates/core/sync/src/pi_futex.rs`, `crates/core/sched/src/classes.rs` (`ClassPi`, `ClassPiInline`, `pi_prio`, `graph_floored`), `crates/core/sched/src/donation.rs` (`settle_locked`), `crates/core/sched/src/scheduler/donation.rs` (`lend_edge`, `unlend_edge`), `crates/core/ipc/src/fastcall.rs`, `kernel/src/boot/sync/mod.rs` (`register_sched`), `crates/fs/src/fat32.rs`, `crates/core/sync/Kconfig.sync` (`PI_MAX_DEPTH`, `FUTEX_PI`).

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

Each level is a superset of the one before. Where a firmware describes levels that do not nest, groups are merged until they do and `Topology::irregular` reports it. Capacity is normalised so the largest CPU is `CAPACITY_SCALE` (1024); unless every CPU states it, or without `SCHED_ASYM_CPUS`, all read 1024. `topo::mask(level, cpu)` and `topo::capacity(cpu)` read the installed topology. CPU ids are at most `topo::MAX_CPUS` (64).

Source: `crates/core/sched/src/topo.rs`, `kernel/src/boot/smp.rs`.

### CPU sets

Every set of CPUs in the scheduler is an `azos_percpu::CpuMask`, `NR_CPUS` ids in 64-bit words, and a set other CPUs change is an `AtomicCpuMask`. A read of one of several words is not a snapshot, so what a reader may do with it depends on the set:

| Set | Readers |
|---|---|
| balancing and energy-aware candidates, `ISOLATED`, the topology's masks | a hint, read word by word; a stale bit places or moves one task, once. The topology's and `ISOLATED` are written once, at boot |
| `STOPPED`, `NOHZ_CPUS` | one CPU's bit; `STOPPED` is read after the fence of `defer_remote_wake`, or under the queue lock |
| `ALIVE` | whole, for the online prefix: only under `HOTPLUG_BUSY` with no change running, when nobody writes it |
| `CoreSched::waiting` | under that core's lock |

Interfaces that name 64 CPUs keep their word: a topology row's `cpu_mask` and `[sched] isolcpus`, the energy model, and RCU's sets. `CpuSet::from_low` and `low_word` convert at those edges, and an `isolcpus` bit past `NR_CPUS` is reported at boot. The task's TLB memo has a bit for every hart (`asid.rs` asserts it at build time).

### Every CPU real-time

The real-time CPUs are `RCU_NOCBS_CPUS` (with the cluster's) and `isolcpus`; the kernel's own tasks (thermal, reclaim, RCU callbacks, inspect refresh, containment) are placed on the lowest CPU outside them (`qsbr::rt_cpus`). When they name every possible CPU, the Kconfig choice decides (`qsbr_core::all_rt_plan`): `SCHED_ALL_RT_REFUSE` (default) keeps the lowest possible CPU for the system, out of `isolcpus` and out of `rt_cpus`, and the boot says so; `SCHED_ALL_RT_WATCH` leaves the set and runs the thermal task on the lowest CPU at the band's lowest level with a reservation (`SCHED_ALL_RT_WATCH_BUDGET_US` every `SCHED_ALL_RT_WATCH_PERIOD_MS`), and warns if admission refuses it; `SCHED_ALL_RT_WARN` leaves the set and each kernel task that has no CPU warns. The kept CPU stays a no-callback CPU for RCU's quiescent-state rules.

### CPU offline steps

After a leaving CPU's tasks and timer sleepers have moved, the areas that keep per-CPU state run their step on it, interrupts off, in the order of `smp::offline_steps::Rank`: the interrupt lines and queue vectors, then the cached free frames. A step may refuse; the CPU then stays online and the steps that already ran are undone in reverse order. When the CPU comes back each step runs again in reverse order, once on the CPU before anything runs there (`Back::Resumed`) and once on the requester after the CPU is in the online prefix (`Back::Online`). An area adds a rank and registers its step once at boot (`offline_steps::register`); a second step for a rank panics. A build with one CPU registers none.

## Load balancing

With `SCHED_BALANCE`, queued fair tasks move between CPUs so that none idles while another has fair work waiting. The policy is pure (`scheduler/balance.rs`); the queue side is `fairq.rs`.

* **Pull** (`balance::pull`). A CPU about to idle walks the topology levels nearest first (`Llc`, `Node`, `Package`), takes from the busiest CPU of the first level with a gap, and stops at the first level that gave a task.
* **Push** (`balance::push`). A CPU with fair work queued hands one task to the least loaded CPU, with the same walk, at most once per `SCHED_BALANCE_INTERVAL_MS`, from the tick.
* **Gain test** (`balance::improves`). A move of weight `w` across `hop` levels requires `scaled(dst) + w * (1 + hop) < scaled(src)`, where `scaled` is load over capacity. Passes reach a fixed point and a moved task does not bounce back.
* **What may move.** Only queued, ready fair tasks that are not pinned, not a reservation, not mid-switch. Not a participant, as sender or receiver: an `isolcpus` CPU (`fairq::set_isolated_cpus`) and a CPU with band work in hand (`fairq::band_here`: a band task running or queued, an exhausted band window, a reservation being charged or a stop not yet delivered).
* **Admission costs capacity, not the CPU.** A CPU that only holds an admitted reservation or declaration stays a participant. Its capacity is cut by the density admitted on it (`balance::fair_capacity`, from `rt::ADMITTED_PPM`, which every build keeps), so a gain test sees a smaller CPU, not a closed one. The density is read once per pass. It is the admitted worst case: a thread admitted at 10% that uses 0.1% still takes 10% of the CPU's capacity from the fair class, predictably and at a throughput cost against a measured real-time average. Hotplug and the profiler still ask `fairq::rt_cpu`, which also counts an admission. The queue lock a pass takes on a CPU is part of the lock-hold term of the real-time analysis (`LOCK_MAX_HOLD_US`, `rt/admit.rs`), so admission is unchanged.
* **Misfit.** With `SCHED_ASYM_CPUS`, an unpinned fair task that keeps a CPU of a smaller core class for `SCHED_MISFIT_TICKS` ticks moves to an idle CPU of larger capacity (`balance::misfit_target`), with the same exclusions; the energy policy may refuse the move.
* **Bounds.** `SCHED_BALANCE_MOVES` tasks and `SCHED_BALANCE_SCAN` queue entries per pass. A sender whose lock is held is skipped (`Take::Busy`).

Source: `crates/core/sched/src/scheduler/balance.rs`, `crates/core/sched/src/fairq.rs` (`balance_idle`, `set_isolated_cpus`, `rt_cpu`), `kernel/src/boot/topology.rs`, `crates/core/sched/Kconfig.sched`.

## Energy-aware placement

On CPUs that differ in capacity, a woken fair task can be placed where the energy model says it adds the least energy. It applies when all of the following hold: `SCHED_EAS` is built in (it needs `ENERGY` and `SCHED_ASYM_CPUS`), a model is installed, the topology's energy mode is not `performance`, and the model is asymmetric (`energy::install` sets the gate). It never applies to real-time or deadline tasks or pinned tasks. The candidates are the online CPUs that are neither isolated nor in the band (`fairq::band_here`), minus the CPUs the power policy parked, restricted to the domains the task's QoS class is mapped to. `EnergyModel::eas_pick` chooses among them; when it answers `Overutilised` (a candidate CPU's utilisation reaches `EAS_FIT_PCT` percent of its domain's fastest-OPP capacity, or the task fits none of them), `find_best_cpu` decides. Otherwise it compares, per performance domain, the CPU with the most spare capacity and the CPU the task last ran on, by the energy the task adds at the OPP the domain would need, and moves the task off its last CPU only for a saving of more than 1/16 of its cost there. Each CPU's utilisation is its measured signal plus the real-time density admitted on it (`energy::reserved_util`, in capacity units of its domain); the signal already holds the real-time time that ran, so a CPU that used its admission is counted above its use. The model, the policy and the mode are described in [energy.md](energy.md).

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

## Locks

One row per mutual-exclusion primitive: what the uncontended path costs, what a contender does before it sleeps, whether the holder inherits priority, the memory ordering of take and release, and the test that shows it. A dash in the test column means no test shows the row.

| Primitive | Uncontended | Contended | PI | Ordering | Test |
|---|---|---|---|---|---|
| `SpinLock` (`sync::spinlock`, `qspinlock`) | one atomic swap or CAS (`SPINLOCK_IMPL`), preemption off | spins (test-and-test-and-set, or MCS queue); never sleeps | none; the hold is bounded by `LOCK_MAX_HOLD_US` | take Acquire, release Release | `spin_tests::spinlock_excludes_across_threads`, `qspinlock_give_back_keeps_fifo`; hold bound: ktest `lockdep_spinlock_hold_bounded` |
| `kmutex::Mutex` | one CAS 0 to TID, one CAS back | spins at most `KMUTEX_ADAPTIVE_SPIN` while the owner runs, then sleeps on the wait graph | yes, through the graph | take Acquire, release Release | `kmutex_tests::lock_excludes_and_releases`, `steal_rule_only_a_more_urgent_task_overtakes_the_top_waiter`, `owner_died_is_seen_by_the_next_owner_and_cleared_by_its_unlock`; `tests/host/sync-tests/tests/kmutex_deadlock.rs` |
| `WaitQueue` | no call when the condition is already false (`wait_if`) | sleeps; the wake is not lost between check and block | none | the condition is read under the queue lock | `tests::wait_if_does_not_enqueue_when_the_condition_is_already_false`, `waitqueue_internal_lock_disables_preemption_for_its_whole_hold` |
| QSBR read side | no lock, preemption off | not applicable (a reader never waits); a writer waits for a grace period | none | grace period ends after every other CPU passed a quiescent state | `qsbr_tests::a_grace_period_waits_for_the_cpu_inside_a_reader_and_no_other` |
| Kernel PI futex | no call: a CAS on the user word | one call to sleep on the graph | yes | the owner-word swap on release is Release (`pi_futex.rs`) | `pi_futex_tests`, `tests/host/sync-tests/tests/pi_futex_graph.rs` |
| lockdep (`LOCKDEP_KTEST`) | not a lock: orders, IRQ safety and `might_sleep` checks | reports ABBA and longer cycles before the spin, raw locks and TLB shootdowns included | notes an RT task on another CPU contending a sleeping lock | not applicable | `lockdep_tests::abba_is_reported_with_both_sites`, `irq_inference_needs_both_contexts`, `lockdep_cycles::*`; ktest rows listed in `KTEST_LOCKDEP_CANARIED` |
| `libsys::PiLock`, `PiCondvar` | no call: one CAS writes the caller's name | futex PI call; the kernel owns the wake | yes | CAS Acquire, release Release | `libsys-tests` `pi_lock_tests::the_pi_lock_writes_its_own_name_and_traps_only_on_contention` (canary `pi-lock-no-fast-path-canary`), `pi_condvar_tests` |
| `libsys::Lock` (`azos_rt_core::lock`, also the allocators') | one CAS, no call | spins at most `lock::SPIN` steps, then sleeps on the futex of its word; asked to stop, it sleeps 10 ms between two tries | none | take Acquire, release Release | `libsys-tests` `user_lock::free_lock_makes_no_call`, `strict_priority_holder_runs`, `stopped_waiter_rests`, `one_holder_at_a_time`; `ualloc-tests` `waiters_sleep_not_spin`, `unlock_wakes_a_sleeper` |
| `linux_rt::Lock` | one CAS, no call | the caller's `wait` closure (`SYS_YIELD`) between attempts | none | take Acquire, release Release | `linux-rt-tests` `a_contended_state_lock_yields_instead_of_spinning` |
| std `Mutex`, `RwLock`, `Condvar` | upstream futex locks: an atomic on the word, no call; a `Condvar` notification always makes one | short spin, then `futex_wait` (`sdk/std/sys/pal/azos/futex.rs` over `stdrt::futex`) | none | upstream's | `sdktest` `free_locks_make_no_call`, which reads the kernel's count of the thread's calls; `futex_wake` returns whether a thread woke, the value upstream's `Condvar` and `RwLock` read |
| hyp-mon `SpinLock` (`hyp-mon/src/state.rs`) | one CAS at EL2 with interrupts masked | spins | none | take Acquire, release Release | none |

A holder and a waiter of different priority on one hart are safe only on a lock that sleeps, as `libsys::Lock` does: under strict priority a yield from the more urgent task does not run a less urgent holder, which is what `linux_rt::Lock` does. A `Lock` lends no priority: a task between the two in urgency still delays the holder, and with it the waiter. A program with an RT thread that must bound that wait takes `PiLock`.

A program that names `libsys::Lock` lists `SYS_FUTEX_WAIT`, `SYS_FUTEX_WAKE` and `SYS_SLEEP_UNTIL` in its image profile; `tests/host/seccomp-tests` derives them from the name.

Source: `crates/core/sync/src/` (`spinlock.rs`, `qspinlock.rs`, `kmutex.rs`, `waitqueue.rs`, `qsbr.rs`, `pi_futex.rs`, `lockdep.rs`), `crates/core/rt-core/src/lock.rs`, `crates/core/libsys/src/lock.rs`, `crates/core/libsys/src/pi.rs`, `userspace/lib/linux_rt/src/lib.rs`, `crates/core/stdrt/src/futex.rs`, `sdk/std/sys/pal/azos/futex.rs`, `tests/host/sync-tests/`, `tests/host/libsys-tests/`.

## Domain entry counters

With Kconfig `DOMAIN_ENTRY_COUNTERS` the syscall prologue counts each entry by foundational case (`domain::enter`, `domain::count_entry`). The count goes to a line of the calling task's slot (`EntryLine`: the Domain it is charged to and one `u32` per case), which only that task writes, with a plain load and store: no shared word is written on a syscall. A counter about to wrap folds first.

`domain::fold_exit(idx)` moves a slot's counts into its Domain when the task leaves (`leave_domain`, slot free), and a task that finds its line charged to another Domain folds it there before counting. `domain::entries` and `domain::slot_entries` answer the folded part plus the lines charged to the Domain, in a walk of the task table. A fold raises two per-Domain counts around its moves; a read that finds them unequal or changed retries, and after `READ_TRIES` passes answers with the last one, so a folder that was descheduled cannot hold a fault report.

Source: `crates/core/sched/src/domain.rs`, `crates/core/sched/src/scheduler/lifecycle.rs` (`leave_domain`).

## Runnable tasks per Domain

`scheduler::domain_runnable(key)` is the number of tasks of a Domain that are ready or running; a task asleep for any reason is not one. It is a count per Domain slot, kept where the state changes: every write that can move a task into or out of `Ready` and `Running`, change its Domain or change `TASK_VALID` goes through the re-account the placement histogram already has (`hist_reaccount`, `hist_reaccount_pair`), and a freed slot and an adopted Domain (`task_adopt_domain`) call it too. Each task records the Domain it is counted under; the re-account swaps that record and moves one count from the old Domain to the new one, so two writers each apply the move from what the other left. A switch from `Ready` to `Running` is no edge. In a fast-IPC hand-off within one Domain the leaving waker and the joining peer cancel and no count is touched. The re-account looks at the task again after its swap and repeats while the answer moved (up to four times), so a stop that lands between the read and the swap does not leave a stopped task counted. The add and the subtract of two moves of one record are separate steps, so the count can be seen below zero for a moment: a read of a count below zero is 0. The arithmetic is in `runnable_count.rs`, which the host tests drive at every point another CPU can enter (`runnable_tests.rs`). `domain_runnable_drift` compares every count and record with a walk of the pool, and the ktest `domain_runnable_follows_the_pool` holds it at zero. The count of a key that names no live Domain is 0.

Source: `crates/core/sched/src/runnable_count.rs`, `crates/core/sched/src/scheduler/runnable.rs`, `crates/core/sched/src/scheduler/mod.rs` (`hist_reaccount`).

## CPU pressure

With Kconfig `SCHED_PSI` each Domain slot has a cell on each CPU (`psi.rs`): how many tasks of the Domain are ready, how many run, and the time of three states, in timer counts. "Some" is the time with at least one task of the Domain ready there and not running: the cell opens it when the ready count goes 0 to 1 and closes it when it returns to 0, so two tasks waiting together are one stall, not two. "Run" is the time a task of the Domain is on the CPU, and "busy" the time with one ready or running. A read adds the cells of all CPUs, so the three are CPU time, which can pass the time on the clock. A slot taken again has its cells cleared before the new Domain can be found in it (`domain::create_child_with`).

The cells change where the scheduler already holds a queue lock, and a cell masks interrupts itself for as long as it holds its own lock, so no caller can leave an interrupt on the holder's CPU waiting for the holder: a task is counted ready when it joins a ready queue (`cpu_enqueue_as`), and not ready when it is popped to run (`cpu_dequeue_as`, the idle take) or removed (`cpu_remove_at`), in the cell it joined: each queued task records its cell, so a task that changes Domain while queued (`task_adopt_domain`) leaves the cell it entered; the Domain a CPU runs changes in `set_current_task`, which every dispatch path passes. A CPU's cells are in its own area (64 B per task slot, for the CPUs the machine has), so the enqueue, the removal and the switch touch no line for two CPUs that run one Domain: a cell's lock is taken by its CPU, by one that queues or takes a task there, and by a reader. A reader (`scheduler::cpu_pressure_at`) takes each CPU's cell in turn and adds the intervals still open to the time it names; what was answered last is kept apart, and no answer is below it. One lock, which the queues and the switch never take, covers a whole answer and the whole reset of a slot made for another Domain, so neither leaves the old Domain's total behind. A Domain made for a new task starts from zeroed cells. With the Kconfig off nothing is compiled in: no cell, no clock read at the enqueue, the removal or the switch.

A kernel task (`psi`) looks every `SCHED_PSI_POLL_MS`: the share is the time the Domain was stalled over the wall-clock time since the last look, in per mille, so a Domain that is nearly always asleep and waits a little is not under pressure. Over several CPUs the stalled time is the mean of the "some" time on each, weighted by its "busy" time there (`psi::stalled`), the weighting Linux uses for its "some". The level is 0 normal, 1 warning from `SCHED_PSI_WARN_PERMILLE`, 2 critical from `SCHED_PSI_CRIT_PERMILLE`, and it is left only `SCHED_PSI_HYST_PERMILLE` below the mark that raised it (`psi::level_after`). A change of level queues a `PORT_EVENT_PRESSURE_CPU` event on the Port the Domain bound with `PORT_BIND` and `PORT_SRC_PRESSURE` (the binding of the memory pressure event, `DOMAIN_SELF` only): `source_id` the level, `code` the per mille of the window. The averages over 10, 60 and 300 seconds are the work of the pressure service in ring 3, which reads the events; the kernel keeps no averages and has no CPU "full". A Domain hears only its own pressure, so no Domain reads another's load.

Source: `crates/core/sched/src/psi.rs`, `crates/core/sched/src/scheduler/psi_hooks.rs`, `kernel/src/tasks/system.rs` (`psi_task`).

## Predictor barrier between Domains

`prepare_switch` (`asid.rs`) is the one place every switch passes: the IPC hand-off, the ordinary pick and the lifecycle paths. A task's first entry to user mode (`sret_to_user`, `sret_to_user_forked`) is not a switch: it masks interrupts and asks the same question through `enter_user_barrier`. Before the address-space switch it asks `timeprot::barrier_from` whether the incoming user Domain needs the CPU's predictor barrier (`Cpu::time_protect_into(BRANCH, domain)`).

- Each hart keeps the last Domain that ran user code. Only a task that runs on a user root updates it, so A, kernel thread, B pays the barrier. Under `opt-in` a Domain whose row did not opt in leaves the held one alone, so A, T, B still protects A from B. A task with no Domain is a context of its own, not a free pass, and has no trust class.
- Kconfig `PREDICTOR_BARRIER_*` picks the policy: `never`; `opt-in` (both Domains' rows set `time_protection`; a package's row always counts as set); `trust` (the Domains' rows carry different `trust_class`); `all` (every change of Domain). The rule is symmetric: A to B and B to A. An exec makes no switch, so the CPU that loads the new image's root runs the barrier and the flush the new row asks for (`asid::install_exec_root`). A Domain created beneath another keeps its class, so a fork does not change it.
- The barrier is independent of `TIME_PROTECTION`, its L1D flush and its pad.
- The mechanism comes from detection per ISA: x86_64 IBPB plus a return-stack refill when IBPB does not cover returns; aarch64 a per-Domain `SCXTNUM_EL0` where FEAT_CSV2_2 is present, FEAT_SPECRES otherwise; riscv64 has none. Where the CPU runs nothing, the `time-protection` record for that Domain is a Deny with mechanism 0: the gap is declared.
- SMT siblings that run another Domain at the same time are not covered.

## AzOS-micro: protection domains

AzOS-micro targets the ESP32-C3 (RV32IMC, PMP, no `A` extension). A chip with neither PMP nor an MPU is refused at boot. The only enforcement is PMP: a task runs in U-mode and its domain is the list of regions its PMP entries admit (`micro/src/domain.rs`, encodings in `micro/src/pmp_core.rs`).

- **Rights.** A region carries `R`, `W`, `X` bits. Write without read is the reserved `R=0 W=1` encoding (defined only under Smepmp `mml`), so it is refused: a write-only window cannot be granted, and a row that asks for one fails at boot. Execute-only and a deny entry (no bits) are legal.
- **Cost.** A four-byte region is one NA4 entry (granule 4 only), an aligned power of two is one NAPOT entry, any other range is a TOR pair (two entries, base entry off). A range the granule cannot express exactly is refused: a wider region would be authority nobody granted. Unlocked entries do not constrain M-mode, so no entry sets `L`.
- **Budget.** A domain that does not fit its entry budget is refused at boot, and the refusal leaves the domain unchanged. The table is the shared code window, then the task's domain, then entries switched off, rewritten at every switch.
- **Entries left by the boot stage.** A second-stage bootloader may lock entries, and a locked entry cannot be changed until the next reset. `pmp_core::probe` reads the implemented `pmpcfg` bytes and returns the free window: it starts after the last locked entry (a locked TOR entry also freezes the address below it, and the lowest index wins), and `task_budget` takes the code window off it and caps the rest by `MICRO_TASK_PMP_ENTRIES`. Nothing assumes a fixed count. A locked entry that grants rights applies to every domain and is reported (`locked_grant`). The kernel's table is currently built from entry 0 with the Kconfig counts (`MICRO_PMP_ENTRIES` sizes the table, `MICRO_TASK_PMP_ENTRIES` is the per-task cap).
- **No compare-and-swap.** Every lock in micro is a critical section with interrupts masked and a measured bound. No code shared with the main scheduler may assume a CAS.
- **Devices.** The PMP has no write-only permission, so a device window is mapped read and write or not at all. Regions are not required to be a power of two, but one that is costs one entry instead of two.

Source: `micro/src/pmp_core.rs`, `micro/src/domain.rs`, `micro/src/chip.rs`; tests in `tests/host/micro-tests` (`pmp`, `probing`, `reach`, `big_table`).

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
| `donation`, `timer_heap`, `ready_list`, `wake_list`, `doorbell`, `idle_word`, `wake_place` | `src/*.rs` | donation rule, timer heap, ready-queue and deferred-wake lists, when a remote enqueue rings, the word an idle CPU waits on, where a fair wake goes |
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
| `whole` | `src/whole.rs` | words one writer replaces and any CPU copies whole, no lock (pure) |
| `pin` | `src/pin.rs` | the CPUs a task may run on, one or any, in one byte (pure) |
| `scheduler::classes` | `src/classes.rs` | class implementations, SC table, wait-graph hooks |
| `scheduler::fairq` | `src/fairq.rs` | fair class queue over EEVDF |
| `runnable_count`, `scheduler::runnable` | `src/runnable_count.rs`, `src/scheduler/runnable.rs` | ready-or-running task count per Domain: the record-and-count arithmetic (pure) and the state edges that feed it |
| `psi`, `scheduler::psi_hooks` | `src/psi.rs`, `src/scheduler/psi_hooks.rs` | CPU pressure cells, share and level rules (pure); the queue and dispatch hooks that feed them (Kconfig `SCHED_PSI`) |
| `scheduler::energy` | `src/energy.rs` | utilisation signals, installed model, policy (feature `energy`) |
| `scheduler::timer_sleepers` | `src/timer_sleepers.rs` | per-CPU timer-sleeper heaps |
| `scheduler::resident_histogram` | `src/resident_histogram.rs` | per-CPU, per-priority resident counts for wake placement |
| `scheduler::ipc_direct` | `src/ipc_direct.rs` | eligibility rule of the fast-IPC same-hart direct switch (pure) |
| `scheduler::tid_alloc`, `scheduler::slot_bitmap` | `src/tid_alloc.rs`, `src/slot_bitmap.rs` | TID candidate search, task-slot bitmap and the pool's free-slot set (pure) |
| `scheduler::bound_band`, `scheduler::band` | `src/bound_band.rs`, `src/scheduler/band.rs` | per-CPU count of band tasks pinned to the CPU, read by the idle governor (pure), and the writes that keep it |
| `scheduler::exec` | `src/scheduler/exec.rs`, `src/exec_turn.rs` | exec from a process with threads: the other threads end, the leader enters the image; who holds the image at each step (pure) |
| `scheduler::slot_pool` | `src/scheduler/slot_pool.rs` | task-pool slots: the free set, claim at creation, the one place a slot is freed |
| `tid_scan` | `src/tid_scan.rs` | lock-free TID lookup (pure) |
| `scheduler::lifecycle::{exit_note, stop_policy, signal}` | `src/exit_note.rs`, `src/stop_policy.rs`, `src/signal_state.rs` | exit bookkeeping, who may stop whom (`SYS_STOP`) and the stops that follow a process across an exec from a thread, per-task signal words |
| `smp`, `wait`, `process`, `group`, `group_table`, `futex`, `futex_table`, `domain`, `spawn`, `task`, `asid` | `src/*.rs` | secondary CPU start and liveness, block API, processes, threads and futexes, task control block, address-space ids |
| `spawn_policy`, `filter`, `seccomp` | `src/*.rs` | `SYS_SPAWN_EX` decisions before a task exists, task-policy types, syscall filter profiles |
| `driver`, `supervisor` | `src/*.rs` | driver registry with crash bookkeeping (a driver that hangs is `hung`'s to find, [observability.md](observability.md)), cold restart of what the kernel keeps up (the component manager, the ML service, kernel hosts) |
| `qos`, `timeprot`, `fp`, `pac`, `foreign` | `src/*.rs` | resource-partition tag at switch (Ssqosid, MPAM, RDT CLOS), time protection between opted-in Domains (flush, pad, record; arch calls in `asid.rs`), riscv64 F/D state of Linux tasks, aarch64 per-process PAC keys, foreign-ABI entry and reflect |
| `swcensus`, `prof`, `cpuid_probe`, `percpu_audit` | `src/*.rs` | switch instruction census (`SWITCH_CENSUS`), fork/exit/wait phase profile (`fork-profile`), hart-id cross-check (`cpuid-probe`), per-hart read audit (`ktest`) |

The driver registry grants `DRIVER_MAX_RESTARTS` recoveries within the rolling
`SUP_RESTART_INTERVAL_S` window, using the same restart accounting as the
cold-restart supervisor. Hard RT, certifiable and static separation builds
default to `DRIVER_RESTART_PER_BOOT`, which retains every grant for the boot.
An exhausted registry entry stays crashed even after the interval elapses.

A process, a fork and a thread are created Held: they have a slot and are in no queue until their creator hands them their first context, so nothing runs or ends one while its slot is being filled. A creation refused in between queues the child for its exit, and that exit gives back the slot, its Domain and its place in the thread group.

An exec by a thread that is not the leader ends that thread too. The leader, stopped like the others and on its way out, takes what the new image keeps of the thread (its system call filter, signal mask, the signals sent to it alone, class, priority and pinned CPU, and the label of what it had read), and once it is alone enters the image from the top of its kernel stack instead of ending. The locks the old image held go to their waiters, as at an exit: its robust list is walked and the priority-inheriting futexes it owns are handed over. A TID never changes task slot, so what the kernel keeps by slot for the process stays where it is. A reservation is not carried: it ends with the thread that held it. `tools/lint/areas/sched/slot_tables.tsv` says for every table indexed by the task slot whether the leader's entry is carried from the thread, cleared or kept, and `tools/lint/slot_tables_lint.py` checks that none is missing.

Only the dispatcher's own state (`TASKS`, `PER_CPU`, the locks) lives in `scheduler/mod.rs`; children reach it through `use super::*`.

Source: `crates/core/sched/src/lib.rs`, `crates/core/sched/src/scheduler/mod.rs`.
