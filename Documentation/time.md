# Time

This document describes how the kernel keeps time: the monotonic counter, the clock ids a task can read, how wall-clock, TAI and boot time are derived from it and published in the vDSO page, the discipline that steers the wall clock, the `Clock` interface, and the NTP and PTP sources. Related documents: [scheduler.md](scheduler.md) for timer sleepers and the tick, [energy.md](energy.md) for suspend (which feeds the boot clock).

## Model

One clock is never moved: the monotonic counter. Every other clock is the monotonic reading plus an offset, and only the offsets change.

```text
MONO = counter converted to nanoseconds
REAL = MONO + real      (UTC, Unix epoch)
TAI  = MONO + tai       (REAL plus the TAI-UTC seconds in force)
BOOT = MONO + boot      (MONO plus the time spent suspended)
```

A time source (the SNTP client, the PTP daemon) moves `real` and `tai` through the clock discipline; before any of them has spoken the board's real-time clock seeds them once at boot (see [Real-time clock](#real-time-clock)). A system suspend whose counter stopped moves `boot`. Because the monotonic clock underneath never steps, deadlines built on it stay true when the wall clock is corrected. Until a source (or the RTC) has set the wall clock, `REAL` and `TAI` read like `MONO`, and `BOOT` reads like `MONO` until a suspend finds the counter stopped across the sleep.

Source: `crates/core/abi/src/time.rs` (`ClockOffsets`, `clock_now_with`).

## The monotonic counter

`azos_time::now()` returns the clock in ticks; `azos_time::TIMER_FREQ` is its frequency in Hz (Kconfig `TIMER_FREQ`), a unit every ISA scales its counter to. A raw tick count is not a duration: divide by `TIMER_FREQ`. The counter is read through the architecture trait: `Cpu::now_ticks`.

| ISA | Counter | Comparator (`Interrupts::set_timer_deadline`) |
|---|---|---|
| riscv64 | the `time` CSR (`rdtime`), scaled | `stimecmp` when the boot selected Sstc (Kconfig `RV_SSTC_*`), else SBI `set_timer` |
| aarch64 | the virtual count register `CNTVCT_EL0`, scaled | `CNTV_CVAL_EL0` |
| x86_64 | the invariant TSC (`rdtsc`), converted to `TIMER_FREQ` ticks | `IA32_TSC_DEADLINE` when the CPU has it (Kconfig `X86_TSC_DEADLINE_*`), else the LAPIC one-shot counter calibrated against the TSC |

On riscv64 and aarch64 the clock is `(counter * mult) >> 32` (`azos_arch_api::clock_scale::COUNTER`), 1:1 until the boot CPU calibrates it. The counter's rate is `CNTFRQ_EL0` on aarch64. On riscv64 it is the device tree's `/cpus/timebase-frequency` (the ACPI RHCT's on a machine with no tree); with none, Kconfig `RV_TIMEBASE_HZ` and a warning. A rate outside 1 kHz to 10 GHz, or another one per hart, stops the boot. A deadline is converted back as a distance from now, rounded up. Where the counter already runs at `TIMER_FREQ` nothing is multiplied.

On x86_64 the clock is the TSC scaled: `ticks = base_ticks + ((tsc - base_tsc) * mult) >> 32`. The TSC rate comes from CPUID leaf 15H when it is complete and Kconfig `X86_TSC_FREQ_CPUID` trusts it, else the hypervisor timing leaf, else a measurement over `X86_TSC_CALIBRATE_MS` against the HPET (`X86_HPET`), the ACPI PM timer (`X86_PMTIMER`) or the PIT, else CPUID leaf 16H's nominal frequency. Until calibration the scale is 1:1; the switch keeps the clock continuous and happens once, on the boot CPU.

`azos_abi::time` converts between nanoseconds and ticks with two functions both sides use: `ns_to_ticks_ceil(ns, freq)` rounds up, so a deadline converted here is never reached early; `ticks_to_ns(ticks, freq)` rounds down and returns 0 for a zero frequency. Both split the value at the second to avoid wide intermediates and saturate rather than wrap.

Source: `crates/core/time/src/lib.rs`, `arch/api/src/lib.rs` (`Cpu::now_ticks`, `Interrupts::set_timer_deadline`), `arch/riscv/src/api_impl.rs`, `arch/aarch64/src/api_impl.rs`, `arch/x86_64/src/lib.rs`, `arch/x86_64/src/timer.rs` (`now_ticks`, `calibrate`), `crates/core/abi/src/time.rs`, `config/arch/Kconfig.platform` (`TIMER_FREQ`, `RV_TIMEBASE_HZ`, `X86_*`), `arch/api/src/clock_scale.rs`, `arch/riscv/src/timer.rs`, `config/arch/Kconfig.isa` (`RV_SSTC_*`, `X86_TSC_DEADLINE_*`).

## Programming the timer interrupt

`timer_arm` holds the arithmetic of the next timer event, with no hardware in it; `timebase` writes the comparator. After a tick or at the idle boundary, `timer_arm::next_event` picks the instant from the nearest timer sleeper and a cap set by the hart's state (`timer_arm::Cap`):

| `Cap` | Hart | Instant |
|---|---|---|
| `Busy` | a task is running | `min(nearest, now + period)`, the period one scheduler tick (`TIMER_FREQ / SCHED_HZ`) |
| `IdleKeepalive` | idle hart 0 with a hardware watchdog armed, or idle with kernel work that only the tick observes (`IDLE_POLL_US`, 100 ms) | `min(nearest, now + keepalive)` |
| `IdleCeiling` | any other idle hart | the nearest sleeper, else `now + IDLE_HART_CEILING_US` (60 s); a wake arrives by IPI or device interrupt |

A task that blocks on a timer deadline moves the comparator only when the deadline is earlier than what the hart already has programmed (`timebase::arm_if_earlier`, `timer_arm::earlier_than_programmed`); otherwise nothing is written. The timer interrupt writes the comparator whatever the record says: on x86_64 the timer is one-shot, and it is off once it fired. There a deadline becomes a TSC value by the inverse of the scale the clock is read with (`Scale::inverse_up`), so it is never early, however long the machine has been up. A CPU that stops its tick under `NOHZ_FULL` uses `IdleKeepalive` with the stop bound as the cap (see [scheduler.md](scheduler.md)).

Source: `crates/core/time/src/timer_arm.rs`, `crates/core/time/src/lib.rs` (`set_next_tick`, `set_next_tick_from`, `set_next_tick_smart`, `set_next_tick_tickless`, `arm_if_earlier`), `crates/core/sched/Kconfig.sched` (`SCHED_HZ`).

## The awake clock

`azos_time::awake_now()` is the monotonic counter without the time the machine was suspended (`awake.rs`). It is kernel only and has no clock id. A rule that calls something dead after a silence reads it, because nobody beats during a sleep, whether the counter stops there or runs on:

* the control, enforcement and flight loops the timer interrupt judges, and the system watchdog's look at the flight loop;
* a driver's heartbeat and restart cooldown, hung tasks and stuck CPUs, an RCU grace period's stall report;
* the security log's sink heartbeat, and the uptime that proves an image good.

The freezer moves it. It stands from the moment every row is frozen, runs in a partial wake, and stands again when the woken set goes idle. In a partial wake a task that is still frozen does not age towards a hung-task report. The word that holds it changes with interrupts masked on the one CPU a suspend leaves online; a reader takes no lock. Without `SUSPEND_FREEZER` it is `now()`.

A deadline stays on the monotonic counter: the timer does not follow the awake clock.

An output nobody can renew does not wait for its bound. A wheel command given before or during a sleep reads as a stop, during it and after it (`slept_until()`), and the outputs of periodic rows go to their safe state at the freeze and at each return to sleep ([effects.md](effects.md)).

Source: `crates/core/time/src/awake.rs`, `crates/core/time/src/lib.rs` (`awake_now`, `awake_at`, `slept_until`), `crates/core/sched/src/freezer.rs`.

## Clock ids

A `ClockId` is one `u32`: the kind in bits 24..32, an index in bits 0..24. `ClockId::MONO` is raw 0, so a zero-filled field names the monotonic clock.

| Kind | Constant | Status | Reads as |
|---|---|---|---|
| 0 | `KIND_MONO` | served | the monotonic clock |
| 1 | `KIND_REAL` | served | `MONO + real` (UTC, Unix epoch) |
| 6 | `KIND_TAI` | served | `MONO + tai` (Unix epoch, no leap seconds) |
| 7 | `KIND_BOOT` | served | `MONO + boot` |
| 2 | `KIND_TSC_RAW` | reserved | the raw hardware counter |
| 3 | `KIND_RETIRED` | retired | nothing: a NIC's hardware clock is the device's |
| 4 | `KIND_TSN_DOMAIN` | reserved | time-sensitive-networking domain `index` |
| 5 | `KIND_VCPU` | reserved | virtual time of vCPU `index` |

A reserved id is a number a caller can name; reading it returns `ClockError::Unsupported`, so it is refused instead of silently read on the wrong clock. `clock_now_with(id, mono, offsets)` is the one reader: it calls `mono` and `offsets` only if the id needs them.

`azos_linux_abi::clock::to_native` is the one table the Linux personality and the Linux runtime use for POSIX `clockid_t` numbers:

| `clockid_t` | Number | Clock |
|---|---|---|
| `CLOCK_REALTIME`, `CLOCK_REALTIME_COARSE` | 0, 5 | `REAL` |
| `CLOCK_MONOTONIC`, `CLOCK_MONOTONIC_RAW`, `CLOCK_MONOTONIC_COARSE` | 1, 4, 6 | `MONO` |
| `CLOCK_BOOTTIME` | 7 | `BOOT` |
| `CLOCK_TAI` | 11 | `TAI` |

Any other number (the CPU-time clocks, an unknown id) is not served and the Linux `clock_gettime` answers `EINVAL`.

Source: `crates/core/abi/src/time.rs` (`ClockId`, `ClockError`), `crates/core/linux-abi/src/lib.rs` (`clock`), `crates/core/syscall/src/linux.rs` (`sys_clock_gettime`).

## The vDSO page

A read-only page is mapped into every user process, at the base its startup block names (`azos_abi::vdso::user_base`). The kernel writes it; ring 3 reads it without a system call. Two seqlocks protect the time data:

* the page's `seq` covers the per-tick fields (`uptime_ticks`, `uptime_ms`), refreshed by the timer interrupt and by an idle hart as it wakes;
* the clock words have their own generation, so a time source writing rarely and from task context never makes the tick drop an update.

Fields written once at boot, outside the seqlock: `timebase_hz` (the rate of the clock, 0 if not published), `flags` (bit 0, `VDSO_FLAG_RDTIME_NATIVE`: ring 3 may read the counter without a trap; riscv64 leaves it clear where `rdtime` is emulated).

The counter scale (`CounterWords` at `VDSO_COUNTER_BASE_OFFSET`) turns the counter ring 3 reads into the clock's ticks, the same way on every ISA: `ticks = ticks_base + ((counter - counter_base) * mult) >> 32`. The multiplier is 2^32 where the counter is the clock and 0 where ring 3 must ask the kernel. The counter's own rate is `timebase_hz * 2^32 / mult` (`azos_libsys::vdso_counter_hz`). It is written under the generation of the clock words, and `azos_abi::time::counter_ticks` reads it with the counter inside one generation.

The clock words are two blocks: `ClockWords` at `VDSO_CLOCK_WORDS_OFFSET` (88, 32 bytes), a generation word and the offsets `real`, `tai`, `boot`; and `ClockRateWords` at `VDSO_CLOCK2_OFFSET` (136, 48 bytes), a generation word that covers both, then `mono_base`, `real_base`, `rate_ppb` and the step count `step_gen`. The kernel writes with `ClockRateWords::update` (writers exclude each other by claiming the odd generation; interrupts must be masked); readers use `ClockRateWords::read`, which only loads and retries while a write is open or completed in between. All are zero until a source sets them.

Source: `crates/core/mm/src/vdso.rs` (`VdsoData`, `vdso_update`), `crates/core/abi/src/vdso.rs` (offsets), `crates/core/abi/src/time.rs` (`ClockWords`).

## Reading a clock from ring 3

`azos_libsys::clock_now(id)` returns nanoseconds on any served clock with no system call: `vdso_now_ns()` (read the counter, convert with the page's frequency) plus the offset `vdso_clock_offsets()` read from the page. `vdso_now_ns` returns 0 if the page publishes no frequency; on every ISA but aarch64 it falls back to a system call when the page says the counter is not natively readable (`VDSO_FLAG_RDTIME_NATIVE` clear); on aarch64 `CNTVCT_EL0` is always readable from EL0. The value read is scaled with the page's counter scale. `MONO` reads no offset.

Kernel code uses the same arithmetic: `azos_mm::vdso::clock_offsets()` with `clock_now_with`.

Source: `crates/core/mm/src/vdso.rs` (`VdsoData`, `vdso_update`, `clock_offsets`), `crates/core/abi/src/vdso.rs`, `crates/core/libsys/src/lib.rs` (`vdso_now_ns`, `vdso_clock_offsets`, `clock_now`), `crates/core/abi/src/time.rs` (`ClockWords`).

## TAI, REAL and BOOT

**REAL.** When a source sets the wall clock to `unix_ns` at monotonic `mono_ns`, `real = unix_ns - mono_ns` (saturating at 0) and `mono_base = mono_ns`. REAL at monotonic `m` is `m + real + floor((m - mono_base) * rate_ppb / 1e9)`: the discipline steers the rate, so a slew never lowers it. A rate change rebases at the instant it is published (`real` becomes the value the old rate gave there), which keeps REAL continuous. Only an explicit step (`vdso_step_wall` with a non-zero delta) can lower REAL, and it bumps `step_gen`; a consumer that keeps a REAL deadline re-reads when `step_gen` changes. The writer limits `rate_ppb` to `CLOCK_RATE_PPB_MAX` and the reader applies the same limit, so a corrupt word cannot run REAL backwards. The reader reads the counter before the words and never earlier than `mono_base`.

**TAI.** `tai = real + leap * 1e9`, where `leap` is `tai_minus_utc(table, unix_secs)`: the offset of the last table entry whose first second is not after the current Unix second. The table is the topology's `[clock]` row, `leaps = ["unix:offset", ...]`, oldest first. Each entry's time is later than the one before and the offset moves by exactly one second per entry; an offset of 0 is refused. With no row, or a time before the first entry, `leap` is 0 and TAI equals UTC (as Linux's `CLOCK_TAI` does with no offset set). Every accepted sample re-derives TAI against the table, so a leap second that has passed since is picked up. The real-time clock in the kernel seeds the wall clock before the topology is installed, when no table is known: from that seed to the install TAI equals UTC, and only the kernel can read it, since no task exists. A decision record of that time does not call it TAI: it says that its clock is not known, and the journal's copy gets its TAI once the table is in. At the install `clock::topology_installed` re-derives TAI from the table: REAL does not move, and `step_gen` advances if the TAI-UTC offset changed. A clock nobody has set is left as it was.

**BOOT.** `vdso_add_suspended(ns)` adds to `boot`. System suspend calls it with the time the machine slept that the monotonic counter did not count, computed from a persistent clock on both sides (`suspend::slept_ns`). Without a persistent clock the sleep is unknown and `boot` is not changed. A time sync keeps `boot`.

Source: `crates/core/abi/src/time.rs` (`ClockOffsets::with_wall`, `rebased`, `stepped`, `tai_minus_utc`), `crates/core/mm/src/vdso.rs` (`vdso_step_wall`, `vdso_set_rate`, `vdso_add_suspended`), `crates/core/topology/src/types.rs` (`ClockSpec`, `LeapEntry`, `set_clock`), `crates/drivers/power/src/pm/suspend.rs` (`slept_ns`).

## Clock discipline

`azos_time::clockdisc::Discipline` is a phase-locked loop and a frequency-locked loop that steer the wall clock (`real`, and `tai` with it) toward a reference. It holds no hardware and no global state: the caller passes monotonic nanoseconds and applies what it returns. The kernel's instance, and the path to the vDSO page, is `azos_syscall::clock`.

The discipline publishes a rate, never an offset: `Discipline::rate_ppb()` (the standing frequency correction plus the phase slew) is how much faster the wall clock runs than the monotonic one. After every `sample`, and when `tick` returns true, the caller publishes it.

A measurement is `offset_ns` (reference minus our wall clock at the same instant; positive when we are behind) and `delay_ns` (the exchange's round trip), with a source label (`source::NTP` or `source::PTP`).

| Action | Rule |
|---|---|
| **Filter** | a sample whose delay exceeds `max_delay_ns`, or twice the smallest of the last `DELAYS` (8) delays plus `DELAY_SLACK_NS`, is `Filtered` (queued behind a busy link). A delay under `delay_floor_ns` (Kconfig `CLOCK_DELAY_FLOOR_NS`) is `Filtered` before the filter and not remembered: one forged round trip near zero cannot become the minimum that drops the honest samples |
| **First reference step** | an unset clock steps on the first valid sample. An RTC-seeded clock waits for `confirm` offsets that agree within `step_ns` |
| **Bound** | every step, the first included, is bounded: the steps of sources the topology does not trust add up to at most `step_budget_ns` in a fixed window of `step_window_ns`; over it the step is `Refused` (the limit is what the window still allows). A trusted source (`Discipline::trust`) is not counted. No step lands before `floor_ns`, trusted or not (the limit is how far down the floor lets the wall clock go). `Discipline::operator_step` is outside both |
| **Slew** | `abs(offset) <= step_ns`: the offset becomes the phase still to remove, slewed at a constant rate of phase over `PLL_GAIN * tc_ns`, at no more than `max_slew_ppb` and at least 1 ppb; the ramp ends at `ramp_end_ns()`, when the rate falls back to the frequency correction. The frequency loop accumulates rate error across samples until at least `MIN_FREQ_INTERVAL_NS` has elapsed, then updates `freq_ppb` |
| **Step** | `step_ns < abs(offset) <= panic_ns`: stepped only after `confirm` consecutive samples of one source that agree with each other; until then `Filtered`. The count is per source: samples of another source in between leave it alone |
| **Refuse** | `abs(offset) > panic_ns` once the clock has synchronized to a reference: `Refused`, nothing moves |

`Params::DEFAULT`: step threshold 128 ms, panic threshold 1000 s, 500 ppm limits on frequency and slew, a 16 s time constant, a 1 s delay ceiling, two samples to confirm, and the Kconfig bound: `CLOCK_FIRST_STEP_MAX_S` per `CLOCK_STEP_WINDOW_S` (the defaults: 1 day per 24 h; 0 per 24 h for a robot, industrial or automotive image, whose clock only a trusted source or the operator sets; 4294967295, no bound, in a development build; a hardened or confidential posture keeps the general value unless its configuration says less) and a floor at the start of `RTC_FLOOR_YEAR`. `Params::DEVELOPMENT` has no bound and no floor. The window is fixed, not sliding: two steps either side of its end add up to twice the budget. A slew is not a step: at 500 ppm it moves the clock under 44 s a day. The wall clock cannot go backwards while slewing: it runs at the monotonic rate plus at most 1000 ppm.

The kernel applies the discipline (`azos_syscall::clock`):

* `feed` advances the loop to now, reads the real offset the page publishes at now, takes the sample, and under the same lock publishes with `vdso_step_wall` (a step, or for a slewed sample a zero delta that publishes the new rate and re-derives TAI).
* `tick()` is called from the timer interrupt on every hart; it returns at once unless the published ramp end is nonzero and has arrived. The discipline publishes its end rounded up to counter ticks, advances its CPU's comparator if needed, and every timer rearm of that CPU is bounded by the deadline, tickless idle and stopped ticks included. The other CPUs are not woken for it: an isolated CPU's stopped tick stays stopped. A CPU that goes offline hands the end to the CPU that takes its timers and rings it. With no ramp, the bound is a single atomic load and no extra clock read or timer write. The interrupt never waits for the discipline lock; if it is held or the end was missed, the timer retries within a tick period. The interrupt publishes the following rate once per ramp with `vdso_set_rate`.
* A step made, and a step refused, is a decision record: `Rule::ClockStep` (verdict `Admit` or `Refuse`, subject `ClockId::REAL`, numbers: the clock in the low 32 bits and the `Cause` above them (0 a reference's step, 1 past the panic threshold, 2 the window, 3 the floor, 4 the operator, 5 a receiver alone), the delta, the threshold crossed). The records are written after the lock is dropped.
* A satellite receiver (`source::GNSS`) corrects the wall clock and never sets it. Its signal carries no proof of who sent it, so anyone in range can say what day it is, and certificates and updates are judged by that day. An unset clock stays unset whatever the receiver says; a set one follows it within the same window and floor as any untrusted source, and never further than `panic_ns` (1000 s) from where another source (the network, PTP, the real-time clock, the operator) last put it, however many steps, slews or rates took it there. A step it made is not written to the real-time clock, or the forged time would come back at the next boot as the chip's. Its delays do not enter the filter that judges the network's samples, and while another source is live (`REFERENCE_LIVE_NS`) a sentence's time, up to a second late, gives way to it. With its pulse per second wired to a GPIO line the time is the edge's, late by the interrupt's delay. Refusals carry the cause `Alone`. Where the window allows no untrusted step (a robot's default), a sentence's time moves nothing.
* Trust is declared by the signed topology per emitter, never per protocol. The one trusted label is `source::PTP_PINNED` (`clock.ptp.pinned`): PTP from a grandmaster the `[clock]` row lists under `trusted`; the kernel trusts the label only while the row lists one. NTP is never trusted until its time is authenticated. Plain PTP and NTP stay inside the budget.
* **No RTC, or a chip that lost its time.** The wall clock starts unset (or at the floor). With the default budget an unauthenticated source sets it by at most a day per window; a robot, industrial or automotive image allows none, so only a trusted master or the operator's `clock step UNIX_SECONDS` sets it, and until then the wall clock reads unset while the monotonic clock and every deadline run. The operator step is recorded (cause `Operator`) and written back to the chip, so the next boot starts from it.
* The floor only rises (`raise_floor`). At boot it rises to `min_issued`, the issue date of the newest update set switched to (BOOTMETA), so a replayed old release cannot take the clock back before it. A signer whose clock ran ahead leaves a floor the true time has not reached: the reference is refused until the operator steps. The floor is not raised from the RTC: a chip that runs fast must stay correctable backwards.

Source: `crates/core/time/src/clockdisc.rs`, `crates/core/syscall/src/clock.rs`.

## The `Clock` interface

`azos_devif::clock::Clock` (interface id `CLOCK_ID`, ASCII "CLCK") is how a time source outside the kernel offers measurements. The kernel hosts it on the `clock` endpoint; the badge of the capability names who holds it: `clock` (badge 0) reads, `clock.ntp`, `clock.ptp` and `clock.ptp.pinned` are the samplers of that source, `clock.rtc` writes the chip and `clock.step` is the operator's step; each right is its own capability. The wall clock is the only clock a source can move, so no op names a clock.

| Op | Right | Meaning |
|---|---|---|
| `sample(offset_ns, delay_ns, source)` | `WRITE` on `clock.ntp`, `clock.ptp` or `clock.ptp.pinned` | offer a measurement; `source` must equal the capability's badge (`DENIED` otherwise, and for the operator's `clock`; `BAD_ARGUMENT` outside `SOURCE_NTP`/`SOURCE_PTP`/`SOURCE_PTP_PINNED`). Answers `SLEWED` (0), `STEPPED` (1) or `FILTERED` (2); `REFUSED` when the offset is a step the clock will not make |
| `status()` | `READ` | `Status { state, source, freq_ppb, phase_ns, steps, rejected }`; `state` is `STATE_UNSET`, `STATE_SYNCED` or `STATE_SEEDED` (set from the RTC at boot, awaiting reference confirmation) |
| `rtc_read()` | `READ` | the real-time clock's time, UTC seconds since 1970-01-01. `NO_RESOURCE` without an RTC, `NOT_READY` when the chip says its time is lost, `FAULT` on a bus failure |
| `rtc_set(unix_secs)` | `WRITE` on `clock.rtc` | set the real-time clock (not the wall clock). An effect of kind `KIND_CLOCK`. `BAD_ARGUMENT` for a time the chip cannot hold, `NO_RESOURCE` without an RTC, `FAULT` on a bus failure, `REFUSED` when the effect gate refuses the record, `BUSY` inside `RTC_WRITEBACK_MIN_S` of the last write of the chip |
| `operator_step(unix_secs)` | `WRITE` on `clock.step` | move the wall clock to `unix_secs` whatever the window and the floor say. Answers `STEPPED`; `BAD_ARGUMENT` for a time the clock cannot hold. Recorded with cause 4 and written back to the chip. The shell's `clock step UNIX_SECONDS` (`TOOLBOX.ELF`, which holds `clock.step`) makes the call |

`WRITE` is required because `sample` and `operator_step` move time and `rtc_set` changes what the next boot believes; the badge separates the three, so a sampler cannot write the RTC or step as the operator, and the label of a sample is the capability's, never the caller's. The right and the badge are checked before the source and before the discipline decides.

**The operator's badge is provisional.** That `clock` with badge 0 may set the chip is not part of version 1.0: setting it is to need a capability of its own, `clock.rtc`, and badge 0 is then to read only, with `rtc_set` `DENIED`. A row that grants `clock` to set the chip changes its name then. The badges of the samplers stay.

Source: `crates/core/devif/src/clock.rs`, `crates/core/syscall/src/clock.rs` (`Server`).

## Real-time clock

The board's battery-backed clock (`azos_rtc`, Kconfig `DRV_RTC`) is the wall clock's starting point and the place a reference leaves its answer.

| Chip | Machine | Time as | Found by |
|---|---|---|---|
| goldfish RTC | QEMU `virt`, riscv64 | 64-bit nanoseconds | hardware bus, `dt:google,goldfish-rtc` |
| PL031 | QEMU `virt`, aarch64 | 32-bit seconds | hardware bus, `dt:arm,pl031` (PrimeCell IDs checked) |
| MC146818 | every PC, x86_64 | BCD or binary calendar, 12 or 24 hour | ports 0x70/0x71 (floating ports, status D reading 0xff, are "no device") |
| PCF8563 | boards (Kconfig `DRV_RTC_PCF8563`) | BCD calendar over I2C at 0x51 | bus `RTC_PCF8563_I2C_BUS`, after the I2C controllers are up |

Every chip reads and sets UTC seconds since the epoch through one trait (`Rtc::read`, `Rtc::set`). A chip that keeps a calendar goes through `azos_rtc::civil`; it holds 2000..=2099 and a set outside that is `Range`. The CMOS read is a snapshot between two updates (it waits for `UIP` to clear, bounded by `RTC_UIP_POLLS`, and believes two readings that agree); the goldfish read takes the low word first because that read latches the high word. A chip that says its time is not to be trusted (PCF8563 `VL`, CMOS `VRT`, registers that are not a date) answers `Lost`. The memory-mapped chips are not bound to a driver on the hardware bus: the kernel reads and loads the time and touches nothing else, so a task holding the device capability can still map the window.

**Seeding.** `kernel/src/boot/rtc.rs` reads the chip once, before the network. A time before `RTC_FLOOR_YEAR` (a battery reset to 2000, a chip nobody set) or one the chip calls lost is reported and not used. Any other time becomes the wall clock (`azos_syscall::clock::seed_wall`), with the step recorded as `Rule::ClockStep` (`Admit`, threshold 0). `Clock::status` reports `STATE_SEEDED` until two agreeing reference samples confirm the first step. This step can exceed the panic threshold because the RTC may be years off. A clock a reference already set is not seeded.

**Write-back.** When the wall clock steps (`Verdict::Stepped`, from either source or the operator), `persist_wall` sets the RTC to the wall clock's seconds, so the next boot starts from a time a reference gave. The chip is written at most once per `RTC_WRITEBACK_MIN_S`: a step inside that gap, or an `rtc_set`, finds the slot taken. A failed write-back is a boot-log line, not an error. The set is an effect of kind `KIND_CLOCK` (subject `0xff00`, `a0` the clock id, `a1` the seconds saturated to 32 bits): with `EFFECT_WRITE_AHEAD` its record is committed before the chip is written; `rtc_set` from a task is the same effect, charged to that task.

**Wake alarm.** `azos_rtc::Alarm` is a one-shot alarm on the chip that holds the time: `set_alarm(unix_secs)` arms it for a second strictly after the chip's present time, `alarm_irq` says it fired (once per alarm, and it acknowledges the chip), `clear_alarm` disarms. The goldfish RTC and the PL031 fire on equality of the counter with the alarm value, and the PL031 is read again after arming so an alarm the counter already passed is refused instead of firing 2^32 seconds later. The goldfish has no readable pending bit, so the alarm has fired when its running status is back to zero. The MC146818 alarm registers carry seconds, minutes and hours only: without the FADT date-alarm registers an alarm a day or more ahead is `Range`, with the day register up to 28 days, with the month register too up to a year, and a read of status C clears the periodic and update flags with the alarm flag. The PCF8563 has no alarm here. The ARM QEMU gate arms the PL031, enters suspend to idle and checks that the alarm interrupt resumes the machine after the awake clock stopped. Its canary leaves the alarm interrupt masked. Scheduled wake for applications still needs a platform interface.

**UEFI runtime clock.** `azos_rtc::efi::Efi` is a clock over the firmware's `GetTime`, `SetTime`, `GetWakeupTime` and `SetWakeupTime`, for ACPI machines whose RTC no device tree describes. Entering firmware is the host's business (`Firmware`): isolated and bounded in time. A call that timed out, or three device errors in a row, stops every later call (`Efi::stopped`), and a call the `RuntimeServicesSupported` mask does not list is never made. An `EFI_TIME` is read as local time with local = UTC - `TimeZone` minutes (a time with no zone is taken as UTC, which is how the driver writes); a time with a zone and the daylight flag set is `Lost`. No kernel host for it exists yet: the call path into firmware after boot services end is not in the tree.

Source: `crates/drivers/rtc/src/`, `kernel/src/boot/rtc.rs`, `crates/core/syscall/src/clock.rs` (`seed_wall`, `persist_wall`, `RtcHost`).

## SNTP

`azos_net::ntp` is the kernel's SNTP client: a unicast UDP request to the time server (port 123), single request and reply, retries with backoff (`ntp_sync_with_yield`, which yields the CPU instead of spinning while it waits). The kernel installs `azos_syscall::clock::ntp_exchange` as the exchange sink at boot (`ntp::set_exchange_sink`), so each successful exchange reaches the discipline with source `NTP`.

The exchanges are started by the `net-clients` task (`kernel/src/tasks/net_clients.rs`, Kconfig `NTP_CLIENT`; the same task keeps a DHCP lease). The server is the one a DHCP lease names in option 42 (`ntp::set_leased_server`) while the lease names one, else the address of Kconfig `NTP_SERVER`: a dotted quad as it is, a name through the stack's resolver before every exchange (the resolver's cache keeps an answer five minutes). With neither, nothing is sent. After a success the next exchange is `NTP_INTERVAL_S` seconds away; after a failure 16 s, doubling up to that period. `TOOLBOX.ELF`'s `ntp` shows the client's server and last exchange (`Net::ntp_status`) and the discipline's state (`Clock::status`).

An `Exchange` holds the four timestamps: the client's transmit and receive on the monotonic clock (T1, T4), the server's receive and transmit as Unix nanoseconds (T2, T3). `Exchange::measure(real_offset_ns)` gives `offset = ((T2 - T1) + (T3 - T4)) / 2` and `delay = (T4 - T1) - (T3 - T2)`, never negative.

A reply is accepted only if all of these hold:

* a request is outstanding, and the reply comes from the configured server's address and port 123;
* the header qualifies (`header_acceptable`): server mode, version 1 to 4, not "unsynchronised" (leap indicator 3), stratum 1 to 15 (stratum 0 is a kiss-o'-death);
* it echoes the 64-bit nonce the client put in its transmit timestamp, drawn from the kernel generator for each attempt;
* its transmit timestamp is non-zero and, in NTP era 0, not before 2020-01-01; the era bit is honoured, so a time past 2036 is accepted.

Source: `crates/net/stack/src/ntp.rs`, `kernel/src/boot/net.rs` (`install_net_config`).

## NTP daemon

`NTPD.ELF` (`userspace/services/ntpd`, Kconfig `NTPD`, which needs `NTP_CLIENT` off) is the ring-3 NTP client. Its topology row is its whole authority: `WRITE` on `clock.ntp` and one UDP port grant (`dgram`). The kernel parses no NTP for it.

* **Servers.** Kconfig `NTPD_SERVERS`: up to eight dotted-quad IPv4 addresses (the daemon has no resolver; empty means it does not run). `NTPD_INTERVAL_S` is the period between rounds, retried after 16 s and doubling up to it when a round gave no measurement.
* **Request.** One UDP socket on a port drawn at random from the ephemeral range (RFC 9109) and a random transmit timestamp per request, which the reply must echo as its origin timestamp (RFC 5905 section 8). A reply counts only from the address it was asked of, on port 123, while a request to that server is in flight; a replayed reply finds none. The generator is the process's own (`azos_libsys::rand`).
* **Checks.** Server mode, version 3 or 4, no leap alarm, stratum 1 to 15, non-zero stamps, a server time not before 2020 (the NTP era is read nearest to the wall clock), and a hold time that is not negative. The origin is checked first, so a kiss-o'-death that does not echo it is a forged packet and changes nothing.
* **Kiss-o'-death.** With the right origin, `DENY` and `RSTR` stop the daemon asking that server; `RATE` skips rounds for that server only, doubling up to 16. No kiss moves another server.
* **Selection.** Each answer is an interval, its offset plus or minus its root distance (half the round trip, half the server's root delay, its root dispersion); a server further than `MAXDIST` (1 s) is not fit. The intersection algorithm of RFC 5905 section 11.2.1 keeps the servers whose offset lies in the interval most of them share, so a server that lies is outvoted. The measurement offered is that of the survivor with the smallest root distance. At least `NTPD_MIN_SOURCES` configured servers must survive (2 from the Hardened level up, else 1), and the configured servers must be a strict majority of the survivors: a server a lease names (DHCP option 42) is measured like the others but never carries the vote.
* **Feeding the kernel.** The measurement is offered with `Clock::sample` and source `SOURCE_NTP`. The kernel's loops filter, slew or step, and its step budget bounds what a compromised daemon can move. NTP stays untrusted: no label lifts the budget.

Source: `userspace/services/ntpd/src/main.rs`, `wire.rs`, `select.rs`, `servers.rs`, `pace.rs`.

## PTP

`PTPD.ELF` (`userspace/services/ptpd`) is a ring-3 PTP slave. Its topology row is its whole authority: `WRITE` on the `clock.ptp` and `clock.ptp.pinned` endpoints, the kernel's view of the `[clock]` row (`MemObj inspect.clock`) and the sockets its transport needs.

* **Transport.** IEEE 1588 over Ethernet (EtherType 0x88F7) on the NIC queue the row grants (Kconfig `PTPD_NIC_QUEUE`), with timestamps taken at the driver. Without a queue, or when the kernel refuses it, IEEE 1588 over UDP, the multicast group 224.0.1.129, port 319 (event) and 320 (general), with software timestamps. The 802.1AS profile is not part of the daemon: it has no peer-delay messages.
* **Domain.** `ptp_domain` of the node's `[clock]` row, published by the kernel as `clock/ptp_domain` (with `clock/masters` and `clock/trusted` when the row lists them) in the `inspect.clock` view region (Kconfig `PTPD`; the built-in topology declares `PTPD_DOMAIN`, default 0). A node whose row declares none takes no part: the daemon says so and ends.
* **Masters.** The `[clock]` row may list `masters` (grandmaster `clockIdentity`, 16 hex digits each, at most 8): an Announce from another grandmaster selects nothing and is said once. Without the key any grandmaster may follow; a list the daemon cannot read follows none. `trusted` names the grandmasters whose samples go out under `clock.ptp.pinned`, so their steps take no budget; each must also be in `masters` when that is declared. The identity is not authenticated on the wire: the list keeps a stray or misconfigured master out, and a node on the segment that copies a listed identity is what the step budget bounds. Authenticated time is l2-time-07.
* **Trust.** Master selection uses PTP messages in the configured domain that carry no authentication. A deployment that enables PTP trusts the network segment carrying those messages, up to the step budget; only a pinned grandmaster is outside it.
* **Protocol.** The best master clock algorithm for a slave-only ordinary clock (`bmc.rs`), then end-to-end delay measurement from Sync, Follow_Up, Delay_Req and Delay_Resp (`port.rs`, wire format in `wire.rs`). The master's PTP-scale (TAI) timestamps are moved by the `currentUtcOffset` its Announce states before they meet the wall clock; a master that does not state a valid offset gives no sample. A message shorter than its type or its stated `messageLength`, or whose timestamp has a nanoseconds field of a second or more, is dropped. The receive path is fuzzed (`tests/fuzz/ptpd-fuzz`, `ptp_frame`).
* **Change of master.** The master followed is kept while it is heard: a better one replaces it after it has been the better one for `PTPD_MASTER_HOLD_WINDOWS` qualification windows without a break (0: as soon as it qualifies). A master that falls silent is replaced at once.
* **Timestamps.** Over UDP, software timestamps, taken after a datagram is taken off the socket. On a NIC queue, the queue's: the NIC's own where it stamps PTP frames, else the kernel's at the driver ([network.md](network.md#nic-queues-in-ring-3)). Both are monotonic, so the daemon treats them alike.
* **Feeding the kernel.** A valid exchange yields an `(offset_ns, delay_ns)` pair, offered with `Clock::sample` and source `SOURCE_PTP`. The kernel's loops filter, slew or step.

Source: `userspace/services/ptpd/src/main.rs`, `userspace/services/ptpd/src/port.rs`, `userspace/services/ptpd/src/bmc.rs`, `userspace/services/ptpd/src/wire.rs`, `userspace/services/ptpd/src/link.rs`, `kernel/src/boot/inspect_views.rs` (`build_view`, `ViewKind::Clock`).

## Sleeping and deadlines

* **`SYS_SLEEP_UNTIL`** blocks the caller on the counter. `a0` is an absolute deadline in nanoseconds on the monotonic clock (converted with `ns_to_ticks_ceil`), or, with `SLEEP_RELATIVE` in `a1`, a duration from now. It returns 0 after blocking, 1 if the deadline had already passed at entry, and `Invalid` for an unknown flag. The caller waits on `WaitReason::Timer`; the timer interrupt wakes expired sleepers and programs the next interrupt for the nearest deadline.
* **Port timers.** A timer source of an event port (`PORT_SRC_TIMER`, [ipc.md](ipc.md)) fires at an absolute deadline on `MONO`, `REAL` or `BOOT`, once or every interval. The kernel re-arms a periodic timer at `first + k * interval` and counts the periods an event stands for, so a loop that waits once per period pays one syscall per period. An interval below Kconfig `PORT_TIMER_MIN_INTERVAL_US` is refused. A `REAL` deadline is converted to the monotonic clock when it is bound and again after every step of the wall clock (`port_clock_stepped`, called once the discipline has published the step, with no clock lock held); a timer bound with `PORT_TIMER_F_CANCEL_ON_STEP` ends at the step with one `PORT_EVENT_TIMER_CANCELLED` event instead, so a program that kept an absolute wall-clock deadline learns that the clock moved. A BOOT deadline is converted again when a system suspend adds its sleep to the boot offset (the resume calls `port_clock_stepped` for `BOOT`), so a deadline the sleep passed is due at once; a sleep cancels no timer. A slew changes no deadline. The example is the port-wait test of `userspace/tests/ipctest/src/main.rs`: it binds a 2 ms periodic timer, waits once per event and checks that the codes add up to six periods no sooner than six periods after the bind (the portwait rows).
* **Message deadlines.** A call carries `MsgDesc::deadline` and `MsgDesc::clock_id`. The kernel serves one clock there: any `clock_id` other than `ClockId::MONO`, or a label bit outside `LABEL_KNOWN`, is refused with `Invalid`. A non-zero deadline at or before now is refused with `Deadline` and a `Rule::DeadlineExpired` decision record, before the call is queued.
* **Tick rate.** `timebase::sched_hz_get` is the scheduler tick rate (Kconfig `SCHED_HZ`, lowered by `sched_hz` in CONFIG.INI or set through the power capability); every ISA reads it at each re-arm (`tick_period`), so a new rate holds from the next tick; the comparator is programmed at the earlier of the next tick and the nearest timer deadline, so a sleeper wakes on time between ticks (see [scheduler.md](scheduler.md)).
* **Timer slack.** A sleep of a fair task may fire up to the slack of its QoS tier after the deadline, never before, and shares a wake-up that is already armed inside that window (`QOS_TIMER_TOLERANCE`). A task that set no hint has `QOS_SLACK_DEFAULT_US`: 50 us on the desktop and server presets, 0 elsewhere. Stop, deadline and real-time tasks always sleep to the exact deadline. The vsbench lane `idle-wakeups` counts timer interrupts of an idle system per second against Linux (see [vsbench.md](vsbench.md), [scheduler.md](scheduler.md)).

Source: `crates/core/syscall/src/sleep.rs`, `crates/core/abi/src/syscall_nr.rs` (`SYS_SLEEP_UNTIL`, `SLEEP_RELATIVE`), `crates/core/syscall/src/ipc_deadline.rs`, `crates/core/abi/src/ipc_msg.rs` (`MsgDesc`), `crates/core/time/src/lib.rs`, `crates/core/ipc/src/port.rs` (`port_arm_timer_attr`, `port_clock_stepped`), `crates/core/libsys/src/port.rs` (`Source::TimerOn`).

## Watchdog

A hardware watchdog is a `Found` backend of `azos_wdt`: the hardware bus binds
at most one, `wdt_init` arms it for the configured timeout, and hart 0's timer
interrupt kicks it (`wdt_kick`). While nothing is armed the idle tick takes no
keepalive; once armed, hart 0's idle keepalive is a quarter of the timeout.

| Backend | Found by | Granularity |
|---|---|---|
| SBSA Generic Watchdog | device tree `arm,sbsa-gwdt` | counter ticks, reset at the second expiry |
| AMD FCH (SP5100 TCO) | PCI `1022:790b`, `1d94:790b` | 1 s |
| Intel 6300ESB | PCI `8086:25ab` | about 1 ms, two stages |
| Intel ICH9 iTCO | PCI `8086:2918` (the LPC bridge) | 0.6 s ticks, 2.4 s at least |
| Raspberry Pi PM block | device tree `brcm,bcm2835-pm` | 16 s at most |
| StarFive WDT-L | device tree `starfive,jh7110-wdt` | counter ticks |

The 6300ESB is the one QEMU models, on the x86_64 q35, arm `virt` and riscv
`virt` machines, so a stalled kick resets the machine in the gate on all three
ISAs. The driver takes the function's ECAM page and BAR 0: it writes the reset
action and no stage-1 interrupt at attach, writes the enable bit at arm, and
restarts the count with the device's two-write unlock before every register
write. A function the firmware locked is refused. A host with only the legacy
PCI ports leaves it unused.

The iTCO is the TCO block of the ICH9 LPC bridge, which the q35 always has, so
it needs no `-device`: an x86_64 image built with `WDT_ITCO` has a hardware
watchdog under QEMU. Its I/O ports and the root-complex GCS register come from
the bridge's configuration space (the ACPI base and the root-complex base the
firmware programmed), not from fixed addresses; a bridge whose bases are not
programmed, whose ports read as an absent bus, whose timer will not halt, or
whose `NO_REBOOT` bit will not clear is left unused. Attach clears `NO_REBOOT`,
halts the timer and clears the expiry status, and reports the last reset as the
watchdog's when `SECOND_TO_STS` was set. Arm loads a count of 4 to 1023 ticks of
0.6 s and starts it; a kick is one 16-bit write of the reload register. The part
may reset at its first expiry or its second (QEMU: the second), so the armed
timeout is one count, and the keepalive derived from it holds either way. The
tick length and the registers are those of QEMU's ICH9 model and Linux
`iTCO_wdt`. Only the bridge QEMU models is bound; another ICH or PCH id is added
when a board confirms it.

### Timeout floor

The timeout is never lower than 100 ms, and never lower than four scheduler
ticks: the idle keepalive is a quarter of the timeout, and a busy hart 0
kicks once per tick, so a smaller timeout resets a machine under ordinary load.
Three places enforce it:

- `config set watchdog_ms N` with `N` outside 100 to 60000 is refused (`Invalid`). A
  CONFIG.INI value outside it is not taken: the 500 ms default stays, and the boot starts
  latched and names the key ([configuration](config.md)).
- `azos_actuation::watchdog::armed_timeout_ms` raises the configured value to
  four ticks (`timer_arm::watchdog_floor_ms`) before every arm, at boot and after
  a runtime `config set`.
- The default is held at or above the floor by a const assertion in `azos_config`.

What is armed is one decision (`azos_time::watchdog::Armed`): a hardware block with the timeout it
armed after its own clamp, a simulated one (`wdt-sim`, a keepalive with nothing behind it), or none,
also when a block was found and armed 0 ms. The boot says it once, as a warning when nothing resets a hung
machine (`[WDT] No hardware WDT armed ...`), and the `energypolicy` endpoint returns it in
`POLICY_STATE_WATCHDOG` (`power state` prints `watchdog <kind> <ms>`).

An orderly power-off or reboot brings every actuator to rest first (`azos_actuation::power_down::begin`), then the
filesystems, the disks and the TPM go down under the watchdog. The last step before the firmware is asked closes it
(`azos_wdt::wdt_going_down`): the timer interrupt of hart 0 kicks it no more, whichever CPU asked, so a reset that hangs
is ended by it. For a power-off the count is also stopped, so a machine that was asked to stay off is not started again;
if the firmware returns, each ISA tells the kernel before it parks (`azos_arch_api::power_refused`) and the count starts
again with nothing to kick it: the machine that could not be switched off is reset, with its actuators held.

A drone armed for flight refuses both: the kernel stopping under it would drop it. The `power` interface answers
`REFUSED`, the recovery console says so, and the thermal critical trip asks the vehicle to land
(`power_down::bring_down`) and asks again each second until it is down and disarmed.

Source: `crates/drivers/wdt/src/lib.rs`, `crates/drivers/wdt/src/wdt_i6300esb.rs`, `crates/drivers/wdt/src/wdt_itco.rs`, `crates/core/time/src/timer_arm.rs` (`watchdog_floor_ms`), `crates/core/config/src/lib.rs` (`WATCHDOG_MS_FLOOR`), `crates/core/actuation/src/watchdog.rs`.
