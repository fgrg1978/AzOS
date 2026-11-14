# The device-host contract (`azos_devhost`, `azos_devhost_api`)

A device interface (`crates/core/devif`) is served by one of two hosts: the
kernel, which runs the op on the caller's own stack and never blocks, or a
ring-3 driver, which serves the same interface from its endpoint. Which one a
driver runs under is its topology row's placement
(`crates/core/topology/src/placement.rs`), and a `stateless` row can move
between them while the system runs. This page is the contract the kernel side
of that hosting keeps, the crates that hold it, and what the boundary costs.

## The crates and their place

`crates/core/devhost` (`azos_devhost`) sits below the dispatcher
(`crates/core/syscall`) and above IPC, the capability store and the driver
crates. The dispatcher depends on it; it never depends on the dispatcher, and
it names no item of it.

`crates/core/devhost-api` (`azos_devhost_api`) is the contract both hosts of
a driver compile: the `DeviceHost` trait and the hosts written once over it.
It names no kernel type (`#![forbid(unsafe_code)]`, no IPC, scheduler or kernel
lock), so a ring-3 driver links it as the kernel does.

| Module | What it holds |
|---|---|
| `devhost-api/host.rs` | `DeviceHost`, `HostError`, and the two things each host gives it: `Who` (what a host is told of its caller) and `HostLock` (the exclusion it keeps) |
| `devhost-api/buzzer.rs` | `BuzzerHost<P, L>`, the buzzer's host over any PWM channel `P` and any lock `L`, and `Played` (the chip logic and its clock) |
| `caller.rs` | `Caller`: what a hosted op knows of its caller (task, badge, rights, endpoint handle), the rights checks every op makes first (`allows`, `gate`, the pair rule's `also_holds`), the buffer a call shares (`with_buffer`, `pin_buffer`), and `ring_addressable`. It is the kernel's `Who` |
| `row.rs` | `Hosted` and `hosted!`: the row an interface takes in the kernel's endpoint table. A host writes its row beside its server |
| `denial.rs` | The two sinks a hosted op's capability refusal is recorded through (typed, and the untyped flight record of a block scope refusal), and `durable_bucket`, the key a caller-paced record is bounded by |
| `buzzer_host.rs` | The buzzer's kernel placement: `BuzzerHost` over the kernel's PWM channel and spin lock |
| `authority_host.rs`, `block_host.rs`, `net_host.rs`, `volume_host.rs` | The servers of `Authority`, `Block`, `Net` and `Volume`; `block_host.rs` also holds the io_ring's block scope and bounce buffer |
| `devices.rs` | `Gpio`, `I2c`, `Pwm`, `Spi`, `Can` and `Uart`, the client queues (`QueueEnd`, `ring_region`), the device pump, and the lines no device capability reaches: a motor's pins and channels, the safety core's lines |
| `adc_host.rs`, `sound_host.rs`, `frame_host.rs`, `display.rs` | `Adc`, `Sound`, `Frame` (and the frame pool) and `Display` (its state, scanout and the capability and pin helpers `Sound` shares) |
| `effect.rs` | The envelope rule of the privacy effects (`mic`, `cam`) |
| `sensor_host.rs` | `Sensor` and its vDSO bind |
| `motor_host.rs`, `motor_commander.rs` | `Motor`: one wheel and the drivetrain's PID loop through the effect gate, and the e-stop handler it runs; the table of which ring-3 task commands each wheel |
| `no_robot.rs` | Without the Robot domain, what the hosts see in place of the robot crates |

The endpoint table itself (`crates/core/syscall/src/khost.rs`: `HOSTED`, the
compile-time key-to-row index, `admit`, `serve`, `serve_regs`) stays with the
dispatcher: it also lists the interfaces that are not devices (entropy, keys,
power, the record families, the clock, memory control, the hypervisor), whose
servers are the dispatcher's. Every device host contributes its `ROW`
constants to that table; the table still fails the build on a key hosted
twice. The dispatcher re-exports each moved module under its old name
(`azos_syscall::devices`, `azos_syscall::motor_host`, ...), and asserts at
compile time that both crates were built with the same `use-robot`,
`board-io` and `virtio-snd`.

What the hosts reach below them, all direct calls but the hooks: the
shared-word wake and its doorbells (`azos_ipc::port::notify_wake_kernel`,
`wake_word`, `ring_word`), the row a task was seeded from
(`azos_sched::seed_row::row_of`), and the hooks the boot installs before the
seal: the denial sinks, the effect gate and provider check
(`azos_actuation::gate::install`), and the e-stop handler. The e-stop hook
unset, `estop` answers `FAULT`: a stop nothing carried out is never reported
done.

## `DeviceHost`

```rust
pub trait DeviceHost: Sync {
    const KEY: u16;          // host key of the interface; 0 for a task-hosted one
    const STATELESS: bool;   // restartable on the other host from row + device alone
    const DRIVER: &'static str;   // the driver's DRV_<NAME> name
    const SAFETY_READ: bool = azos_topology::placement::safety_read(Self::DRIVER);
    fn bind(&self, dev: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError>;
    fn quiesce(&self) -> Result<(), HostError>;
    fn reset(&self) -> Result<(), HostError>;
    fn unbind(&self);
    fn serve<W: Who>(&self, who: &W, req: &MsgDesc, rep: &mut MsgDesc);
}
pub trait Who { fn badge(&self) -> u32; }
pub trait HostLock<T>: Sync { fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R; }
pub enum HostError { NotBound, Busy, Device, Timeout }
```

Rules an implementation keeps:

- **Order.** `bind`, any number of `serve`, then `quiesce`, `reset`, `unbind`.
  After `quiesce` nothing an earlier op started (a timed step) reaches the
  device; after `reset` the device is at its power-on state, with no DMA bound
  and no interrupt line held; nothing survives `unbind`.
- **`&self`.** A kernel host is reached through one function pointer from any
  CPU at once, so it keeps its own exclusion (the lock it already takes around
  its register writes, a `HostLock`) and is `Sync`.
- **Stateless moves only.** A row that says `stateless` may be served by a
  host that is; `bind` refuses (`NotBound`) a row that claims it for a host
  that is not. A moving row carries nothing across: the old host quiesces,
  resets and unbinds, the new one binds.
- **One source.** The chip logic is one crate (`crates/drivers/buzzer`), and
  the same `DeviceHost` implementation is what either placement drives.
- **No `dyn`.** Hosts are called through generics or the table's one `fn`
  pointer per interface. The split between the hosts is static too: `serve`
  is generic over `Who` (the kernel passes its `Caller`, a ring-3 host the
  badge its message carried) and a host's lock is a type parameter.
- **No ring-3 host for a driver a safety decision reads.** Every ring-3
  host's entry carries
  `const { assert!(!azos_topology::placement::safety_read(H::DRIVER), ..) }`,
  which reads the list itself (the `# safety-read:` lines of
  `config/subsys/Kconfig.drivers`), so a ring-3 host of the watchdog, an
  interrupt controller or any other listed driver fails the build where it is
  instantiated. The check fires when the entry is compiled for that host, not
  when the trait is implemented: `make check` of a tree with no such entry
  instantiates nothing.

The buzzer's host binds silent (the previous host may have left the channel
on), forgets its sound on `quiesce`, silences the channel on `reset`, and
leaves the channel to the next host on `unbind`. The kernel's host task binds
it when it starts serving; a move out of the kernel quiesces and unbinds it.
The ring-3 host (`userspace/drivers/buzz_drv`) runs the same `BuzzerHost` over
its channel (the PC speaker or the `Pwm` interface) and its program's lock,
from a generic endpoint loop that carries the safety-read assertion; it links
`azos_devhost_api` and `azos_topology` (built with `dev-key`: the trust
anchor it embeds is never read, and the ELF carries no key bytes), and no
`azos_devhost`, `azos_ipc`, `azos_sched` or `azos_sync`.

`tests/host/devhost-tests` is the contract test: the buzzer's host under a
kernel-shaped harness (shared behind a function pointer, served on the
caller's thread, several callers at once) and a ring-3-shaped one (an
endpoint loop on its own thread, which serves by badge). Both must give the
same replies and the same writes to the channel, and the lifecycle must hold
under both. Canaries: `quiesce-keeps-sound-canary`, `bind-keeps-channel-canary`,
`reset-refusal-hidden-canary`. Its doctests hold the safety-read mark: a
ring-3 host named `BUZZER` builds and serves, the same host named `WDT` fails
with `E0080`; a test asserts the buzzer is not safety-read.

## Cost

### The crate's first hosts

Measured on the riscv64 size kernel (`make size-check`), instruction by
instruction, against the tree before the crate existed (symbols, addresses and
crate paths folded):

| Path | Cost of the boundary |
|---|---|
| A hosted call: `admit`, its table walk, `serve`, `serve_regs` | none: the same instructions |
| A row's dispatch (`Pwm`, every other row the dispatcher keeps, and the four moved rows) | none: the same instructions. A row's dispatch is a named function compiled in the crate that writes the row, beside its server; a closure in the table constant would be compiled by the table's crate, away from the server, and made the server copy its `Caller` |
| `Caller`'s checks, from a server in either crate | none: every function is `#[inline]`, so each crate compiles them with its servers as one crate did |
| A refusal a server records through `Caller` | a call into `denial`, one load of the installed sink and an indirect call, where the dispatcher's recorder was a direct call. The admitted path never loads it. The recorders stay behind a hook because the per-task bound and the flight recorder's hook they use live in the dispatcher, above this crate. The boot installs both before the hooks are sealed, ahead of any ring-3 task (ktest `devhost_denial_sinks_installed_before_the_seal`); with none installed a refusal still refuses and leaves no record (`an_uninstalled_sink_still_refuses`) |
| The io_ring's queued block path (`block_start`, `block_poll`, `block_service`, a pending entry's drop) | none: the same instructions. `scope` and `BilledBounce::new` stay out of line, as they were; the buffer's `Drop` and `Deref` are `#[inline]` |
| The moved servers' own bodies (`Authority`, `Net`, `Volume`, `Block`, `block_io`, `scope`) | the refusal path above, and the driver calls they make now cross a crate: `block_io`, the inline fallback of a block entry that cannot be queued, is 29 instructions longer around a device wait |
| The `Motor` row and its server (the pair rule's `also_carries`) | the same work, inlined differently: the row's dispatch takes in three PID ops (23 more instructions, one call to `pair` in place of one to each op) and `Motor::command` takes in `also_carries` (18 more instructions, one call fewer); no copy of the `Caller` |
| The buzzer's kernel host (`KernelBuzzer`) | not the same: the chip logic's step start and the PWM driver's `pwm_set_duty_pct` and `pwm_enable`, inlined into a call before, are now three calls across crates (`beep` 172 to 154 instructions of its own, plus the callees). A sound start is not a hot path; `#[inline]` on the PWM channel ops would restore it but changes every other caller of them, the `Pwm` row's included |
| Image size | `.text` +1,772 bytes for the whole of the above (3,018,728 to 3,020,500) |

`DeviceHost` itself adds nothing to a call: the table keeps its one `fn`
pointer per interface, which is what a hosted call already paid.

### The device cluster, the sensor and the motor hosts

The same method, over every function of the riscv64 size kernel (the robot
cell: `use-robot`, `board-io`, `virtio-snd`), against the tree before these
moves: 6,050 bodies are the same instructions, 46 differ, 9 of them only in
register names. The comparison folds addresses, immediates and call targets:
"the same instructions" says nothing of which function a call reaches, and on a
refusal it reaches the recorder through `denial` by design.

| Path | Cost of the boundary |
|---|---|
| A hosted call: `admit`, its table walk, `serve`, `serve_admitted`, `serve_regs` | none: the same instructions |
| Every moved row's dispatch (`Gpio`, `I2c`, `Pwm`, `Spi`, `Can`, `Uart`, `Adc`, `Display`, `Frame`, `Sound`, `Sensor`, `Motor`) | none: the same instructions, now compiled beside its server |
| The servers of `Gpio`, `I2c`, `Pwm`, `Spi`, `Can`, `Sensor`, `Display` and every `Motor` op, the effect gate (`effect_authority`), the motor guards, a client queue's push and pop (`QueueEnd`) | none: the same instructions. Three attributes keep them so: `denial::note` and `recorded` out of line (inlined, the hook's load and call grew each server around its refusal branch), `notify_wake_kernel` and the wake under it `#[inline]` (the queue's push and pop are in another crate than the wake now), and the guards crate-private, so the PWM domain constant still folds into `pwm_control_reaches_a_motor` |
| The buzzer's kernel host (`KernelBuzzer`, `host_step`) | none but register names: the spin lock is behind `HostLock` |
| A refusal | `denial::note` is a jump to `recorded`, where it was the hook's load inlined: one jump more. The four hosts F10 moved (`Authority`, `Net`, `Volume`, `Block::sectors`) call the recorder out of line again: 2 to 7 instructions shorter each |
| `Uart` attach, detach, status and its line lookup; the device pump, `release_all`, `plug_line`, `unplug_line`, `end_attachment`, `kick_pump`; `Adc::start_batch`, `Sound::open`, `Caller::shm_region` | the same work compiled differently: block order and register allocation, and the pump flags' sub-word atomics one instruction shorter (the shift of the flag in its word is a constant now, likely its placement in this crate). Each within 6 instructions of before |
| `Frame::next` (582 to 560), the frame record (88 to 93) | likely the effect rule's seed row, which `azos_sched::seed_row` gives `#[inline]` (the cherry-picked F12 commits) where `natfork::row_of` was a call: `natfork::row_of`'s body is gone from the image; not traced call by call |
| The dispatcher's own functions | `sys_futex_wake` 4 instructions longer and `nicq_op` 15 (the shared-word wake inlined from `azos_ipc`, its branches laid out differently); `check_proxy` 15 longer on its refusal record (`durable_bucket` inlined); `image_cache`, `keys`, `entropy::draw`, `linux::dispatch` and `exec_image` differ by register allocation and at most 3 instructions; `azos_actuation::envelope::level` (55 to 79) takes in the inline seed row (F12's) |
| Image size | `.text` +1,672 bytes for all of the above (3,021,130 to 3,022,802); `.rodata` the same |

## What is still outside

- `dma_bind.rs`, `mmio_cap.rs`, `ioport_cap.rs` and `irq_bind.rs` in
  `crates/core/ipc`, which the capability seed and the task release path call,
  and the `irq_bind` of `invoke`: they wait on the IRQ chip contract (F13) and
  the IPC split (F9).
- The generated `<Name>Direct` path for `Clock`, `Entropy` and `Config`, so
  that a tight ring-3 loop skips the pointer: after F9 and F13 too.
- `nicq.rs` stays in the dispatcher: it is the `QUEUE_NICQ_*` op family of
  `invoke`, not a hosted interface. It reaches the queues' region check
  (`devices::ring_region`) across the crate.
- No hosted interface is a row built from `DeviceHost::serve` yet: the buzzer
  is task-hosted, and the table's rows are built from the IDL servers.
