# The device-host contract (`azos_devhost`)

A device interface (`crates/core/devif`) is served by one of two hosts: the
kernel, which runs the op on the caller's own stack and never blocks, or a
ring-3 driver, which serves the same interface from its endpoint. Which one a
driver runs under is its topology row's placement
(`crates/core/topology/src/placement.rs`), and a `stateless` row can move
between them while the system runs. This page is the contract the kernel side
of that hosting keeps, the crate that holds it, and what the boundary costs.

## The crate and its place

`crates/core/devhost` (`azos_devhost`) sits below the dispatcher
(`crates/core/syscall`) and above IPC, the capability store and the driver
crates. The dispatcher depends on it; it never depends on the dispatcher.

| Module | What it holds |
|---|---|
| `caller.rs` | `Caller`: what a hosted op knows of its caller (task, badge, rights, endpoint handle), the rights checks every op makes first (`allows`, `gate`, the pair rule's `also_holds`), the buffer a call shares (`with_buffer`, `pin_buffer`), and `ring_addressable` |
| `row.rs` | `Hosted` and `hosted!`: the row an interface takes in the kernel's endpoint table. A host writes its row beside its server |
| `denial.rs` | The two sinks a hosted op's capability refusal is recorded through (typed, and the untyped flight record of a block scope refusal) |
| `host.rs` | `DeviceHost`, below |
| `buzzer.rs`, `buzzer_host.rs` | The buzzer's host, the first `DeviceHost`, and its kernel placement |
| `authority_host.rs`, `block_host.rs`, `net_host.rs`, `volume_host.rs` | The servers of the `Authority`, `Block`, `Net` and `Volume` interfaces the kernel hosts; `block_host.rs` also holds the io_ring's block scope and bounce buffer |

The endpoint table itself (`crates/core/syscall/src/khost.rs`: `HOSTED`, the
compile-time key-to-row index, `admit`, `serve`, `serve_regs`) stays with the
dispatcher: it also lists the interfaces that are not devices (entropy, keys,
power, the record families, the clock, memory control, the hypervisor), whose
servers are the dispatcher's. A device host contributes its `ROW` constant to
that table; the table still fails the build on a key hosted twice.

## `DeviceHost`

```rust
pub trait DeviceHost: Sync {
    const KEY: u16;          // host key of the interface; 0 for a task-hosted one
    const STATELESS: bool;   // restartable on the other host from row + device alone
    fn bind(&self, dev: Option<&Device>, place: &PlaceSpec) -> Result<(), HostError>;
    fn quiesce(&self) -> Result<(), HostError>;
    fn reset(&self) -> Result<(), HostError>;
    fn unbind(&self);
    fn serve(&self, who: &Caller, req: &MsgDesc, rep: &mut MsgDesc);
}
pub enum HostError { NotBound, Busy, Device, Timeout }
```

Rules an implementation keeps:

- **Order.** `bind`, any number of `serve`, then `quiesce`, `reset`, `unbind`.
  After `quiesce` nothing an earlier op started (a timed step) reaches the
  device; after `reset` the device is at its power-on state, with no DMA bound
  and no interrupt line held; nothing survives `unbind`.
- **`&self`.** A kernel host is reached through one function pointer from any
  CPU at once, so it keeps its own exclusion (the lock it already takes around
  its register writes) and is `Sync`.
- **Stateless moves only.** A row that says `stateless` may be served by a
  host that is; `bind` refuses (`NotBound`) a row that claims it for a host
  that is not. A moving row carries nothing across: the old host quiesces,
  resets and unbinds, the new one binds.
- **One source.** The chip logic is one crate (`crates/drivers/buzzer`), and
  the same `DeviceHost` implementation is what either placement drives.
- **No `dyn`.** Hosts are called through generics or the table's one `fn`
  pointer per interface.

The buzzer's host binds silent (the previous host may have left the channel
on), forgets its sound on `quiesce`, silences the channel on `reset`, and
leaves the channel to the next host on `unbind`. The kernel's host task binds
it when it starts serving; a move out of the kernel quiesces and unbinds it.

`tests/host/devhost-tests` is the contract test: the buzzer's host under a
kernel-shaped harness (shared behind a function pointer, served on the
caller's thread, several callers at once) and a ring-3-shaped one (an
endpoint loop on its own thread). Both must give the same replies and the same
writes to the channel, and the lifecycle must hold under both. Canaries:
`quiesce-keeps-sound-canary`, `bind-keeps-channel-canary`,
`reset-refusal-hidden-canary`.

## Cost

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

## What is still outside

These still live in `crates/core/syscall` or `crates/core/ipc` and move here
one host at a time, each behind its `ROW`:

- `devices.rs` (`Gpio`, `I2c`, `Pwm`, `Spi`, `Can`, `Uart` and the client
  queues), `adc_host.rs`, `sensor_host.rs`, `motor_host.rs`, `frame_host.rs`,
  `sound_host.rs`, and the hosting half of `display.rs`. Each still names
  something of the dispatcher's (the GPIO safety-line guards, the vDSO
  publication, the effect envelope, the motor commander table, the NIC queue
  rings), which moves down with it or stays behind as a direct call.
- `dma_bind.rs`, `mmio_cap.rs`, `ioport_cap.rs` and `irq_bind.rs` in
  `crates/core/ipc`, which the capability seed and the task release path call.
- No hosted interface is a row built from `DeviceHost::serve` yet: the buzzer
  is task-hosted, and the table's rows are built from the IDL servers.
- The ring-3 buzzer driver (`userspace/drivers/buzz_drv`) serves the interface
  through the IDL dispatcher, not through `DeviceHost`: the trait names the
  kernel's `Caller`, which ring 3 does not link.
