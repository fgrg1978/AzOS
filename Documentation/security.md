# Security

This document describes the security mechanisms present in the source tree and
where each one lives. It describes mechanisms, not guarantees.

Related documents: [update.md](update.md) for the update chain that the signed
artefacts below feed, [network.md](network.md) for the socket capabilities and
packet filter, [observability.md](observability.md) for the decision records
every refusal here produces.

| Area | Main source |
|------|-------------|
| Capabilities and the syscall boundary | `crates/core/abi/src/cap.rs`, `crates/core/caps/src/cap.rs`, `crates/core/syscall/src/invoke.rs` |
| Per-image syscall filters | `crates/core/caps/src/seccomp.rs`, `crates/core/sched/src/filter.rs` |
| Control-flow integrity | `arch/aarch64/src/cpu/cfi.rs`, `arch/x86_64/src/cpu/cfi.rs`, `crates/core/topology/Kconfig.topology` |
| Speculation mitigations | `arch/x86_64/src/ext/mitigations.rs`, `arch/aarch64/src/ext/mitigations.rs`, `crates/core/limits/core/src/nospec.rs`, `config/axes/Kconfig.security` |
| Secure boot, signed artefacts | `crates/core/ota/src/secure_boot.rs`, `crates/core/ota/src/update.rs`, `crates/core/topology/src/verify.rs`, `crates/core/topology/src/signed.rs`, `crates/core/pkg/src` |
| Crypto primitives | `crates/core/crypto/src` |
| Entropy, TPM | `crates/core/crypto/src/entropy.rs`, `kernel/src/boot/entropy.rs`, `crates/drivers/tpm/src`, `kernel/src/boot/tpm.rs` |
| Node identity, link keys | `crates/core/crypto/src/dice.rs`, `crates/core/syscall/src/link_key.rs`, `crates/core/crypto/src/secure_channel.rs`, `userspace/lib/rpc/src/chan.rs` |
| Memory protection, DMA | `crates/core/mm/src/wx.rs`, `kernel/src/boot/early.rs`, `crates/core/image/src/elf_bounds.rs`, `kernel/src/boot/dma.rs` |

Several of the checks below are build options, and the defaults differ by
build type. `BUILD_TYPE` is `DEV` on `BOARD_QEMU` and `RELEASE` on every other
board (`config/axes/Kconfig.build`):

| Kconfig symbol | Default | Turns on |
|----------------|---------|----------|
| `SECURE_BOOT_ENFORCED` | With `BOOT_SLOTS` and `OTA_SIG_MANDATORY`, `y` unless `BUILD_TYPE_DEV` in the General posture; forced on `BUILD_TYPE_CERTIFIABLE` | Refusing an unverified slot image at boot |
| `LINK_PROVISIONING_ENFORCED` | `y` unless `BUILD_TYPE_DEV` in the General posture (robot domain only; forced on in certifiable builds) | No boot without a link key, no handshake on an unseeded pool; on a robot the kernel initialises the UART line itself (whether or not the network is built), latches the e-stop when the SoC UART does not answer, and takes only e-stop frames from it |
| `CONSOLE_LOCKDOWN` | `y` unless `DEV_RELAXED_ACCESS`, `MICRO` or `CONSOLE_PROGRAM_NONE` (the kernel shell is then the console by choice) | No recovery console; the user shell is unprivileged |
| `CONSOLE_LOGIN` | `y` for a native shell console outside `DEV_RELAXED_ACCESS` and `MICRO` | The shell starts after a secure-attention login on a gated console |
| `CONSOLE_FIRST_USER` | `y` in every posture above General, with `CONSOLE_LOGIN` | With nobody enrolled the console takes one thing, the device's first user, made with the code on the device's label; off, the shell opens |
| `CONSOLE_LOGIN_SOUND` | `y` in the desktop, laptop and ia presets at the General and Hardened levels, else `n` | A person who logged in at a locked console may play sound; nobody else, and nobody records |
| `SSHD` | `y` in the server preset with `CONSOLE_FIRST_USER`, else `n` | The SSH server; its port stays closed while nobody has a key. Without `CONSOLE_FIRST_USER`, admission refuses a topology that starts its row with no `[login.NAME]` row |
| `SSHD_ADMIN_PASSPHRASE` | `y` with `SSHD` in every posture above General | An order over SSH that changes what the machine runs asks for the administrator's passphrase besides the key |
| `MCP_OPERATOR_WARRANT_CONSOLE` | `n`; `y` in the development profile | The MCP operator's warrant printed on the console at boot |
| `DEV_RELAXED_ACCESS` | `y` on `BUILD_TYPE_DEV` with the general posture; not available otherwise | The development profile of the four rows above, announced by a `[SECURITY] DEVELOPMENT ACCESS` banner at every boot |
| `TOPOLOGY_SOURCE` | signed required unless `BOARD_QEMU` below Separation, where a missing set boots the built-in topology | Where task grants come from |
| `KASLR` | Where `KASLR_AVAILABLE` holds, `probe`; `require` in every posture above General and on certifiable builds | Kernel image randomization |

`BUILD_TYPE_CERTIFIABLE` is the build posture shaped for safety-certification evidence (no certificate is claimed).

The `SECURITY` posture sets the default of every trust policy that is an
option. Above General it decides whatever the build type: a development image
has the values of a release one, except the bound on a clock step and the TEST
keys it is signed with. Under every posture, General included, each policy set by hand to a weaker value than the
posture's default, a CPU mitigation set to `never` and an option others stand on
(`BOOT_SLOTS`, `KLOG`, `TPM`) turned off among them, is named at every boot in a
`[SECURITY] WEAKER THAN ITS LEVEL` line, a posture below the one the preset starts at too, and one `hardening-fallback` record says how
many there are (`tools/lint/kconfig_posture.tsv`). The Linux personality is told so from Separation static up, and on riscv64
`RV_MISALIGNED_KILL`, which it turns off, with it; below that level neither is. An embedded hardware class starts
without the kernel log and the TPM, so without the sealed log, whatever its posture. The gate's canary
builds (cargo features named `*-canary`, and on a development build with
Kconfig `CANARY_RUNTIME` a `canary=` kernel argument) switch single checks off
on purpose, `topo-verify-skip-canary` the topology signature among them. A
cargo canary feature is refused at build time outside `BUILD_TYPE_DEV`:
`tools/build/kconfig_to_cargo.py --select` rejects the hook and
`kernel/build.rs` stops a kernel built with one, so a release or certifiable
image cannot carry it.

**Secure by default.** The doors an automated attacker tries first start shut.
A release build defaults to `CONSOLE_LOCKDOWN` except with `MICRO` or
`CONSOLE_PROGRAM_NONE`. Where the native shell is the console program,
`CONSOLE_LOGIN` defaults to on. The login service gates the shell when users
are enrolled. `CONSOLE_FIRST_USER` gates it even with no account and defaults
to on above General. A release build has no SSH server outside the server preset
unless asked, and prints no MCP operator warrant on the console. Where the SSH server is
on, its port stays closed until somebody has a key: a `[login.NAME]` row of the
signed topology, or the key that the device's first user sets at the console
(`CONSOLE_FIRST_USER`). The kernel holds it shut too:
while nobody has a key it makes no listener for a row whose `keys` grant lets it
log people in (`login_prove`), and records the refusal. The port closes again when
the last key is removed, and the sessions of that key end; the server closes it, and
the kernel opens no other and accepts no connection on the old one until there is a key. Without `CONSOLE_FIRST_USER` admission also refuses a
signed topology that starts its row and has no `[login.NAME]` row
(`ssh-row-needs-login`, an `always` rule).
The development profile (`DEV_RELAXED_ACCESS`) turns the console, login and
warrant defaults the other way, so a QEMU row can drive the node; it
exists only on a `BUILD_TYPE_DEV` image with the general posture, never in
Hardened or above, and every boot of it prints a `[SECURITY] DEVELOPMENT ACCESS`
banner.

## Zero trust

Trust ends at the trusted computing base: the boot ROM and loader that verify
the kernel, the kernel core, and, on builds that have one, the hypervisor
monitor below the kernel. The design rule is that everything outside that base
is untrusted input:

- devices and their DMA, including memory a device can write, such as ring
  descriptors and lengths;
- firmware hand-off data: the device tree, the memory map, boot seeds and the
  command line;
- drivers and services. They hold only the capabilities their topology row
  grants;
- IPC peers. A server identifies them by badge;
- update servers and packages. A signature and a version floor decide what is
  installed, not the transport;
- network peers and the keys they present;
- time sources.

Inside the kernel, services pass typed authority values rather than ambient
access. That keeps a bug in one service from acting with another's authority.
It does not isolate them from each other. Isolating them from a compromised
kernel needs hardware: a monitor that owns stage-2 translation, or memory keys.
That protection is kept to a short list of invariants (kernel text, read-only
data, page tables, key roots) and to memory an application marks as hidden
from the kernel. Making all memory opaque to the kernel is not a goal: it
would turn every kernel access into a copy.

### Arithmetic on untrusted bytes

Every release profile, the kernel's and ring 3's, keeps overflow checks on, and
a panic aborts. An overflow is therefore never a silent wrap, but in ring 0 it
resets the board. A ring-0 parser of untrusted input (the network stack, the
file-system formats, partition tables, USB descriptors, the device tree, ACPI,
ELF images) therefore writes its arithmetic on input values as `checked_*`,
which refuses the input, `saturating_*` where a bound is the intent, or
`wrapping_*` for sequence numbers and sums. `tools/lint/overflow_policy_lint.py`
counts the plain `+ - * <<` sites of each such file against
`tools/lint/areas/*/overflow_policy.tsv`. A count may only go down, and a parser
with no row has none. The receive paths of the parsers are fuzzed
(`tests/fuzz/`). A host suite replays a target's checked-in corpus and a bounded
run of mutations of it (`tests/host/fuzz-replay`) where the target's setup can
share the suite's process.

## Isolation model

On MMU builds, a ring-3 Domain is the isolation unit. Its threads share an
address space and capability table. The processor enforces user and kernel
page permissions, so one Domain has access to its own user mappings and to
memory explicitly shared with it. Ring-3 services and drivers use the same
boundary. AzOS-micro on parts without an MMU is outside the scope of this
address-space model.

### Application authority

The kernel binds the syscall profile to the SHA-256 digest of the ELF.
Signed topology is the deployment policy. `TOPOLOGY_SOURCE` also allows
built-in policy. Native `SYS_SPAWN_EX` requires a `LAUNCH` grant and uses the
digest to select the child's topology row. Boot autorun seeds grants from the shared
`autorun` row and withholds kernel-hosted endpoints whose interfaces are absent
from the image's profile. Both paths seed a `READ|WRITE` console capability
separately from the topology grants. The image profile limits console use.
The creator can pass explicitly authorised resources through the
`SYS_SPAWN_EX` move list. A Domain can also receive authority through
authorised capability transfers after launch.
See [capabilities](capabilities.md) and [the native ABI](abi.md).

A typed operation checks the handle in the caller's table, including its
kind, generation and rights. A resource name alone grants no access. The
image-bound syscall filter limits which calls reach their handlers. Audit
profiles used by test images let unlisted calls proceed. Individual audit
records are subject to a per-task budget.
The native ABI has no UID, root identity or setuid transition.
See [image-bound syscall filters](#image-bound-syscall-filters).

### Limits of containment

- **Authority already held.** Compromised code can read data already exposed
  to the Domain and request operations its grants permit, subject to the
  applicable rights, quotas and effect checks. An authorised endpoint or
  shared mapping is a path across the boundary. A service must enforce its
  own caller policy when acting with its grants.
- **Trusted kernel and policy.** The kernel and everything placed in it
  share the privileged trust boundary. A kernel fault or compromise can
  defeat process isolation. A signed topology authenticates the policy
  source. The policy author still decides how much authority to grant.
- **DMA.** CPU page tables constrain CPU accesses. A translating IOMMU
  domain constrains device memory accesses. Ring-3 PCI confinement also
  requires interrupt isolation. x86_64 takes it from the interrupt remapping of VT-d or AMD-Vi
  (the `[IR] interrupt remapping on` boot line); without it, writable access to a
  PCI bus master's registers from ring 3 requires the
  `DMA_RING3_WITHOUT_IOMMU` kernel-trust opt-in even with DMA translation active.
  The option defaults off and also permits DMA mapping without translation.
  When an IOMMU is present and the kernel does not enable interrupt remapping
  (the firmware offers none, or does not say which requester an IOAPIC is, or a unit the
  driver does not take), Kconfig `X86_INTR_REMAP` warns (probe) or refuses to boot (require, the
  default of the Hardened, Separation and Confidential postures). With no IOMMU
  the boot goes on, says so and records it (`hardening-fallback`, subject 10),
  unless Kconfig `X86_IOMMU_REQUIRED` (default on under Confidential) refuses it.
  On riscv64 the unit holds each device to its own interrupts where it has memory-resident
  interrupt files. Behind one that has none, a ring-3 driver gets no interrupt message, and a
  kernel driver keeps its own with a warning and the same record; with Kconfig
  `IOMMU_MSI_HELD_ONLY` (default on from Separation) that driver polls.
  See [DMA](#dma).
- **Availability and side channels.** Memory and scheduling budgets limit
  the resources they account for. Shared caches and other hardware can
  still expose timing information or cause interference. A power or
  temperature reading says something of what other Domains run: only a row
  with `READ` on that `sensor.<n>` has one (the shell's tools do, at the
  monitor's ten samples a second). Hardware and
  profile determine which [cache and time protections](#cache-partitions-and-time-protection)
  are available.
- **Effect containment.** The node can restrict selected operations while
  containment is armed. For example, the motor command path refuses
  motion while still allowing braking. Containment cannot undo effects
  already carried out or recover data already disclosed. See [effects](effects.md).

The same Domain model applies on riscv64, aarch64 and x86_64. Supervisor
access to user mappings is restricted with SUM on riscv64, PAN on aarch64
and SMAP on x86_64, subject to the feature policy described under
[memory protection](#memory-protection). The DMA backends are the RISC-V
IOMMU, SMMUv3 on aarch64, and VT-d or AMD-Vi on x86_64. The
[attack-class matrix](attack-classes.md) lists the controls and their tests.

### Linux comparison

Linux normally decides access using process credentials and object policy.
Open file descriptors normally survive exec unless configured to close.
Linux can further restrict a workload through namespaces, seccomp and
Linux Security Modules. AzOS uses capability tables and image-bound syscall
profiles. With native spawn, the image also selects the topology row and
the creator can explicitly pass resources. POSIX credentials and descriptor
conventions belong to the compatibility layers. See
[Linux credentials](https://man7.org/linux/man-pages/man7/credentials.7.html),
[execve](https://man7.org/linux/man-pages/man2/execve.2.html),
[seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html) and
[the AzOS Linux personality](linux.md).

## Authority model

Source: `crates/core/abi/src/cap.rs`, `crates/core/caps/src/cap.rs`,
`crates/core/caps/src/cap_store.rs`, `crates/core/syscall/src/invoke.rs`,
`crates/core/topology/src/neverallow.rs`, `crates/core/caps/src/authority_policy.rs`.

Authority over a resource is a capability held in a table. There is no ambient
authority to name a device, a file or a socket by number.

With `NET_CAP_REQUIRED` disabled, the provisional `DOMAIN_SOCKET` op on the
caller's own Domain (`DOMAIN_SELF`) is admitted by the image profile's
`CLASS_NET`. With it enabled, the operation is refused and sockets are opened
through the topology's kind `Net` (11) network grants, with a right per role.
The effect gate checks destinations where installed
([network.md](network.md#sockets-as-capabilities)).

**The handle.** Across the syscall boundary a capability is a register-wide word
(`HandleWord`, a `usize`; `CapHandle`), 64 bits on the three 64-bit machines. A
word whose bit 63 is set or whose check does not vanish under the Domain's mask is
refused, never cut down. `0` is `CAP_NULL`.

| Bits | Field |
|------|-------|
| 63 | Always 0 |
| 62..57 | Type tag: kind (4 bits) and class (2 bits) |
| 56..40 | Check (17 bits), 0 under the mask |
| 39..24 | Generation (16 bits) |
| 23..0 | Slot index in the task's capability table (24 bits, 16 in use) |

**Kinds and classes** (`CapKind`, `CapType`, module `cap::ty`):

| Kind | Classes |
|------|---------|
| `Endpoint` | A right to call a service: a task-hosted endpoint or an interface the kernel hosts (`azos_devif`). The endpoint's badge names the resource and its rights are the op classes of the interface. |
| `MemObj` | `SHM`: a memory object two tasks can map. `FILE_MAP`: the kernel's lease of a file mapping, on which every op is refused |
| `Queue` | `IORING`: an io_ring. `NIC_QUEUE`: one queue pair of a NIC the kernel drives, to run from ring 3 |
| `Port` | An event port |
| `Domain` | `TASK`: the right to see every task (not authority over one). `DOMAIN`: a child Domain, and authority over it: `WRITE` stops it, by force and with its whole subtree if asked, and narrows its limits; `READ` describes it and waits for its end. `DOMAIN_SELF` is a fixed token for the caller's own Domain, not a slot |
| `Node` | `FILE` (a file or directory tree), `LAUNCH` (start one image), `SOCKET` |
| `Device` | `IRQ`, `MMIO`, `IOPORT` (a range of x86_64 I/O ports) |
| `Log` | `TRACE` (the kernel tracer), `CONSOLE` |
| `Net` | `NET`, `NET_LISTENER`, `NET_STREAM`, `NET_DATAGRAM`: the row's network grant and role-specific objects |
| `Thread` | `THREAD`: a thread of the holder's own process, to hand it a reply warrant; it never leaves the process |

A pin, a wheel, a sensor or a partition is not a kind of its own: it is the
badge of an `Endpoint` capability, and devices have no syscall number.

**Permissions:** `READ`, `WRITE`, `EXEC`, `DUP` (derive an attenuated copy),
`TRANSFER` (hand the capability to another domain), `MAP` (map a memory object
into an address space). `DELEGATE` is `DUP | TRANSFER`.

**Dereference.** Every typed call resolves the handle in the caller's own
table (`Cap<T>`, a compile-time-typed wrapper in `crates/core/caps/src/cap.rs`),
and fails with a distinct status if the slot index is out of range or empty or
the generation does not match (`CapStale`), the kind tag does not match
(`CapKind`) or the slot's permissions do not contain the right the operation
needs (`CapPerms`). A slot that reaches the maximum generation restarts only after a sweep has
cleared every warrant naming it, so a reference between domains never revives; a
stale handle in the owner's own memory is refused for 65,534 grants of its slot
and can recur after that (`capabilities.md`, Generations).

**Tables.** Each domain (a process and its threads) has one capability table,
indexed by domain slot, not by task id (`cap_store`). A recycled domain slot is
wiped lazily if the table's recorded owner differs from the domain asking, so a
new domain cannot inherit an old one's capabilities. Kernel tasks hold no
capabilities; the capability and socket-owner checks apply to ring 3 and let
kernel callers through. Threads share the table, but some objects end with the
thread that made them ([capabilities.md](capabilities.md#objects-and-the-thread-that-made-them)).

**Warrants.** A capability can be derived into an attenuated copy, and revoked
together with every descendant. A slot can be weak (transitively read-only:
resolves with `READ` and `MAP` only) and can carry a deadline. Derivation and
revocation are written as `Rule::CapDerive` and `Rule::CapRevoke` decision
records.

**Invocation.** Most operations go through one syscall, `SYS_INVOKE`
(`crates/core/syscall/src/invoke.rs`): the handle's type selects the kind, the
op must belong to that kind, the calling image's profile must list the op's
class (see the next section), and then the family that owns the type runs the
op and checks the rights it needs.

**Where grants come from.** A task's capabilities are the `[task.NAME]` rows of
the topology: the signed `CAPS.TOM` (see "Secure boot and signed artefacts"),
or the built-in one the image carries where Kconfig `TOPOLOGY_SOURCE` lets the
boot fall back to it. Each grant has a kind, a target, permissions and a
`transfer` flag. At admission the topology is checked for deadline
schedulability, memory, one writer per motor, and against `neverallow` rules
(`crates/core/topology/src/neverallow.rs`), assertions about all grants rather
than allow rules:

| Rule id | Forbids |
|---------|---------|
| `actuation-outside-actuation-row` | A ring-3 row holding a motor, PWM or GPIO write, or the buzzer, unless it is a listed actuation row |
| `desktop-grants-no-motor` | Any row holding a motor in a desktop image |
| `names-import-and-service-export` | A row that imports names and also serves an endpoint or registers a driver |
| `actuation-grant-not-transferable` | An actuator grant that carries `DUP` or `TRANSFER` |
| `proxy-endpoint-not-realtime` | A real-time row holding a grant on a proxy endpoint (`endpoint.rpc-*`) |
| `proxy-endpoint-served-by-rpcsrv-only` | A row other than `RPCSRV.ELF` serving a proxy endpoint |
| `msi-slot-one-device` | Two rows holding one `msi.<k>` slot while driving different devices (`mmio.<selector>` and `ioport.*` grants): a vector a holder gave back is kept for its slot, so the slot's holders must share a device. |
| `msi-grant-not-transferable` | An `msi.<k>` grant carrying TRANSFER or DUP, or any `mmio.*`/`ioport.*` grant doing so while a row holds an `msi.<k>` (a slot's holder is the only one that may hand it on; the kernel also refuses a device capability's arrival in a task that holds a slot). |
| `record-objects-designated-rows` | A grant on the kernel's record objects by any row but its designated one: `MemObj klog.ring` and `klog.ack` are the log sink's (`LOGD.ELF`), `klog.sec` (the security ring alone) the decision server's (`DECISD.ELF`) and that of every row of the auditor role (Kconfig `AUDIT`, `auditor = true`). |
| `input-regions-designated-rows` | A grant on `MemObj input.events` by any row but the terminal server, or on `MemObj input.focus` by any row but the input server: the focus page carries the stream the input server takes as the drivers' own, so mapping it would let a row forge keys and the Secure Attention chord. |
| `install-target-installer-only` | A grant on `block.install_target` by any row but `INSTALL.ELF`: its holder may have the kernel ask the person at the machine for a whole disk. |
| `agent-row-needs-egress-limit` | A row that acts as an agent whose class has no `egress` envelope row below `full`: the effect gate passes an unlimited egress. |
| `pressure-service-holds-only-its-list` | A grant of a row's Domain (`victim.<ROW>`) held by a row other than the `[pressure_service]` task, for a row off its list, with rights other than `READ` and `WRITE`, or to hand on; any other Domain grant of that task: the right to end a Domain is held by the one service, for its list alone |
| `pressure-service-needs-reserve` | The task a `[pressure_service]` row names, when its own row does not hold locked frames and a declared CPU profile: the service that frees memory is not stalled by the pressure it resolves |
| `bus-actuator-outside-actuation-row` | A ring-3 row that is not an actuation row holding `WRITE` on an I2C or SPI device the topology marks `class = "actuator"`: the device's write would reach the world with no actuation row behind it. |
| `device-allow-not-on-certifiable` | A `[device_allow.NAME]` row in a build without Kconfig `TOPOLOGY_DEVICE_ALLOW` (off in the separation-static and confidential postures and in a certifiable build): no PCI function there may master the bus unconfined. |
| `net-grant-stays` | A network grant (`kind = "net"`) carrying `DUP` or `TRANSFER`: the right to dial and to open ports stays in the row it was given to. |
| `trace-readers` | A trace grant (`kind = "log"`) that reads past the holder's own Domain, held by any row but the tracing tool (`TRACECTL.ELF`): a trace carries the system calls of every task it covers, with their arguments. |
| `ssh-row-starts-no-shell` | A grant on `SH.ELF` or `LOGIND.ELF` in the row of `SSHD.ELF`: whoever comes in by key would reach what the shell starts, `POWER.ELF` among it, or the console login, with no question of who they are. |
| `root-directory-named-rows` | A grant on `/` by any row but the ones the table names (the shell, the tools that open the paths a person types, `autorun`): every other program reads its own directories and what it is lent. |
| `usb-names-named-rows` | A grant on `MemObj inspect.usb` by any row but `TERMD.ELF`, `LOGIND.ELF` and `SSHD.ELF`: the maker, the name and the numbers of the USB devices plugged in say who sits at the machine. |

An exception is a row name plus the exact grants it may hold and a reason, in
the table in the kernel image; a topology file cannot add one. A refusal is
`Rule::Neverallow`.

**Consequential commands.** `AUTHORITY_TABLE` in
`crates/core/caps/src/authority_policy.rs` maps commands such as reboot,
shutdown, `ota rollback` and `config set` to `WRITE` on the `power`, `ota` or
`config` endpoint. Ring-3 tools are checked per op against the calling image's
own capability. The recovery console is seeded with `WRITE` on the `power`,
`config` and `ota` endpoints; its `reboot`, `shutdown`, `config set` (any key),
`ota rollback`, `ota recv` and `ota keys apply` are all checked against that on
every build. A command that asks for a check and has no row is refused. The
console's `crash clear`, `swap` and `dhcp` have no endpoint to be checked
against yet. Under
Kconfig `CONSOLE_LOCKDOWN` (defaults to `y` with a console program outside
the development profile and `MICRO`) the
recovery console is left out entirely, but for a start held without a seed that a person opened
(`ENTROPY_HOLD_CONSOLE`).

**Refusals leave records.** A refused typed call is recorded as
`Rule::CapDenial` (verdict `deny`). It also reaches the durable flight recorder,
through a token bucket per Domain and rule (`DECISION_DENY_DURABLE_PER_SEC`,
`DECISION_DENY_DURABLE_BURST`), so a ring-3 loop cannot turn denials into a
flood of writes; the same bucket holds an expired-deadline, call-admission or
wait-cycle refusal, and what it holds back is counted in `refusal-limited`
records, so the limit never degrades silently.

## Image-bound syscall filters

Source: `crates/core/caps/src/seccomp.rs`, `crates/core/sched/src/filter.rs`,
`crates/core/syscall/src/dispatch.rs`, `crates/core/syscall/src/handlers.rs`,
`userspace/image_hashes.py`.

Every ring-3 program the disk image ships runs under a filter of its own,
installed by the kernel at exec, and a program that matches no filter is not
run.

- **A row per image** (`ImageProfile` in `IMAGE_PROFILES`): `syscalls` (the
  syscall numbers it may issue), `ifaces` (the kernel-hosted interfaces it may
  call, by `azos_devif::key`), `ops` (the `SYS_INVOKE` ops it may issue, listed
  by kind and class) and `audit`. The numbers are written as `SYS_*` names from
  `azos_abi::syscall_nr`, not literals, so a renumbering cannot silently
  whitelist a different call.
- **Bound to the bytes, not the name.** Each row is bound to the SHA-256 of one
  ELF. The build generates the digest table (`userspace/image_hashes.py`, a file
  `include!`d as `IMAGE_SHA256`); `image_for_digest` finds the row from the
  bytes the exec site hashed. A binary copied over another name keeps its own
  row; a binary that differs by one byte has none.
- **No row, no exec.** The autorun loader and the shell's exec hash the bytes
  they read into their own buffer and hand the same slice to `exec_user`, so
  the bytes checked are the bytes loaded. An image that matches no row is
  refused and `SAFETY_EXEC_REFUSED` is written durably. `SYS_SPAWN_EX` and the
  Linux `execve` refuse such an image too (`Denied` for the native call).
- The Linux personality serves static executables. The shared ELF loader
  refuses a foreign `PT_INTERP` before the child can run or its frames can
  be cached. Flight-recorder action 10 counts refusals per image digest (16 at once) in
  each one-second window. Interpreter loading (K10.49) is obsolete while
  the static-tools freeze remains in force.
- **One-way.** `install_image_profile` sets the filter on the task slot after
  `exec_user` succeeds and before the first user instruction; a task with a
  filter already in force gets `SECCOMP_E_ALREADY`. The filter lives on the
  task slot, is copied to children by fork, and a Linux `execve` installs the
  executed image's own row, which must be a Linux row; a row other than the
  caller's needs a `LAUNCH` grant (`EXEC`) for that image, or for the
  signed package that carries it, and may be wider than the caller's; into
  another program of the caller's own row (a package's set) no grant is asked
  and the filter only narrows (`narrow_to_image`)
  (`crates/core/syscall/src/linux.rs`, `sys_execve`; `exec_grant.rs`). Every exec,
  admitted or refused, is one `exec-grant` decision record.
- **A call outside the row kills the task** (`seccomp_deny_kill`,
  `seccomp_deny_op_kill`, exit note `Breach`). In `audit` mode the call goes through
  and is recorded as `SAFETY_SECCOMP_AUDIT`, bounded per task; two test images
  that probe the kernel use it.
- **How the check is made.** The dispatcher tests one bit of a bitmap
  (`SyscallFilter::bits`, built alongside the list by `allow`), read in place
  on the task slot. `SYS_INVOKE` ops are checked per kind and class.
- **Third-party images** (`THIRDPARTY_PROFILES`) have a digest table of their
  own, empty unless the program was built.
- **Package images.** The boot-time apply of a package (see "Packages")
  registers the digest of each image it admitted, bound to the row it runs under
  (`register_package_images`).
  Every package image runs under one ceiling (`azos_abi::package`): the calls of
  an ordinary native service, none that start, stop or schedule another task. Its
  signed metadata may lower it for a program (`syscalls`, `ops`), never raise it:
  a package that names a call past it is refused. The kernel-hosted interfaces are
  those its row grants an endpoint of. A shipped digest is looked up
  first, so a package cannot take a shipped image's row.
- **Role profiles** are a separate id space that a task can ask for itself with
  `DOMAIN_SET_FILTER`: `PROFILE_UNRESTRICTED` (a no-op that does not burn the
  one-way gate) and `PROFILE_MINIMAL` (exit, getpid, yield, sleep, console
  write). An unknown id returns `SECCOMP_E_BADPROFILE` and installs nothing. The
  per-image profiles are deliberately not reachable by number from ring 3.
- An image whose row lists `SYS_FOREIGN_FORK`, or is in audit mode, can fork;
  an image under a `mem = "locked"` topology row must not (`locked_compatible`).

## Control-flow integrity

Source: `arch/aarch64/src/cpu/cfi.rs`,
`arch/x86_64/src/cpu/cfi.rs`, `tools/build/kconfig_to_cargo.py`
(`cfi_rustflags`), `crates/core/topology/Kconfig.topology` (section "Hardware control-flow
integrity"), `config/arch/Kconfig.isa`.

Forward-edge checks use landing pads for indirect branches. Backward-edge
checks use signed return addresses or a shadow stack. The `n` / `probe` /
`require` choices control extension detection and boot admission. `require`
refuses a CPU without the extension. Enforcement depends on the ISA and the
build options below. Aarch64 guards kernel text only with `A64_BTI_ENFORCE`,
which defaults to off. On riscv64, `RV_ZICFILP` and `RV_ZICFISS` only detect
the extensions and govern boot admission.

| ISA | Forward edge | Backward edge |
|-----|--------------|---------------|
| aarch64 | `A64_BTI`: `bti` pads are emitted (`-Z branch-protection=bti,pac-ret`). Enforced on the text of every program whose GNU property note says it was built with them (all of this build's), where the CPU has it: a branch beside a pad ends the program with `Faulted(LandingPad)`. The text of a shared system image is guarded in the same way. A note that does not read claims nothing, and the program runs unguarded with a warning; `ELF_REFUSE_BAD_PROPERTIES` (`y` on the Hardened posture and above) refuses it. Enforced on the kernel's text with `A64_BTI_ENFORCE` (default `n`; the GP bit of the text leaves after the W^X pass, `SCTLR_EL1.BT1` on every CPU; `tools/lint/bti_pads_lint.py` holds the assembly's indirect-branch targets to a pad, and the context switch resumes through `ret`). | `A64_PAUTH`: `paciasp` / `autiasp` in non-leaf functions, kernel and user images. One key (A) for the kernel, loaded on every CPU; checking is switched on by `_azos_cfi_enable` (sets `SCTLR_EL1.EnIA`, and with `A64_PAUTH_PROC_KEYS` also `EnIB`, `EnDA`, `EnDB`) right before Rust is entered. With `A64_PAUTH_PROC_KEYS` (default) every process has its own `APIA`, `APIB`, `APDA`, `APDB` and `APGA` keys from the DRBG (`spawn` and `exec` draw, `fork` and threads copy), and the kernel's key is back in `APIAKey_EL1` on every entry from EL0 (`trap_entry.S`), so ring 3 cannot sign under the kernel's key or another process's; with it off, ring 3 shares the key and this is corruption detection inside an image, not a privilege boundary. The kernel key comes from `RNDRRS` when available, mixed with counter values. Both choices default to `n` on `BOARD_RPI5` (the Cortex-A76 has neither). |
| x86_64 | `X86_CET_IBT`: `endbr64` at every function entry (`-Z cf-protection=branch`) and at every hand-written entry point. Enforced in ring 0 by `IA32_S_CET.ENDBR_EN` with `CR4.CET`, on each CPU after `CR0.WP` is set; an indirect branch to a non-`endbr64` target raises #CP. The boot writes `ENDBR_EN` alone (a `NO_TRACK_EN` or shadow-stack bit left by firmware is cleared) and checks the read-back, so a `notrack` prefix skips no check. The kernel and its modules are built without jump tables (`-C jump-tables=no`), and `tools/lint/x86_64_direct_calls_check.sh` refuses any `notrack` indirect branch in the linked kernel. Ring 3 with `X86_CET_USER_IBT` (`n`): a native program whose GNU property note says it was built with the pads is held to them, with its threads and children, and a branch beside a pad ends it with `Faulted(LandingPad)`. The check is per thread (`IA32_U_CET`, which moves with the FP state); `notrack` jumps, the compiler's jump tables, stay allowed. A Linux program is not held to it. | Ring 3 with `X86_CET_USER_SHSTK` (`n`): each thread of a native program whose note has the mark gets a shadow stack, which only calls and returns write, and a return to another address than its call left ends the program with `Faulted(ShadowStack)`. The kernel makes the stacks and grows them a page at a time, charged to the Domain; the SSP moves with the FP state, and WRSS stays off. No leaf but theirs is read only and dirty: the dirty state of any other read-only page is in a software bit. `longjmp` and stacks a program switches itself do not work under it. Ring 0 has none. |

**Stage-1 indirect permissions** (`A64_S1PIE`, `arch/aarch64/src/mmu/pie.rs`).
With `TCR2_EL1.PIE` a leaf's UXN, PXN, DBM and AP[1] bits index `PIR_EL1`
(EL1) and `PIRE0_EL1` (EL0). An `A64_S1PIE` build sets DBM on every writable
leaf and on no read-only or copy-on-write one (as Linux's `PTE_WRITE`), so the
index says by itself whether a page is writable; `TCR_EL1.HD` stays off, so the
bit is inert where PIE is off. The page-table code produces eight indices, and
the two registers give each exactly the permissions the direct bits give it
(derived from one model of the direct permissions, and proved for every leaf
the code builds by `tests/host/arch-tests/src/a64_pie.rs`), with the overlay
applied so `A64_POE` keeps its pool locked. The other indices grant nothing,
but one: the kernel GCS page (index 4: EL1 reads, GCS instructions read and
write, a plain store faults; `vmm::map_gcs`, used only by a ktest). The
boot CPU turns PIE on once only the kernel's tables are live (the low half
device-only) and before any other CPU runs; each secondary, and a CPU back from
a power-down, follows before anything else in one `TCR2_EL1` write with POE, or
halts. EL2 grants `TCR2_EL1` and both registers (`HCRX_EL2.TCR2En`,
`nPIR_EL1`, `nPIRE0_EL1`), and every entry path zeroes `TCR2_EL1` before its
MMU-on (boot.S `azos_tcr2_zero`, wherever FEAT_TCR2 is implemented). Not
with the hypervisor or the split monitor, which do not save or allow
`TCR2_EL1` and the PIR registers. Premises taken from the encodings rather than
the Arm ARM (not reachable): PAN applies to a page `PIRE0_EL1` lets EL0 read
(a ktest checks it on the S1PIE row), and no table descriptor carries
hierarchical permissions. Default `n`.

## Kernel page tables (PT_PROTECTION)

Source: `crates/core/mm/src/{pt,ptpool,ptprot}.rs`,
`arch/x86_64/src/mmu/ptwin.rs`, `config/kernel/Kconfig.hardening`.

Every kernel-half page-table word is written through `pt_set` / `pt_store` /
`pt_cas` (`tools/lint/pt_writes_lint.py` fails a bypass). The kernel half's
tables come from one pool (`PT_POOL_PAGES`). With the split monitor the pool is
locked at EL2. Without it, `PT_PROTECTION` (derived from the per-ISA key choice)
tags the pool's pages with a supervisor protection key after the boot's seal,
every CPU denies writes to that key, and the pool's writer opens a window for
the one store (interrupts off, the previous register value restored on close, so
windows nest). A stray kernel store into a word of the kernel root's own tables faults; NMI, #MC and a #DB taken in ring 0 close the window while they run. Device DMA is confined by the IOMMU.

| ISA | Key | State |
|-----|-----|-------|
| x86_64 | `X86_PKS`: PKS (key 1 in PTE bits 62:59, `CR4.PKS`, `IA32_PKRS`; the window is two WRMSRs) | The boot line says whether the CPU has PKS. PKS is on Xeon from Sapphire Rapids; a guest of the hosted hypervisor never sees the CPUID bit |
| aarch64 | `A64_POE`: stage-1 permission overlays (index 1 in leaf bits 62:60, `TCR2_EL1.POE`, `POR_EL1`; the window is a `POR_EL1` write and an ISB each way). The boot trampoline grants EL1 `HCRX_EL2.TCR2En` and the `nPOR_EL1` bit of `HFGRTR_EL2`/`HFGWTR_EL2` | `probe` and `require` are unavailable with `HV`. The split monitor protects the pool at EL2. FEAT_S1POE is Armv8.9: a Cortex-A76 (Raspberry Pi 5) has none |
| riscv64 | none | `PT_PROTECTION_SOFT` (below) |

Where selectable, both options default to `probe` in Hardened. The same
default applies in Separation-static outside the Industrial and Automotive presets. The other
defaults are `n`. Outside the split monitor, `PT_PROTECTION` builds the pool
when a hardware key policy is enabled or `PT_PROTECTION_SOFT` is on. A build
with `probe` keeps the pool even if the CPU lacks the extension.
`PT_PROTECTION_GAP` reports a configuration that expects protection but has
neither window configured. The boot records whether protection engaged.

`PT_PROTECTION_SOFT` (default `n`) is the window for a CPU with no key, on any ISA: the pool is read-only in the direct map and the funnel flips the one page writable for the store, interrupts off, one window at a time. The leaves of the pool's pages are re-homed out of the pool at engage if an earlier split put them there. On aarch64 and riscv64 the close flushes every CPU's translation of the page; on x86_64 the flush is local and the boot line says which CPUs the protection covers. `A64_POE` and the hypervisor (`HV`) exclude each other: the world switch does not save `TCR2_EL1` and `POR_EL1`.

## Speculation mitigations

Source: `config/axes/Kconfig.security`,
`arch/x86_64/src/ext/mitigations.rs`,
`arch/aarch64/src/ext/mitigations.rs`,
`arch/x86_64/src/ext/retpoline.rs`,
`crates/core/limits/core/src/nospec.rs`.

Every mitigation is a switch in `make config`; none is forced. The threat model
is the security posture (`SECURITY_*`, `config/axes/Kconfig.security`): the
physical-access postures (`SECURITY_SEPARATION_STATIC`, `SECURITY_CONFIDENTIAL`)
set defaults with `imply`, never `select`, so a switch set by hand wins.

**Probe, not vendor name.** A verdict is a pure function of what the CPU
reports (host-testable): architectural capability bits first (x86:
`IA32_ARCH_CAPABILITIES` and CPUID leaves; aarch64: the ID registers), and a
model table (the rows Linux's own tables carry) only for a bug the architecture
publishes no bit for. aarch64 decides per core, on every CPU including
secondaries, from that core's own MIDR and ID registers. Each x86_64 and
aarch64 mitigation has the same three-way choice:

| Choice | Meaning |
|--------|---------|
| `n` | Do not look, do nothing |
| `probe` | Mitigate when the CPU is affected and the tree has the mechanism; otherwise print `vulnerable` and why |
| `require` | Refuse to boot on a CPU left `vulnerable` (on an aarch64 secondary, power it off) |

**All ISAs: Spectre v1** (`MITIGATION_SPECTRE_V1_INDEX`, on by default). The
index into the syscall table, and into per-task tables a syscall indexes with a
user value, is masked with a branch-free mask after the bounds check
(`azos_limits::nospec`): `sltu`+`neg` on riscv64, `cmp`+`sbc`+`csdb` on aarch64,
the portable shift formula elsewhere. Under a mispredicted check the load reads
entry 0.

**x86_64**

| Bug | Mechanism in the tree | Otherwise |
|-----|----------------------|-----------|
| Meltdown | Verdict from `RDCL_NO` and the CPU model table. Up to the Hardened posture (`probe`) ring 3 of an affected CPU runs without the kernel mapped (`X86_ISOLATE_KERNEL`, below); `require`, the default from the Separation posture up, refuses an affected boot CPU and keeps an affected secondary offline. An affected secondary whose boot CPU is not isolated stays offline | `vulnerable` with `X86_ISOLATE_KERNEL` at `n` |
| L1 terminal fault | PTE inversion by construction: a not-present entry the kernel writes names no frame, and frame 0 is never allocated | |
| MDS, TAA, RFDS | `verw` on every return to ring 3 (guarded by one byte), effective when the microcode provides buffer clearing | `vulnerable` without it |
| Gather data sampling | Microcode mitigation kept enabled (`IA32_MCU_OPT_CTRL`) | `vulnerable` if missing or locked off |
| Spectre v2 | eIBRS (`IA32_SPEC_CTRL.IBRS`), else AutoIBRS (`EFER.AIBRS`), else retpoline: the kernel is built with the external indirect-branch thunk and the boot patches it once to a plain `jmp` when hardware protects indirect branches. Under `require` the kernel is built without the thunk. Every VM exit (SVM and VMX) fills the return stack before the first host return: all 32 entries on the retpoline path, one round on an eIBRS core with post-barrier RSB predictions (`ARCH_CAPABILITIES.PBRSB_NO` clear and not one of the unaffected Atom models), none with AutoIBRS, which clears the return stack on VM exit, or on another eIBRS core. | |
| Guest registers after a VM exit | Every VM exit zeroes all general-purpose registers except `rsp` right after saving the guest's, and a failed VMX entry zeroes the ones it loaded, so no guest value is left in a host register | |
| Lazy FP state restore | Never lazy: `CR0.TS` stays clear, state is loaded before ring 3, and the switch that saves a task's XSAVE state, or a VM exit that saves the guest's, puts the initial state back in the registers | |
| Branch history injection | `BHI_DIS_S`, else the BHB-clearing loop on syscall entry and every VM exit (`bhb-clear`); retpoline covers a CPU with no eIBRS; no AMD or Hygon core is affected, so on SVM only the loop's guard runs | |
| Retbleed | Covered by eIBRS where present | |
| Zenbleed | `DE_CFG` chicken bit unless the microcode is the fixed one | |

A guest believes its hypervisor: one that sets `RDCL_NO`, or says AMD on an affected
Intel host, gets the verdict of the CPU it describes.

**Kernel isolation on x86_64** (`X86_ISOLATE_KERNEL`; `arch/x86_64/src/mmu/isolate.rs`,
`kernel/src/entry/x86_64/ext/isolate_entry.S`). A user address space has two root
tables over one set of user tables. The kernel runs on the first. Ring 3 runs on the
second, and the entry and exit code changes CR3 between them. What the second maps
of the kernel, and what is in it:

| Page | Rights | Contents |
|------|--------|----------|
| Entry and exit code | read, execute | Instructions, the same in every copy of the image |
| Interrupt descriptor table | read | Addresses of the entry code |
| Per CPU: GDT, TSS, entry stacks | read, write | Descriptors, addresses inside this area, the ports open to the running thread, and the RIP, RSP and RFLAGS with which that CPU last returned to ring 3 |
| Device windows in the user half | read, write | Registers of devices the kernel drives, mapped uncached for every address space; no RAM |

None of them is accessible to ring 3; the table is what a core with the defect
could still read. A trap from ring 3, and an NMI, #MC, #DB or #DF from anywhere,
arrives on a small entry stack; its frame is moved to the kernel's own stack, which
ring 3's root does not map, and the words put there are cleared. Up to three general
registers, a program's or the kernel's, are on the entry stack for the few
instructions of that move, where a sibling thread of the same core could sample them;
none is left there. The area never holds a kernel stack or an address outside the
image.
It does tell where the image is: isolation hides the kernel's contents, not the
KASLR slide, and the last RIP and RSP of each CPU are visible to every program.

PCID stays off on an isolated CPU, so each CR3 write drops the TLB. The code for two
PCIDs per address space, where a write drops nothing and every flush of one drops the
other too, needs INVPCID and is used only where the gate's KVM row asks for it
(`mmu::isolate::PCID_PROVEN`). Global pages are off. The cost where it is on, counted from the source:
18 instructions per `syscall` and 38 per interrupt or exception from ring 3, two of
them CR3 writes, and one page fault for each 512 GiB slot a program first uses.
Built and off (a CPU that says `RDCL_NO`, AMD): 2 instructions per return.

aarch64 keeps the kernel in `TTBR1_EL1` and has no such isolation; `A64_E0PD` stops an
EL0 access to that half before the walk where the core has it. riscv64 has none: the
cores of its supported boards execute in order.

**aarch64**

| Bug | Decision | Mechanism |
|-----|----------|-----------|
| Spectre v2 | `ID_AA64PFR0_EL1.CSV2`, in-order core list, or firmware `SMCCC_ARCH_WORKAROUND_1` "not affected" | Otherwise the firmware's `SMCCC_ARCH_WORKAROUND_1` on each exception entry from AArch64 EL0 and, with `HV`, on each guest exit (by SMC only: behind an HVC conduit the CPU enters no guest); one `SMCCC_ARCH_WORKAROUND_3` call serves this and Spectre-BHB where both need the firmware. A firmware without the call: `vulnerable`. A core with CSV2 is never called for: its firmware does nothing there |
| Spectre v4 | In-order core, `FEAT_SSBS`, or firmware `SMCCC_ARCH_WORKAROUND_2` | `PSTATE.SSBS` cleared on each CPU and `SCTLR_EL1.DSSBS` cleared (exception entry starts with `SSBS` 0); or the firmware call once per CPU at boot |
| Spectre-BHB | Not affected only with `ID_AA64PFR0_EL1.CSV2` = 3, a core on the MIDR safe list, or the core `A64_MIT_BHB_SAFE_MIDR` declares (a build-time declaration, not a probe); every other core is affected | `FEAT_ECBHB` (hardware); otherwise each exception entry from AArch64 EL0 clears the history first: `clrbhb; isb` with `FEAT_CLRBHB`, else k taken branches then `dsb nsh; isb`, k from the MIDR loop table. A CPU that runs the loop runs the largest k of the online CPUs. A core on no list calls firmware `SMCCC_ARCH_WORKAROUND_3` on each such entry when the firmware answers that it implements it; a "not required" answer never counts. With `HV`, every guest exit to EL2 runs the same clear before it returns to the host (`clrbhb`, the same k, or the firmware call by SMC); a CPU whose clear EL2 cannot run (the firmware call behind an HVC conduit, no clear recorded) does not enter a guest. Without it, Cortex-A73/A75 (only the firmware clears their predictor) are `vulnerable`, and any other core on no list runs the largest known k, which is not a proof that k is enough, and `require` refuses it |
| Meltdown | `ID_AA64PFR0_EL1.CSV3`, then the MIDR lists: the Cortex-A75 is affected, a core on the safe list is not, any other core is `unknown` | None: the kernel stays mapped at EL0. `require`, the default from the Separation posture up, stops the machine on an affected or unknown CPU, boot CPU or secondary |
| Guest registers after a guest exit | Always | The EL2 exit zeroes `x3` to `x30` right after saving the guest's and overwrites `x0` to `x2`, before its first branch |

**riscv64:** the Spectre v1 masking above, and GhostWrite (CVE-2024-44067): the
vector unit stays off on a T-Head C9xx core, and on one whose firmware does not
name it (`arch/riscv/src/cpu/errata.rs`). The architecture has no barrier for the
branch predictor, so there is no Spectre v2 answer to give.
A guest exit zeroes the caller-saved registers right after saving the guest's
and reloads the others before the host's first branch and before interrupts can
come back on.

**A core no table knows** reads `unknown`, never `mitigated`: whatever the
kernel did is a guess. A `require`d choice refuses it as it refuses a
`vulnerable` one (`arch/api/src/vuln.rs`).

**Each CPU answers for itself.** A secondary reads its own core before it takes
work (`ArchEntry::open_defects`). One open to a defect the boot CPU is not, or
that needs more than the plan the boot CPU chose (x86_64), runs, and the boot
log and a `cpu-refused` record say so; where the choice is `require`, it stays
offline (x86_64) or the machine stops (aarch64).

A core that this tree does not mitigate for a listed issue is reported `vulnerable` at boot, and `require` refuses it.

## Cache partitions and time protection

Source: `arch/api/src/qos.rs` (the contract), `arch/<isa>/src/ext/qos.rs`
(each ISA's hardware path), `crates/core/sched/src/qos.rs` (the switch-time
tag), `crates/core/sched/src/timeprot.rs` (time protection),
`crates/core/topology/src/boot_admission.rs` (`partition_step`),
`kernel/src/boot/qos.rs` (the device-tree controllers),
`config/kernel/Kconfig.hardening`.

A `security_boundary` row may declare `partition_id = N`: its Domain asks for
a cache share no other Domain holds. Two facts decide whether it gets one,
and the contract keeps them apart: the hart can tag its memory requests with
the id (`Cpu::set_qos_tag`), and an allocation controller apportions cache by
that tag (`Cpu::qos_controller`). A tag alone isolates nothing.

- **A tag that does not fit is refused, never masked.** A masked id would
  alias another partition. With no tag at all only partition 0 is legal; a
  non-zero id runs in partition 0.
- **The plan.** The boot admission takes the partition ids the topology's
  rows declare (at most `QOS_PARTITIONS_MAX`), gives each an equal,
  disjoint, contiguous slice of the controller's capacity bitmask and the
  default partition 0 (every other Domain, the kernel) the first slice, and
  programs the controllers. With `QOS_BW_MAX_PCT` each non-default
  partition's memory bandwidth is capped where the controller caps it.
- **Admission.** Each partitioned row gets a `partition` decision record:
  Admit when isolated, Place when it runs in the default partition because
  the machine cannot isolate it (why 1 no tag, 2 a tag with no controller,
  3 an id above the hardware's, 4 no slice in the plan), Refuse under
  `QOS_PARTITION_REFUSE`, which refuses the topology at boot and the spawn,
  exec or autorun of such a row after it. `QOS_PARTITION_REFUSE` is on by
  default in the Hardened, Separation and Confidential postures.

| ISA | tag | controller | flush on a protected switch | Kconfig |
|---|---|---|---|---|
| riscv64 | Ssqosid `srmcfg` RCID | CBQRI capacity controllers (`riscv,cbqri-capacity`) | none: RISC-V architects no branch-predictor or L1 flush | `RV_SSQOSID`, `RV_CBQRI` |
| aarch64 | MPAM `MPAM0_EL1`/`MPAM1_EL1` PARTID | MPAM MSC cache portions (`arm,mpam-msc`), `MBW_MAX` | FEAT_SPECRES `CFP`/`DVP`/`CPP` (and `COSP`) `RCTX`; no L1D flush is claimed (set/way maintenance is not one) | `A64_MPAM`, `A64_SPECRES` |
| x86_64 | RDT `IA32_PQR_ASSOC` CLOS | RDT L3 CAT masks, Intel MBA | IBPB, `IA32_FLUSH_CMD` L1D flush | `X86_RDT`, `X86_IBPB`, `X86_L1D_FLUSH` |

**Where it is absent.** No machine the gate has runs a controller: QEMU TCG
models no MPAM, RDT or CBQRI (QEMU 11.0; no `MPAM*` registers, no `rdt`/`cqm`
CPU flags, no CBQRI device), HVF exposes no MPAM, and neither Raspberry Pi
board has MPAM. So on every QEMU row a partitioned row is not isolated and
says so. `X86_RDT` needs an Intel Xeon or Atom with L3 CAT or an AMD Zen with
L3 allocation; `A64_MPAM` an Armv8.4+ core with MPAM and firmware that leaves
it to EL1; `RV_CBQRI` an SoC with Ssqosid and a CBQRI controller (none
known). The controllers are found in the device tree only: an ACPI
system's MPAM table and RQSC table are not read, so there MPAM and CBQRI
read as "no controller". x86_64 partitions the L3 only: a part with L2 CAT
alone reads as "no controller". QEMU TCG refuses `X86_IBPB` and `X86_L1D_FLUSH` (`-cpu max,+ibpb,+flush-l1d,enforce`:
"TCG doesn't support requested feature"). QEMU `-cpu max` reports and
executes `A64_SPECRES`'s instructions, so the aarch64 ktest row runs the
prediction-restriction sequence (`a64_specres_branch_flush_runs`,
`tp_switch_runs_cpu_flushes`, mechanism 2). The record confirms execution of
the sequence. Arm permits implementations to retain predictor state, and
measuring the residual timing channel requires real hardware. Every
such path is a row of `tools/lint/hw_rows_pending.tsv`, which
`tools/lint/hw_rows_pending.py` checks, with its host-model tests.

**Time protection (`TIME_PROTECTION`, off by default).** A
`security_boundary` row may set `time_protection = true`; its Domain and
each Domain created beneath it (a fork, a spawn; threads share their
Domain's) are time-protected from every other time-protected Domain. Each
hart remembers the last protected Domain whose state it still holds, so an
unprotected Domain or the idle task in between does not reset it. A switch
into another protected Domain runs the flushes the CPU has, counts the cache partition when
both Domains hold distinct isolated ones, and, with `TIME_PROTECTION_PAD_NS`,
spins to a fixed switch time (an overrun is counted and the record leaves the
pad bit out). The `time-protection` record is written once per Domain and
mechanism set: Admit with the bits (1 L1D, 2 branch, 4 partition, 8 pad), or
Deny with 0 when nothing could run, as on riscv64 without a controller. Both
Domains of a pair opt in: a Domain that does not is not protected from. Until a row opts in the switch path costs one constant
and one load; a protected switch's cost is vsbench `tp_switch`.

## Kernel image randomization (KASLR)

Source: `arch/api/src/kaslr.rs`,
`arch/{aarch64,riscv64,x86_64}/src/mmu/kaslr.rs` and
`kaslr_boot.rs`, `arch/*/boot/linker*.ld`, `kernel/build.rs` (the `-pie` link),
`config/kernel/Kconfig.hardening` (the `KASLR` choice), `tools/image/kaslr_image.sh`,
`tools/gate/kaslr_boot_row.sh`.

Kconfig offers `KASLR` on aarch64, on riscv64 outside the Embedded hardware
class, and on x86_64 with loaders other than Limine. `require` is the default
above General and on certifiable builds, and refuses to boot without a seed.
Other builds with KASLR available default to `probe`. A fixed-address build
can select `n` where the configuration offers it. Any
policy but `n` links the kernel as a static position-independent
executable: `kernel/build.rs` adds the link flags from the same configuration
the policy is compiled from, so no build command line can drop them, and a
boot that finds an empty relocation table refuses to slide. The boot picks a random base for the image in a window of the
kernel's address range, applies the image's `R_*_RELATIVE` relocations before
any pointer is followed (every target and the table itself are checked against
the image), and maps the image there. The shared arithmetic (slide choice,
policy, the relocation walk, and the device-tree `kaslr-seed` read and wipe) is `azos_arch_api::kaslr`, host-tested in
`tests/host/kaslr-tests`. On device-tree boots the entropy pool takes up to
64 bytes from `/chosen/rng-seed` and wipes the full property. The board can
credit the bytes (the default), mix them without credit, or wipe them unused.
On x86_64 Limine boots the entropy pool takes up to 64 bytes from the EFI random-seed
configuration table (`EFI_RANDOM_SEED_GUID`, the Linux EFI stub's
convention) that a UEFI loader installs, found through the loader's EFI system
table, and zeroes up to 1024 bytes of seed payload in the loader's memory. `ENTROPY_EFI_SEED_*` offers
the same three policies. A table above 4 GiB is not read, and a loader that
installs none gives the pool nothing.

| ISA | Window | Seed |
|-----|--------|------|
| aarch64 | upper half of the TTBR1 range, 2 MiB steps at a 4 KiB granule (about 16 bits) | `RNDRRS`, device tree |
| riscv64 | Sv39 upper half, 256 GiB, 2 MiB steps (about 16 bits); the kernel stays identity-mapped for RAM, and every hart installs the boot root and jumps the same way | Zkr `seed` CSR, device tree |
| x86_64 | first GiB of the top 2 GiB `-mcmodel=kernel` allows, 2 MiB steps (about 9 bits, 8 whole); the 32-bit boot stage names its symbols through linker-defined `<sym>_pa` | RDSEED, RDRAND |

`KASLR_KSTACK` moves the guarded task stacks as one block to a random stride of
their window, and `KASLR_MODULE` draws the frames of the ring-0 module pool from
every free run that can hold it. Each word is HKDF-SHA256 of the slide's seed
under a label of its own (`azos_crypto::placement`), so one leaked address gives
neither the seed nor another address; the seed is erased once both words are
drawn. A stack's frames keep their address in the map of RAM.

`KASLR_PHYSICAL` is aarch64's UEFI application (`A64_EFI_ENTRY`): it loads the
image into one of every free 2 MiB step of the first gigabyte of RAM. Its word
and the `kaslr-seed` it hands the kernel are HKDF-SHA256, under a label each, of
the firmware's `EFI_RNG_PROTOCOL` numbers and the seed already in the firmware's
device tree. On every other boot path the loader or the link address fixes the
frames.

The map of RAM keeps its address (aarch64's linear map, x86_64's direct map,
riscv64's identity), so a slid image is a second mapping of its own frames:
`virt_to_phys` of an image address goes through the recorded bias, and the RAM
map's alias of the text and read-only data is made read-only and not
executable. The direct-map base is not randomized: it would turn every
`phys_to_virt` into a load. Not slid: riscv64 on a small board (no MMU) and the
x86_64 Limine image. A slid image prints its base on the `[KASLR]` line only
with `KASLR_PRINT_SLIDE`, which defaults to on in General development builds
where sliding is enabled. Otherwise the line still gives the entropy bits.
Gate rows: `kaslr: slid` and
`kaslr: plain` per ISA, with a canary; the `plain` rows set `n` by hand
(`tools/image/kaslr_image.sh`), as no defconfig does. `kaslr: gate ktest kernel
(rv|arm)` takes the kernel the ktest rows boot, as the gate builds it: its ELF
must carry the relative relocations, and two boots must slide it and reach the
test plan. `make check-fast` wants the `[KASLR] image slid` line on every boot
of a KASLR build.

## Memory protection

Source: `crates/core/mm/src/wx.rs`, `crates/core/mm/src/vmm.rs`,
`crates/core/mm/src/text_poke.rs`, `kernel/src/boot/early.rs`,
`crates/core/image/src/elf_bounds.rs`, `crates/core/syscall/src/handlers.rs`,
`crates/core/mm/src/slab.rs`, `crates/core/mm/src/buddy.rs`,
`config/arch/Kconfig.isa`, `crates/core/topology/Kconfig.topology`.

- **Kernel W^X.** On every build with an MMU the boot remaps the image by
  section (text read-execute, read-only data read-only, data read-write;
  `.data.ro_after_init` is made read-only once the boot hooks are installed),
  and takes execute off all RAM outside the image. Where the image is mapped apart
  from the RAM map (x86_64 always, riscv64 and aarch64 once KASLR slid it), the
  RAM map's alias of text and read-only data is read-only and not executable,
  and the alias of the writable sections (`_rodata_end` to `_kernel_end`) is
  unmapped in the kernel page table on the boot CPU before the other CPUs
  start, so once each CPU has switched to that table kernel data has one
  address, the slid one. Each step is read back from the page table
  (`vmm::verify_wx`, `verify_no_exec_outside_image`, a walk of every data-alias
  page); a failed readback prints a `FAILED` line, writes a `BootChain` refusal
  record and halts the boot. Kernel text is written only through
  `text_poke` (static keys, livepatch): a one-word write through a read-write,
  non-executable alias that is unmapped again after it.
- **Ring-3 W^X.** The ELF loader maps a segment with `PF_W` read-write and
  never executable (an `RWX` header maps read-write, `seg_perms`), and with
  Kconfig `ELF_REFUSE_EXEC_HEADERS` (default `y`) it refuses an executable
  segment that maps the ELF headers. The map calls refuse `PROT_EXEC`. The one
  path that makes anonymous memory executable is `DOMAIN_MODULE_MAP_X` (only
  with Kconfig `AZ_MODULES`, `crates/core/syscall/src/module_ops.rs`): it flips
  a native module's relocated text from read-write to read-execute after
  `DOMAIN_MODULE_VERIFY` checked the file's signature, and only if the text is
  the one the signed record binds.
- **Kernel access to user memory.** Outside an explicit `UserAccess` window the
  kernel faults on a dereference of a user address (the copy routines of
  `crates/core/sched/src/process.rs` translate the address and reach the frame
  through the kernel's RAM map, which these bits do not cover):

| ISA | Mechanism | Kconfig (default) |
|-----|-----------|-------------------|
| x86_64 | `CR4.SMEP`, `CR4.SMAP` (window: `stac` / `clac`), and `CR4.UMIP` against ring-3 `SGDT`/`SIDT`/`SLDT`/`SMSW`/`STR`, set on each CPU | `X86_SMEP` (`require`), `X86_SMAP` (`require` on the Hardened, Separation and Confidential postures, `probe` elsewhere), `X86_UMIP` (`require` on the same postures, `probe` elsewhere) |
| aarch64 | `PSTATE.PAN`, set on every exception entry (`SCTLR_EL1.SPAN` clear) | `A64_PAN` (`require` at Armv8.1 and above, `probe` at 8.0, where it is enabled on cores that have FEAT_PAN) |
| riscv64 | `sstatus.SUM` clear (the boot value; only `UserAccess` sets it) | none |

- **Heap hardening.** Every build has obfuscated slab free-list links with a
  check on every pop and free, and safe unlink on the slab and buddy lists; a
  failure panics. `ALLOC_RANDOM` randomizes slab
  carve order and buddy list order (default `y`, `n` on certifiable and
  separation-static builds). The ring-3 allocator's quarantine, free-chunk
  poison and randomized placement (`USER_ALLOC_QUARANTINE_KB`,
  `USER_ALLOC_POISON_FREED`, `USER_ALLOC_RANDOMIZE`) are on for every
  `SECURITY` posture but `general` (the fallback default when no preset picks
  another); its guard pages around every block and large allocation are in
  every build. The addresses a program unmaps wait in a quarantine before they
  are handed out again (`MM_VA_QUARANTINE_MIB`, 4 MiB in `general` and 16, 32 and
  64 above it), so a stale pointer to unmapped memory faults meanwhile; with no other
  address left a map gets them early, or is refused from the Separation level on (`MM_VA_EARLY_REUSE`)
  ([memory.md](memory.md#addresses-given-back)).

## DMA

Source: `kernel/src/boot/dma.rs`, `crates/drivers/iommu/src`,
`config/subsys/Kconfig.drivers` (`IOMMU_*`), `config/axes/Kconfig.personality`.

A bus-mastering device is not confined by the capability model. The IOMMU
drivers (`IOMMU_RISCV`, `IOMMU_SMMUV3`, `IOMMU_VTD`, `IOMMU_AMDVI`) are on by
default where the ISA has PCI and the firmware describes a unit
(`IOMMU_BYPASS` opts out); `IOMMU_RISCV` is off on the VisionFive 2, whose
JH7110 has no unit, and `IOMMU_SMMUV3` on the Raspberry Pi 5, whose BCM2712
has no SMMUv3. The boot gives each function whose driver maps all
its DMA through its domain (virtio-net/gpu/snd over PCI, e1000e, igc, xHCI,
and NVMe and AHCI with `IOMMU_STORAGE_TRANSLATE`, on wherever an IOMMU unit is
selected) a translating domain of its own, with its own cache tag, up to
`IOMMU_DOMAINS` of them. A function no kernel driver binds is blocked
(`iommu_init`), and so is one whose driver gave up or did not take it
(`iommu_settle`, after every PCI driver had its turn), such as a second NVMe
controller.

Where a unit is up, a function the boot cannot confine is blocked, in every
posture: one past the
`IOMMU_DOMAINS` pool or whose domain could not be made, one whose driver hands
the device physical addresses (NVMe or AHCI without `IOMMU_STORAGE_TRANSLATE`),
and a bound one whose driver never enabled its domain. A blocked function whose
driver maps all its DMA is not probed. `IOMMU_BYPASS` is an explicit choice that
only the General posture offers: every function is in pass-through. It is the only way out of the block, for all functions at once. Where there
is no unit, storage controllers are handed physical addresses and PCI DMA is
not confined: `DEVICE_FAIL_CLOSED` (on by default in the Hardened,
Separation-static and Confidential postures) then decides what may master the
bus, and without it (the General posture) every function passes and each one
left mastering is recorded.

The signed topology can name functions that the boot cannot confine and so
blocks, to let them through: one `[device_allow.NAME]` row each, by
vendor and device id and by route from the root complex, never by bus address
alone (a function plugged in later can take that address). The kernel passes
the function only when the row matches both, the function is not a bridge or
a root port, and its IOMMU group holds no function the rows do not name. A
build without Kconfig `TOPOLOGY_DEVICE_ALLOW` takes no such row
(`device-allow-not-on-certifiable`). Each function let through is recorded.

The topology comes from a volume, after the PCI bring-up. So the bring-up blocks
such a function first, and the rows are judged once, when the signed topology is
installed and before any task runs (`kernel/src/boot/pci_allow.rs`). A function
let through then has its driver probed again; if the driver does not take it, it
goes back to Block with its bus master off. A row changes nothing for a function
that a driver already has, nor for one blocked for another reason than having no
unit or no domain of its own. It cannot serve the controller of the volume the
topology is read from: that one is needed before the topology is known, and it
needs a unit that confines it. When a row names a disk controller and the start
found no disk, the console says so. The measured count of confined and unconfined
functions is taken before the rows are judged; the rows are in the measurement of
the topology.

Where a unit confines, and with `DEVICE_FAIL_CLOSED` without one too, the boot
also clears Bus Master Enable in the
Command register of every PCI function (other than the IOMMU's own) before the
first PCI driver binds (`close_masters`). Only a bridge header keeps the bit
(header type 1, PCI-to-PCI, and type 2, CardBus, which forward their
secondary bus's DMA); a host bridge or any other bridge-class function with a
type 0 header is cleared like an endpoint. A device
the firmware left mastering issues no DMA until its driver enables it. After
every driver had its turn it clears the bit again on each function the IOMMU
does not hold or, where no unit is up, on each function no driver bound;
under `IOMMU_BYPASS` the machine is judged as one with no unit. The only code that drives a device before
the first clearing is the MSI-X self-test of `BOOT_SELFTESTS` (cargo feature
`boot-selftests`), which maps its rings through the DMA domain of the
virtio-net-pci function it tests; the option depends on a development build
and is off by default, so a release or certifiable build compiles no such code.

Each function kept off the bus leaves a `dma-gate` decision record (verdict
Refuse), and so does each one left mastering it with nothing to confine it
(verdict Admit), readable with `why` (see
[observability.md](observability.md#decision-records)): one for every
function whose bus mastering the boot cleared, and one for every function the
IOMMU placed in `Block` or failed to. Its subject is the function's requester
id; its words are the gate (0 bus mastering cleared before the drivers bind, 1
after they settled, 2 placed in `Block`, 3 left mastering), the reason code (`azos_iommu::Why`,
0 for the other gates) and the standing (an IOMMU unit is up, the unit holds the
function, a driver bound it; 0 for gate 2).

The hardware bus refuses to hand ring 3 a device window, of any bus, that
overlaps memory: the kernel image, every bank of RAM the firmware names, and
what the firmware keeps for itself (the reserved regions of a device tree, the
ACPI tables and the RAM a PC's firmware took). Nor one that shows the screen
the firmware set up, where the kernel's console and its trusted line are: a
graphics card whose window holds it is granted to no row. If that list cannot be read to
its end, or `HWBUS_PROTECTED_RANGES` cannot hold it, ring 3 gets no device
window, in every posture, said at boot.

A PCI function with no native kernel driver is placed in `Block` wherever a
unit is up and its bus mastering is cleared as above; under `IOMMU_BYPASS` it stays in pass-through, bound to no driver, and
loses its bus mastering with `DEVICE_FAIL_CLOSED`. A ring-3 driver server reaches only
the memory it maps with `DEVICE_DMA_MAP`, behind a translating IOMMU domain
(`ring3_domain`). For a device no IOMMU confines (no unit, a virtio-mmio or
device-tree device) the map is refused while `DMA_RING3_WITHOUT_IOMMU` is off,
its default and the only value outside the General posture; under `IOMMU_BYPASS`, with the unit up, a PCI device gets no
domain and the map is refused whatever that option says.

The AMD-Vi `Block` mode (`encode_dte`) is an entry with `V` and `TV` set,
`Mode` 4 (the depth of its tables) and a root that points at a page of zeros,
with no read or write permission: any DMA walks the zero root and takes an
`IO_PAGE_FAULT`. An all-zero entry (`V` clear) passes DMA untranslated, and
QEMU passes an entry with `Mode` 0 through, so the boot writes the blocking
entry into every slot of a fresh table, and a change of entry goes through it,
never through zero.

## USB device admission

A USB device names its own class, and nothing it says about itself is trusted. Before the USB core offers an interface to any class driver (HID, mass storage, CDC serial and network, UVC, SMSC95xx) it asks `azos_usb::admit::Admission::decide`, which follows the signed topology's `[usb.NAME]` rows (`vid`, `pid`, `class`, `port`, `authorize = "allow" | "deny"`): the first row whose selectors all match the device's ids and the interface's class decides, and an interface no row matches is refused. A row may also name the root port the device hangs below (`port`, 1-based), which is how a board's on-board devices are admitted: the topology builder's default rows admit the Raspberry Pi 3 B's LAN95xx (`vid` 0x0424 on root port 1, with `USB_SMSC95XX`), and a device the user plugs in needs a row of its own. `class` is the interface's class, never the device's, so a CDC network function needs rows for classes 2 and 10 (or a `vid`/`pid` row). With no row at all the build decides (Kconfig `USB_ADMIT_WITHOUT_ROWS`: development builds of the General posture admit, every other build refuses; no verified topology counts as no rows). More rows than the core holds admit nothing. A refused interface is never offered to a driver, so an unadmitted keyboard types nothing into the console, an unadmitted stick is never mounted, an unadmitted network function is never registered (and never runs DHCP), and an unadmitted camera is never a frame source. Hubs belong to the core and need no row. Device-scope watchers (the introspection lister) are offered every device but hold no interface: their claim can read descriptors and status and cannot open a pipe or send any other request, so they are not gated. The HID driver then applies its own checks (`USB_BIND_MAX_TIER`, `USB_HID_REFUSE_COMPOSITE`, `USB_HID_ADMIT`) on top.

**A keyboard plugged in after boot types a code first (Kconfig `USB_HID_CONFIRM`).** An allowed vendor and product id proves nothing: a device that types commands copies them. The first keyboard found within `USB_HID_BOOT_MS` of the USB host's start needs no code, unless the machine asks about devices no row names (`USB_APPROVE`, below) and no row names it. Every other one is asked (`azos_usb::confirm`): the trusted screen shows six random digits, and until they and Enter are typed on that device its keys are dropped (`azos_usb_hid::guard`), before the keymap, so it can neither hold a modifier under the user's keys nor press the Secure Attention chord. The check stands in the kernel after the driver, so a driver in ring 3 passes it too: the driver says which interface an event came from, and an event of an interface it did not announce is dropped. A pointer's events are never held. One code serves every interface of the device, and one device is asked at a time. The code is compared by key, so the layout does not matter. A wrong code brings a new one, and so does the code typed on another device that is not let in; the third wrong code in a row typed behind one root port, counted across a replug and over every device of a hub there, refuses the device, and no code is shown for that port for a minute, twice as long after each further refusal. Other ports are still asked: the next device is the one behind the port asked longest ago, and behind one port the one that came first. The screen names the controller and the root port (`USB 0, port 3`). A device that does not answer within `USB_HID_CONFIRM_S` is refused. A CDC-ACM device plugged in after boot that `USB_CDC_CONSOLE` would make the console is asked in the same way: until then it gets no output and its bytes are only the code.

A device that has keys and cannot type digits, such as a presenter, is let in by a signed `[usb.*]` row that names its `vid`, its `pid` and class 3 (a clone of that device passes too; `port` narrows it), at boot in every posture and later with `USB_HID_TRUST_NAMED`, or by typing the code with Ctrl and Alt held on an accepted keyboard (USB, PS/2 or virtio-input, `azos_drv_input::vouch`), which lasts until it is unplugged; those digits reach no program. The code typed there without Ctrl and Alt has reached one, so a new code takes its place and no attempt is counted. Typed on another device that is not let in, it costs an attempt. Trust ends when the device leaves its port. A reset of the controller enumerates every device again: one on a root port whose connection never changed, and that comes back within half a second with the same ids, stays trusted; behind a hub nobody can tell, so that device is asked again. A code is drawn only from a seeded generator and is never printed to the console, the kernel log or a record. The kernel shows it (`trusted_screen` in `kernel/src/boot/usb/gate.rs`) on the trusted plane (`azos_fb::trusted`, Kconfig `HMI_TRUSTED_PLANE`): lines the kernel draws over the console or the compositor's picture, which every frame and every console line is drawn around. On a machine with no screen that can show it, it goes to the board's UART alone, past the kernel log, the screen mirror and the USB console, for whoever sits at the serial console or its management controller; `HMI_TRUSTED_SERIAL` sends it there too when there is a screen. With neither the device is refused: an administrator names it in a signed row (above General, for a device present at boot), approves it (`USB_APPROVE`), or, on a machine without `USB_APPROVE`, restarts it with the device plugged in. Not covered: a pointer can move and click, and without `USB_APPROVE` a device already plugged in at boot can pass for the machine's keyboard. With it, so can one plugged in within `USB_HID_BOOT_MS` that copies the ids of a device a signed row admits: the console says so at each boot of a machine with such a row, and `USB_HID_BOOT_MS=0` asks every device for the code, which needs somebody at the machine after each start. `USB_HID_TRUST_NAMED` (on under General, off above it) lets a device a row names type whenever it is plugged in, for a machine with nobody to read a code; whoever reaches a port can then type with copied ids at any time, a row that names its `port` leaves that one port, and above General each boot names the option among those below the level.

A row may name the controller it is about: `hc = "pci:02.0/00.0"`, the device and function of each step from bus 0, or `hc = "mmio:0x1f00200000"`, its registers. The console says each controller's at boot. A bus number is not taken, because one more card changes it. Without `hc`, a row with a `port` means the first controller: on any other it admits nothing, and a refusing one refuses that port there too (`Admission::beyond_first`). A row with neither holds on every controller. Each controller's DMA reaches its own buffers only: a class driver's memory is mapped for the controller its device is on.

**A device no row names waits for an administrator (Kconfig `USB_APPROVE`, the default in the Hardened posture but for the firmware preset, which refuses such a device).** Such a device gets its address and is read as far as its name (`azos_usb::usbcore::approval`): its device, BOS and configuration descriptors, its maker and product strings, and a disk's serial number. It is not configured, so none of its functions works, no driver has it, and no command or block of a disk is sent or read. It stays so until an administrator answers or it leaves. The console says that it waits and what it can do. `usb/hcN/devN` in the public inspect tree shows its class, its speed, its port and how it stands (`standing`), and nothing that names it. The view `inspect.usb` has what a person is asked about: what it can do (`functions`), its vendor and product numbers, its maker, its name and the number (`claim`) the answer names it by; its serial number is not shown. Only the rows of `TERMD.ELF`, `LOGIND.ELF` and `SSHD.ELF` may hold that view (neverallow `usb-names-named-rows`), and the built-in topology gives it to the terminal server and, with `SSHD_USB_APPROVE`, the SSH server. The maker and the name are the device's own words. `functions` comes from the class of each of its interfaces, which is what a driver is chosen by, and what can type stands first: `keyboard`, `input that may type` (any other HID interface, since its report descriptor is not read yet), then `serial port`, `network`, `storage`, `camera`, `audio`, `other`. A device with a function some row admits is not asked about, a function a row refuses stays refused after a yes, and with more rows than the core holds nothing is asked.

An administrator answers at the console. Ctrl+Alt+Del (or `^]` on a serial line) ends the open session and then shows the first device that waits: what it can do in the kernel's words, the controller and the port it is on, and what it says it is, in quotes. The terminal is reset and cleared first, so nothing a program left there stands beside the question. The answer is `yes`, `no` or Enter for later, and the next device follows, then the login prompt; a `yes` or a `no` also takes an administrator's name and passphrase. Only the letters of `yes` and `no` show there: at the first other byte, such as in a name and passphrase typed from habit, nothing more is shown and the question is asked again. One prompt asks about up to 15 devices, says so when more wait, and goes on to the login; an answered device makes room for another at the next prompt. After Enter or an answer the devices on other ports come first (controller and root port), so one that leaves and comes back does not keep the others from being asked about. After a `yes` the prompt says that the device is read once more and works if it is still the same: whether it does is on the console and in the records. The terminal server (`TERMD.ELF`) draws it and reads the device's description from `inspect.usb`, which its row grants only with `USB_APPROVE`; it cannot answer. The login service passes the answer on and reads nothing of the device.

The answer is `keys.device_answer(device, yes, credential)`, for the login service and, below, the SSH server. It spends the one-shot grant of a login made just before it, so the passphrase is given again for each answer and opens no session. The user must be an administrator: a `[login.NAME]` row with `admin = true` whose account the device holds, or the user the device made (`CONSOLE_FIRST_USER`) while no row lists a login. Another user's answer is refused and recorded, and so is one with no login before it. An administrator's answer is recorded when it is given, also when the device leaves before anything comes of it. After a yes the device is read again on the same address, and only one that reads as it did is configured and offered to the drivers; another is refused. The number belongs to one device in one plug, so an answer never reaches a second device with the same ids and names, nor the same one plugged in again. An approval holds until the device leaves its port or is reset, a reset of the controller included: nobody can tell then that it is the same device, and it is asked about again. A refusal holds as long. On a contained machine the operation takes no yes, at the console or over SSH, and a no as always: only the code lets a keyboard in (below). Nothing is remembered: for a device that must always work, or for many machines, sign `[usb.NAME]` rows, which are followed without a question.

**The answer over SSH (Kconfig `SSHD_USB_APPROVE`, on in the server preset with `USB_APPROVE`).** On a machine with no screen an administrator who came in with their key types `usb` in the interactive session: it lists the devices that wait, with the kernel's words for what each can do and the device's own in quotes. `usb allow N` or `usb refuse N` answers for one of that list and asks for the user's passphrase, which is not shown. The kernel checks the key and the administrator itself; for which device it is, for the answer and for the passphrase it relies on the SSH server to pass on what the person typed. The passphrase it is given must be that user's, checked as the console login checks it. Wrong ones over SSH have their own count: `LOGIN_MAX_FAILURES` in a row lock this answer for `LOGIN_LOCKOUT_S` seconds, the console login still opens, and a good login there does not clear that count. So the key alone answers nothing. The answer cannot arrive with the connection either: a command given to the client, or a session with no terminal, has no `usb`. Typed ahead is what reaches the server after the `usb allow N` line and before it prints the question for the passphrase, and what reaches it after the Enter that ends the passphrase and before it prints the answer: it is dropped, neither shown nor run as a command. The server prints each when it has read all that came; what is still on its way then counts as typed after it. A device that types cannot approve itself: until it is let in, its keys reach no program. The record has the administrator's row and says that it was over SSH. A right passphrase opens no session and is no `login` record here; about a device that left or no longer waits, it leaves a refused `usb-authorize` record. A wrong one is a refused one with method 10. Without the option the SSH server's grant has no such operation, and the never-allow rule `keys-grant-masked` refuses a signed row that adds it.

A keyboard no row names always types the code of `USB_HID_CONFIRM`, also when it was present at boot and also after an administrator approved it, and so does an approved serial console. While no keyboard is let in (USB, PS/2 or virtio-input) and a code can be shown, the boot protocol keyboard function of such a device goes to the HID driver without waiting for an administrator, and the code decides; the device's other functions stay refused. That also holds for a waiting keyboard when the machine's keyboard is unplugged. It never takes the place of a keyboard a row names, which works from boot whichever came first. Where no code can be shown it waits for an administrator like any other device. So does one whose code only the board's UART showed, on a machine with no trusted screen, when nobody types it in `USB_HID_CONFIRM_S`: it is refused with a record, loses its driver and its open endpoints, so nothing more is read from it, and waits in the place it has, with another number (`claim`). On such a machine, and only there, the approval stands in for the code. Where the trusted screen showed the code, and after a wrong code, the keyboard stays refused until it is plugged in again.

**A contained machine lets in a keyboard, by the code, and by nothing else.** The kernel draws the code, shows it on the trusted screen and on the board's UART, and compares it, with no service in between, so it works while calls to services are refused. The boot protocol keyboard function of a device that comes while the machine is contained types the code also when it was there at boot, when a row names it, when an administrator approved it before, and beside another keyboard; one that waits for an administrator when the containment begins is asked then. An accepted keyboard with Ctrl and Alt held types it too. What such a function reports beside keys, a pointer's movement for one, is dropped until the device leaves. Every other function that comes while the machine is contained is refused with a record, also one a signed row names, and stays out until, after the containment, the device is plugged in again or its controller is reset. What worked when it began goes on, also over a reset of the controller if the device stays on its root port with the same functions. All of this holds in every posture and also with `USB_HID_CONFIRM` off, which says only what a machine that is not contained does; where neither a screen nor the UART can show the code, the keyboard is refused and the console says why. A UART the board wires to another device, such as a companion computer (Kconfig `UART_CONSOLE_WIRED`), is no place for a code, contained or not: on a board with that UART alone no keyboard is let in until the containment ends. The prompt at the console and the SSH server's `usb` tell an administrator whose yes is not taken where this build shows the code, or that it shows none (`azos_login::CodePlace`). A keyboard no row names is refused as always on a build without `USB_APPROVE` whose rows admit no such device.

- With the HID driver in ring 3, a driver that starts or restarts while the machine is contained cannot map its region: it says so on the console and waits, and no USB keyboard works until the containment ends.
- After a reset of the controller on a contained machine, every device behind a hub is refused but a keyboard, which types the code: nobody can tell whether it left its hub.
- A contained machine asks a keyboard once: if nobody types the code in `USB_HID_CONFIRM_S`, the keyboard is refused, and gets another code when it is plugged in again.
- The code shows that whoever types can read the screen or the serial line, not that it is a person. A dock or a monitor that carries the picture and is a keyboard too sees the code it is asked for, and so does a management controller, which has the machine's screen or serial line and a USB keyboard of its own.

Every decision is a record of the rule `usb-authorize` (subject: `controller << 8 | root port`; numbers: vendor/product, the interface's class triple, the reason). Core reasons: 4 a row admits, 5 a row refuses, 6 rows exist and none matches, 7 no rows and the build refuses, 8 no rows and the build admits; reason 9 a port is left alone (below); reasons 0 to 3 are the HID driver's; 10 to 17 are the code's (10 it is on the screen, 11 it was right, 12 no right code, 13 the first at boot, 14 no code can be shown, 15 a row names the device, 16 let in from an accepted keyboard, 17 trusted before a reset of the controller); 18 to 26 are the approval's (18 it waits, 19 approved, 20 refused, 21 it could not be read again, or not as the device that was asked about, 22 the machine's only keyboard, 23 the approval ended, 24 the answer came from a user who is no administrator, 25 an administrator over SSH gave a wrong passphrase, or one while that answer was locked, 26 the machine is contained: the function came since and is no keyboard, or a yes was not taken; bit 32 of the second number says that the answer came over SSH), whose topology row is who answered: the account's `[login.NAME]` row from 1, or 0 for nobody and for the user the device made.

Enumeration is a state machine (`usbcore::job`): the host's service turn never waits for a debounce, a port reset or a descriptor, so other devices' transfers go on, and one device is enumerated at a time because each answers at address 0 first. A device that never takes its address is taken off the command ring (xHCI Command Abort) and counts against its port; it does not reset the controller, whose resets are few. A reset of the controller halts it at once and then goes on in steps too. Each physical port (root port plus route string) has a failure budget: a failed bring-up delays the next attempt on that port (1 s, then 2 s), the third failure in a row leaves the port alone for 30 s with a record, and a connection held back this way is tried again when the delay is over. A device that comes up clears its port's count, a hub that does not answer for its ports is dropped when its own budget is used, and the records of the ports below a removed hub go with it. The table holds 16 ports; a full table replaces the entry whose delay ends first, so a port being ignored is not forgotten for a newer one. Other ports are unaffected, and a control transfer that gets no answer is waited for in 1 ms sleeps after the first millisecond of polling.

## Secure boot and signed artefacts

Source: `crates/core/ota/src/secure_boot.rs`, `crates/core/ota/build.rs`,
`crates/core/ota/src/update.rs`, `crates/core/topology/build.rs`,
`crates/core/topology/src/verify.rs`, `crates/core/topology/src/signed.rs`,
`kernel/src/boot/ota.rs`, `kernel/src/boot/config_auth.rs`,
`crates/core/pkg/src`, `crates/core/crypto/src/sig.rs`, `tools/sign/sign_ota.py`,
`tools/sign/sigalg.py`.

Every artefact below carries a signature, verified before its bytes are
interpreted, with two build-time exceptions: the kernel image is verified by
the kernel it already is, and refused only with `SECURE_BOOT_ENFORCED`; and the
OTA receiver installs an image with no usable signature unless
`secure-boot-enforced` is compiled in. The signature algorithm is Ed25519.
Every signed format names its algorithm by a 16-bit id (1 Ed25519; 2 and 3 are
reserved for ML-DSA-65 and SLH-DSA-SHA2-128s, which no build verifies) and
carries a signature of that algorithm's length; a device accepts only its own
algorithm, and refuses a file naming another before its signature is looked at.
The embedded keys and every signature slot (read buffers, the update manifest)
are sized for it (`azos_crypto::sig::KEY_LEN`, `SIG_LEN`), so a post-quantum
scheme is a new `SigAlg` with its verifier, not a new format. The artefacts below
rest on two trust anchors, deliberately separate keys; a third, the break-glass
key, verifies no artefact:

- the **firmware key**, embedded by `crates/core/ota/build.rs` from
  `prod_pub.bin` in the `keys` directory of `tools`, a file that is not kept in the repository (override
  the path with `PROD_PUBKEY_PATH`) into the section
  `.secure_boot_pubkey` as `SECURE_BOOT_PUBKEY`. If no key file exists the array
  is all zeros, which the kernel treats as "no trusted key". A bare-metal build
  whose `KCONFIG_CONFIG` selects `BUILD_TYPE_RELEASE` or `BUILD_TYPE_CERTIFIABLE`
  fails if the key is the test key (`test_pub.bin` in the `keys` directory of `tools`, compared
  by its bytes). `make build` of a `BUILD_TYPE_DEV` configuration for QEMU (`BOARD_QEMU`) that enforces secure
  boot (every posture above General does) names the test key in `PROD_PUBKEY_PATH`
  and signs a slot image, `KERN_A.BIN` and `KERN_A.SIG`, into its system volume
  with the test private key, so that image verifies and boots in QEMU; the slot
  file is a fixed payload, since QEMU loads the kernel itself (with `X86_BOOT_EFI` it is
  the kernel the EFI application carries, which the boot looks for in the slots);
- the **topology key**, embedded by `crates/core/topology/build.rs`
  (`TRUSTED_PUBKEY`). It comes from `TOPOLOGY_PUBKEY_PATH`, or from the
  `dev-key` feature (a test key; the kernel's `qemu` feature enables it). The
  build fails if neither is given, and a bare-metal build whose
  `KCONFIG_CONFIG` selects `BUILD_TYPE_RELEASE` or `BUILD_TYPE_CERTIFIABLE`
  fails if the key it would embed is the test key (ring-3 programs built with
  `dev-key` and no `KCONFIG_CONFIG` keep it). An all-zero key makes every
  signature check fail closed;
- the **break-glass key**, a key of its own whose private half is kept offline.
  It verifies break-glass certificates and nothing else, no other key verifies
  one, and the build refuses it when its bytes equal another embedded key
  ([Break-glass repair](#break-glass-repair)).

| Artefact | Format | Verified by | Key |
|----------|--------|-------------|-----|
| Kernel image of a slot | `RSIG` sidecar file (`KERN_A.SIG`, `KERN_B.SIG`, `KERN_R.SIG`): magic, algorithm id, signature length, id of the signing key, payload size, firmware version (48 bytes), then the signature (64 bytes for Ed25519, 112 bytes in all) | `secure_boot_verify_slot_detailed` at boot with `BOOT_SLOTS` | Firmware key |
| Whole-system update | Manifest `AZUM` with per-part SHA-256; the head names the algorithm and the signature's length ([update.md](update.md)) | `update::verify_set` at stage and again at switch | Firmware key |
| Livepatch blob (Kconfig `LIVEPATCH`, default `n`) | `RSIG` + `APCH` payload ([update.md](update.md)) | `kernel/src/boot/livepatch.rs` | Firmware key |
| Native driver module (Kconfig `AZ_MODULES`) | `NAME.AZ`: `RSIG` (domain tag `azos-rsig-amod-1`, `fw_version` the module's rollback epoch) + binding record + object ([drivers.md](drivers.md#native-modules-az)) | `azos_azmod::kernel_verdict`, `DOMAIN_MODULE_VERIFY` | Module key: the genesis entry of the module role of the key set; never the update, topology or root key |
| Topology | `CAPS.TOM` + `CAPS.SIG` (a `DSIG`: magic, algorithm id, signature length, the signature over the file bytes); `CAPS.TOM` binds `SCHED.TOM` by SHA-256, plus this device's id and a counter | `azos_topology::signed` | Topology key |
| Configuration | `CONFIG.INI` + `CONFIG.SIG` (version 1: names the algorithm, a device id and a counter) | `kernel/src/boot/config_auth.rs` | Topology key |
| Inference policy file | `POLICY.SIG` sidecar (`DSIG`); the `.MBL` model bundles carry their own signature and are always verified | `userspace/services/infsrv` | Topology key |
| Application package | `.azpkg` container `AZPK`, signed message with domain tag `azos-pkg-v1` | `azos_pkg` in `pkgd` and in the kernel's boot-time apply | The signer table of the signed topology |

**Kernel image.** The signature does not cover the raw image. It covers a
58-byte manifest, the domain tag of the payload's kind (`azos-rsig-kern-1`; a kernel for the recovery slot is `azos-rsig-reco-1`, a livepatch `azos-rsig-lpat-1`, an x86 microcode update `azos-rsig-ucod-1`), the algorithm id, then
`fw_version || payload_size || sha256(image)`, so the version
is inside the signature (the anti-rollback floor trusts it) and the image is
hashed in a stream and never needs to be resident. The sidecar's signer id
(`sha256(algorithm || public key)`) must equal the embedded key's; a mismatch
is rejected whether or not the signature is mathematically valid. The result is `BootTrust::Verified`,
`Unverified` (no sidecar, or no trusted key) or `Failed`, with a
`BootTrustReason`. The comparison uses constant-time equality. The recovery slot takes only a signature for that
role, and no other slot, update or transfer takes one: the reason is then `WrongRole` ([update.md](update.md)).

The kernel checks slot images only with `BOOT_SLOTS`. With `IMAGE_TRUST_LOADER`
it relies on the loader for the kernel image. With the compile-time feature
`secure-boot-enforced` (Kconfig
`SECURE_BOOT_ENFORCED`; no runtime flag can relax it), `kernel_main` verifies
the running slot before SMP bring-up and refuses to continue unless the result
is `Verified`. Before halting it tries to steer the next boot to the recovery
slot, and only when that slot's own signature verifies and the steer read back
off the volume, so this cannot become a reset loop. It also verifies the slots
it is not running and records a failing one as unfit, so a later rollback will
not select it. With slots enabled and enforcement off, verification still runs
and the state is printed, and boot continues. The OTA receiver
(`crates/core/recovery/src/lib.rs`) refuses a staged image whose signature is
present and does not verify on every build, and one with no usable signature
(no sidecar, or no trusted key) when `secure-boot-enforced` is compiled in or
Kconfig `OTA_SIG_MANDATORY` is on; otherwise it installs it with a warning. The
boot gate does not read `OTA_SIG_MANDATORY`: the build refuses
`SECURE_BOOT_ENFORCED=y` with it `n` (`crates/core/limits/build.rs`), so the
install is never looser than the boot, and it is exported to the companion.

**Topology.** `CAPS.SIG` is verified before any byte of `CAPS.TOM` is
interpreted. One signature covers both topology files: the verified
`CAPS.TOM` names the SHA-256 of the `SCHED.TOM` it was signed with, this
device's id and a counter. Only after the hash, the device and the counter
floor (sector `TOPOLOGY_FLOOR_SECTOR` of the reserved tail; both always
checked) pass is
`SCHED.TOM` parsed, then the rows. The result is then admission-checked
(deadlines, real-time band, memory, `neverallow`); a topology refused at any
step is never published. The counter floor rises at boot-good, except for a file whose signed
binding says `floor_now = true` on a build that honours it (`TOPOLOGY_EARLY_FLOOR`, on by default
from Hardened up): that floor rises at admission, and every such decision is recorded. Policy for a missing or invalid topology is Kconfig
`TOPOLOGY_SOURCE` and `TOPOLOGY_INVALID`: on `BOARD_QEMU` (signed if present)
a deleted set, and by `TOPOLOGY_INVALID`'s default a refused one, boots the
built-in topology, which may grant more than the signed one; every other board
requires the signed set. A partial set (some of
the three files present) is a refusal, not an absent set.

**The operator's key.** On a robot the `[operator]` section of the signed topology names the only key
that releases a latched emergency stop. **A signed robot topology without that section boots and
refuses every release**, in every build that takes no unsigned key: the stop then lifts only with a
new signed topology that names one. `topo_emit`, which writes the signed set, warns when a robot's
topology has none; nothing refuses it later. The first key is pinned and a different one is refused, unless the
section declares a change that the pinned key signed for this device or, when that key is lost, that the topology key
answers for, and that the new key signed as well ([effects.md](effects.md)). `tools/sign/operator_handover.py` writes that section.

**Configuration.** `CONFIG.INI` decides, among other things, whether the kill
switch is armed and whether the OTA listener starts, and it lives on a volume
that is also exported over USB mass storage. It is loaded only if `CONFIG.SIG`
v2 verifies for this device's id with a counter no lower than the floor in the
device record (reserved tail sector 2). If a signed configuration was accepted
here before and its authority is now gone (file or sidecar deleted or changed,
an older counter, another device's sidecar), the kernel falls back to factory
defaults and latches the e-stop with a durable record, so deleting the sidecar
does not leave a provisioned machine unconfigured.

**Packages.** A package is images plus a manifest of what they ask for, signed
by their author. The signer table is the `[signer.NAME]` sections of the signed
topology, so a package cannot add a signer for itself, and a device with no
signer admits no package. A signer's ceiling (`warrants`, `classes`, `rt`,
`mem_pages_max`, `auditor`) bounds what its packages may ask for; who a package's row
acts as is its class's to say. What keeps a Domain apart from its neighbours is not a
package's word either: the kernel gives its rows a `trust_class` of the signer's own, never one
of the topology's, and always `time_protection`; it refuses a `trust_class` in the row, a
`partition_id` another row holds, a `cpu_weight` above 100 and a `kmem_kib` above what the
signer's `mem_pages_max` allows (step 13, `warrants`). No protection of the platform may live
in a package: a package is never `required`, and a machine that loses its packages stays up
without them. No metadata or row is
interpreted before the signature verifies; the package rows are judged by the
same admission as a signed `CAPS.TOM` (`neverallow` included); a package cannot
hold `[operator]`, `[pipeline]`, `[class]` or `[signer]` sections, replace an
existing row, or name a file other than a `.ELF` in the volume root. The
signature algorithm is a field of the container (`azos_crypto::sig::SigAlg`);
an id other than the device's is refused; a package also carries the security epoch it was
signed against and is refused below the device's epoch floor. The installer
(`userspace/services/pkgd`) verifies, admits and stages on the package volume
(Kconfig `PKG_VOLUME`), whose tree the built-in topology grants to it alone;
its verdict is not a trust anchor, since the volume it stages on is writable by
others. The kernel applies what is staged at boot, before anything starts
(`crates/core/ota/src/pkg_apply.rs`): it verifies and admits every staged package
again against the signed topology, merges the rows into the candidate topology
before the kernel's own boot admission, and writes the programs to `APPS/` on
the staging volume after a snapshot. The boot is a trial: confirmed by the next
boots, or rolled back to the snapshot with the packages removed and a refusal on
record, by the same attempt count as an A/B slot. Every apply and every refusal
is a `PackageInstall` decision record.

### Update key rotation and what it does not cover

A release build with A/B slots carries a key set (`KEY_ROTATION`, [update.md](update.md)): the
embedded update key plus keys added, retired or revoked by records signed by an offline root key,
which a release image must embed (a release build with the rotation and no root is refused). A
revoked key stays revoked only as long as the floors that hold it: with a TPM they also live in
NV indexes that only rise (`OTA_FLOOR_TPM_NV`, the default there); with BOOTMETA alone, whoever
can write the volume can write an older record back, and the boot records `key floor:
bootmeta-only` (`hardening-fallback`). There the notice that a record of the chain is new since the last boot
is no evidence either: whoever can write the volume can also raise the number the boot compares with, and the
notice does not come. Three channels stay outside the revocation: microcode is
applied against the embedded key at every boot, the ring-3 package stager (`pkgd`) verifies with
its own embedded key, and the topology, package and index keys are separate roles; a retired
update key is therefore not "revoked" for them. The record parser runs at every boot over the
bytes of the volume and is fuzzed (`tests/fuzz/crypto-fuzz`, `keyset_record`).

## Crypto primitives

Source: `crates/core/crypto/src`.

The crate is `no_std` and has no allocation. It holds the protocol code; the
primitives come from one source each, the vetted RustCrypto crates the ring-3
TLS/QUIC provider links (`sha2`, `hmac`, `hkdf`, `chacha20`, `poly1305`,
`chacha20poly1305`, `aes`, `ctr`) and `curve25519-dalek` / `ed25519-dalek`, all
`default-features = false`. No other crate names them: outside this crate a
dependency on one, a path through one or a `#[path]` include of this crate's
files fails `tools/lint/crypto_source_lint.py`, whose baseline
(`tools/lint/crypto_source_lint.baseline`: today the ring-3 TLS/QUIC stack and
the limits crate's build script) may only shrink. On bare metal they run their portable backends:
the crates' run-time CPU detection (`cpufeatures`) answers false for
`target_os = "none"` unless a feature is enabled at build time, and no kernel
build enables a SIMD target feature (the kernels are soft-float). Checked by
disassembly: `azos_crypto` built for `x86_64-unknown-none` at `x86-64-v3` has
no xmm/ymm instruction and no `cpuid`. On top of that, as defence in depth:
`sha2` takes its `force-soft` backend on every `target_os = "none"` build, the
x86_64 kernel builds pass
`--cfg chacha20_force_soft --cfg poly1305_force_soft --cfg aes_force_soft`
(`tools/build/kconfig_to_cargo.py`; without the last two, rustc aborts on
those crates' AVX2 / AES-NI backends for the soft-float target), and the gate
disassembles the linked x86_64 kernel (`tools/lint/x86_64_simd_free_check.sh`):
an xmm/ymm/zmm register outside the FP-state functions, or a `cpuid` outside
the kernel's own CPU probes, fails it.

| Module | Provides |
|--------|----------|
| `sha256` | SHA-256 (FIPS 180-4), streaming, over `digest`'s core API. The block function is chosen at boot and no caller picks it: `sha2::compress256`, the riscv64 `zbb` or `zknh` paths, or a hook the kernel installs (aarch64 SHA2 instructions; `select_riscv`, `select_hook`), each kept only after its self-test; the `no-bitmanip` feature compiles out the riscv64 paths. |
| `aes` | AES-128 (FIPS 197) and CTR mode (`nonce(12) \|\| u32 BE counter from 1`), from `aes` (fixsliced software backend) and `ctr` |
| `chachapoly` | ChaCha20, Poly1305 and the ChaCha20-Poly1305 AEAD (RFC 8439), from `chacha20`, `poly1305` and `chacha20poly1305`; `open` verifies the tag before decrypting and leaves the buffer untouched on mismatch |
| `hkdf` | HMAC-SHA256 with arbitrary key, HKDF-SHA256 (RFC 5869), from `hmac` and `hkdf` over the crate's SHA-256; the resident monitor's key derivation links this same crate |
| `x25519` | X25519 (RFC 7748) via `curve25519-dalek`, with a checked variant that rejects low-order points |
| `ed25519` | Ed25519 (RFC 8032) via `ed25519-dalek`: strict verification, and signing from a seed (the keystore's `SIGN` keys) |
| `sig` | The signature algorithms by id and their key and signature sizes, the configured one (`SigAlg::CONFIGURED`), and the signed containers: `RSIG` (image signatures, with the 58-byte manifest message) and `DSIG` (detached signatures) |
| `noise` | Noise Protocol Framework handshakes `Noise_IK_25519_ChaChaPoly_SHA256` and `Noise_XX_25519_ChaChaPoly_SHA256` (the companion link uses `IK` only); no RNG inside (the caller supplies the ephemeral key); every DH result goes through the checked X25519; an error poisons the handshake state |
| `secure_channel` | The companion link: the Noise handshake driver (initiator role, `IK` toward the pinned companion key), and the framed Noise transport with rekey |
| `entropy` | HMAC_DRBG over SHA-256 (NIST SP 800-90A), see "Entropy" |
| `dice` | The node static key, see "Node identity" |
| `keystore` | The kernel-held keys and their policies, see "Keystore" |
| `ct` | Constant-time comparison (`ct_eq`, hardened with `black_box`) and `secure_zero` |
| `wkdm` | WKdm page compression (not a security primitive; it lives in this crate) |

Secret-dependent comparisons (peer static keys, the boot public key) use
`ct_eq`; the AEAD's tag check is `subtle`'s. None of the primitives indexes a
table by a secret. Every primitive has published known answers in
`tests/host/crypto-tests/tests/kat_primitives.rs`.

Ring 3 TLS and QUIC use rustls from `third_party/vendor` with the
`rustls-rustcrypto` provider (a patched copy in
`third_party/patches/rustls-rustcrypto`) ([network.md](network.md)).

## Entropy

Source: `crates/core/crypto/src/entropy.rs`, `kernel/src/boot/entropy.rs`,
`kernel/src/boot/entropy_pool.rs`, `crates/core/syscall/src/entropy.rs`.

The kernel pool is an HMAC_DRBG (SHA-256). It generates persisted seed records
and rekeys the base key for the ChaCha20 generators. Ordinary draws use a
per-CPU slot when available, with a boot slot and a base-key fallback.

- `mix(bytes, credited)` stirs bytes in. Only credited bytes count toward
  seeding; uncredited ones (MAC addresses, boot timing) never make the pool
  seeded on their own.
- The pool is **seeded** after 48 credited bytes (256 bits of entropy input
  plus the 128-bit nonce SP 800-90A asks for), **reseeded** every further 32
  credited bytes, and **unseeded again** after 2^48 generate requests without a
  reseed.
- `fill` writes output only when the pool is seeded and returns `false`
  otherwise, leaving the buffer untouched. `fill_any` always writes and returns
  whether the pool was seeded; `fill_any(&mut [])` is the probe and draws
  nothing. The 64-bit log boot nonce
  hashes a `fill_any` draw with monotonic ticks since reset. If both inputs
  repeat, as they can on a deterministic emulator, the nonce repeats.
  The kernel stack canary uses `fill_any` before the first task exists; if that draw was unseeded,
  the first task created after seeding replaces it with a `fill` draw and
  rewrites every live copy. Entropy reads and new keys require a successful
  readiness probe and a seeded draw under every posture.

After the persisted seed check, an unseeded boot with
`ENTROPY_UNSEEDED_FAIL_CLOSED`, `SYSIMAGE_PLACE_REQUIRE` or `OTA_FLOOR_UNREADABLE_HALT` waits up to
`ENTROPY_UNSEEDED_WAIT_MS` (default 2000). The CPU's entropy instruction is
asked again during this wait, and so is a TPM whose bytes are credited; assessed, credit-enabled jitter can seed the
pool. Where the start would end for a rollback floor that only a seed reads, it waits a minute more ([update.md](update.md)). At expiry `SYSIMAGE_PLACE_REQUIRE` refuses the system images and the
programs on them, and with `ENTROPY_UNSEEDED_FAIL_CLOSED` the kernel boots
with networking disabled for the rest of the boot, including hotplug. The robot preset enables this policy by default.
With `ENTROPY_UNSEEDED_FAIL_CLOSED` off, boot records the degradation and allows
networking; only secret uses wait (the table below). The console reports the decision on diskless systems
too. With recorder storage the kernel writes `SAFETY_ENTROPY_UNSEEDED_REFUSED`
action 2, detail 1 for networking disabled or 0 for allowed.

With `ENTROPY_UNSEEDED_HOLD` (on by default under Separation static and Confidential) a start with no seed does not go
on alone. It waits a minute more, and is then held (`kernel/src/boot/seed_hold.rs`): safe mode with the actuators
held, no program, no network, and a notice on the trusted screen. The credited sources are asked again and again. Once
there is a seed the machine starts again, if the disk confirmed a seed that the next start counts or an update on
trial gives way. Otherwise the next start would wait as long, so the machine stays held and says so, and does not
start again and again. A person at the machine may open safe mode meanwhile: the screen shows a code, typed with Ctrl
and Alt held on an accepted keyboard. That yes, and nothing else, opens the recovery console
(`ENTROPY_HOLD_CONSOLE`, on by default; `CONSOLE_LOCKDOWN` and `RECOVERY_CONSOLE` are not asked), and what `SAFE_MODE_SET`
leaves in safe mode may start. The console takes fewer orders there than elsewhere
(`crates/core/recovery/src/held_orders.rs`): the crash log and the decisions, the state of the slots, `ota rollback`,
`ota bootmeta repair`, `ota install` of a signed kernel or system set from a stick, `shutdown` and `reboot`. None makes, adds or
changes a key, a user or a setting, none uses the network, and none shows a file. It is on the
screen (`ENTROPY_HOLD_SCREEN`, on by default where there is a framebuffer; from the yes on, and in no other boot, and no
display server gets the screen in that start), and on a serial line to a person (`UART_CONSOLE_WIRED=n`) where safe mode
runs its services (`SAFE_MODE_SET_SIGNED_MINIMAL`), whose lines are on that screen too. Only the trusted plane is the
kernel's alone. Orders are typed on a keyboard of the machine, as the code was: from the hold on no
serial line gives any, neither the UART nor one on USB, since the machine cannot know what is at the other end. With `ENTROPY_HOLD_CONSOLE=n` an
opened start has names and logs only. A machine that can open nothing asks nobody: it waits, and says to start it from
recovery media. From the yes on no source counts, so that start makes no key
and its network stays off even when a source answers later. Opened after a seed that came late, it makes keys from
that seed, and its network is off too. The hold and the yes are recorded (`hardening-fallback` subject 27). A held
boot is no crash, but for an update no start confirmed yet, which stays counted so that the system before it comes
back. Set to `n` at those levels the start goes on with its network off, and each boot names the option as weaker than
the level.

While a start is held that code, and the one a new keyboard is asked for, comes from the unseeded pool, with the
processor's timing just before mixed in (not with `ENTROPY_JITTER_SOURCE_OFF`). It is no secret of a known strength.
It says that whoever types reads the screen of this machine: nobody at a distance can answer, because the network is
off and no program runs, and a device that types gets three codes' worth of digits, then a pause that doubles. Where a
planted device is to be feared, nothing but control over the ports keeps it out.

The hold begins before any actuator is driven, and is never entered later: it cuts no motor that runs. A vehicle that
restarts while it moves has lost its motors to the restart, and does not get them back in a held start.

What an unseeded pool blocks, by profile (`azos_crypto::seed_policy`; the
profile is the preset's `ENTROPY_UNSEEDED_FAIL_CLOSED`):

| Use | Server, desktop and every other preset | Robot, industrial, automotive |
|-----|----------------------------------------|-------------------------------|
| Key generation (keystore, volume root) | `NOT_READY` until seeded | `NOT_READY` until seeded |
| Ring-3 entropy read, login cookie, TLS and SSH handshakes | refused until seeded | refused until seeded |
| Boot networking | up, with a warning | off for the boot |
| Linux image start (`AT_RANDOM`, `GRND_INSECURE`) | served | refused until seeded |
| Identifiers, stack canary (`fill_any`) | served | served |

A refused secret use is counted, and the first of a boot is recorded. sshd
waits for the seed before it makes its host key and says so every ten
seconds; the TLS client and server refuse to start a handshake with a
would-block error until the seed arrives, and the installer's HTTPS source
waits for it within its deadline. A machine with no entropy source stays
unseeded: it boots and warns, and its TLS and SSH services do not start.

Sources, mixed at boot by `install_entropy`:

| Source | Policy | Notes |
|--------|--------|-------|
| virtio-rng | Credited with `ENTROPY_OUTSIDE_CREDIT`, else mixed | Where the device exists |
| CPU instruction | `ENTROPY_CPU_SOURCE`: `credit` (default), `mix-only`, `off` | riscv64 Zkr `seed`, aarch64 `RNDRRS` (FEAT_RNG), x86_64 `RDSEED` then `RDRAND`; each used only where its extension choice allows and the probe finds it; bounded retries (`ENTROPY_CPU_RETRIES`). Under `credit` each at its own rate (`azos_arch_api::entropy::Source::credit`): RDSEED and RNDRRS 1:1, Zkr ES16 1:2 (the spec's 2:1 conditioning), RDRAND 0 (DRBG output, mixed only) |
| TPM 2.0 | `ENTROPY_TPM_SOURCE`: `credit`, `mix-only`, `off` | 48 bytes from `GetRandom`; see "TPM" |
| Persisted seed | Credited only if no other source seeded the pool | One reserved tail sector (sector 1) of the boot medium, outside the FAT volume and not reachable over USB mass storage; read at boot and immediately replaced by a fresh record drawn from the pool so a seed is never used twice; replaced again at an orderly power-off. Only touched when no partition or filesystem reaches the tail. |

`ENTROPY_OUTSIDE_CREDIT` follows the `SECURITY` posture: `y`, and `n` under Confidential, where the
loader's seed, virtio-rng, the TPM and the record on the medium all pass through the host the
workload is kept apart from. They are mixed there and none counts toward a seed. The CPU instruction
is credited in every posture, so a machine that has it and nothing else still seeds; the build
refuses a kernel that waits for a seed (`ENTROPY_UNSEEDED_FAIL_CLOSED`, `SYSIMAGE_PLACE_REQUIRE`,
`OTA_FLOOR_UNREADABLE_HALT`) with no source credited before the first program (`ENTROPY_CREDITED_AT_BOOT`):
a ring-3 driver's feed comes too late, and a CPU instruction its extension choice forbids is none. Whether the
board has the source it allows is only known at boot.

Consumers: the TCP initial-sequence-number secret, DHCP/DNS/SNTP ids and DNS
source ports, the firewall and NAT hash keys (from the pool when it is seeded), the link keys and nonces, and the
kernel stack canary (replaced once after seeding if drawn unseeded). Ring 3 reads the
pool through the kernel-hosted `entropy` endpoint (`READ` on an `Endpoint`
capability that the topology row grants, `endpoint = "entropy"`). That endpoint
has no fallback: an unseeded pool answers `NOT_READY` on every build, and the
first refusal of a boot is recorded durably.

**Where the records live.** The link key (sector 0), the persisted seed
(sector 1), the device record (sector 2) and the topology counter floor with the
account record are one sector each of the kernel's record store
(`kernel/src/reserved_tail.rs`). The last two cannot be made again, so they are kept
twice (sectors 10 and 11, `crates/core/topology/src/paired.rs`): a write goes to the
older copy and counts once it reads back whole, so a power cut leaves the state before
it or after it; two whole copies of one generation that differ are both refused; and
with a copy that cannot be read, which may be the newer, nothing is written.
On an MBR or bare FAT32 medium that store is the reserved tail: the last 16
sectors, used only when no partition and no filesystem reaches them. A GPT
medium laid out to its end has its backup table there instead, so on GPT the
store is the AzOS records partition, GPT type GUID
`653ED7AA-51CA-43D8-9AF7-54775962C612` (generated once for AzOS;
`GPT_RECORDS_GUID` in `crates/drivers/block/src/partition.rs`,
`tools/image/azos_records.py`), of at least 16 sectors. The partition table publishes
it but never hands it out: no capability is minted for it, no disk syscall
names it and no filesystem scan mounts it. A table with two such partitions is
refused whole. The records are read or written only after the backup GPT
header on the last sector, and its entry array, are found equal to the
primary ones; a mismatch leaves the board without them for the boot (no seed,
unprovisioned, no floor), as a missing tail does. `tools/image/make_parted_disk.py
--gpt` builds such an image, and the provisioning tools find the partition on
their own.

## TPM

Source: `crates/drivers/tpm/src`, `kernel/src/boot/tpm.rs`, Kconfig `TPM`.

A TPM 2.0 is found, never assumed. On x86_64 the kernel reads the ACPI `TPM2`
table: TIS over MMIO (start method 6) or the Command Response Buffer (7, and 2
and 8, whose ACPI `_DSM` start is not run: there is no AML interpreter). On
riscv64 and aarch64 it looks for a device-tree node compatible with
`tcg,tpm-tis-mmio` (Kconfig `TPM_TIS_MMIO_DT`), else for one compatible with
`tcg,tpm_tis-spi`, which it talks to through the `Spi` device interface. With no
TPM, or one that does not answer, the boot goes on as Kconfig `TPM_ABSENT` says.

A TPM **counts as found** when the firmware names it, whether or not the kernel
can use it:

| Machine | A TPM is found when |
|---|---|
| x86_64 | the ACPI root table lists a `TPM2` table. One refused for its length or checksum counts, and so does one with a start method the kernel does not drive |
| riscv64, aarch64 started from a device tree | the tree has one of the two nodes above, also when its window is unusable or nothing answers on its bus |
| riscv64, aarch64 started by the EFI application from ACPI tables | the ACPI root table lists a `TPM2` table, sound or damaged. The kernel does not use that TPM: only AML says where its registers are |

A TPM is not found when nothing names it: the firmware hides it, the ACPI root
table itself is damaged, the damage is in the signature `TPM2`, the machine
has a device tree without the node (its ACPI tables are then not read), or the
image brings its own device tree (`DTB_FROM_IMAGE`), that tree has none and the firmware's does not say its ACPI tables
name one. With the image's tree a node in it goes before that name.
A TPM found that does not work is not the same as none: what needs its count
("The first user's SSH key" below) is refused.

A command the TPM answers `TPM_RC_RETRY` or `TPM_RC_TESTING` is sent
again, a bounded number of times (about 2.5 s). The driver is polling, has no `unsafe` and no allocation,
and its wire parser checks every size against what is left.

Before it uses the TPM, the kernel replays the firmware's own event log (the
TCG crypto-agile log whose address the ACPI `TPM2` table gives) and compares
the result with PCRs 0 to 7; a PCR the log leaves out must be at its reset
value. For a log that replays, the boot prints every digest that went into
PCR 4, the code that ran before the kernel, and a `MeasuredBoot` record keeps
that PCR's value and the count. It names no loader: the TPM hashes digests and
not what the log calls them, and code that ran can extend more after its own
measurement. It cannot remove its own digest from the list. A log that is empty,
damaged or of another history is recorded as refused. No floor depends on it. The TPM
root does with Kconfig `KEYSTORE_TPM_BOOT_CODE`: every digest in PCR 4 must then be in the
loader list the release's approval signs, or be a fixed marker of the PC Client profile, and
without a log that replays the root is refused. The kernel makes that check, not the TPM. The
TPM enforces the PCRs in `KEYSTORE_TPM_NV_PCRS`, so the root is held to its boot code only
where that mask has PCR 4 (the default on the strict postures). The approval is made with
`tools/sign/tpm_approval.py` ([update.md](update.md), "The release's TPM approval"). A machine described by a
device tree has no such log.

The kernel uses the TPM for four things:

1. Random bytes for the entropy pool (above).
2. **Measured boot.** Starting at `TPM_PCR_BASE`, four consecutive PCRs measure
   the kernel image, the accepted configuration, the accepted topology and the DMA posture.
   The kernel extends the SHA-256 bank with its embedded link-time image ID
   (`how=2`). If all 32 bytes are zero, it uses the cached build ID (`how=0`)
   or hashes the live text (`how=1`), submitting either fallback with
   `PCR_Event`. Other banks hash the chosen identifier
   with their own algorithm. Configuration, topology and DMA posture use `PCR_Event`.
   The boot requires all four PCRs in the SHA-256 bank and logs the digest
   extended there in a `Rule::MeasuredBoot` record. When all stages are in and
   the keystore root is read, each of the four takes the TCG separator (the
   event of four zero bytes): an approval for this kernel opens nothing in the
   rest of the boot. A stage PCR selected in `KEYSTORE_TPM_NV_PCRS` stays open,
   because the floors and the security log are written under it. Each stage also advances
   the DICE chain of "Node identity", TPM or not.
3. The OTA anti-rollback floor in an NV index, see [update.md](update.md). The
   index is a `TPM_NT_BITS` one (the TPM only lets it gain bits), so the floor can be raised but not lowered.
   Its auth value is empty and its policy allows `NV_SetBits` only under the TPM root's board PCRs
   (`KEYSTORE_TPM_NV_PCRS`), so a password derived from public inputs opens nothing; it is defined only
   where the loader extended PCR 4. The kernel adopts a floor index that platform provisioning created
   undeletable, and says at boot which kind it found and records it
   (`hardening-fallback`).
4. The sealed security log's anchor and counter, NV indexes of type extend and counter (below).

## Sealed security log

Source: `crates/core/seclog` (format, chain, sealer, verifier, the sink's
page), `kernel/src/boot/seclog.rs` (the `seclog` task),
`kernel/src/boot/tpm.rs` (the anchor and counter indexes),
`userspace/services/logd`, `tools/forensic/seclog_verify`; Kconfig `SEC_LOG`,
`SEC_LOG_ENTRIES`, `SEC_LOG_PER_S`, `SEC_LOG_SEAL_S`, `SEC_LOG_SEAL_URGENT_S`, `SEC_LOG_SEAL_WAITING_S`,
`SEC_LOG_SEAL` (`crates/core/trace/Kconfig.trace`). On by default with the
Hardened, Separation-static and Confidential postures; it needs `KLOG`, so it
is off where the kernel log is (the embedded hardware class).

What spyware does on a device is visible in a handful of records: a microphone
or camera stream opened, traffic let out to a destination, a capability
refused, an image loaded, an update applied, a login. Those records are kept so
that removing or rewriting one later is itself evidence.

**What is recorded.** The decision records of these rules are copied, as they
are written, into the record substrate's security ring (one substrate, one
sink: `logd` writes them as `@security` lines in its `KLOGn.TXT` files):

| Class | Rules (producers) |
|-------|-------------------|
| `microphone` | `AudioCapture` (`azos_syscall::sound_host`) |
| `camera` | `CamCapture` (`azos_syscall::frame_host`) |
| `egress` | `EnvelopeEgress`: a destination a Domain's socket starts talking to, let out (each connect, and each change of an unconnected socket's destination, wherever the egress gate is installed; a destination among the last 32 a Domain was let out to is not recorded again) or refused; `GuestEgress` (refused only) |
| `cap-denial` | `CapDenial`, `Neverallow` |
| `image-load` | `ExecGrant`, `Livepatch`, `BootChain`, `MeasuredBoot` |
| `update` | `EnvelopeOta`, `PackageInstall` |
| `login` | `Login`: the console (method 4), the companion link (5), SSH by key (2: the SSH server reports what it decided through `keys`' `login_report`, and the kernel writes the record) |
| `usb` | `UsbAuthorize` |
| `hardening` | `HardeningFallback`: a defence the build asked for that the board lacks |
| `safety` | `EstopRelease`, `SafeState`, `EffectDeadline`, `SafetyLine` |
| `break-glass` | The break-glass decision rule: the listener opened or not opened, every attempt, every verdict, every verb and the end of the window ([Break-glass repair](#break-glass-repair)) |
| `limited` | `RefusalLimited` naming one of the rules above |

Screen capture has no producer (no rule records it) and neither has a
debugger's attach (`Rule::ThreadControl` has no caller); their class numbers (3
and 8) are reserved. A package removal pkgd stages but no boot applies is in
pkgd's journal, not here.

An event about a task (the microphone, camera, egress, update, capability-denial,
image-load, safety-line and effect-deadline rules, whose subject is a task id)
also names the task that created it and the task's Domain key, so the Domain is
still named after the task has gone; an event about a port, a row or a boot
stage names neither. Each event says whether its class is high value, so a
reader that does not know a class still knows that. With `SEC_LOG_IMAGE`, the
first admitted exec of an image in a boot is preceded by an `image` record: the
full digest (the event keeps its first 8 bytes), the package that carries it,
what admitted it and its topology row, once a digest a boot
(`SEC_LOG_IMAGE_SEEN` digests remembered, the oldest replaced and recorded
again).

**The rate cap.** Every copy passes a bucket of `SEC_LOG_PER_S` records a
second; capability denials and their reports take at most a quarter of it each,
egress, logins and microphone records at most half each and a quarter for any one
application (its root Domain, with every task and child Domain it spawns), and an
application's records of the classes a task can raise in a loop together at most half of it, so a flood of one
class or one application cannot spend a share that is another's. Image loads and
camera attaches, which a task raises once per exec or attach, have half of the rate
and a quarter of it for each application (a thread for the camera); update, USB,
hardening and break-glass records have a quarter each; none of these spends the bucket of the
others. A task that creates threads or Domains takes a new subject share each time,
bounded by its class's share. The refill keeps what an integer
division would drop, so calls microseconds apart refill at the rate too. An egress
admit to a destination the Domain's record was copied for last is no new
destination and not recorded again; one the cap held back is recorded when there
is room. A capability denial also passes the per-Domain bucket of its
durable receipt: what that bucket holds back is not copied, and its
`RefusalLimited` report is. What the cap holds back is counted by class, with the
subjects it held back most (a table of four, each with its count), and declared in the chain (a `held` record).

**The chain.** Per boot, the `seclog` task folds every record of the ring, in
sequence order, into `head_i = SHA-256(0x01 || head_{i-1} || canon_i)`
(`canon`: the format version, every envelope field but the source, the
payload), from `head_0 = SHA-256("azos/seclog/v1" || boot anchor || nonce)`.
It seals at its first pass, every `SEC_LOG_SEAL_S`, `SEC_LOG_SEAL_URGENT_S`
after a record of a class whose loss hides what spyware does (every class but
the denials and their reports) or after it declared a loss, and at an orderly
power-off, when records came since the last seal. The urgent seals are at most
`SEC_LOG_URGENT_PER_DAY` a day, `SEC_LOG_SEAL_URGENT_S` apart, whatever
triggers them. A quarter of them is kept for safety records and no other record gets it. What a program can bring
about again and again, a drive of a held device or an output that it lets go stale, gets half of that quarter at most, so
the other half is there for a device that missed its deadline, which stays held until the operator releases it, and for
what the operator does. The other refusals (a program that is
refused egress or the microphone can be refused again at once) trigger at most a quarter of the day's seals, so at least half is
left for the records of what was admitted. Each part is rounded down: with fewer than four seals a day no refusal triggers
one and nothing is kept. A refused login triggers none: whoever reaches the device can make
as many as they like, and would spend the seals the other records need. It is
sealed within `SEC_LOG_SEAL_WAITING_S`, and so is any high-value record that comes
once the day's urgent seals, or its share of them, are spent. Seal `k` commits `data_k = SHA-256(0x02 || boot anchor || nonce
|| k || counter || through || sink_lost || sink_start || sink_digest || head)` to the backend,
whose value becomes
`anchor_k = SHA-256(anchor_{k-1} || data_k)` (what `TPM2_NV_Extend` computes),
and a `seal` record carries the head, the first sequence number it does not
cover, the counter, the anchors before and after, the boot anchor, the nonce,
how many records the declarations it covers say the sink lost and where the sink started
reading, so it is checked, and its boot linked, without the records before it.
The boot's first record of the task, `anchor`, names the boot: the backend's
value and counter at boot, the boot nonce, and why it seals without hardware
if it does (configured, no TPM, an index someone else defined, an index that
cannot be read).

**What is declared lost.** In records that are themselves in the chain, by
class: a record the ring overwrote before the sealer read it, or one a
producer never finished (`loss`; its classes are the producers' copies the
sealer never saw, an upper bound); a record `logd` never wrote (`sink-loss`).
`logd` says what it lost on its page, `MemObj klog.ack` (`READ|WRITE|MAP`,
its row alone): the ring lapped its reader, or it started after the ring had
dropped records no earlier run wrote. It says so once, when the volume takes the batch
the loss belongs to; after a refused batch it reads again and finds the loss again. The kernel declares only the part the
ring has really dropped, with the classes it folded: a sink that claims a loss
to hide records it has can hide only what was gone, and the classes say what
it was. A claim of records still in the ring waits until the ring drops them.
A seal or a declaration whose slot a slow producer holds goes out again on the next index,
and the index it could not use is declared like any other loss. A `loss` or `sink-loss` record that no index takes, or that the ring
overwrites before the sealer reads it, is written again: a seal counts a `sink-loss` from the moment it covers the record.
No seal is taken while the sealer has a loss that no record tells: the sink may hold those records, and a reader would
miss them in the seal. It waits too for the sealer to read its own `loss` record, except at power-off.

A declaration is a record in the log,
so the verifier takes one only when a seal confirms it: the `sink-loss` records
before a seal must add up to what its `sink_lost` says the kernel declared since
the seal before, and their ranges and classes to its running digest
`sink_digest` (both in the data the anchor commits), so a declaration can be
neither added nor edited; and a boot whose first records are gone is explained
only by a seal's `sink_start`. A declaration no seal covers (after the boot's
last seal) is evidence. The sealer seals a declaration within
`SEC_LOG_SEAL_URGENT_S` while the day's `SEC_LOG_DECLARATION_SEALS_PER_DAY` lasts
(a budget no high-value trigger spends), and within `SEC_LOG_SEAL_WAITING_S` past it: a
crash, or an export taken live, inside that window shows as evidence, which the
tool labels as such when it is at the export's very end. The orderly power-off seals and gives
`logd` what is left of `POWER_OFF_STEP_TIMEOUT_MS`, at most two of its periods, to
have the seal on the volume (the page's `next` past it), unless `logd`'s heartbeat
on the page stopped; a thermal critical shutdown skips both.

**What seals it.** Kconfig defaults to `SEC_LOG_SEAL_TPM_NV` when `TPM` is
enabled and to `SEC_LOG_SEAL_FORWARD` otherwise. Forward-only sealing can be
selected even with a TPM. A boot that cannot use the configured TPM backend
falls back to forward-only sealing. The records identify the backend used.

| Backend and prerequisites | Seal | Link to the previous boot | What it guarantees |
|---------------------------|------|----------------------------|--------------------|
| A TPM 2.0 (x86_64 ACPI `TPM2`; a `tcg,tpm_tis-spi` node on riscv64 and aarch64), `SEC_LOG_SEAL_TPM_NV`, indexes in the owner hierarchy | each seal: `TPM2_NV_Increment` of a `TPM_NT_COUNTER` index (`0x01500004`), `TPM2_NV_Extend` of an extend index (`0x01500003`) with the seal's data, the extend index read back | the extend index's value at boot is the previous boot's last seal the TPM took | a removed seal, a removed boot or a cut tail, (the live counter, and the counter in every seal, follow one by one) |
| The same, with both indexes undeletable in the platform hierarchy (records flagged `undeletable`) | as above | as above | also a rewritten record: the indexes cannot be reset |
| `SEC_LOG_SEAL_FORWARD` or TPM fallback | forward-only: each seal is printed on the console (`seclog: seal <n> through <seq> counter 0 nonce <hex> head <hex> anchor <hex> <backend>`) for a receiver to keep; the records say the seal is local | none on the device (the anchor is zero and the boot nonce can repeat); the receiver keeps the boot order | the receiver's copy of the seal lines |

The anchor and the counter are owner-hierarchy indexes with an empty auth value. Their policy allows `TPM2_NV_Extend` (anchor) or `TPM2_NV_Increment` (counter) only once the TPM root's board PCRs (`KEYSTORE_TPM_NV_PCRS`) hold the values the index was defined at, so software that holds the TPM only through its commands, and cannot reproduce the PCR values, cannot extend the anchor or move the counter. Who can still write: the running kernel, a device on the TPM's bus (it can extend the anchor or increment the counter under its own policy session), and any OS under the same Secure Boot authority when the mask is the default `0x80`. The kernel reads the bound PCRs with an unauthenticated `PCR_Read` when it defines the indexes. Where nothing external measured those PCRs the binding is weak: the seals still go to the TPM, the boot records the weak binding (`hardening-fallback`, subject 12), and with `KEYSTORE_TPM_NV_VACUOUS_REFUSE`, or with no declared measured chain (`KEYSTORE_TPM_CHAIN`), the boot seals forward-only instead (reason `unmeasured`, `hardening-fallback` subject 13); `unmeasured` is therefore also a pure configuration fact. An index of the kernel's shape bound to other PCR values (a loader, firmware or, on a chained board, kernel update) is reason `binding-changed` at every boot until the indexes are reprovisioned (undefine and reboot; Documentation/update.md); an index of any other definition, a password index of an earlier build included, is `index-unusable`: it is never trusted and never undefined by the kernel. The verifier counts all three as evidence when they follow a boot sealed by the TPM. What remains: whoever sends owner commands (the owner auth is empty) can undefine the index and define it again, so a rewritten record is not detected unless the indexes are provisioned undeletable in the platform hierarchy before the OS runs (board integration material); the kernel adopts such indexes and flags the records `undeletable`. `NV_Increment` and `NV_SetBits` run under a policy session, whose answer is not authenticated: the kernel reads the value back under the salted session and records what the TPM proved (a counter that did not rise is an integrity failure); while the entropy pool is unseeded (`hardening-fallback` subject 8) the commands use password authorization and the read-back is not authenticated.

A TPM increment or extend that fails is tried again: nothing is sealed, the
counter value a failed extend took is kept for the retry (the counter still moves
once per seal), and an extend that failed is checked against the value the TPM holds, so one it took with its answer lost is not taken again (a retry reads first too); the next try waits 1, 2, 4 and 8 s; the retry does not spend
the day's urgent or declaration budget. After five failures, or on the last pass at
power-off, that seal and the later ones are advisory, the next boot's anchor is the
last seal the TPM took, and the verifier links the boots there (or at the first
refused seal, whose extend the TPM may have taken with its answer lost). The boot does not try the TPM again after the five failures, and an advisory seal after hardware ones in a boot is reported as advisory, not as evidence. After each
extend the kernel reads the index back: a value its extend does not give
(something else extended it) becomes the seal's anchor, flagged `diverged`,
which the verifier tells apart from a rewritten record. Each seal is one NV
write to each index: at most `86400 / min(SEC_LOG_SEAL_S, SEC_LOG_SEAL_WAITING_S) +
SEC_LOG_URGENT_PER_DAY + SEC_LOG_DECLARATION_SEALS_PER_DAY` seals a day under any load (1824 at the
defaults: an index rated for 100 000 writes lasts at least 54 days), and an idle system seals nothing.
A server or a desktop starts with `SEC_LOG_SEAL_S` at 900 s instead of 60 s, since its
records never stop: at most 480 seals a day with the default budgets, at least 208 days
for such an index. The high-value records still seal within `SEC_LOG_SEAL_URGENT_S` while the
day's urgent seals last, and within `SEC_LOG_SEAL_WAITING_S` (900 s, or the period when that is shorter) after that; a refused
login always has the second bound. A panic seals
nothing more: the records written since the last seal, up to `SEC_LOG_SEAL_S`
of them (those two bounds for the high-value ones), are written but not yet
sealed; the export reports them as records after the last seal.

**Auditors.** The auditor contract (Kconfig `AUDIT`, `userspace/lib/audit`,
contract version 1) is what a certified third-party auditor builds against: the
security ring alone, `MemObj klog.sec`, mapped read-only with a cursor of the
auditor's own. A row reads it only with the auditor role (`auditor = true`):
the signed topology is the owner's word, and a package's row takes the role
only under a signer whose ceiling says `auditor = true`, so certifying an
auditor is the topology signer's act; AzOS holds no key in that path. The role
excuses `klog.sec` and nothing else: the record region and the sink's page stay
`logd`'s, and the minter refuses `WRITE`, `DUP` and `TRANSFER` on the ring. An
auditor reads; it cannot write a record, hide one or claim a loss. AzOS ships one,
the reference auditor (`AUDREF.ELF`, Kconfig `USERSPACE_AUDREF`), which stores the
security records in files of its own and does nothing else
([services.md](services.md#audref)).

**Checking an export.** `make seclog-verify SECLOG_EXPORT=<the KLOGn.TXT files
or their directory, or the reference auditor's SECn.TXT files>` (no network) reads the files in the order of their serials
(a serial missing between two present ones is evidence) and reports, per boot (lines of another major, earlier or later, are named as an unsupported version and not read; this is format 1.0, whose by-class counts have 32 slots whatever the minor):
records missing from the export (and who declared the loss: the sealer, or the
sink through the kernel), the classes of what was declared lost, a seal whose
head the records before it do not give (a rewritten, inserted or removed
record), records out of order, a seal whose anchor does not follow from the one
before it (a forged seal), a counter that skips, a boot whose anchor is not the
last seal the TPM took before it, a boot with seals and no anchor record, a boot
whose first records are gone (evidence unless it is the export's first boot or
a seal says the sink started after them), a declaration no seal confirms, a
boot that seals forward-only after one the
TPM sealed (evidence when the index was someone else's), a seal the TPM took
whose record a crash lost (it checks it against the records before it),
records after the last seal, and advisory seals. A fresh `logd` restart that
reads the ring again is the same boot, not a new one. Offline, an export
rewritten whole, every head and anchor recomputed, is consistent with itself;
two references refute it: `SECLOG_TPM_ANCHOR=<hex>` and
`SECLOG_TPM_COUNTER=<n>`, the indexes' values read from the live TPM (a whole
export ends with them), and `SECLOG_WITNESS=<console capture>`, whose every seal
line (at the start of a line) must be in the export. The capture's seal lines of
one boot (one nonce, rising counts) are paired with one boot of the export, so two
boots that printed the same seals need two in the export (a second copy only a
`logd` re-read holds makes the verdict `Incomplete`). The live TPM anchors only the seals it took: every other boot is
anchored when the capture shows its last seal. A task that writes the same
console can print a seal line too: a witness line that matches no seal is
evidence of a removed seal or of someone else's line. The verdict is `Intact`,
`Incomplete` (rotated files, a declared loss, an unsealed tail, advisory seals,
or no reference given) or `Evidence` (exit 0, 1, 2). A declared loss of a
high-value class is not evidence (the kernel declared it, and an honest flood
shows it too) but is printed as `LOSS` and listed on its own, by class, and the
report says whether the TPM indexes were undeletable. A loss the sink declared says whether logd's heartbeat was moving when the kernel declared it (the mark is in the declaration's digest the seals commit): a running logd's loss is reported as on its claim, a stopped one's as with the sink stopped.

**Replaying the measured boot.** `SECLOG_BOOT_REFERENCE=<file>` adds a second check to `make seclog-verify`: the file lists the boot's stages as
the release gives them (`stage how digest-hex`, one per line: in execution order, kernel image ID, DMA posture, signed `CONFIG.INI`'s SHA-256, `CAPS.TOM`'s), and the verifier
recomputes from it what the kernel logged for the last boot. Only events a verified seal covers count. The closing `Rule::MeasuredBoot` record
must hold the event count and the first eight bytes of the public log digest (`azos_crypto::measure::log_digest`), and each stage's PCR record the
PCR number, the first eight bytes of the value the TPM's SHA-256 bank took and the method, so an edited, dropped or swapped stage is `Evidence`. With a TPM
every stage also needs its PCR value (`SECLOG_PCR=<index>=<hex>`, repeated, read from the TPM; `SECLOG_PCR_BASE` when the kernel's
`TPM_PCR_BASE` differs from the tool's build): the expected value is a PCR that started at zero, took the stage once and then the separator, or took no separator (a stage PCR the board binds indexes to). A value that differs is `Evidence`; a missing
one, a refused stage, a boot with no closing record or no record at all is `Incomplete`; `SECLOG_NO_TPM=1` says the board has none. `SECLOG_SEED=<file with the 64 hex
digits of a test board seed>` also requires that the reference derives a DICE chain under that seed. The exit code is the worse of the two checks, and no key
or chain value is ever printed.

Stage 4 measures the SHA-256 digest of one byte. Bits 0, 1 and 2 are the
compiled values of `DEVICE_FAIL_CLOSED`, `IOMMU_BYPASS` and
`DMA_RING3_WITHOUT_IOMMU`. The stage's method field repeats this byte.
The separate measured-boot outcome record contains aggregate counts of PCI
functions confirmed blocked or in pass-through, and of enumerated PCI functions
without a running IOMMU plus firmware-reported platform DMA holes. A dropped
PCI function or an unknown attachment marks the census incomplete. Counts
do not enter a PCR or either DICE key derivation.

Bus masters arriving by hotplug after `finish()` are outside this boot claim.
Runtime admission must refuse unconfined DMA under `DEVICE_FAIL_CLOSED`, or
record permitted DMA at runtime. The alias certificate and capability-based
claim reader are deferred to P-0293.

## Node identity

Source: `crates/core/crypto/src/dice.rs`, `crates/core/syscall/src/link_key.rs`,
`userspace/lib/rpc/src/keys.rs`, `kernel/src/tasks/loader.rs`.

A node's static key is derived with HKDF-SHA256 from the board's DICE secret
and a label identifying the calling service.

- The **measurement** is the SHA-256 of the image a domain started from.
  At launch the kernel records it with `azos_sched::domain::set_measurement`.
  The kernel looks up the digest among shipped and applied package images
  and uses the name of its row as its label, so the programs of a package's
  set are one service. For a packaged image the
  label also binds the signing key ID and package name. An unknown digest
  gets `DENIED`.
- The **device seed** is the secret in reserved tail sector 0, which only the
  kernel reads.
- The **link identity** (`azos_crypto::dice::LinkIdentity`) is the board seed's
  DICE-use key with no boot stage: the node key is
  `HKDF(salt = service label, ikm = that key, info = "azos-dice node static key v2")`.
  It is what peers pin, so it does not move with the kernel, the configuration,
  the topology or an OTA update. It cannot depend on the topology stage either:
  that stage hashes `CAPS.TOM`, which holds the `[peer.NAME] noise_pk` pins.
- The **boot chain** (`kernel/src/boot/measure.rs`) has one event per measured
  stage (kernel, DMA posture, configuration, topology), with or without a TPM, in a log of
  `MEASURE_LOG_MAX` entries. Replaying the log from an independent root of the
  same seed key gives the final CDI (`azos_crypto::dice::chain_replay`), so
  another kernel, configuration or topology is another chain. Attestation and
  sealing keys derive from it under their own labels
  (`azos_crypto::dice::Cdi::key_for`, roles `Attestation` and `Sealing`); the
  node key never does. `node_dh` still answers only while the chain is complete:
  a stage that does not fit marks the chain incomplete and `node_dh` answers
  `NOT_READY` until the next boot, as it does when no chain source was
  installed. `finish()` seals the log at the end of boot: a later stage is
  refused and recorded as `Refuse`, and the chain is incomplete: `node_dh`
  answers `NOT_READY` until the next boot. The
  stage 0 `Rule::MeasuredBoot` record
  carries the event count and the first eight bytes of the SHA-256 of the public
  event sequence. The security log copies this record under its usual rate limit.
- The kernel-hosted `linkkey` endpoint's `node_dh` op derives the key of the
  *caller's own service* (a `READ` capability on the endpoint is required), runs
  X25519 with the peer point the caller sends and returns only that result; the
  key is wiped before the reply and never reaches ring 3 (`node_dh` with the
  base point returns the public half). A low-order peer point is `BAD_ARGUMENT`.
  No op returns the seed or any private key. The link's own static key is
  served the same way, by the `link_dh` op (X25519 with the peer point; the
  base point gives the public half), which only the companion client's grant reaches.
  The MCP bridge and the Zenoh gateway hold `node_dh` and `peer_pk`, which returns the pinned key
  of any node in the signed topology; each service asks for the node its Kconfig names, and its
  peer pins this service's `node_dh` public half. RPCSRV holds only `node_dh`; MCPD also derives
  its warrant root from it with a fresh 32-byte nonce at startup. Each grant is read-only and op-masked, so a compromised network
  daemon never runs a Diffie-Hellman with the board's key. A domain with no measurement (not started by the measuring loader)
  has no identity and is answered `NOT_READY`.
- The topology pins the public half in a `[peer.NAME]` row (`noise_pk`).
  The RPC handshake checks only this key, so a `[peer.NAME]` row has no
  `measurement` (the parser refuses it from format 1.2): nothing would prove the peer's image. A node running another service
  derives a different key, and the Noise IK handshake refuses it; a new version
  of the same service keeps the pinned key, and so does a kernel, configuration, topology or OTA update. When upgrading from the v1
  image-derived key, provision each peer with the service's new public key
  over a trusted channel. A signed topology of format 1.1 or older that still has
  `measurement` in a peer row loads (the key is dropped); re-sign it with the
  emitter to write 1.2 and drop the key from the file.
  For a packaged service, the signing key, package name and row name must all
  stay the same to keep that pin.
- The ring-3 client (`userspace/lib/rpc/src/keys.rs`) caches the public
  half, calls the kernel for each static DH and rejects all-zero results.

## Keystore

Source: `crates/core/crypto/src/keystore.rs`, `crates/core/devif/src/keys.rs`,
`crates/core/syscall/src/keys.rs`, `crates/drivers/tpm/src/tpm.rs`,
`kernel/src/boot/keys.rs`, `crates/core/topology/Kconfig.topology`.

A task that signs, seals or derives does not hold the key: it holds a handle on a
key the kernel keeps, and asks the kernel to use it (the kernel-hosted `keys`
interface, an endpoint like `entropy`; no capability kind and no syscall number of
its own). The secret never reaches ring 3 (a key leaves only wrapped, and only if it
was made `wrappable`).

- **Policy.** Every key has one **purpose** (`SIGN`; `SEAL`, a key
  that seals and opens 32-byte blocks; `DERIVE`; `WRAP`), the **algorithm** of that
  purpose by its id (`keys::alg`: 1 Ed25519, the id signed formats carry; 0x8001 the
  synthetic-IV seal for `SEAL` and `WRAP`; 0x8002 HKDF-SHA256 for `DERIVE`), an **envelope** (any task
  of the owner, or only the owner's tasks that run the image that made it), a
  **time to live** and a number of **uses**. A use outside the policy is answered
  `DENIED` and is a `key-use` decision record (`Rule::KeyUse`): subject the calling
  task, then the handle, the op (1 sign, 2 seal or unseal, 3 derive, 4 wrap or unwrap,
  5 public key or destroy) and the reason (1 the key does not allow the op, 2 not the
  key's owner or image, 3 the uses are used up, 4 expired). A refusal is a durable
  receipt, at most 8 a second; past that it is a ring record. A policy with no
  algorithm (id 0, the shape before keys named one) is `BAD_ARGUMENT`; any id not
  served, the reserved ML-DSA-65 and SLH-DSA ids too, is `UNSUPPORTED` and is never
  computed as another. A signature and a public key have the lengths of the key's
  algorithm (`sign` answers the length). A wrapped key is bound to its purpose and
  algorithm; a block wrapped in the older shape (the purpose alone) is `REFUSED`.
- **Device keys.** Backend `device` names a key a device holds and signs with: admission
  answers either the bytes of a key the kernel holds or the device and slot to ask, never
  both. A device key signs only, is never wrappable and has no bytes anyone can read; its
  public key is the one the device gave at enrolment, and a signature the device returns
  leaves only once it verifies under that key. When the device fails nothing signs in its
  place (what the key protects comes back through the recovery code). A build with no key
  device answers `UNSUPPORTED`.
- **Per owner.** The table is shared and the keys are not: a handle belongs to the
  `owner_root` of the Domain that made it (0 is the system), another owner that
  presents it is refused with reason 2, and an owner holds at most
  `KEYSTORE_KEYS_PER_OWNER` of the `KEYSTORE_KEYS` slots.
- **Backends.** A volatile key is drawn from the entropy pool and lives in RAM. A
  named key is derived, with the owner, the purpose, the envelope, the image (for an
  image-bound key) and the name, from the root of its backend, so it is the same at
  every boot and nothing is stored: `boot` from the board seed of BOOTMETA's reserved
  sector; `tpm_nv` from a 32-byte secret in an NV index of the TPM (`KEYSTORE_TPM_NV`; on strict postures only with a bound PCR 4 the loader extended and a declared measured boot chain, `KEYSTORE_TPM_CHAIN`); `volume` from a 32-byte file on a volume
  (`KEYSTORE_VOLUME_ROOT_PATH`, best under an `aead = true` `[volume.NAME]` row, where
  it is ciphertext on the medium and a volume cloned to another board does not open). A
  backend without a root answers `NOT_READY`.
- **Op classes.** `READ` uses a key and reads its public part (live while the system is
  contained: a signature is not an actuation); `WRITE` makes a key (refused while
  contained: no new secret is minted then; opening a *named* key is served, since
  the board determines it); `EXEC` wraps. A holder narrows itself with
  the capability's `OP_MASK`: `SSHD.ELF` is granted `generate`, `public`, `sign`,
  `kex_cookie`, `sign_kex`, `login_prove`, `login_report`, `login_grant` and `login_drop`.
  When upgrading an installation with a signed topology, update the SSH server's
  `keys` mask to include both new exchange operations and sign the updated topology.
  The previous mask allows the daemon to open its host key but refuses the first exchange.
- **Where the bytes go.** A request has seven words and a reply six. A name, a 32-byte
  secret or block and a sealed block (the 32 bytes and a 16-byte tag, an
  HMAC-SHA256-keyed synthetic IV with ChaCha20) and a public key travel inline; a signature and a
  message of up to 256 bytes do not, so `sign` works in a one-page memory object the
  caller shares for the call (`azos_libsys::dev::keys_sign`).
- **The console login** is the `login` op (the eleventh; `EXEC`, the one op of the
  login service's mask). It is not a use of a handle: it checks a credential
  against the signed topology and arms a grant. See "Console login" below.
- **An SSH login** is `login_report` (the twelfth, `WRITE`): the SSH server says what it
  decided by public key and the kernel writes the `login` record (method 2, the server
  as subject), so it is in the sealed security log. The report names the user, and the
  record names that user's `[login.NAME]` row (its topology row id; none for a name the
  topology does not list). A key exchange the server refused (method 6) and a request it
  refused after a login (method 7) are `login` records too (reason 3), with
  Kconfig `SSHD_SEALED_REFUSALS`. The server reports refusals of one kind once per window (10 s,
  up to an hour while they go on), and `attempt` of a record of several is how many there were.
  The server's own text logs are two: who logged in is in `/fat/SSHLOGIN.LOG`, what was refused in
  `/fat/SSHAUTH.LOG`, each with the older half in `.OLD`. No refusal is written to the first, so
  a flood of them does not rotate a login out. A reason a key login cannot have is `BAD_ARGUMENT`.
- **An SSH command runs as the user who logged in** with Kconfig `SSHD_USER_SESSION`:
  an admitted key login also opens the server's key session of that user, and
  `login_grant` (the thirteenth, `WRITE`) arms the connection task's one-shot grant
  for that user's root before each command, which `SPAWN_F_USER` spends as the console
  login's does. `login_drop` (the fourteenth, `WRITE` or `EXEC`; the login service holds it
  too) drops the armed grant and the session: at the end of a connection and for a spawn
  that failed. The kernel checks that the user is the one of the session the same task
  reported.
- **What an administrator runs over SSH** (Kconfig `SSHD_ADMIN_TOOLS`): `POWER.ELF`, `OTA.ELF` and
  `AZPKG.ELF` (`builder::SSH_ADMIN_IMAGES`). A launch grant is not enough for a task of the SSH
  server's row: the spawn must also spend a login grant (`SPAWN_F_USER`) whose user is an
  administrator when it starts, a `[login.NAME]` row with `admin = true` whose account the device holds, or
  the user the device made while no row lists a login, and the session that user's key opened must still be open
  (a key that is changed or removed ends it). So a plain user, a second start with one grant, a start
  with none and a server that names an administrator who did not come in are refused, each with an
  `exec-grant` record (basis 19, or 4 when a spent grant is asked for again). **Limit:** a server that is taken over while an
  administrator's session is open can use that session, for the orders below and as often as it likes, and can keep it open after the client
  has left: the kernel does not see the connection, and the session lasts until the thread that opened it ends or the key
  is changed or removed at the console. The kernel also judges the order in the
  request (`azos_abi::ssh_orders::judge`): only `shutdown` and `reboot` of the first, `status`, `rollback` and `switch` of the second and what
  installs, updates or lists of the third are taken, `remove` with Kconfig `SSHD_ADMIN_PKG_REMOVE` (on with the tools) and `admit`
  with `SSHD_ADMIN_PKG_ADMIT` (off unless chosen), with no word more, and only for a tool that ends with the task that started it
  (`SPAWN_F_DIE_WITH_PARENT`); the rest is refused with basis 20. The record of a start, admitted or refused, says which
  `[login.NAME]` row asked for it (0: the user the device made), never a name. A connection that breaks cuts no install in two: the installer goes
  on with the package it was given, and a switch is one boot record. Without the option the kernel
  starts none of the three for it. The console's programs are not asked.
- **The passphrase besides the key** (Kconfig `SSHD_ADMIN_PASSPHRASE`, on above the General level). `ota rollback` and `switch`
  and `azpkg install`, `remove`, `update`, `upgrade`, `fetch` and `fetch-update` change what the machine runs, and `azpkg admit` is
  judged with them, so the key alone starts none of
  them: without the passphrase the spawn is refused with basis 21. The server asks for it as it does for a USB device
  (`SSHD_USB_APPROVE`): at the prompt of a session with a terminal, not shown, with what was typed ahead dropped.
  `login_confirm` (the twenty-fourth, `WRITE`) takes a mark of the order (`keystore::order_mark`: the image and its words) and
  the credential made from the passphrase, spends the
  grant `login_grant` just armed and, when the kernel finds the credential right, the user an administrator and the session still
  open, arms one that starts that order once and no other that needs the passphrase. The tries share the
  count and the lock of the USB answers over SSH, and the console login still opens. A right one is a `login` record with method 10,
  also when no order follows, and a wrong one a refused one. So a stolen key changes nothing in what the machine runs. **Limit:** a
  server that is taken over sees the passphrase an administrator types in it, and can use it for as long as it is that user's.
  Without the option, or without `SSHD_ADMIN_TOOLS`, `login_confirm` tries no passphrase and answers `UNSUPPORTED`.
- **The kernel verifies the client's signature itself.** `login_prove` (the fifteenth,
  `WRITE`) takes, in a one-page memory object, the client's ssh-ed25519 key, the SSH
  session id and the signature. The kernel rebuilds the RFC 4252 section 7 message for
  that user and the `ssh-connection` service, requires the key to be one the user's
  `[login.NAME]` row lists, and verifies Ed25519. An admitted `login_report` is accepted
  only right after a proof of the same task for the same user, once; otherwise it is
  `DENIED` and recorded as a refusal.
- **The session id is one the kernel witnessed.** `kex_cookie` (the sixteenth, `WRITE`)
  hands the server a random cookie for its KEXINIT. `sign_kex` (the seventeenth, `READ`)
  takes the RFC 4253 section 8 exchange-hash input, up to 72 KiB (two 35000-byte
  KEXINIT packets and the other fields), in one contiguous memory object of whole
  pages. The kernel keeps the cookie, witness, proof and key session per task, in a
  fixed table (`BUSY` when it is full), and clears them when the task exits. The kernel spends the cookie, then hashes the input with SHA-256. In the
  same pass it checks that the fourth string begins with the server KEXINIT message
  number followed by that cookie. Starting another exchange or closing the session
  discards the task's pending witness and proof. The kernel signs the hash with the host key. A successful
  `login_prove` spends that witnessed session id. Presenting the same client signature
  again would require recreating its exchange hash with a fresh cookie. A plain
  `sign` leaves the witness unchanged. A key exchange after the first (a rekey) is signed
  with `sign` and leaves the session id as it was.
- **The first user** is the SSH server: its host key is the named key `sshd.host`,
  bound to its image and derived from the board seed. The file `/fat/SSHHOST.KEY` and
  the sealing in ring 3 are gone; a compromised server can sign key exchanges (as it
  could) but cannot read the key, import another or wrap it out.

## Console login

Source: `crates/core/syscall/src/keys.rs` (`login_in`), `crates/core/crypto/src/keystore.rs`
(`login_public`), `crates/core/sched/src/domain.rs` (the grant, `begin_login`),
`crates/core/syscall/src/ushell.rs` (`SPAWN_F_USER`), `userspace/services/logind`,
`userspace/services/termd/src/{secure,service}.rs`, `userspace/lib/login`,
`crates/drivers/console/Kconfig.console` (`CONSOLE_LOGIN`), `crates/core/topology/Kconfig.topology` (`LOGIN_*`).

With Kconfig `CONSOLE_LOGIN` and at least one `[login.NAME]` row in the signed topology the
console is **gated**: the native shell is a session of a user, started by the login service,
not by the component manager. With no such row and Kconfig `CONSOLE_FIRST_USER` off (the General
posture), or with `CONSOLE_LOGIN` off, the shell starts as it always did and nothing asks for a
credential. With `CONSOLE_FIRST_USER` the console is gated from the first boot (below). The gate is decided once, by the topology
(`azos_topology::builder::console_gated`): the kernel's launch plan leaves the shell out of
the manager's view, and only a gated console seeds the terminal server with its call right on
`endpoint.login`. A terminal server without that right never asks; with it, a login service
that does not answer keeps the console locked (fail closed: the server ends and the manager
restarts it).

- **Secure-attention key.** Ctrl+Alt+Del (input event ring) or the byte
  `LOGIN_SAK_SERIAL_BYTE` on a serial line. The terminal server owns console input, so it
  alone sees it. The user's session ends first, then the server asks for the name and the
  passphrase itself; the shell never reads them and the passphrase is not echoed. The server
  does not own the console's output: a system service may still print over the prompt.
- **Sound.** Under `CONSOLE_LOCKDOWN` the shell's tools hold no sound of their own. With Kconfig
  `CONSOLE_LOGIN_SOUND` the row of `TOOLBOX.ELF` lists the call right on the audio server, and the
  kernel mints it when the program starts only if its Domain is in the session of a person who
  logged in at the console (`row_seed::in_session`: the login writes how the user was known, and every
  Domain beneath inherits it). A program started with nobody logged in, or in a session over SSH, gets
  none; the right goes with the Domain at the logout, and the audio server drops what that program had
  still posted. Recording asks
  for the `mic` effect of the program's class, which no login gives.
- **Credential and record.** The server makes 32 bytes of the line (PBKDF2-HMAC-SHA256). Nothing derived from the passphrase is stored: the
  `[login.NAME]` row lists the public half of an Ed25519 key made from the board's root, the
  user's id and name and the credential (`login_public`), so a verifier is bound to the board. `login_enroll` (`tests/host/logind-tests`) computes it.
- **The first user.** With `CONSOLE_FIRST_USER` (on above General) and no `[login.NAME]` row, the prompt asks for
  the device's code, a name and a passphrase of 8 characters or more, twice, and offers no login. `keys.first_user`
  compares the code in constant time, gives the name an account (an id above every earlier one) and keeps the user in the
  device sector under an HMAC of the board's root (`crates/core/topology/src/first_user.rs`), on the medium before anyone
  is let in; the session starts and from then on that user logs in like any other. The account joins the record as the
  medium holds it, so an erase the boot has not confirmed yet stays undone; a record that does not read whole makes nobody,
  and a flush the medium cannot confirm leaves the user to log in from the next boot: the console says so, apart from a user
  that was not written, and takes no other first user until then. The first user and every other change
  of the two records (the erase of a confirmed boot, the floors) write one at a time, each from what it read: while another
  holds them the console says "not available now" and the person asks again. A user record that cannot be written puts the
  record and then the accounts from before it back, so no entry is left that no record names. The code is 60 bits derived from the
  board's root: `tools/sign/companion_pin_provision.py --user-code-out` prints it for the label, and the device does not show
  it, but for a machine that made its own identity at its first boot: it has no label, so the code is on the trusted plane from the
  boot until the first user is made, unless a question takes its place. `LOGIN_MAX_FAILURES` wrong codes in a row lock it for `LOGIN_LOCKOUT_S`. The device makes one user; more come from
  the signed topology, whose rows need an id above this one's. A row with the same name takes its place, and
  `erased = true` with its id and name ends it. A board with no root makes no user and its console stays shut. "No user
  yet" is a record too: `tools/sign/companion_pin_provision.py` seals it with the board's secret, and only with it does the
  console ask for a first user. A record that is missing, zeroed, damaged or another board's, or whose account is gone,
  keeps the console shut until the tool runs again, and the boot says so; so does an image without the login service. Someone
  who kept a copy of the reserved tail from before the first user can put it back. The first user goes on logging in after
  a signed topology enrols others, until one erases it. A signed topology made
  before this op existed needs `first_user` in the login service's `keys` mask. The same goes for `device_answer`, and for
  `login_confirm` in the SSH server's mask.
- **The first user's SSH key.** `keys.ssh_key` (`EXEC`, the login service's mask alone) gives that user one ssh-ed25519 public
  key, replaces it, or removes it with zeros. It spends the grant `keys.login` just armed for the same user, so the
  passphrase is asked again for every change, under the same lock after wrong ones. The key lies in the device sector under
  an HMAC of the board's root and the account's own secret over the device id, the account's id, the number of the change
  and the key (`crates/core/topology/src/ssh_key.rs`), and a replaced one is in neither copy. The view `inspect.logins`
  lists it as `first/{user, key}` while the account is kept and no `[login.NAME]` row has the name. A key of small order is
  refused, and under containment every new one is, with an answer of its own; a removal is never refused for containment.
  - *At the console.* `?` in place of a name at the login prompt that Ctrl+Alt+Del opens: paste the line of the `.pub`
    file, or type `show` or `remove`, then the name and the passphrase. The prompt shows the key's `SHA256:` fingerprint.
    It says that a key is set or removed only when the kernel says that the change was kept: on the disk, and counted by the
    TPM on a machine that has one. A removal that the TPM counted holds even when the disk failed.
  - *What a change ends.* The kernel's SSH session of the key before it and any proof made with it end at once, so no new
    command starts. The server looks every second and then closes the connection; a command that already runs goes on until
    then, and a server that does not look leaves it running. With no key left the server closes its port at that same look,
    before the connections are over, and opens it again only for a new key. The key goes with the account: after the
    accounts are cleared, a new first user with the same name and number does not have it.
  - *Records.* Each change and each refusal is a `key-change` record, written after the disk's answer: an admission only for a
    change that was kept, and the reason `NotKept` for one that was not. Before the TPM counts the change and the disk is
    written, the flight recorder keeps, on the disk, that it is about to come. If it cannot, a new key is refused and the one
    before stays as it was; a removal goes on, because the key may be stolen. If the power fails before the change has its
    record, the next boot says whether it was made, and when no key logs in any more. A write that fails is told from one that is not
    confirmed: after the first, and when the TPM did not count a removal, the key before the change may count again at the next boot, and
    the console says so.
  - *An old copy of the disk.* The TPM counts the changes (NV counter `0x01500009`, which never goes back, not even when it
    is undefined and defined again). A record with another number is no key, so a removed key
    stays removed when an old copy of the reserved tail comes back. There is room for two records, and a new key takes two
    counts: the old key is sealed also for the first, the new one for the second, each before its count, so wherever a power cut
    comes one of the two logs in, and the next boot says whether it is the new one. A removal counts twice as well, because a
    change that was cut may have left a record for one count ahead. The next boot ends a cut change. It makes a removal. For a key that
    was not set it counts twice more with the old key kept, so the key it tells as not set opens on no copy of the disk. An end that
    is not kept is told and tried again at the boot after. While a change is open, whoever holds a copy of the disk from it can bring
    its new key.
    A disk that does not take or confirm a write ends the change with the old key in force, so on a disk that never confirms one the
    old key is removed first and then the new one is set, and the console says so. A key set
    before the machine had its counter opens no more: it is set again. The
    counter is not bound to a PCR, so a key outlives an update; whoever can raise it only ends the key. On a
    machine whose TPM does not work no key logs in and none can be set, and the boot says so; a removal still clears the
    disk, and is told as not done. That holds for every TPM that counts as found ("TPM" above), also one the kernel cannot start or has no
    driver for. On a machine where no TPM is found, which is also one whose firmware hides it, nothing
    counts the changes: someone who kept a copy from before a removal can put the key back if no TPM counted it, and the
    console says that when a key is set. A removal made while the firmware hides the TPM is not counted either, though it is
    told as done: a key the TPM counted before opens again once the TPM is back and an old copy of the disk with it.
  - *When the TPM does not answer.* The boot asks for the count three times at most, a tenth of a second apart, when the answer is
    lost or the TPM says "not now". Another error ends it at once. No count is guessed: with no answer the key logs nobody in until a
    boot that reads the count, or a change at the console that the TPM counts. The boot says so and records it
    (`hardening-fallback` subject 28).
  - *Getting back in with no console.* The SSH port is open while somebody has a key, so on a machine with this key alone it
    closes when the key was removed, the accounts were cleared, a `[login.NAME]` row took the user's name, the board's root or the
    disk's record cannot be read, or the TPM did not give the count. For the last one, start the machine again, best with the power taken away: the TPM is asked anew, and nothing was
    lost. If the port stays closed, connect a screen and a keyboard, or the serial line, and set the key again. A TPM that is broken
    for good takes no key there either. Then the way in is a signed topology with a `[login.NAME]` row: the kernel does not ask the
    TPM's count for those keys. Give a machine that nobody can reach such a row from the start.
- **The op.** `keys.login(user, credential)` (`EXEC`; the login service's mask lists this op,
  `first_user`, `ssh_key`, `device_answer` and `login_drop`) compares in constant time with every key of the row. `LOGIN_MAX_FAILURES` refusals in a row lock this op for
  that name `LOGIN_LOCKOUT_S` seconds. A user's `owner_root` is the `id` of the row, never 0 and
  never the row's place: removing or moving a row changes no other user's keys.
- **Accounts.** The device keeps a record of the accounts it has seen, beside the topology
  counter floor in the reserved tail (`KACC`, `crates/core/topology/src/accounts.rs`): for each the
  id, the name and a random secret, and the highest id ever given. A user's named keys are derived
  from the backend's root **and** that secret, so neither the root alone nor another account gives them.
  A new account takes an id above every earlier one; a known id under another name, and an unknown
  id that is not above the highest, are refused at boot and name nobody. The record holds 8 accounts.
  - *Removing a row*: nobody logs in as that user and nobody reaches the keys. The entry stays, and the
    same id with the same name brings the account back. A missing row never frees an entry, so a mistyped
    id destroys nothing: when the new accounts of a topology do not all fit, none is added, and each boot
    names the ids it holds that no row names, with the row that erases each. Only that row destroys keys.
  - *A mistyped erase*: an `erased = true` row whose id the device holds under another name erases
    nothing, and the boot says so.
  - *Erasing*: `erased = true` in place of `ssh_key`. The account's keys are out of reach from that boot
    on; once the boot is confirmed the secret is overwritten and nobody, the administrator included, can
    derive those keys again. The row can be dropped after that; the id stays used. Both copies of the
    sector are overwritten, and an erase cut between the two writes is finished at the next boot, whatever
    the topology says then: a medium that remaps sectors may keep an old copy, which only destroying the medium removes.
  - *Durability*: a new account whose record the medium wrote without confirming the flush logs in from the next
    boot, which reads the record back.
  - *Limits*: a medium with no records store, or a damaged record, gives users a login and no named keys
    (`NOT_READY`). `tools/sign/device_provision.py --clear-accounts` starts the record again, and with
    it every user's named keys are gone. Volatile keys and the system's own (`owner_root` 0) do not depend on it.
    Someone who can write the medium's reserved tail can restore old copies of the sector.
- **The grant.** A verified credential arms a one-shot grant for the calling task
  (`LOGIN_GRANT_TTL_S`), spent by its next `SPAWN_F_USER` spawn: the child's Domain, and every Domain
  beneath it, is owned by the user's root (its keystore scope). Spent at the start of the
  spawn; without a live grant the spawn is `Denied`.
- **Records.** Every call is a `login` decision record (`Rule::Login`, method 4): `Admit`
  with the user's root, or `Refuse` with the failures in a row and a reason (1 wrong secret or
  unknown user or a wrong device code, 2 locked out, 3 the console opens for nobody but a first user, 4 no board root,
  5 no signed topology). Every verdict of the
  rule is a durable receipt, so the SSH server's admit records are kept too. With nobody
  enrolled and an open console one `Admit` of the system's session is recorded. `why list -r login` shows them.
- **A session that will not end.** The prompt is drawn only once `Login::end` reports no
  session left; a shell that survives the forced stop keeps the session, every login is
  `NOT_NOW`, and a service that cannot be asked counts as a session that may still run.
- **Limits.** The lock counters are in RAM. A board with no key sector cannot enrol a console
  user. A shell that dies while the terminal server is outside one of its calls leaves the
  server in its accept until the login service restarts it.

## Break-glass repair

Builds on: `crates/core/ota/build.rs` (embedded keys), `crates/core/topology/src/neverallow.rs`
(`safe-row-minimal-authority`), `crates/core/topology/src/signed.rs` (`safe_set_admits`),
`kernel/src/boot/safe_set.rs`, `crates/core/syscall/src/khost.rs` (per-op masks),
`crates/core/abi/src/families.rs` (`ota` ops), `crates/core/syscall/src/power.rs`,
`crates/core/recovery/src/ota.rs` (the kernel-only install), `crates/core/crypto/src/breakglass.rs`
(the delay, the cap and what clears it). Kconfig `SAFE_MODE_BREAKGLASS`.

A machine in safe mode with no console (a release image has none, `CONSOLE_LOCKDOWN`) and
nobody beside it is repaired over the network or not at all. Break-glass repair is that path:
the credential is a signature by an offline key over a challenge the device itself issued, and
what it unlocks is a closed list of verbs, each held as a capability. This section is the
contract of the service: its own pieces (its row, its kernel op, its counter, its Kconfig
limits) are requirements, the files above are what it builds on, and a change it requires in
one of them is named as such.

**Build option.** Kconfig `SAFE_MODE_BREAKGLASS`, chosen per profile: on by default in server,
gateway and iot-hmi, whose profiles have a remote repair network; off in desktop and in every
other profile. A profile that turns it on turns the sealed log (`SEC_LOG`) on with it. It depends on `SAFE_MODE_SET_SIGNED_MINIMAL` (under `SAFE_MODE_SET_NONE` no
ring-3 row runs in safe mode, so there is no service), on `SEC_LOG` (an attempt that cannot be
recorded in the sealed log is refused) and on `OTA_SIG_MANDATORY` (the install verb never
takes an unsigned image). With the option off, no row, key, counter, op or firewall opening of
this section is built.

**Key.** A dedicated Ed25519 public key, embedded by `crates/core/ota/build.rs` from a key file
of its own, named by a build variable of its own as `MODULE_PUBKEY_PATH` names the module key.
Its private half never sits on a machine the devices can reach. It verifies break-glass
certificates and nothing else, and no other key verifies one. The build refuses it when its
bytes equal any other embedded key: the firmware key that signs images and updates
(`PROD_PUBKEY_PATH`), the rotation root (`ROOT_PUBKEY_PATH`), the topology key
(`TOPOLOGY_PUBKEY_PATH`) and the module key (`MODULE_PUBKEY_PATH`). The same build script
already refuses a rotation root equal to the firmware or module key and a module key equal to
the firmware or topology key; the break-glass key joins those checks and is compared with all
four. A release or certifiable build refuses the test key in this role, and refuses
`SAFE_MODE_BREAKGLASS` on with no key named. At run time a key that is absent or all zeros means
the listener is never opened (fail closed), and the boot records why in the `break-glass`
class.

**Who decides.** The kernel, not the service's row: it draws the nonce, holds it, verifies the
certificate against the embedded key, counts the failures, arms the verbs and writes every
record, as it decides a console login and writes its `login` record. The row terminates the
transport, relays the one message and calls the verbs it was armed with. A row taken over
before a certificate was accepted holds no verb.

**Challenge and certificate.** Over the authenticated channel the device speaks first: its
device id (the 16 bytes of the device record that `TOPOLOGY_BIND_DEVICE` also checks), a
32-byte nonce from the entropy pool and its uptime. An unseeded pool gives no nonce: the
session ends with nothing sent. The certificate is an Ed25519 signature by the offline key over
a domain tag of its own (`azos-breakglass-v1`), the algorithm id, the device id, the nonce, the
channel binding of the session it is sent on (below) and an uptime cap in seconds. Uptime is the kernel's monotonic time since this boot; no wall clock
is read, so a forged time source cannot stretch a certificate, and a certificate cannot outlive
the boot that issued its nonce: it expires by construction. The device refuses a cap at or
below its uptime, and ends the session at the lower of the cap and a device ceiling set by
Kconfig beside `SAFE_MODE_BREAKGLASS`, whatever the cap says.

The answer is one message of a fixed length for the device's algorithm; any other length is
refused before a field is read. That message and the transport's server handshake are the
whole surface before authentication, and both are fuzz targets. The device then checks, in
this order: the algorithm id is its own; the device id is its own; the nonce is the one this
session was given (constant-time comparison); the channel binding is the one the device computes at
its own end (constant-time comparison); the cap is ahead of the uptime; the signature
verifies. A nonce is taken once, and only on the session it was sent on; it is dropped when
the session ends, fails or passes its handshake deadline. One connection before authentication
is served at a time.

**Channel.** Only the authenticated transport, QUIC or TLS, version 1.3 only: a client that
offers an older version is refused. Never plaintext: the service does not use the TCP stream
of the recovery console's `ota recv` and has no fallback port. The certificate is bound to the
session by the `tls-exporter` channel binding (RFC 9266: 32 bytes under the label
`EXPORTER-Channel-Binding` with an empty context, unique for every TLS 1.3 connection). The
operator signs the value of the operator's own end and the device compares it with the value of
its own, so a machine in the middle that relays the nonce ends two sessions with two values, and
the certificate it obtains is refused. The peer is anonymous to the transport: the certificate is
what authenticates it. The operator's tool signs only for a device id it was told to repair.
The server presents a self-signed certificate made for the session, because TLS 1.3 asks for one:
it names nobody and proves nothing, and the operator's tool does not judge the device by it. The
ring-3 row reports the channel binding to the kernel, so the binding stops a machine in the
middle, not a row that was already taken over; what bounds such a row is that it holds no verb
until the kernel's verdict and then only the listed ones, for one window. There is no shell, no
SSH server and no file write.

**Uses and attempts.** One successful use per boot: once a certificate is accepted no other
nonce is issued until the next boot, and the listener closes when the session ends. A refused
message is a failed attempt and ends its session. The failures of a boot are bounded by a
Kconfig limit, past which the listener stays closed for the rest of the boot. Across boots a
failure counter persists, sealed as the other counters are: with a TPM, an NV index of type
counter of its own (it only rises), with the count at the last success kept beside it; without
one, a record of the kernel's record store. Every change of it is a `break-glass` record, so a
counter rewritten offline disagrees with the sealed log. Each boot opens the listener only
after a delay that doubles with the failures since the last success, up to a ceiling. Past a hard
cap of failures, a Kconfig limit, the listener is not opened at all until someone acts at the
machine itself: no message, no certificate and no reboot clears the cap. The rule is
`crates/core/crypto/src/breakglass.rs`. Two acts clear it, and the kernel is the one that sees them:

- **The device's code on a trusted keyboard.** After the secure-attention key the console takes the
  code of the device's label (the one `CONSOLE_FIRST_USER` takes), and nothing else, on a keyboard
  the kernel trusts. Wrong codes have a count and a lock of their own (`CodeTries`), which only
  that keyboard moves: no login spends these tries, and one over the network cannot lock them.
  A board with no secret has no code, so this act does not exist there.
- **The board's button, held through the boot**, on a machine with no screen: from the kernel's
  first read of it to the last one before safe mode. On a machine with a screen the button clears
  nothing, since the code can be asked for. A button that cleared the cap counts again only after
  it was seen up, a fact kept with the count, so a stuck or shorted one clears it once. A board
  whose description names no button has none.

Either act clears the count since the last success, so the delay goes with the cap; the counter
itself never goes down, and the same number of failures reaches the cap again. The act opens no
listener by itself and is no certificate: remote repair still needs one. It leaves a
`break-glass` record that says which act it was. A machine with neither a code nor a button is
repaired by writing its medium. A stored count that says more failures were cleared than ever
happened is taken as the cap.

What the service brings with it, beside its row, its op and its key: the Kconfig limits the rule
takes (`Limits`: the hard cap, the delay and its ceiling, the code's tries and their lock), the
persisted `Attempts` with the button's mark, the console's path for the code behind the
secure-attention key, the board's button in its description, read at the first and the last
moment of the boot, and the record of each act.

The cap has a cost: whoever reaches the port can spend it with forged messages and close
remote repair until someone is at the machine. A deployment that opens the port wider than the
operator's network accepts that.

**Verbs.** After the verdict the kernel arms the grants below on the row, and they lapse at the
end of the window. Each is a capability with an op mask, which `admit` in
`crates/core/syscall/src/khost.rs` enforces per op, never a "root" identity:

| Verb | Capability | What it does |
|------|------------|--------------|
| log tail | `MemObj klog.sec`, read-only, under the auditor role | reads the last records of the security ring; it cannot write a record, hide one or declare a loss ([Auditors](#sealed-security-log)) |
| boot record | `ota` endpoint, a read-only op | reads the boot record (BOOTMETA); `OTA_OP_STATUS` returns a summary, and the contract requires a read-only op that returns the whole record |
| install | `ota` endpoint, an install op the contract requires | the slot image, or a signed system set, travels over the session and goes through the install of `ota recv` with every guard ([update.md](update.md)), except the trial guard in a safe mode entered because `last_good` is in `bad_slots`, where a signed image is the way out: the image's own signature by the firmware key, the floors, the trial and confirmation guards |
| rollback | `ota` endpoint, `WRITE`, mask `OTA_OP_ROLLBACK` only | returns to `last_good` at the next boot, with that op's refusals |
| reboot | `power` endpoint, `WRITE`, mask: reboot only | an orderly reboot; the mask keeps shutdown, suspend and the energy policy out of reach |

The certificate authorises the session, never an image: an installed image still needs its own
signature. No verb releases the e-stop, confirms a boot, lowers a floor, or writes the topology,
the configuration or a file.

**Records.** Class `break-glass`, a high-value class (its records trigger an urgent seal) with
its own quarter of the rate cap. One record each for: the listener opened, or not opened and
why; every attempt and its verdict; every act at the machine that clears the cap; every verb and
its result; the end of the window. Fields:
the SHA-256 of the device id the message names, the event, the verb, the result, a reason code
(malformed, another algorithm, another device, nonce unknown or spent, cap already past, bad
signature, another session, already used this boot, failure limit of the boot, hard cap reached,
unseeded pool, no key) and the failure count.
Not recorded: the certificate, its signature, the nonce, the peer's address or any transport
identity. An install also leaves the `update` record any install leaves.

**The window.** It opens at an accepted certificate and closes at the lowest of the cap, the
device ceiling and the session's end; one per boot; failures bounded per boot, slowed across boots
and capped. It does not cover microcode images or pkgd packages: the install verb takes a kernel slot
image only, and those keep their own keys outside the update rotation. It does not replace the
recovery console: a board that has one keeps it, and the service adds no shell to it. The
actuators stay held, as in every safe mode.

**Where it runs, and the one exception.** In safe mode, as a row of the signed topology marked
`safe`: `safe_set_admits` stays the single place that starts a safe row, so a built-in,
missing or refused topology runs no service, as it runs no safe row. Unlike the other `safe`
rows, which run in every mode, this row starts only in safe mode: a change the contract requires
in `kernel/src/boot/safe_set.rs`. The network stack and the NIC drivers it uses are the kernel's and run in safe
mode as outside it; no driver row is admitted as `safe`, so a NIC served by a ring-3 driver is
not reachable in safe mode.

`safe-row-minimal-authority` is an allow-list: the rows that may be `safe` (`SAFE_MODE_ROWS`)
and, for each, the exact grants it may hold. With `SAFE_MODE_BREAKGLASS` on, the rule gains one
named exception and no other change: the break-glass row joins `SAFE_MODE_ROWS` and holds
exactly the kernel-hosted break-glass op, the entropy endpoint, one listening port and the verb
grants of the table with their masks. Its reboot and install grants
are the two places a `safe` row changes power or writes an image, bounded by their masks and
dormant until the kernel's verdict. Listening is a grant like the others: a socket comes only from
a row's network grant (`kind = "net"`), which names what it opens and on which ports. The
break-glass row holds `listen` on its one port and no `connect`; every other `safe` row that
holds a network grant is refused by this rule. The contract requires that in safe mode the
firewall admits inbound traffic to that port only.
A topology that marks another row `safe`, or gives the break-glass row anything beyond its
list, is refused at admission; with the option off the rule is what it is without it.

## Link keys

Source: `crates/core/syscall/src/link_key.rs`,
`crates/core/crypto/src/secure_channel.rs`,
`userspace/services/companion_client/src/link.rs`, `userspace/lib/rpc/src/chan.rs`,
`crates/core/topology/Kconfig.topology`.

There are two kinds of authenticated link.

**Companion link** (robot domain). The link lives in the ring-3 behaviour engine (`COMPCLI.ELF`); the kernel's part is the `linkkey` endpoint and the UART e-stop reader. While containment is armed, that engine's socket to the configured companion (CONFIG.INI `behavior_server_ip:port`) is the one network write still admitted, identified by the `authority` endpoint grant and by the peer address, never by name; it carries the operator's signed clear, and every other socket write of every task stays refused. A 32-byte board seed is provisioned into
reserved tail sector 0 of the boot medium, as a record with a magic, a version
and an integrity tag (`tools/sign/companion_pin_provision.py`). That sector is outside
the FAT volume and the USB mass-storage export never reports it, so a USB host
cannot address it. The kernel reads it only when no partition and no FAT32
volume reaches the tail, and refuses a sector that holds no valid record (a raw
key, a torn write, filesystem data): the link then stays down. There is no
write path from a running task. Ring 3 never reads the key;
it uses it through the kernel-hosted `linkkey` endpoint, which is refused unless the
caller holds an `Endpoint` capability with `READ` that the signed topology
granted (no op returns a key: the link's own half is a Diffie-Hellman by
`link_dh`; `RPCSRV.ELF`, `MCPD.ELF` and `ZENOHD.ELF` use `node_dh` for their image identity). No secret is shared with the companion: each side holds its own static private key and the other's public pin
(`tools/sign/companion_pin_provision.py --robot-pin-out` prints the robot's). The link is
always a Noise session: there is no plaintext mode, no MAC-only mode and no
runtime switch (a `CONFIG.INI` key would live on the FAT volume of a
removable card, so it would be an attacker-writable downgrade). Without the key the
link does not run. Over a TCP connection:

1. The handshake is Noise (`noise.rs`) in `ChaChaPoly_SHA256`, and the robot is
   the Noise *initiator* (it dials the companion and speaks first). The pattern is
   always `IK`: the signed topology's `[peer.companion]` row pins the companion's
   static public key (`noise_pk`; the `linkkey` endpoint's `companion_pk` op hands it
   to the ring-3 link client), and the companion proves in message 2 that it holds the
   private half. With no pin there is no link. The robot's static key is its own use
   of the seed (HKDF-SHA256, never a key used as a curve scalar;
   `crates/core/crypto/src/board_seed.rs`: robot static, DICE node keys, keystore
   `boot` root, sealed azvol rows) and never leaves the kernel: the link client only
   asks `link_dh` for Diffie-Hellman results. The companion's operator registers the
   robot's static public key as the robot pin (`companion_pin_provision.py --robot-pin-out`,
   or `link_dh` of the base point); the companion refuses any other robot static in
   message 1. The pin is public and gives no other use's key. The prologue binds the
   link version and the pattern. A failed handshake ends the connection; there is no
   `REJECT` frame. The handshake hash gives a session id, kept in a replay cache.
2. The transport: Noise transport messages, framed with a 2-byte big-endian
   length (also the associated data), ChaCha20-Poly1305, the nonce being the
   cipher state's counter, which the wire does not carry. A dropped, repeated
   or reordered frame fails the AEAD and ends the session, which also closes
   in-session replay. A bare 16-byte tag (an empty message) is the rekey
   signal: both sides replace that direction's key with Noise `REKEY`. The
   sender rekeys at 2^20 messages, 1 GiB, a wall-clock interval of at most an
   hour, or on request; the receiver enforces the same limits.
3. The ring-3 engine seals one companion-protocol packet per transport message (it
   reads a run of packets out of one). There is no second MAC
   or replay floor inside it: replay is refused by the transport's message
   counter within a session, and a frame recorded in an earlier session fails
   the AEAD under the new keys.

An ephemeral key is 32 bytes the ring-3 client draws from the kernel entropy
pool (the `entropy` endpoint), per connection. An unseeded pool refuses the
draw on every build, so there is no handshake and no link until it seeds.

Policy symbol:

| Kconfig symbol | Effect |
|----------------|--------|
| `LINK_PROVISIONING_ENFORCED` | Compile-time (cargo feature `link-provisioning-enforced`, which only Kconfig sets), no runtime override; on by default except in a `BUILD_TYPE_DEV` image of the General posture (forced on in `BUILD_TYPE_CERTIFIABLE`). Boot halts rather than go on with no valid link key. The UART bridge carries no session and no command: on a robot the kernel initialises the line in the robot's install (independent of `NET`), says at boot whether it is ready (the SoC UART answered and carried a byte back in loopback), absent (a build without the bridge hardware) or dead, latches the e-stop and records it on a dead one (the boot goes on; the operator's signed release lifts the latch), and takes only e-stop frames from it. The ESP32 on the far side is not probed: its relay answers no probe frame. The link itself is the same Noise session in every build. |

**Node-to-node RPC links** (`userspace/lib/rpc`). Every session is
authenticated. A node dials with `Noise_IK_25519_ChaChaPoly_SHA256`: the dialer
knows the answerer's static key (its `noise_pk` in the topology's `[peer.NAME]`
row), sends its own encrypted in the first message, and the answerer accepts
only if that key is the one its topology pins for the node id the hello states.
Both static keys are the signed topology's. The node ids, the dialer's boot
epoch and a nonce are mixed into the Noise prologue, so an edited header makes
the handshake fail. The epoch is the device's boot count with its top bit set
when the kernel made this boot's count durable, else a value that tells boots
apart with the bit clear. A Hello is judged by order (an older counted boot is
refused whatever its nonce) only when both its epoch and the highest one
answered for that peer carry the bit; otherwise it is judged against the
nonces answered in the last four epochs of that peer, so a boot whose count was
not durable is still answered and does not block the next counted one.
A torn boot count is not restarted: the device keeps no count from then on,
and its peers judge each boot within its own epoch. A reflash that clears the
device sector restarts the count at 1, and every peer that answered a higher
count refuses that node's Hellos until the peer itself reboots.
Every Hello carries mac1, a MAC over its header and Noise message under the
pair key of the two nodes (`RPC_HELLO_MAC1`, on wherever the RPC server is in
the image): the key agreement of their static keys, made once per pinned peer
when the topology is read, so only the node a Hello names can make it. mac1 is
checked before anything else, under load or not: a forged Hello costs one MAC
and never reaches a key agreement. The answer, a HelloAck, ends in an ack mac
under the same key over its header and Noise message, which the dialer checks
before its key agreements: the Hello's nonce travels in clear, and a forged
answer to it costs the dialer one MAC, not four key agreements. Before the key agreement a Hello costs a few
comparisons. A node whose key
agreements of one `rto` failed four times, or numbered `RPC_COOKIE_LOAD`, is
under load (`RPC_COOKIE`, on wherever the RPC server is in the image), and stays
so for an `rto` after the last Hello that arrived under load: it then runs a key
agreement only for a Hello whose mac2 proves the cookie it sent, and answers
any other Hello with a cookie for a few MACs and no key agreement. The cookie is
a MAC over the Hello's source address and node id under a secret of this boot
and this rotation period (`RPC_COOKIE_ROTATE_S`), so it is kept nowhere and is
worth nothing from another address or after the period. The address is bound
by the engine, for a link with many peers; the RPC server takes datagrams only
from its one configured peer's address, so there the cookie adds the proof of
the node id and the period, not of the address. The reply's tag and
mac2 are keyed by the key agreement of the two nodes' static keys, made once
per pinned peer when the topology is read: only the peer the Hello names can
use the cookie, wherever the reply is seen. Without mac1, a stream of forged
Hellos therefore costs the node four key agreements, then none, and a genuine peer is answered
after one more round trip; below the load no Hello carries the cost of a
cookie. Without `RPC_COOKIE`, the node runs at most four failed key agreements
per `rto` (each Hello dropped past them is logged with a count). The transport uses the Noise cipher states with an explicit
counter from the packet header, and a receiver refuses a counter it has seen, or
one that fell out of a 64-packet window, before decrypting anything. The
transport underneath (plain datagrams or QUIC, [network.md](network.md)) does not
change this: QUIC's own TLS layer authenticates nobody.
