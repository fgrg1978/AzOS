# Audio: playback server, capture lease and the kernel capture ring

Audio has two paths that share one device and nothing else. Playback is mixed by
`audiod`, a ring-3 best-effort service with one real-time mixer thread. Capture
never passes through `audiod`: the kernel admits it, owns the memory the
samples land in, and lends that memory read-only to each listener for a bounded
time. This page is the contract of both paths: the `Sound` interface
(`crates/core/devif/src/sound.rs`), the kernel host (`crates/core/devhost/src/sound_host.rs`),
the server (`userspace/services/audiod`) and its Kconfig
(`userspace/services/audiod/Kconfig.audio`).

"Current" sections describe code that exists. "Contract" sections fix what the
capture path is built to; they are not in the code yet, and the current
sections say which of their rules they replace.

## Who owns what

| Piece | Owner | Why it is there |
|---|---|---|
| Device `sound.0` (virtio-snd) | The kernel (`sound_host`) | One stream per direction; the only admitter of capture |
| Playback mixing, per-client gain, underruns | `audiod` (ring 3, best effort) | A failure of the mixer is silence, never a leak |
| Capture admission, ring, indicator, records | The kernel | A microphone is an irreversible effect; the admitter must not be a best-effort service |
| Capture reading | The listener, from a read-only mapping | No copy through any server, no system call per period |
| Echo-reference tap | The kernel (see below) | Same clock as capture, and not in `audiod`'s trust base |

A thread of `audiod` that ends while it changes the streams leaves them half-changed:
the next one to take their lock ends the program instead of using them
(`state.rs`), and its row starts it again with none.

`audiod` is in the trust base of what is played. It is not in the trust base of
anything a microphone hears.

## Current: playback

A client opens a `Sound` endpoint (`endpoint.audio`) the way it would open the
kernel's `sound.0`: it lends a `ready` queue, a `done` queue and an arena of
periods it made. Samples never travel in calls. Interleaved little-endian,
first channel first; formats `S16`, `S24` (low bytes of a 32-bit word), `S32`,
`F32`. A period is an index into the arena, checked before any byte is touched.

* One endpoint capability is one stream. States `CLOSED`, `OPEN`, `RUNNING`,
  `DRAINING`. `stop` returns held periods flagged `PERIOD_CANCELLED`; `drain`
  finishes what was posted and returns `PERIOD_END` with index `NO_PERIOD`.
* Rate, channel count and format are the device's (`Info`). Nothing is
  resampled: a cost nobody could see would land on the client that did not cause
  it. A different value is `UNSUPPORTED`.
* The mix is a saturating sum at a gain that depends on the number of live
  streams, and moves over one period when it changes. A stream's underrun is its own: silence for the rest of the pass and
  `PERIOD_XRUN` on its next returned period.
* A running stream that feeds nothing for `STALL_NS` is closed; an idle one for
  `IDLE_NS`.
* The device stream is `DEV_PERIODS` periods of `DEV_PERIOD_FRAMES`, mixed
  `DEV_AHEAD` periods ahead. At 48 kHz a device period is 21.3 ms.
* The mixer thread asks for its own deadline reservation at start
  (`AUDIOD_PUMP_RUNTIME_US` every `AUDIOD_PUMP_PERIOD_US` at level
  `AUDIOD_PUMP_LEVEL`). `Busy` may only mean that a thread that ended still has
  its share booked, so the mixer asks again until one second, the longest period of
  the built-in rows, has passed. Until it is admitted no playback stream is served:
  the mixer never runs without a budget.
* Identity is the badge of the capability a call arrived on. The holder picks
  it; a client that learns another's badge can stop that stream. The endpoint is
  for principals a topology row already trusts with one speaker.

Playback is unchanged by the capture contract below, except that the
`on_behalf` word of `open` goes away (it only ever existed for capture; playback
already refuses a non-zero value).

## Current: capture

The client's own `ready`, `done` and arena are lent through `audiod` to the
kernel, which resolves them in place. The gate is the `mic` effect of the
requester's class (an `[envelope.NAME]` row with `kind = "mic"` at a level other
than `contained`; no row means no effect), the Kconfig `AUDIO_CAPTURE` and an
available indicator. `audiod` names the requester to the kernel with the
warrant of the call it is serving (`on_behalf`). Every attempt the gate decides
writes an `audio-capture` record (reason words `MIC_*` in `devif/sound.rs`). One
capture stream exists at a time; a second requester the gate admits gets `BUSY`
and no record.

This is a different design from the contract below on four points, and the
contract replaces them: capture is reached through `audiod`; a capture has no
end time; one holder at a time; the listener's own memory is the destination.

## Contract: the capture lease

A lease is the authority to hear the room for a stated purpose for a stated
time. Holding the `Sound` capability is not holding the microphone.

### Admission

`lease_open(purpose, max_ms, preroll_ms, flags)` is called by the listener
itself on a capability that names the capture side of the device
(`capture_badge(n)`, beside the playback badge `device_badge(n)`; a holder of
one cannot use the other). The requester is always the caller. There is no
`on_behalf`, no warrant, and no proxy: a program that must listen on behalf of
another receives a capture capability by ordinary transfer, with the caveats
the transfer allows.

| Field | Meaning |
|---|---|
| `purpose` | `CAPTURE` (record, dictate, call) or `WAKE` (keyword detection; see ARMED) |
| `max_ms` | The lease ends this long after it starts. `0` or above `AUDIO_LEASE_MS_MAX` (`AUDIO_WAKE_LEASE_MS_MAX` for `WAKE`) is `BAD_ARGUMENT`; it is never clamped |
| `preroll_ms` | Frames before the lease start the listener asks for; granted only up to what the ring held while ARMED (see below) |
| `flags` | `REFERENCE`: also lend the echo reference ring (`CAPTURE` only) |

Checks, in this order, so a task without the effect learns nothing about the
device or about other listeners:

1. the effect of the caller's class: `mic` for `CAPTURE`, `mic-wake` for `WAKE`
   (`MIC_NO_GRANT`);
2. an indicator that can be driven (`MIC_NO_INDICATOR`);
3. the arguments (`BAD_ARGUMENT`); `WAKE` with `AUDIO_CAPTURE_ARMED` off is
   `UNSUPPORTED`, and no path for it is compiled;
4. a free lease slot (`BUSY`, at most `AUDIO_MAX_LEASES`).

A refusal at step 1 or 2 is `REFUSED` and is recorded naming the caller. There is
no exclusive hold: several leases listen at once, which is the point of a shared
ring, and no reason word names a held device.

On success the order of effects is fixed: indicator on, ring and device
opened, then the start record, then the reply. A start record exists only for a
capture the device accepted, and never after audio could already flow. A failure after the
gate is recorded as a refusal (`MIC_OPEN_FAILED`) and the indicator goes off.

The reply carries the lease id, the ring geometry and two capabilities (a third
with `REFERENCE`): the ring (read-only, mappable) and the lease's cursor page
(read-write, one page). They are installed in the caller's table by the
ordinary reply path, never in a server's.

### Ending

A lease ends by `lease_close`, by expiry at `max_ms`, by the holder's exit, by
the revocation of its effect, or by a device or indicator fault. `lease_renew(max_ms)`
runs the whole admission again, effect included, and extends the end from now; a
renewal that is refused ends the lease. Every end:

1. revokes the ring capability and unmaps it from the holder (no byte of live
   audio is readable after the end);
2. when it is the last lease, stops the device capture stream, then scrubs
   the ring and the reference ring (see Ring);
3. writes the end record with the reason;
4. when it is the last lease, turns the indicator off.

The exit hook of a holder only marks its leases; the pump ends them, so an exit
never waits for the device (as `release_all` does for streams today).
If the indicator cannot be kept on while a lease is live (a hardware line
that fails its readback), every lease ends with reason `FAULT`: capture never
continues without its indicator.

### Records

Two `audio-capture` records per lease, none for a renewal alone.

| Record | Words |
|---|---|
| Start (`MIC_ADMITTED`) | `[lease id \| purpose << 32, rate_hz, reason]`; subject: the holder |
| End | the same first word; reason one of `MIC_ENDED` (closed), `MIC_EXPIRED`, `MIC_EXIT`, `MIC_REVOKED`, `MIC_FAULT`; `renewals` and `overrun_frames` follow in the record's trailing words |

The duration is the difference of the two record times. A refusal is one record
with the refusing reason, as today. Ring-3 code cannot write either kind. The
reason values continue after `MIC_ENDED`; `MIC_NO_REQUEST` is retired with
`on_behalf`, and reason 3 stays unused.

### Indicator

The console line of today is the minimum every build has. A board that
declares a microphone indicator line must drive it from the first ring state
other than IDLE to the return to IDLE. If the board declares one and the
driver cannot drive it, `indicator_available()` is false and capture is
refused with `MIC_NO_INDICATOR`; there is no fallback to the console. A
hardware indicator with one state shows on for ARMED and for LIVE; it is never
off while audio is being held. Software indicators show the two states apart.

## Contract: states of the ring

| From | Event | To |
|---|---|---|
| IDLE | first lease is `CAPTURE` | LIVE |
| IDLE | first lease is `WAKE` (needs `AUDIO_CAPTURE_ARMED`) | ARMED |
| ARMED | a `CAPTURE` lease opens | LIVE |
| LIVE | last `CAPTURE` lease ends, a `WAKE` lease remains | ARMED |
| LIVE or ARMED | last lease ends | IDLE |

* IDLE: no device capture stream, no ring memory mapped by anyone. The ring is
  scrubbed.
* LIVE: at least one `CAPTURE` lease.
* ARMED: at least one `WAKE` lease and no `CAPTURE` lease. The ring runs so a
  detector can listen and so a `CAPTURE` lease can ask for pre-roll. It is
  indicated, needs `AUDIO_CAPTURE_ARMED` (off in every profile, including the
  AI profile) and the `mic-wake` effect, which a topology row grants apart
  from `mic`.

ARMED is not a separate record: it is exactly the time a `WAKE` lease stands,
which its two records bound. `mic-wake` grants no more reading than `mic`
does; it names the detector apart from the recorders so a deployment can give
one without the other, and so ARMED has an owner that is recorded.

### Invariant

No sample is in the ring that was captured while the indicator was off. Pre-roll
therefore exists only where the person was told the microphone was armed.

## Contract: the ring

One ring per capture device, allocated by the kernel as a contiguous,
non-swappable memory object, written by the device's DMA directly (no copy in
the kernel). Capacity is `AUDIO_RING_MS` of device frames, a whole number of
device periods. Samples are in the device's rate, channel count and format.

**Header page** (read-only to listeners, one writer: the kernel):

| Field | Meaning |
|---|---|
| `epoch` | Changes at every IDLE to active edge, so a cursor from an earlier use is recognized |
| `write_frames` | `u64`, frames published since the epoch began; stored with release ordering after the samples and the stamp they belong to |
| `capacity_frames`, `frame_bytes`, `rate_hz`, `format`, `channels` | Geometry; frame `f` is at byte `(f mod capacity_frames) * frame_bytes` |
| stamp table | Per device period: its first frame number and `time_ns` |

**Cursor page** (one per lease, read-write for the holder, read by the kernel):
`epoch` and `read_frames`, written by the holder after it consumes. The kernel
treats it as untrusted: a value ahead of `write_frames` or from another epoch
is ignored. It is used for accounting only (`overrun_frames`), never for
allocation or for deciding what the holder may read.

**Reading.** A listener loads `write_frames` with acquire ordering, reads
frames up to it, and loads `write_frames` again: if the span it read starts at
or before `write_frames - capacity_frames` it was overwritten while read, and
the listener discards it and counts the loss. There is no lock and no system
call per period. The one system call a listener makes is the sleep until
`write_frames` moves, woken by the kernel once per device period.

**Overrun.** The ring overwrites; a slow listener loses frames, never delays
the device or another listener. No listener can stall the writer.

**Pre-roll and what a listener can read.** A listener maps the whole ring, so
the ring is the bound of what it can read: at most `AUDIO_RING_MS` of audio, all
of it captured under an indicator. A `CAPTURE` lease that opens while ARMED
gets `valid_from = now - min(preroll_ms, AUDIO_PREROLL_MS_MAX, what the ring
holds)`, reported in the reply and in the start record; one that opens from
IDLE gets `valid_from = now` and a granted pre-roll of 0. A listener that joins
a LIVE ring can read what earlier listeners were given, up to the ring's
capacity. That is the same room heard from a little earlier, by principals that
each hold the effect; it is bounded by the ring length and stated here rather
than hidden.

**Scrub.** When the last lease ends the kernel zeroes the ring and the reference
ring, after the listeners are unmapped and before the memory can be reused.
The scrub covers the whole object, not the written part.

**Cost.** At 48 kHz, stereo, `S16`, 512 ms is 96 KiB. The kernel's work per
device period does not depend on the number of listeners: one stamp and one
release store.

## Contract: clock

All timestamps are the kernel monotonic clock, the one that stamps
`Period::time_ns` and the records. The ring's stamp table gives, per device
period, the time of its first frame; the time of frame `f` is that stamp plus
`(f - first) * 1e9 / rate_hz`. The stamp is the time the device says the period
began when it can say, otherwise the kernel's completion time minus the
period's duration minus the reported latency (`Opened::latency_frames`, 0 if
the device cannot say). A stamp without a device time is exact to one device
period, and the header says so (`precision`). A device in one clock domain
stamps capture, playback and the reference the same way, so the delay between
them is a difference of stamps, with no conversion.

Capture and playback of a device run at the same rate (`Info::rate_hz` is one
value). The reference needs no resampling.

## Contract: echo reference

A listener that must cancel what the speakers produce needs the playback signal
aligned to capture. The kernel derives it from the playback stream it already
holds on `sound.0`, which is the final mix, so it needs nothing from `audiod`.

* With `REFERENCE`, the kernel keeps a second ring of the same geometry, same
  header layout, same stamps. A period's samples are copied once, when the
  device returns the period and before it goes back to the client; the stamp is
  the period's `time_ns`.
* It exists only while at least one lease asked for it. It is lent read-only
  with its own cursor, scrubbed with the capture ring, and ends with the last lease.
* This is the one copy on the capture path. It is bounded (one playback period at
  a time, 4 KiB per 21 ms at 48 kHz stereo `S16`) and measured in E5.
* The reference reveals what the speakers played. A listener of the room hears
  that anyway; the effect that gates the lease is the `mic` effect.
* Echo cancellation itself is the listener's. The contract gives it two aligned
  rings and their stamps.

## Contract: `Sound` v2

Playback ops are as in v1. The `ready`, `done` and `arena` lends of `open` stay
for playback only; `dir = DIR_CAPTURE` in `open` is `UNSUPPORTED`; `on_behalf`
is removed. New ops, on the capture badge:

```
fn lease_open(&mut self, spec: LeaseSpec) -> Out<Lease>   // once_only
fn lease_renew(&mut self, id: u32, max_ms: u32) -> Out<()>   // idempotent
fn lease_close(&mut self, id: u32) -> Out<()>              // idempotent
fn lease_status(&self, id: u32) -> Out<LeaseStatus>        // idempotent
```

`LeaseSpec` is the `purpose`, `max_ms`, `preroll_ms`, `flags` above. `Lease`
holds the id, `valid_from` as a frame number, the granted pre-roll, the ring
geometry and the capability slots. `LeaseStatus` holds `time_left_ms`,
`overrun_frames`, `renewals`. The interface level goes from 1 to 2. A lease is
named by its id and may be ended only by the task that opened it; one task may
hold several. `lease_open` is `once_only` because a lost reply must not open a
second lease.

Errors: `DENIED` lacks `WRITE`; `REFUSED` for the gate; `BAD_ARGUMENT`; `BUSY`;
`UNSUPPORTED` for `AUDIO_CAPTURE` off, `WAKE` with `AUDIO_CAPTURE_ARMED` off,
or a device without capture; `NOT_READY` no device yet; `NO_RESOURCE` the ring
could not be allocated; `FAULT` the device failed. `info` reports `DIR_CAPTURE` only when `AUDIO_CAPTURE` is set.

## Contract: Kconfig

Each symbol is read by the code named in the table, changes the build or the
admission as written, and none depends on the AI profile: the ring is shared by
every profile. `AUDIO_CAPTURE_ARMED` is off in every profile.

| Symbol | Read by | Effect | desktop | server | industrial | robot | AI |
|---|---|---|---|---|---|---|---|
| `AUDIO_CAPTURE` (exists) | admission | capture path compiled; off: capture `UNSUPPORTED` | as today | as today | as today | as today | as today |
| `AUDIO_CAPTURE_ARMED` | `WAKE` admission, ARMED state | wake leases and pre-roll compiled | n | n | n | n | n |
| `AUDIO_RING_MS` | ring allocation | capacity of the capture ring and of the reference ring | 512 | 512 | 512 | 512 | 512 |
| `AUDIO_PREROLL_MS_MAX` | start of a lease | most pre-roll granted; `depends on AUDIO_CAPTURE_ARMED`, at most `AUDIO_RING_MS` | 250 | 250 | 250 | 250 | 250 |
| `AUDIO_LEASE_MS_MAX` | `lease_open`, `lease_renew` | longest `CAPTURE` lease | 60000 | 60000 | 60000 | 60000 | 60000 |
| `AUDIO_WAKE_LEASE_MS_MAX` | `lease_open`, `lease_renew` | longest `WAKE` lease; `depends on AUDIO_CAPTURE_ARMED` | 300000 | 300000 | 300000 | 300000 | 300000 |
| `AUDIO_MAX_LEASES` | lease table | slots, and so the static state | 4 | 4 | 4 | 4 | 4 |
| `AUDIO_REFERENCE` | reference ring | reference path compiled | y | n | n | n | y |

A small board that names `AUDIO_CAPTURE` takes `AUDIO_RING_MS` 128 and
`AUDIO_MAX_LEASES` 2. `AUDIO_MAX_STREAMS`, `AUDIO_MAX_PERIODS` and
`AUDIO_ARENA_KB_MAX` bound playback only. The initial values above are
starting points that E5 measures; they are not claims.

## Failure table

| Event | Result |
|---|---|
| Holder exits | Its leases end (`MIC_EXIT`); if last, scrub and indicator off |
| `max_ms` reached | Revoke, then as above (`MIC_EXPIRED`) |
| Effect withdrawn from the class | Next renewal is refused, and a revocation sweep ends the lease (`MIC_REVOKED`) |
| Device capture stream faults | All leases end (`MIC_FAULT`); no restart without a new `lease_open` |
| Indicator readback fails | All leases end (`MIC_FAULT`) |
| Listener stops reading | It loses frames (`overrun_frames`); the device, the other listeners and the indicator are unaffected; the lease still ends at `max_ms` |
| Ring cannot be allocated | `lease_open` is `NO_RESOURCE` after the gate, recorded `MIC_OPEN_FAILED` |
| `audiod` dies or is absent | Playback stops; capture is not affected |
| A client's Domain ends while it plays (a logout, a crash) | `audiod` drops its stream with what is still posted; the device plays the two periods it already has |

## Not in this contract

Speaker verification, recognition, synthesis and anything that runs on what is
heard; the camera (it follows the same rule: no indicator that can be built, no
capture); the Linux personality's sound devices. Audio never leaves the machine
by any mechanism here.

## How the contract is checked

Each row names a test to be written with the code; the canary is the fault
that must turn it red.

| Claim | Test | Canary |
|---|---|---|
| No capture without the effect, and the record names the caller | host: a class without `mic` is refused, record subject is the caller | grant to all |
| `WAKE` needs `mic-wake`, not `mic` | host | `mic` accepted for `WAKE` |
| Indicator on before the device, start record after it | host: order of events | start record before open |
| Indicator unavailable means refused | host | indicator forced available |
| No byte readable after the end | host: access by a former holder faults | revoke skipped |
| Scrub covers the whole object | host: object bytes all zero at IDLE | scrub of the written part only |
| Pre-roll only from ARMED | host: from IDLE `valid_from = now` | pre-roll from IDLE |
| Expiry ends the lease | host with a fake clock | no deadline check |
| A slow listener cannot delay the writer or another listener | host: model E5 | writer waits on a cursor |
| Overwrite is detected, never torn data returned | host: model E5 under interleavings | second `write_frames` load removed |
| Cost per period independent of listener count | vsbench lane with a Linux counterpart (N readers on one capture device: ring versus per-client copy) | n/a, a measurement |
| Reference stamps align with capture to one period | host: model E5 | stamp from submit time |
| Same behaviour on riscv64, aarch64, x86_64 | QEMU row with a capture lease on each, and a canary | per row |

### Experiment E5

A model of the ring on the host, in the style of the other host suites: one
writer that publishes device periods with stamps, N readers with their own
cursors, a lease table with a fake clock, the scrub and the revocation. It runs
the writer and readers over exhaustive or seeded interleavings and asserts the
rows above that name it, plus the bound on what any holder can read
(`valid_from` and capacity). It also measures the writer's cost per period for
1 to 8 listeners (expected flat), the reader's cost, and the reference copy.
The numbers fix the initial values of the Kconfig table. The kernel
implementation is held to the model's behaviour, not the reverse.
