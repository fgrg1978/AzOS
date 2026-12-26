# Accelerators

One contract serves every compute accelerator: a GPU, an NPU, a TPU, a DSP,
and a CPU software backend that needs no hardware. The contract is in
`crates/core/accel`; a device is a backend of it. An application sees the same
queue, the same budget and the same completion whichever silicon runs the job.

## Authority and data

A Domain reaches a device through an endpoint capability whose badge is its
context, the way every service in AzOS is reached. The rights are the op
classes of the interface: `SUBMIT` (reserve, submit, detach) for a client,
`SERVE` for the driver. The kernel stamps the badge; a client never names a
Domain, so it cannot spend another's budget.

Following the rule that a system call is for authority and for sleeping, the
calls are the ones that change authority: *attach* (reserve device memory and
a share of the device's time, and hand over a command ring, a completion ring
and an arena) and *detach*. Jobs and completions then travel over shared
memory rings (`azos_rings::region::SpscSlots`), in batches, without a system
call. The client sleeps on the completion ring's futex doorbell, and the
driver rings it only when the client announced a sleep: no polling and no
signal.

## Jobs

A job is one 64-byte slot: a tag the completion echoes, an op, a deadline on
the monotonic clock, two offsets into the arena, the dimensions, and the worst
case the caller declares in microseconds. A job never carries an address. The
op set is the same for every backend (matrix multiply and one-dimensional
convolution over 8-bit inputs with a 32-bit result), so a vendor backend
implements the ops it has and answers `UNSUPPORTED` for the rest.

`Job::check` is the single place offsets become ranges. A job whose tensors do
not lie inside the arena, are not aligned, overlap, or wrap is refused before
any backend sees it; a backend runs only checked jobs and touches only the
arena of the context that submitted. A dimension above `ACCEL_JOB_MAX_DIM`,
or dimensions whose byte count does not fit 64 bits, are refused there too:
the job completes `BAD_ARGUMENT` and the driver serves the next one.

## Admission

A reservation is a number of bytes of device memory and a share of the
device's time per accounting period. It is admitted when it fits the Domain's
own cap and what the device has left. The Domain's cap is checked first, so a
Domain at its limit is told that, not that the device is full because of it.

A refused reservation is an `accel-admission` decision record naming the
backend, the reason, the need and the room left, in the packing the inference
broker already uses, so one rule has one encoding. The arena must be exactly
what the context reserved: a client cannot reserve little and map much.

Time is metered per job against the reserved share: the declared worst case is
charged before the job runs and what it did not use is given back. A job whose
worst case does not fit what is left of the period, or whose deadline has
passed, completes `REFUSED` without touching the device.

Budgets and limits are Kconfig symbols (`ACCEL_*`), per mode, so a small
device keeps one context and a server keeps many.

## Isolation of device memory

A device only addresses what its Domain's arena contains. Where an IOMMU is
present (`crates/drivers/iommu`), the arena is the only mapping in the
context's DMA domain, so the device cannot reach another context's memory or
the kernel's. Without one, the driver is trusted for what its device writes,
exactly as for any ring-3 DMA driver without an IOMMU, and the build says so
(the same Kconfig dependency the other DMA drivers carry). The software
backend has no device and runs inside its checked ranges.

## Timeout and reset

Every job declares a worst case, and a job declaring none (zero) is refused as
a bad argument. The time a job takes is measured on the monotonic clock around
the backend's run. A job that took longer than it declared completes `TIMEOUT`
whatever the backend returned, its output is not trusted, the backend's `reset`
returns the device to a state with no job in it, and the Domain's slice is
charged the time the job really took, so the next jobs of that window are
refused. A job the backend failed also resets the device and completes with the
backend's error. A job that finished in time is charged what it used.

The timeout is judged when the run returns: nothing interrupts a job while it
runs, so how long one run can hold the device is bounded by the backend alone,
and the charge is what keeps one Domain from taking the device. A backend with
hardware preemption lets the driver stop a context at the end of its slice. The
software backend keeps no device state, so its reset does nothing.

Detach takes the context's queued jobs off its command ring, posts a
`REFUSED` completion for each one the completion ring has room for, and
returns the reservation to the device. `Server::detach` returns the number
of refusals it could not post because the completion ring was full.

## Fairness

A pass serves a bounded batch from each context in turn, and a context whose
completion ring is full is held back until its client drains it, so no
completion is dropped and a client that does not read cannot grow the driver's
work.

## Backends

A backend implements `azos_accel::backend::Backend` and the driver is generic
over it: dispatch is static, with no indirection on the job path. The software
backend (`crates/drivers/accel-soft`) runs the op set on the CPU in integers,
the same result on every ISA. Vendor NPU and GPU backends take ids from the
vendor range and are chosen in Kconfig like any driver.

## Quantum processing units

A quantum unit is a device class the contract leaves room for. Its job is a
circuit and a shot count with a deadline, in an op range of its own; a decoder
that must meet a real-time budget is another job on the same rings; per-user
quotas are the reservations above, counted in shots; and the calibration a
device reports is device state its driver records, not a field of a job. None
of this decodes to a class until a device and a backend exist.

## Prior art

Linux splits accelerators between DRM and the accel subsystem, with the driver
in the kernel and the buffer objects named by file descriptors. Fuchsia
reaches devices through protocols over channels. AzOS keeps the capability
model of the latter and puts the budget in the reservation, not in each call.
