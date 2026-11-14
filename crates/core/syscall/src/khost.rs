// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interfaces the kernel hosts, served from endpoints (D6 part A).
//!
//! A task that holds a capability to a kernel-hosted endpoint
//! (`azos_ipc::endpoint::kernel_endpoint_cap`) calls it like any endpoint:
//! `SYS_IPC_CALL` with a `MsgDesc` request, or the register form
//! `SYS_IPC_CALL` (the request's four words in `a1..a4`, the reply's in
//! `a0..a3`). The kernel does not queue the call or switch to another task: it
//! decodes the request, runs the interface's implementation on the caller's
//! own stack and writes the reply (bounded, allocation-free: real-time safe).
//!
//! What the implementation is told of the caller ([`Caller`]):
//!
//! * the **badge** of the capability the call went through: the resource it
//!   stands for (a pin, a bus and an address, a wheel pair, a partition: each
//!   interface says), stamped from the signed topology and not the holder's to
//!   change;
//! * its **rights**, the op classes: `READ` observes, `WRITE` acts, `EXEC`
//!   controls. [`Caller::allows`] is the one check an op makes before it
//!   touches anything, and it applies the containment rule (a contained system
//!   refuses the acting class, observation stays live).
//!
//! The IDL's generated `<Name>Idl::dispatch` is the decoder, so a ring-3 driver
//! that serves the same trait from its own endpoint is called with the same
//! bytes.

use azos_abi::cap::CapHandle;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_idl::IdlError;

use azos_devhost::hosted;
use azos_devhost::row::Hosted;
pub use azos_devhost::caller::{caller, device_moved, Caller};
#[cfg(all(test, feature = "use-robot"))]
pub use azos_devhost::caller::COPY_WITH_TABLE_FREE;

/// [`caller`], for the call whose request begins with the header word `header`
/// (`azos_idl::header`): `None` too when the capability's `OP_MASK` does not
/// list the op the header names, with the refusal recorded as any other
/// capability denial. The resolve passes a masked capability to an endpoint
/// the kernel hosts and leaves this to the call, which is the first to know
/// the op (`CapTable::get_hosted_uncontained`); an unmasked one costs the load
/// of its slot word. Every call to a hosted interface comes through here, so
/// no interface has to know about masks. Op 0 and ops past bit 63 are in no
/// mask: an interface that names the kernel's op numbers (`#[op = ..]`, the
/// file protocol's `NODE_*`, all above 63) cannot be attenuated by one, and a
/// masked capability to it is refused whole. A mask by the op's class is the
/// follow-up when such an interface is hosted.
pub fn admit(key: u16, tid: u32, ep_raw: u32, header: u64) -> Result<Caller, azos_ipc::cap::CapError> {
    let h = CapHandle(ep_raw);
    let op = azos_idl::header_op(header);
    // One read of the table for the mask, the charge and the caller.
    let who = azos_ipc::cap_store::read_table(tid, |t| {
        let v = t.hosted_view(h)?;
        if v.ops != u64::MAX && (op == 0 || op >= 64 || v.ops >> op & 1 == 0) {
            return Some(Err(azos_ipc::cap::CapError::MissingPerms));
        }
        let ext = v.ext;
        // The device behind the badge is the one the capability was granted
        // for: a wheel initialised again is a new device
        // (`azos_common::devgen`), asked only of the interfaces that have them.
        if azos_common::devgen::tracked(key) && device_moved(key, &ext) && !cfg!(feature = "device-gen-unchecked-canary") {
            // A stop must still reach the wheel through a capability of the
            // wheel as it was: the ops that can be one pass, recorded, and the
            // effect gate refuses what is not toward rest (`motor_host::effect_authority`). Every other op is refused here.
            if !stop_capable(key, op) || cfg!(feature = "device-gen-stop-refused-canary") {
                return Some(Err(azos_ipc::cap::CapError::Stale));
            }
            note_stale_stop(tid);
        }
        // The quota is spent here, where the op is known: an op the IDL
        // declares idempotent takes nothing, and an interface whose effects
        // are charged one by one (`per_effect`) takes nothing for the call.
        // Everything else takes one use. Asked only of a capability whose
        // warrant has a gate, and the table row is looked up only then.
        if v.gated {
            let idempotent = || row(key).is_some_and(|r| (r.idempotent)(op));
            if let Err(e) = t.charge_hosted_gated(h, idempotent, || per_effect(key, op)) {
                return Some(Err(e));
            }
        }
        Some(Ok(Caller { tid, badge: ext.badge, rights: v.rights, ep: ep_raw }))
    });
    let who = who.flatten().unwrap_or(Err(azos_ipc::cap::CapError::Stale));
    if let Err(e) = who {
        crate::handlers::note_typed_denial_for(tid, azos_abi::cap::ty::ENDPOINT, e);
    }
    who
}

/// Can op `op` of interface `key` be a stop, which a capability of a device as
/// it was still carries out? `Motor`'s `estop` and its four effect ops; the
/// effect ops are held to the generation again, for what is not toward rest,
/// by the effect gate's caller.
fn stop_capable(key: u16, op: u16) -> bool {
    use azos_devif::MotorIdl as M;
    key == azos_devif::key::MOTOR && matches!(op, M::OP_ESTOP | M::OP_SPEED | M::OP_DRIVE | M::OP_DIRECTION | M::OP_COMMAND)
}

/// A call through a capability of a device as it was went ahead because it can
/// be a stop: recorded (`cap-denial`, verdict `Admit`: the numbers are the
/// endpoint kind and the stale code, and a 1 for "let through").
fn note_stale_stop(tid: u32) {
    azos_decision::record(
        azos_decision::Rule::CapDenial,
        azos_decision::Verdict::Admit,
        tid,
        [azos_abi::cap::ty::ENDPOINT.denial_code() as u64, azos_ipc::cap::CapError::Stale.code() as u64, 1],
    );
}

/// What a call answers when [`admit`] refused it: `-ECAPSTALE` for a
/// capability that is stale, revoked, spent (a count) or names a device that
/// was initialised again, `-EAGAIN` for a window quota that is spent for now,
/// `otherwise` for every other refusal (the answer
/// each call site gave before).
pub fn refusal_code(e: azos_ipc::cap::CapError, otherwise: i64) -> i64 {
    match e {
        azos_ipc::cap::CapError::Stale | azos_ipc::cap::CapError::Revoked => azos_abi::error::Status::CapStale.to_syscall_ret(),
        // A window's budget that is spent: try again in the next window.
        azos_ipc::cap::CapError::Contained => azos_abi::error::Status::Again.to_syscall_ret(),
        _ => otherwise,
    }
}

const _: () = {
    assert!(azos_common::devgen::KEY_MOTOR == azos_devif::key::MOTOR);
};

/// Is op `op` of interface `key` an effect behind the effect gate, so that
/// its quota is charged one effect at a time (`motor_host::through_gate`: a
/// reversible effect takes one, a stop none) and `admit` charges nothing for
/// the call? Only the four ops of `Motor` that reach the gate; every other
/// non-idempotent op, the PID ops included, takes one use in `admit`.
/// Canary `quota-motor-all-per-effect-canary`: every `Motor` op, as the key
/// was treated before.
fn per_effect(key: u16, op: u16) -> bool {
    use azos_devif::MotorIdl as M;
    key == azos_devif::key::MOTOR
        && (cfg!(feature = "quota-motor-all-per-effect-canary")
            || matches!(op, M::OP_SPEED | M::OP_DRIVE | M::OP_DIRECTION | M::OP_COMMAND))
}

/// The interfaces this build hosts, one row per host key. A `ring = f;` row
/// is served from an io_ring pass (`OP_CALL`) for a badge `f` admits: `f`
/// asks the device's backing driver whether its ops can sleep (a GPIO
/// controller's `may_sleep`, the I2C bus's `transfer_may_sleep`, the ADS1115's
/// queue) and admits only a device whose every op is a bounded register access
/// or a read of a value a task left, so it may run inline in a real-time
/// task's submit and in the SQ poller's pass. The bound is the op's own
/// (the motor layer's write, a console line at most a few times a minute), not
/// zero. Any other row is the call's alone: `Net::resolve` naps, `Power::sync`
/// and `Volume::check` do block I/O, `Power::suspend` and `reboot` take the
/// machine down, an ADC read waits in the converter's queue.
const HOSTED: &[Hosted] = {
    use azos_devif::key as k;
    use azos_devif::*;
    &[
        hosted!(k::ENTROPY, EntropyIdl, crate::entropy::Server),
        hosted!(k::LINK_KEY, LinkKeyIdl, crate::link_key::Server),
        hosted!(k::POWER, PowerIdl, crate::power::Server),
        hosted!(k::POWER_ASSERT, PowerAssertIdl, crate::power_assert::Server),
        hosted!(k::FLIGHT, FlightIdl, crate::families::FlightServer),
        hosted!(k::BEHAVIOR, BehaviorIdl, crate::families::BehaviorServer),
        hosted!(k::CONFIG, ConfigIdl, crate::families::ConfigServer),
        hosted!(k::OTA, OtaIdl, crate::families::OtaServer),
        hosted!(ring = crate::devices::gpio_ring_served; k::GPIO, GpioIdl, crate::devices::GpioServer),
        hosted!(ring = crate::devices::i2c_ring_served; k::I2C, I2cIdl, crate::devices::I2cServer),
        hosted!(ring = crate::devices::pwm_ring_served; k::PWM, PwmIdl, crate::devices::PwmServer),
        hosted!(ring = crate::motor_host::ring_served; k::MOTOR, MotorIdl, crate::motor_host::MotorServer),
        hosted!(ring = crate::sensor_host::ring_served; k::SENSOR, SensorIdl, crate::sensor_host::SensorServer),
        hosted!(k::BLOCK, BlockIdl, crate::block_host::BlockServer),
        hosted!(k::CLOCK, ClockIdl, crate::clock::Server),
        hosted!(k::SPI, SpiIdl, crate::devices::SpiServer),
        hosted!(k::CAN, CanIdl, crate::devices::CanServer),
        hosted!(k::UART, UartIdl, crate::devices::UartServer),
        #[cfg(feature = "board-io")]
        hosted!(k::ADC, AdcIdl, crate::adc_host::AdcServer),
        hosted!(k::NET, NetIdl, crate::net_host::Server),
        hosted!(k::DISPLAY, DisplayIdl, crate::display::Server),
        hosted!(k::MEMCTL, MemCtlIdl, crate::memctl::Server),
        hosted!(k::KEYS, KeysIdl, crate::keys::Server),
        hosted!(k::AUTHORITY, AuthorityIdl, crate::authority_host::Server),
        #[cfg(feature = "use-robot")]
        hosted!(k::FRAME, FrameIdl, crate::frame_host::Server),
        hosted!(k::VOLUME, VolumeIdl, crate::volume_host::Server),
        #[cfg(feature = "virtio-snd")]
        hosted!(k::SOUND, SoundIdl, crate::sound_host::Server),
        #[cfg(feature = "hv")]
        hosted!(k::VM, VmIdl, crate::vm::VmServer),
        #[cfg(feature = "hv")]
        hosted!(k::VCPU, VcpuIdl, crate::vm::VcpuServer),
    ]
};

/// Host key to the row's position plus one (0: no row), built at compile time;
/// a key hosted twice or outside `azos_devif::IFACES` fails the build.
static SLOT: [u8; azos_devif::IFACES.len() + 1] = {
    let mut slot = [0u8; azos_devif::IFACES.len() + 1];
    let mut i = 0;
    while i < HOSTED.len() {
        let key = HOSTED[i].key as usize;
        assert!(key != 0 && key < slot.len(), "a hosted key is outside azos_devif::IFACES");
        assert!(slot[key] == 0, "a host key is hosted twice");
        slot[key] = i as u8 + 1;
        i += 1;
    }
    slot
};

fn row(key: u16) -> Option<&'static Hosted> {
    let i = *SLOT.get(key as usize)?;
    HOSTED.get((i as usize).checked_sub(1)?)
}

/// May a request to the interface with host key `key` carry capability
/// entries? Only the interfaces with an op that takes a queue, a memory
/// object or a port (`Uart::attach`, `Adc::start_batch`, `Vm::ram`,
/// `Display::surface`, `MemCtl::set_volatile`, `Keys::sign`, `Sound::open`):
/// the entries stay in the caller's table and the server resolves them there
/// (`devices.rs`, "Queues"; `vm.rs`, `resolve`; `memctl.rs`). Every other
/// interface, and a key this build does not host, refuses a request that
/// carries one.
pub fn takes_caps(key: u16) -> bool {
    row(key).is_some_and(|h| h.takes_caps)
}

/// May an io_ring pass serve a call on the interface with host key `key`
/// through a capability carrying `badge` (a `ring = f;` row of [`HOSTED`] whose
/// `f` admits the badge)? `false` for a key this build does not host.
pub fn ring_served(key: u16, badge: u32) -> bool {
    row(key).is_some_and(|h| (h.ring)(badge))
}

/// The host keys this build serves, each with its `takes_caps`.
pub fn hosted_keys() -> impl Iterator<Item = (u16, bool)> {
    HOSTED.iter().map(|h| (h.key, h.takes_caps))
}

/// Serve `req` on the interface with host key `key`; the reply is in `rep`
/// (always: an unknown interface or a malformed request answers with the
/// IDL's error status, never with silence).
pub fn serve(key: u16, who: &Caller, req: &MsgDesc, rep: &mut MsgDesc) {
    // The image's profile lists the interfaces it may call
    // (`ImageProfile::ifaces`): the syscall list says "may call an endpoint",
    // this says which. An unlisted one kills the task, as an unlisted call does
    // (audit mode records it instead).
    match azos_sched::scheduler::current_iface_verdict(key) {
        azos_sched::filter::FilterVerdict::Allow => {}
        azos_sched::filter::FilterVerdict::Audit => {
            crate::handlers::record_seccomp_audit(azos_abi::syscall_nr::SYS_IPC_CALL as u16)
        }
        _ => crate::handlers::seccomp_deny_iface_kill(key),
    }
    serve_admitted(key, who, req, rep);
}

/// [`serve`] for a caller whose profile was already asked about `key`: the
/// io_ring's `OP_CALL`, which asks the ring OWNER's profile and refuses the
/// entry rather than killing the task that runs the pass.
pub fn serve_admitted(key: u16, who: &Caller, req: &MsgDesc, rep: &mut MsgDesc) {
    // A call that carries a deadline: the effect it causes is held to what is
    // left of it (`ipc_deadline::hosted_left`, read by `motor_host`).
    let _scope = (req.deadline != 0)
        .then(azos_sched::current_task_slot)
        .flatten()
        .map(|(slot, _)| crate::ipc_deadline::hosted_scope(slot, req.deadline));
    match row(key) {
        Some(h) => (h.dispatch)(who, req, rep),
        None => azos_idl::__private::error_reply(rep, IdlError::BadInterface),
    }
}

/// [`serve`] for the register form: the request is four words (padded with
/// zeros, which the decoder tolerates), the reply four words.
pub fn serve_regs(key: u16, who: &Caller, words: [u64; 4]) -> [u64; 4] {
    let mut req = MsgDesc { version: MSG_VERSION, n_words: 4, ..MsgDesc::default() };
    req.words[..4].copy_from_slice(&words);
    let mut rep = MsgDesc::default();
    serve(key, who, &req, &mut rep);
    let mut out = [0u64; 4];
    for (o, w) in out.iter_mut().zip(rep.words.iter()).take(rep.n_words as usize) {
        *o = *w;
    }
    out
}
