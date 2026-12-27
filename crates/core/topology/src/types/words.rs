// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one-word values of the rows: each enum reads and writes its word.

/// An enum read from and written as one lowercase word of a row. Generates the
/// type, `from_bytes` and `as_str`, so the parser and the emitter agree by
/// construction.
macro_rules! word_enum {
    ($(#[$m:meta])* $name:ident { $($(#[$vm:meta])* $var:ident = $word:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum $name {
            $($(#[$vm])* $var),+
        }

        impl $name {
            /// The variant a row value names.
            pub fn from_bytes(v: &[u8]) -> Option<Self> {
                $(if v == $word.as_bytes() { return Some(Self::$var); })+
                None
            }

            /// The row value [`Self::from_bytes`] reads back.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$var => $word),+
                }
            }
        }
    };
}

word_enum! {
    /// The fieldbus a `[fieldbus.NAME]` row runs (Kconfig `FIELDBUS`).
    FieldbusKind {
        /// EtherCAT master: a cyclic frame with a fixed period.
        EtherCat = "ethercat",
        /// CANopen over native CAN.
        CanOpen = "canopen",
        /// Modbus TCP or RTU.
        Modbus = "modbus",
    }
}

word_enum! {
    /// Which way an `[audio.NAME]` stream flows.
    AudioDir {
        /// Output only.
        Playback = "playback",
        /// Input only.
        Capture = "capture",
        /// Both directions on one device.
        Duplex = "duplex",
    }
}

word_enum! {
    /// What a `[key.NAME]` row's key is for.
    KeyPurpose {
        /// A node's static key on a link (Noise).
        Link = "link",
        /// Signing: an image, a record, an attestation.
        Sign = "sign",
        /// Encryption at rest (an azvol volume key).
        Aead = "aead",
    }
}

word_enum! {
    /// Where a `[key.NAME]` row's key comes from.
    KeySource {
        /// Derived from the device seed and the image measurement (DICE).
        Dice = "dice",
        /// Held in a user's keystore (the row names the `user`).
        Keystore = "keystore",
        /// Held by a secure element, TPM or other hardware root.
        Hardware = "hardware",
    }
}

word_enum! {
    /// The effect kinds beyond motors that an `[envelope.NAME]` row bounds
    /// (a kind is an effect a record names).
    EffectKind {
        /// A write to the signed configuration.
        Config = "config",
        /// Applying an OTA image.
        Ota = "ota",
        /// A packet that leaves the node.
        Egress = "egress",
        /// Deleting stored data.
        Delete = "delete",
        /// Asking for real-time time: a deadline reservation (`rt::reserve`),
        /// bounded by the share of a hart a Domain's tasks may have booked together.
        RtTime = "rt_time",
        /// Capturing audio: opening a `Sound` capture stream (`azos_devif::sound`).
        Mic = "mic",
        /// Reading the camera: a task's first `Frame::next` (`azos_devif::frame`).
        Cam = "cam",
    }
}

word_enum! {
    /// The Safe op a lapsed effect lease drives (`fallback` of a `[device.NAME]`
    /// row). Every word is Safe class: there is no word for an op that moves
    /// the device away from its safe state.
    LeaseFallback {
        /// Brake: actively hold the axis stopped.
        Brake = "brake",
        /// Hold the axis at its position (a servo's position hold).
        Hold = "hold",
        /// Let go: the drive stops driving and the axis runs free.
        Coast = "coast",
    }
}

word_enum! {
    /// What the axis a leased effect drives is loaded by (`axis` of a
    /// `[device.NAME]` row).
    Axis {
        /// A linear axis that gravity does not move.
        Linear = "linear",
        /// A rotary axis that gravity does not move.
        Rotary = "rotary",
        /// An axis gravity moves when the drive lets go (a lift, an arm joint).
        Gravity = "gravity",
    }
}

word_enum! {
    /// When an `[activity.NAME]` row's deferred work may run.
    ActivityTrigger {
        /// While the machine is idle.
        Idle = "idle",
        /// While external power is connected.
        Charging = "charging",
        /// Every `period_ms`.
        Timer = "timer",
    }
}

word_enum! {
    /// What a `[usb.NAME]` row does with the devices it matches.
    UsbAuthorize {
        /// The device may bind a driver.
        Allow = "allow",
        /// The device is refused.
        Deny = "deny",
    }
}
