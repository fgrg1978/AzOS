// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! USB 3.2 chapter 9 descriptors. A descriptor that lies about its length is an error, not a panic.

pub const DT_DEVICE: u8 = 1;
pub const DT_CONFIG: u8 = 2;
pub const DT_STRING: u8 = 3;
pub const DT_INTERFACE: u8 = 4;
pub const DT_ENDPOINT: u8 = 5;
pub const DT_BOS: u8 = 15;
pub const DT_DEVICE_CAPABILITY: u8 = 16;
pub const DT_SS_ENDPOINT_COMPANION: u8 = 48;
/// Pipe Usage (UAS 4.5.3), after an endpoint of a USB Attached SCSI setting. The number means other things to other classes.
pub const DT_PIPE_USAGE: u8 = 0x24;
pub const DT_HUB: u8 = 0x29;
pub const DT_SS_HUB: u8 = 0x2a;

pub const CAP_USB2_EXT: u8 = 2;
pub const CAP_SUPERSPEED: u8 = 3;
pub const CAP_SUPERSPEED_PLUS: u8 = 10;

pub const CLASS_HUB: u8 = 9;
pub const CLASS_MASS_STORAGE: u8 = 8;
/// Class, subclass and protocol of a USB Attached SCSI setting.
const UAS: [u8; 3] = [CLASS_MASS_STORAGE, 6, 0x62];

/// Interfaces kept per configuration. More than this is truncated ([`ConfigDesc::dropped`]).
pub const MAX_IFACES: usize = 8;
pub const MAX_EPS: usize = 8;
pub const MAX_ALT_EPS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescError {
    /// Shorter than the fixed size, or a length under 2 or past the buffer.
    Truncated,
    WrongType,
}

pub const REQ_GET_STATUS: u8 = 0;
pub const REQ_CLEAR_FEATURE: u8 = 1;
pub const REQ_SET_FEATURE: u8 = 3;
pub const REQ_SET_ADDRESS: u8 = 5;
pub const REQ_GET_DESCRIPTOR: u8 = 6;
pub const REQ_SET_CONFIGURATION: u8 = 9;
pub const REQ_SET_INTERFACE: u8 = 11;
pub const REQ_SET_HUB_DEPTH: u8 = 12;

pub const RT_DIR_IN: u8 = 0x80;
pub const RT_TYPE_STANDARD: u8 = 0 << 5;
pub const RT_TYPE_CLASS: u8 = 1 << 5;
pub const RT_TYPE_VENDOR: u8 = 2 << 5;
pub const RT_TYPE_MASK: u8 = 3 << 5;
pub const RT_RECIP_DEVICE: u8 = 0;
pub const RT_RECIP_INTERFACE: u8 = 1;
pub const RT_RECIP_ENDPOINT: u8 = 2;
pub const RT_RECIP_OTHER: u8 = 3;
pub const RT_RECIP_MASK: u8 = 0x1f;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

impl Setup {
    pub fn to_bytes(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.request_type;
        b[1] = self.request;
        b[2..4].copy_from_slice(&self.value.to_le_bytes());
        b[4..6].copy_from_slice(&self.index.to_le_bytes());
        b[6..8].copy_from_slice(&self.length.to_le_bytes());
        b
    }
    pub fn from_bytes(b: [u8; 8]) -> Setup {
        Setup {
            request_type: b[0],
            request: b[1],
            value: u16::from_le_bytes([b[2], b[3]]),
            index: u16::from_le_bytes([b[4], b[5]]),
            length: u16::from_le_bytes([b[6], b[7]]),
        }
    }
    pub fn is_in(&self) -> bool {
        self.request_type & RT_DIR_IN != 0
    }
    pub fn recipient(&self) -> u8 {
        self.request_type & RT_RECIP_MASK
    }
    pub fn kind(&self) -> u8 {
        self.request_type & RT_TYPE_MASK
    }

    pub fn get_descriptor(ty: u8, index: u8, lang: u16, length: u16) -> Setup {
        Setup {
            request_type: RT_DIR_IN | RT_TYPE_STANDARD | RT_RECIP_DEVICE,
            request: REQ_GET_DESCRIPTOR,
            value: (ty as u16) << 8 | index as u16,
            index: lang,
            length,
        }
    }
    pub fn set_configuration(value: u8) -> Setup {
        Setup {
            request_type: RT_TYPE_STANDARD | RT_RECIP_DEVICE,
            request: REQ_SET_CONFIGURATION,
            value: value as u16,
            index: 0,
            length: 0,
        }
    }
    /// A hub class request to the hub (`recip` device) or a port (`recip` other, `index` the port).
    pub fn hub_class(dir_in: bool, request: u8, value: u16, index: u16, length: u16, recip: u8) -> Setup {
        Setup {
            request_type: if dir_in { RT_DIR_IN } else { 0 } | RT_TYPE_CLASS | recip,
            request,
            value,
            index,
            length,
        }
    }
    pub fn clear_halt(ep: u8) -> Setup {
        Setup {
            request_type: RT_TYPE_STANDARD | RT_RECIP_ENDPOINT,
            request: REQ_CLEAR_FEATURE,
            value: 0, // ENDPOINT_HALT
            index: ep as u16,
            length: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeviceDesc {
    pub bcd_usb: u16,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// bMaxPacketSize0 as stored: bytes for USB 2, the exponent for USB 3 (2^n).
    pub max_packet0: u8,
    pub vendor: u16,
    pub product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial: u8,
    pub num_configs: u8,
}

impl DeviceDesc {
    /// Endpoint 0 max packet in bytes. 0 means the descriptor value is illegal and must not be programmed.
    pub fn ep0_mps(&self) -> u16 {
        ep0_mps_of(self.bcd_usb, self.max_packet0)
    }
}

pub fn ep0_mps_of(bcd_usb: u16, max_packet0: u8) -> u16 {
    if bcd_usb >= 0x0300 {
        if max_packet0 == 9 { 512 } else { 0 }
    } else if matches!(max_packet0, 8 | 16 | 32 | 64) {
        u16::from(max_packet0)
    } else {
        0
    }
}

pub fn parse_device(b: &[u8]) -> Result<DeviceDesc, DescError> {
    if b.len() < 18 || b[0] < 18 {
        return Err(DescError::Truncated);
    }
    if b[1] != DT_DEVICE {
        return Err(DescError::WrongType);
    }
    Ok(DeviceDesc {
        bcd_usb: u16::from_le_bytes([b[2], b[3]]),
        class: b[4],
        subclass: b[5],
        protocol: b[6],
        max_packet0: b[7],
        vendor: u16::from_le_bytes([b[8], b[9]]),
        product: u16::from_le_bytes([b[10], b[11]]),
        bcd_device: u16::from_le_bytes([b[12], b[13]]),
        i_manufacturer: b[14],
        i_product: b[15],
        i_serial: b[16],
        num_configs: b[17],
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndpointDesc {
    /// bEndpointAddress: number in bits 3:0, direction in bit 7.
    pub address: u8,
    /// bmAttributes: transfer type in bits 1:0.
    pub attrs: u8,
    /// wMaxPacketSize bits 10:0. Bits 12:11 (extra transactions) are `mult`.
    pub mps: u16,
    pub mult: u8,
    pub interval: u8,
    /// SuperSpeed companion: bMaxBurst, bmAttributes (bulk streams or isoch mult), wBytesPerInterval.
    pub burst: u8,
    pub ss_attrs: u8,
    pub bytes_per_interval: u16,
    pub has_companion: bool,
    /// What a USB Attached SCSI pipe is for: 1 commands, 2 status, 3 data in, 4 data out. 0: not one.
    pub usage: u8,
}

pub const XFER_CONTROL: u8 = 0;
pub const XFER_ISOCH: u8 = 1;
pub const XFER_BULK: u8 = 2;
pub const XFER_INTERRUPT: u8 = 3;

impl EndpointDesc {
    pub fn number(&self) -> u8 {
        self.address & 0x0f
    }
    pub fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }
    pub fn transfer_type(&self) -> u8 {
        self.attrs & 3
    }
    /// Streams the device has on a SuperSpeed bulk endpoint are `2^n` of these. 0: none.
    pub fn stream_exponent(&self) -> u8 {
        if self.has_companion && self.transfer_type() == XFER_BULK { (self.ss_attrs & 0x1f).min(16) } else { 0 }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceDesc {
    pub number: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub i_interface: u8,
    pub endpoints: [EndpointDesc; MAX_EPS],
    pub num_endpoints: u8,
    /// Alternates besides 0. The core configures setting 0; any other needs SET_INTERFACE. The interface table keeps one setting's endpoints ([`InterfaceDesc::alt_setting`]).
    pub alternates: u8,
    /// Which setting `endpoints` belong to: 0, or the first alternate that has endpoints when setting 0 has none (CDC data, audio streaming). Send SET_INTERFACE before opening a pipe.
    pub alt_setting: u8,
}

impl InterfaceDesc {
    /// Class, subclass, then protocol, one byte each from the top.
    pub fn triple(&self) -> u32 {
        (self.class as u32) << 16 | (self.subclass as u32) << 8 | self.protocol as u32
    }
    pub fn endpoints(&self) -> &[EndpointDesc] {
        &self.endpoints[..self.num_endpoints as usize]
    }
}

/// One endpoint from an alternate setting (1 and up).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AltEndpoint {
    pub iface: u8,
    pub alt: u8,
    pub ep: EndpointDesc,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigDesc {
    /// Its place in the device's list: the index a descriptor read names it by. `value` is what SET_CONFIGURATION takes.
    pub index: u8,
    pub value: u8,
    pub attrs: u8,
    /// bMaxPower in descriptor units (2 mA, or 8 mA for SuperSpeed).
    pub max_power: u8,
    pub total_len: u16,
    pub interfaces: [InterfaceDesc; MAX_IFACES],
    pub num_interfaces: u8,
    /// Endpoints of alternate settings 1 and up, in descriptor order.
    pub alt_endpoints: [AltEndpoint; MAX_ALT_EPS],
    pub num_alt_endpoints: u8,
    /// Interfaces or endpoints that did not fit the tables.
    pub dropped: u8,
}

/// RNDIS: the ACM class and subclass under a vendor protocol. Not a serial line, and no class here drives it. `triple` is class, subclass and protocol.
pub fn is_rndis(triple: u32) -> bool {
    triple == 0x02_02_ff
}

impl ConfigDesc {
    pub fn starts_with_rndis(&self) -> bool {
        self.interfaces().first().is_some_and(|i| is_rndis((i.class as u32) << 16 | (i.subclass as u32) << 8 | i.protocol as u32))
    }

    pub fn interfaces(&self) -> &[InterfaceDesc] {
        &self.interfaces[..self.num_interfaces as usize]
    }

    pub fn alt_endpoints(&self) -> &[AltEndpoint] {
        &self.alt_endpoints[..self.num_alt_endpoints as usize]
    }

    /// Endpoint `address` on setting `alt` of interface `iface`. Setting 0 lives in the interface's own table.
    pub fn endpoint(&self, iface: u8, alt: u8, address: u8) -> Option<EndpointDesc> {
        if alt == 0 {
            let i = self.interfaces().iter().find(|i| i.number == iface)?;
            return i.endpoints().iter().find(|e| e.address == address).copied();
        }
        self.alt_endpoints().iter().find(|a| a.iface == iface && a.alt == alt && a.ep.address == address).map(|a| a.ep)
    }
}

/// wTotalLength from the 9-byte header, read first to size the full read.
pub fn config_total_len(header: &[u8]) -> Result<u16, DescError> {
    if header.len() < 9 || header[0] < 9 {
        return Err(DescError::Truncated);
    }
    if header[1] != DT_CONFIG {
        return Err(DescError::WrongType);
    }
    Ok(u16::from_le_bytes([header[2], header[3]]))
}


fn endpoint_from(d: &[u8]) -> EndpointDesc {
    let w = u16::from_le_bytes([d[4], d[5]]);
    EndpointDesc {
        address: d[2],
        attrs: d[3],
        mps: w & 0x7ff,
        mult: ((w >> 11) & 3) as u8,
        interval: d[6],
        ..EndpointDesc::default()
    }
}

/// A length under 2, or past the end, fails the whole configuration.
pub fn parse_config(b: &[u8]) -> Result<ConfigDesc, DescError> {
    let (c, err) = parse_config_lenient(b);
    match err {
        Some(e) => Err(e),
        None => c.ok_or(DescError::Truncated),
    }
}

/// Like [`parse_config`], but keeps what was read before a damaged descriptor.
pub fn parse_config_lenient(b: &[u8]) -> (Option<ConfigDesc>, Option<DescError>) {
    if b.len() < 9 || b[0] < 9 {
        return (None, Some(DescError::Truncated));
    }
    if b[1] != DT_CONFIG {
        return (None, Some(DescError::WrongType));
    }
    let total = (u16::from_le_bytes([b[2], b[3]]) as usize).min(b.len());
    let mut c = ConfigDesc {
        value: b[5],
        attrs: b[7],
        max_power: b[8],
        total_len: u16::from_le_bytes([b[2], b[3]]),
        ..ConfigDesc::default()
    };
    let mut off = b[0] as usize;
    // Interface the following endpoints belong to. None on an alternate, or when the interface did not fit.
    let mut cur: Option<usize> = None;
    let mut cur_alt = 0u8;
    let mut last_ep: Option<(usize, usize)> = None;
    // Alternate whose endpoints go in the side table.
    let mut alt_cur: Option<(u8, u8)> = None;
    let mut last_alt_ep: Option<usize> = None;
    let mut uas = false;
    while off < total {
        let len = b[off] as usize;
        if len < 2 || off + len > total {
            return (Some(c), Some(DescError::Truncated));
        }
        let d = &b[off..off + len];
        match d[1] {
            DT_INTERFACE if len >= 9 => {
                last_ep = None;
                last_alt_ep = None;
                let (num, alt) = (d[2], d[3]);
                uas = d[5..8] == UAS;
                alt_cur = if alt != 0 && c.interfaces().iter().any(|i| i.number == num) { Some((num, alt)) } else { None };
                if alt != 0 {
                    // Alternate of an interface already kept. If setting 0 has no endpoints, the first alternate that has some is stored there.
                    cur = None;
                    if let Some(i) = c.interfaces().iter().position(|i| i.number == num) {
                        c.interfaces[i].alternates = c.interfaces[i].alternates.saturating_add(1);
                        if c.interfaces[i].num_endpoints == 0 {
                            cur = Some(i);
                            cur_alt = alt;
                        }
                    }
                } else if (c.num_interfaces as usize) < MAX_IFACES {
                    let i = c.num_interfaces as usize;
                    c.interfaces[i] = InterfaceDesc {
                        number: num,
                        class: d[5],
                        subclass: d[6],
                        protocol: d[7],
                        i_interface: d[8],
                        ..InterfaceDesc::default()
                    };
                    c.num_interfaces += 1;
                    cur = Some(i);
                    cur_alt = 0;
                } else {
                    c.dropped = c.dropped.saturating_add(1);
                    cur = None;
                }
            }
            // Endpoint number 0 is the control endpoint, never a data one.
            DT_ENDPOINT if len >= 7 && d[2] & 0x0f == 0 && !cfg!(feature = "canary-ep0-data-endpoint") => {
                c.dropped = c.dropped.saturating_add(1);
                last_ep = None;
                last_alt_ep = None;
            }
            DT_ENDPOINT if len >= 7 => {
                if let Some((iface, alt)) = alt_cur {
                    let n = c.num_alt_endpoints as usize;
                    if n < MAX_ALT_EPS {
                        c.alt_endpoints[n] = AltEndpoint { iface, alt, ep: endpoint_from(d) };
                        c.num_alt_endpoints += 1;
                        last_alt_ep = Some(n);
                    } else {
                        c.dropped = c.dropped.saturating_add(1);
                        last_alt_ep = None;
                    }
                }
                if let Some(i) = cur {
                    let n = c.interfaces[i].num_endpoints as usize;
                    if n < MAX_EPS {
                        if n == 0 {
                            c.interfaces[i].alt_setting = cur_alt;
                        }
                        c.interfaces[i].endpoints[n] = endpoint_from(d);
                        c.interfaces[i].num_endpoints += 1;
                        last_ep = Some((i, n));
                    } else {
                        c.dropped = c.dropped.saturating_add(1);
                        last_ep = None;
                    }
                }
            }
            DT_SS_ENDPOINT_COMPANION if len >= 6 => {
                if let Some(n) = last_alt_ep {
                    let e = &mut c.alt_endpoints[n].ep;
                    e.burst = d[2];
                    e.ss_attrs = d[3];
                    e.bytes_per_interval = u16::from_le_bytes([d[4], d[5]]);
                    e.has_companion = true;
                }
                if let Some((i, n)) = last_ep {
                    let e = &mut c.interfaces[i].endpoints[n];
                    e.burst = d[2];
                    e.ss_attrs = d[3];
                    e.bytes_per_interval = u16::from_le_bytes([d[4], d[5]]);
                    e.has_companion = true;
                }
            }
            DT_PIPE_USAGE if len >= 4 && uas => {
                if let Some(n) = last_alt_ep {
                    c.alt_endpoints[n].ep.usage = d[2];
                }
                if let Some((i, n)) = last_ep {
                    c.interfaces[i].endpoints[n].usage = d[2];
                }
            }
            _ => {}
        }
        off += len;
    }
    (Some(c), None)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bos {
    /// The USB 2.0 extension capability is present and advertises LPM.
    pub lpm: bool,
    /// SuperSpeed capability present (wSpeedsSupported, U1/U2 exit latency).
    pub superspeed: bool,
    pub speeds_supported: u16,
    pub u1_exit_lat: u8,
    pub u2_exit_lat: u16,
    pub superspeed_plus: bool,
}

pub fn bos_total_len(header: &[u8]) -> Result<u16, DescError> {
    if header.len() < 5 || header[0] < 5 {
        return Err(DescError::Truncated);
    }
    if header[1] != DT_BOS {
        return Err(DescError::WrongType);
    }
    Ok(u16::from_le_bytes([header[2], header[3]]))
}

pub fn parse_bos(b: &[u8]) -> Result<Bos, DescError> {
    bos_total_len(b)?;
    let total = (u16::from_le_bytes([b[2], b[3]]) as usize).min(b.len());
    let mut out = Bos::default();
    let mut off = b[0] as usize;
    while off < total {
        let len = b[off] as usize;
        if len < 3 || off + len > total {
            return Err(DescError::Truncated);
        }
        let d = &b[off..off + len];
        if d[1] == DT_DEVICE_CAPABILITY {
            match d[2] {
                CAP_USB2_EXT if len >= 7 => {
                    let attrs = u32::from_le_bytes([d[3], d[4], d[5], d[6]]);
                    out.lpm = attrs & (1 << 1) != 0;
                }
                CAP_SUPERSPEED if len >= 10 => {
                    out.superspeed = true;
                    out.speeds_supported = u16::from_le_bytes([d[4], d[5]]);
                    out.u1_exit_lat = d[7];
                    out.u2_exit_lat = u16::from_le_bytes([d[8], d[9]]);
                }
                CAP_SUPERSPEED_PLUS => out.superspeed_plus = true,
                _ => {}
            }
        }
        off += len;
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HubDesc {
    pub ports: u8,
    /// Raw wHubCharacteristics from the hub descriptor.
    pub characteristics: u16,
    /// Milliseconds from port power-on until power is good (bPwrOn2PwrGood is in 2 ms units).
    pub power_good_ms: u16,
    pub superspeed: bool,
}

impl HubDesc {
    /// Each port has its own power switch (characteristics bits 1:0 are 1). A ganged hub uses one switch.
    pub fn per_port_power(&self) -> bool {
        self.characteristics & 3 == 1
    }
    /// TT think time, bits 6:5: 0..=3 for 8, 16, 24, 32 full-speed bit times.
    pub fn tt_think_time(&self) -> u8 {
        ((self.characteristics >> 5) & 3) as u8
    }
}

pub fn parse_hub(b: &[u8]) -> Result<HubDesc, DescError> {
    if b.len() < 7 || b[0] < 7 {
        return Err(DescError::Truncated);
    }
    let superspeed = match b[1] {
        DT_HUB => false,
        DT_SS_HUB => true,
        _ => return Err(DescError::WrongType),
    };
    Ok(HubDesc {
        ports: b[2],
        characteristics: u16::from_le_bytes([b[3], b[4]]),
        power_good_ms: (b[5] as u16) * 2,
        superspeed,
    })
}

pub fn string_ascii(b: &[u8], out: &mut [u8]) -> usize {
    if b.len() < 2 || b[1] != DT_STRING {
        return 0;
    }
    let len = (b[0] as usize).min(b.len());
    let mut n = 0;
    let mut i = 2;
    while i + 1 < len && n < out.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        out[n] = if (0x20..0x7f).contains(&u) { u as u8 } else { b'?' };
        n += 1;
        i += 2;
    }
    n
}
