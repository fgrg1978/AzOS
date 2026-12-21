// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// MIPI CSI-2 capture. Frames are synthetic grayscale.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use azos_sync::kmutex::Mutex;


pub const MAX_WIDTH: u16 = 640;
pub const MAX_HEIGHT: u16 = 480;
pub const DEFAULT_WIDTH: u16 = 320;
pub const DEFAULT_HEIGHT: u16 = 240;
/// Camera power MOSFET. Pin assignment G11.
const CAMERA_POWER_GPIO: u32 = 11;
/// Milliseconds to wait after power-on before the first capture.
pub const CAMERA_WARMUP_MS: u32 = 200;
const JPEG_QUALITY: u8 = 50;
/// JPEG output cap. Raw / 4 has been enough in practice.
pub const JPEG_MAX_SIZE: usize = 320 * 240 / 4;

/// Width cap so a compressed frame fits the 115200-baud UART bridge.
pub const JPEG_CAP_W: usize = 160;
pub const JPEG_CAP_H: usize = 120;

/// Raw-frame scratch. 19,200 bytes will not fit the ~12 KiB usable task stack.
/// Held here so encoding can be preempted and two captures cannot overlap.
static JPEG_RAW: Mutex<[u8; JPEG_CAP_W * JPEG_CAP_H]> =
    Mutex::new([0u8; JPEG_CAP_W * JPEG_CAP_H]);

#[derive(Clone, Copy, PartialEq)]
pub enum PixFmt {
    /// 8-bit grayscale (1 byte per pixel).
    Gray8,
    /// 16-bit RGB565 (2 bytes per pixel).
    Rgb565,
}

impl PixFmt {
    pub fn bpp(self) -> usize {
        match self {
            PixFmt::Gray8 => 1,
            PixFmt::Rgb565 => 2,
        }
    }
}


static CSI_READY: AtomicBool = AtomicBool::new(false);
static CSI_POWERED: AtomicBool = AtomicBool::new(false);
static CSI_WIDTH: AtomicU16 = AtomicU16::new(0);
static CSI_HEIGHT: AtomicU16 = AtomicU16::new(0);
static CSI_FRAME_COUNT: AtomicU32 = AtomicU32::new(0);
/// The camera pipeline watches for one step per encoded frame.
static CSI_JPEG_ENCODES: AtomicU32 = AtomicU32::new(0);

static CSI_FMT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

fn fmt_to_u8(f: PixFmt) -> u8 {
    match f { PixFmt::Gray8 => 0, PixFmt::Rgb565 => 1 }
}

fn u8_to_fmt(v: u8) -> PixFmt {
    match v { 1 => PixFmt::Rgb565, _ => PixFmt::Gray8 }
}


/// Turn the camera on. Wait [`CAMERA_WARMUP_MS`] before capturing.
pub fn csi_power_on() {
    azos_drv_gpio::gpio::gpio_write(CAMERA_POWER_GPIO, 1);
    CSI_POWERED.store(true, Ordering::Release);
    azos_records::kprintln!("[CSI] Camera power ON (GPIO {})", CAMERA_POWER_GPIO);
}

/// Turn the camera off at the MOSFET. Draw goes to zero in ECO mode.
pub fn csi_power_off() {
    azos_drv_gpio::gpio::gpio_write(CAMERA_POWER_GPIO, 0);
    CSI_POWERED.store(false, Ordering::Release);
    azos_records::kprintln!("[CSI] Camera power OFF");
}

pub fn csi_is_powered() -> bool {
    CSI_POWERED.load(Ordering::Acquire)
}


/// Start capture. Width and height clamp to the max; 0 selects the default.
pub fn csi_init(width: u16, height: u16, fmt: PixFmt) {
    let w = if width > MAX_WIDTH { MAX_WIDTH } else if width == 0 { DEFAULT_WIDTH } else { width };
    let h = if height > MAX_HEIGHT { MAX_HEIGHT } else if height == 0 { DEFAULT_HEIGHT } else { height };

    CSI_WIDTH.store(w, Ordering::Relaxed);
    CSI_HEIGHT.store(h, Ordering::Relaxed);
    CSI_FMT.store(fmt_to_u8(fmt), Ordering::Relaxed);
    CSI_FRAME_COUNT.store(0, Ordering::Relaxed);

    azos_drv_gpio::gpio::gpio_set_direction(CAMERA_POWER_GPIO, azos_drv_gpio::gpio::GpioDir::Output);

    // ISP and CSI-2 registers need a board. Captures stay on the simulation path.
    #[cfg(any(feature = "starfive", feature = "spacemit"))]
    azos_records::kprintln!("[CSI] SoC ISP not driven: captures come from the simulation");

    csi_power_on();

    CSI_READY.store(true, Ordering::Release);
    let fmt_name = match fmt { PixFmt::Gray8 => "Gray8", PixFmt::Rgb565 => "RGB565" };
    azos_records::kprintln!("[CSI] Initialized {}x{} {}", w, h, fmt_name);
}

pub fn csi_is_ready() -> bool {
    CSI_READY.load(Ordering::Acquire)
}


/// Bytes written. 0 if the camera is not ready, powered off, or `buf` is too small.
pub fn csi_capture(buf: &mut [u8]) -> usize {
    if !CSI_READY.load(Ordering::Acquire) { return 0; }
    if !CSI_POWERED.load(Ordering::Acquire) { return 0; }

    let w = CSI_WIDTH.load(Ordering::Relaxed) as usize;
    let h = CSI_HEIGHT.load(Ordering::Relaxed) as usize;
    let fmt = u8_to_fmt(CSI_FMT.load(Ordering::Relaxed));
    let frame_size = w * h * fmt.bpp();

    if buf.len() < frame_size { return 0; }

    let frame_id = CSI_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);

    match fmt {
        PixFmt::Gray8 => generate_gray8(buf, w, h, frame_id),
        PixFmt::Rgb565 => generate_gray8(buf, w, h, frame_id),
    }

    frame_size
}

/// JPEG bytes written. 0 if the camera is unavailable, the scratch buffer is busy, or encoding fails.
pub fn csi_capture_jpeg(jpeg_buf: &mut [u8]) -> usize {
    csi_capture_jpeg_stamped(jpeg_buf).0
}

/// Bytes written, and the tick when the raw frame finished, before JPEG encoding.
/// The tick is 0 when no raw frame was captured.
pub fn csi_capture_jpeg_stamped(jpeg_buf: &mut [u8]) -> (usize, u64) {
    if !CSI_READY.load(Ordering::Acquire) { return (0, 0); }
    if !CSI_POWERED.load(Ordering::Acquire) { return (0, 0); }

    let w = CSI_WIDTH.load(Ordering::Relaxed) as usize;
    let h = CSI_HEIGHT.load(Ordering::Relaxed) as usize;

    let cap_w = w.min(JPEG_CAP_W);
    let cap_h = h.min(JPEG_CAP_H);

    let raw_size = cap_w * cap_h;
    if raw_size == 0 { return (0, 0); }

    // Stay preemptible so the reflex task keeps its 25 ms period.
    // `try_lock` skips the frame if the scratch buffer is busy. No priority donation.
    let mut raw = match JPEG_RAW.try_lock() {
        Some(g) => g,
        None => return (0, 0),
    };

    // Step the synthetic pattern only when this frame will actually go out.
    let frame_id = CSI_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);

    generate_gray8(&mut raw[..], cap_w, cap_h, frame_id);
    let acq = azos_time::now();

    CSI_JPEG_ENCODES.fetch_add(1, Ordering::Relaxed);
    (encode_gray_jpeg(&raw[..raw_size], cap_w, cap_h, jpeg_buf), acq)
}

pub fn csi_jpeg_encodes() -> u32 {
    CSI_JPEG_ENCODES.load(Ordering::Relaxed)
}

fn generate_gray8(buf: &mut [u8], w: usize, h: usize, frame_id: u32) {
    let pattern = frame_id % 4;

    for y in 0..h {
        for x in 0..w {
            let pixel = match pattern {
                0 => {
                    (x * 255 / w.max(1)) as u8
                }
                1 => {
                    (y * 255 / h.max(1)) as u8
                }
                2 => {
                    let bx = x / 16;
                    let by = y / 16;
                    if (bx + by) % 2 == 0 { 40 } else { 220 }
                }
                _ => {
                    let cx = w / 2;
                    let cy = h / 2;
                    let dx = if x > cx { x - cx } else { cx - x };
                    let dy = if y > cy { y - cy } else { cy - y };
                    let dist_sq = dx * dx + dy * dy;
                    let radius_sq = (w / 6) * (w / 6);
                    if dist_sq < radius_sq { 240 } else { 30 }
                }
            };
            buf[y * w + x] = pixel;
        }
    }
}

pub fn csi_frame_count() -> u32 {
    CSI_FRAME_COUNT.load(Ordering::Relaxed)
}

pub fn csi_resolution() -> (u16, u16) {
    (CSI_WIDTH.load(Ordering::Relaxed), CSI_HEIGHT.load(Ordering::Relaxed))
}


pub fn csi_info() {
    if !CSI_READY.load(Ordering::Acquire) {
        azos_records::kconsoleln!("[CSI] Not initialized");
        return;
    }
    let w = CSI_WIDTH.load(Ordering::Relaxed);
    let h = CSI_HEIGHT.load(Ordering::Relaxed);
    let fmt = u8_to_fmt(CSI_FMT.load(Ordering::Relaxed));
    let frames = CSI_FRAME_COUNT.load(Ordering::Relaxed);
    let powered = CSI_POWERED.load(Ordering::Relaxed);
    let fmt_name = match fmt { PixFmt::Gray8 => "Gray8", PixFmt::Rgb565 => "RGB565" };
    let frame_bytes = w as u32 * h as u32 * fmt.bpp() as u32;

    azos_records::kconsoleln!("[CSI] {}x{} {} ({} bytes/frame)", w, h, fmt_name, frame_bytes);
    azos_records::kconsoleln!("[CSI] Power: {}, Frames: {}", if powered { "ON" } else { "OFF" }, frames);

    azos_records::kconsoleln!("[CSI] Hardware: simulated");
}


const SOI: [u8; 2] = [0xFF, 0xD8];
const EOI: [u8; 2] = [0xFF, 0xD9];

/// Baseline JFIF from 8-bit grayscale, for a slow link.
/// Bytes written, or 0 on failure.
pub fn encode_gray_jpeg(pixels: &[u8], w: usize, h: usize, out: &mut [u8]) -> usize {
    if w == 0 || h == 0 || pixels.len() < w * h { return 0; }
    if out.len() < 256 { return 0; } // headers alone need this much

    let mut pos: usize = 0;

    if !write_bytes(out, &mut pos, &SOI) { return 0; }

    let app0: [u8; 18] = [
        0xFF, 0xE0, 0x00, 0x10, // marker + length
        0x4A, 0x46, 0x49, 0x46, 0x00, // "JFIF\0"
        0x01, 0x01, // version 1.1
        0x00, // aspect ratio units: none
        0x00, 0x01, 0x00, 0x01, // pixel aspect 1:1
        0x00, 0x00, // no thumbnail
    ];
    if !write_bytes(out, &mut pos, &app0) { return 0; }

    let qt = build_quant_table(JPEG_QUALITY);
    if !write_dqt(out, &mut pos, &qt) { return 0; }

    if !write_sof0(out, &mut pos, w as u16, h as u16) { return 0; }

    if !write_dht(out, &mut pos) { return 0; }

    if !write_sos(out, &mut pos) { return 0; }

    let mut prev_dc: i32 = 0;
    let mut bit_buf: u32 = 0;
    let mut bit_count: u32 = 0;

    let blocks_x = (w + 7) / 8;
    let blocks_y = (h + 7) / 8;

    for by in 0..blocks_y {
        for bx in 0..blocks_x {
            let mut block = [0i32; 64];
            for row in 0..8 {
                for col in 0..8 {
                    let px = bx * 8 + col;
                    let py = by * 8 + row;
                    let val = if px < w && py < h {
                        pixels[py * w + px] as i32
                    } else {
                        0
                    };
                    block[row * 8 + col] = val - 128; // level shift
                }
            }

            // DC coefficient only. The file is valid JPEG and looks blocky.
            let dc: i32 = {
                let mut sum: i32 = 0;
                for &v in &block { sum += v; }
                sum / 64
            };

            let qdc = dc / (qt[0] as i32).max(1);

            let diff = qdc - prev_dc;
            prev_dc = qdc;

            let (dc_code, dc_bits) = dc_huffman_encode(diff);
            emit_bits(out, &mut pos, &mut bit_buf, &mut bit_count, dc_code, dc_bits);

            // AC coefficients are zero, so only the luminance EOB: 0b1010, 4 bits.
            const AC_EOB_CODE: u32 = 0b1010;
            const AC_EOB_BITS: u32 = 4;
            emit_bits(out, &mut pos, &mut bit_buf, &mut bit_count, AC_EOB_CODE, AC_EOB_BITS);

            if pos >= out.len() - 4 { return 0; }
        }
    }

    // A partial final byte is filled with 1 bits. JPEG requires that.
    if bit_count > 0 {
        let pad = 8 - bit_count;
        bit_buf = (bit_buf << pad) | ((1u32 << pad) - 1);
        let byte = (bit_buf & 0xFF) as u8;
        if !write_byte(out, &mut pos, byte) { return 0; }
        if byte == 0xFF {
            if !write_byte(out, &mut pos, 0x00) { return 0; } // stuffed 0x00
        }
    }

    if !write_bytes(out, &mut pos, &EOI) { return 0; }

    pos
}


fn build_quant_table(quality: u8) -> [u8; 64] {
    const BASE_QT: [u8; 64] = [
        16, 11, 10, 16, 24, 40, 51, 61,
        12, 12, 14, 19, 26, 58, 60, 55,
        14, 13, 16, 24, 40, 57, 69, 56,
        14, 17, 22, 29, 51, 87, 80, 62,
        18, 22, 37, 56, 68,109,103, 77,
        24, 35, 55, 64, 81,104,113, 92,
        49, 64, 78, 87,103,121,120,101,
        72, 92, 95, 98,112,100,103, 99,
    ];
    let q = quality.max(1).min(100);
    let scale = if q < 50 { 5000 / q as u32 } else { 200 - 2 * q as u32 };
    let mut qt = [0u8; 64];
    for i in 0..64 {
        let v = (BASE_QT[i] as u32 * scale + 50) / 100;
        qt[i] = v.max(1).min(255) as u8;
    }
    qt
}

fn write_byte(out: &mut [u8], pos: &mut usize, b: u8) -> bool {
    if *pos >= out.len() { return false; }
    out[*pos] = b;
    *pos += 1;
    true
}

fn write_bytes(out: &mut [u8], pos: &mut usize, data: &[u8]) -> bool {
    if *pos + data.len() > out.len() { return false; }
    out[*pos..*pos + data.len()].copy_from_slice(data);
    *pos += data.len();
    true
}

fn write_dqt(out: &mut [u8], pos: &mut usize, qt: &[u8; 64]) -> bool {
    // DQT: luma table 0, 8-bit coefficients.
    let marker: [u8; 5] = [0xFF, 0xDB, 0x00, 0x43, 0x00];
    write_bytes(out, pos, &marker) && write_bytes(out, pos, qt)
}

fn write_sof0(out: &mut [u8], pos: &mut usize, w: u16, h: u16) -> bool {
    let hdr: [u8; 11] = [
        0xFF, 0xC0,         // SOF0
        0x00, 0x0B,         // segment length 11
        0x08,               // 8-bit precision
        (h >> 8) as u8, (h & 0xFF) as u8,
        (w >> 8) as u8, (w & 0xFF) as u8,
        0x01,               // one component, grayscale
        0x01, // component id 1
    ];
    let comp: [u8; 2] = [0x11, 0x00]; // 1x1 sampling, quant table 0
    write_bytes(out, pos, &hdr) && write_bytes(out, pos, &comp)
}

fn write_dht(out: &mut [u8], pos: &mut usize) -> bool {
    let dc_hdr: [u8; 4] = [0xFF, 0xC4, 0x00, 0x1F];
    let dc_class: [u8; 1] = [0x00]; // DC, table 0
    // Sixteen counts, one for each code length from 1 through 16.
    let dc_counts: [u8; 16] = [0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0];
    let dc_values: [u8; 12] = [0,1,2,3,4,5,6,7,8,9,10,11];

    if !write_bytes(out, pos, &dc_hdr) { return false; }
    if !write_bytes(out, pos, &dc_class) { return false; }
    if !write_bytes(out, pos, &dc_counts) { return false; }
    if !write_bytes(out, pos, &dc_values) { return false; }

    // AC table holds only the luminance EOB. Every AC coefficient is zero.
    let ac_hdr: [u8; 4] = [0xFF, 0xC4, 0x00, 0x14];
    let ac_class: [u8; 1] = [0x10]; // AC, table 0
    let ac_counts: [u8; 16] = [0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0];
    let ac_values: [u8; 1] = [0x00]; // EOB

    if !write_bytes(out, pos, &ac_hdr) { return false; }
    if !write_bytes(out, pos, &ac_class) { return false; }
    if !write_bytes(out, pos, &ac_counts) { return false; }
    write_bytes(out, pos, &ac_values)
}

fn write_sos(out: &mut [u8], pos: &mut usize) -> bool {
    let sos: [u8; 10] = [
        0xFF, 0xDA,         // SOS
        0x00, 0x08,         // segment length 8
        0x01,               // one component
        0x01, 0x00,         // component 1: DC table 0, AC table 0
        0x00, 0x3F, 0x00,   // spectral selection 0-63, successive approx 0
    ];
    write_bytes(out, pos, &sos)
}

fn dc_huffman_encode(diff: i32) -> (u32, u32) {
    let abs_diff = if diff < 0 { -diff } else { diff } as u32;
    let category = if abs_diff == 0 { 0 } else { 32 - abs_diff.leading_zeros() };

    let (huff_code, huff_len) = match category {
        0  => (0b00, 2),
        1  => (0b010, 3),
        2  => (0b011, 3),
        3  => (0b100, 3),
        4  => (0b101, 3),
        5  => (0b110, 3),
        6  => (0b1110, 4),
        7  => (0b11110, 5),
        8  => (0b111110, 6),
        9  => (0b1111110, 7),
        10 => (0b11111110, 8),
        _  => (0b111111110, 9),
    };

    if category == 0 {
        return (huff_code, huff_len);
    }

    let magnitude = if diff >= 0 {
        diff as u32
    } else {
        (diff + (1i32 << category) - 1) as u32
    };

    let combined = (huff_code << category) | magnitude;
    let total_bits = huff_len + category;
    (combined, total_bits)
}

fn emit_bits(
    out: &mut [u8], pos: &mut usize,
    bit_buf: &mut u32, bit_count: &mut u32,
    code: u32, nbits: u32,
) {
    *bit_buf = (*bit_buf << nbits) | (code & ((1u32 << nbits) - 1));
    *bit_count += nbits;

    while *bit_count >= 8 {
        *bit_count -= 8;
        let byte = ((*bit_buf >> *bit_count) & 0xFF) as u8;
        if *pos < out.len() {
            out[*pos] = byte;
            *pos += 1;
            // A 0xFF in the scan is followed by a stuffed 0x00.
            if byte == 0xFF && *pos < out.len() {
                out[*pos] = 0x00;
                *pos += 1;
            }
        }
    }
}
