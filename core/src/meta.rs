/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use std::io::{Read, Write};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

const META_TST_SYNC: u32 = 0xE5CFDBAC;
const META_MODULE_ID: u32 = 0xC8;

pub const FT_IS_ALIVE_REQ_ID: u16 = 8;
pub const FT_IS_ALIVE_CNF_ID: u16 = 9;
pub const FT_POWER_OFF_REQ_ID: u16 = 10;
pub const FT_CHECK_META_VER_REQ_ID: u16 = 12;
pub const FT_CHECK_META_VER_CNF_ID: u16 = 13;
pub const FT_NVRAM_GET_DISK_INFO_REQ_ID: u16 = 16;
pub const FT_NVRAM_GET_DISK_INFO_CNF_ID: u16 = 17;
pub const FT_NVRAM_READ_REQ_ID: u16 = 22;
pub const FT_NVRAM_READ_CNF_ID: u16 = 23;
pub const FT_NVRAM_WRITE_REQ_ID: u16 = 24;
pub const FT_NVRAM_WRITE_CNF_ID: u16 = 25;

pub const IMEI_RECORD_HEADER_LEN: usize = 0x40;
pub const IMEI_SLOT_LEN: usize = 10;

const SLA_KEY_TABLE: [[u8; 12]; 8] = [
    [0x7c, 0x34, 0xe1, 0x89, 0x12, 0xe1, 0xcd, 0x3d, 0x56, 0x31, 0xad, 0xb2],
    [0x24, 0x76, 0xd3, 0x12, 0x34, 0xe2, 0xca, 0xfd, 0x13, 0x12, 0x3d, 0x2b],
    [0x3b, 0x13, 0xe1, 0x57, 0x22, 0xad, 0xc1, 0x1d, 0x3d, 0x34, 0xfd, 0x3d],
    [0x1a, 0x57, 0x46, 0x1a, 0x35, 0x13, 0xc4, 0xaf, 0x5a, 0x86, 0x22, 0x45],
    [0x9d, 0x3d, 0xd1, 0x46, 0x72, 0x41, 0x4f, 0xad, 0x46, 0xad, 0x53, 0x11],
    [0xc2, 0x3b, 0x3d, 0x2d, 0x1a, 0x2f, 0x3d, 0xfa, 0xdf, 0x35, 0x57, 0x24],
    [0xa7, 0x4d, 0x5e, 0x4f, 0x34, 0xd3, 0x4f, 0x2d, 0xdf, 0x1f, 0x13, 0xd3],
    [0xb2, 0x91, 0x41, 0x3d, 0x4f, 0xd1, 0x5d, 0x91, 0xfd, 0x2e, 0x4d, 0x6f],
];

const TECNO_SLA_KEY: [u8; 12] =
    [0x4c, 0xee, 0xcb, 0x1c, 0xb4, 0xb1, 0x1d, 0x2b, 0x43, 0x18, 0x84, 0x3f];
const INFINIX_SLA_KEY: [u8; 12] =
    [0xc4, 0x92, 0xad, 0x3a, 0x61, 0xf9, 0xce, 0xc3, 0x13, 0x7f, 0xa9, 0xcb];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlaBrand {
    Infinix,
    Tecno,
}

fn build_para_v1(usb_type: u8, md_mode: u16) -> [u8; 12] {
    let mut buf = [0u8; 12];
    buf[0..4].copy_from_slice(&4u32.to_le_bytes());
    buf[4..8].copy_from_slice(&1u32.to_le_bytes());
    buf[8] = usb_type;
    buf[9] = 0;
    buf[10..12].copy_from_slice(&md_mode.to_le_bytes());
    buf
}

fn build_para_v2(usb_type: u8, md_mode: u16, extra0: u8, extra1: u8) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[0..4].copy_from_slice(&6u32.to_le_bytes());
    buf[4..8].copy_from_slice(&1u32.to_le_bytes());
    buf[8] = usb_type;
    buf[9] = 0;
    buf[10..12].copy_from_slice(&md_mode.to_le_bytes());
    buf[12] = extra0;
    buf[13] = extra1;
    buf
}

fn sign_preloader_sla(challenge: &[u8; 16], brand: SlaBrand) -> Vec<u8> {
    let mut input = [0u8; 16];
    input[0..4].copy_from_slice(&challenge[0..4]);

    let sig = &challenge[0..3];
    if sig == b"SHA" {
        let idx = (challenge[7] as usize) % SLA_KEY_TABLE.len();
        input[4..16].copy_from_slice(&SLA_KEY_TABLE[idx]);
        let digest = Sha256::digest(input);
        return digest.to_vec();
    }

    let key = match brand {
        SlaBrand::Tecno => &TECNO_SLA_KEY,
        SlaBrand::Infinix => &INFINIX_SLA_KEY,
    };
    input[4..16].copy_from_slice(key);
    md5::compute(input).0.to_vec()
}

/// Sends the Preloader METAMETA handshake over a VCOM serial port to boot into META mode.
#[cfg(feature = "serial")]
pub fn boot_preloader_to_meta(
    port_name: &str,
    brand: SlaBrand,
    timeout: Duration,
) -> Result<()> {
    let mut port = serialport::new(port_name, 115_200)
        .timeout(Duration::from_millis(400))
        .open()
        .map_err(|e| Error::Io(std::io::Error::other(format!("Failed to open Preloader port {port_name}: {e}"))))?;

    let deadline = Instant::now() + timeout;
    let para_v1 = build_para_v1(1, 0x0001);
    let para_v2 = build_para_v2(1, 0x0001, 0, 0);

    let mut rx = Vec::with_capacity(256);
    let mut tmp = [0u8; 64];
    let mut sent_metameta = false;

    while Instant::now() < deadline {
        if let Ok(n) = port.read(&mut tmp)
            && n > 0
        {
            rx.extend_from_slice(&tmp[..n]);
        }

        if !sent_metameta && rx.windows(5).any(|w| w == b"READY") {
            port.write_all(b"METAMETA")?;
            port.write_all(&para_v1)?;
            port.flush()?;
            sent_metameta = true;
            rx.clear();
            continue;
        }

        if !sent_metameta && rx.is_empty() && Instant::now() + Duration::from_millis(800) > deadline {
            port.write_all(b"METAMETA")?;
            port.write_all(&para_v1)?;
            port.flush()?;
            sent_metameta = true;
            continue;
        }

        if rx.windows(8).any(|w| w == b"ATEMATEM") {
            return Ok(());
        }
        if rx.windows(8).any(|w| w == b"METAFORB") {
            return Err(Error::Io(std::io::Error::other("Preloader refused META mode (METAFORB)")));
        }
        if rx.windows(8).any(|w| w == b"ATEMATEX") {
            port.write_all(b"DISCONNECT")?;
            port.flush()?;
            rx.clear();
            continue;
        }
        if rx.windows(8).any(|w| w == b"ATEM0001") {
            port.write_all(&para_v1)?;
            port.flush()?;
            rx.clear();
            continue;
        }
        if rx.windows(8).any(|w| w == b"ATEM0002") {
            port.write_all(&para_v2)?;
            port.flush()?;
            rx.clear();
            continue;
        }
        if let Some(pos) = rx.windows(7).position(|w| w == b"METASLA") {
            port.write_all(b"SLASTART")?;
            port.flush()?;
            let mut chal = [0u8; 22];
            let mut read = 0usize;
            let sla_deadline = Instant::now() + Duration::from_secs(3);
            while read < chal.len() && Instant::now() < sla_deadline {
                if let Ok(n) = port.read(&mut chal[read..]) {
                    read += n;
                }
            }
            if read < 22 || &chal[0..6] != b"RANDOM" {
                return Err(Error::Io(std::io::Error::other("Preloader did not send 16-byte SLA challenge")));
            }
            let mut c = [0u8; 16];
            c.copy_from_slice(&chal[6..22]);
            let sig = sign_preloader_sla(&c, brand);
            port.write_all(&sig)?;
            port.flush()?;
            rx.drain(..pos + 7);
            continue;
        }
        if rx.windows(9).any(|w| w == b"METAPLSLA") {
            port.write_all(b"NEEDRANDOM")?;
            port.flush()?;
            rx.clear();
        }
    }

    Err(Error::Io(std::io::Error::other("Timed out waiting for Preloader META handshake")))
}

/// Encodes a 15-digit IMEI string into 8 BCD-nibble-swapped bytes inside a 10-byte slot.
pub fn encode_imei_bcd(imei: &str) -> Result<[u8; IMEI_SLOT_LEN]> {
    let trimmed = imei.trim();
    if trimmed.is_empty() || trimmed.len() > 15 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::ParseError(format!("Invalid IMEI '{imei}': expected 1..15 digits")));
    }

    let padded = format!("{trimmed:0>15}");
    let digits: Vec<u8> = padded.bytes().map(|b| b - b'0').collect();

    let mut slot = [0u8; IMEI_SLOT_LEN];
    for i in 0..7 {
        slot[i] = digits[i * 2] | (digits[i * 2 + 1] << 4);
    }
    slot[7] = digits[14] | 0xF0;
    slot[8] = 0x00;
    slot[9] = 0x00;
    Ok(slot)
}

/// Patches IMEI 1 (slot 1) and/or IMEI 2 (slot 2) in an MP0B_001 / LD0B_001 NVRAM record.
pub fn patch_imei_record(
    record: &mut [u8],
    imei1: Option<&str>,
    imei2: Option<&str>,
) -> Result<()> {
    let needed = IMEI_RECORD_HEADER_LEN + 2 * IMEI_SLOT_LEN;
    if record.len() < needed {
        return Err(Error::ParseError(format!(
            "IMEI NVRAM record too small ({} bytes, need at least {needed})",
            record.len()
        )));
    }

    if let Some(i1) = imei1.filter(|s| !s.trim().is_empty()) {
        let encoded = encode_imei_bcd(i1)?;
        record[IMEI_RECORD_HEADER_LEN..IMEI_RECORD_HEADER_LEN + IMEI_SLOT_LEN]
            .copy_from_slice(&encoded);
    }
    if let Some(i2) = imei2.filter(|s| !s.trim().is_empty()) {
        let encoded = encode_imei_bcd(i2)?;
        let off = IMEI_RECORD_HEADER_LEN + IMEI_SLOT_LEN;
        record[off..off + IMEI_SLOT_LEN].copy_from_slice(&encoded);
    }
    Ok(())
}

pub fn build_meta_frame(token: u16, ft_msg_id: u16, payload: &[u8], peer: &[u8]) -> Vec<u8> {
    let cmd_len = 8u16 + payload.len() as u16;
    let peer_hdr_len = if peer.is_empty() { 0u16 } else { 8u16 + peer.len() as u16 };
    let total_meta = 20u16 + cmd_len + peer_hdr_len;

    let mut out = Vec::with_capacity(8 + total_meta as usize);
    out.extend_from_slice(&META_TST_SYNC.to_le_bytes());
    out.push(0x40);
    out.push(0x01);
    out.extend_from_slice(&total_meta.to_le_bytes());

    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&META_MODULE_ID.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&cmd_len.to_le_bytes());
    out.extend_from_slice(&peer_hdr_len.to_le_bytes());

    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&cmd_len.to_le_bytes());
    out.extend_from_slice(&token.to_le_bytes());
    out.extend_from_slice(&ft_msg_id.to_le_bytes());
    out.extend_from_slice(payload);

    if !peer.is_empty() {
        out.extend_from_slice(&peer_hdr_len.to_le_bytes());
        out.push(0x01);
        out.push(0x00);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(peer);
    }

    out
}

#[cfg(feature = "serial")]
pub fn wait_for_meta_port(timeout: Duration) -> Result<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(ports) = serialport::available_ports() {
            for p in ports {
                if let serialport::SerialPortType::UsbPort(info) = &p.port_type
                    && info.vid == 0x0E8D
                    && info.pid != 0x0003
                    && info.pid != 0x2000
                {
                    return Ok(p.port_name);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(Error::Io(std::io::Error::other("Timed out waiting for MediaTek META USB VCOM port")))
}

#[cfg(feature = "serial")]
pub struct MetaSession {
    port: Box<dyn serialport::SerialPort>,
    token: u16,
}

#[cfg(feature = "serial")]
impl MetaSession {
    pub fn open(port_name: &str) -> Result<Self> {
        let port = serialport::new(port_name, 115_200)
            .timeout(Duration::from_secs(3))
            .open()
            .map_err(|e| Error::Io(std::io::Error::other(format!("Failed to open META port {port_name}: {e}"))))?;
        Ok(Self { port, token: 1 })
    }

    fn next_token(&mut self) -> u16 {
        let t = self.token;
        self.token = self.token.wrapping_add(1).max(1);
        t
    }

    fn send_and_recv(
        &mut self,
        ft_msg_id: u16,
        payload: &[u8],
        peer: &[u8],
    ) -> Result<(u16, Vec<u8>, Vec<u8>)> {
        let tok = self.next_token();
        let frame = build_meta_frame(tok, ft_msg_id, payload, peer);
        self.port.write_all(&frame)?;
        self.port.flush()?;

        let mut buf = [0u8; 4096];
        let mut acc = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            match self.port.read(&mut buf) {
                Ok(n) if n > 0 => {
                    acc.extend_from_slice(&buf[..n]);
                    if let Some(pos) = acc.windows(4).position(|w| w == META_TST_SYNC.to_le_bytes()) {
                        let s = &acc[pos..];
                        if s.len() >= 8 {
                            let frame_len = u16::from_le_bytes([s[6], s[7]]) as usize;
                            if s.len() >= 8 + frame_len && frame_len >= 28 {
                                let body = &s[8..8 + frame_len];
                                let cmd_len = u16::from_le_bytes([body[16], body[17]]) as usize;
                                let peer_len = u16::from_le_bytes([body[18], body[19]]) as usize;
                                let cnf_id = u16::from_le_bytes([body[26], body[27]]);
                                let cmd_end = (20 + cmd_len).min(body.len());
                                let cmd_data = body[28.min(cmd_end)..cmd_end].to_vec();
                                let peer_start = (20 + cmd_len + 8).min(body.len());
                                let peer_end = (20 + cmd_len + peer_len).min(body.len());
                                let peer_data = if peer_len > 8 && peer_start < peer_end {
                                    body[peer_start..peer_end].to_vec()
                                } else {
                                    Vec::new()
                                };
                                return Ok((cnf_id, cmd_data, peer_data));
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error::Io(std::io::Error::other("Timed out waiting for META response")))
    }

    pub fn ping(&mut self) -> Result<()> {
        let (cnf, _, _) = self.send_and_recv(FT_IS_ALIVE_REQ_ID, &[0u8; 4], &[])?;
        if cnf != FT_IS_ALIVE_CNF_ID {
            return Err(Error::Io(std::io::Error::other(format!("Unexpected META ping response ID {cnf}"))));
        }
        Ok(())
    }

    pub fn read_nvram(&mut self, file_idx: u16, para: u16) -> Result<Vec<u8>> {
        let mut req = [0u8; 10];
        req[0..2].copy_from_slice(&file_idx.to_le_bytes());
        req[2..4].copy_from_slice(&para.to_le_bytes());
        let (cnf, cmd, peer) = self.send_and_recv(FT_NVRAM_READ_REQ_ID, &req, &[])?;
        if cnf != FT_NVRAM_READ_CNF_ID {
            return Err(Error::Io(std::io::Error::other(format!("Unexpected NVRAM read response ID {cnf}"))));
        }
        if cmd.get(4).copied().unwrap_or(1) != 0 {
            return Err(Error::Io(std::io::Error::other("META NVRAM read failed")));
        }
        Ok(peer)
    }

    pub fn write_nvram(&mut self, file_idx: u16, para: u16, data: &[u8]) -> Result<()> {
        let mut req = [0u8; 6];
        req[0..2].copy_from_slice(&file_idx.to_le_bytes());
        req[2..4].copy_from_slice(&para.to_le_bytes());
        req[4] = 1;
        req[5] = 0;
        let (cnf, cmd, _) = self.send_and_recv(FT_NVRAM_WRITE_REQ_ID, &req, data)?;
        if cnf != FT_NVRAM_WRITE_CNF_ID {
            return Err(Error::Io(std::io::Error::other(format!("Unexpected NVRAM write response ID {cnf}"))));
        }
        if cmd.get(4).copied().unwrap_or(1) != 0 {
            return Err(Error::Io(std::io::Error::other("META NVRAM write rejected")));
        }
        Ok(())
    }

    pub fn power_off(&mut self) -> Result<()> {
        let frame = build_meta_frame(self.next_token(), FT_POWER_OFF_REQ_ID, &[0u8; 4], &[]);
        self.port.write_all(&frame)?;
        self.port.flush()?;
        Ok(())
    }
}
