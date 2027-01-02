/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use std::io::{Cursor, Read, Write};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use penumbra::port::PortType;
use penumbra::{Device, Partition, PartitionKind, Storage};

use super::super_lp::{LpPartition, read_super_partitions};

const MISC_BOOTCTRL_OFFSET: u64 = 0x800;
const MISC_BOOTCTRL_MAGIC: u32 = 0x42414342;

const AVB_MAGIC: &[u8; 4] = b"AVB0";
const AVB_FLAGS_OFFSET: usize = 0x78;
const AVB_FLAGS_ENABLED: u32 = 0x0000_0000;
const AVB_FLAGS_DISABLED: u32 = 0x0000_0003;

const VNDRBOOT_MAGIC: &[u8; 8] = b"VNDRBOOT";
const LZ4_LEGACY_MAGIC: [u8; 4] = [0x02, 0x21, 0x4C, 0x18];
const LZ4_LEGACY_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";

const EROFS_SUPER_OFFSET: u64 = 0x400;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_INODE_LAYOUT_COMPACT: u16 = 0;
const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_Z_VLE: u16 = 2;
const EROFS_INODE_FLAT_INLINE: u16 = 3;
const EROFS_Z_META_OFFSET_ALIGNMENT: usize = 8;

const P7_SEARCH: &[u8] = b"ro.vendor.tran.anti.crack.p7.support=1";
const P7_REPLACE: &[u8] = b"ro.vendor.tran.anti.crack.p7.support=0";

fn read_u16_le(b: &[u8], off: usize) -> Result<u16> {
    let s: [u8; 2] = b.get(off..off + 2).and_then(|v| v.try_into().ok()).context("EOF u16")?;
    Ok(u16::from_le_bytes(s))
}

fn read_u32_le(b: &[u8], off: usize) -> Result<u32> {
    let s: [u8; 4] = b.get(off..off + 4).and_then(|v| v.try_into().ok()).context("EOF u32")?;
    Ok(u32::from_le_bytes(s))
}

fn read_u64_le(b: &[u8], off: usize) -> Result<u64> {
    let s: [u8; 8] = b.get(off..off + 8).and_then(|v| v.try_into().ok()).context("EOF u64")?;
    Ok(u64::from_le_bytes(s))
}

fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}

/// Detects the active A/B slot suffix ("_a" or "_b") from misc, or "" for non-A/B.
pub fn detect_active_slot(dev: &mut Device<'_, PortType>) -> Result<String> {
    let has_ab = dev.partitions_iter().any(|p| p.size > 0 && p.name.ends_with("_a"));
    if !has_ab {
        return Ok(String::new());
    }

    let section = dev.get_storage().context("Storage info unavailable")?.get_user_part();
    let misc = dev.partitions_iter().find(|p| p.name == "misc" && p.size >= 0x820);
    if let Some(misc) = misc {
        let mut buf = Vec::with_capacity(32);
        dev.read_offset(
            misc.address + MISC_BOOTCTRL_OFFSET,
            32,
            section,
            &mut buf,
            |_, _| {},
        )?;
        if buf.len() >= 8 && read_u32_le(&buf, 4)? == MISC_BOOTCTRL_MAGIC {
            let suffix = String::from_utf8_lossy(&buf[0..4]);
            if suffix.starts_with("_a") {
                return Ok("_a".to_string());
            }
            if suffix.starts_with("_b") {
                return Ok("_b".to_string());
            }
        }
    }

    Ok("_a".to_string())
}

fn resolve_slot_partition(
    dev: &mut Device<'_, PortType>,
    base: &str,
    slot: &str,
) -> Option<Partition> {
    if !slot.is_empty() {
        let slotted = format!("{base}{slot}");
        let found = dev.partitions_iter().find(|p| p.name == slotted && p.size > 0);
        if found.is_some() {
            return found;
        }
    }
    dev.partitions_iter().find(|p| p.name == base && p.size > 0)
}

/// Patches vbmeta flags (0x3 disable, 0x0 enable) on the active slot without lock checks.
pub fn patch_vbmeta_active_slot(dev: &mut Device<'_, PortType>, disable: bool) -> Result<Vec<String>> {
    let slot = detect_active_slot(dev)?;
    let section = dev.get_storage().context("Storage info unavailable")?.get_user_part();
    let new_flags = if disable { AVB_FLAGS_DISABLED } else { AVB_FLAGS_ENABLED };

    let mut patched = Vec::new();
    for base in ["vbmeta", "vbmeta_system", "vbmeta_vendor"] {
        let Some(part) = resolve_slot_partition(dev, base, &slot) else {
            continue;
        };

        let read_len = part.size.min(65_536);
        let mut buf = Vec::with_capacity(read_len as usize);
        dev.read_offset(part.address, read_len, section, &mut buf, |_, _| {})?;

        if buf.len() < AVB_FLAGS_OFFSET + 4 || &buf[0..4] != AVB_MAGIC {
            if base == "vbmeta" {
                bail!("Partition '{}' does not contain a valid AVB0 header", part.name);
            }
            continue;
        }

        buf[AVB_FLAGS_OFFSET..AVB_FLAGS_OFFSET + 4].copy_from_slice(&new_flags.to_be_bytes());
        let mut cursor = Cursor::new(&buf);
        dev.write_offset(part.address, buf.len() as u64, section, &mut cursor, |_, _| {})?;
        patched.push(part.name);
    }

    if patched.is_empty() {
        bail!("No vbmeta partition found for active slot");
    }
    Ok(patched)
}

#[derive(Clone, Copy)]
enum RamdiskCompression {
    Lz4Legacy,
    Zstd,
    Gzip,
    Raw,
}

fn decompress_ramdisk(data: &[u8]) -> Result<(RamdiskCompression, Vec<u8>)> {
    if data.starts_with(&LZ4_LEGACY_MAGIC) {
        let mut out = Vec::new();
        let mut pos = 4;
        while pos + 4 <= data.len() {
            let blk_len = read_u32_le(data, pos)? as usize;
            pos += 4;
            if blk_len == 0 || pos + blk_len > data.len() {
                break;
            }
            let dec = lz4_flex::block::decompress(&data[pos..pos + blk_len], LZ4_LEGACY_BLOCK_SIZE)
                .map_err(|e| anyhow::anyhow!("LZ4 legacy decompress failed: {e}"))?;
            out.extend_from_slice(&dec);
            pos += blk_len;
        }
        return Ok((RamdiskCompression::Lz4Legacy, out));
    }
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        let out = zstd::stream::decode_all(data)?;
        return Ok((RamdiskCompression::Zstd, out));
    }
    if data.starts_with(&[0x1F, 0x8B]) {
        let mut dec = GzDecoder::new(data);
        let mut out = Vec::new();
        dec.read_to_end(&mut out)?;
        return Ok((RamdiskCompression::Gzip, out));
    }
    if data.starts_with(CPIO_NEWC_MAGIC) {
        return Ok((RamdiskCompression::Raw, data.to_vec()));
    }
    bail!("Unsupported vendor_boot ramdisk compression format")
}

fn compress_ramdisk(kind: RamdiskCompression, data: &[u8]) -> Result<Vec<u8>> {
    match kind {
        RamdiskCompression::Lz4Legacy => {
            let mut out = Vec::with_capacity(data.len() / 2);
            out.extend_from_slice(&LZ4_LEGACY_MAGIC);
            for chunk in data.chunks(LZ4_LEGACY_BLOCK_SIZE) {
                let comp = lz4_flex::block::compress(chunk);
                out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                out.extend_from_slice(&comp);
            }
            Ok(out)
        }
        RamdiskCompression::Zstd => Ok(zstd::stream::encode_all(data, 3)?),
        RamdiskCompression::Gzip => {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data)?;
            Ok(enc.finish()?)
        }
        RamdiskCompression::Raw => Ok(data.to_vec()),
    }
}

struct CpioEntry {
    header: [u8; 110],
    name: Vec<u8>,
    data: Vec<u8>,
}

fn parse_cpio_newc(buf: &[u8]) -> Result<Vec<CpioEntry>> {
    let mut entries = Vec::new();
    let mut pos = 0usize;

    while pos + 110 <= buf.len() {
        if &buf[pos..pos + 6] != CPIO_NEWC_MAGIC {
            bail!("Invalid CPIO newc magic at offset 0x{pos:x}");
        }
        let mut header = [0u8; 110];
        header.copy_from_slice(&buf[pos..pos + 110]);
        let namesize = usize::from_str_radix(std::str::from_utf8(&header[94..102])?, 16)?;
        let filesize = usize::from_str_radix(std::str::from_utf8(&header[54..62])?, 16)?;
        pos += 110;

        let name = buf.get(pos..pos + namesize).context("CPIO name OOB")?.to_vec();
        pos = align_up(pos + namesize, 4);

        let data = buf.get(pos..pos + filesize).context("CPIO data OOB")?.to_vec();
        pos = align_up(pos + filesize, 4);

        let is_trailer = name.starts_with(b"TRAILER!!!");
        entries.push(CpioEntry { header, name, data });
        if is_trailer {
            break;
        }
    }

    Ok(entries)
}

fn build_cpio_newc(entries: &[CpioEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        let mut hdr = e.header;
        let sz_hex = format!("{:08x}", e.data.len());
        hdr[54..62].copy_from_slice(sz_hex.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&e.name);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&e.data);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

fn strip_fstab_avb_flags(raw: &[u8]) -> (Vec<u8>, bool) {
    let text = String::from_utf8_lossy(raw);
    let mut changed = false;
    let mut out = String::with_capacity(text.len());

    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            out.push_str(line);
            continue;
        }
        let has_nl = line.ends_with('\n');
        let body = line.trim_end_matches(['\r', '\n']);
        let parts: Vec<&str> = body.split_whitespace().collect();
        if parts.len() >= 5 {
            let mgr_flags: Vec<&str> = parts[4]
                .split(',')
                .filter(|f| {
                    let drop = *f == "avb"
                        || f.starts_with("avb=")
                        || f.starts_with("avb_keys=")
                        || *f == "verify";
                    if drop {
                        changed = true;
                    }
                    !drop
                })
                .collect();
            let new_mgr = if mgr_flags.is_empty() {
                "defaults".to_string()
            } else {
                mgr_flags.join(",")
            };
            let mut rebuilt = Vec::with_capacity(parts.len());
            rebuilt.extend_from_slice(&parts[..4]);
            rebuilt.push(&new_mgr);
            rebuilt.extend_from_slice(&parts[5..]);
            out.push_str(&rebuilt.join(" "));
            if has_nl {
                out.push('\n');
            }
        } else {
            out.push_str(line);
        }
    }

    (out.into_bytes(), changed)
}

fn patch_libfs_mgr(buf: &mut [u8]) -> usize {
    const PREFIX: [u8; 8] = [0x80, 0x00, 0x80, 0x52, 0xE1, 0x03, 0x1F, 0xAA];
    const NOP: [u8; 4] = [0x1F, 0x20, 0x03, 0xD5];

    let mut count = 0;
    for i in (0..buf.len().saturating_sub(16)).step_by(4) {
        if buf[i..i + 8] == PREFIX && (buf[i + 11] & 0xFC) == 0x94 {
            let tbnz = u32::from_le_bytes([buf[i + 12], buf[i + 13], buf[i + 14], buf[i + 15]]);
            if (tbnz & 0xFFF8_001F) == 0x3700_0000 {
                buf[i + 12..i + 16].copy_from_slice(&NOP);
                count += 1;
            }
        }
    }
    count
}

fn patch_first_stage_init(buf: &mut [u8]) -> usize {
    const PREFIX: [u8; 8] = [0xE1, 0x03, 0x17, 0xAA, 0xE2, 0x03, 0x1F, 0x2A];
    const MOV_W0_2: [u8; 4] = [0x40, 0x00, 0x80, 0x52];

    let mut count = 0;
    for i in (0..buf.len().saturating_sub(12)).step_by(4) {
        if buf[i..i + 8] == PREFIX && (buf[i + 11] & 0xFC) == 0x94 {
            buf[i + 8..i + 12].copy_from_slice(&MOV_W0_2);
            count += 1;
        }
    }
    count
}

/// Patches vendor_boot on active slot: strips fstab AVB flags + libfs_mgr.so + init dm-verity.
pub fn patch_vendor_boot_active_slot(dev: &mut Device<'_, PortType>) -> Result<String> {
    let slot = detect_active_slot(dev)?;
    let part = resolve_slot_partition(dev, "vendor_boot", &slot)
        .context("vendor_boot partition not found")?;
    let section = dev.get_storage().context("Storage info unavailable")?.get_user_part();

    let mut img = Vec::with_capacity(part.size as usize);
    dev.read_offset(part.address, part.size, section, &mut img, |_, _| {})?;

    if img.len() < 2128 || &img[0..8] != VNDRBOOT_MAGIC {
        bail!("Partition '{}' is not a valid VNDRBOOT image", part.name);
    }

    let hdr_ver = read_u32_le(&img, 8)?;
    let page_sz = read_u32_le(&img, 12)? as usize;
    let ramdisk_sz = read_u32_le(&img, 24)? as usize;
    let dtb_sz = if hdr_ver >= 4 { read_u32_le(&img, 2096)? as usize } else { 0 };
    let (tbl_sz, tbl_num, tbl_esz, bootcfg_sz) = if hdr_ver >= 4 {
        (
            read_u32_le(&img, 2112)? as usize,
            read_u32_le(&img, 2116)? as usize,
            read_u32_le(&img, 2120)? as usize,
            read_u32_le(&img, 2124)? as usize,
        )
    } else {
        (0, 0, 0, 0)
    };

    let hdr_sz = if hdr_ver >= 4 { 2128 } else { 2112 };
    let ram_off = align_up(hdr_sz, page_sz);
    let ram_end = ram_off + ramdisk_sz;
    if ram_end > img.len() {
        bail!("vendor_boot ramdisk out of bounds");
    }

    let dtb_off = align_up(ram_end, page_sz);
    let dtb_bytes = img.get(dtb_off..dtb_off + dtb_sz).unwrap_or(&[]).to_vec();
    let tbl_off = align_up(dtb_off + dtb_sz, page_sz);
    let mut tbl_bytes = img.get(tbl_off..tbl_off + tbl_sz).unwrap_or(&[]).to_vec();
    let cfg_off = align_up(tbl_off + tbl_sz, page_sz);
    let cfg_bytes = img.get(cfg_off..cfg_off + bootcfg_sz).unwrap_or(&[]).to_vec();

    let (ram0_sz, ram_rest) = if hdr_ver >= 4 && tbl_num > 1 && tbl_bytes.len() >= tbl_esz {
        let r0 = read_u32_le(&tbl_bytes, 0)? as usize;
        (r0, img[ram_off + r0..ram_end].to_vec())
    } else {
        (ramdisk_sz, Vec::new())
    };

    let (comp_kind, raw_cpio) = decompress_ramdisk(&img[ram_off..ram_off + ram0_sz])?;
    let mut entries = parse_cpio_newc(&raw_cpio)?;

    let mut fstab_hits = 0usize;
    let mut fs_mgr_hits = 0usize;
    let mut init_hits = 0usize;

    for e in &mut entries {
        let name = String::from_utf8_lossy(&e.name).trim_end_matches('\0').to_string();
        if name.contains("fstab") {
            let (patched, changed) = strip_fstab_avb_flags(&e.data);
            if changed {
                e.data = patched;
                fstab_hits += 1;
            }
        } else if name.ends_with("libfs_mgr.so") {
            fs_mgr_hits += patch_libfs_mgr(&mut e.data);
        } else if name == "system/bin/init" || name == "init" {
            init_hits += patch_first_stage_init(&mut e.data);
        }
    }

    let new_cpio = build_cpio_newc(&entries);
    let new_ram0 = compress_ramdisk(comp_kind, &new_cpio)?;
    let new_ramdisk_sz = new_ram0.len() + ram_rest.len();

    if hdr_ver >= 4 && tbl_num >= 1 && tbl_bytes.len() >= tbl_esz {
        tbl_bytes[0..4].copy_from_slice(&(new_ram0.len() as u32).to_le_bytes());
        let mut cur_off = new_ram0.len() as u32;
        for idx in 1..tbl_num {
            let base = idx * tbl_esz;
            if base + 8 <= tbl_bytes.len() {
                tbl_bytes[base + 4..base + 8].copy_from_slice(&cur_off.to_le_bytes());
                let sz = read_u32_le(&tbl_bytes, base).unwrap_or(0);
                cur_off = cur_off.saturating_add(sz);
            }
        }
    }

    let mut out = vec![0u8; part.size as usize];
    out[0..hdr_sz].copy_from_slice(&img[0..hdr_sz]);
    out[24..28].copy_from_slice(&(new_ramdisk_sz as u32).to_le_bytes());

    let new_ram_end = ram_off + new_ramdisk_sz;
    let new_dtb_off = align_up(new_ram_end, page_sz);
    let new_tbl_off = align_up(new_dtb_off + dtb_sz, page_sz);
    let new_cfg_off = align_up(new_tbl_off + tbl_sz, page_sz);
    if new_cfg_off + bootcfg_sz > out.len() {
        bail!("Repacked vendor_boot exceeds partition size");
    }

    out[ram_off..ram_off + new_ram0.len()].copy_from_slice(&new_ram0);
    if !ram_rest.is_empty() {
        out[ram_off + new_ram0.len()..new_ram_end].copy_from_slice(&ram_rest);
    }
    if !dtb_bytes.is_empty() {
        out[new_dtb_off..new_dtb_off + dtb_sz].copy_from_slice(&dtb_bytes);
    }
    if !tbl_bytes.is_empty() {
        out[new_tbl_off..new_tbl_off + tbl_sz].copy_from_slice(&tbl_bytes);
    }
    if !cfg_bytes.is_empty() {
        out[new_cfg_off..new_cfg_off + bootcfg_sz].copy_from_slice(&cfg_bytes);
    }

    let mut cursor = Cursor::new(&out);
    dev.write_offset(part.address, out.len() as u64, section, &mut cursor, |_, _| {})?;

    Ok(format!(
        "Patched '{}' (fstab={}, libfs_mgr={}, init={})",
        part.name, fstab_hits, fs_mgr_hits, init_hits
    ))
}

struct ExtentReader<'a, 'b> {
    dev: &'a mut Device<'b, PortType>,
    section: PartitionKind,
    super_addr: u64,
    lp_part: LpPartition,
}

impl<'a, 'b> ExtentReader<'a, 'b> {
    fn read_at(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        let mut rem = len as u64;
        let mut cur = offset;

        for ext in &self.lp_part.extents {
            let ext_bytes = ext.num_sectors * 512;
            if cur >= ext_bytes {
                cur -= ext_bytes;
                continue;
            }
            let take = rem.min(ext_bytes - cur);
            if ext.target_type == 0 {
                let phys = self.super_addr + ext.target_data * 512 + cur;
                self.dev.read_offset(phys, take, self.section, &mut out, |_, _| {})?;
            } else if ext.target_type == 1 {
                out.resize(out.len() + take as usize, 0);
            } else {
                bail!("Unsupported LP extent target_type {} in '{}'", ext.target_type, self.lp_part.name);
            }
            rem -= take;
            cur = 0;
            if rem == 0 {
                break;
            }
        }
        if out.len() != len {
            bail!(
                "Short read from LP partition '{}' (offset={}, requested={}, got={}, size={})",
                self.lp_part.name,
                offset,
                len,
                out.len(),
                self.lp_part.size
            );
        }
        Ok(out)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let mut rem = data.len() as u64;
        let mut pos = 0usize;
        let mut cur = offset;

        for ext in &self.lp_part.extents {
            let ext_bytes = ext.num_sectors * 512;
            if cur >= ext_bytes {
                cur -= ext_bytes;
                continue;
            }
            let take = rem.min(ext_bytes - cur) as usize;
            if ext.target_type != 0 {
                bail!(
                    "Cannot patch non-linear LP extent (target_type={}) in '{}'",
                    ext.target_type,
                    self.lp_part.name
                );
            }
            let phys = self.super_addr + ext.target_data * 512 + cur;
            let mut cursor = Cursor::new(&data[pos..pos + take]);
            self.dev.write_offset(phys, take as u64, self.section, &mut cursor, |_, _| {})?;
            pos += take;
            rem -= take as u64;
            cur = 0;
            if rem == 0 {
                break;
            }
        }
        Ok(())
    }
}

struct ErofsInode {
    datalayout: u16,
    inode_sz: u64,
    xattr_sz: u64,
    raw_blkaddr: u32,
    size: u64,
    inode_off: u64,
}

fn erofs_read_inode(
    er: &mut ExtentReader<'_, '_>,
    meta_blkaddr: u32,
    blk_sz: u64,
    nid: u64,
) -> Result<ErofsInode> {
    let off = u64::from(meta_blkaddr) * blk_sz + nid * 32;
    let hdr = er.read_at(off, 64)?;
    let fmt = read_u16_le(&hdr, 0)?;
    let layout = fmt & 1;
    let datalayout = (fmt >> 1) & 0x7;
    let xattr_icount = read_u16_le(&hdr, 2)?;
    let xattr_sz = if xattr_icount == 0 {
        0
    } else {
        12 + (u64::from(xattr_icount) - 1) * 4
    };

    if layout == EROFS_INODE_LAYOUT_COMPACT {
        Ok(ErofsInode {
            datalayout,
            inode_sz: 32,
            xattr_sz,
            raw_blkaddr: read_u32_le(&hdr, 16)?,
            size: u64::from(read_u32_le(&hdr, 8)?),
            inode_off: off,
        })
    } else {
        Ok(ErofsInode {
            datalayout,
            inode_sz: 64,
            xattr_sz,
            raw_blkaddr: read_u32_le(&hdr, 40)?,
            size: read_u64_le(&hdr, 16)?,
            inode_off: off,
        })
    }
}

fn erofs_read_plain(er: &mut ExtentReader<'_, '_>, blk_sz: u64, inode: &ErofsInode) -> Result<Vec<u8>> {
    let sz = inode.size as usize;
    if inode.datalayout == EROFS_INODE_FLAT_PLAIN {
        er.read_at(u64::from(inode.raw_blkaddr) * blk_sz, sz)
    } else if inode.datalayout == EROFS_INODE_FLAT_INLINE {
        let tail_sz = (sz as u64 % blk_sz) as usize;
        let blocks_sz = sz - tail_sz;
        let mut out = if blocks_sz > 0 {
            er.read_at(u64::from(inode.raw_blkaddr) * blk_sz, blocks_sz)?
        } else {
            Vec::new()
        };
        if tail_sz > 0 {
            let inline_off = inode.inode_off + inode.inode_sz + inode.xattr_sz;
            let tail = er.read_at(inline_off, tail_sz)?;
            out.extend_from_slice(&tail);
        }
        Ok(out)
    } else {
        bail!("Unsupported EROFS directory datalayout {}", inode.datalayout)
    }
}

fn erofs_find_child(
    er: &mut ExtentReader<'_, '_>,
    meta_blkaddr: u32,
    blk_sz: u64,
    dir_nid: u64,
    target: &str,
) -> Result<Option<u64>> {
    let inode = erofs_read_inode(er, meta_blkaddr, blk_sz, dir_nid)?;
    let data = erofs_read_plain(er, blk_sz, &inode)?;
    let mut off = 0usize;
    while off < data.len() {
        let blk_end = (off + blk_sz as usize).min(data.len());
        let first_nameoff = read_u16_le(&data, off + 8)? as usize;
        let count = first_nameoff / 12;
        for i in 0..count {
            let de = off + i * 12;
            let nid = read_u64_le(&data, de)?;
            let nameoff = read_u16_le(&data, de + 8)? as usize;
            let next_nameoff = if i + 1 < count {
                read_u16_le(&data, off + (i + 1) * 12 + 8)? as usize
            } else {
                blk_end - off
            };
            let raw_name = &data[off + nameoff..(off + next_nameoff).min(blk_end)];
            let name = String::from_utf8_lossy(raw_name).trim_end_matches('\0').to_string();
            if name == target {
                return Ok(Some(nid));
            }
        }
        off = blk_end;
    }
    Ok(None)
}

fn replace_p7_bytes(buf: &mut [u8]) -> bool {
    if let Some(pos) = buf.windows(P7_SEARCH.len()).position(|w| w == P7_SEARCH) {
        buf[pos..pos + P7_REPLACE.len()].copy_from_slice(P7_REPLACE);
        return true;
    }
    false
}

/// Patches ro.vendor.tran.anti.crack.p7.support=1 -> 0 in-place inside active system_<slot>.
pub fn patch_anticrack_active_slot(dev: &mut Device<'_, PortType>) -> Result<String> {
    let slot = detect_active_slot(dev)?;
    let (super_part, section, lp_parts) = read_super_partitions(dev)?;
    let target_name = if slot.is_empty() {
        "system".to_string()
    } else {
        format!("system{slot}")
    };
    let lp_part = lp_parts
        .into_iter()
        .find(|p| p.name == target_name)
        .with_context(|| format!("Logical partition '{target_name}' not found in super"))?;

    let mut er = ExtentReader { dev, section, super_addr: super_part.address, lp_part };
    let sb = er.read_at(EROFS_SUPER_OFFSET, 128)?;
    if read_u32_le(&sb, 0)? != EROFS_SUPER_MAGIC {
        bail!("'{target_name}' is not an EROFS image");
    }

    let blk_bits = sb[12];
    let blk_sz = 1u64 << blk_bits;
    let root_nid = u64::from(read_u16_le(&sb, 14)?);
    let meta_blkaddr = read_u32_le(&sb, 24)?;

    let mut nid = None;
    for path in [&["system", "etc", "init", "hw", "init.rc"][..], &["etc", "init", "hw", "init.rc"][..]] {
        let mut cur = Some(root_nid);
        for seg in path {
            cur = match cur {
                Some(n) => erofs_find_child(&mut er, meta_blkaddr, blk_sz, n, seg)?,
                None => None,
            };
        }
        if cur.is_some() {
            nid = cur;
            break;
        }
    }

    let init_nid = nid.context("init.rc not found inside system EROFS")?;
    let inode = erofs_read_inode(&mut er, meta_blkaddr, blk_sz, init_nid)?;

    if inode.datalayout == EROFS_INODE_FLAT_PLAIN {
        let off = u64::from(inode.raw_blkaddr) * blk_sz;
        let mut data = er.read_at(off, inode.size as usize)?;
        if !replace_p7_bytes(&mut data) {
            bail!("ro.vendor.tran.anti.crack.p7.support=1 not found in init.rc");
        }
        er.write_at(off, &data)?;
        return Ok(format!("Patched AntiCrack P7 in-place in '{target_name}'"));
    }

    if inode.datalayout == EROFS_INODE_FLAT_INLINE {
        let sz = inode.size as usize;
        let tail_sz = (sz as u64 % blk_sz) as usize;
        let blocks_sz = sz - tail_sz;
        let blk_off = u64::from(inode.raw_blkaddr) * blk_sz;
        let inline_off = inode.inode_off + inode.inode_sz + inode.xattr_sz;
        let mut data = erofs_read_plain(&mut er, blk_sz, &inode)?;
        if !replace_p7_bytes(&mut data) {
            bail!("ro.vendor.tran.anti.crack.p7.support=1 not found in init.rc");
        }
        if blocks_sz > 0 {
            er.write_at(blk_off, &data[..blocks_sz])?;
        }
        if tail_sz > 0 {
            er.write_at(inline_off, &data[blocks_sz..])?;
        }
        return Ok(format!("Patched AntiCrack P7 in-place in '{target_name}'"));
    }

    if inode.datalayout == EROFS_INODE_Z_VLE {
        let z_hdr_off = align_up(
            (inode.inode_off + inode.inode_sz + inode.xattr_sz) as usize,
            EROFS_Z_META_OFFSET_ALIGNMENT,
        ) as u64;
        let z_hdr = er.read_at(z_hdr_off, 8)?;
        let advise = read_u16_le(&z_hdr, 0)?;
        if (advise & 1) != 0 {
            bail!("Compacted EROFS z_erofs extents are not supported for in-place patching");
        }
        let cluster_bits = (z_hdr[2] & 0x07) as u32;
        let pcluster_sz = 1usize << (u32::from(blk_bits) + cluster_bits);
        let num_lclusters = ((inode.size as usize) + blk_sz as usize - 1) / blk_sz as usize;
        let lclusters = er.read_at(z_hdr_off + 8, num_lclusters * 8)?;

        for i in 0..num_lclusters {
            let entry = &lclusters[i * 8..i * 8 + 8];
            let ltype = read_u16_le(entry, 0)? & 0x03;
            if ltype != 1 {
                continue;
            }
            let blkaddr = read_u32_le(entry, 4)?;
            let phys = u64::from(blkaddr) * blk_sz;
            let comp = er.read_at(phys, pcluster_sz)?;
            let Ok(mut dec) = lz4_flex::block::decompress(&comp, pcluster_sz * 2) else {
                continue;
            };
            if replace_p7_bytes(&mut dec) {
                let mut recomp = lz4_flex::block::compress(&dec);
                if recomp.len() > comp.len() {
                    bail!("Recompressed init.rc pcluster grew ({} > {})", recomp.len(), comp.len());
                }
                recomp.resize(comp.len(), 0);
                er.write_at(phys, &recomp)?;
                return Ok(format!("Patched AntiCrack P7 in-place in '{target_name}'"));
            }
        }
        bail!("ro.vendor.tran.anti.crack.p7.support=1 not found in compressed init.rc");
    }

    bail!("Unsupported EROFS init.rc datalayout {}", inode.datalayout)
}
