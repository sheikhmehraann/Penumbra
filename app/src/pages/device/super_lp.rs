/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use penumbra::port::PortType;
use penumbra::{Device, Partition, PartitionKind, Storage};

use super::actions::ProgressReporter;

const LP_PARTITION_RESERVED_BYTES: u64 = 0x1000;
const LP_GEOMETRY_SIZE: usize = 0x1000;
const LP_METADATA_GEOMETRY_MAGIC: u32 = 0x616C4467;
const LP_METADATA_HEADER_MAGIC: u32 = 0x414C5030;
const LP_SECTOR_SIZE: u64 = 512;
const LP_TARGET_TYPE_LINEAR: u32 = 0;
const LP_TARGET_TYPE_ZERO: u32 = 1;

const SPARSE_HEADER_MAGIC: u32 = 0xED26FF3A;
const SPARSE_CHUNK_RAW: u16 = 0xCAC1;
const SPARSE_CHUNK_FILL: u16 = 0xCAC2;
const SPARSE_CHUNK_DONT_CARE: u16 = 0xCAC3;
const SPARSE_CHUNK_CRC32: u16 = 0xCAC4;

#[derive(Debug, Clone)]
pub struct LpGeometry {
    pub metadata_max_size: u32,
    pub metadata_slot_count: u32,
}

#[derive(Debug, Clone)]
pub struct LpExtent {
    pub num_sectors: u64,
    pub target_type: u32,
    pub target_data: u64,
}

#[derive(Debug, Clone)]
pub struct LpPartition {
    pub name: String,
    pub size: u64,
    pub extents: Vec<LpExtent>,
}

#[derive(Debug, Clone)]
pub struct SparseHeader {
    pub file_hdr_sz: u16,
    pub chunk_hdr_sz: u16,
    pub blk_sz: u32,
    pub total_blks: u32,
    pub total_chunks: u32,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let bytes: [u8; 2] = buf
        .get(off..off + 2)
        .and_then(|s| s.try_into().ok())
        .context("Unexpected EOF reading u16")?;
    Ok(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .context("Unexpected EOF reading u32")?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .context("Unexpected EOF reading u64")?;
    Ok(u64::from_le_bytes(bytes))
}

pub fn parse_geometry(buf: &[u8]) -> Result<LpGeometry> {
    if buf.len() < 52 {
        bail!("LP geometry buffer too small");
    }

    let magic = read_u32_le(buf, 0)?;
    if magic != LP_METADATA_GEOMETRY_MAGIC {
        bail!("Invalid LP geometry magic: 0x{magic:08X}");
    }

    let struct_size = read_u32_le(buf, 4)?;
    if struct_size < 52 {
        bail!("Invalid LP geometry struct size: {struct_size}");
    }

    let metadata_max_size = read_u32_le(buf, 40)?;
    let metadata_slot_count = read_u32_le(buf, 44)?;
    if metadata_max_size == 0 {
        bail!("Invalid LP metadata_max_size: 0");
    }

    Ok(LpGeometry { metadata_max_size, metadata_slot_count })
}

pub fn parse_metadata(buf: &[u8]) -> Result<Vec<LpPartition>> {
    if buf.len() < 128 {
        bail!("LP metadata buffer too small");
    }

    let magic = read_u32_le(buf, 0)?;
    if magic != LP_METADATA_HEADER_MAGIC {
        bail!("Invalid LP metadata header magic: 0x{magic:08X}");
    }

    let major_version = read_u16_le(buf, 4)?;
    if major_version != 10 {
        bail!("Unsupported LP metadata major version: {major_version}");
    }

    let header_size = read_u32_le(buf, 8)? as usize;
    let tables_size = read_u32_le(buf, 44)? as usize;
    if header_size < 128 || header_size.saturating_add(tables_size) > buf.len() {
        bail!("Invalid LP metadata header/tables bounds");
    }

    let tables = &buf[header_size..header_size + tables_size];

    let part_off = read_u32_le(buf, 80)? as usize;
    let part_count = read_u32_le(buf, 84)? as usize;
    let part_entry_sz = read_u32_le(buf, 88)? as usize;

    let ext_off = read_u32_le(buf, 92)? as usize;
    let ext_count = read_u32_le(buf, 96)? as usize;
    let ext_entry_sz = read_u32_le(buf, 100)? as usize;

    if part_entry_sz < 52 || ext_entry_sz < 24 {
        bail!("Invalid LP table entry size");
    }

    let mut extents = Vec::with_capacity(ext_count);
    for i in 0..ext_count {
        let base = ext_off + i * ext_entry_sz;
        let entry = tables.get(base..base + ext_entry_sz).context("LP extent out of bounds")?;
        let num_sectors = read_u64_le(entry, 0)?;
        let target_type = read_u32_le(entry, 8)?;
        let target_data = read_u64_le(entry, 12)?;
        extents.push(LpExtent { num_sectors, target_type, target_data });
    }

    let mut partitions = Vec::with_capacity(part_count);
    for i in 0..part_count {
        let base = part_off + i * part_entry_sz;
        let entry = tables.get(base..base + part_entry_sz).context("LP partition out of bounds")?;
        let raw_name = &entry[..36];
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(36);
        let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
        let first_ext = read_u32_le(entry, 40)? as usize;
        let num_ext = read_u32_le(entry, 44)? as usize;

        let part_extents = extents
            .get(first_ext..first_ext.saturating_add(num_ext))
            .context("LP partition extent range out of bounds")?
            .to_vec();

        let size: u64 = part_extents.iter().map(|e| e.num_sectors * LP_SECTOR_SIZE).sum();
        if !name.is_empty() && size > 0 {
            partitions.push(LpPartition { name, size, extents: part_extents });
        }
    }

    Ok(partitions)
}

pub fn read_super_partitions(
    dev: &mut Device<'_, PortType>,
) -> Result<(Partition, PartitionKind, Vec<LpPartition>)> {
    let super_part = dev
        .partitions_iter()
        .find(|p| p.name == "super" && p.size > 0)
        .context("Physical 'super' partition not found on this device.")?;

    let section = dev
        .get_storage()
        .context("Storage info unavailable")?
        .get_user_part();

    let mut geom_buf = Vec::with_capacity(LP_GEOMETRY_SIZE);
    dev.read_offset(
        super_part.address + LP_PARTITION_RESERVED_BYTES,
        LP_GEOMETRY_SIZE as u64,
        section,
        &mut geom_buf,
        |_, _| {},
    )?;

    let geometry = parse_geometry(&geom_buf)?;
    let meta_base = super_part.address + LP_PARTITION_RESERVED_BYTES + (LP_GEOMETRY_SIZE as u64 * 2);

    let slot_count = geometry.metadata_slot_count.max(1);
    let preferred = match crate::pages::device::patchers::detect_active_slot(dev).as_deref() {
        Ok("_b") if slot_count > 1 => 1,
        _ => 0,
    };

    let mut last_err = None;
    for offset in 0..slot_count {
        let slot = (preferred + offset) % slot_count;
        let slot_off = meta_base + u64::from(slot) * u64::from(geometry.metadata_max_size);
        let mut meta_buf = Vec::with_capacity(geometry.metadata_max_size as usize);
        dev.read_offset(
            slot_off,
            u64::from(geometry.metadata_max_size),
            section,
            &mut meta_buf,
            |_, _| {},
        )?;

        match parse_metadata(&meta_buf) {
            Ok(parts) if !parts.is_empty() => return Ok((super_part, section, parts)),
            Ok(_) => {}
            Err(err) => last_err = Some(err),
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("No logical partitions found in super.")))
}

pub fn read_sparse_header(path: &Path) -> Result<Option<SparseHeader>> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 28];
    if file.read(&mut buf)? < 28 {
        return Ok(None);
    }

    if read_u32_le(&buf, 0)? != SPARSE_HEADER_MAGIC {
        return Ok(None);
    }

    let major = read_u16_le(&buf, 4)?;
    if major != 1 {
        bail!("Unsupported sparse image version: {major}");
    }

    Ok(Some(SparseHeader {
        file_hdr_sz: read_u16_le(&buf, 8)?,
        chunk_hdr_sz: read_u16_le(&buf, 10)?,
        blk_sz: read_u32_le(&buf, 12)?,
        total_blks: read_u32_le(&buf, 16)?,
        total_chunks: read_u32_le(&buf, 20)?,
    }))
}

pub fn logical_image_size(path: &Path) -> Result<u64> {
    if let Some(hdr) = read_sparse_header(path)? {
        return Ok(u64::from(hdr.total_blks) * u64::from(hdr.blk_sz));
    }

    Ok(std::fs::metadata(path)?.len())
}

pub fn dump_logical_partition(
    dev: &mut Device<'_, PortType>,
    section: PartitionKind,
    super_addr: u64,
    lp_part: &LpPartition,
    output_path: &Path,
    bytes_done: u64,
    reporter: &ProgressReporter,
) -> Result<()> {
    let file = File::create(output_path)?;
    let mut writer = BufWriter::new(file);
    let mut written_part: u64 = 0;

    for extent in &lp_part.extents {
        let ext_bytes = extent.num_sectors * LP_SECTOR_SIZE;
        match extent.target_type {
            LP_TARGET_TYPE_LINEAR => {
                let addr = super_addr + extent.target_data * LP_SECTOR_SIZE;
                let name = lp_part.name.clone();
                let reporter = reporter.clone();
                dev.read_offset(addr, ext_bytes, section, &mut writer, move |written, _| {
                    reporter.update(
                        bytes_done + written_part + written,
                        Some(format!("Dumping '{name}'...")),
                    );
                })?;
            }
            LP_TARGET_TYPE_ZERO => {
                let zeros = [0u8; 64 * 1024];
                let mut rem = ext_bytes;
                while rem > 0 {
                    let chunk = rem.min(zeros.len() as u64) as usize;
                    writer.write_all(&zeros[..chunk])?;
                    rem -= chunk as u64;
                }
                reporter.update(
                    bytes_done + written_part + ext_bytes,
                    Some(format!("Dumping '{}'...", lp_part.name)),
                );
            }
            other => bail!("Unsupported LP extent target type: {other}"),
        }
        written_part += ext_bytes;
    }

    writer.flush()?;
    Ok(())
}

struct ExtentCursor<'a> {
    extents: &'a [LpExtent],
    idx: usize,
    offset_in_ext: u64,
}

impl<'a> ExtentCursor<'a> {
    fn new(extents: &'a [LpExtent]) -> Self {
        Self { extents, idx: 0, offset_in_ext: 0 }
    }

    fn skip(&mut self, mut bytes: u64) -> Result<()> {
        while bytes > 0 {
            let ext = self.extents.get(self.idx).context("Image exceeds logical partition size")?;
            let ext_len = ext.num_sectors * LP_SECTOR_SIZE;
            let avail = ext_len - self.offset_in_ext;
            let step = bytes.min(avail);
            self.offset_in_ext += step;
            bytes -= step;
            if self.offset_in_ext == ext_len {
                self.idx += 1;
                self.offset_in_ext = 0;
            }
        }
        Ok(())
    }

    fn write_stream<R: Read + Send>(
        &mut self,
        dev: &mut Device<'_, PortType>,
        section: PartitionKind,
        super_addr: u64,
        name: &str,
        mut len: u64,
        reader: &mut R,
        bytes_done: &mut u64,
        reporter: &ProgressReporter,
    ) -> Result<()> {
        while len > 0 {
            let ext = self.extents.get(self.idx).context("Image exceeds logical partition size")?;
            let ext_len = ext.num_sectors * LP_SECTOR_SIZE;
            let avail = ext_len - self.offset_in_ext;
            let chunk = len.min(avail);

            if ext.target_type != LP_TARGET_TYPE_LINEAR {
                bail!("Cannot flash into non-linear LP extent type {}", ext.target_type);
            }

            let addr = super_addr + ext.target_data * LP_SECTOR_SIZE + self.offset_in_ext;
            let mut limited = reader.take(chunk);
            let base = *bytes_done;
            let part_name = name.to_string();
            let rep = reporter.clone();

            dev.write_offset(addr, chunk, section, &mut limited, move |written, _| {
                rep.update(base + written, Some(format!("Flashing '{part_name}'...")));
            })?;

            *bytes_done += chunk;
            self.offset_in_ext += chunk;
            len -= chunk;
            if self.offset_in_ext == ext_len {
                self.idx += 1;
                self.offset_in_ext = 0;
            }
        }
        Ok(())
    }
}

pub fn flash_logical_partition(
    dev: &mut Device<'_, PortType>,
    section: PartitionKind,
    super_addr: u64,
    lp_part: &LpPartition,
    image_path: &Path,
    image_size: u64,
    bytes_done: &mut u64,
    reporter: &ProgressReporter,
) -> Result<()> {
    if image_size > lp_part.size {
        bail!(
            "Image size ({image_size} bytes) exceeds logical partition '{}' ({} bytes).",
            lp_part.name,
            lp_part.size
        );
    }

    let mut cursor = ExtentCursor::new(&lp_part.extents);

    if let Some(hdr) = read_sparse_header(image_path)? {
        let mut reader = BufReader::new(File::open(image_path)?);
        reader.seek(SeekFrom::Start(u64::from(hdr.file_hdr_sz)))?;
        let mut chunk_hdr = vec![0u8; hdr.chunk_hdr_sz as usize];

        for _ in 0..hdr.total_chunks {
            reader.read_exact(&mut chunk_hdr)?;
            let chunk_type = read_u16_le(&chunk_hdr, 0)?;
            let chunk_sz = read_u32_le(&chunk_hdr, 4)?;
            let total_sz = read_u32_le(&chunk_hdr, 8)?;
            let out_bytes = u64::from(chunk_sz) * u64::from(hdr.blk_sz);
            let data_bytes = total_sz.saturating_sub(u32::from(hdr.chunk_hdr_sz));

            match chunk_type {
                SPARSE_CHUNK_RAW => {
                    if u64::from(data_bytes) != out_bytes {
                        bail!("Sparse RAW chunk size mismatch");
                    }
                    cursor.write_stream(
                        dev,
                        section,
                        super_addr,
                        &lp_part.name,
                        out_bytes,
                        &mut reader,
                        bytes_done,
                        reporter,
                    )?;
                }
                SPARSE_CHUNK_FILL => {
                    let mut fill_word = [0u8; 4];
                    reader.read_exact(&mut fill_word)?;
                    if data_bytes > 4 {
                        reader.seek(SeekFrom::Current(i64::from(data_bytes - 4)))?;
                    }
                    let mut buf_fill = FillReader { word: fill_word, pos: 0 };
                    cursor.write_stream(
                        dev,
                        section,
                        super_addr,
                        &lp_part.name,
                        out_bytes,
                        &mut buf_fill,
                        bytes_done,
                        reporter,
                    )?;
                }
                SPARSE_CHUNK_DONT_CARE => {
                    if data_bytes > 0 {
                        reader.seek(SeekFrom::Current(i64::from(data_bytes)))?;
                    }
                    cursor.skip(out_bytes)?;
                    *bytes_done += out_bytes;
                    reporter.update(*bytes_done, Some(format!("Flashing '{}'...", lp_part.name)));
                }
                SPARSE_CHUNK_CRC32 => {
                    if data_bytes > 0 {
                        reader.seek(SeekFrom::Current(i64::from(data_bytes)))?;
                    }
                }
                other => bail!("Unknown sparse chunk type: 0x{other:04X}"),
            }
        }
        return Ok(());
    }

    let mut reader = BufReader::new(File::open(image_path)?);
    cursor.write_stream(
        dev,
        section,
        super_addr,
        &lp_part.name,
        image_size,
        &mut reader,
        bytes_done,
        reporter,
    )
}

struct FillReader {
    word: [u8; 4],
    pos: usize,
}

impl Read for FillReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        for byte in buf.iter_mut() {
            *byte = self.word[self.pos];
            self.pos = (self.pos + 1) & 3;
        }
        Ok(buf.len())
    }
}
