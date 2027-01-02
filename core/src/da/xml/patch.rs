/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use std::iter::successors;
use std::ops::Range;

use hacc::DaEntry;
use log::{debug, info, warn};

use crate::Result;
use crate::error::PenumbraError;
use crate::exploit::{DaEntryExt, get_v6_payload};
use crate::utils::analysis::{Aarch64Analyzer, Analyzer, Arch, ArchAnalyzer, ArmAnalyzer, Insn};
use crate::utils::hash::hash;
use crate::utils::patching::*;

const EXT_LOADER: &[u8] = include_bytes!("../../../payloads/extloader_v6.bin");
const SLA_BYPASS: &[u8] = include_bytes!("../../../payloads/sla_xml.bin");

const UFS_WAIT_IRQ_BRANCH_PATTERN: &[u8] = &[
    0x0A, 0x60, 0x4A, 0x39,
    0x17, 0x21, 0xC9, 0x1A,
    0x8A, 0x01, 0x08, 0x37,
];

const UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN: &[u8] = &[
    0x88, 0x62, 0x4A, 0x39,
    0x88, 0x00, 0x08, 0x37,
];
const ARM64_NOP: &[u8] = &[0x1F, 0x20, 0x03, 0xD5];

const HEAP_REPAIR_STUB_BODY: &[u8] = &[
    0x01, 0x60, 0x01, 0x91, 0x22, 0x00, 0x40, 0xF9, 0x42, 0x06, 0x00, 0xB4,
    0x5F, 0x00, 0x01, 0xEB, 0x00, 0x06, 0x00, 0x54, 0x43, 0x08, 0x40, 0xF9,
    0x44, 0x00, 0x03, 0x8B, 0x85, 0x08, 0x40, 0xF9, 0x0A, 0x20, 0xA0, 0xD2,
    0xBF, 0x00, 0x0A, 0xEB, 0x43, 0x05, 0x00, 0x54, 0x86, 0x04, 0x40, 0xF9,
    0xDF, 0x00, 0x01, 0xEB, 0xE1, 0x04, 0x00, 0x54, 0x86, 0x00, 0x40, 0xF9,
    0xA6, 0x04, 0x00, 0xB4, 0xC7, 0x00, 0x40, 0xF9, 0x67, 0x04, 0x00, 0xB4,
    0x28, 0x04, 0x40, 0xF9, 0xE9, 0x03, 0x01, 0xAA, 0x1F, 0x01, 0x01, 0xEB,
    0xE0, 0x03, 0x00, 0x54, 0x1F, 0x01, 0x07, 0xEB, 0x82, 0x00, 0x00, 0x54,
    0xE9, 0x03, 0x08, 0xAA, 0x08, 0x05, 0x40, 0xF9, 0xFA, 0xFF, 0xFF, 0x17,
    0x1F, 0x01, 0x02, 0xEB, 0x01, 0x03, 0x00, 0x54, 0xEA, 0x04, 0x40, 0xF9,
    0x5F, 0x01, 0x06, 0xEB, 0xA1, 0x02, 0x00, 0x54, 0xCA, 0x00, 0x40, 0xF9,
    0x5F, 0x01, 0x07, 0xEB, 0x41, 0x02, 0x00, 0x54, 0x27, 0x05, 0x00, 0xF9,
    0xE9, 0x00, 0x00, 0xF9, 0xC2, 0x04, 0x00, 0xF9, 0x46, 0x00, 0x00, 0xF9,
    0x44, 0x04, 0x00, 0xF9, 0x82, 0x00, 0x00, 0xF9, 0x81, 0x04, 0x00, 0xF9,
    0x24, 0x00, 0x00, 0xF9, 0xE5, 0x03, 0x1F, 0xAA, 0x28, 0x04, 0x40, 0xF9,
    0x1F, 0x01, 0x01, 0xEB, 0xA0, 0x00, 0x00, 0x54, 0x0A, 0x09, 0x40, 0xF9,
    0xA5, 0x00, 0x0A, 0x8B, 0x08, 0x05, 0x40, 0xF9, 0xFB, 0xFF, 0xFF, 0x17,
    0x05, 0x08, 0x00, 0xF9, 0xC0, 0x03, 0x5F, 0xD6,
];

fn build_heap_repair_stub(heap_va: u32) -> Vec<u8> {
    let lo = heap_va & 0xFFFF;
    let hi = (heap_va >> 16) & 0xFFFF;
    let movz = 0xD280_0000u32 | (lo << 5);
    let movk = 0xF2A0_0000u32 | (hi << 5);

    let mut stub = Vec::with_capacity(8 + HEAP_REPAIR_STUB_BODY.len());
    stub.extend_from_slice(&movz.to_le_bytes());
    stub.extend_from_slice(&movk.to_le_bytes());
    stub.extend_from_slice(HEAP_REPAIR_STUB_BODY);
    stub
}

pub fn patch_heap_repair(
    da: &mut DaEntry,
    stock_da2: &[u8],
    heap_va: u32,
) -> Result<Option<u32>> {
    let addr = da.da2().addr() as u64;
    let analyzer = match da.arch() {
        Arch::Arm => return Ok(None),
        Arch::Aarch64 => Analyzer::Aarch64(Aarch64Analyzer::new(stock_da2.into(), addr)),
        Arch::Thumb2 => unreachable!(),
    };

    let payload_len = get_v6_payload(EXT_LOADER, true).len();
    let Some((handler_off, _old_name, _old_off)) =
        find_ext_loader_slot(stock_da2, &analyzer, payload_len)
    else {
        return Ok(None);
    };

    let new_name_off = (handler_off + payload_len + 15) & !15;
    let stub_off = (new_name_off + 12 + 15) & !15;
    let stub = build_heap_repair_stub(heap_va);
    let end = stub_off + stub.len();
    if end > stock_da2.len() {
        warn!("Not enough space to place DA heap-repair stub!");
        return Ok(None);
    }

    let last_word_off = (end - 1) & !3;
    if analyzer.fn_from_off(stub_off) != Some(handler_off)
        || analyzer.fn_from_off(last_word_off) != Some(handler_off)
    {
        warn!("DA heap-repair stub would overwrite neighbouring code!");
        return Ok(None);
    }

    patch(da.da2_data_mut(), stub_off, &stub)?;
    let stub_va = (addr + stub_off as u64) as u32;
    debug!("Patched ARM64 DA heap-repair stub at offset 0x{stub_off:X} (VA 0x{stub_va:X})");

    Ok(Some(stub_va))
}

fn find_unique_pattern(data: &[u8], pattern: &[u8]) -> Option<usize> {
    let pos = find_pattern(data, pattern, 0)?;
    if find_pattern(data, pattern, pos + 1).is_some() {
        return None;
    }
    Some(pos)
}

fn patch_ufs_polling_bytes(data: &mut [u8]) -> Result<Option<(usize, usize)>> {
    let Some(wait_pos) = find_unique_pattern(data, UFS_WAIT_IRQ_BRANCH_PATTERN) else {
        if find_pattern(data, UFS_WAIT_IRQ_BRANCH_PATTERN, 0).is_some() {
            warn!("UFS wait-path pattern is ambiguous, skipping polling patch");
        }
        return Ok(None);
    };
    let Some(status_pos) = find_unique_pattern(data, UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN) else {
        if find_pattern(data, UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN, 0).is_some() {
            warn!("UFS status-source pattern is ambiguous, skipping polling patch");
        } else {
            warn!("UFS status-source pattern not found, skipping polling patch");
        }
        return Ok(None);
    };

    let wait_branch_off = wait_pos + 8;
    let status_branch_off = status_pos + 4;
    patch(data, wait_branch_off, ARM64_NOP)?;
    patch(data, status_branch_off, ARM64_NOP)?;
    Ok(Some((wait_branch_off, status_branch_off)))
}

pub fn patch_ufs_polling(da: &mut DaEntry) -> Result<()> {
    if !da.arch().is_arm64() {
        return Ok(());
    }

    if let Some((wait_off, status_off)) = patch_ufs_polling_bytes(da.da2_data_mut())? {
        debug!(
            "Patched UFS wait path to polling mode at offset 0x{wait_off:X} \
             (status source at 0x{status_off:X})"
        );
    }

    Ok(())
}

pub fn patch_da(da: &mut DaEntry) -> Result<()> {
    patch_da2(da)?;
    patch_da1(da)
}

pub fn patch_da1(da: &mut DaEntry) -> Result<()> {
    let Some(hash_pos) = da.hash_offset() else {
        warn!("Could not find DA1 hash position, skipping patching");
        return Ok(());
    };

    let hash = hash(da.get_hash_type(), da.da2_code());

    debug!("New DA1 hash: {hash:X?}");

    patch(da.da1_data_mut(), hash_pos, &hash)
}

pub fn patch_da2(da: &mut DaEntry) -> Result<()> {
    let addr = da.da2().addr() as u64;
    let data = da.da2_data();

    debug!("Patching DA2 with VA: 0x{addr:08X}");

    let analyzer = match da.arch() {
        Arch::Arm => Analyzer::Arm(ArmAnalyzer::new(data.into(), addr)),
        Arch::Aarch64 => Analyzer::Aarch64(Aarch64Analyzer::new(data.into(), addr)),
        Arch::Thumb2 => unreachable!(),
    };

    let data = da.da2_data_mut();

    patch_da_sla(data, &analyzer)?;
    patch_boot_to(data, &analyzer)?;
    patch_security(data, &analyzer)
}

fn find_ext_loader_slot(
    da: &[u8],
    analyzer: &Analyzer,
    payload_len: usize,
) -> Option<(usize, String, usize)> {
    const CANDIDATES: &[&str] = &[
        "CMD:DEBUG:UFS",
        "CMD:WRITE-PRIVATE-CERT",
        "CMD:GET-DOWNLOADED-IMAGE-FEEDBACK",
    ];

    for name in CANDIDATES {
        let Some(handler_va) = analyzer.find_call_arg_from_string(name, 2) else {
            continue;
        };
        let Some(handler_off) = analyzer.va_to_off(handler_va) else {
            continue;
        };

        if analyzer.fn_from_off(handler_off) != Some(handler_off) {
            continue;
        }

        let extra = if analyzer.arch().is_arm64() { 32 } else { 0 };
        let end = handler_off + payload_len + extra;
        if end > da.len() {
            continue;
        }
        let check_off = end & !3;
        if analyzer.fn_from_off(check_off) != Some(handler_off) {
            continue;
        }

        let old_name = format!("{name}\0");
        let Some(pos) = find_pattern(da, old_name.as_bytes(), 0) else {
            continue;
        };
        if find_pattern(da, old_name.as_bytes(), pos + 1).is_some() {
            continue;
        }

        return Some((handler_off, old_name, pos));
    }

    None
}

pub fn patch_boot_to(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    if find_pattern(da, b"CMD:BOOT-TO", 0).is_some() {
        return Ok(());
    }

    let payload = get_v6_payload(EXT_LOADER, analyzer.arch().is_arm64());

    let (target, old_name, old_name_off) = if let Some(rsc) = analyzer.fn_from_str("RSC file") {
        let pos = find_pattern(da, b"CMD:SET-RSC\0", 0);
        (rsc, "CMD:SET-RSC\0".to_string(), pos)
    } else if let Some((slot, old_name, pos)) = find_ext_loader_slot(da, analyzer, payload.len()) {
        debug!("Legacy RSC handler not found; repurposing {old_name:?} handler for Ext-Loader");
        (slot, old_name, Some(pos))
    } else {
        warn!("Could not find RSC function to inject Ext-Loader!");
        return Ok(());
    };

    debug!("Injecting Ext-Loader to DA2 at offset 0x{target:X}");

    patch(da, target, payload)?;

    if analyzer.arch().is_arm64()
        && let Some(old_off) = old_name_off
        && let Analyzer::Aarch64(aarch64) = analyzer
    {
        // Do not rename CMD:DEBUG:UFS in place: its tail (+0xA) is the shared "UFS\0" string.
        let new_name_off = (target + payload.len() + 15) & !15;
        let last_word_off = (new_name_off + 11) & !3;
        if analyzer.fn_from_off(new_name_off) != Some(target)
            || analyzer.fn_from_off(last_word_off) != Some(target)
        {
            warn!("Not enough space to relocate command name for Ext-Loader!");
            return Err(PenumbraError::PatternNotFound.into());
        }

        let old_va = analyzer.off_to_va(old_off).ok_or(PenumbraError::PatternNotFound)?;
        let new_va = analyzer.off_to_va(new_name_off).ok_or(PenumbraError::PatternNotFound)?;

        patch(da, new_name_off, b"CMD:BOOT-TO\0")?;

        let refs = aarch64.find_va_xrefs(old_va);
        if refs.is_empty() {
            warn!("Could not find command-name reference to relocate!");
            return Err(PenumbraError::PatternNotFound.into());
        }

        for (adrp_off, _add_off, rd) in &refs {
            let encoded = aarch64
                .encode_adrp_add(*adrp_off, *rd, new_va)
                .ok_or(PenumbraError::PatternNotFound)?;
            patch(da, *adrp_off, &encoded)?;
        }

        debug!("Relocated {old_name:?} string to offset 0x{new_name_off:X} ({} xrefs)", refs.len());
    } else {
        patch_pattern_bytes(da, old_name.as_bytes(), b"CMD:BOOT-TO\0")?;
    }

    info!("Injected Ext-Loader to DA2 successfully.");

    Ok(())
}

fn patch_security(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    patch_sec_policy(da, analyzer)?;
    patch_sbc(da, analyzer)
}

fn patch_sec_policy(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    let Some(get_policy) = analyzer
        .fn_from_str("==========security policy==========")
        .and_then(|off| analyzer.insns_from(off).calls().nth(1))
        .and_then(|va| analyzer.va_to_off(va))
        .and_then(|off| analyzer.insns_from(off).calls().next())
        .and_then(|va| analyzer.va_to_off(va))
    else {
        warn!("Could not find get_policy function to patch!");
        return Ok(());
    };

    debug!("Patching get_policy function at offset 0x{get_policy:X}");

    patch(da, get_policy, &analyzer.encode_ret(0))?;

    info!("Patched DA2 security policy!");

    Ok(())
}

fn patch_sbc(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    const SBC_LOG: &str = "[SBC] sbc_en = %d\n";

    let Some(get_sbc) = analyzer
        .fn_from_str(SBC_LOG)
        .zip(analyzer.str_xref(SBC_LOG))
        .and_then(|(start, xref)| analyzer.insns(start..xref).calls().nth(1))
        .and_then(|va| analyzer.va_to_off(va))
    else {
        warn!("Could not find SBC function to patch!");
        return Ok(());
    };

    debug!("Patching get_sbc function at offset 0x{get_sbc:X}");

    patch(da, get_sbc, &analyzer.encode_ret(0))?;

    info!("Patched SBC to be disabled!");

    Ok(())
}

fn patch_da_sla(da: &mut [u8], analyzer: &Analyzer) -> Result<()> {
    const DOWNLOAD_MAGIC: u32 = 0x53434D44;
    const CMDS_MAGIC: u32 = 0x53434D45;

    if find_pattern(da, b"DA.SLA\0ENABLED", 0)
        .or_else(|| find_pattern(da, b"\0ENABLED\0", 0))
        .is_none()
    {
        return Ok(());
    }

    let fn_va = |s| analyzer.fn_from_str(s).and_then(|off| analyzer.off_to_va(off));

    let (Some(sla), Some(download), Some(reg_sec_cmds)) =
        (analyzer.fn_from_str("SEC-POLICY"), fn_va("Download host file:%s"), fn_va("CMD:REBOOT"))
    else {
        warn!("Could not patch DA SLA!");
        return Ok(());
    };

    debug!(
        "Patching DA SLA at offset 0x{sla:X}, download_ptr: 0x{download:X}, reg_sec_cmds_ptr: \
         0x{reg_sec_cmds:X}"
    );

    let mut payload = get_v6_payload(SLA_BYPASS, analyzer.arch().is_arm64()).to_vec();

    patch_u32(&mut payload, DOWNLOAD_MAGIC, download as u32)?;
    patch_u32(&mut payload, CMDS_MAGIC, reg_sec_cmds as u32)?;
    patch(da, sla, &payload)?;

    info!("Patched DA SLA to accept dummy auth.");

    Ok(())
}

pub fn find_cmd_list(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    let width = analyzer.ptr_width();
    let guard = analyzer.off_to_va(find_cmd_guard(da, analyzer)?)?.to_le_bytes();

    /* Finally, look up for the cmd list pointer (99% of the time is right before the guard
     * anyway) */
    find_pattern(da, &guard[..width], 0).and_then(|off| analyzer.off_to_va(off))
}

pub fn find_malloc(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    find_err_msg_alloc(da, analyzer)?.call_target()
}

pub fn find_err_msg(da: &[u8], analyzer: &Analyzer) -> Option<u64> {
    let call = find_err_msg_alloc(da, analyzer)?;

    analyzer.insns(call.off + 4..call.off + 16).find_map(|insn| {
        /* After calling malloc, the DA stores in r0/x0 the addr of the err msg global */
        let (_, rn, imm) = insn.store().filter(|&(rt, ..)| rt == 0)?;

        analyzer.reg_at(&insn, rn).map(|base| base.wrapping_add_signed(imm))
    })
}

pub fn find_free(analyzer: &Analyzer) -> Option<u64> {
    analyzer
        .str_xref("Unable to allocate memory for value!")
        .or_else(|| analyzer.str_xref("Unable to allocate memory for value."))
        .and_then(|off| analyzer.prev_bl_from_off(off))
        .and_then(|off| analyzer.bl_target(off))
}

fn find_cmd_guard(da: &[u8], analyzer: &Analyzer) -> Option<usize> {
    let width = analyzer.ptr_width();

    let unknown_xref = find_pattern(da, b"CMD:UNKNOWN\0", 0)
        .and_then(|off| analyzer.off_to_va(off))?
        .to_le_bytes();

    /* Find the unknown_cmd_guard struct, so then we can search for the cmd list, because of this
     * being the first element */
    successors(find_pattern(da, &unknown_xref[..width], 2 * width), |&off| {
        find_pattern(da, &unknown_xref[..width], off + 1)
    })
    .map(|off| off - 2 * width)
    /* The unknown cmd has the 'next' field set to NULL!! */
    .find(|&next| da[next..next + width].iter().all(|&byte| byte == 0))
}

fn find_err_msg_alloc(da: &[u8], analyzer: &Analyzer) -> Option<Insn> {
    const MAX_ERROR_MSG_BUF_LEN: u64 = 0x1000;
    let width = analyzer.ptr_width();

    let handle = analyzer.read_ptr(find_cmd_guard(da, analyzer)? + 4 * width)?;
    let handle = analyzer.va_to_off(handle)?;
    let unsup = analyzer.str_xref("Unsupported command.")?;

    /* Find the malloc bl */
    let alloc_in = |range: Range<usize>| {
        analyzer
            .insns(range)
            /* The DA moves 0x1000 (the size of the msg buffer) into r0/w0 */
            .filter(|insn| insn.mov_imm() == Some((0, MAX_ERROR_MSG_BUF_LEN)))
            .find_map(|mov| {
                analyzer.insns(mov.off + 4..mov.off + 16).find(|insn| insn.call_target().is_some())
            })
    };

    // Check if it's a new DA where call got inlined.
    alloc_in(handle..unsup).or_else(|| {
        // If we're here, it's an old DA! It calls clear_error_msg, and thus we need to search for
        // malloc inside there!
        let clear = analyzer.prev_bl_from_off(unsup).and_then(|bl| analyzer.bl_target_off(bl))?;
        alloc_in(clear..clear + 0x80)
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ARM64_NOP,
        HEAP_REPAIR_STUB_BODY,
        UFS_WAIT_IRQ_BRANCH_PATTERN,
        UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN,
        build_heap_repair_stub,
        patch_ufs_polling_bytes,
    };

    #[test]
    fn heap_repair_stub_encodes_heap_address() {
        let stub = build_heap_repair_stub(0x40090138);
        assert_eq!(stub.len(), 8 + HEAP_REPAIR_STUB_BODY.len());
        assert_eq!(&stub[..8], &[0x00, 0x27, 0x80, 0xD2, 0x20, 0x01, 0xA8, 0xF2]);
        assert_eq!(&stub[stub.len() - 4..], &[0xC0, 0x03, 0x5F, 0xD6]);
    }

    #[test]
    fn ufs_polling_patch_nops_irq_branches() {
        let mut data = vec![0u8; 0x80];
        data[0x10..0x10 + UFS_WAIT_IRQ_BRANCH_PATTERN.len()]
            .copy_from_slice(UFS_WAIT_IRQ_BRANCH_PATTERN);
        data[0x40..0x40 + UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN.len()]
            .copy_from_slice(UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN);

        let offs = patch_ufs_polling_bytes(&mut data).unwrap();
        assert_eq!(offs, Some((0x18, 0x44)));
        assert_eq!(&data[0x18..0x1C], ARM64_NOP);
        assert_eq!(&data[0x44..0x48], ARM64_NOP);
        assert_eq!(&data[0x10..0x18], &UFS_WAIT_IRQ_BRANCH_PATTERN[..8]);
        assert_eq!(&data[0x40..0x44], &UFS_WAIT_STATUS_IRQ_BRANCH_PATTERN[..4]);
    }

    #[test]
    fn ufs_polling_patch_requires_both_patterns() {
        let mut data = vec![0u8; 0x40];
        data[0x10..0x10 + UFS_WAIT_IRQ_BRANCH_PATTERN.len()]
            .copy_from_slice(UFS_WAIT_IRQ_BRANCH_PATTERN);

        assert_eq!(patch_ufs_polling_bytes(&mut data).unwrap(), None);
        assert_eq!(&data[0x18..0x1C], &UFS_WAIT_IRQ_BRANCH_PATTERN[8..12]);
    }
}
