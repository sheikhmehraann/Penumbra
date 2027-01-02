/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
use log::debug;

use crate::da::xml::cmd::{GetHwInfo, XmlCmdLifetime};
use crate::da::xml::{ReadPartitionTable, Xml};
use crate::port::MtkPort;
use crate::storage::{EmmcStorage, StorageKind, UfsStorage};
use crate::utils::xml::{get_node_hex, get_nodes, get_tag, parse_node_path, parse_xml};
use crate::{DownloadProtocol, Partition, Storage};

pub fn detect_storage<P: MtkPort>(xml: &mut Xml, port: &mut P) -> Option<StorageKind> {
    xmlcmd!(xml, port, GetHwInfo).ok();

    let reponse = match xml.get_upload_file_resp(port) {
        Ok(response) => response,
        Err(e) => {
            debug!("Failed to read HW-INFO upload response: {e}");
            return None;
        }
    };

    if let Err(e) = xml.lifetime_ack(port, XmlCmdLifetime::CmdEnd) {
        debug!("Failed to acknowledge HW-INFO CMD:END: {e}");
        return None;
    }

    // Some DA builds include the NUL terminator in the uploaded XML length.
    let reponse = reponse.trim_end_matches('\0');
    let storage_str: String = match get_tag(reponse, "storage") {
        Ok(storage) => storage,
        Err(e) => {
            debug!("Failed to parse storage tag from HW-INFO response: {e}\n{reponse}");
            return None;
        }
    };

    debug!("HW-INFO storage: {storage_str}");
    match storage_str.trim().to_ascii_uppercase().as_str() {
        "EMMC" => {
            debug!("eMMC storage detected.");
            match EmmcStorage::from_xml(reponse) {
                Ok(storage) => return Some(StorageKind::Emmc(storage)),
                Err(e) => debug!("Failed to parse eMMC HW-INFO response: {e}\n{reponse}"),
            }
        }
        "UFS" => {
            debug!("UFS storage detected.");
            match UfsStorage::from_xml(reponse) {
                Ok(storage) => return Some(StorageKind::Ufs(storage)),
                Err(e) => debug!("Failed to parse UFS HW-INFO response: {e}\n{reponse}"),
            }
        }
        other => debug!("Unknown storage type in HW-INFO response: {other}"),
    }

    None
}

pub fn get_part_table<P: MtkPort>(xml: &mut Xml, port: &mut P) -> Option<Vec<Partition>> {
    xmlcmd!(xml, port, ReadPartitionTable).ok()?;
    let table = xml.get_upload_file_resp(port).ok()?;
    xml.lifetime_ack(port, XmlCmdLifetime::CmdEnd).ok()?;

    let storage = xml.get_storage(port)?;
    let root = parse_xml(&table).ok()?;

    let nodes = get_nodes(&root, "pt").ok()?;
    let mut parts = Vec::with_capacity(nodes.len());

    for pt in nodes {
        let name = &parse_node_path(pt, "name").ok()?.content;
        let address = get_node_hex(pt, "start").ok()?;
        let size = get_node_hex(pt, "size").ok()?;

        parts.push(Partition::new(name, size, address, storage.get_part_kind(name)));
    }

    Some(parts)
}
