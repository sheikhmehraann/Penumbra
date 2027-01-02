/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};

use penumbra::activity::DeviceActivity;
use penumbra::da::ScatterFile;
use penumbra::hacc::LockState;
use penumbra::port::{ConnectionType, PortBackend, PortType};
use penumbra::{
    BootMode, Device, MtkPort, Partition, PlProtocol, RPMB_FRAME_DATA_SZ, RpmbRegion, Storage,
    StorageKind, StorageType,
};

use super::worker::{ConnectParams, DeviceCommand, DeviceEvent, DeviceStatus};
use crate::components::ActivityExt;
use crate::helpers::ScatterFiles;

pub struct DeviceIo<'a> {
    event_tx: &'a Sender<DeviceEvent>,
    cmd_rx: &'a Receiver<DeviceCommand>,
    partitions: &'a [Partition],
    activity: &'a DeviceActivity,
    params: &'a ConnectParams,
}

impl<'a> DeviceIo<'a> {
    pub const fn new(
        event_tx: &'a Sender<DeviceEvent>,
        cmd_rx: &'a Receiver<DeviceCommand>,
        partitions: &'a [Partition],
        activity: &'a DeviceActivity,
        params: &'a ConnectParams,
    ) -> Self {
        Self { event_tx, cmd_rx, partitions, activity, params }
    }

    pub fn activity_handle(&self) -> DeviceActivity {
        self.activity.clone()
    }

    pub fn status(&self, message: impl Into<String>) {
        let _ = self.event_tx.send(DeviceEvent::HeaderStatus(message.into()));
    }

    pub fn progress_start(&self, total_bytes: u64, message: impl Into<String>) {
        let _ =
            self.event_tx.send(DeviceEvent::ProgressStart { total_bytes, message: message.into() });
    }

    pub fn progress(&self, written: u64, message: Option<String>) {
        let _ = self.event_tx.send(DeviceEvent::ProgressUpdate { written, total: None, message });
    }

    pub fn progress_finish(&self, message: impl Into<String>) {
        let _ = self.event_tx.send(DeviceEvent::ProgressFinish { message: message.into() });
    }

    pub fn progress_reporter(&self) -> ProgressReporter {
        ProgressReporter { event_tx: self.event_tx.clone() }
    }

    /// Asks the UI to let the user pick partitions for the action.
    pub fn ask_partitions(&self) -> Option<Vec<Partition>> {
        let _ = self.event_tx.send(DeviceEvent::NeedPartitions);
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::PartitionsChosen(names)) if !names.is_empty() => {
                    let resolved: Vec<Partition> = self
                        .partitions
                        .iter()
                        .filter(|p| names.iter().any(|n| n == &p.name))
                        .cloned()
                        .collect();
                    if resolved.is_empty() {
                        continue;
                    }
                    return Some(resolved);
                }
                Ok(DeviceCommand::Cancel) | Err(_) => return None,
                _ => {}
            }
        }
    }

    pub fn ask_dual_slot_partitions(&self) -> anyhow::Result<Option<Vec<(String, Partition, Partition)>>> {
        let pairs = dual_slot_pairs(self.partitions);
        if pairs.is_empty() {
            anyhow::bail!("No dual-slot partitions found on this device.");
        }

        let _ = self.event_tx.send(DeviceEvent::NeedDualSlotPartitions);
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::PartitionsChosen(names)) if !names.is_empty() => {
                    let resolved: Vec<(String, Partition, Partition)> = pairs
                        .iter()
                        .filter(|(base, _, _)| names.iter().any(|n| n == base))
                        .cloned()
                        .collect();
                    if resolved.is_empty() {
                        continue;
                    }
                    return Ok(Some(resolved));
                }
                Ok(DeviceCommand::Cancel) | Err(_) => return Ok(None),
                _ => {}
            }
        }
    }

    pub fn ask_custom_partitions(&self, items: Vec<(String, u64)>) -> Option<Vec<String>> {
        let _ = self.event_tx.send(DeviceEvent::NeedCustomPartitions(items));
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::PartitionsChosen(names)) if !names.is_empty() => {
                    return Some(names);
                }
                Ok(DeviceCommand::Cancel) | Err(_) => return None,
                _ => {}
            }
        }
    }

    pub fn ask_flash_options(&self, options: Vec<(String, String, bool)>) -> Option<Vec<String>> {
        let _ = self.event_tx.send(DeviceEvent::NeedFlashOptions(options));
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::PartitionsChosen(names)) => {
                    return Some(names);
                }
                Ok(DeviceCommand::Cancel) | Err(_) => return None,
                _ => {}
            }
        }
    }

    pub fn get_image_size(path: &Path, partition: &Partition) -> anyhow::Result<u64> {
        let size = std::fs::metadata(path)?.len();

        if size > partition.size { Ok(partition.size) } else { Ok(size) }
    }

    /// Asks the UI to open the file explorer to let the user pick a file or directory.
    pub fn ask_file(
        &self,
        title: impl Into<String>,
        directories_only: bool,
        extensions: Option<Vec<&'static str>>,
    ) -> Option<PathBuf> {
        let _ = self.event_tx.send(DeviceEvent::NeedFile {
            title: title.into(),
            directories_only,
            extensions,
        });
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::FileChosen(path)) => return Some(path),
                Ok(DeviceCommand::Cancel) | Err(_) => return None,
                _ => {}
            }
        }
    }

    pub fn ask_imei_pair(&self) -> Option<(String, String)> {
        let _ = self.event_tx.send(DeviceEvent::NeedImeiInput);
        loop {
            match self.cmd_rx.recv() {
                Ok(DeviceCommand::ImeiChosen { imei1, imei2 }) => return Some((imei1, imei2)),
                Ok(DeviceCommand::Cancel) | Err(_) => return None,
                _ => {}
            }
        }
    }
}

#[derive(Clone)]
pub struct ProgressReporter {
    event_tx: Sender<DeviceEvent>,
}

impl ProgressReporter {
    pub fn update(&self, written: u64, message: Option<String>) {
        let _ = self.event_tx.send(DeviceEvent::ProgressUpdate { written, total: None, message });
    }
}

pub trait DeviceAction: Send + Sync {
    fn label(&self) -> &'static str;
    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool>;
    fn changes_layout(&self) -> bool {
        false
    }
    fn disconnects(&self) -> bool {
        false
    }
}

pub fn dual_slot_pairs(partitions: &[Partition]) -> Vec<(String, Partition, Partition)> {
    partitions
        .iter()
        .filter(|p| p.size > 0)
        .filter_map(|part_a| {
            let base = part_a.name.strip_suffix("_a")?;
            let b_name = format!("{base}_b");
            let part_b = partitions.iter().find(|p| p.name == b_name && p.size > 0)?;
            Some((base.to_string(), part_a.clone(), part_b.clone()))
        })
        .collect()
}

pub fn actions() -> Vec<Box<dyn DeviceAction>> {
    vec![
        Box::new(ReadPartition),
        Box::new(WritePartition),
        Box::new(FlashPartitionBothSlots),
        Box::new(ErasePartition),
        Box::new(EraseFrp),
        Box::new(FormatData),
        Box::new(DumpAllPartitions),
        Box::new(DumpNvPartitions),
        Box::new(DumpSuperPartition),
        Box::new(FlashSuperPartition),
        Box::new(WriteAllPartitions),
        Box::new(FlashScatter),
        Box::new(FlashTranssionFirmware),
        Box::new(ReadRpmb),
        Box::new(WriteRpmb),
        Box::new(EraseRpmb),
        Box::new(LockBootloader),
        Box::new(UnlockBootloader),
        Box::new(VendorBootPatch),
        Box::new(AntiCrackPatch),
        Box::new(VbmetaEnableDisable),
        Box::new(WriteImei),
        Box::new(RebootMetaMode),
        Box::new(RebootSystem),
    ]
}

pub struct UnlockBootloader;

impl DeviceAction for UnlockBootloader {
    fn label(&self) -> &'static str {
        "Unlock Bootloader"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Unlocking bootloader...");
        dev.set_seccfg_lock_state(LockState::Unlock)?;
        io.status("Bootloader unlocked.");
        Ok(true)
    }
}

pub struct LockBootloader;

impl DeviceAction for LockBootloader {
    fn label(&self) -> &'static str {
        "Lock Bootloader"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Locking bootloader...");
        dev.set_seccfg_lock_state(LockState::Lock)?;
        io.status("Bootloader locked.");
        Ok(true)
    }
}

pub struct RebootSystem;

impl DeviceAction for RebootSystem {
    fn label(&self) -> &'static str {
        "Reboot System"
    }

    fn disconnects(&self) -> bool {
        true
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Rebooting system...");
        dev.reboot(BootMode::Normal)?;
        io.status("Reboot command sent.");
        Ok(true)
    }
}

pub struct ReadPartition;

impl DeviceAction for ReadPartition {
    fn label(&self) -> &'static str {
        "Dump Partition"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(partitions) = io.ask_partitions() else { return Ok(false) };
        let partitions: Vec<Partition> = partitions.into_iter().filter(|p| p.size > 0).collect();
        let Some(output_dir) = io.ask_file("Output dump directory", true, None) else {
            return Ok(false);
        };

        let total_bytes: u64 = partitions.iter().map(|p| p.size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Dumping partitions...");
        let reporter = io.progress_reporter();

        for partition in &partitions {
            let output_path = output_dir.join(format!("{}.bin", partition.name));
            let file = File::create(&output_path)?;
            let mut writer = BufWriter::new(file);
            let name = partition.name.clone();
            let reporter = reporter.clone();

            dev.read_partition(&partition.name, &mut writer, move |written, _total| {
                reporter.update(bytes_done + written, Some(format!("Dumping '{name}'...")));
            })?;

            bytes_done += partition.size;
        }

        io.progress_finish("Partition dump complete.");
        Ok(true)
    }
}

pub struct WritePartition;

impl DeviceAction for WritePartition {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Flash Partition"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(partitions) = io.ask_partitions() else { return Ok(false) };
        let partitions: Vec<Partition> = partitions.into_iter().filter(|p| p.size > 0).collect();

        // user first selects partitions, then for each one of them we ask for the specific file to
        // write.
        let mut to_write: Vec<(Partition, PathBuf, u64)> = Vec::with_capacity(partitions.len());
        for partition in partitions {
            let title = format!("Select file for partition '{}'", partition.name);
            let Some(path) = io.ask_file(title, false, None) else { return Ok(false) };

            let size = DeviceIo::get_image_size(&path, &partition)?;
            to_write.push((partition, path, size));
        }

        let total_bytes: u64 = to_write.iter().map(|(.., size)| size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Flashing partitions...");
        let reporter = io.progress_reporter();

        for (partition, path, size) in &to_write {
            let file = File::open(path)?;
            let mut reader = BufReader::new(file);
            let name = partition.name.clone();
            let reporter = reporter.clone();

            dev.write_partition(&partition.name, *size, &mut reader, move |written, _total| {
                reporter.update(bytes_done + written, Some(format!("Flashing '{name}'...")));
            })?;

            bytes_done += size;
        }

        io.progress_finish("Partition flash complete.");
        Ok(true)
    }
}

pub struct FlashPartitionBothSlots;

impl DeviceAction for FlashPartitionBothSlots {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Flash Partition (Both Slots)"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(selected) = io.ask_dual_slot_partitions()? else { return Ok(false) };

        let mut to_flash: Vec<(Partition, u64, Partition, u64, PathBuf)> =
            Vec::with_capacity(selected.len());
        for (base, part_a, part_b) in selected {
            let title = format!("Select image for '{base}' (both slots)");
            let Some(path) = io.ask_file(title, false, None) else { return Ok(false) };

            let size_a = DeviceIo::get_image_size(&path, &part_a)?;
            let size_b = DeviceIo::get_image_size(&path, &part_b)?;
            to_flash.push((part_a, size_a, part_b, size_b, path));
        }

        let total_bytes: u64 = to_flash.iter().map(|(_, sa, _, sb, _)| sa + sb).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Flashing dual-slot partitions...");
        let reporter = io.progress_reporter();

        for (part_a, size_a, part_b, size_b, path) in &to_flash {
            for (partition, size) in [(part_a, *size_a), (part_b, *size_b)] {
                let file = File::open(path)?;
                let mut reader = BufReader::new(file);
                let name = partition.name.clone();
                let reporter = reporter.clone();

                dev.write_partition(&partition.name, size, &mut reader, move |written, _total| {
                    reporter.update(bytes_done + written, Some(format!("Flashing '{name}'...")));
                })?;

                bytes_done += size;
            }
        }

        io.progress_finish("Dual-slot flash complete.");
        Ok(true)
    }
}

pub struct ErasePartition;

impl DeviceAction for ErasePartition {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Erase Partition"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(partitions) = io.ask_partitions() else { return Ok(false) };

        let total_bytes: u64 = partitions.iter().map(|p| p.size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Erasing partitions...");
        let reporter = io.progress_reporter();

        for partition in &partitions {
            let name = partition.name.clone();
            let reporter = reporter.clone();

            dev.erase_partition(&partition.name, move |written, _total| {
                reporter.update(bytes_done + written, Some(format!("Erasing '{name}'...")));
            })?;

            bytes_done += partition.size;
        }

        io.progress_finish("Partition erase complete.");
        Ok(true)
    }
}

pub struct EraseFrp;

fn erase_frp_partition(dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
    let Some(frp) = dev.partitions_iter().find(|p| p.name == "frp" && p.size > 0) else {
        return Ok(false);
    };

    io.progress_start(frp.size, "Erasing FRP...");
    let reporter = io.progress_reporter();
    dev.erase_partition("frp", move |written, _| {
        reporter.update(written, Some("Erasing 'frp'...".to_string()));
    })?;

    io.progress_finish("FRP erased.");
    Ok(true)
}

impl DeviceAction for EraseFrp {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Erase FRP"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        if !erase_frp_partition(dev, io)? {
            anyhow::bail!("Partition 'frp' not found on this device.");
        }
        Ok(true)
    }
}

pub struct FormatData;

impl DeviceAction for FormatData {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Format Data"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        format_data_partitions(dev, io)
    }
}

fn format_data_partitions(dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
    let targets: Vec<Partition> = dev
        .partitions_iter()
        .filter(|p| p.size > 0 && (p.name == "userdata" || p.name == "metadata"))
        .collect();

    if targets.is_empty() {
        anyhow::bail!("Neither 'userdata' nor 'metadata' partition was found on this device.");
    }

    let total_bytes: u64 = targets.iter().map(|p| p.size).sum();
    let mut bytes_done: u64 = 0;

    io.progress_start(total_bytes, "Formatting data...");
    let reporter = io.progress_reporter();

    for partition in &targets {
        let name = partition.name.clone();
        let reporter = reporter.clone();
        dev.erase_partition(&partition.name, move |written, _| {
            reporter.update(bytes_done + written, Some(format!("Formatting '{name}'...")));
        })?;
        bytes_done += partition.size;
    }

    io.progress_finish("Data formatted.");
    Ok(true)
}

pub struct DumpAllPartitions;

impl DeviceAction for DumpAllPartitions {
    fn label(&self) -> &'static str {
        "Dump all partitions"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let partitions: Vec<Partition> =
            dev.partitions_iter().filter(|p| p.name != "userdata" && p.size > 0).collect();

        let Some(output_dir) = io.ask_file("Output dump directory", true, None) else {
            return Ok(false);
        };

        // We skip userdata since it's too big and not something people usually want to dump.
        // If someone really wants to do it, there's always the "Read Partition" action.
        let total_bytes: u64 = partitions.iter().map(|p| p.size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Dumping all partitions...");
        let reporter = io.progress_reporter();

        for partition in &partitions {
            let output_path = output_dir.join(format!("{}.bin", partition.name));
            let file = File::create(&output_path)?;
            let mut writer = BufWriter::new(file);
            let name = partition.name.clone();
            let reporter = reporter.clone();

            dev.read_partition(&partition.name, &mut writer, move |written, _total| {
                reporter.update(bytes_done + written, Some(format!("Dumping '{name}'...")));
            })?;

            bytes_done += partition.size;
        }

        io.progress_finish("All partitions dumped.");
        Ok(true)
    }
}

pub struct DumpNvPartitions;

impl DumpNvPartitions {
    const NV_PARTITIONS: &[&str] = &[
        "nvcfg",
        "nvdata",
        "nvram",
        "protect1",
        "protect2",
        "proinfo",
        "persist",
        "otp",
        "efuse",
        "sec1",
        "seccfg",
        "frp",
        "transec",
    ];
}

fn dump_nv_partitions(dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
    let partitions: Vec<Partition> = dev
        .partitions_iter()
        .filter(|p| p.size > 0 && DumpNvPartitions::NV_PARTITIONS.contains(&p.name.as_str()))
        .collect();

    if partitions.is_empty() {
        return Ok(false);
    }

    let base_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let output_dir = base_dir.join("NV-Backup");
    std::fs::create_dir_all(&output_dir)?;

    let total_bytes: u64 = partitions.iter().map(|p| p.size).sum();
    let mut bytes_done: u64 = 0;

    io.progress_start(total_bytes, "Dumping NV partitions...");
    let reporter = io.progress_reporter();

    for partition in &partitions {
        let output_path = output_dir.join(format!("{}.bin", partition.name));
        let file = File::create(&output_path)?;
        let mut writer = BufWriter::new(file);
        let name = partition.name.clone();
        let reporter = reporter.clone();

        dev.read_partition(&partition.name, &mut writer, move |written, _total| {
            reporter.update(bytes_done + written, Some(format!("Dumping '{name}'...")));
        })?;

        bytes_done += partition.size;
    }

    io.progress_finish("NV partitions dumped to NV-Backup.");
    Ok(true)
}

impl DeviceAction for DumpNvPartitions {
    fn label(&self) -> &'static str {
        "Dump NV Partitions"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        if !dump_nv_partitions(dev, io)? {
            anyhow::bail!("No NV partitions found on this device.");
        }
        Ok(true)
    }
}

pub struct DumpSuperPartition;

impl DeviceAction for DumpSuperPartition {
    fn label(&self) -> &'static str {
        "Dump Super Partition"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        use super::super_lp::{dump_logical_partition, read_super_partitions};

        io.status("Reading super partition metadata...");
        let (super_part, section, lp_parts) = read_super_partitions(dev)?;

        let items: Vec<(String, u64)> = lp_parts.iter().map(|p| (p.name.clone(), p.size)).collect();
        let Some(chosen) = io.ask_custom_partitions(items) else { return Ok(false) };

        let selected: Vec<_> = lp_parts
            .into_iter()
            .filter(|p| chosen.iter().any(|n| n == &p.name))
            .collect();
        if selected.is_empty() {
            return Ok(false);
        }

        let Some(output_dir) = io.ask_file("Output directory for super images", true, None) else {
            return Ok(false);
        };

        let total_bytes: u64 = selected.iter().map(|p| p.size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Dumping super partitions...");
        let reporter = io.progress_reporter();

        for lp_part in &selected {
            let output_path = output_dir.join(format!("{}.img", lp_part.name));
            dump_logical_partition(
                dev,
                section,
                super_part.address,
                lp_part,
                &output_path,
                bytes_done,
                &reporter,
            )?;
            bytes_done += lp_part.size;
        }

        io.progress_finish("Super partition dump complete.");
        Ok(true)
    }
}

pub struct FlashSuperPartition;

impl DeviceAction for FlashSuperPartition {
    fn label(&self) -> &'static str {
        "Flash Super Partition"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        use super::super_lp::{
            flash_logical_partition, logical_image_size, read_super_partitions,
        };

        io.status("Reading super partition metadata...");
        let (super_part, section, lp_parts) = read_super_partitions(dev)?;

        let items: Vec<(String, u64)> = lp_parts.iter().map(|p| (p.name.clone(), p.size)).collect();
        let Some(chosen) = io.ask_custom_partitions(items) else { return Ok(false) };

        let selected: Vec<_> = lp_parts
            .into_iter()
            .filter(|p| chosen.iter().any(|n| n == &p.name))
            .collect();
        if selected.is_empty() {
            return Ok(false);
        }

        let mut to_flash = Vec::with_capacity(selected.len());
        for lp_part in selected {
            let title = format!("Select image for '{}'", lp_part.name);
            let Some(path) = io.ask_file(title, false, None) else { return Ok(false) };
            let img_size = logical_image_size(&path)?;
            if img_size > lp_part.size {
                anyhow::bail!(
                    "Image '{}' ({img_size} bytes) exceeds logical partition '{}' ({} bytes).",
                    path.display(),
                    lp_part.name,
                    lp_part.size
                );
            }
            to_flash.push((lp_part, path, img_size));
        }

        let total_bytes: u64 = to_flash.iter().map(|(_, _, sz)| sz).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Flashing super partitions...");
        let reporter = io.progress_reporter();

        for (lp_part, path, img_size) in &to_flash {
            flash_logical_partition(
                dev,
                section,
                super_part.address,
                lp_part,
                path,
                *img_size,
                &mut bytes_done,
                &reporter,
            )?;
        }

        io.progress_finish("Super partition flash complete.");
        Ok(true)
    }
}

pub struct WriteAllPartitions;

impl DeviceAction for WriteAllPartitions {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Flash all partitions"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let partitions = dev.partitions();

        let Some(input_dir) = io.ask_file("Input dump directory", true, None) else {
            return Ok(false);
        };

        let mut to_write: Vec<(Partition, PathBuf, u64)> = Vec::new();

        for partition in partitions {
            let input_path = input_dir.join(format!("{}.bin", partition.name));

            if !input_path.exists() {
                io.status(format!(
                    "Skipping partition '{}' because file '{}' does not exist.",
                    partition.name,
                    input_path.display()
                ));
                continue;
            }

            let size = DeviceIo::get_image_size(&input_path, &partition)?;
            to_write.push((partition, input_path, size));
        }

        let total_bytes: u64 = to_write.iter().map(|(.., size)| size).sum();
        let mut bytes_done: u64 = 0;

        io.progress_start(total_bytes, "Writing all partitions...");
        let reporter = io.progress_reporter();

        for (partition, input_path, size) in &to_write {
            let file = File::open(input_path)?;
            let mut reader = BufReader::new(file);
            let name = partition.name.clone();
            let reporter = reporter.clone();

            dev.write_partition(&partition.name, *size, &mut reader, move |written, _total| {
                reporter.update(bytes_done + written, Some(format!("Flashing '{name}'...")));
            })?;

            bytes_done += size;
        }

        io.progress_finish("All partitions written.");
        Ok(true)
    }
}

pub struct ReadRpmb;

impl DeviceAction for ReadRpmb {
    fn label(&self) -> &'static str {
        "Read RPMB"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(output_path) = io.ask_file("Output directory", true, None) else {
            return Ok(false);
        };

        let socid = dev.devinfo().soc_id();
        let file_name = format!("rpmb_{}.bin", hex::encode(socid));

        let output_file = output_path.join(&file_name);

        let file = File::create(&output_file)?;
        let writer = BufWriter::new(file);

        let Some(storage) = dev.get_storage() else {
            return Err(anyhow::anyhow!("Failed to get RPMB size"));
        };

        let rpmb_size = storage.get_rpmb_size() as u32;
        let sectors = rpmb_size / RPMB_FRAME_DATA_SZ as u32;

        let reporter = io.progress_reporter();

        io.progress_start(rpmb_size as u64, "Reading RPMB...");

        dev.read_rpmb(RpmbRegion::R0, 0, sectors, writer, move |written, _total| {
            reporter.update(written, None);
        })?;

        io.progress_finish(format!("Finished reading RPMB, saved to {}", file_name));
        Ok(true)
    }
}

pub struct WriteRpmb;

impl DeviceAction for WriteRpmb {
    fn label(&self) -> &'static str {
        "Write RPMB"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(input_file) = io.ask_file("RPMB file", false, None) else {
            return Ok(false);
        };

        let file = File::open(&input_file)?;
        let reader = BufReader::new(file);

        let Some(storage) = dev.get_storage() else {
            return Err(anyhow::anyhow!("Failed to get RPMB size"));
        };

        let rpmb_size = storage.get_rpmb_size() as u32;
        let sectors = rpmb_size / RPMB_FRAME_DATA_SZ as u32;

        let reporter = io.progress_reporter();

        io.progress_start(rpmb_size as u64, "Writing RPMB...");

        dev.write_rpmb(RpmbRegion::R0, 0, sectors, reader, move |written, _total| {
            reporter.update(written, None);
        })?;

        io.progress_finish("Finished writing RPMB.");
        Ok(true)
    }
}

pub struct EraseRpmb;

impl DeviceAction for EraseRpmb {
    fn label(&self) -> &'static str {
        "Erase RPMB"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(storage) = dev.get_storage() else {
            return Err(anyhow::anyhow!("Failed to get RPMB size"));
        };

        let rpmb_size = storage.get_rpmb_size() as u32;
        let sectors = rpmb_size / RPMB_FRAME_DATA_SZ as u32;

        let reporter = io.progress_reporter();

        io.progress_start(rpmb_size as u64, "Erasing RPMB...");

        dev.erase_rpmb(RpmbRegion::R0, 0, sectors, move |written, _total| {
            reporter.update(written, None);
        })?;

        io.progress_finish("Finished erasing RPMB.");
        Ok(true)
    }
}

fn flash_scatter_content(
    dev: &mut Device<'_, PortType>,
    io: &DeviceIo<'_>,
    scatter_dir: &Path,
    scatter_content: &str,
    status_msg: &str,
) -> anyhow::Result<()> {
    let files = ScatterFiles::new(scatter_dir.to_path_buf());
    let readers = files.clone();

    let reader_source = move |file_path: &str| readers.reader(file_path);
    let writer_sink = move |file_path: &str| files.writer(file_path);

    let mut started = false;
    let event_tx = io.event_tx.clone();
    let activity = io.activity_handle();
    let msg = status_msg.to_string();

    let progress_callback = move |curr: u64, total: u64| {
        if !started {
            let _ = event_tx.send(DeviceEvent::ProgressStart {
                total_bytes: total,
                message: msg.clone(),
            });
            started = true;
        }

        let _ = event_tx.send(DeviceEvent::ProgressUpdate {
            written: curr,
            total: Some(total),
            message: activity.current().detail(),
        });
    };

    dev.flash_scatter(scatter_content, reader_source, writer_sink, progress_callback)?;
    Ok(())
}

fn flash_scatter_file(
    dev: &mut Device<'_, PortType>,
    io: &DeviceIo<'_>,
    scatter: &Path,
    status_msg: &str,
) -> anyhow::Result<()> {
    let scatter_content = std::fs::read_to_string(scatter)?;
    let scatter_dir = scatter.parent().unwrap_or_else(|| Path::new(""));
    flash_scatter_content(dev, io, scatter_dir, &scatter_content, status_msg)
}

fn find_scatter_in_dir(dir: &Path) -> Option<PathBuf> {
    let entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();

    let is_scatter = |p: &Path, ext: &str| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        lower.ends_with(ext) && lower.contains("scatter") && !lower.contains("checksum")
    };

    entries
        .iter()
        .find(|p| is_scatter(p, ".xml"))
        .or_else(|| entries.iter().find(|p| is_scatter(p, ".txt")))
        .cloned()
}

fn discover_transsion_regions(rom_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut regions = Vec::new();
    let Ok(entries) = std::fs::read_dir(rom_dir) else {
        return regions;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.eq_ignore_ascii_case("download_agent") {
            continue;
        }
        if let Some(scatter) = find_scatter_in_dir(&path) {
            regions.push((name.to_string(), scatter));
        }
    }

    regions.sort_by(|a, b| a.0.cmp(&b.0));
    regions
}

pub struct FlashScatter;

impl DeviceAction for FlashScatter {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Flash from scatter file"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(scatter) = io.ask_file("Scatter file", false, Some(vec!["txt", "xml"])) else {
            return Ok(false);
        };

        flash_scatter_file(dev, io, &scatter, "Flashing from scatter file...")?;
        io.progress_finish("Successfully flashed from scatter file!");
        Ok(true)
    }
}

struct TranssionFlashOptions {
    use_preloader_from_fw: bool,
    force_brom: bool,
    erase_preloader: bool,
    repartition: bool,
    backup_nvram: bool,
    format_all: bool,
    firmware_upgrade: bool,
    reboot: bool,
    reset_frp: bool,
}

impl TranssionFlashOptions {
    fn prompt(io: &DeviceIo<'_>) -> Option<Self> {
        let choices = vec![
            (
                "Connection: Use Preloader from FW".to_string(),
                "use_preloader_from_fw".to_string(),
                true,
            ),
            ("Connection: Force BROM".to_string(), "force_brom".to_string(), false),
            (
                "Connection: Force BROM (Erase Preloader)".to_string(),
                "erase_preloader".to_string(),
                false,
            ),
            ("Pre-Flash: Repartition (PGPT)".to_string(), "repartition".to_string(), true),
            ("Pre-Flash: Backup NVRAM (NV-Backup)".to_string(), "backup_nvram".to_string(), false),
            (
                "Pre-Flash: Format All (Formats All Partitions)".to_string(),
                "format_all".to_string(),
                false,
            ),
            (
                "Pre-Flash: Firmware Upgrade (Keep Data)".to_string(),
                "firmware_upgrade".to_string(),
                false,
            ),
            ("Post-Flash: Reboot".to_string(), "reboot".to_string(), true),
            ("Post-Flash: Reset FRP".to_string(), "reset_frp".to_string(), true),
        ];

        let selected = io.ask_flash_options(choices)?;
        let has = |key: &str| selected.iter().any(|s| s == key);

        Some(Self {
            use_preloader_from_fw: has("use_preloader_from_fw"),
            force_brom: has("force_brom"),
            erase_preloader: has("erase_preloader"),
            repartition: has("repartition"),
            backup_nvram: has("backup_nvram"),
            format_all: has("format_all"),
            firmware_upgrade: has("firmware_upgrade"),
            reboot: has("reboot"),
            reset_frp: has("reset_frp"),
        })
    }
}

fn find_fw_preloader(rom_dir: &Path) -> Option<Vec<u8>> {
    let entries = std::fs::read_dir(rom_dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            if !p.is_file() {
                return false;
            }
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            name.starts_with("preloader_") && name.ends_with(".bin")
        })
        .collect();

    candidates.sort();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(&path) {
            return Some(bytes);
        }
    }

    for fallback in ["preloader.img", "preloader_emmc.img", "preloader_ufs.img"] {
        let path = rom_dir.join(fallback);
        if path.is_file()
            && let Ok(bytes) = std::fs::read(&path)
        {
            return Some(bytes);
        }
    }

    None
}

fn detect_region_code(rom_dir: &Path) -> Option<String> {
    let ini_path = rom_dir.join("tool_custom.ini");
    if let Ok(ini) = std::fs::read_to_string(&ini_path) {
        for line in ini.lines() {
            if let Some(prefix) = line.strip_prefix("buildPrefix=") {
                let first_seg = prefix.split('/').nth(1).unwrap_or("");
                if let Some((_, code)) = first_seg.split_once('-') {
                    let clean = code.trim();
                    if !clean.is_empty() {
                        return Some(clean.to_ascii_uppercase());
                    }
                }
            }
        }
    }

    let dir_name = rom_dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if let Some(start) = dir_name.rfind('(') {
        let inner = &dir_name[start + 1..];
        let code: String = inner
            .chars()
            .take_while(|c| c.is_ascii_alphabetic() || *c == '-')
            .collect();
        if !code.is_empty() {
            return Some(code.to_ascii_uppercase());
        }
    }

    None
}

fn parse_scatter_for_validation(path: &Path, content: &str) -> anyhow::Result<ScatterFile> {
    let is_xml = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xml"));

    if is_xml {
        Ok(ScatterFile::from_xml(content)?)
    } else {
        Ok(ScatterFile::from_yaml(content)?)
    }
}

fn active_storage_type(dev: &mut Device<'_, PortType>) -> Option<StorageType> {
    match dev.get_storage()? {
        StorageKind::Ufs(_) => Some(StorageType::Ufs),
        StorageKind::Emmc(_) => Some(StorageType::Emmc),
    }
}

fn validate_scatter_images(
    scatter_path: &Path,
    scatter: &ScatterFile,
    storage: Option<StorageType>,
    skip_names: &HashSet<String>,
) -> anyhow::Result<()> {
    let scatter_dir = scatter_path.parent().unwrap_or_else(|| Path::new(""));
    let entries: Vec<_> = match storage {
        Some(st) => scatter.partitions_by_storage(st),
        None => scatter.partitions().iter().collect(),
    };

    for entry in entries {
        if !entry.download || skip_names.contains(&entry.part.name) {
            continue;
        }
        let Some(ref rel) = entry.path else {
            continue;
        };
        let resolved = scatter_dir.join(rel);
        if !resolved.is_file() {
            anyhow::bail!(
                "Required scatter image missing for '{}': {}",
                entry.part.name,
                resolved.display()
            );
        }
    }

    Ok(())
}

fn disable_overridden_xml_downloads(xml: &str, overrides: &HashSet<String>) -> String {
    if overrides.is_empty() {
        return xml.to_string();
    }

    let mut out = String::with_capacity(xml.len());
    let mut current_part: Option<String> = None;

    for line in xml.split_inclusive('\n') {
        if let Some(start) = line.find("<partition_name>")
            && let Some(end) = line[start + 16..].find("</partition_name>")
        {
            current_part = Some(line[start + 16..start + 16 + end].trim().to_string());
        }

        if let Some(ref name) = current_part
            && overrides.contains(name)
            && line.contains("<is_download>true</is_download>")
        {
            out.push_str(&line.replace("<is_download>true</is_download>", "<is_download>false</is_download>"));
            continue;
        }

        if line.contains("</partition_index>") {
            current_part = None;
        }

        out.push_str(line);
    }

    out
}

fn prefer_ufs_preloader_xml(xml: &str, dir: &Path, storage: Option<StorageType>) -> String {
    if storage != Some(StorageType::Ufs) || !dir.join("preloader_ufs.img").is_file() {
        return xml.to_string();
    }

    let mut out = String::with_capacity(xml.len());
    let mut in_preloader = false;

    for line in xml.split_inclusive('\n') {
        if let Some(start) = line.find("<partition_name>")
            && let Some(end) = line[start + 16..].find("</partition_name>")
        {
            let name = line[start + 16..start + 16 + end].trim();
            in_preloader = name.eq_ignore_ascii_case("preloader");
        }

        if in_preloader
            && let Some(s) = line.find("<source_file>")
            && let Some(e) = line[s + 13..].find("</source_file>")
        {
            let src = line[s + 13..s + 13 + e].trim();
            if src.to_ascii_lowercase().ends_with(".bin") {
                out.push_str(&line[..s + 13]);
                out.push_str("preloader_ufs.img");
                out.push_str(&line[s + 13 + e..]);
                continue;
            }
        }

        if line.contains("</partition_index>") {
            in_preloader = false;
        }

        out.push_str(line);
    }

    out
}

fn parse_version_csv(rom_dir: &Path) -> (Option<PathBuf>, Vec<(String, PathBuf)>) {
    let csv_path = rom_dir.join("version.csv");
    let Ok(csv) = std::fs::read_to_string(&csv_path) else {
        return (None, Vec::new());
    };

    let mut base_scatter = None;
    let mut regions = Vec::new();

    for (idx, line) in csv.lines().enumerate() {
        if idx == 0 || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 5 {
            continue;
        }
        let ver_id = cols[0].trim();
        let ver_text = cols[1].trim();
        let scatter_rel = cols[4].trim().replace('\\', "/");
        if ver_text.is_empty() || scatter_rel.is_empty() {
            continue;
        }

        let candidate = rom_dir.join(&scatter_rel);
        if ver_text.eq_ignore_ascii_case("Base") || ver_id == "0" {
            if candidate.is_file() {
                base_scatter = Some(candidate);
            }
        } else if candidate.is_file() {
            regions.push((ver_text.to_string(), candidate));
        } else if let Some(found) = find_scatter_in_dir(&rom_dir.join(ver_text)) {
            regions.push((ver_text.to_string(), found));
        }
    }

    (base_scatter, regions)
}

fn resolve_transsion_scatters(
    rom_dir: &Path,
    io: &DeviceIo<'_>,
) -> anyhow::Result<(PathBuf, Option<(String, PathBuf)>)> {
    let (csv_base, mut regions) = parse_version_csv(rom_dir);
    let base_scatter = csv_base
        .or_else(|| find_scatter_in_dir(rom_dir))
        .ok_or_else(|| anyhow::anyhow!("No base scatter file found in '{}'.", rom_dir.display()))?;

    for (name, path) in discover_transsion_regions(rom_dir) {
        if !regions.iter().any(|(existing, _)| existing.eq_ignore_ascii_case(&name)) {
            regions.push((name, path));
        }
    }
    regions.sort_by(|a, b| a.0.cmp(&b.0));

    let region = resolve_transsion_region(rom_dir, regions, io)?;
    Ok((base_scatter, region))
}
fn region_matches_code(region_name: &str, code: &str) -> bool {
    let r = region_name.to_ascii_uppercase();
    if r == code {
        return true;
    }
    match code {
        "OP" | "OP-M1" => r == "OPEN",
        "GL" => r == "GLOBAL",
        "IN" => r == "INDIA",
        "RU" => r == "RUSSIA",
        "TR" => r == "TURKEY",
        "EU" => r == "EUROPE",
        _ => false,
    }
}

fn resolve_transsion_region(
    rom_dir: &Path,
    regions: Vec<(String, PathBuf)>,
    io: &DeviceIo<'_>,
) -> anyhow::Result<Option<(String, PathBuf)>> {
    if regions.is_empty() {
        return Ok(None);
    }
    if regions.len() == 1 {
        return Ok(regions.into_iter().next());
    }

    if let Some(code) = detect_region_code(rom_dir)
        && let Some(idx) = regions.iter().position(|(name, _)| region_matches_code(name, &code))
    {
        return Ok(Some(regions.into_iter().nth(idx).unwrap()));
    }

    let items: Vec<(String, u64)> = regions
        .iter()
        .map(|(name, scatter)| {
            let size = std::fs::metadata(scatter.with_file_name("super.img"))
                .map(|m| m.len())
                .unwrap_or(0);
            (name.clone(), size)
        })
        .collect();

    let Some(chosen) = io.ask_custom_partitions(items) else {
        anyhow::bail!("Region selection cancelled.");
    };
    let target = chosen.into_iter().next();
    Ok(target.and_then(|name| regions.into_iter().find(|(r, _)| r == &name)))
}

fn reconnect_for_flash(
    dev: &mut Device<'_, PortType>,
    io: &DeviceIo<'_>,
    rom_dir: &Path,
    opts: &TranssionFlashOptions,
) -> anyhow::Result<()> {
    let fw_preloader = if opts.use_preloader_from_fw { find_fw_preloader(rom_dir) } else { None };

    if opts.erase_preloader
        && dev.partitions_iter().any(|p| p.name == "preloader" && p.size > 0)
    {
        io.status("Erasing preloader (Force BROM)...");
        dev.erase_partition("preloader", |_, _| {})?;
    }

    io.status("Disconnecting device to reconnect...");
    let _ = dev.shutdown();
    let _ = io.event_tx.send(DeviceEvent::StatusChanged(DeviceStatus::Connecting));
    std::thread::sleep(std::time::Duration::from_millis(1500));

    let new_port = loop {
        match PortType::find_and_open(io.params.vid, io.params.pid, PortBackend::Auto) {
            Ok(Some(port)) => break port,
            Ok(None) => {}
            Err(_) => {}
        }

        match io.cmd_rx.recv_timeout(std::time::Duration::from_millis(150)) {
            Ok(DeviceCommand::Cancel | DeviceCommand::Shutdown)
            | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                anyhow::bail!("Reconnect cancelled.");
            }
            _ => {}
        }
    };

    dev.reset_connection(new_port, fw_preloader.as_deref())?;

    if opts.force_brom && dev.port().connection_type() == ConnectionType::Preloader {
        io.status("Crashing preloader to BROM...");
        let dummy = [0u8; 0x100];
        let len = dummy.len() as u32;
        let port = dev.port_mut();
        let mut pl = PlProtocol::new(port);
        let _ = pl.send_da(&dummy, len, 0, len);
        port.reenumerate(0x0E8D, 0x0003)?;
    }

    io.status("Reconnecting to DA mode...");
    dev.init()?;
    dev.enter_da_mode()?;

    let partitions = dev.partitions();
    let devinfo = dev.devinfo().data();
    let conn_type = dev.get_connection_type();
    let _ = io.event_tx.send(DeviceEvent::Connected { devinfo, partitions });
    let _ = io.event_tx.send(DeviceEvent::StatusChanged(DeviceStatus::Connected(conn_type)));

    Ok(())
}

fn repartition_from_dir(
    dev: &mut Device<'_, PortType>,
    io: &DeviceIo<'_>,
    rom_dir: &Path,
) -> anyhow::Result<()> {
    let Some(storage) = dev.get_storage() else {
        return Ok(());
    };
    let pgpt_name = match storage {
        StorageKind::Ufs(_) => "PGPT_UFS",
        StorageKind::Emmc(_) => "PGPT_EMMC",
    };
    let pgpt_path = rom_dir.join(pgpt_name);
    if !pgpt_path.is_file() {
        return Ok(());
    }

    let Some(pgpt_part) = dev.partitions_iter().find(|p| p.name == "pgpt" && p.size > 0) else {
        return Ok(());
    };

    let size = DeviceIo::get_image_size(&pgpt_path, &pgpt_part)?;
    let file = File::open(&pgpt_path)?;
    let mut reader = BufReader::new(file);

    io.progress_start(size, &format!("Repartitioning from {pgpt_name}..."));
    let reporter = io.progress_reporter();
    dev.write_partition("pgpt", size, &mut reader, move |written, _| {
        reporter.update(written, Some(format!("Writing {pgpt_name}...")));
    })?;
    io.progress_finish("Repartition complete.");
    Ok(())
}

fn format_all_partitions(dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<()> {
    let targets: Vec<Partition> = dev
        .partitions_iter()
        .filter(|p| p.size > 0 && p.name != "pgpt" && p.name != "sgpt")
        .collect();

    if targets.is_empty() {
        return Ok(());
    }

    let total_bytes: u64 = targets.iter().map(|p| p.size).sum();
    let mut bytes_done: u64 = 0;

    io.progress_start(total_bytes, "Formatting all partitions...");
    let reporter = io.progress_reporter();

    for partition in &targets {
        let name = partition.name.clone();
        let reporter = reporter.clone();
        dev.erase_partition(&partition.name, move |written, _| {
            reporter.update(bytes_done + written, Some(format!("Formatting '{name}'...")));
        })?;
        bytes_done += partition.size;
    }

    io.progress_finish("Format All complete.");
    Ok(())
}

pub struct FlashTranssionFirmware;

impl DeviceAction for FlashTranssionFirmware {
    fn changes_layout(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Flash Transsion Firmware"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some(rom_dir) = io.ask_file("Select Transsion ROM directory", true, None) else {
            return Ok(false);
        };

        let (base_scatter, selected_region) = match resolve_transsion_scatters(&rom_dir, io) {
            Ok(resolved) => resolved,
            Err(err) => {
                if err.to_string() == "Region selection cancelled." {
                    return Ok(false);
                }
                return Err(err);
            }
        };

        let Some(opts) = TranssionFlashOptions::prompt(io) else {
            return Ok(false);
        };

        let base_raw = std::fs::read_to_string(&base_scatter)?;
        let base_parsed = parse_scatter_for_validation(&base_scatter, &base_raw)?;

        let mut base_overrides = HashSet::new();
        let region_data = if let Some((ref region_name, ref region_scatter)) = selected_region {
            let region_raw = std::fs::read_to_string(region_scatter)?;
            let region_parsed = parse_scatter_for_validation(region_scatter, &region_raw)?;
            for entry in region_parsed.partitions() {
                if entry.download && entry.part.name != "super" {
                    base_overrides.insert(entry.part.name.clone());
                }
            }
            Some((region_name.clone(), region_scatter.clone(), region_raw, region_parsed))
        } else {
            None
        };

        let storage = active_storage_type(dev);
        io.status("Validating firmware images...");
        validate_scatter_images(&base_scatter, &base_parsed, storage, &base_overrides)?;
        if let Some((_, ref region_scatter, _, ref region_parsed)) = region_data {
            validate_scatter_images(region_scatter, region_parsed, storage, &HashSet::new())?;
        }

        if opts.backup_nvram {
            io.status("Backing up NV partitions to NV-Backup...");
            let _ = dump_nv_partitions(dev, io)?;
        }

        reconnect_for_flash(dev, io, &rom_dir, &opts)?;

        if opts.format_all {
            io.status("Formatting all partitions...");
            format_all_partitions(dev, io)?;
        }

        if opts.repartition {
            io.status("Repartitioning from PGPT...");
            repartition_from_dir(dev, io, &rom_dir)?;
        }

        io.status("Flashing Base firmware...");
        let base_filtered = disable_overridden_xml_downloads(&base_raw, &base_overrides);
        let base_dir = base_scatter.parent().unwrap_or_else(|| Path::new(""));
        let base_xml = prefer_ufs_preloader_xml(&base_filtered, base_dir, storage);
        flash_scatter_content(dev, io, base_dir, &base_xml, "Flashing Base firmware...")?;

        if let Some((region_name, region_scatter, region_raw, _)) = region_data {
            let msg = format!("Flashing {region_name} region firmware...");
            io.status(&msg);
            let region_dir = region_scatter.parent().unwrap_or_else(|| Path::new(""));
            let region_xml = prefer_ufs_preloader_xml(&region_raw, region_dir, storage);
            flash_scatter_content(dev, io, region_dir, &region_xml, &msg)?;
        }

        if !opts.firmware_upgrade
            && !opts.format_all
            && dev
                .partitions_iter()
                .any(|p| p.size > 0 && (p.name == "userdata" || p.name == "metadata"))
        {
            io.status("Wiping data (userdata & metadata)...");
            format_data_partitions(dev, io)?;
        }

        if opts.reset_frp {
            io.status("Resetting FRP...");
            let _ = erase_frp_partition(dev, io)?;
        }

        if opts.reboot {
            io.status("Rebooting system...");
            dev.reboot(BootMode::Normal)?;
            let _ = io.event_tx.send(DeviceEvent::StatusChanged(DeviceStatus::Disconnected));
        }

        io.progress_finish("Transsion firmware flash complete.");
        Ok(true)
    }
}

pub struct RebootMetaMode;

impl DeviceAction for RebootMetaMode {
    fn disconnects(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Reboot META Mode"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Rebooting into META mode...");
        dev.reboot(BootMode::Meta)?;
        io.progress_finish("Device rebooting into META mode.");
        Ok(true)
    }
}

pub struct VendorBootPatch;

impl DeviceAction for VendorBootPatch {
    fn label(&self) -> &'static str {
        "Vendor Boot Patcher"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Patching vendor_boot on active slot...");
        let summary = super::patchers::patch_vendor_boot_active_slot(dev)?;
        io.progress_finish(summary);
        Ok(true)
    }
}

pub struct AntiCrackPatch;

impl DeviceAction for AntiCrackPatch {
    fn label(&self) -> &'static str {
        "AntiCrack Patch"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        io.status("Patching AntiCrack P7 on active slot...");
        let summary = super::patchers::patch_anticrack_active_slot(dev)?;
        io.progress_finish(summary);
        Ok(true)
    }
}

pub struct VbmetaEnableDisable;

impl DeviceAction for VbmetaEnableDisable {
    fn label(&self) -> &'static str {
        "Vbmeta Enable / Disable"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let items = vec![
            ("Disable Vbmeta".to_string(), 0),
            ("Enable Vbmeta".to_string(), 0),
        ];
        let Some(chosen) = io.ask_custom_partitions(items) else {
            return Ok(false);
        };
        let disable = chosen.first().is_some_and(|s| s == "Disable Vbmeta");
        let verb = if disable { "Disabling" } else { "Enabling" };
        io.status(format!("{verb} vbmeta on active slot..."));
        let patched = super::patchers::patch_vbmeta_active_slot(dev, disable)?;
        io.progress_finish(format!("Updated: {}", patched.join(", ")));
        Ok(true)
    }
}

pub struct WriteImei;

impl DeviceAction for WriteImei {
    fn disconnects(&self) -> bool {
        true
    }

    fn label(&self) -> &'static str {
        "Write IMEI (META Mode)"
    }

    fn run(&self, dev: &mut Device<'_, PortType>, io: &DeviceIo<'_>) -> anyhow::Result<bool> {
        let Some((imei1, imei2)) = io.ask_imei_pair() else {
            return Ok(false);
        };
        if imei1.trim().is_empty() && imei2.trim().is_empty() {
            anyhow::bail!("Enter at least IMEI 1 or IMEI 2.");
        }
        if !imei1.trim().is_empty() {
            penumbra::meta::encode_imei_bcd(&imei1)?;
        }
        if !imei2.trim().is_empty() {
            penumbra::meta::encode_imei_bcd(&imei2)?;
        }

        io.status("Backing up NV partitions to NV-Backup...");
        let _ = dump_nv_partitions(dev, io)?;

        io.status("Rebooting into META mode...");
        dev.reboot(BootMode::Meta)?;

        io.status("Waiting for META USB VCOM port...");
        let port_name = penumbra::meta::wait_for_meta_port(std::time::Duration::from_secs(30))?;

        io.status(format!("Connecting META session on {port_name}..."));
        let mut session = penumbra::meta::MetaSession::open(&port_name)?;
        session.ping()?;

        let mut last_err = None;
        for file_idx in [1u16, 2, 0] {
            match session.read_nvram(file_idx, 1) {
                Ok(mut record) => {
                    penumbra::meta::patch_imei_record(
                        &mut record,
                        Some(imei1.as_str()),
                        Some(imei2.as_str()),
                    )?;
                    session.write_nvram(file_idx, 1, &record)?;
                    let _ = session.power_off();
                    io.progress_finish("IMEI written via META mode.");
                    return Ok(true);
                }
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err
            .map(anyhow::Error::from)
            .unwrap_or_else(|| anyhow::anyhow!("Failed to write IMEI via META")))
    }
}
