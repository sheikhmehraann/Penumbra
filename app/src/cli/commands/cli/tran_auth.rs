/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/
use std::fs;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::{Args, Subcommand};
use log::info;
use penumbra::hacc::gfh::GfhToolAuth;
use penumbra::hacc::{Da, TryRead};
use penumbra::{
    AuthKeyInspection,
    DaSignedRegion,
    builtin_auth_by_name,
    builtin_auth_profiles,
    inspect_auth,
    read_tool_auth,
    select_builtin_auth,
    verify_da_region,
};

use crate::cli::CliCommand;
use crate::cli::common::CommandMetadata;
use crate::cli::state::PersistedDeviceState;

#[derive(Args, Debug)]
pub struct TranAuthArgs {
    #[command(subcommand)]
    command: TranAuthCommand,
}

#[derive(Subcommand, Debug)]
enum TranAuthCommand {
    /// List the built-in auth profiles.
    List,
    /// Inspect a ToolAuth file and its GFH structure.
    Inspect {
        /// The auth file to inspect.
        file: PathBuf,
    },
    /// Check DA signatures against an auth file or the built-in profiles.
    Match {
        /// The DA file to inspect.
        da: PathBuf,
        /// Test this auth file instead of the built-in profiles.
        #[arg(long, value_name = "AUTH_FILE")]
        auth: Option<PathBuf>,
    },
    /// Write a built-in auth profile to a file.
    Export {
        /// The built-in profile name.
        name: String,
        /// Destination path for the auth file.
        output: PathBuf,
    },
}

impl CommandMetadata for TranAuthArgs {
    fn visible_aliases() -> &'static [&'static str] {
        &["tranauth"]
    }

    fn about() -> &'static str {
        "Inspect and export built-in Tran-Auth profiles"
    }

    fn long_about() -> &'static str {
        Self::about()
    }
}

impl CliCommand for TranAuthArgs {
    fn run(&self, _state: &mut PersistedDeviceState) -> Result<()> {
        match &self.command {
            TranAuthCommand::List => {
                for profile in builtin_auth_profiles() {
                    let status = if profile.is_valid() { "valid" } else { "invalid" };
                    info!("{} ({}) - {}", profile.name(), profile.vendor(), status);
                    info!("  {}", profile.description());
                    info!(
                        "  {} bytes, SHA-256 {}",
                        profile.data().len(),
                        profile.sha256()
                    );
                }
            }
            TranAuthCommand::Inspect { file } => {
                let data = fs::read(file)?;
                print_auth_report(&file.to_string_lossy(), &data)?;
            }
            TranAuthCommand::Match { da, auth } => {
                let da_data = fs::read(da)?;
                let da_file = Da::try_read(&da_data)?;

                if let Some(auth_path) = auth {
                    let auth_data = fs::read(auth_path)?;
                    print_auth_report(&auth_path.to_string_lossy(), &auth_data)?;
                    let tool_auth = read_tool_auth(&auth_data)?;
                    print_matches(&da_file, &tool_auth);
                } else {
                    for profile in builtin_auth_profiles() {
                        info!(
                            "Built-in profile '{}': {}",
                            profile.name(),
                            if profile.is_valid() { "valid" } else { "invalid" }
                        );
                        if !profile.is_valid() {
                            continue;
                        }
                        let tool_auth = read_tool_auth(profile.data())?;
                        info!("  SHA-256: {}", profile.sha256());
                        print_matches(&da_file, &tool_auth);
                    }
                }

                info!("Automatic selection:");
                for entry in da_file.entries() {
                    match select_builtin_auth(&entry) {
                        Some(profile) => info!(
                            "  DA 0x{:04X}:{:04X} -> {}",
                            entry.hw_code(),
                            entry.hw_sub_code(),
                            profile.name()
                        ),
                        None => info!(
                            "  DA 0x{:04X}:{:04X} -> none",
                            entry.hw_code(),
                            entry.hw_sub_code()
                        ),
                    }
                }
            }
            TranAuthCommand::Export { name, output } => {
                let Some(profile) = builtin_auth_by_name(name) else {
                    bail!("Unknown built-in auth profile: {name}");
                };

                if !profile.is_valid() {
                    bail!("Built-in auth profile '{}' failed validation", profile.name());
                }

                fs::write(output, profile.data())?;
                info!(
                    "Exported '{}' to {:?} ({} bytes, SHA-256 {})",
                    profile.name(),
                    output,
                    profile.data().len(),
                    profile.sha256()
                );
            }
        }

        Ok(())
    }
}

fn pad_name(pss: bool) -> &'static str {
    if pss { "PSS" } else { "M1" }
}

fn print_key(label: &str, key: &AuthKeyInspection) {
    info!(
        "  {label} key: {}-bit, e=0x{} ({} bytes), n={} bytes, m_coeff={}, cut_length={}",
        key.modulus_bits,
        hex::encode(&key.exponent),
        key.e_len,
        key.n_len,
        key.m_coeff,
        key.cut_length
    );
    info!("    modulus SHA-256: {}", hex::encode(key.modulus_sha256));
}

fn print_auth_report(source: &str, data: &[u8]) -> Result<()> {
    let report = inspect_auth(data)?;

    info!("Auth file: {source} ({} bytes)", report.size);
    info!("  SHA-256: {}", hex::encode(report.sha256));
    info!(
        "  File length: 0x{:X}, signature length: 0x{:X}",
        report.file_len, report.file_sig_len
    );
    info!("  Customer: {}", report.customer_name);
    info!(
        "  Attribute: 0x{:08X} (SLA: {}, DAA: {})",
        report.attr,
        pad_name(report.sla_pad_pss),
        pad_name(report.daa_pad_pss)
    );
    info!(
        "  BROM verified hashes: {}, DA hashes: {}",
        report.brom_verified_num, report.da_hash_num
    );
    print_key("SBC", &report.sbc);
    print_key("SLA", &report.sla);
    print_key("DAA", &report.daa);

    Ok(())
}

fn print_matches(da: &Da<'_>, auth: &GfhToolAuth) {
    for entry in da.entries() {
        info!(
            "DA entry: hw=0x{:04X} sub=0x{:04X} hw_ver=0x{:04X} sw_ver=0x{:04X} version={:?}",
            entry.hw_code(),
            entry.hw_sub_code(),
            entry.hw_ver(),
            entry.sw_ver(),
            entry.version()
        );

        for (label, region) in [("DA1", DaSignedRegion::Da1), ("DA2", DaSignedRegion::Da2)] {
            let daa = verify_da_region(&entry, region, &auth.daa_public_key);
            let sla = verify_da_region(&entry, region, &auth.sla_public_key);
            info!(
                "  {label}: DAA={}, SLA={}",
                if daa { "match" } else { "no match" },
                if sla { "match" } else { "no match" }
            );
        }
    }
}
