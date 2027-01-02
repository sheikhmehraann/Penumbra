/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/

pub mod activity;
mod auth;
pub mod da;
pub mod device;
mod devinfo;
pub mod error;
#[cfg(feature = "exploits")]
pub mod exploit;
pub mod log_buffer;
pub mod meta;
pub mod port;
mod preloader;
pub mod storage;
pub mod traits;
mod utils;
pub use acon::{MMIO, SoC};
pub use auth::{
    AuthInspection,
    AuthKeyInspection,
    AuthManager,
    BuiltinAuthProfile,
    DaSignedRegion,
    SignData,
    SignPurpose,
    SignRequest,
    Signer,
    builtin_auth_by_name,
    builtin_auth_profiles,
    inspect_auth,
    read_tool_auth,
    select_builtin_auth,
    verify_da_region,
    verify_pss_sha256,
};
pub use da::{BootMode, DownloadProtocol};
pub use device::{Device, DeviceBuilder};
pub use devinfo::{DevInfo, DevInfoData};
pub use error::{Error, Result};
pub use hacc;
pub use log_buffer::{DeviceLog, OnPush};
pub use port::{MtkPort, PortBackend, PortType};
pub use preloader::PlProtocol;
pub use storage::{
    Gpt,
    Partition,
    PartitionKind,
    RPMB_FRAME_DATA_SZ,
    RpmbRegion,
    Storage,
    StorageKind,
    StorageType,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
