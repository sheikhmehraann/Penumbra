/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2025-2026 Shomy
*/
#[cfg(feature = "localslakeyring")]
mod keys;
#[cfg(feature = "localslakeyring")]
pub mod local_keyring;
mod sla;
mod tran;

pub use sla::{AuthManager, SignData, SignPurpose, SignRequest, Signer};
pub use tran::{
    AuthInspection,
    AuthKeyInspection,
    BuiltinAuthProfile,
    DaSignedRegion,
    builtin_auth_by_name,
    builtin_auth_profiles,
    inspect_auth,
    read_tool_auth,
    select_builtin_auth,
    verify_da_region,
    verify_pss_sha256,
};
