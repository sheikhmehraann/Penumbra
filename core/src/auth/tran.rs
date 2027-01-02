/*
    SPDX-License-Identifier: AGPL-3.0-or-later
    SPDX-FileCopyrightText: 2026 Shomy
*/
use hacc::gfh::{CtM1Key, GfhFile, GfhKind, GfhSigPadType, GfhToolAuth, GfhType};
use hacc::{DaEntry, TryRead};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use crate::Result;
use crate::error::PenumbraError;

const TRANSSION_V5_AUTH: &[u8] = include_bytes!("../../payloads/tran_auth_v5.auth");
const TRANSSION_V5_SHA256: &str = "77f94383be2698f2a17a3ec4b4d16a28afc0666e56df646e4f7cc9d396566a32";

pub struct BuiltinAuthProfile {
    name: &'static str,
    vendor: &'static str,
    description: &'static str,
    sha256: &'static str,
    data: &'static [u8],
}

pub const BUILTIN_AUTH_PROFILES: &[BuiltinAuthProfile] = &[BuiltinAuthProfile {
    name: "transsion_v5",
    vendor: "Transsion",
    description: "MTK V5 ToolAuth profile for signed XML DAs such as the X6871 (MT6895) DA_BR.bin",
    sha256: TRANSSION_V5_SHA256,
    data: TRANSSION_V5_AUTH,
}];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaSignedRegion {
    Da1,
    Da2,
}

#[derive(Debug, Clone)]
pub struct AuthKeyInspection {
    pub e_len: u32,
    pub n_len: u32,
    pub modulus_bits: u64,
    pub m_coeff: u16,
    pub cut_length: u16,
    pub exponent: Vec<u8>,
    pub modulus_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct AuthInspection {
    pub size: usize,
    pub file_len: usize,
    pub file_sig_len: u32,
    pub sha256: [u8; 32],
    pub customer_name: String,
    pub attr: u32,
    pub brom_verified_num: u32,
    pub da_hash_num: u32,
    pub sla_pad_pss: bool,
    pub daa_pad_pss: bool,
    pub sbc: AuthKeyInspection,
    pub sla: AuthKeyInspection,
    pub daa: AuthKeyInspection,
}

impl BuiltinAuthProfile {
    pub const fn name(&self) -> &'static str {
        self.name
    }

    pub const fn vendor(&self) -> &'static str {
        self.vendor
    }

    pub const fn description(&self) -> &'static str {
        self.description
    }

    pub const fn sha256(&self) -> &'static str {
        self.sha256
    }

    pub const fn data(&self) -> &'static [u8] {
        self.data
    }

    pub fn is_valid(&self) -> bool {
        if hex::encode(Sha256::digest(self.data)) != self.sha256 {
            return false;
        }

        let Ok(tool_auth) = read_tool_auth(self.data) else {
            return false;
        };

        matches!(tool_auth.get_sla_pad_type(), GfhSigPadType::Pss)
            && matches!(tool_auth.get_daa_pad_type(), GfhSigPadType::Pss)
    }

    pub fn matches(&self, entry: &DaEntry<'_>) -> bool {
        if !self.is_valid() {
            return false;
        }

        let Ok(tool_auth) = read_tool_auth(self.data) else {
            return false;
        };

        verify_da_region(entry, DaSignedRegion::Da1, &tool_auth.daa_public_key)
    }
}

pub fn builtin_auth_profiles() -> &'static [BuiltinAuthProfile] {
    BUILTIN_AUTH_PROFILES
}

pub fn builtin_auth_by_name(name: &str) -> Option<&'static BuiltinAuthProfile> {
    BUILTIN_AUTH_PROFILES.iter().find(|profile| profile.name.eq_ignore_ascii_case(name))
}

pub fn select_builtin_auth(entry: &DaEntry<'_>) -> Option<&'static BuiltinAuthProfile> {
    BUILTIN_AUTH_PROFILES.iter().find(|profile| profile.matches(entry))
}

fn checked_file_len(data: &[u8]) -> Result<usize> {
    let raw: [u8; 4] = data
        .get(0x20..0x24)
        .ok_or(PenumbraError::InvalidAuthFile)?
        .try_into()
        .map_err(|_| PenumbraError::InvalidAuthFile)?;
    let file_len = u32::from_le_bytes(raw) as usize;

    if !(0x38..=data.len()).contains(&file_len) {
        return Err(PenumbraError::InvalidAuthFile.into());
    }

    Ok(file_len)
}

pub fn read_tool_auth(data: &[u8]) -> Result<GfhToolAuth> {
    let file_len = checked_file_len(data)?;
    let file = GfhFile::try_read(&data[..file_len])?;

    match file.get_gfh(GfhType::ToolAuth) {
        Some(GfhKind::ToolAuth(tool_auth)) => Ok(tool_auth),
        _ => Err(PenumbraError::InvalidAuthFile.into()),
    }
}

fn sha256_array(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn inspect_key(key: &CtM1Key) -> AuthKeyInspection {
    let modulus = key.n_key();
    let modulus_bits = BigUint::from_bytes_be(modulus).bits();
    let modulus_sha256 = sha256_array(modulus);

    AuthKeyInspection {
        e_len: key.e_len(),
        n_len: key.n_len(),
        modulus_bits,
        m_coeff: key.m_coeff(),
        cut_length: key.cut_length(),
        exponent: key.e_key().to_vec(),
        modulus_sha256,
    }
}

pub fn inspect_auth(data: &[u8]) -> Result<AuthInspection> {
    let file_len = checked_file_len(data)?;
    let file = GfhFile::try_read(&data[..file_len])?;
    let file_sig_len = file.file_info().sig_len();

    let Some(GfhKind::ToolAuth(tool_auth)) = file.get_gfh(GfhType::ToolAuth) else {
        return Err(PenumbraError::InvalidAuthFile.into());
    };

    Ok(AuthInspection {
        size: data.len(),
        file_len,
        file_sig_len,
        sha256: sha256_array(data),
        customer_name: tool_auth.customer_name().to_string(),
        attr: tool_auth.attr(),
        brom_verified_num: tool_auth.brom_verified_num,
        da_hash_num: tool_auth.da_hash_num,
        sla_pad_pss: matches!(tool_auth.get_sla_pad_type(), GfhSigPadType::Pss),
        daa_pad_pss: matches!(tool_auth.get_daa_pad_type(), GfhSigPadType::Pss),
        sbc: inspect_key(&tool_auth.sbc_public_key),
        sla: inspect_key(&tool_auth.sla_public_key),
        daa: inspect_key(&tool_auth.daa_public_key),
    })
}

fn mgf1_sha256(seed: &[u8], mask_len: usize) -> Vec<u8> {
    let mut mask = Vec::with_capacity(mask_len);
    let mut counter = 0u32;

    while mask.len() < mask_len {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        let digest = hasher.finalize();
        let remaining = mask_len - mask.len();
        mask.extend_from_slice(&digest[..remaining.min(digest.len())]);
        counter = counter.wrapping_add(1);
    }

    mask
}

pub fn verify_pss_sha256(message: &[u8], signature: &[u8], key: &CtM1Key) -> bool {
    let modulus = BigUint::from_bytes_be(key.n_key());
    let exponent = BigUint::from_bytes_be(key.e_key());
    let mod_bits = modulus.bits() as usize;

    if mod_bits == 0 || exponent.bits() == 0 {
        return false;
    }

    let k = mod_bits.div_ceil(8);
    if key.n_len() as usize != k || signature.len() != k {
        return false;
    }

    let s = BigUint::from_bytes_be(signature);
    if s >= modulus {
        return false;
    }

    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    let em = s.modpow(&exponent, &modulus).to_bytes_be();

    if em.len() > em_len {
        return false;
    }

    let mut em_buf = vec![0u8; em_len];
    em_buf[em_len - em.len()..].copy_from_slice(&em);

    const HASH_LEN: usize = 32;
    const SALT_LEN: usize = 32;

    if em_len < HASH_LEN + SALT_LEN + 2 || em_buf[em_len - 1] != 0xBC {
        return false;
    }

    let db_len = em_len - HASH_LEN - 1;
    let masked_db = &em_buf[..db_len];
    let h = &em_buf[db_len..db_len + HASH_LEN];
    let unused_bits = 8 * em_len - em_bits;

    if unused_bits > 0 {
        let top_mask = 0xFFu8 << (8 - unused_bits);
        if masked_db[0] & top_mask != 0 {
            return false;
        }
    }

    let db_mask = mgf1_sha256(h, db_len);
    let mut db: Vec<u8> = masked_db.iter().zip(db_mask).map(|(a, b)| a ^ b).collect();

    if unused_bits > 0 {
        db[0] &= 0xFFu8 >> unused_bits;
    }

    let ps_len = db_len - SALT_LEN - 1;
    if db[..ps_len].iter().any(|&b| b != 0) || db[ps_len] != 1 {
        return false;
    }

    let salt = &db[ps_len + 1..];
    let message_hash = Sha256::digest(message);

    let mut hasher = Sha256::new();
    hasher.update([0u8; 8]);
    hasher.update(message_hash);
    hasher.update(salt);
    let expected = hasher.finalize();

    expected.as_slice() == h
}

pub fn verify_da_region(entry: &DaEntry<'_>, region: DaSignedRegion, key: &CtM1Key) -> bool {
    let (data, sig_len) = match region {
        DaSignedRegion::Da1 => (entry.da1_data(), entry.da1().sig_len()),
        DaSignedRegion::Da2 => (entry.da2_data(), entry.da2().sig_len()),
    };

    if sig_len == 0 || sig_len >= data.len() {
        return false;
    }

    let (content, signature) = data.split_at(data.len() - sig_len);
    verify_pss_sha256(content, signature, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_N: &str = "a6dcd5b351ebb1aa1ba37ca75175be72bb019e10043dca08c0c3ef77f12de32b90ae88304b2028920a875c4ae4352e7230c3d0692820b9c6cdde5c2913f6c191cf5c0469c71fb6b2258e347adae3a9f4884bceaf41cc0a651de733633b2339e922e31b14872e1021caa30d61702fb39a77075e63f0cac422b9b8f13a8f631053";
    const TEST_SIG: &str = "a1bcc538b172daa2ddcbe01d6936f0d8253fb0080ac9c9b64b88b9f8fd769f5f37ee2ccd54bf4da7c51cdc6c40c012be5e055a3dabe44e3de2ffbd46085be7d53cb1560dc6cd764f7b4b52affc48859365b116f683acde7e01d28cf1761268a78c5d05299ec056191d1690f5a5e98337eb86a80f92e6b9d78e2503915e832118";
    const TEST_BAD_SIG: &str = "a1bcc538b172daa2ddcbe01d6936f0d8253fb0080ac9c9b64b88b9f8fd769f5f37ee2ccd54bf4da7c51cdc6c40c012be5e055a3dabe44e3de2ffbd46085be7d53cb1560dc6cd764f7b4b52affc48859365b116f683acde7e01d28cf1761268a78c5d05299ec056191d1690f5a5e98337eb86a80f92e6b9d78e2503915e832119";

    #[test]
    fn verifies_pss_sha256_vector() {
        let e = hex::decode("010001").unwrap();
        let n = hex::decode(TEST_N).unwrap();
        let key = CtM1Key::new(&e, &n, 0, 0);
        let message = b"Tran-Auth RSA-PSS SHA-256 test vector";

        assert!(verify_pss_sha256(message, &hex::decode(TEST_SIG).unwrap(), &key));
        assert!(!verify_pss_sha256(message, &hex::decode(TEST_BAD_SIG).unwrap(), &key));
        assert!(!verify_pss_sha256(b"other message", &hex::decode(TEST_SIG).unwrap(), &key));
    }

    #[test]
    fn embedded_profile_is_valid() {
        let profile = builtin_auth_by_name("transsion_v5").unwrap();
        assert!(profile.is_valid());

        let info = inspect_auth(profile.data()).unwrap();
        assert_eq!(info.customer_name, "MTK");
        assert_eq!(hex::encode(info.sha256), TRANSSION_V5_SHA256);
        assert_eq!(info.file_sig_len, 0x100);
        assert!(info.sla_pad_pss);
        assert!(info.daa_pad_pss);
        assert_eq!(info.sbc.modulus_bits, 2048);
        assert_eq!(info.sla.modulus_bits, 2048);
        assert_eq!(info.daa.modulus_bits, 2048);
    }

    #[test]
    fn rejects_truncated_auth_file() {
        let data = TRANSSION_V5_AUTH;
        assert!(inspect_auth(&data[..100]).is_err());
        assert!(read_tool_auth(&data[..100]).is_err());
        assert!(inspect_auth(b"not an auth").is_err());
    }
}
