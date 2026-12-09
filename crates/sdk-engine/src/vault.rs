//! Encrypted BIP-39 recovery phrase vault.
//!
//! Stores a copy of the wallet's BIP-39 mnemonic sealed under the user's master
//! passphrase using Argon2id (RFC 9106 second recommended profile: 64 MiB,
//! 3 iterations, 4 lanes) + AES-256-GCM with domain-separated AAD.
//!
//! Writes are atomic (`.tmp` -> `0600` permissions -> `fsync` -> rename ->
//! directory `fsync`), and all key/plaintext buffers are zeroized on drop.

use aes_gcm::{
    Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead as _, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use bip39::Mnemonic;
use rand::{RngCore as _, rngs::OsRng};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::Path;
use zeroize::Zeroizing;

use crate::error::{SdkError, SdkResult};

const FORMAT_VERSION: u32 = 1;
const VAULT_AAD: &[u8] = b"evice-wallet/seed-vault/v1";

// RFC 9106 second recommended Argon2id parameters (aligned with upstream `wallet` crate).
const MEMORY_KIB: u32 = 64 * 1024;
const ITERATIONS: u32 = 3;
const PARALLELISM: u32 = 4;

// Upper bounds on deserialized KDF parameters to guard against DoS from tampered files.
const MAX_MEMORY_KIB: u32 = 1024 * 1024;
const MAX_ITERATIONS: u32 = 64;
const MAX_PARALLELISM: u32 = 16;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct KdfParams {
    salt: [u8; SALT_LEN],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
}

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedSeedVault {
    version: u32,
    kdf: KdfParams,
    nonce: [u8; NONCE_LEN],
    ciphertext: Vec<u8>,
}

/// Encrypted recovery phrase vault persisted at `seed_vault.json`.
pub struct SeedVault;

impl SeedVault {
    /// Encrypt `mnemonic` under `password` and atomically write to `path`.
    pub fn seal_to_path(path: &Path, mnemonic: &Mnemonic, password: &str) -> SdkResult<()> {
        let plaintext = Zeroizing::new(mnemonic.to_string().into_bytes());
        Self::seal_bytes_to_path(path, &plaintext, password)
    }

    /// Encrypt a UTF-8 recovery phrase slice under `password` and atomically write to `path`.
    pub fn seal_phrase_to_path(path: &Path, phrase: &str, password: &str) -> SdkResult<()> {
        let plaintext = Zeroizing::new(phrase.as_bytes().to_vec());
        Self::seal_bytes_to_path(path, &plaintext, password)
    }

    /// Decrypt and return the recovery phrase stored at `path` using `password`.
    pub fn open_from_path(path: &Path, password: &str) -> SdkResult<Zeroizing<String>> {
        if !path.exists() {
            return Err(SdkError::SeedVaultNotFound);
        }
        if password.is_empty() {
            return Err(SdkError::InvalidPassword);
        }

        let raw = fs::read(path).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to read seed vault at {}: {}",
                path.display(),
                e
            ))
        })?;
        let vault: EncryptedSeedVault = serde_json::from_slice(&raw).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to parse seed vault at {}: {}",
                path.display(),
                e
            ))
        })?;

        if vault.version != FORMAT_VERSION {
            return Err(SdkError::Internal(anyhow::anyhow!(
                "Unsupported seed vault format version: {}",
                vault.version
            )));
        }

        let key = derive_key(password, &vault.kdf)?;
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("AES-GCM key init error: {}", e)))?;
        let nonce = Nonce::from_slice(&vault.nonce);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &vault.ciphertext,
                        aad: VAULT_AAD,
                    },
                )
                .map_err(|_| SdkError::InvalidPassword)?,
        );

        let phrase_str = std::str::from_utf8(&plaintext).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Decrypted seed vault is not valid UTF-8: {}",
                e
            ))
        })?;
        Ok(Zeroizing::new(phrase_str.to_owned()))
    }

    fn seal_bytes_to_path(path: &Path, plaintext: &[u8], password: &str) -> SdkResult<()> {
        if password.is_empty() {
            return Err(SdkError::InvalidArgument(
                "Password cannot be empty when sealing seed vault".into(),
            ));
        }
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let kdf = KdfParams {
            salt,
            memory_kib: MEMORY_KIB,
            iterations: ITERATIONS,
            parallelism: PARALLELISM,
        };
        let key = derive_key(password, &kdf)?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = Aes256Gcm::new_from_slice(&*key)
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("AES-GCM key init error: {}", e)))?;
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: VAULT_AAD,
                },
            )
            .map_err(|e| SdkError::Internal(anyhow::anyhow!("AES-GCM encryption failed: {}", e)))?;

        let vault = EncryptedSeedVault {
            version: FORMAT_VERSION,
            kdf,
            nonce: nonce_bytes,
            ciphertext,
        };
        let serialized = serde_json::to_vec_pretty(&vault).map_err(|e| {
            SdkError::Serialization(format!("Failed to serialize seed vault: {}", e))
        })?;

        atomic_write_private(path, &serialized)
    }
}

fn derive_key(password: &str, kdf: &KdfParams) -> SdkResult<Zeroizing<[u8; KEY_LEN]>> {
    if kdf.memory_kib == 0
        || kdf.memory_kib > MAX_MEMORY_KIB
        || kdf.iterations == 0
        || kdf.iterations > MAX_ITERATIONS
        || kdf.parallelism == 0
        || kdf.parallelism > MAX_PARALLELISM
    {
        return Err(SdkError::Internal(anyhow::anyhow!(
            "Seed vault KDF parameters out of safe bounds"
        )));
    }

    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_LEN),
    )
    .map_err(|e| SdkError::Internal(anyhow::anyhow!("Invalid Argon2id params: {}", e)))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password.as_bytes(), &kdf.salt, &mut *key)
        .map_err(|e| SdkError::Internal(anyhow::anyhow!("Argon2id KDF failed: {}", e)))?;
    Ok(key)
}

fn atomic_write_private(path: &Path, data: &[u8]) -> SdkResult<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to create directory {}: {}",
                parent.display(),
                e
            ))
        })?;
    }

    let tmp_path = path.with_extension("json.tmp");
    let write_res: SdkResult<()> = (|| {
        let mut file = fs::File::create(&tmp_path).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to create temporary seed vault {}: {}",
                tmp_path.display(),
                e
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let perms = fs::Permissions::from_mode(0o600);
            file.set_permissions(perms).map_err(|e| {
                SdkError::Internal(anyhow::anyhow!(
                    "Failed to set 0600 permissions on {}: {}",
                    tmp_path.display(),
                    e
                ))
            })?;
        }
        file.write_all(data).map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to write seed vault {}: {}",
                tmp_path.display(),
                e
            ))
        })?;
        file.sync_all().map_err(|e| {
            SdkError::Internal(anyhow::anyhow!(
                "Failed to sync seed vault {}: {}",
                tmp_path.display(),
                e
            ))
        })?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SdkError::Internal(anyhow::anyhow!(
            "Failed to replace seed vault {}: {}",
            path.display(),
            e
        )));
    }

    if let Some(parent) = path.parent()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    fn sample_mnemonic() -> Mnemonic {
        Mnemonic::from_str(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        )
        .unwrap()
    }

    #[test]
    fn seal_and_open_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed_vault.json");
        let mnemonic = sample_mnemonic();

        SeedVault::seal_to_path(&path, &mnemonic, "correct-horse-battery").unwrap();
        assert!(path.exists());

        let opened = SeedVault::open_from_path(&path, "correct-horse-battery").unwrap();
        assert_eq!(*opened, mnemonic.to_string());
    }

    #[test]
    fn open_rejects_wrong_password() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed_vault.json");
        let mnemonic = sample_mnemonic();

        SeedVault::seal_to_path(&path, &mnemonic, "my-secret-pass").unwrap();
        let err = SeedVault::open_from_path(&path, "wrong-pass").unwrap_err();
        assert!(matches!(err, SdkError::InvalidPassword));
    }

    #[test]
    fn open_missing_returns_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed_vault.json");

        let err = SeedVault::open_from_path(&path, "any-pass").unwrap_err();
        assert!(matches!(err, SdkError::SeedVaultNotFound));
    }

    #[test]
    fn rekey_updates_password_and_invalidates_old() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed_vault.json");
        let mnemonic = sample_mnemonic();

        SeedVault::seal_to_path(&path, &mnemonic, "old-password-123").unwrap();
        let existing = SeedVault::open_from_path(&path, "old-password-123").unwrap();
        SeedVault::seal_phrase_to_path(&path, &existing, "new-password-456").unwrap();

        let err = SeedVault::open_from_path(&path, "old-password-123").unwrap_err();
        assert!(matches!(err, SdkError::InvalidPassword));

        let opened = SeedVault::open_from_path(&path, "new-password-456").unwrap();
        assert_eq!(*opened, mnemonic.to_string());
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seed_vault.json");
        let mnemonic = sample_mnemonic();

        SeedVault::seal_to_path(&path, &mnemonic, "secret-pass").unwrap();
        let raw = fs::read(&path).unwrap();
        let mut vault: EncryptedSeedVault = serde_json::from_slice(&raw).unwrap();
        vault.ciphertext[0] ^= 0xFF;
        fs::write(&path, serde_json::to_vec(&vault).unwrap()).unwrap();

        let err = SeedVault::open_from_path(&path, "secret-pass").unwrap_err();
        assert!(matches!(err, SdkError::InvalidPassword));
    }
}
