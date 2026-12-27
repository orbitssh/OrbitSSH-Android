use std::fmt;
use std::num::NonZeroU32;

use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hkdf::{KeyType, Salt, HKDF_SHA256};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::OrbitCoreError;

const ACCOUNT_PBKDF2_ITERATIONS: u32 = 210_000;
const DEFAULT_VAULT_PBKDF2_ITERATIONS: u32 = 600_000;
const MIN_VAULT_PBKDF2_ITERATIONS: u32 = 100_000;
const MAX_VAULT_PBKDF2_ITERATIONS: u32 = 5_000_000;
const AES_KEY_LEN: usize = 32;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const SALT_LEN: usize = 32;
const MAX_PASSWORD_BYTES: usize = 4096;
const MAX_TEAM_VAULT_B64_LEN: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, uniffi::Record)]
pub struct EncryptedPersonalBlob {
    pub iv_b64: String,
    pub salt_b64: String,
    pub kdf: String,
    pub kdf_iterations: u32,
    pub payload_b64: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedTeamIdentity {
    pub public_key_b64: String,
    pub enc_private_key_b64: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DecryptedTeamHostSummary {
    pub id: String,
    pub label: String,
    pub address: String,
    pub port: u16,
    pub username: String,
    pub protocol: String,
    pub has_credential: bool,
}

#[derive(Clone, uniffi::Record)]
pub struct DecryptedTeamHostSecret {
    pub username: String,
    pub password_utf8: Option<Vec<u8>>,
    pub private_key_utf8: Option<Vec<u8>>,
}

impl fmt::Debug for DecryptedTeamHostSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptedTeamHostSecret")
            .field("username", &self.username)
            .field(
                "password_utf8",
                &self.password_utf8.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "private_key_utf8",
                &self.private_key_utf8.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

struct HkdfLen32;

impl KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        AES_KEY_LEN
    }
}

fn normalize_email(email: &str) -> Result<String, OrbitCoreError> {
    let trimmed = email.trim().to_lowercase();
    if trimmed.is_empty() || trimmed.len() > 254 || !trimmed.contains('@') {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Invalid email address".to_string(),
        });
    }
    Ok(trimmed)
}

fn validate_password_bytes(password: &[u8]) -> Result<(), OrbitCoreError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Password length must be between 1 and 4096 bytes".to_string(),
        });
    }
    Ok(())
}

fn decode_strict_base64(input: &str, err_detail: &str) -> Result<Vec<u8>, OrbitCoreError> {
    if input.is_empty() {
        return Err(OrbitCoreError::Crypto {
            detail: err_detail.to_string(),
        });
    }
    let decoded = BASE64
        .decode(input)
        .map_err(|_| OrbitCoreError::Crypto {
            detail: err_detail.to_string(),
        })?;
    if BASE64.encode(&decoded) != input {
        return Err(OrbitCoreError::Crypto {
            detail: err_detail.to_string(),
        });
    }
    Ok(decoded)
}

fn derive_pbkdf2_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; AES_KEY_LEN]>, OrbitCoreError> {
    let non_zero = NonZeroU32::new(iterations).ok_or_else(|| OrbitCoreError::InvalidInput {
        detail: "PBKDF2 iterations must be positive".to_string(),
    })?;
    let mut out = Zeroizing::new([0u8; AES_KEY_LEN]);
    pbkdf2::derive(PBKDF2_HMAC_SHA256, non_zero, salt, password, &mut *out);
    Ok(out)
}

fn derive_account_key(
    password: &[u8],
    email: &str,
    purpose: &str,
) -> Result<Zeroizing<[u8; AES_KEY_LEN]>, OrbitCoreError> {
    validate_password_bytes(password)?;
    let norm_email = normalize_email(email)?;
    let salt = format!("{purpose}:{norm_email}");
    derive_pbkdf2_sha256(password, salt.as_bytes(), ACCOUNT_PBKDF2_ITERATIONS)
}

fn derive_personal_vault_key(
    password: &[u8],
    salt: &[u8],
    kdf: &str,
    kdf_iterations: Option<u32>,
) -> Result<Zeroizing<[u8; AES_KEY_LEN]>, OrbitCoreError> {
    validate_password_bytes(password)?;
    if salt.len() < 16 {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Vault KDF salt must be at least 16 bytes".to_string(),
        });
    }
    match kdf {
        "PBKDF2" => {
            let iters = kdf_iterations.unwrap_or(DEFAULT_VAULT_PBKDF2_ITERATIONS);
            if !(MIN_VAULT_PBKDF2_ITERATIONS..=MAX_VAULT_PBKDF2_ITERATIONS).contains(&iters) {
                return Err(OrbitCoreError::InvalidInput {
                    detail: format!("Unsupported PBKDF2 iteration count: {iters}"),
                });
            }
            derive_pbkdf2_sha256(password, salt, iters)
        }
        "Argon2id" => {
            let mut out = Zeroizing::new([0u8; AES_KEY_LEN]);
            Argon2::default()
                .hash_password_into(password, salt, &mut *out)
                .map_err(|e| OrbitCoreError::Crypto {
                    detail: format!("Argon2id derivation failed: {e}"),
                })?;
            Ok(out)
        }
        other => Err(OrbitCoreError::InvalidInput {
            detail: format!("Unsupported KDF algorithm: {other}"),
        }),
    }
}

fn aes_gcm_encrypt(
    key_bytes: &[u8; AES_KEY_LEN],
    nonce_bytes: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, OrbitCoreError> {
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| OrbitCoreError::Crypto {
        detail: "Failed to initialize AES-256-GCM key".to_string(),
    })?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut in_out = Vec::with_capacity(plaintext.len() + GCM_TAG_LEN);
    in_out.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| OrbitCoreError::Crypto {
            detail: "AES-256-GCM encryption failed".to_string(),
        })?;
    Ok(in_out)
}

fn aes_gcm_decrypt(
    key_bytes: &[u8; AES_KEY_LEN],
    nonce_bytes: &[u8; GCM_NONCE_LEN],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OrbitCoreError> {
    if ciphertext_with_tag.len() < GCM_TAG_LEN {
        return Err(OrbitCoreError::Crypto {
            detail: "Ciphertext shorter than authentication tag".to_string(),
        });
    }
    let unbound = UnboundKey::new(&AES_256_GCM, key_bytes).map_err(|_| OrbitCoreError::Crypto {
        detail: "Failed to initialize AES-256-GCM key".to_string(),
    })?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut buf = Zeroizing::new(ciphertext_with_tag.to_vec());
    let plain_len = key
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map_err(|_| OrbitCoreError::Crypto {
            detail: "Vault decryption failed (incorrect password or tampered ciphertext)"
                .to_string(),
        })?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Seals `plaintext` using Orbit Team format: `Base64(nonce_12 || ciphertext || tag_16)`.
fn team_seal(
    key: &[u8; AES_KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<String, OrbitCoreError> {
    let rng = SystemRandom::new();
    let mut nonce = [0u8; GCM_NONCE_LEN];
    rng.fill(&mut nonce).map_err(|_| OrbitCoreError::Crypto {
        detail: "CSPRNG failure".to_string(),
    })?;
    let cipher = aes_gcm_encrypt(key, &nonce, aad, plaintext)?;
    let mut combined = Vec::with_capacity(GCM_NONCE_LEN + cipher.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&cipher);
    Ok(BASE64.encode(combined))
}

/// Unseals `Base64(nonce_12 || ciphertext || tag_16)` using Orbit Team format.
fn team_unseal(
    key: &[u8; AES_KEY_LEN],
    ciphertext_b64: &str,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OrbitCoreError> {
    let bytes = decode_strict_base64(ciphertext_b64, "Invalid team ciphertext")?;
    if bytes.len() < GCM_NONCE_LEN + GCM_TAG_LEN {
        return Err(OrbitCoreError::Crypto {
            detail: "Team ciphertext truncated".to_string(),
        });
    }
    let mut nonce = [0u8; GCM_NONCE_LEN];
    nonce.copy_from_slice(&bytes[..GCM_NONCE_LEN]);
    aes_gcm_decrypt(key, &nonce, aad, &bytes[GCM_NONCE_LEN..])
}

fn x25519_public_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(*seed).to_bytes()
}

fn x25519_diffie_hellman(
    seed: &[u8; 32],
    peer_public: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, OrbitCoreError> {
    let shared = Zeroizing::new(MontgomeryPoint(*peer_public).mul_clamped(*seed).to_bytes());
    if shared.iter().all(|&b| b == 0) {
        return Err(OrbitCoreError::Crypto {
            detail: "Rejected low-order X25519 public key".to_string(),
        });
    }
    Ok(shared)
}

fn restore_team_identity(
    sync_key: &[u8; AES_KEY_LEN],
    public_key_b64: &str,
    enc_private_key_b64: &str,
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), OrbitCoreError> {
    let seed_vec = team_unseal(sync_key, enc_private_key_b64, &[])?;
    if seed_vec.len() != 32 {
        return Err(OrbitCoreError::Crypto {
            detail: "Invalid team X25519 seed length".to_string(),
        });
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&seed_vec);
    let derived_pub = x25519_public_from_seed(&seed);
    if BASE64.encode(derived_pub) != public_key_b64 {
        return Err(OrbitCoreError::Crypto {
            detail: "Team identity public key mismatch".to_string(),
        });
    }
    Ok((seed, derived_pub))
}

fn open_team_key(
    identity_seed: &[u8; 32],
    identity_public: &[u8; 32],
    sealed_key_b64: &str,
) -> Result<Zeroizing<[u8; AES_KEY_LEN]>, OrbitCoreError> {
    let blob = decode_strict_base64(sealed_key_b64, "Invalid sealed team key")?;
    if blob.len() != 92 {
        return Err(OrbitCoreError::Crypto {
            detail: "Unexpected sealed team key length".to_string(),
        });
    }
    let mut ephemeral_pub = [0u8; 32];
    ephemeral_pub.copy_from_slice(&blob[..32]);
    let shared = x25519_diffie_hellman(identity_seed, &ephemeral_pub)?;

    let mut info = Vec::with_capacity(16 + 32 + 32);
    info.extend_from_slice(b"orbitssh-seal-v1");
    info.extend_from_slice(&ephemeral_pub);
    info.extend_from_slice(identity_public);

    let salt = Salt::new(HKDF_SHA256, &[]);
    let prk = salt.extract(&*shared);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, HkdfLen32)
        .map_err(|_| OrbitCoreError::Crypto {
            detail: "HKDF expansion failed".to_string(),
        })?;
    let mut envelope_key = Zeroizing::new([0u8; AES_KEY_LEN]);
    okm.fill(&mut *envelope_key)
        .map_err(|_| OrbitCoreError::Crypto {
            detail: "HKDF output fill failed".to_string(),
        })?;

    let inner_b64 = BASE64.encode(&blob[32..]);
    let plain = team_unseal(&envelope_key, &inner_b64, &[])?;
    if plain.len() != AES_KEY_LEN {
        return Err(OrbitCoreError::Crypto {
            detail: "Decrypted team key is not 32 bytes".to_string(),
        });
    }
    let mut key_out = Zeroizing::new([0u8; AES_KEY_LEN]);
    key_out.copy_from_slice(&plain);
    Ok(key_out)
}

#[derive(Deserialize)]
struct RawTeamVault {
    #[serde(default)]
    hosts: Vec<RawTeamHost>,
    #[serde(default)]
    keys: Vec<RawTeamKey>,
    #[serde(default)]
    identities: Vec<RawTeamIdentity>,
    #[serde(rename = "credsProtected", default)]
    creds_protected: bool,
}

#[derive(Deserialize)]
struct RawTeamHost {
    id: Option<String>,
    label: Option<String>,
    address: Option<String>,
    username: Option<String>,
    port: Option<u32>,
    protocol: Option<String>,
    password: Option<String>,
    #[serde(rename = "keyId")]
    key_id: Option<String>,
    #[serde(rename = "identityId")]
    identity_id: Option<String>,
    #[serde(rename = "jumpHostId")]
    jump_host_id: Option<String>,
    #[serde(rename = "jumpMode")]
    jump_mode: Option<String>,
}

#[derive(Deserialize)]
struct RawTeamKey {
    id: Option<String>,
    #[serde(rename = "privatePem")]
    private_pem: Option<String>,
}

#[derive(Deserialize)]
struct RawTeamIdentity {
    id: Option<String>,
    username: Option<String>,
    password: Option<String>,
    #[serde(rename = "keyId")]
    key_id: Option<String>,
}

fn open_raw_team_vault(
    team_key: &[u8; AES_KEY_LEN],
    vault_ciphertext_b64: Option<&str>,
    vault_version: u64,
) -> Result<RawTeamVault, OrbitCoreError> {
    match vault_ciphertext_b64 {
        None if vault_version == 0 => Ok(RawTeamVault {
            hosts: Vec::new(),
            keys: Vec::new(),
            identities: Vec::new(),
            creds_protected: true,
        }),
        Some(cipher) if !cipher.is_empty() && cipher.len() <= MAX_TEAM_VAULT_B64_LEN => {
            let plain = team_unseal(team_key, cipher, &[])?;
            serde_json::from_slice::<RawTeamVault>(&plain).map_err(|e| OrbitCoreError::Crypto {
                detail: format!("Invalid team vault JSON: {e}"),
            })
        }
        _ => Err(OrbitCoreError::InvalidInput {
            detail: "Invalid or oversized team vault payload".to_string(),
        }),
    }
}

/// Derives `authKey = Base64(PBKDF2-HMAC-SHA256(password, "auth:" + email.trim().toLowerCase(), 210_000, 32))`
/// matching `orbitCloudAuth.cjs` so the raw account password never leaves the device.
#[uniffi::export]
pub fn derive_orbit_auth_key(
    email: String,
    password_utf8: Vec<u8>,
) -> Result<String, OrbitCoreError> {
    let pw = Zeroizing::new(password_utf8);
    let key = derive_account_key(&pw, &email, "auth")?;
    Ok(BASE64.encode(*key))
}

/// Computes `Base64(SHA-256(PBKDF2-HMAC-SHA256(password, salt, iterations, 32)))` matching
/// `MasterKeyConfig.verificationHash` in `EncryptionService.ts`.
#[uniffi::export]
pub fn compute_orbit_master_key_verification(
    master_password_utf8: Vec<u8>,
    salt_b64: String,
    iterations: u32,
) -> Result<String, OrbitCoreError> {
    let pw = Zeroizing::new(master_password_utf8);
    let salt = BASE64
        .decode(salt_b64.trim())
        .map_err(|_| OrbitCoreError::InvalidInput {
            detail: "Invalid Base64 salt".to_string(),
        })?;
    let key = derive_personal_vault_key(&pw, &salt, "PBKDF2", Some(iterations))?;
    let digest = Sha256::digest(*key);
    Ok(BASE64.encode(digest))
}

/// Decrypts an Orbit Cloud `SyncedFile` into its UTF-8 `SyncPayload` JSON string.
#[uniffi::export]
pub fn decrypt_orbit_personal_payload(
    master_password_utf8: Vec<u8>,
    iv_b64: String,
    salt_b64: String,
    kdf: String,
    kdf_iterations: Option<u32>,
    payload_b64: String,
) -> Result<String, OrbitCoreError> {
    let pw = Zeroizing::new(master_password_utf8);
    let salt = BASE64
        .decode(salt_b64.trim())
        .map_err(|_| OrbitCoreError::InvalidInput {
            detail: "Invalid SyncedFile salt".to_string(),
        })?;
    let iv_vec = BASE64
        .decode(iv_b64.trim())
        .map_err(|_| OrbitCoreError::InvalidInput {
            detail: "Invalid SyncedFile IV".to_string(),
        })?;
    if iv_vec.len() != GCM_NONCE_LEN {
        return Err(OrbitCoreError::InvalidInput {
            detail: format!("SyncedFile IV must be {GCM_NONCE_LEN} bytes"),
        });
    }
    let ciphertext = BASE64
        .decode(payload_b64.trim())
        .map_err(|_| OrbitCoreError::InvalidInput {
            detail: "Invalid SyncedFile ciphertext".to_string(),
        })?;

    let key = derive_personal_vault_key(&pw, &salt, kdf.trim(), kdf_iterations)?;
    let mut iv = [0u8; GCM_NONCE_LEN];
    iv.copy_from_slice(&iv_vec);
    let plain = aes_gcm_decrypt(&key, &iv, &[], &ciphertext)?;
    String::from_utf8(plain.to_vec()).map_err(|e| OrbitCoreError::Crypto {
        detail: format!("Decrypted vault payload is not valid UTF-8: {e}"),
    })
}

/// Encrypts a UTF-8 `SyncPayload` JSON string into fresh `(iv, salt, payload)` matching `EncryptionService.ts`.
#[uniffi::export]
pub fn encrypt_orbit_personal_payload(
    master_password_utf8: Vec<u8>,
    plaintext_json: String,
    kdf_iterations: Option<u32>,
) -> Result<EncryptedPersonalBlob, OrbitCoreError> {
    let pw = Zeroizing::new(master_password_utf8);
    let iters = kdf_iterations.unwrap_or(DEFAULT_VAULT_PBKDF2_ITERATIONS);
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; GCM_NONCE_LEN];
    rng.fill(&mut salt).map_err(|_| OrbitCoreError::Crypto {
        detail: "CSPRNG salt failure".to_string(),
    })?;
    rng.fill(&mut iv).map_err(|_| OrbitCoreError::Crypto {
        detail: "CSPRNG IV failure".to_string(),
    })?;

    let key = derive_personal_vault_key(&pw, &salt, "PBKDF2", Some(iters))?;
    let ciphertext = aes_gcm_encrypt(&key, &iv, &[], plaintext_json.as_bytes())?;
    Ok(EncryptedPersonalBlob {
        iv_b64: BASE64.encode(iv),
        salt_b64: BASE64.encode(salt),
        kdf: "PBKDF2".to_string(),
        kdf_iterations: iters,
        payload_b64: BASE64.encode(ciphertext),
    })
}

/// Creates a new X25519 Team identity sealed under `sync:<email>` PBKDF2-SHA256 (210k),
/// matching `createIdentity` in `orbitTeamCrypto.cjs`.
#[uniffi::export]
pub fn create_orbit_team_identity(
    email: String,
    account_password_utf8: Vec<u8>,
) -> Result<GeneratedTeamIdentity, OrbitCoreError> {
    let pw = Zeroizing::new(account_password_utf8);
    let sync_key = derive_account_key(&pw, &email, "sync")?;
    let rng = SystemRandom::new();
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill(&mut *seed).map_err(|_| OrbitCoreError::Crypto {
        detail: "CSPRNG seed failure".to_string(),
    })?;
    let pub_bytes = x25519_public_from_seed(&seed);
    let enc_private_key_b64 = team_seal(&sync_key, &*seed, &[])?;
    Ok(GeneratedTeamIdentity {
        public_key_b64: BASE64.encode(pub_bytes),
        enc_private_key_b64,
    })
}

/// Verifies that `account_password_utf8` unlocks the remote `/api/identity` X25519 keypair.
#[uniffi::export]
pub fn verify_orbit_team_identity(
    email: String,
    account_password_utf8: Vec<u8>,
    public_key_b64: String,
    enc_private_key_b64: String,
) -> Result<(), OrbitCoreError> {
    let pw = Zeroizing::new(account_password_utf8);
    let sync_key = derive_account_key(&pw, &email, "sync")?;
    let _ = restore_team_identity(&sync_key, &public_key_b64, &enc_private_key_b64)?;
    Ok(())
}

/// Decrypts an Orbit Team shared vault's non-secret host directory so the UI can display
/// Team hosts without holding decrypted host passwords or private keys in memory.
#[uniffi::export]
pub fn decrypt_orbit_team_hosts(
    email: String,
    account_password_utf8: Vec<u8>,
    identity_public_key_b64: String,
    identity_enc_private_key_b64: String,
    sealed_team_key_b64: String,
    vault_ciphertext_b64: Option<String>,
    vault_version: u64,
) -> Result<Vec<DecryptedTeamHostSummary>, OrbitCoreError> {
    let pw = Zeroizing::new(account_password_utf8);
    let sync_key = derive_account_key(&pw, &email, "sync")?;
    let (seed, my_pub) = restore_team_identity(
        &sync_key,
        &identity_public_key_b64,
        &identity_enc_private_key_b64,
    )?;
    let team_key = open_team_key(&seed, &my_pub, &sealed_team_key_b64)?;
    let vault = open_raw_team_vault(&team_key, vault_ciphertext_b64.as_deref(), vault_version)?;

    let mut out = Vec::new();
    for row in &vault.hosts {
        let Some(id) = row.id.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(address) = row.address.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(label) = row.label.as_deref() else {
            continue;
        };
        let protocol = row.protocol.as_deref().unwrap_or("ssh").to_string();
        let port = row
            .port
            .filter(|p| (1..=65535).contains(p))
            .unwrap_or(22) as u16;
        let identity = row
            .identity_id
            .as_deref()
            .and_then(|iid| vault.identities.iter().find(|i| i.id.as_deref() == Some(iid)));
        let username = identity
            .and_then(|i| i.username.as_deref())
            .filter(|u| !u.is_empty())
            .or_else(|| row.username.as_deref())
            .unwrap_or("")
            .to_string();
        let key_id = row
            .key_id
            .as_deref()
            .or_else(|| identity.and_then(|i| i.key_id.as_deref()));
        let has_key = key_id
            .and_then(|kid| vault.keys.iter().find(|k| k.id.as_deref() == Some(kid)))
            .and_then(|k| k.private_pem.as_deref())
            .is_some_and(|p| !p.is_empty());
        let has_pwd = row.password.as_deref().is_some_and(|p| !p.is_empty())
            || identity
                .and_then(|i| i.password.as_deref())
                .is_some_and(|p| !p.is_empty());

        out.push(DecryptedTeamHostSummary {
            id: id.to_string(),
            label: label.to_string(),
            address: address.to_string(),
            port,
            username,
            protocol,
            has_credential: has_key || has_pwd,
        });
    }
    Ok(out)
}

/// Unseals a single Team host's ephemeral SSH credentials right at connect time (`member`/`admin`/`owner`),
/// matching `readHostCredentials` in `orbitTeamVault.cjs`.
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn decrypt_orbit_team_host_secret(
    email: String,
    account_password_utf8: Vec<u8>,
    identity_public_key_b64: String,
    identity_enc_private_key_b64: String,
    sealed_team_key_b64: String,
    sealed_cred_key_b64: String,
    vault_ciphertext_b64: String,
    host_id: String,
) -> Result<DecryptedTeamHostSecret, OrbitCoreError> {
    let pw = Zeroizing::new(account_password_utf8);
    let sync_key = derive_account_key(&pw, &email, "sync")?;
    let (seed, my_pub) = restore_team_identity(
        &sync_key,
        &identity_public_key_b64,
        &identity_enc_private_key_b64,
    )?;
    let team_key = open_team_key(&seed, &my_pub, &sealed_team_key_b64)?;
    let cred_key = open_team_key(&seed, &my_pub, &sealed_cred_key_b64)?;
    let mut vault = open_raw_team_vault(&team_key, Some(&vault_ciphertext_b64), 1)?;

    let row = vault
        .hosts
        .iter_mut()
        .find(|h| h.id.as_deref() == Some(host_id.as_str()))
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Team host not found".to_string(),
        })?;

    let protocol = row.protocol.as_deref().unwrap_or("ssh");
    if protocol != "ssh"
        || row.jump_host_id.as_deref().is_some_and(|j| !j.is_empty())
        || row.jump_mode.as_deref() == Some("interactive")
    {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Unsupported team host protocol or interactive jump".to_string(),
        });
    }

    let open_secret = |val: Option<&String>| -> Result<Option<Vec<u8>>, OrbitCoreError> {
        let Some(s) = val.filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        if !vault.creds_protected {
            return Ok(Some(s.as_bytes().to_vec()));
        }
        let plain = team_unseal(&cred_key, s, &[])?;
        Ok(Some(plain.to_vec()))
    };

    let identity = row
        .identity_id
        .as_deref()
        .and_then(|iid| vault.identities.iter().find(|i| i.id.as_deref() == Some(iid)));
    let key_id = row
        .key_id
        .as_deref()
        .or_else(|| identity.and_then(|i| i.key_id.as_deref()));
    let key_entry = key_id.and_then(|kid| vault.keys.iter().find(|k| k.id.as_deref() == Some(kid)));

    let username = identity
        .and_then(|i| i.username.as_deref())
        .filter(|u| !u.is_empty())
        .or_else(|| row.username.as_deref())
        .unwrap_or("")
        .trim()
        .to_string();
    if username.is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Team host username is empty".to_string(),
        });
    }

    let password_utf8 = match open_secret(row.password.as_ref())? {
        Some(p) => Some(p),
        None => open_secret(identity.and_then(|i| i.password.as_ref()))?,
    };
    let private_key_utf8 = open_secret(key_entry.and_then(|k| k.private_pem.as_ref()))?;

    // Zeroize raw encrypted strings inside deserialized structs before dropping
    for k in &mut vault.keys {
        if let Some(pem) = &mut k.private_pem {
            pem.zeroize();
        }
    }

    Ok(DecryptedTeamHostSecret {
        username,
        password_utf8,
        private_key_utf8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_desktop_nodejs_auth_personal_and_team_vectors_byte_for_byte() {
        let email = "Ops@OrbitSSH.com ".to_string();
        let pass = b"Tr0ub4dor&3-Orbit!".to_vec();

        // 1. Orbit Cloud login authKey derivation (orbitCloudAuth.cjs)
        let auth_key = derive_orbit_auth_key(email.clone(), pass.clone()).unwrap();
        assert_eq!(auth_key, "ROw3tuQ1j1MrTN7gpkCnpqUAaChwT+s9whN7BWOPWno=");

        // 2. Personal Vault MasterKey verification + SyncedFile decrypt & encrypt roundtrip (EncryptionService.ts)
        let master_pass = b"MasterVault#2026".to_vec();
        let ver_hash = compute_orbit_master_key_verification(
            master_pass.clone(),
            "FxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc=".to_string(),
            600_000,
        )
        .unwrap();
        assert_eq!(ver_hash, "p9kg32FkUjBSUR93GFqMzC/dvNeTg2o1QcbQsrqKVEU=");

        let expected_json = "{\"hosts\":[{\"id\":\"h1\",\"label\":\"Node1\",\"hostname\":\"1.2.3.4\",\"username\":\"root\",\"tags\":[],\"os\":\"linux\"}],\"keys\":[],\"snippets\":[],\"syncedAt\":1700000000000}";
        let decrypted = decrypt_orbit_personal_payload(
            master_pass.clone(),
            "KioqKioqKioqKioq".to_string(),
            "FxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc=".to_string(),
            "PBKDF2".to_string(),
            Some(600_000),
            "ejcwaWClWnHNIr2rKCrifFiD48IwDRmw9HJ20/McgMXcjivB/cERd1ufJ45pdcWjfxCKcJu7CUkAMi1fppSW2yl8CIbG0+qT9IQwVs717zsooVOXkVSkTem/fqMxsusY6t1kVUTabjjj57iwaGZRGtqOfv4qXarXIAR3xEtJBBd2GEyKCT1EhOslVx06suTvmoPWabBpurk5301sLduUjWzAdR2UAQ==".to_string(),
        )
        .unwrap();
        assert_eq!(decrypted, expected_json);

        // Wrong password must fail cleanly
        assert!(decrypt_orbit_personal_payload(
            b"WrongPassword".to_vec(),
            "KioqKioqKioqKioq".to_string(),
            "FxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxcXFxc=".to_string(),
            "PBKDF2".to_string(),
            Some(600_000),
            "ejcwaWClWnHNIr2rKCrifFiD48IwDRmw9HJ20/McgMXcjivB/cERd1ufJ45pdcWjfxCKcJu7CUkAMi1fppSW2yl8CIbG0+qT9IQwVs717zsooVOXkVSkTem/fqMxsusY6t1kVUTabjjj57iwaGZRGtqOfv4qXarXIAR3xEtJBBd2GEyKCT1EhOslVx06suTvmoPWabBpurk5301sLduUjWzAdR2UAQ==".to_string(),
        )
        .is_err());

        // Encrypt & round-trip with 100k iterations
        let encrypted = encrypt_orbit_personal_payload(
            master_pass.clone(),
            expected_json.to_string(),
            Some(100_000),
        )
        .unwrap();
        let roundtrip = decrypt_orbit_personal_payload(
            master_pass,
            encrypted.iv_b64,
            encrypted.salt_b64,
            encrypted.kdf,
            Some(encrypted.kdf_iterations),
            encrypted.payload_b64,
        )
        .unwrap();
        assert_eq!(roundtrip, expected_json);

        // 3. Orbit Team X25519 envelope + Vault + Credential unseal (orbitTeamCrypto.cjs + orbitTeamVault.cjs)
        let id_pub = "4rk9813snvVEjZgXLKonW5gUqBXXDRGWJHVmgjz4ZHc=".to_string();
        let id_enc_priv = "svSFvvdaB66VtYQHFxx6VoAgE63EaN01bHocINjIII2ZHxGwRL1pYpi6AI6qsFK+KOYvN0lO0y26hck7".to_string();
        let sealed_team = "kqVSidXsldX+/zGJ4aW8kHxwR/E3Vzr90gMo0/Z9+X+lNBLB9wkaE/64wUcb4Qm0wmp3wtWvqjT9Nm4qv47CA4P6MQQUOKNyLaaFkdi/SPSCL2MWQAnt4RpkADw=".to_string();
        let sealed_cred = "JOIODEMw8a+VDQrEPJiK5sB8hJAT6m5NeKedBQNDshUProI+UMY45Se9y6wK1eN+ST3mnlzAtLmq0WEyGChA3j27xrO62xo6SYqr/hZSTuuDA6baVxgrHinJDHI=".to_string();
        let vault_cipher = "Wcn9Vj8gI9fO1ViFdVQsj2zLOZ7RMgW0KFT3JU6u1qLofNBsLIMIYRRop8A6gxfvOCDvqgu0WGo8FGBnHNBwXZYsd5xY3+HTrEUR5+9tFvglUa7Cd20XXk2DJdu7gkz0T1YCtaeYbg+pYH4U2/dFPy+KH3FTU1Qq0UHYcLuPN6FmwRmSLyLRWjoMH2rQyLAmXMptonMn5ZswzXgiYZZlwvQBVNt+rkIILRrEznL+f3qjNIolwSRDdu3ZfzGqvRt+OzMkMmiRJ8K6tsBhlXGSwuyeL5c0amGFowz6XwJJKwVRdiD+MOJAvlu5YMOm15InRItE62BGDGBRKcohH3B/HAiss2F9Z1UNHguDtObXtwVXZ8Vq72sOL4oVm5ifbHzORy12I0oyXw1xyI6i2q9huNBwzmgoJq9dmALGPKwGDVJIosCNJ3bRBus0mblfYBaoTOpdiFmFAzAy+6xdaZTwDDFa59szz+oAIrIjj22jyeKLJ2CR1XXt".to_string();

        verify_orbit_team_identity(
            email.clone(),
            pass.clone(),
            id_pub.clone(),
            id_enc_priv.clone(),
        )
        .unwrap();

        let hosts = decrypt_orbit_team_hosts(
            email.clone(),
            pass.clone(),
            id_pub.clone(),
            id_enc_priv.clone(),
            sealed_team.clone(),
            Some(vault_cipher.clone()),
            1,
        )
        .unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].label, "Prod-API");
        assert_eq!(hosts[0].address, "10.0.1.8");
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].username, "ubuntu");
        assert!(hosts[0].has_credential);

        let secret = decrypt_orbit_team_host_secret(
            email,
            pass,
            id_pub,
            id_enc_priv,
            sealed_team,
            sealed_cred,
            vault_cipher,
            hosts[0].id.clone(),
        )
        .unwrap();
        assert_eq!(secret.username, "ubuntu");
        assert_eq!(
            secret.password_utf8.as_deref(),
            Some(b"s3cr3t-host-password".as_slice())
        );
        assert!(secret.private_key_utf8.is_none());
    }
}
