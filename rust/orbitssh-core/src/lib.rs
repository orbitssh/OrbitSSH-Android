pub mod cloud_crypto;
pub mod cloud_sync_payload;
pub mod host_key;
pub mod keygen;
pub mod sftp;
pub mod ssh;
pub mod totp;

pub use cloud_crypto::{
    compute_orbit_master_key_verification, create_orbit_team_identity,
    decrypt_orbit_personal_payload, decrypt_orbit_team_host_secret, decrypt_orbit_team_hosts,
    derive_orbit_auth_key, encrypt_orbit_personal_payload, verify_orbit_team_identity,
    DecryptedTeamHostSecret, DecryptedTeamHostSummary, EncryptedPersonalBlob,
    GeneratedTeamIdentity,
};
pub use cloud_sync_payload::{
    merge_and_build_orbit_sync_payload, parse_orbit_sync_payload, CloudSyncForward, CloudSyncHost,
    CloudSyncKey, CloudSyncPassword, CloudSyncPin, CloudSyncSnippet, LocalVaultSyncInput,
    MergedCloudVaultOutput, ParsedCloudVault,
};
pub use host_key::{
    format_sha256_fingerprint, HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback,
};
pub use keygen::{
    generate_ed25519_key, generate_ssh_key, inspect_private_key, GeneratedSshKey,
    ImportedSshKeyInfo, SshKeyGenAlgorithm,
};
pub use sftp::{
    is_safe_filename, validate_remote_path, OrbitSftpDownload, OrbitSftpSession, OrbitSftpUpload,
    SftpEntryInfo,
};
pub use ssh::{
    KeyboardInteractiveCallback, KeyboardInteractivePrompt, OrbitPortForward, OrbitSshClient,
    OrbitSshSession, RemoteServerStats, SshAuthMethod, SshConnectConfig, TerminalOutputListener,
};
pub use totp::{
    generate_host_totp_code, normalize_host_totp_uri, parse_openssh_config, ParsedSshConfigHost,
    TotpCodeResult,
};

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum OrbitCoreError {
    #[error("Invalid input: {detail}")]
    InvalidInput { detail: String },
    #[error("Connection failed: {detail}")]
    Connection { detail: String },
    #[error("Host key rejected by user")]
    HostKeyRejected,
    #[error("Host key changed from pinned fingerprint")]
    HostKeyChanged,
    #[error("Authentication failed: {detail}")]
    Authentication { detail: String },
    #[error("Terminal error: {detail}")]
    Terminal { detail: String },
    #[error("SFTP error: {detail}")]
    Sftp { detail: String },
    #[error("Legacy SFTP server does not support atomic posix-rename")]
    SftpNonAtomicUnsupported,
    #[error("Port forward error: {detail}")]
    PortForward { detail: String },
    #[error("Crypto error: {detail}")]
    Crypto { detail: String },
    #[error("Session closed")]
    Closed,
}

#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
