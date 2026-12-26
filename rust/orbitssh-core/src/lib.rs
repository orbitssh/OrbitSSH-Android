pub mod host_key;
pub mod keygen;
pub mod sftp;
pub mod ssh;

pub use host_key::{
    format_sha256_fingerprint, HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback,
};
pub use keygen::{
    generate_ed25519_key, inspect_private_key, GeneratedSshKey, ImportedSshKeyInfo,
};
pub use sftp::{is_safe_filename, validate_remote_path, OrbitSftpSession, SftpEntryInfo};
pub use ssh::{
    OrbitPortForward, OrbitSshClient, OrbitSshSession, SshAuthMethod, SshConnectConfig,
    TerminalOutputListener,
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
