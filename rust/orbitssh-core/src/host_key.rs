use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, uniffi::Record)]
pub struct HostKeyInfo {
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HostKeyDecision {
    Accept,
    Reject,
    Changed,
}

#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait HostKeyVerifierCallback: Send + Sync {
    async fn verify_host_key(&self, host: String, port: u16, info: HostKeyInfo) -> HostKeyDecision;
}

/// Formats an OpenSSH canonical SHA-256 fingerprint from encoded public key bytes.
pub fn format_sha256_fingerprint(encoded_bytes: &[u8]) -> String {
    let digest = Sha256::digest(encoded_bytes);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_uses_unpadded_base64_sha256_prefix() {
        let fp = format_sha256_fingerprint(b"orbitssh-test-key");
        assert!(fp.starts_with("SHA256:"));
        assert!(!fp.ends_with('='));
        assert_eq!(fp.len(), "SHA256:".len() + 43);
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let a = format_sha256_fingerprint(b"ssh-ed25519-sample");
        let b = format_sha256_fingerprint(b"ssh-ed25519-sample");
        let c = format_sha256_fingerprint(b"ssh-ed25519-other");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
