use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey};

use crate::OrbitCoreError;

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedSshKey {
    pub algorithm: String,
    pub private_key_openssh: String,
    pub public_key_openssh: String,
    pub fingerprint_sha256: String,
}

#[uniffi::export]
pub fn generate_ed25519_key(comment: String) -> Result<GeneratedSshKey, OrbitCoreError> {
    let clean_comment = comment
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string();

    let mut private_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
        .map_err(|e| OrbitCoreError::Crypto { detail: e.to_string() })?;
    if !clean_comment.is_empty() {
        private_key.set_comment(clean_comment);
    }

    let private_key_openssh = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| OrbitCoreError::Crypto { detail: e.to_string() })?
        .to_string();

    let public_key = private_key.public_key();
    let public_key_openssh = public_key
        .to_openssh()
        .map_err(|e| OrbitCoreError::Crypto { detail: e.to_string() })?;
    let fingerprint_sha256 = public_key.fingerprint(HashAlg::Sha256).to_string();

    Ok(GeneratedSshKey {
        algorithm: "ssh-ed25519".to_string(),
        private_key_openssh,
        public_key_openssh,
        fingerprint_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_ed25519_openssh_keypair() {
        let key = generate_ed25519_key("android@orbitssh".to_string()).expect("keygen failed");
        assert_eq!(key.algorithm, "ssh-ed25519");
        assert!(key.private_key_openssh.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(key.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(key.fingerprint_sha256.starts_with("SHA256:"));

        let reparsed = russh::keys::decode_secret_key(&key.private_key_openssh, None)
            .expect("private key should parse back");
        assert_eq!(
            reparsed.public_key().fingerprint(HashAlg::Sha256).to_string(),
            key.fingerprint_sha256
        );
    }
}
