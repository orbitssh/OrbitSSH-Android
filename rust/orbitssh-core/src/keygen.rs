use std::fmt;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::OrbitCoreError;

#[derive(Clone, uniffi::Record)]
pub struct GeneratedSshKey {
    pub algorithm: String,
    /// Raw UTF-8 OpenSSH private key PEM bytes so callers can encrypt & zeroize without JVM Strings.
    pub private_key_openssh: Vec<u8>,
    pub public_key_openssh: String,
    pub fingerprint_sha256: String,
}

impl fmt::Debug for GeneratedSshKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSshKey")
            .field("algorithm", &self.algorithm)
            .field("private_key_openssh", &"<redacted>")
            .field("public_key_openssh", &self.public_key_openssh)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .finish()
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ImportedSshKeyInfo {
    pub algorithm: String,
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
        .map_err(|e| OrbitCoreError::Crypto {
            detail: e.to_string(),
        })?;
    if !clean_comment.is_empty() {
        private_key.set_comment(clean_comment);
    }

    let openssh_doc = private_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| OrbitCoreError::Crypto {
            detail: e.to_string(),
        })?;
    let private_key_openssh = openssh_doc.as_bytes().to_vec();
    drop(openssh_doc);

    let public_key = private_key.public_key();
    let public_key_openssh = public_key.to_openssh().map_err(|e| OrbitCoreError::Crypto {
        detail: e.to_string(),
    })?;
    let fingerprint_sha256 = public_key.fingerprint(HashAlg::Sha256).to_string();

    Ok(GeneratedSshKey {
        algorithm: "ssh-ed25519".to_string(),
        private_key_openssh,
        public_key_openssh,
        fingerprint_sha256,
    })
}

#[uniffi::export]
pub fn inspect_private_key(
    pem_utf8: Vec<u8>,
    passphrase_utf8: Option<Vec<u8>>,
) -> Result<ImportedSshKeyInfo, OrbitCoreError> {
    let pem_bytes = Zeroizing::new(pem_utf8);
    let pem_str = std::str::from_utf8(&pem_bytes).map_err(|_| OrbitCoreError::InvalidInput {
        detail: "Private key is not valid UTF-8 PEM".to_string(),
    })?;
    let pass_bytes = passphrase_utf8.map(Zeroizing::new);
    let pass_str = match pass_bytes.as_ref() {
        Some(b) => Some(
            std::str::from_utf8(b).map_err(|_| OrbitCoreError::InvalidInput {
                detail: "Passphrase is not valid UTF-8".to_string(),
            })?,
        ),
        None => None,
    };

    let parsed = decode_secret_key(pem_str, pass_str).map_err(|e| OrbitCoreError::Crypto {
        detail: format!("Invalid or encrypted private key: {e}"),
    })?;
    let pub_key = parsed.public_key();
    let public_key_openssh = pub_key.to_openssh().map_err(|e| OrbitCoreError::Crypto {
        detail: e.to_string(),
    })?;
    Ok(ImportedSshKeyInfo {
        algorithm: pub_key.algorithm().to_string(),
        public_key_openssh,
        fingerprint_sha256: pub_key.fingerprint(HashAlg::Sha256).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_inspects_valid_ed25519_openssh_keypair() {
        let key = generate_ed25519_key("android@orbitssh".to_string()).expect("keygen failed");
        assert_eq!(key.algorithm, "ssh-ed25519");
        let pem_str = std::str::from_utf8(&key.private_key_openssh).unwrap();
        assert!(pem_str.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(key.public_key_openssh.starts_with("ssh-ed25519 "));
        assert!(key.fingerprint_sha256.starts_with("SHA256:"));
        assert!(format!("{key:?}").contains("<redacted>"));

        let inspected =
            inspect_private_key(key.private_key_openssh.clone(), None).expect("inspect failed");
        assert_eq!(inspected.fingerprint_sha256, key.fingerprint_sha256);
        assert_eq!(inspected.public_key_openssh, key.public_key_openssh);
    }
}
