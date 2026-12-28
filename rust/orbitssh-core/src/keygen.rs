use std::fmt;

use russh::keys::ssh_key::{EcdsaCurve, LineEnding};
use russh::keys::{decode_secret_key, Algorithm, HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::OrbitCoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SshKeyGenAlgorithm {
    Ed25519,
    EcdsaP256,
    Rsa,
}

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
pub fn generate_ssh_key(
    algorithm: SshKeyGenAlgorithm,
    comment: String,
) -> Result<GeneratedSshKey, OrbitCoreError> {
    let clean_comment = comment
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_string();

    let (ssh_alg, alg_label) = match algorithm {
        SshKeyGenAlgorithm::Ed25519 => (Algorithm::Ed25519, "ssh-ed25519"),
        SshKeyGenAlgorithm::EcdsaP256 => (
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            "ecdsa-sha2-nistp256",
        ),
        SshKeyGenAlgorithm::Rsa => (Algorithm::Rsa { hash: None }, "ssh-rsa"),
    };

    let mut private_key =
        PrivateKey::random(&mut rand::rng(), ssh_alg).map_err(|e| OrbitCoreError::Crypto {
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
        algorithm: alg_label.to_string(),
        private_key_openssh,
        public_key_openssh,
        fingerprint_sha256,
    })
}

#[uniffi::export]
pub fn generate_ed25519_key(comment: String) -> Result<GeneratedSshKey, OrbitCoreError> {
    generate_ssh_key(SshKeyGenAlgorithm::Ed25519, comment)
}

#[uniffi::export]
pub fn inspect_private_key(
    pem_utf8: Vec<u8>,
    passphrase_utf8: Option<Vec<u8>>,
) -> Result<ImportedSshKeyInfo, OrbitCoreError> {
    let pem_zero = Zeroizing::new(pem_utf8);
    let pem_str = std::str::from_utf8(&pem_zero).map_err(|_| OrbitCoreError::InvalidInput {
        detail: "Private key is not valid UTF-8".to_string(),
    })?;
    let pass_zero = passphrase_utf8.map(Zeroizing::new);
    let pass_str = match pass_zero.as_ref() {
        Some(b) => Some(
            std::str::from_utf8(b).map_err(|_| OrbitCoreError::InvalidInput {
                detail: "Passphrase is not valid UTF-8".to_string(),
            })?,
        ),
        None => None,
    };

    let decoded = decode_secret_key(pem_str, pass_str).map_err(|e| OrbitCoreError::Crypto {
        detail: format!("Unable to parse private key: {e}"),
    })?;
    let pub_key = decoded.public_key();
    let public_key_openssh = pub_key.to_openssh().map_err(|e| OrbitCoreError::Crypto {
        detail: e.to_string(),
    })?;
    let fingerprint_sha256 = pub_key.fingerprint(HashAlg::Sha256).to_string();

    Ok(ImportedSshKeyInfo {
        algorithm: pub_key.algorithm().as_str().to_string(),
        public_key_openssh,
        fingerprint_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_inspects_ed25519_and_ecdsa_p256_openssh_keypairs() {
        let ed = generate_ssh_key(SshKeyGenAlgorithm::Ed25519, "android@orbitssh".to_string())
            .expect("ed25519 keygen");
        assert_eq!(ed.algorithm, "ssh-ed25519");
        let inspected_ed = inspect_private_key(ed.private_key_openssh.clone(), None).unwrap();
        assert_eq!(inspected_ed.fingerprint_sha256, ed.fingerprint_sha256);

        let ecdsa =
            generate_ssh_key(SshKeyGenAlgorithm::EcdsaP256, "ecdsa@orbitssh".to_string())
                .expect("ecdsa p256 keygen");
        assert_eq!(ecdsa.algorithm, "ecdsa-sha2-nistp256");
        let inspected_ec = inspect_private_key(ecdsa.private_key_openssh.clone(), None).unwrap();
        assert_eq!(inspected_ec.fingerprint_sha256, ecdsa.fingerprint_sha256);
    }
}
