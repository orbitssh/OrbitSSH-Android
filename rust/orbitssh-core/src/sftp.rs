use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use uuid::Uuid;

use crate::OrbitCoreError;

const MAX_PATH_LEN: usize = 4096;

#[derive(Debug, Clone, uniffi::Record)]
pub struct SftpEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: u32,
}

#[uniffi::export]
pub fn validate_remote_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_LEN
        && !path.chars().any(|c| c.is_control() || c == '\0')
}

#[uniffi::export]
pub fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 255
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(|c| c.is_control() || c == '\0')
}

pub fn atomic_temp_path(target_path: &str) -> Result<String, OrbitCoreError> {
    if !validate_remote_path(target_path) {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Invalid remote path".to_string(),
        });
    }
    let trimmed = target_path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Target path cannot be root".to_string(),
        });
    }
    let (parent, name) = match trimmed.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((p, n)) => (p, n),
        None => (".", trimmed),
    };
    if !is_safe_filename(name) {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Unsafe target filename".to_string(),
        });
    }
    let temp_name = format!(".orbitssh-{}.partial", Uuid::new_v4());
    if parent == "/" {
        Ok(format!("/{temp_name}"))
    } else if parent == "." {
        Ok(temp_name)
    } else {
        Ok(format!("{parent}/{temp_name}"))
    }
}

fn join_child_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", parent.trim_end_matches('/'), name)
    }
}

#[derive(uniffi::Object)]
pub struct OrbitSftpSession {
    runtime: Arc<Runtime>,
    session: Arc<SftpSession>,
}

impl OrbitSftpSession {
    pub(crate) fn new(runtime: Arc<Runtime>, session: SftpSession) -> Self {
        Self {
            runtime,
            session: Arc::new(session),
        }
    }
}

#[uniffi::export]
impl OrbitSftpSession {
    pub fn list_dir(&self, path: String) -> Result<Vec<SftpEntryInfo>, OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid directory path".to_string(),
            });
        }
        let session = self.session.clone();
        self.runtime.block_on(async move {
            let entries = session
                .read_dir(path.clone())
                .await
                .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })?;
            let mut result = Vec::new();
            for entry in entries {
                let name = entry.file_name();
                if !is_safe_filename(&name) {
                    continue;
                }
                let meta = entry.metadata();
                let is_dir = meta.is_dir();
                let size = meta.size.unwrap_or(0);
                let permissions = meta.permissions.unwrap_or(0);
                result.push(SftpEntryInfo {
                    path: join_child_path(&path, &name),
                    name,
                    is_dir,
                    size,
                    permissions,
                });
            }
            result.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
            Ok(result)
        })
    }

    pub fn read_file_text(&self, path: String, max_bytes: u64) -> Result<String, OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid file path".to_string(),
            });
        }
        let limit = max_bytes.min(10 * 1024 * 1024) as usize;
        let session = self.session.clone();
        self.runtime.block_on(async move {
            let mut file = session
                .open(path)
                .await
                .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })?;
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = file
                    .read(&mut chunk)
                    .await
                    .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > limit {
                    return Err(OrbitCoreError::InvalidInput {
                        detail: "File exceeds editor size limit".to_string(),
                    });
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            String::from_utf8(buf).map_err(|e| OrbitCoreError::Sftp {
                detail: format!("File is not valid UTF-8: {e}"),
            })
        })
    }

    pub fn write_file_atomic(
        &self,
        path: String,
        content: Vec<u8>,
    ) -> Result<(), OrbitCoreError> {
        let temp_path = atomic_temp_path(&path)?;
        let session = self.session.clone();
        self.runtime.block_on(async move {
            let mut file = session
                .open_with_flags(
                    temp_path.clone(),
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                )
                .await
                .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })?;

            let write_res = async {
                file.write_all(&content).await?;
                file.flush().await?;
                file.shutdown().await?;
                Ok::<(), std::io::Error>(())
            }
            .await;

            if let Err(e) = write_res {
                let _ = session.remove_file(temp_path).await;
                return Err(OrbitCoreError::Sftp { detail: e.to_string() });
            }

            if let Err(e) = session.rename(temp_path.clone(), path).await {
                let _ = session.remove_file(temp_path).await;
                return Err(OrbitCoreError::Sftp { detail: e.to_string() });
            }
            Ok(())
        })
    }

    pub fn mkdir(&self, path: String) -> Result<(), OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid directory path".to_string(),
            });
        }
        let session = self.session.clone();
        self.runtime.block_on(async move {
            session
                .create_dir(path)
                .await
                .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })
        })
    }

    pub fn remove_file(&self, path: String) -> Result<(), OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid file path".to_string(),
            });
        }
        let session = self.session.clone();
        self.runtime.block_on(async move {
            session
                .remove_file(path)
                .await
                .map_err(|e| OrbitCoreError::Sftp { detail: e.to_string() })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_paths_and_filenames() {
        assert!(validate_remote_path("/etc/nginx/conf.d"));
        assert!(!validate_remote_path(""));
        assert!(!validate_remote_path("/etc/bad\npath"));
        assert!(is_safe_filename("nginx.conf"));
        assert!(!is_safe_filename(".."));
        assert!(!is_safe_filename("."));
        assert!(!is_safe_filename("a/b"));
        assert!(!is_safe_filename("a\\b"));
    }

    #[test]
    fn derives_sibling_atomic_temp_path() {
        let tmp = atomic_temp_path("/etc/nginx/nginx.conf").unwrap();
        assert!(tmp.starts_with("/etc/nginx/.orbitssh-"));
        assert!(tmp.ends_with(".partial"));

        let root_tmp = atomic_temp_path("/test.txt").unwrap();
        assert!(root_tmp.starts_with("/.orbitssh-"));
        assert!(root_tmp.ends_with(".partial"));

        assert!(atomic_temp_path("/").is_err());
        assert!(atomic_temp_path("/etc/..").is_err());
    }
}
