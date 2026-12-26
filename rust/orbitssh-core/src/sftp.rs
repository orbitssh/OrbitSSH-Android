use std::sync::Arc;

use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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

pub fn sibling_hidden_path(target_path: &str, suffix: &str) -> Result<String, OrbitCoreError> {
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
    let temp_name = format!(".orbitssh-{}.{suffix}", Uuid::new_v4());
    if parent == "/" {
        Ok(format!("/{temp_name}"))
    } else if parent == "." {
        Ok(temp_name)
    } else {
        Ok(format!("{parent}/{temp_name}"))
    }
}

pub fn atomic_temp_path(target_path: &str) -> Result<String, OrbitCoreError> {
    sibling_hidden_path(target_path, "partial")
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
    session: Arc<SftpSession>,
}

impl OrbitSftpSession {
    pub(crate) fn new(session: SftpSession) -> Self {
        Self {
            session: Arc::new(session),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl OrbitSftpSession {
    pub async fn list_dir(&self, path: String) -> Result<Vec<SftpEntryInfo>, OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid directory path".to_string(),
            });
        }
        let entries = self
            .session
            .read_dir(path.clone())
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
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
    }

    pub async fn read_file_text(
        &self,
        path: String,
        max_bytes: u64,
    ) -> Result<String, OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid file path".to_string(),
            });
        }
        let limit = max_bytes.min(10 * 1024 * 1024) as usize;
        let mut file = self
            .session
            .open(path)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = file
                .read(&mut chunk)
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })?;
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
    }

    /// Writes `content` to a sibling `.partial` file, preserves existing file permissions when
    /// available, and atomically replaces `path` via `posix-rename@openssh.com` (falling back to
    /// safe backup-swap rename on legacy SFTP v3 servers that lack `posix-rename`).
    pub async fn write_file_atomic(
        &self,
        path: String,
        content: Vec<u8>,
    ) -> Result<(), OrbitCoreError> {
        let temp_path = atomic_temp_path(&path)?;
        let existing_meta = self.session.metadata(path.clone()).await.ok();
        let existing_perms = existing_meta
            .as_ref()
            .and_then(|m| m.permissions)
            .map(|p| p & 0o7777);

        let initial_attrs = FileAttributes {
            permissions: existing_perms,
            ..Default::default()
        };

        let mut file = self
            .session
            .open_with_flags_and_attributes(
                temp_path.clone(),
                OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                initial_attrs,
            )
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;

        let write_res = async {
            file.write_all(&content).await?;
            file.flush().await?;
            file.shutdown().await?;
            Ok::<(), std::io::Error>(())
        }
        .await;

        if let Err(e) = write_res {
            let _ = self.session.remove_file(temp_path).await;
            return Err(OrbitCoreError::Sftp {
                detail: e.to_string(),
            });
        }

        if let Some(perms) = existing_perms {
            let _ = self
                .session
                .set_metadata(
                    temp_path.clone(),
                    FileAttributes {
                        permissions: Some(perms),
                        ..Default::default()
                    },
                )
                .await;
        }

        // Primary path: atomic POSIX rename (`posix-rename@openssh.com` v1)
        match self
            .session
            .posix_rename(temp_path.clone(), path.clone())
            .await
        {
            Ok(true) => return Ok(()),
            Ok(false) => {
                // Server does not advertise `posix-rename@openssh.com`; fall back below.
            }
            Err(e) => {
                let _ = self.session.remove_file(temp_path).await;
                return Err(OrbitCoreError::Sftp {
                    detail: e.to_string(),
                });
            }
        }

        // Fallback for legacy SFTP v3 servers without `posix-rename@openssh.com`
        if self
            .session
            .rename(temp_path.clone(), path.clone())
            .await
            .is_ok()
        {
            return Ok(());
        }

        if existing_meta.is_some() {
            let backup_path = sibling_hidden_path(&path, "bak")?;
            if let Err(e) = self
                .session
                .rename(path.clone(), backup_path.clone())
                .await
            {
                let _ = self.session.remove_file(temp_path).await;
                return Err(OrbitCoreError::Sftp {
                    detail: e.to_string(),
                });
            }
            match self.session.rename(temp_path.clone(), path.clone()).await {
                Ok(()) => {
                    let _ = self.session.remove_file(backup_path).await;
                    return Ok(());
                }
                Err(e) => {
                    let _ = self.session.rename(backup_path, path).await;
                    let _ = self.session.remove_file(temp_path).await;
                    return Err(OrbitCoreError::Sftp {
                        detail: e.to_string(),
                    });
                }
            }
        }

        let _ = self.session.remove_file(temp_path).await;
        Err(OrbitCoreError::Sftp {
            detail: "Failed to replace remote target file".to_string(),
        })
    }

    pub async fn mkdir(&self, path: String) -> Result<(), OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid directory path".to_string(),
            });
        }
        self.session
            .create_dir(path)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }

    pub async fn remove_file(&self, path: String) -> Result<(), OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid file path".to_string(),
            });
        }
        self.session
            .remove_file(path)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use bytes::Bytes;
    use russh_sftp::extensions;
    use russh_sftp::protocol::{Attrs, Handle, Packet, Status, StatusCode, Version};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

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

    #[derive(Default)]
    struct MemFs {
        files: HashMap<String, (Vec<u8>, u32)>,
        handles: HashMap<Vec<u8>, String>,
        posix_rename_calls: usize,
    }

    fn spawn_mock_sftp_server(mut stream: DuplexStream, advertise_posix_rename: bool) -> Arc<Mutex<MemFs>> {
        let fs = Arc::new(Mutex::new(MemFs::default()));
        let fs_ref = fs.clone();
        tokio::spawn(async move {
            loop {
                let Ok(len) = stream.read_u32().await else {
                    break;
                };
                let mut body = vec![0u8; len as usize];
                if stream.read_exact(&mut body).await.is_err() {
                    break;
                }
                let mut bytes_buf = Bytes::from(body);
                let pkt = Packet::try_from(&mut bytes_buf).unwrap();

                let reply: Packet = {
                    let mut state = fs_ref.lock().unwrap();
                    match pkt {
                        Packet::Init(_) => {
                            let mut v = Version::new();
                            if advertise_posix_rename {
                                v.extensions
                                    .insert(extensions::POSIX_RENAME.to_string(), "1".to_string());
                            }
                            v.into()
                        }
                        Packet::Stat(stat) => match state.files.get(&stat.path) {
                            Some((data, mode)) => Attrs {
                                id: stat.id,
                                attrs: FileAttributes {
                                    size: Some(data.len() as u64),
                                    permissions: Some(*mode),
                                    ..Default::default()
                                },
                            }
                            .into(),
                            None => Status {
                                id: stat.id,
                                status_code: StatusCode::NoSuchFile,
                                error_message: "not found".into(),
                                language_tag: "en".into(),
                            }
                            .into(),
                        },
                        Packet::Open(open) => {
                            let mode = open.attrs.permissions.unwrap_or(0o600);
                            state
                                .files
                                .insert(open.filename.clone(), (Vec::new(), mode));
                            let h = format!("h-{}", open.id);
                            state.handles.insert(h.as_bytes().to_vec(), open.filename);
                            Handle {
                                id: open.id,
                                handle: h.into(),
                            }
                            .into()
                        }
                        Packet::Write(w) => {
                            let path = state.handles.get(w.handle.as_bytes()).unwrap().clone();
                            let entry = state.files.get_mut(&path).unwrap();
                            let off = w.offset as usize;
                            if entry.0.len() < off + w.data.len() {
                                entry.0.resize(off + w.data.len(), 0);
                            }
                            entry.0[off..off + w.data.len()].copy_from_slice(&w.data);
                            Status {
                                id: w.id,
                                status_code: StatusCode::Ok,
                                error_message: "ok".into(),
                                language_tag: "en".into(),
                            }
                            .into()
                        }
                        Packet::Close(c) => {
                            state.handles.remove(c.handle.as_bytes());
                            Status {
                                id: c.id,
                                status_code: StatusCode::Ok,
                                error_message: "ok".into(),
                                language_tag: "en".into(),
                            }
                            .into()
                        }
                        Packet::SetStat(ss) => {
                            if let (Some(entry), Some(p)) =
                                (state.files.get_mut(&ss.path), ss.attrs.permissions)
                            {
                                entry.1 = p;
                            }
                            Status {
                                id: ss.id,
                                status_code: StatusCode::Ok,
                                error_message: "ok".into(),
                                language_tag: "en".into(),
                            }
                            .into()
                        }
                        Packet::Extended(ext) if ext.request == extensions::POSIX_RENAME => {
                            state.posix_rename_calls += 1;
                            // Parse two SFTP strings from ext.data: oldpath, newpath
                            let d = &ext.data;
                            let l1 = u32::from_be_bytes(d[0..4].try_into().unwrap()) as usize;
                            let oldp = std::str::from_utf8(&d[4..4 + l1]).unwrap().to_string();
                            let o2 = 4 + l1;
                            let l2 = u32::from_be_bytes(d[o2..o2 + 4].try_into().unwrap()) as usize;
                            let newp =
                                std::str::from_utf8(&d[o2 + 4..o2 + 4 + l2]).unwrap().to_string();
                            let val = state.files.remove(&oldp).unwrap();
                            state.files.insert(newp, val);
                            Status {
                                id: ext.id,
                                status_code: StatusCode::Ok,
                                error_message: "ok".into(),
                                language_tag: "en".into(),
                            }
                            .into()
                        }
                        Packet::Rename(r) => {
                            // Standard SFTP v3 behavior: FAILS when destination already exists!
                            if state.files.contains_key(&r.newpath) {
                                Status {
                                    id: r.id,
                                    status_code: StatusCode::Failure,
                                    error_message: "destination exists".into(),
                                    language_tag: "en".into(),
                                }
                                .into()
                            } else if let Some(val) = state.files.remove(&r.oldpath) {
                                state.files.insert(r.newpath, val);
                                Status {
                                    id: r.id,
                                    status_code: StatusCode::Ok,
                                    error_message: "ok".into(),
                                    language_tag: "en".into(),
                                }
                                .into()
                            } else {
                                Status {
                                    id: r.id,
                                    status_code: StatusCode::NoSuchFile,
                                    error_message: "no source".into(),
                                    language_tag: "en".into(),
                                }
                                .into()
                            }
                        }
                        Packet::Remove(rm) => {
                            state.files.remove(&rm.filename);
                            Status {
                                id: rm.id,
                                status_code: StatusCode::Ok,
                                error_message: "ok".into(),
                                language_tag: "en".into(),
                            }
                            .into()
                        }
                        other => panic!("unexpected packet in test: {other:?}"),
                    }
                };
                let encoded = Bytes::try_from(reply).unwrap();
                if stream.write_all(&encoded).await.is_err() {
                    break;
                }
            }
        });
        fs
    }

    #[tokio::test]
    async fn atomic_write_overwrites_existing_file_via_openssh_posix_rename_and_keeps_mode() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let fs = spawn_mock_sftp_server(server_io, true);
        fs.lock()
            .unwrap()
            .files
            .insert("/etc/app.conf".to_string(), (b"old=1\n".to_vec(), 0o100640));

        let raw = SftpSession::new(client_io).await.unwrap();
        let sftp = OrbitSftpSession::new(raw);
        sftp.write_file_atomic("/etc/app.conf".to_string(), b"new=2\n".to_vec())
            .await
            .expect("posix-rename atomic overwrite should succeed");

        let state = fs.lock().unwrap();
        assert_eq!(state.posix_rename_calls, 1);
        assert_eq!(state.files.len(), 1, "no leftover .partial files");
        let (content, perms) = state.files.get("/etc/app.conf").unwrap();
        assert_eq!(content, b"new=2\n");
        assert_eq!(perms & 0o777, 0o640);
    }

    #[tokio::test]
    async fn atomic_write_overwrites_existing_file_on_legacy_sftp_v3_without_posix_rename() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let fs = spawn_mock_sftp_server(server_io, false);
        fs.lock()
            .unwrap()
            .files
            .insert("/etc/app.conf".to_string(), (b"old=1\n".to_vec(), 0o100755));

        let raw = SftpSession::new(client_io).await.unwrap();
        let sftp = OrbitSftpSession::new(raw);
        sftp.write_file_atomic("/etc/app.conf".to_string(), b"legacy=ok\n".to_vec())
            .await
            .expect("legacy SFTP v3 backup-swap overwrite should succeed");

        let state = fs.lock().unwrap();
        assert_eq!(state.posix_rename_calls, 0);
        assert_eq!(state.files.len(), 1, "no leftover .partial or .bak files");
        let (content, perms) = state.files.get("/etc/app.conf").unwrap();
        assert_eq!(content, b"legacy=ok\n");
        assert_eq!(perms & 0o777, 0o755);
    }
}
