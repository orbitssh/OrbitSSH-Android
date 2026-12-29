use std::sync::Arc;

use russh_sftp::client::fs::File;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::OrbitCoreError;

const MAX_PATH_LEN: usize = 4096;
const MAX_RECURSIVE_DELETE_DEPTH: usize = 16;

#[derive(Debug, Clone, uniffi::Record)]
pub struct SftpEntryInfo {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub permissions: u32,
    pub modified_epoch_sec: Option<u64>,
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

pub fn deterministic_backup_path(target_path: &str) -> Result<String, OrbitCoreError> {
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
    let bak_name = format!(".{name}.orbitssh.bak");
    if parent == "/" {
        Ok(format!("/{bak_name}"))
    } else if parent == "." {
        Ok(bak_name)
    } else {
        Ok(format!("{parent}/{bak_name}"))
    }
}

fn join_child_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{}/{}", parent.trim_end_matches('/'), name)
    }
}

fn validate_non_root_target(path: &str) -> Result<String, OrbitCoreError> {
    if !validate_remote_path(path) {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Invalid remote path".to_string(),
        });
    }
    let normalized = path.trim_end_matches('/');
    if normalized.is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Operation cannot target root '/'".to_string(),
        });
    }
    let leaf = match normalized.rsplit_once('/') {
        Some((_, n)) => n,
        None => normalized,
    };
    if !is_safe_filename(leaf) {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Unsafe target filename".to_string(),
        });
    }
    Ok(normalized.to_string())
}

async fn copy_remote_file_verified(
    session: &SftpSession,
    src_path: &str,
    dst_path: &str,
    perms: Option<u32>,
    expected_bytes: Option<u64>,
) -> Result<u64, OrbitCoreError> {
    let mut src = session
        .open(src_path.to_string())
        .await
        .map_err(|e| OrbitCoreError::Sftp {
            detail: e.to_string(),
        })?;
    let attrs = FileAttributes {
        permissions: perms,
        ..Default::default()
    };
    let mut dst = session
        .open_with_flags_and_attributes(
            dst_path.to_string(),
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
            attrs,
        )
        .await
        .map_err(|e| OrbitCoreError::Sftp {
            detail: e.to_string(),
        })?;

    let mut copied = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = src.read(&mut buf).await.map_err(|e| OrbitCoreError::Sftp {
            detail: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        copied = copied.saturating_add(n as u64);
    }
    let _ = dst.sync_all().await;
    dst.flush().await.map_err(|e| OrbitCoreError::Sftp {
        detail: e.to_string(),
    })?;
    dst.shutdown().await.map_err(|e| OrbitCoreError::Sftp {
        detail: e.to_string(),
    })?;
    let _ = src.shutdown().await;

    if let Some(exp) = expected_bytes {
        if copied != exp {
            return Err(OrbitCoreError::Sftp {
                detail: format!("Remote copy byte count mismatch: expected {exp}, copied {copied}"),
            });
        }
    }
    Ok(copied)
}

fn is_sftp_op_unsupported(err: &russh_sftp::client::error::Error) -> bool {
    matches!(
        err,
        russh_sftp::client::error::Error::Status(st)
            if st.status_code == russh_sftp::protocol::StatusCode::OpUnsupported
    )
}

async fn finalize_atomic_replacement(
    session: &SftpSession,
    temp_path: String,
    target_path: String,
    had_existing_target: bool,
    existing_perms: Option<u32>,
    existing_size: Option<u64>,
    uploaded_bytes: u64,
    allow_legacy_overwrite: bool,
) -> Result<(), OrbitCoreError> {
    if let Some(perms) = existing_perms {
        let _ = session
            .set_metadata(
                temp_path.clone(),
                FileAttributes {
                    permissions: Some(perms),
                    ..Default::default()
                },
            )
            .await;
    }

    // 1. Primary path: true kernel-atomic POSIX rename (`posix-rename@openssh.com` v1)
    match session
        .posix_rename(temp_path.clone(), target_path.clone())
        .await
    {
        Ok(true) => return Ok(()),
        Ok(false) => {
            // Server does not advertise `posix-rename@openssh.com`; handle below.
        }
        Err(ref e) if is_sftp_op_unsupported(e) => {
            // Server advertises or accepts packet but replies SSH_FX_OP_UNSUPPORTED at runtime.
        }
        Err(e) => {
            let _ = session.remove_file(temp_path).await;
            return Err(OrbitCoreError::Sftp {
                detail: e.to_string(),
            });
        }
    }

    // 2. Brand-new file (no existing target): single-step `SSH_FXP_RENAME` is safe
    if !had_existing_target {
        if session
            .rename(temp_path.clone(), target_path.clone())
            .await
            .is_ok()
        {
            return Ok(());
        }
        // Double-check whether a concurrent file appeared at `target_path`
        if session.metadata(target_path.clone()).await.is_err() {
            let _ = session.remove_file(temp_path).await;
            return Err(OrbitCoreError::Sftp {
                detail: "Failed to rename uploaded file into destination path".to_string(),
            });
        }
    }

    // 3. Existing target on legacy SFTP v3 without `posix-rename@openssh.com`:
    //    Fail closed by default so atomic writes NEVER silently degrade!
    if !allow_legacy_overwrite {
        let _ = session.remove_file(temp_path).await;
        return Err(OrbitCoreError::SftpNonAtomicUnsupported);
    }

    // 4. User-confirmed legacy overwrite:
    //    NEVER move or unlink `target_path`! Create a verified deterministic sibling
    //    backup `.<name>.orbitssh.bak` first, then overwrite `target_path` in-place
    //    (keeping its path, inode, and ownership intact even if disconnected mid-write),
    //    verify remote length, and remove backup + temp only after full completion.
    let backup_path = deterministic_backup_path(&target_path)?;
    let _ = session.remove_file(backup_path.clone()).await;

    let hardlinked = matches!(
        session
            .hardlink(target_path.clone(), backup_path.clone())
            .await,
        Ok(true)
    );
    if !hardlinked {
        if let Err(e) = copy_remote_file_verified(
            session,
            &target_path,
            &backup_path,
            existing_perms,
            existing_size,
        )
        .await
        {
            let _ = session.remove_file(backup_path).await;
            let _ = session.remove_file(temp_path).await;
            return Err(e);
        }
    }

    // Copy already-uploaded `temp_path` into `target_path` in-place without ever unlinking `target_path`.
    // Note: if the connection drops mid-write here, we intentionally leave BOTH `backup_path`
    // (complete original file) and `target_path` (at its original path) intact for safe recovery.
    copy_remote_file_verified(
        session,
        &temp_path,
        &target_path,
        existing_perms,
        Some(uploaded_bytes),
    )
    .await?;

    if let Ok(meta) = session.metadata(target_path.clone()).await {
        if let Some(sz) = meta.size {
            if sz != uploaded_bytes {
                return Err(OrbitCoreError::Sftp {
                    detail: format!(
                        "Remote size verification failed after overwrite: expected {uploaded_bytes}, got {sz}"
                    ),
                });
            }
        }
    }

    let _ = session.remove_file(temp_path).await;
    let _ = session.remove_file(backup_path).await;
    Ok(())
}

struct UploadState {
    file: Option<File>,
    bytes_written: u64,
    finished: bool,
}

#[derive(uniffi::Object)]
pub struct OrbitSftpUpload {
    session: Arc<SftpSession>,
    target_path: String,
    temp_path: String,
    had_existing_target: bool,
    existing_perms: Option<u32>,
    existing_size: Option<u64>,
    expected_bytes: Option<u64>,
    allow_legacy_overwrite: bool,
    state: Mutex<UploadState>,
}

#[uniffi::export(async_runtime = "tokio")]
impl OrbitSftpUpload {
    pub async fn write_chunk(&self, chunk: Vec<u8>) -> Result<u64, OrbitCoreError> {
        let mut guard = self.state.lock().await;
        if guard.finished || guard.file.is_none() {
            return Err(OrbitCoreError::Closed);
        }
        if !chunk.is_empty() {
            let next_written = guard.bytes_written.saturating_add(chunk.len() as u64);
            if let Some(exp) = self.expected_bytes {
                if next_written > exp {
                    return Err(OrbitCoreError::Sftp {
                        detail: format!("Upload exceeded expected size of {exp} bytes"),
                    });
                }
            }
            let file = guard.file.as_mut().ok_or(OrbitCoreError::Closed)?;
            file.write_all(&chunk)
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })?;
            guard.bytes_written = next_written;
        }
        Ok(guard.bytes_written)
    }

    pub async fn finish(&self) -> Result<(), OrbitCoreError> {
        let (mut file, bytes_written) = {
            let mut guard = self.state.lock().await;
            if guard.finished {
                return Err(OrbitCoreError::Closed);
            }
            guard.finished = true;
            let f = guard.file.take().ok_or(OrbitCoreError::Closed)?;
            (f, guard.bytes_written)
        };

        if let Some(expected) = self.expected_bytes {
            if bytes_written != expected {
                let _ = file.shutdown().await;
                let _ = self.session.remove_file(self.temp_path.clone()).await;
                return Err(OrbitCoreError::Sftp {
                    detail: format!(
                        "Incomplete upload: expected {expected} bytes, wrote {bytes_written} bytes"
                    ),
                });
            }
        }

        let flush_res = async {
            let _ = file.sync_all().await;
            file.flush().await?;
            file.shutdown().await?;
            Ok::<(), std::io::Error>(())
        }
        .await;

        if let Err(e) = flush_res {
            let _ = self.session.remove_file(self.temp_path.clone()).await;
            return Err(OrbitCoreError::Sftp {
                detail: e.to_string(),
            });
        }

        finalize_atomic_replacement(
            &self.session,
            self.temp_path.clone(),
            self.target_path.clone(),
            self.had_existing_target,
            self.existing_perms,
            self.existing_size,
            bytes_written,
            self.allow_legacy_overwrite,
        )
        .await
    }

    pub async fn abort(&self) -> Result<(), OrbitCoreError> {
        let file_opt = {
            let mut guard = self.state.lock().await;
            if guard.finished {
                return Ok(());
            }
            guard.finished = true;
            guard.file.take()
        };
        if let Some(mut file) = file_opt {
            let _ = file.shutdown().await;
        }
        let _ = self.session.remove_file(self.temp_path.clone()).await;
        Ok(())
    }
}

struct DownloadState {
    file: Option<File>,
    bytes_read: u64,
    eof_verified: bool,
}

#[derive(uniffi::Object)]
pub struct OrbitSftpDownload {
    total_bytes: u64,
    state: Mutex<DownloadState>,
}

#[uniffi::export(async_runtime = "tokio")]
impl OrbitSftpDownload {
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub async fn read_chunk(&self, max_bytes: u32) -> Result<Vec<u8>, OrbitCoreError> {
        let mut guard = self.state.lock().await;
        let Some(file) = guard.file.as_mut() else {
            return if guard.eof_verified {
                Ok(Vec::new())
            } else {
                Err(OrbitCoreError::Closed)
            };
        };
        let cap = (max_bytes as usize).clamp(4096, 256 * 1024);
        let mut buf = vec![0u8; cap];
        let n = file.read(&mut buf).await.map_err(|e| OrbitCoreError::Sftp {
            detail: e.to_string(),
        })?;
        buf.truncate(n);
        if n == 0 {
            guard.file = None;
            if guard.bytes_read != self.total_bytes {
                return Err(OrbitCoreError::Sftp {
                    detail: format!(
                        "Truncated SFTP download: expected {} bytes, received {} bytes",
                        self.total_bytes, guard.bytes_read
                    ),
                });
            }
            guard.eof_verified = true;
            return Ok(Vec::new());
        }
        let next_total = guard.bytes_read.saturating_add(n as u64);
        if next_total > self.total_bytes {
            guard.file = None;
            return Err(OrbitCoreError::Sftp {
                detail: format!(
                    "Remote file size changed during download (expected {} bytes, read >={} bytes)",
                    self.total_bytes, next_total
                ),
            });
        }
        guard.bytes_read = next_total;
        Ok(buf)
    }

    pub async fn finish_verified(&self) -> Result<u64, OrbitCoreError> {
        let mut guard = self.state.lock().await;
        guard.file = None;
        if !guard.eof_verified || guard.bytes_read != self.total_bytes {
            return Err(OrbitCoreError::Sftp {
                detail: format!(
                    "Incomplete SFTP download: expected {} bytes, verified {} bytes",
                    self.total_bytes, guard.bytes_read
                ),
            });
        }
        Ok(guard.bytes_read)
    }

    pub async fn close_stream(&self) -> Result<(), OrbitCoreError> {
        let mut guard = self.state.lock().await;
        guard.file = None;
        Ok(())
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

    async fn remove_tree_bounded(&self, path: String, depth: usize) -> Result<(), OrbitCoreError> {
        if depth > MAX_RECURSIVE_DELETE_DEPTH {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Directory nesting exceeds safe recursive delete limit".to_string(),
            });
        }
        let target = validate_non_root_target(&path)?;
        let meta = self
            .session
            .symlink_metadata(target.clone())
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        if meta.is_dir() && !meta.is_symlink() {
            let children = self
                .session
                .read_dir(target.clone())
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })?;
            for entry in children {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                if !is_safe_filename(&name) {
                    return Err(OrbitCoreError::InvalidInput {
                        detail: "Directory contains unsafe child entry name".to_string(),
                    });
                }
                let child_path = join_child_path(&target, &name);
                Box::pin(self.remove_tree_bounded(child_path, depth + 1)).await?;
            }
            self.session
                .remove_dir(target)
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })
        } else {
            self.session
                .remove_file(target)
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })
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
            let modified_epoch_sec = meta.mtime.map(u64::from);
            result.push(SftpEntryInfo {
                path: join_child_path(&path, &name),
                name,
                is_dir,
                size,
                permissions,
                modified_epoch_sec,
            });
        }
        result.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(result)
    }

    pub async fn stat_entry(&self, path: String) -> Result<SftpEntryInfo, OrbitCoreError> {
        if !validate_remote_path(&path) {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Invalid path".to_string(),
            });
        }
        let meta = self
            .session
            .metadata(path.clone())
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        let trimmed = path.trim_end_matches('/');
        let name = if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed
                .rsplit_once('/')
                .map(|(_, n)| n)
                .unwrap_or(trimmed)
                .to_string()
        };
        Ok(SftpEntryInfo {
            name,
            path,
            is_dir: meta.is_dir(),
            size: meta.size.unwrap_or(0),
            permissions: meta.permissions.unwrap_or(0),
            modified_epoch_sec: meta.mtime.map(u64::from),
        })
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
    /// available, and atomically replaces `path` via `posix-rename@openssh.com` (failing closed
    /// with `SftpNonAtomicUnsupported` if overwriting an existing file on a legacy server without
    /// `posix-rename`).
    pub async fn write_file_atomic(
        &self,
        path: String,
        content: Vec<u8>,
    ) -> Result<(), OrbitCoreError> {
        self.write_file_safe(path, content, false).await
    }

    /// Writes `content` safely; when `allow_legacy_overwrite` is `true`, legacy SFTP v3 servers
    /// lacking `posix-rename` create a verified deterministic `.<name>.orbitssh.bak` backup and
    /// overwrite `path` in-place without ever unlinking or moving `path`.
    pub async fn write_file_safe(
        &self,
        path: String,
        content: Vec<u8>,
        allow_legacy_overwrite: bool,
    ) -> Result<(), OrbitCoreError> {
        let expected = Some(content.len() as u64);
        let upload = self
            .begin_upload(path, expected, allow_legacy_overwrite)
            .await?;
        if let Err(e) = upload.write_chunk(content).await {
            let _ = upload.abort().await;
            return Err(e);
        }
        upload.finish().await
    }

    /// Opens a streaming atomic upload handle writing into a sibling `.partial` file until `finish()`.
    pub async fn begin_upload_atomic(
        &self,
        remote_path: String,
    ) -> Result<Arc<OrbitSftpUpload>, OrbitCoreError> {
        self.begin_upload(remote_path, None, false).await
    }

    /// Opens a length-verified streaming upload handle with explicit legacy overwrite policy.
    pub async fn begin_upload(
        &self,
        remote_path: String,
        expected_bytes: Option<u64>,
        allow_legacy_overwrite: bool,
    ) -> Result<Arc<OrbitSftpUpload>, OrbitCoreError> {
        let temp_path = atomic_temp_path(&remote_path)?;
        let existing_meta = self.session.metadata(remote_path.clone()).await.ok();
        let existing_perms = existing_meta
            .as_ref()
            .and_then(|m| m.permissions)
            .map(|p| p & 0o7777);
        let existing_size = existing_meta.as_ref().and_then(|m| m.size);

        let initial_attrs = FileAttributes {
            permissions: existing_perms,
            ..Default::default()
        };

        let file = self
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

        Ok(Arc::new(OrbitSftpUpload {
            session: self.session.clone(),
            target_path: remote_path,
            temp_path,
            had_existing_target: existing_meta.is_some(),
            existing_perms,
            existing_size,
            expected_bytes,
            allow_legacy_overwrite,
            state: Mutex::new(UploadState {
                file: Some(file),
                bytes_written: 0,
                finished: false,
            }),
        }))
    }

    /// Opens a streaming download handle for `remote_path` with mandatory exact `total_bytes`.
    pub async fn begin_download(
        &self,
        remote_path: String,
    ) -> Result<Arc<OrbitSftpDownload>, OrbitCoreError> {
        let target = validate_non_root_target(&remote_path)?;
        let meta = self
            .session
            .metadata(target.clone())
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        if meta.is_dir() {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Cannot download a directory as a single file".to_string(),
            });
        }
        let total_bytes = meta.size.ok_or_else(|| OrbitCoreError::Sftp {
            detail: "Remote SFTP server did not report file byte size".to_string(),
        })?;
        let file = self
            .session
            .open(target)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        Ok(Arc::new(OrbitSftpDownload {
            total_bytes,
            state: Mutex::new(DownloadState {
                file: Some(file),
                bytes_read: 0,
                eof_verified: false,
            }),
        }))
    }

    pub async fn mkdir(&self, path: String) -> Result<(), OrbitCoreError> {
        let target = validate_non_root_target(&path)?;
        self.session
            .create_dir(target)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }

    pub async fn rename_entry(
        &self,
        old_path: String,
        new_path: String,
    ) -> Result<(), OrbitCoreError> {
        let src = validate_non_root_target(&old_path)?;
        let dst = validate_non_root_target(&new_path)?;
        if src == dst {
            return Ok(());
        }
        match self.session.posix_rename(src.clone(), dst.clone()).await {
            Ok(true) => Ok(()),
            Ok(false) => self
                .session
                .rename(src, dst)
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                }),
            Err(ref e) if is_sftp_op_unsupported(e) => self
                .session
                .rename(src, dst)
                .await
                .map_err(|err| OrbitCoreError::Sftp {
                    detail: err.to_string(),
                }),
            Err(e) => Err(OrbitCoreError::Sftp {
                detail: e.to_string(),
            }),
        }
    }

    pub async fn chmod(&self, path: String, mode: u32) -> Result<(), OrbitCoreError> {
        let target = validate_non_root_target(&path)?;
        if mode > 0o7777 {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Octal permission mode must be <= 07777".to_string(),
            });
        }
        self.session
            .set_metadata(
                target,
                FileAttributes {
                    permissions: Some(mode & 0o7777),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }

    pub async fn remove_file(&self, path: String) -> Result<(), OrbitCoreError> {
        let target = validate_non_root_target(&path)?;
        self.session
            .remove_file(target)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }

    pub async fn remove_dir(&self, path: String) -> Result<(), OrbitCoreError> {
        let target = validate_non_root_target(&path)?;
        self.session
            .remove_dir(target)
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })
    }

    pub async fn remove_entry_recursive(&self, path: String) -> Result<(), OrbitCoreError> {
        self.remove_tree_bounded(path, 0).await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex as StdMutex;

    use bytes::Bytes;
    use russh_sftp::extensions;
    use russh_sftp::protocol::{Attrs, Data, Handle, Packet, Status, StatusCode, Version};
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
        drop_on_write_to_path: Option<String>,
        truncate_reads_at_offset: Option<usize>,
    }

    fn spawn_mock_sftp_server(
        mut stream: DuplexStream,
        advertise_posix_rename: bool,
    ) -> Arc<StdMutex<MemFs>> {
        let fs = Arc::new(StdMutex::new(MemFs::default()));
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

                let mut should_drop = false;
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
                        Packet::Lstat(stat) => match state.files.get(&stat.path) {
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
                            if open.pflags.contains(OpenFlags::CREATE)
                                || open.pflags.contains(OpenFlags::TRUNCATE)
                            {
                                let mode = open.attrs.permissions.unwrap_or(0o100644);
                                state.files.insert(open.filename.clone(), (Vec::new(), mode));
                            } else if !state.files.contains_key(&open.filename) {
                                return;
                            }
                            let h = format!("h-{}", open.id);
                            state.handles.insert(h.as_bytes().to_vec(), open.filename);
                            Handle {
                                id: open.id,
                                handle: h.into(),
                            }
                            .into()
                        }
                        Packet::Read(r) => {
                            let path = state.handles.get(r.handle.as_bytes()).unwrap().clone();
                            let (data, _) = state.files.get(&path).unwrap();
                            let off = r.offset as usize;
                            let effective_len = state
                                .truncate_reads_at_offset
                                .map(|cap| cap.min(data.len()))
                                .unwrap_or(data.len());
                            if off >= effective_len {
                                Status {
                                    id: r.id,
                                    status_code: StatusCode::Eof,
                                    error_message: "eof".into(),
                                    language_tag: "en".into(),
                                }
                                .into()
                            } else {
                                let end = (off + r.len as usize).min(effective_len);
                                Data {
                                    id: r.id,
                                    data: data[off..end].to_vec(),
                                }
                                .into()
                            }
                        }
                        Packet::Write(w) => {
                            let path = state.handles.get(w.handle.as_bytes()).unwrap().clone();
                            if state.drop_on_write_to_path.as_deref() == Some(path.as_str()) {
                                should_drop = true;
                            }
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
                                entry.1 = (entry.1 & !0o7777) | (p & 0o7777);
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
                if should_drop {
                    break;
                }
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

        // 1. Default strict atomic mode MUST fail closed without moving or unlinking `/etc/app.conf`!
        let strict_res = sftp
            .write_file_atomic("/etc/app.conf".to_string(), b"legacy=ok\n".to_vec())
            .await;
        assert!(matches!(
            strict_res,
            Err(OrbitCoreError::SftpNonAtomicUnsupported)
        ));
        {
            let state = fs.lock().unwrap();
            assert_eq!(state.files.len(), 1, "partial file must be cleaned up");
            let (content, _) = state.files.get("/etc/app.conf").unwrap();
            assert_eq!(content, b"old=1\n", "original file must remain untouched");
        }

        // 2. Explicit legacy overwrite (`allow_legacy_overwrite = true`) succeeds in-place without unlinking
        sftp.write_file_safe("/etc/app.conf".to_string(), b"legacy=ok\n".to_vec(), true)
            .await
            .expect("explicit legacy overwrite should succeed");

        let state = fs.lock().unwrap();
        assert_eq!(state.posix_rename_calls, 0);
        assert_eq!(state.files.len(), 1, "no leftover .partial or .bak files");
        let (content, perms) = state.files.get("/etc/app.conf").unwrap();
        assert_eq!(content, b"legacy=ok\n");
        assert_eq!(perms & 0o777, 0o755);
    }

    #[tokio::test]
    async fn legacy_overwrite_mid_write_disconnect_never_removes_original_path_and_keeps_backup() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let fs = spawn_mock_sftp_server(server_io, false);
        {
            let mut state = fs.lock().unwrap();
            state.files.insert(
                "/etc/sshd_config".to_string(),
                (b"PermitRootLogin no\n".to_vec(), 0o100600),
            );
            state.drop_on_write_to_path = Some("/etc/sshd_config".to_string());
        }

        let raw = SftpSession::new(client_io).await.unwrap();
        let sftp = OrbitSftpSession::new(raw);
        let res = sftp
            .write_file_safe(
                "/etc/sshd_config".to_string(),
                b"PermitRootLogin prohibit-password\n".to_vec(),
                true,
            )
            .await;
        assert!(res.is_err(), "simulated disconnect must return error");

        let state = fs.lock().unwrap();
        assert!(
            state.files.contains_key("/etc/sshd_config"),
            "original path /etc/sshd_config must NEVER disappear even on mid-overwrite disconnect"
        );
        let (bak_bytes, _) = state
            .files
            .get("/etc/.sshd_config.orbitssh.bak")
            .expect("deterministic backup must exist intact alongside target");
        assert_eq!(bak_bytes, b"PermitRootLogin no\n");
    }

    #[tokio::test]
    async fn rejects_truncated_downloads_and_incomplete_uploads() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let fs = spawn_mock_sftp_server(server_io, true);

        let raw = SftpSession::new(client_io).await.unwrap();
        let sftp = OrbitSftpSession::new(raw);

        // 1. Incomplete upload (declaring 100 bytes, writing only 40 bytes) must fail & clean up `.partial`
        let bad_up = sftp
            .begin_upload("/var/tmp/incomplete.bin".to_string(), Some(100), false)
            .await
            .unwrap();
        bad_up.write_chunk(vec![7u8; 40]).await.unwrap();
        assert!(bad_up.finish().await.is_err());
        assert!(fs.lock().unwrap().files.is_empty());

        // 2. Truncated download (server metadata reports 1000 bytes, stream drops/EOFs at 400 bytes)
        {
            let mut state = fs.lock().unwrap();
            state
                .files
                .insert("/var/tmp/big.bin".to_string(), (vec![9u8; 1000], 0o100644));
            state.truncate_reads_at_offset = Some(400);
        }

        let dl = sftp
            .begin_download("/var/tmp/big.bin".to_string())
            .await
            .unwrap();
        assert_eq!(dl.total_bytes(), 1000);
        let first = dl.read_chunk(16_384).await.unwrap();
        assert_eq!(first.len(), 400);
        let second = dl.read_chunk(16_384).await;
        assert!(
            second.is_err(),
            "premature EOF before 1000 bytes MUST error instead of returning empty completion chunk"
        );
        assert!(
            dl.finish_verified().await.is_err(),
            "finish_verified MUST reject truncated download"
        );
    }

    #[tokio::test]
    async fn streaming_upload_abort_download_rename_chmod_and_delete_work() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let fs = spawn_mock_sftp_server(server_io, true);

        let raw = SftpSession::new(client_io).await.unwrap();
        let sftp = OrbitSftpSession::new(raw);

        // 1. Aborted streaming upload leaves zero .partial files
        let aborted = sftp
            .begin_upload_atomic("/var/tmp/cancelled.bin".to_string())
            .await
            .unwrap();
        aborted.write_chunk(vec![1, 2, 3, 4]).await.unwrap();
        aborted.abort().await.unwrap();
        assert!(
            fs.lock().unwrap().files.is_empty(),
            "aborted upload must clean up .partial temp file"
        );

        // 2. Multi-chunk streaming upload + atomic finish
        let mut payload = Vec::with_capacity(90_000);
        for i in 0..90_000usize {
            payload.push((i % 251) as u8);
        }
        let upload = sftp
            .begin_upload_atomic("/var/tmp/archive.tar".to_string())
            .await
            .unwrap();
        let written1 = upload.write_chunk(payload[..50_000].to_vec()).await.unwrap();
        assert_eq!(written1, 50_000);
        let written2 = upload.write_chunk(payload[50_000..].to_vec()).await.unwrap();
        assert_eq!(written2, 90_000);
        upload.finish().await.unwrap();

        // 3. Chmod & Rename
        sftp.chmod("/var/tmp/archive.tar".to_string(), 0o750)
            .await
            .unwrap();
        sftp.rename_entry(
            "/var/tmp/archive.tar".to_string(),
            "/var/tmp/release.tar".to_string(),
        )
        .await
        .unwrap();

        let stat = sftp
            .stat_entry("/var/tmp/release.tar".to_string())
            .await
            .unwrap();
        assert_eq!(stat.size, 90_000);
        assert_eq!(stat.permissions & 0o777, 0o750);

        // 4. Multi-chunk streaming download + mandatory length verification
        let dl = sftp
            .begin_download("/var/tmp/release.tar".to_string())
            .await
            .unwrap();
        assert_eq!(dl.total_bytes(), 90_000);
        let mut received = Vec::new();
        loop {
            let chunk = dl.read_chunk(16_384).await.unwrap();
            if chunk.is_empty() {
                break;
            }
            received.extend_from_slice(&chunk);
        }
        assert_eq!(dl.finish_verified().await.unwrap(), 90_000);
        assert_eq!(received, payload);

        // 5. Recursive delete
        sftp.remove_entry_recursive("/var/tmp/release.tar".to_string())
            .await
            .unwrap();
        assert!(fs.lock().unwrap().files.is_empty());
    }
}
