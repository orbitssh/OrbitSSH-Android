use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use russh::keys::{decode_secret_key, HashAlg, PublicKey};
use serde_json::{json, Map, Value};

use crate::OrbitCoreError;

const DEFAULT_BUILTIN_SNIPPET_IDS: &[&str] = &["sn-df", "sn-uptime", "sn-ports", "sn-docker"];

#[derive(Clone, uniffi::Record)]
pub struct CloudSyncHost {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub group_raw: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub last_connected_at: Option<i64>,
    pub auth_key_id: Option<String>,
    pub auth_password_id: Option<String>,
    pub inline_password_utf8: Option<Vec<u8>>,
    pub jump_host_id: Option<String>,
    pub keepalive_interval_secs: u32,
    pub totp_uri: Option<String>,
}

impl fmt::Debug for CloudSyncHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudSyncHost")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("hostname", &self.hostname)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("group_raw", &self.group_raw)
            .field("keepalive_interval_secs", &self.keepalive_interval_secs)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| "<redacted>"))
            .field(
                "inline_password_utf8",
                &self.inline_password_utf8.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct CloudSyncKey {
    pub id: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub public_key_openssh: String,
    pub private_key_utf8: Vec<u8>,
}

impl fmt::Debug for CloudSyncKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudSyncKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("private_key_utf8", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, uniffi::Record)]
pub struct CloudSyncPassword {
    pub id: String,
    pub name: String,
    pub username: String,
    pub updated_at_epoch_ms: i64,
    pub password_utf8: Vec<u8>,
}

impl fmt::Debug for CloudSyncPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudSyncPassword")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("username", &self.username)
            .field("password_utf8", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CloudSyncSnippet {
    pub id: String,
    pub title: String,
    pub category: String,
    pub command: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CloudSyncForward {
    pub id: String,
    pub name: String,
    pub forward_type: String,
    pub host_id: String,
    pub bind_host: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CloudSyncPin {
    pub trust_key: String,
    pub hostname: String,
    pub port: u16,
    pub algorithm: String,
    pub fingerprint_sha256: String,
    pub pinned_at_epoch_ms: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ParsedCloudVault {
    pub hosts: Vec<CloudSyncHost>,
    pub keys: Vec<CloudSyncKey>,
    pub passwords: Vec<CloudSyncPassword>,
    pub snippets: Vec<CloudSyncSnippet>,
    pub forwards: Vec<CloudSyncForward>,
    pub pins: Vec<CloudSyncPin>,
    pub has_convergent_v2: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalVaultSyncInput {
    pub hosts: Vec<CloudSyncHost>,
    pub keys: Vec<CloudSyncKey>,
    pub passwords: Vec<CloudSyncPassword>,
    pub snippets: Vec<CloudSyncSnippet>,
    pub forwards: Vec<CloudSyncForward>,
    pub pins: Vec<CloudSyncPin>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MergedCloudVaultOutput {
    pub merged_vault: ParsedCloudVault,
    pub outgoing_payload_json: String,
    pub output_schema_version: Option<u32>,
    pub needs_upload: bool,
}

fn canonical_trust_key(hostname: &str, port: u16) -> String {
    let trimmed = hostname
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_lowercase();
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn inline_password_id(host_id: &str) -> String {
    format!("inline-pwd-{host_id}")
}

fn key_type_to_algorithm(key_type: &str) -> String {
    match key_type.trim().to_uppercase().as_str() {
        "RSA" | "SSH-RSA" => "ssh-rsa".to_string(),
        "ECDSA" | "ECDSA-SK" => "ecdsa-sha2-nistp256".to_string(),
        _ => "ssh-ed25519".to_string(),
    }
}

fn algorithm_to_desktop_key_type(algorithm: &str) -> &'static str {
    let lower = algorithm.trim().to_lowercase();
    if lower.contains("rsa") {
        "RSA"
    } else if lower.contains("ecdsa") {
        "ECDSA"
    } else {
        "ED25519"
    }
}

fn derive_pubkey_and_fp_from_pem(
    pem_str: &str,
    existing_pub: Option<&str>,
    fallback_type: &str,
) -> (String, String, String) {
    if let Ok(priv_key) = decode_secret_key(pem_str, None) {
        let pub_key = priv_key.public_key();
        let algo = pub_key.algorithm().as_str().to_string();
        let pub_openssh = existing_pub
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.to_string())
            .or_else(|| pub_key.to_openssh().ok())
            .unwrap_or_default();
        let fp = pub_key.fingerprint(HashAlg::Sha256).to_string();
        return (algo, fp, pub_openssh);
    }
    if let Some(pub_str) = existing_pub.filter(|s| !s.trim().is_empty()) {
        if let Ok(pk) = PublicKey::from_openssh(pub_str) {
            return (
                pk.algorithm().as_str().to_string(),
                pk.fingerprint(HashAlg::Sha256).to_string(),
                pub_str.to_string(),
            );
        }
    }
    (
        key_type_to_algorithm(fallback_type),
        "SHA256:encrypted-or-external".to_string(),
        existing_pub.unwrap_or("").to_string(),
    )
}

fn normalize_known_host_fp(public_key: &str, fingerprint: Option<&str>) -> Option<String> {
    if let Some(fp) = fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        return if fp.starts_with("SHA256:") {
            Some(fp.to_string())
        } else {
            Some(format!("SHA256:{fp}"))
        };
    }
    let pk = public_key.trim();
    if pk.starts_with("SHA256:") {
        return Some(pk.to_string());
    }
    if let Ok(parsed) = PublicKey::from_openssh(pk) {
        return Some(parsed.fingerprint(HashAlg::Sha256).to_string());
    }
    None
}

fn parse_payload_object(payload_json: &str) -> Result<Map<String, Value>, OrbitCoreError> {
    let val: Value = serde_json::from_str(payload_json).map_err(|e| OrbitCoreError::InvalidInput {
        detail: format!("Invalid SyncPayload JSON: {e}"),
    })?;
    match val {
        Value::Object(map) => Ok(map),
        _ => Err(OrbitCoreError::InvalidInput {
            detail: "SyncPayload root must be a JSON object".to_string(),
        }),
    }
}

fn parse_cloud_vault_map(root: &Map<String, Value>) -> ParsedCloudVault {
    let has_convergent_v2 = root.get("convergentSync").is_some_and(|v| !v.is_null());

    // 1. Keys
    let mut keys = Vec::new();
    if let Some(arr) = root.get("keys").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(priv_pem) = obj
                .get("privateKey")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let label = obj
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(id)
                .to_string();
            let key_type = obj.get("type").and_then(Value::as_str).unwrap_or("ED25519");
            let existing_pub = obj.get("publicKey").and_then(Value::as_str);
            let (algorithm, fingerprint_sha256, public_key_openssh) =
                derive_pubkey_and_fp_from_pem(priv_pem, existing_pub, key_type);
            keys.push(CloudSyncKey {
                id: id.to_string(),
                name: label,
                algorithm,
                fingerprint_sha256,
                public_key_openssh,
                private_key_utf8: priv_pem.as_bytes().to_vec(),
            });
        }
    }

    // 2. Identities (reusable password or key references)
    let mut passwords = Vec::new();
    let mut identity_key_map: BTreeMap<String, String> = BTreeMap::new();
    let mut identity_user_map: BTreeMap<String, String> = BTreeMap::new();
    let mut password_ids = BTreeSet::new();
    if let Some(arr) = root.get("identities").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            let label = obj
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(id)
                .to_string();
            let username = obj
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !username.is_empty() {
                identity_user_map.insert(id.to_string(), username.clone());
            }
            if let Some(kid) = obj
                .get("keyId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                identity_key_map.insert(id.to_string(), kid.to_string());
            }
            if let Some(pwd) = obj
                .get("password")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                let created = obj.get("created").and_then(Value::as_i64).unwrap_or(0);
                password_ids.insert(id.to_string());
                passwords.push(CloudSyncPassword {
                    id: id.to_string(),
                    name: label,
                    username,
                    updated_at_epoch_ms: created,
                    password_utf8: pwd.as_bytes().to_vec(),
                });
            }
        }
    }

    // 3. Hosts
    let mut hosts = Vec::new();
    if let Some(arr) = root.get("hosts").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if obj.get("ephemeral").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let protocol = obj.get("protocol").and_then(Value::as_str).unwrap_or("ssh");
            if protocol != "ssh" {
                continue;
            }
            let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(hostname) = obj
                .get("hostname")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let name = obj
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(hostname)
                .to_string();
            let port = obj
                .get("port")
                .and_then(Value::as_u64)
                .filter(|p| (1..=65535).contains(p))
                .unwrap_or(22) as u16;
            let identity_id = obj
                .get("identityId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let username = obj
                .get("username")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .or_else(|| identity_id.and_then(|iid| identity_user_map.get(iid).cloned()))
                .unwrap_or_else(|| "root".to_string());
            let group_raw = obj
                .get("group")
                .and_then(Value::as_str)
                .unwrap_or("prod")
                .to_string();
            let tags = obj
                .get("tags")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let favorite = obj.get("pinned").and_then(Value::as_bool).unwrap_or(false);
            let last_connected_at = obj.get("lastConnectedAt").and_then(Value::as_i64);

            let auth_key_id = obj
                .get("identityFileId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| identity_id.and_then(|iid| identity_key_map.get(iid).cloned()));

            let inline_pwd = obj
                .get("password")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(|s| s.as_bytes().to_vec());

            let auth_password_id = if let Some(iid) = identity_id.filter(|iid| password_ids.contains(*iid)) {
                Some(iid.to_string())
            } else if let Some(ref pwd_bytes) = inline_pwd {
                let synth_id = inline_password_id(id);
                if !password_ids.contains(&synth_id) {
                    password_ids.insert(synth_id.clone());
                    passwords.push(CloudSyncPassword {
                        id: synth_id.clone(),
                        name: format!("{name} (Host)"),
                        username: username.clone(),
                        updated_at_epoch_ms: obj.get("createdAt").and_then(Value::as_i64).unwrap_or(0),
                        password_utf8: pwd_bytes.clone(),
                    });
                }
                Some(synth_id)
            } else {
                None
            };

            let jump_host_id = obj
                .get("hostChain")
                .and_then(Value::as_object)
                .and_then(|hc| hc.get("hostIds"))
                .and_then(Value::as_array)
                .and_then(|ids| ids.last())
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string);

            let keepalive_interval_secs = obj
                .get("keepaliveInterval")
                .and_then(Value::as_u64)
                .map(|v| v.min(300) as u32)
                .unwrap_or(15);

            let totp_uri = obj
                .get("totp")
                .and_then(Value::as_object)
                .and_then(|t| t.get("uri"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);

            hosts.push(CloudSyncHost {
                id: id.to_string(),
                name,
                hostname: hostname.trim().to_string(),
                port,
                username,
                group_raw,
                tags,
                favorite,
                last_connected_at,
                auth_key_id,
                auth_password_id,
                inline_password_utf8: inline_pwd,
                jump_host_id,
                keepalive_interval_secs,
                totp_uri,
            });
        }
    }

    // 4. Snippets
    let mut snippets = Vec::new();
    if let Some(arr) = root.get("snippets").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if obj.get("kind").and_then(Value::as_str).unwrap_or("snippet") != "snippet" {
                continue;
            }
            let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(command) = obj
                .get("command")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let title = obj
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(id)
                .to_string();
            let category = obj
                .get("package")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("Shell")
                .to_string();
            snippets.push(CloudSyncSnippet {
                id: id.to_string(),
                title,
                category,
                command: command.to_string(),
            });
        }
    }

    // 5. Port Forwarding Rules (`local`, `remote`, `dynamic`)
    let mut forwards = Vec::new();
    if let Some(arr) = root.get("portForwardingRules").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let forward_type = obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("local");
            if !["local", "remote", "dynamic"].contains(&forward_type) {
                continue;
            }
            let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
                continue;
            };
            let Some(host_id) = obj
                .get("hostId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let Some(local_port) = obj
                .get("localPort")
                .and_then(Value::as_u64)
                .filter(|p| (1..=65535).contains(p))
            else {
                continue;
            };
            let (remote_host, remote_port) = if forward_type == "dynamic" {
                (
                    obj.get("remoteHost")
                        .and_then(Value::as_str)
                        .unwrap_or("127.0.0.1")
                        .to_string(),
                    obj.get("remotePort")
                        .and_then(Value::as_u64)
                        .filter(|p| (1..=65535).contains(p))
                        .unwrap_or(1080) as u16,
                )
            } else {
                let Some(rh) = obj
                    .get("remoteHost")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let Some(rp) = obj
                    .get("remotePort")
                    .and_then(Value::as_u64)
                    .filter(|p| (1..=65535).contains(p))
                else {
                    continue;
                };
                (rh.to_string(), rp as u16)
            };
            let name = obj
                .get("label")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(id)
                .to_string();
            let bind_host = obj
                .get("bindAddress")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1")
                .to_string();
            forwards.push(CloudSyncForward {
                id: id.to_string(),
                name,
                forward_type: forward_type.to_string(),
                host_id: host_id.to_string(),
                bind_host,
                local_port: local_port as u16,
                remote_host,
                remote_port,
            });
        }
    }

    // 6. Known Hosts
    let mut pins = Vec::new();
    if let Some(arr) = root.get("knownHosts").and_then(Value::as_array) {
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(hostname) = obj
                .get("hostname")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                continue;
            };
            let port = obj
                .get("port")
                .and_then(Value::as_u64)
                .filter(|p| (1..=65535).contains(p))
                .unwrap_or(22) as u16;
            let key_type = obj
                .get("keyType")
                .and_then(Value::as_str)
                .unwrap_or("ssh-ed25519")
                .to_string();
            let pub_key = obj.get("publicKey").and_then(Value::as_str).unwrap_or("");
            let fp_opt = obj.get("fingerprint").and_then(Value::as_str);
            let Some(fp) = normalize_known_host_fp(pub_key, fp_opt) else {
                continue;
            };
            let discovered = obj.get("discoveredAt").and_then(Value::as_i64).unwrap_or(0);
            pins.push(CloudSyncPin {
                trust_key: canonical_trust_key(hostname, port),
                hostname: hostname.trim().to_string(),
                port,
                algorithm: key_type,
                fingerprint_sha256: fp,
                pinned_at_epoch_ms: discovered,
            });
        }
    }

    ParsedCloudVault {
        hosts,
        keys,
        passwords,
        snippets,
        forwards,
        pins,
        has_convergent_v2,
    }
}

/// Three-way merge helper keyed by stable entity ID.
fn three_way_merge_list<T: Clone, FId, FEq>(
    base: Option<&[T]>,
    local: &[T],
    remote: &[T],
    id_of: FId,
    eq_fn: FEq,
) -> Vec<T>
where
    FId: Fn(&T) -> String,
    FEq: Fn(&T, &T) -> bool,
{
    let local_map: BTreeMap<String, &T> = local.iter().map(|x| (id_of(x), x)).collect();
    let remote_map: BTreeMap<String, &T> = remote.iter().map(|x| (id_of(x), x)).collect();

    let Some(base_slice) = base else {
        // Initial sync without a shared baseline: union remote + local (remote order first, local additions appended).
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for r in remote {
            let id = id_of(r);
            seen.insert(id.clone());
            if let Some(l) = local_map.get(&id) {
                out.push((*l).clone());
            } else {
                out.push(r.clone());
            }
        }
        for l in local {
            let id = id_of(l);
            if seen.insert(id) {
                out.push(l.clone());
            }
        }
        return out;
    };

    let base_map: BTreeMap<String, &T> = base_slice.iter().map(|x| (id_of(x), x)).collect();
    let mut ordered_ids = Vec::new();
    let mut seen = BTreeSet::new();
    for r in remote {
        let id = id_of(r);
        if seen.insert(id.clone()) {
            ordered_ids.push(id);
        }
    }
    for l in local {
        let id = id_of(l);
        if seen.insert(id.clone()) {
            ordered_ids.push(id);
        }
    }

    let mut out = Vec::new();
    for id in ordered_ids {
        let b = base_map.get(&id).copied();
        let l = local_map.get(&id).copied();
        let r = remote_map.get(&id).copied();

        match (b, l, r) {
            (_, Some(lv), Some(rv)) => {
                if let Some(bv) = b {
                    let local_changed = !eq_fn(bv, lv);
                    let remote_changed = !eq_fn(bv, rv);
                    if remote_changed && !local_changed {
                        out.push(rv.clone());
                    } else {
                        out.push(lv.clone());
                    }
                } else {
                    out.push(lv.clone());
                }
            }
            (Some(bv), None, Some(rv)) => {
                // Deleted locally; keep deletion unless remote modified it since baseline.
                if !eq_fn(bv, rv) {
                    out.push(rv.clone());
                }
            }
            (Some(bv), Some(lv), None) => {
                // Deleted remotely; keep deletion unless local modified it since baseline.
                if !eq_fn(bv, lv) {
                    out.push(lv.clone());
                }
            }
            (None, Some(lv), None) => out.push(lv.clone()),
            (None, None, Some(rv)) => out.push(rv.clone()),
            (_, None, None) => {}
        }
    }
    out
}

fn hosts_equal(a: &CloudSyncHost, b: &CloudSyncHost) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.hostname == b.hostname
        && a.port == b.port
        && a.username == b.username
        && a.group_raw == b.group_raw
        && a.tags == b.tags
        && a.favorite == b.favorite
        && a.auth_key_id == b.auth_key_id
        && a.auth_password_id == b.auth_password_id
        && a.jump_host_id == b.jump_host_id
        && a.keepalive_interval_secs == b.keepalive_interval_secs
        && a.totp_uri == b.totp_uri
}

fn keys_equal(a: &CloudSyncKey, b: &CloudSyncKey) -> bool {
    a.id == b.id && a.name == b.name && a.private_key_utf8 == b.private_key_utf8
}

fn passwords_equal(a: &CloudSyncPassword, b: &CloudSyncPassword) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.username == b.username
        && a.password_utf8 == b.password_utf8
}

fn snippets_equal(a: &CloudSyncSnippet, b: &CloudSyncSnippet) -> bool {
    a.id == b.id && a.title == b.title && a.category == b.category && a.command == b.command
}

fn forwards_equal(a: &CloudSyncForward, b: &CloudSyncForward) -> bool {
    a.id == b.id
        && a.name == b.name
        && a.forward_type == b.forward_type
        && a.host_id == b.host_id
        && a.bind_host == b.bind_host
        && a.local_port == b.local_port
        && a.remote_host == b.remote_host
        && a.remote_port == b.remote_port
}

fn pins_equal(a: &CloudSyncPin, b: &CloudSyncPin) -> bool {
    a.trust_key == b.trust_key
        && a.algorithm == b.algorithm
        && a.fingerprint_sha256 == b.fingerprint_sha256
}

fn index_json_entities(arr: Option<&Value>) -> BTreeMap<String, Map<String, Value>> {
    let mut map = BTreeMap::new();
    if let Some(items) = arr.and_then(Value::as_array) {
        for item in items {
            if let Some(obj) = item.as_object() {
                if let Some(id) = obj.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    map.insert(id.to_string(), obj.clone());
                }
            }
        }
    }
    map
}

fn canonicalize_json_value(v: &Value) -> Value {
    match v {
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json_value).collect()),
        Value::Object(map) => {
            let sorted_keys: BTreeSet<&String> = map.keys().collect();
            let mut out = Map::new();
            for k in sorted_keys {
                if let Some(child) = map.get(k) {
                    if !child.is_null() || k != "__undefined__" {
                        out.insert(k.clone(), canonicalize_json_value(child));
                    }
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

// ============================================================================
// Convergent Sync v2 Envelope Updater (100% Desktop `validateConvergentSyncPayload` compatible)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
struct Dot {
    device_id: String,
    counter: u64,
}

impl Dot {
    fn key(&self) -> String {
        format!("{}:{}", self.device_id, self.counter)
    }
}

impl Ord for Dot {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.device_id
            .cmp(&other.device_id)
            .then_with(|| self.counter.cmp(&other.counter))
    }
}

impl PartialOrd for Dot {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Hlc {
    wall_time: u64,
    logical: u64,
}

impl Hlc {
    fn tick(&self, now: u64) -> Self {
        if now > self.wall_time {
            Self {
                wall_time: now,
                logical: 0,
            }
        } else {
            Self {
                wall_time: self.wall_time,
                logical: self.logical + 1,
            }
        }
    }
}

impl Ord for Hlc {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.wall_time
            .cmp(&other.wall_time)
            .then_with(|| self.logical.cmp(&other.logical))
    }
}

impl PartialOrd for Hlc {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    dot: Dot,
    context: Vec<Dot>,
    hlc: Hlc,
    value: Option<Value>, // None == tombstone
}

impl Candidate {
    fn is_tombstone(&self) -> bool {
        self.value.is_none()
    }
}

fn compare_candidates(a: &Candidate, b: &Candidate) -> std::cmp::Ordering {
    match (a.is_tombstone(), b.is_tombstone()) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a
            .hlc
            .cmp(&b.hlc)
            .then_with(|| a.dot.device_id.cmp(&b.dot.device_id))
            .then_with(|| a.dot.counter.cmp(&b.dot.counter)),
    }
}

#[derive(Clone, Debug, Default)]
struct MvRegister {
    candidates: Vec<Candidate>,
}

impl MvRegister {
    fn winner(&self) -> Option<&Candidate> {
        self.candidates
            .iter()
            .max_by(|a, b| compare_candidates(a, b))
    }

    fn has_conflict(&self) -> bool {
        self.candidates.len() > 1
    }

    fn is_present(&self) -> bool {
        self.winner().is_some_and(|w| !w.is_tombstone())
    }

    fn causal_context(&self) -> Vec<Dot> {
        let mut set = BTreeSet::new();
        for c in &self.candidates {
            for d in &c.context {
                set.insert(d.clone());
            }
            set.insert(c.dot.clone());
        }
        set.into_iter().collect()
    }
}

#[derive(Clone, Debug)]
struct ConvEntity {
    presence: MvRegister,
    position: Option<MvRegister>,
    fields: BTreeMap<String, MvRegister>,
}

#[derive(Clone, Debug)]
struct ConvStringEntry {
    presence: MvRegister,
    position: Option<MvRegister>,
}

struct ConvState {
    vector: BTreeMap<String, u64>,
    dot_origins: BTreeMap<String, BTreeMap<u64, String>>,
    hlc: Hlc,
    collections: BTreeMap<String, BTreeMap<String, ConvEntity>>,
    settings: BTreeMap<String, MvRegister>,
    string_collections: BTreeMap<String, BTreeMap<String, ConvStringEntry>>,
}

impl ConvState {
    fn write_register(
        &mut self,
        device_id: &str,
        now: u64,
        register_id: String,
        current: Option<&MvRegister>,
        val: Option<Value>,
    ) -> MvRegister {
        let context = current.map(MvRegister::causal_context).unwrap_or_default();
        let next_counter = self.vector.get(device_id).copied().unwrap_or(0) + 1;
        self.vector.insert(device_id.to_string(), next_counter);
        self.dot_origins
            .entry(device_id.to_string())
            .or_default()
            .insert(next_counter, register_id);
        self.hlc = self.hlc.tick(now);
        MvRegister {
            candidates: vec![Candidate {
                dot: Dot {
                    device_id: device_id.to_string(),
                    counter: next_counter,
                },
                context,
                hlc: self.hlc.clone(),
                value: val.map(|v| canonicalize_json_value(&v)),
            }],
        }
    }

    fn apply_entity_collection(
        &mut self,
        collection: &str,
        desired_entities: &[Map<String, Value>],
        device_id: &str,
        now: u64,
    ) {
        let desired_ids: BTreeSet<String> = desired_entities
            .iter()
            .filter_map(|e| e.get("id").and_then(Value::as_str).map(str::to_string))
            .collect();

        // 1. Delete entities currently present in CRDT state that are absent from desired_entities
        let existing_ids: Vec<String> = self
            .collections
            .get(collection)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        for eid in existing_ids {
            if !desired_ids.contains(&eid) {
                let currently_present = self
                    .collections
                    .get(collection)
                    .and_then(|m| m.get(&eid))
                    .is_some_and(|e| e.presence.is_present());
                if currently_present {
                    let prev_presence = self
                        .collections
                        .get(collection)
                        .and_then(|m| m.get(&eid))
                        .map(|e| e.presence.clone());
                    let reg_id = serde_json::to_string(&json!(["entity-presence", collection, eid]))
                        .unwrap();
                    let new_reg =
                        self.write_register(device_id, now, reg_id, prev_presence.as_ref(), None);
                    if let Some(ent) = self
                        .collections
                        .get_mut(collection)
                        .and_then(|m| m.get_mut(&eid))
                    {
                        ent.presence = new_reg;
                    }
                }
            }
        }

        // 2. Upsert desired entities in order
        for (pos, obj) in desired_entities.iter().enumerate() {
            let Some(eid) = obj.get("id").and_then(Value::as_str) else {
                continue;
            };
            let created = !self
                .collections
                .get(collection)
                .is_some_and(|m| m.contains_key(eid));
            if created {
                self.collections
                    .entry(collection.to_string())
                    .or_default()
                    .insert(
                        eid.to_string(),
                        ConvEntity {
                            presence: MvRegister::default(),
                            position: None,
                            fields: BTreeMap::new(),
                        },
                    );
            }

            let mut changed = created;
            let existing_snapshot = self
                .collections
                .get(collection)
                .and_then(|m| m.get(eid))
                .cloned()
                .unwrap();
            if !existing_snapshot.presence.is_present() || existing_snapshot.presence.has_conflict()
            {
                changed = true;
            }

            let mut field_names: BTreeSet<String> = existing_snapshot.fields.keys().cloned().collect();
            for k in obj.keys() {
                if k != "id" {
                    field_names.insert(k.clone());
                }
            }

            for field in field_names {
                let incoming = obj.get(&field).map(canonicalize_json_value);
                let current_reg = existing_snapshot.fields.get(&field);
                let reg_id =
                    serde_json::to_string(&json!(["entity-field", collection, eid, field]))
                        .unwrap();
                match incoming {
                    None => {
                        if current_reg
                            .and_then(MvRegister::winner)
                            .is_some_and(|w| !w.is_tombstone())
                        {
                            let next_reg =
                                self.write_register(device_id, now, reg_id, current_reg, None);
                            self.collections
                                .get_mut(collection)
                                .unwrap()
                                .get_mut(eid)
                                .unwrap()
                                .fields
                                .insert(field, next_reg);
                            changed = true;
                        }
                    }
                    Some(val) => {
                        let same = current_reg.is_some_and(|r| {
                            !r.has_conflict()
                                && r.winner()
                                    .and_then(|w| w.value.as_ref())
                                    .is_some_and(|wv| wv == &val)
                        });
                        if !same {
                            let next_reg =
                                self.write_register(device_id, now, reg_id, current_reg, Some(val));
                            self.collections
                                .get_mut(collection)
                                .unwrap()
                                .get_mut(eid)
                                .unwrap()
                                .fields
                                .insert(field, next_reg);
                            changed = true;
                        }
                    }
                }
            }

            let pos_val = json!(pos);
            let pos_same = existing_snapshot.position.as_ref().is_some_and(|r| {
                !r.has_conflict()
                    && r.winner()
                        .and_then(|w| w.value.as_ref())
                        .is_some_and(|wv| wv == &pos_val)
            });
            if !pos_same {
                let pos_id =
                    serde_json::to_string(&json!(["entity-position", collection, eid])).unwrap();
                let next_pos = self.write_register(
                    device_id,
                    now,
                    pos_id,
                    existing_snapshot.position.as_ref(),
                    Some(pos_val),
                );
                self.collections
                    .get_mut(collection)
                    .unwrap()
                    .get_mut(eid)
                    .unwrap()
                    .position = Some(next_pos);
                changed = true;
            }

            if changed {
                let pres_id =
                    serde_json::to_string(&json!(["entity-presence", collection, eid])).unwrap();
                let cur_pres = self
                    .collections
                    .get(collection)
                    .and_then(|m| m.get(eid))
                    .map(|e| e.presence.clone());
                let next_pres = self.write_register(
                    device_id,
                    now,
                    pres_id,
                    cur_pres.as_ref(),
                    Some(Value::Bool(true)),
                );
                self.collections
                    .get_mut(collection)
                    .unwrap()
                    .get_mut(eid)
                    .unwrap()
                    .presence = next_pres;
            }
        }
    }
}

fn parse_dot(v: &Value) -> Result<Dot, OrbitCoreError> {
    let obj = v.as_object().ok_or_else(|| OrbitCoreError::InvalidInput {
        detail: "Invalid convergent dot".to_string(),
    })?;
    let device_id = obj
        .get("deviceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Missing dot.deviceId".to_string(),
        })?
        .to_string();
    let counter = obj
        .get("counter")
        .and_then(Value::as_u64)
        .filter(|&c| c > 0)
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Invalid dot.counter".to_string(),
        })?;
    Ok(Dot { device_id, counter })
}

fn parse_hlc(v: &Value) -> Result<Hlc, OrbitCoreError> {
    let obj = v.as_object().ok_or_else(|| OrbitCoreError::InvalidInput {
        detail: "Invalid HLC".to_string(),
    })?;
    Ok(Hlc {
        wall_time: obj.get("wallTime").and_then(Value::as_u64).unwrap_or(0),
        logical: obj.get("logical").and_then(Value::as_u64).unwrap_or(0),
    })
}

fn hydrate_register(
    reg_val: &Value,
    materialized_val: Option<&Value>,
) -> Result<MvRegister, OrbitCoreError> {
    let cands_arr = reg_val
        .as_object()
        .and_then(|o| o.get("candidates"))
        .and_then(Value::as_array)
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Convergent register missing candidates".to_string(),
        })?;
    let mut candidates = Vec::with_capacity(cands_arr.len());
    for c in cands_arr {
        let obj = c.as_object().ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Invalid register candidate".to_string(),
        })?;
        let dot = parse_dot(obj.get("dot").unwrap_or(&Value::Null))?;
        let mut context: Vec<Dot> = obj
            .get("context")
            .and_then(Value::as_array)
            .ok_or_else(|| OrbitCoreError::InvalidInput {
                detail: "Candidate missing context".to_string(),
            })?
            .iter()
            .map(parse_dot)
            .collect::<Result<Vec<_>, _>>()?;
        context.sort();
        let hlc = parse_hlc(obj.get("hlc").unwrap_or(&Value::Null))?;
        let value = if obj.get("tombstone").and_then(Value::as_bool) == Some(true) {
            None
        } else if obj.get("materialized").and_then(Value::as_bool) == Some(true) {
            let mv = materialized_val.ok_or_else(|| OrbitCoreError::InvalidInput {
                detail: "Cannot hydrate materialized candidate value".to_string(),
            })?;
            Some(canonicalize_json_value(mv))
        } else {
            let v = obj.get("value").ok_or_else(|| OrbitCoreError::InvalidInput {
                detail: "Candidate missing value".to_string(),
            })?;
            Some(canonicalize_json_value(v))
        };
        candidates.push(Candidate {
            dot,
            context,
            hlc,
            value,
        });
    }
    candidates.sort_by(|a, b| a.dot.cmp(&b.dot));
    Ok(MvRegister { candidates })
}

fn decode_setting_path(encoded: &str) -> Result<Vec<String>, OrbitCoreError> {
    serde_json::from_str::<Vec<String>>(encoded).map_err(|_| OrbitCoreError::InvalidInput {
        detail: "Invalid encoded setting path".to_string(),
    })
}

fn nested_setting<'a>(root: &'a Map<String, Value>, path: &[String]) -> Option<&'a Value> {
    let mut cur = root.get("settings")?;
    for seg in path {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn hydrate_convergent_state(root: &Map<String, Value>) -> Result<ConvState, OrbitCoreError> {
    let env = root
        .get("convergentSync")
        .and_then(Value::as_object)
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Missing convergentSync envelope".to_string(),
        })?;
    if env.get("schemaVersion").and_then(Value::as_u64) != Some(2)
        || env.get("encoding").and_then(Value::as_str) != Some("materialized-winner-v1")
    {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Unsupported convergentSync envelope version".to_string(),
        });
    }
    let st = env
        .get("state")
        .and_then(Value::as_object)
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "Missing convergentSync.state".to_string(),
        })?;

    let mut vector = BTreeMap::new();
    if let Some(vmap) = st.get("vector").and_then(Value::as_object) {
        for (k, v) in vmap {
            if let Some(c) = v.as_u64() {
                vector.insert(k.clone(), c);
            }
        }
    }

    let mut dot_origins: BTreeMap<String, BTreeMap<u64, String>> = BTreeMap::new();
    if let Some(domap) = st.get("dotOrigins").and_then(Value::as_object) {
        for (dev, origins) in domap {
            if let Some(omap) = origins.as_object() {
                let entry = dot_origins.entry(dev.clone()).or_default();
                for (cnt_str, reg_id) in omap {
                    if let (Ok(cnt), Some(rid)) = (cnt_str.parse::<u64>(), reg_id.as_str()) {
                        entry.insert(cnt, rid.to_string());
                    }
                }
            }
        }
    }

    let hlc = parse_hlc(st.get("hlc").unwrap_or(&Value::Null))?;

    let mut collections: BTreeMap<String, BTreeMap<String, ConvEntity>> = BTreeMap::new();
    if let Some(cmap) = st.get("collections").and_then(Value::as_object) {
        for (cname, cval) in cmap {
            let mat_list = root.get(cname).and_then(Value::as_array);
            let mut entities = BTreeMap::new();
            if let Some(emap) = cval
                .as_object()
                .and_then(|o| o.get("entities"))
                .and_then(Value::as_object)
            {
                for (eid, eval) in emap {
                    let eobj = eval.as_object().ok_or_else(|| OrbitCoreError::InvalidInput {
                        detail: "Invalid convergent entity".to_string(),
                    })?;
                    let mat_entity = mat_list.and_then(|arr| {
                        arr.iter().find_map(|item| {
                            let obj = item.as_object()?;
                            let item_id = if cname == "groupConfigs" {
                                obj.get("path")?.as_str()?
                            } else {
                                obj.get("id")?.as_str()?
                            };
                            (item_id == eid).then_some(obj)
                        })
                    });
                    let presence = hydrate_register(
                        eobj.get("presence").unwrap_or(&Value::Null),
                        Some(&Value::Bool(true)),
                    )?;
                    let position = match eobj.get("position") {
                        Some(p) if !p.is_null() => Some(hydrate_register(p, None)?),
                        _ => None,
                    };
                    let mut fields = BTreeMap::new();
                    if let Some(fmap) = eobj.get("fields").and_then(Value::as_object) {
                        for (fname, fval) in fmap {
                            let mat_f = mat_entity.and_then(|m| m.get(fname));
                            fields.insert(fname.clone(), hydrate_register(fval, mat_f)?);
                        }
                    }
                    entities.insert(
                        eid.clone(),
                        ConvEntity {
                            presence,
                            position,
                            fields,
                        },
                    );
                }
            }
            collections.insert(cname.clone(), entities);
        }
    }

    let mut settings = BTreeMap::new();
    if let Some(smap) = st.get("settings").and_then(Value::as_object) {
        for (enc_path, rval) in smap {
            let decoded = decode_setting_path(enc_path)?;
            let mat_s = nested_setting(root, &decoded);
            settings.insert(enc_path.clone(), hydrate_register(rval, mat_s)?);
        }
    }

    let mut string_collections: BTreeMap<String, BTreeMap<String, ConvStringEntry>> =
        BTreeMap::new();
    if let Some(scmap) = st.get("stringCollections").and_then(Value::as_object) {
        for (cname, cval) in scmap {
            let mut entries = BTreeMap::new();
            if let Some(emap) = cval
                .as_object()
                .and_then(|o| o.get("entries"))
                .and_then(Value::as_object)
            {
                for (sval, eval) in emap {
                    let eobj = eval.as_object().ok_or_else(|| OrbitCoreError::InvalidInput {
                        detail: "Invalid string entry".to_string(),
                    })?;
                    let presence = hydrate_register(
                        eobj.get("presence").unwrap_or(&Value::Null),
                        Some(&Value::Bool(true)),
                    )?;
                    let position = match eobj.get("position") {
                        Some(p) if !p.is_null() => Some(hydrate_register(p, None)?),
                        _ => None,
                    };
                    entries.insert(sval.clone(), ConvStringEntry { presence, position });
                }
            }
            string_collections.insert(cname.clone(), entries);
        }
    }

    Ok(ConvState {
        vector,
        dot_origins,
        hlc,
        collections,
        settings,
        string_collections,
    })
}

fn compare_position_values(a: Option<&Value>, b: Option<&Value>) -> std::cmp::Ordering {
    match (a, b) {
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(va), Some(vb)) => match (va.as_f64(), vb.as_f64(), va.as_str(), vb.as_str()) {
            (Some(na), Some(nb), _, _) => na.partial_cmp(&nb).unwrap_or(std::cmp::Ordering::Equal),
            (Some(_), None, _, _) => std::cmp::Ordering::Less,
            (None, Some(_), _, _) => std::cmp::Ordering::Greater,
            (_, _, Some(sa), Some(sb)) => sa.cmp(sb),
            _ => std::cmp::Ordering::Equal,
        },
    }
}

fn compact_register(
    reg: &MvRegister,
    mat_val: Option<&Value>,
    allow_materialized: bool,
) -> Value {
    let winner_key = reg.winner().map(|w| w.dot.key());
    let mut sorted = reg.candidates.clone();
    sorted.sort_by(|a, b| a.dot.cmp(&b.dot));
    let cands: Vec<Value> = sorted
        .into_iter()
        .map(|c| {
            let ctx: Vec<Value> = c
                .context
                .iter()
                .map(|d| json!({ "counter": d.counter, "deviceId": d.device_id }))
                .collect();
            let mut m = Map::new();
            m.insert("context".to_string(), Value::Array(ctx));
            m.insert(
                "dot".to_string(),
                json!({ "counter": c.dot.counter, "deviceId": c.dot.device_id }),
            );
            m.insert(
                "hlc".to_string(),
                json!({ "logical": c.hlc.logical, "wallTime": c.hlc.wall_time }),
            );
            match c.value {
                None => {
                    m.insert("tombstone".to_string(), Value::Bool(true));
                }
                Some(v) => {
                    let can_omit = allow_materialized
                        && winner_key.as_deref() == Some(c.dot.key().as_str())
                        && mat_val.map(canonicalize_json_value).as_ref() == Some(&v);
                    if can_omit {
                        m.insert("materialized".to_string(), Value::Bool(true));
                    } else {
                        m.insert("value".to_string(), v);
                    }
                }
            }
            Value::Object(m)
        })
        .collect();
    json!({ "candidates": cands })
}

fn materialize_and_encode_v2(state: &ConvState, root: &mut Map<String, Value>) {
    // Re-materialize modified entity collections in exact CRDT position order
    for (cname, entities) in &state.collections {
        let mut mat_items: Vec<(String, Option<Value>, Map<String, Value>)> = Vec::new();
        for (eid, ent) in entities {
            if !ent.presence.is_present() {
                continue;
            }
            let mut obj = Map::new();
            if cname != "groupConfigs" {
                obj.insert("id".to_string(), Value::String(eid.clone()));
            }
            for (fname, freg) in &ent.fields {
                if let Some(val) = freg.winner().and_then(|w| w.value.clone()) {
                    obj.insert(fname.clone(), val);
                }
            }
            let pos = ent
                .position
                .as_ref()
                .and_then(MvRegister::winner)
                .and_then(|w| w.value.clone())
                .filter(|v| v.is_number() || v.is_string());
            mat_items.push((eid.clone(), pos, obj));
        }
        mat_items.sort_by(|a, b| {
            compare_position_values(a.1.as_ref(), b.1.as_ref()).then_with(|| a.0.cmp(&b.0))
        });
        root.insert(
            cname.clone(),
            Value::Array(mat_items.into_iter().map(|(_, _, o)| Value::Object(o)).collect()),
        );
    }

    // Build compact envelope against updated `root`
    let mut collections_out = Map::new();
    for (cname, entities) in &state.collections {
        let mat_list = root.get(cname).and_then(Value::as_array);
        let mut entities_out = Map::new();
        for (eid, ent) in entities {
            let mat_entity = mat_list.and_then(|arr| {
                arr.iter().find_map(|item| {
                    let obj = item.as_object()?;
                    let item_id = if cname == "groupConfigs" {
                        obj.get("path")?.as_str()?
                    } else {
                        obj.get("id")?.as_str()?
                    };
                    (item_id == eid).then_some(obj)
                })
            });
            let mut fields_out = Map::new();
            for (fname, freg) in &ent.fields {
                let mat_f = mat_entity.and_then(|m| m.get(fname));
                fields_out.insert(fname.clone(), compact_register(freg, mat_f, true));
            }
            let mut e_out = Map::new();
            e_out.insert("fields".to_string(), Value::Object(fields_out));
            if let Some(pos) = &ent.position {
                e_out.insert("position".to_string(), compact_register(pos, None, false));
            }
            e_out.insert(
                "presence".to_string(),
                compact_register(&ent.presence, None, false),
            );
            entities_out.insert(eid.clone(), Value::Object(e_out));
        }
        collections_out.insert(cname.clone(), json!({ "entities": entities_out }));
    }

    let mut settings_out = Map::new();
    for (enc_path, sreg) in &state.settings {
        let mat_s = decode_setting_path(enc_path)
            .ok()
            .and_then(|p| nested_setting(root, &p));
        settings_out.insert(enc_path.clone(), compact_register(sreg, mat_s, true));
    }

    let mut string_cols_out = Map::new();
    for (cname, entries) in &state.string_collections {
        let mut entries_out = Map::new();
        for (sval, sent) in entries {
            let mut e_out = Map::new();
            if let Some(pos) = &sent.position {
                e_out.insert("position".to_string(), compact_register(pos, None, false));
            }
            e_out.insert(
                "presence".to_string(),
                compact_register(&sent.presence, None, false),
            );
            entries_out.insert(sval.clone(), Value::Object(e_out));
        }
        string_cols_out.insert(cname.clone(), json!({ "entries": entries_out }));
    }

    let mut vector_out = Map::new();
    for (dev, cnt) in &state.vector {
        vector_out.insert(dev.clone(), json!(cnt));
    }

    let mut origins_out = Map::new();
    for (dev, omap) in &state.dot_origins {
        let mut dev_map = Map::new();
        for (cnt, rid) in omap {
            dev_map.insert(cnt.to_string(), Value::String(rid.clone()));
        }
        origins_out.insert(dev.clone(), Value::Object(dev_map));
    }

    root.insert(
        "convergentSync".to_string(),
        json!({
            "schemaVersion": 2,
            "encoding": "materialized-winner-v1",
            "state": {
                "collections": collections_out,
                "dotOrigins": origins_out,
                "hlc": {
                    "logical": state.hlc.logical,
                    "wallTime": state.hlc.wall_time
                },
                "settings": settings_out,
                "stringCollections": string_cols_out,
                "vector": vector_out
            }
        }),
    );
}

#[uniffi::export]
pub fn parse_orbit_sync_payload(payload_json: String) -> Result<ParsedCloudVault, OrbitCoreError> {
    let root = parse_payload_object(&payload_json)?;
    Ok(parse_cloud_vault_map(&root))
}

#[uniffi::export]
pub fn merge_and_build_orbit_sync_payload(
    baseline_payload_json: Option<String>,
    remote_payload_json: Option<String>,
    remote_schema_version: Option<u32>,
    local_snapshot: LocalVaultSyncInput,
    device_id: String,
    now_epoch_ms: u64,
) -> Result<MergedCloudVaultOutput, OrbitCoreError> {
    if device_id.trim().is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Device ID must not be empty".to_string(),
        });
    }
    if let Some(sv) = remote_schema_version {
        if sv != 2 {
            return Err(OrbitCoreError::InvalidInput {
                detail: format!("Unsupported remote syncSchemaVersion: {sv}"),
            });
        }
    }

    let base_map = match baseline_payload_json.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(js) => Some(parse_payload_object(js)?),
        None => None,
    };
    let remote_map = match remote_payload_json.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(js) => Some(parse_payload_object(js)?),
        None => None,
    };

    let base_parsed = base_map.as_ref().map(parse_cloud_vault_map);
    let remote_parsed = remote_map
        .as_ref()
        .map(parse_cloud_vault_map)
        .unwrap_or(ParsedCloudVault {
            hosts: Vec::new(),
            keys: Vec::new(),
            passwords: Vec::new(),
            snippets: Vec::new(),
            forwards: Vec::new(),
            pins: Vec::new(),
            has_convergent_v2: false,
        });

    // Filter unmodified Android default snippets when syncing into an existing remote vault that never had them
    let remote_snippet_ids: BTreeSet<&str> =
        remote_parsed.snippets.iter().map(|s| s.id.as_str()).collect();
    let local_snippets_filtered: Vec<CloudSyncSnippet> = local_snapshot
        .snippets
        .into_iter()
        .filter(|s| {
            remote_map.is_none()
                || remote_snippet_ids.contains(s.id.as_str())
                || !DEFAULT_BUILTIN_SNIPPET_IDS.contains(&s.id.as_str())
        })
        .collect();

    let merged_hosts = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.hosts.as_slice()),
        &local_snapshot.hosts,
        &remote_parsed.hosts,
        |h| h.id.clone(),
        hosts_equal,
    );
    let merged_keys = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.keys.as_slice()),
        &local_snapshot.keys,
        &remote_parsed.keys,
        |k| k.id.clone(),
        keys_equal,
    );
    let merged_passwords = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.passwords.as_slice()),
        &local_snapshot.passwords,
        &remote_parsed.passwords,
        |p| p.id.clone(),
        passwords_equal,
    );
    let merged_snippets = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.snippets.as_slice()),
        &local_snippets_filtered,
        &remote_parsed.snippets,
        |s| s.id.clone(),
        snippets_equal,
    );
    let merged_forwards = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.forwards.as_slice()),
        &local_snapshot.forwards,
        &remote_parsed.forwards,
        |f| f.id.clone(),
        forwards_equal,
    );
    let merged_pins = three_way_merge_list(
        base_parsed.as_ref().map(|b| b.pins.as_slice()),
        &local_snapshot.pins,
        &remote_parsed.pins,
        |p| p.trust_key.clone(),
        pins_equal,
    );

    // Check if local changes differ from remote (or if remote doesn't exist yet)
    let needs_upload = remote_map.is_none()
        || merged_hosts.len() != remote_parsed.hosts.len()
        || !merged_hosts
            .iter()
            .zip(remote_parsed.hosts.iter())
            .all(|(a, b)| hosts_equal(a, b))
        || merged_keys.len() != remote_parsed.keys.len()
        || !merged_keys
            .iter()
            .zip(remote_parsed.keys.iter())
            .all(|(a, b)| keys_equal(a, b))
        || merged_passwords.len() != remote_parsed.passwords.len()
        || !merged_passwords
            .iter()
            .zip(remote_parsed.passwords.iter())
            .all(|(a, b)| passwords_equal(a, b))
        || merged_snippets.len() != remote_parsed.snippets.len()
        || !merged_snippets
            .iter()
            .zip(remote_parsed.snippets.iter())
            .all(|(a, b)| snippets_equal(a, b))
        || merged_forwards.len() != remote_parsed.forwards.len()
        || !merged_forwards
            .iter()
            .zip(remote_parsed.forwards.iter())
            .all(|(a, b)| forwards_equal(a, b))
        || merged_pins.len() != remote_parsed.pins.len()
        || !merged_pins
            .iter()
            .zip(remote_parsed.pins.iter())
            .all(|(a, b)| pins_equal(a, b));

    // Preserve ALL Desktop-only top-level keys & per-entity fields from remote (or baseline)
    let template_root = remote_map
        .clone()
        .or_else(|| base_map.clone())
        .unwrap_or_default();
    let mut out_root = template_root.clone();

    let prev_hosts_json = index_json_entities(template_root.get("hosts"));
    let prev_keys_json = index_json_entities(template_root.get("keys"));
    let prev_identities_json = index_json_entities(template_root.get("identities"));
    let prev_snippets_json = index_json_entities(template_root.get("snippets"));
    let prev_forwards_json = index_json_entities(template_root.get("portForwardingRules"));

    let pwd_by_id: BTreeMap<&str, &CloudSyncPassword> = merged_passwords
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();

    // Build `hosts` JSON preserving non-SSH desktop hosts (telnet/serial/local/rdp/vnc) & unknown fields
    let mut hosts_json_vec: Vec<Map<String, Value>> = Vec::new();
    if let Some(arr) = template_root.get("hosts").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let proto = obj.get("protocol").and_then(Value::as_str).unwrap_or("ssh");
                if proto != "ssh" {
                    hosts_json_vec.push(obj.clone());
                }
            }
        }
    }
    for h in &merged_hosts {
        let mut obj = prev_hosts_json.get(&h.id).cloned().unwrap_or_default();
        obj.insert("id".to_string(), Value::String(h.id.clone()));
        obj.insert("label".to_string(), Value::String(h.name.clone()));
        obj.insert("hostname".to_string(), Value::String(h.hostname.clone()));
        obj.insert("port".to_string(), json!(h.port));
        obj.insert("username".to_string(), Value::String(h.username.clone()));
        obj.insert("group".to_string(), Value::String(h.group_raw.clone()));
        obj.insert(
            "tags".to_string(),
            Value::Array(h.tags.iter().cloned().map(Value::String).collect()),
        );
        if !obj.contains_key("os") {
            obj.insert("os".to_string(), Value::String("linux".to_string()));
        }
        if !obj.contains_key("protocol") {
            obj.insert("protocol".to_string(), Value::String("ssh".to_string()));
        }
        if h.favorite {
            obj.insert("pinned".to_string(), Value::Bool(true));
        } else {
            obj.remove("pinned");
        }
        if let Some(ts) = h.last_connected_at {
            obj.insert("lastConnectedAt".to_string(), json!(ts));
        }
        match &h.auth_key_id {
            Some(kid) => {
                obj.insert("identityFileId".to_string(), Value::String(kid.clone()));
                obj.insert("authMethod".to_string(), Value::String("key".to_string()));
            }
            None => {
                obj.remove("identityFileId");
            }
        }

        let synth_inline_id = inline_password_id(&h.id);
        match &h.auth_password_id {
            Some(pid) if pid == &synth_inline_id => {
                if let Some(pwd) = pwd_by_id.get(pid.as_str()) {
                    if let Ok(s) = std::str::from_utf8(&pwd.password_utf8) {
                        obj.insert("password".to_string(), Value::String(s.to_string()));
                        obj.insert("savePassword".to_string(), Value::Bool(true));
                    }
                }
            }
            Some(pid) => {
                obj.insert("identityId".to_string(), Value::String(pid.clone()));
                obj.remove("password");
            }
            None => {
                obj.remove("password");
                if obj
                    .get("identityId")
                    .and_then(Value::as_str)
                    .is_some_and(|iid| pwd_by_id.contains_key(iid))
                {
                    obj.remove("identityId");
                }
            }
        }

        match &h.jump_host_id {
            Some(jid) => {
                let keep_existing_chain = obj
                    .get("hostChain")
                    .and_then(Value::as_object)
                    .and_then(|hc| hc.get("hostIds"))
                    .and_then(Value::as_array)
                    .and_then(|ids| ids.last())
                    .and_then(Value::as_str)
                    == Some(jid.as_str());
                if !keep_existing_chain {
                    obj.insert("hostChain".to_string(), json!({ "hostIds": [jid] }));
                }
            }
            None => {
                obj.remove("hostChain");
            }
        }

        if h.keepalive_interval_secs != 15 || obj.contains_key("keepaliveInterval") {
            obj.insert(
                "keepaliveInterval".to_string(),
                json!(h.keepalive_interval_secs),
            );
            obj.insert("keepaliveOverride".to_string(), Value::Bool(true));
        }

        match &h.totp_uri {
            Some(uri) if !uri.trim().is_empty() => {
                let mut totp_obj = obj
                    .get("totp")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                totp_obj.insert("uri".to_string(), Value::String(uri.clone()));
                obj.insert("totp".to_string(), Value::Object(totp_obj));
            }
            _ => {
                obj.remove("totp");
            }
        }

        hosts_json_vec.push(obj);
    }

    // Build `keys` JSON
    let mut keys_json_vec: Vec<Map<String, Value>> = Vec::new();
    for k in &merged_keys {
        let mut obj = prev_keys_json.get(&k.id).cloned().unwrap_or_default();
        let pem_str = String::from_utf8_lossy(&k.private_key_utf8).to_string();
        obj.insert("id".to_string(), Value::String(k.id.clone()));
        obj.insert("label".to_string(), Value::String(k.name.clone()));
        if !obj.contains_key("type") {
            obj.insert(
                "type".to_string(),
                Value::String(algorithm_to_desktop_key_type(&k.algorithm).to_string()),
            );
        }
        obj.insert("privateKey".to_string(), Value::String(pem_str));
        if !k.public_key_openssh.is_empty() {
            obj.insert(
                "publicKey".to_string(),
                Value::String(k.public_key_openssh.clone()),
            );
        }
        if !obj.contains_key("source") {
            obj.insert("source".to_string(), Value::String("generated".to_string()));
        }
        if !obj.contains_key("category") {
            obj.insert("category".to_string(), Value::String("key".to_string()));
        }
        if !obj.contains_key("created") {
            obj.insert("created".to_string(), json!(now_epoch_ms));
        }
        keys_json_vec.push(obj);
    }

    // Build `identities` JSON (preserve key/certificate desktop identities, plus non-inline password identities)
    let mut identities_json_vec: Vec<Map<String, Value>> = Vec::new();
    if let Some(arr) = template_root.get("identities").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let auth_method = obj
                    .get("authMethod")
                    .and_then(Value::as_str)
                    .unwrap_or("password");
                let has_pwd = obj
                    .get("password")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if auth_method != "password" && !has_pwd {
                    identities_json_vec.push(obj.clone());
                }
            }
        }
    }
    for p in &merged_passwords {
        if p.id.starts_with("inline-pwd-") {
            continue;
        }
        let mut obj = prev_identities_json.get(&p.id).cloned().unwrap_or_default();
        let pwd_str = String::from_utf8_lossy(&p.password_utf8).to_string();
        obj.insert("id".to_string(), Value::String(p.id.clone()));
        obj.insert("label".to_string(), Value::String(p.name.clone()));
        obj.insert("username".to_string(), Value::String(p.username.clone()));
        obj.insert(
            "authMethod".to_string(),
            Value::String("password".to_string()),
        );
        obj.insert("password".to_string(), Value::String(pwd_str));
        if !obj.contains_key("created") {
            let created = if p.updated_at_epoch_ms > 0 {
                p.updated_at_epoch_ms as u64
            } else {
                now_epoch_ms
            };
            obj.insert("created".to_string(), json!(created));
        }
        identities_json_vec.push(obj);
    }

    // Build `snippets` JSON (preserving `kind: "script"` Desktop automation scripts!)
    let mut snippets_json_vec: Vec<Map<String, Value>> = Vec::new();
    if let Some(arr) = template_root.get("snippets").and_then(Value::as_array) {
        for item in arr {
            if let Some(obj) = item.as_object() {
                if obj.get("kind").and_then(Value::as_str).unwrap_or("snippet") != "snippet" {
                    snippets_json_vec.push(obj.clone());
                }
            }
        }
    }
    for s in &merged_snippets {
        let mut obj = prev_snippets_json.get(&s.id).cloned().unwrap_or_default();
        obj.insert("id".to_string(), Value::String(s.id.clone()));
        obj.insert("label".to_string(), Value::String(s.title.clone()));
        obj.insert("command".to_string(), Value::String(s.command.clone()));
        obj.insert("package".to_string(), Value::String(s.category.clone()));
        snippets_json_vec.push(obj);
    }

    // Build `portForwardingRules` JSON (preserving any rule lacking `hostId` on Desktop)
    let mut forwards_json_vec: Vec<Map<String, Value>> = Vec::new();
    if let Some(arr) = template_root
        .get("portForwardingRules")
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let ftype = obj.get("type").and_then(Value::as_str).unwrap_or("local");
                let has_host = obj
                    .get("hostId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty());
                if !["local", "remote", "dynamic"].contains(&ftype) || !has_host {
                    forwards_json_vec.push(obj.clone());
                }
            }
        }
    }
    for f in &merged_forwards {
        let mut obj = prev_forwards_json.get(&f.id).cloned().unwrap_or_default();
        obj.insert("id".to_string(), Value::String(f.id.clone()));
        obj.insert("label".to_string(), Value::String(f.name.clone()));
        obj.insert("type".to_string(), Value::String(f.forward_type.clone()));
        obj.insert("hostId".to_string(), Value::String(f.host_id.clone()));
        obj.insert(
            "bindAddress".to_string(),
            Value::String(f.bind_host.clone()),
        );
        obj.insert("localPort".to_string(), json!(f.local_port));
        if f.forward_type != "dynamic" {
            obj.insert(
                "remoteHost".to_string(),
                Value::String(f.remote_host.clone()),
            );
            obj.insert("remotePort".to_string(), json!(f.remote_port));
        }
        obj.insert("status".to_string(), Value::String("inactive".to_string()));
        if !obj.contains_key("createdAt") {
            obj.insert("createdAt".to_string(), json!(now_epoch_ms));
        }
        forwards_json_vec.push(obj);
    }

    // Build `knownHosts` JSON
    let mut known_hosts_vec: Vec<Value> = Vec::new();
    for p in &merged_pins {
        let bare_fp = p
            .fingerprint_sha256
            .strip_prefix("SHA256:")
            .unwrap_or(&p.fingerprint_sha256)
            .to_string();
        let discovered = if p.pinned_at_epoch_ms > 0 {
            p.pinned_at_epoch_ms as u64
        } else {
            now_epoch_ms
        };
        known_hosts_vec.push(json!({
            "id": format!("kh-{}", p.trust_key),
            "hostname": p.hostname,
            "port": p.port,
            "keyType": p.algorithm,
            "publicKey": p.fingerprint_sha256,
            "fingerprint": bare_fp,
            "discoveredAt": discovered
        }));
    }

    let is_v2 = remote_schema_version == Some(2) && remote_parsed.has_convergent_v2;
    out_root.insert("syncedAt".to_string(), json!(now_epoch_ms));
    out_root.insert("knownHosts".to_string(), Value::Array(known_hosts_vec));
    if !out_root.contains_key("customGroups") {
        out_root.insert("customGroups".to_string(), Value::Array(Vec::new()));
    }

    if is_v2 {
        let mut conv = hydrate_convergent_state(remote_map.as_ref().unwrap())?;
        conv.apply_entity_collection("hosts", &hosts_json_vec, &device_id, now_epoch_ms);
        conv.apply_entity_collection("keys", &keys_json_vec, &device_id, now_epoch_ms);
        conv.apply_entity_collection("identities", &identities_json_vec, &device_id, now_epoch_ms);
        conv.apply_entity_collection("snippets", &snippets_json_vec, &device_id, now_epoch_ms);
        conv.apply_entity_collection(
            "portForwardingRules",
            &forwards_json_vec,
            &device_id,
            now_epoch_ms,
        );
        materialize_and_encode_v2(&conv, &mut out_root);
    } else {
        out_root.remove("convergentSync");
        out_root.insert(
            "hosts".to_string(),
            Value::Array(hosts_json_vec.into_iter().map(Value::Object).collect()),
        );
        out_root.insert(
            "keys".to_string(),
            Value::Array(keys_json_vec.into_iter().map(Value::Object).collect()),
        );
        out_root.insert(
            "identities".to_string(),
            Value::Array(identities_json_vec.into_iter().map(Value::Object).collect()),
        );
        out_root.insert(
            "snippets".to_string(),
            Value::Array(snippets_json_vec.into_iter().map(Value::Object).collect()),
        );
        out_root.insert(
            "portForwardingRules".to_string(),
            Value::Array(forwards_json_vec.into_iter().map(Value::Object).collect()),
        );
    }

    let outgoing_payload_json =
        serde_json::to_string(&Value::Object(out_root)).map_err(|e| OrbitCoreError::Crypto {
            detail: format!("Failed to serialize merged SyncPayload: {e}"),
        })?;

    Ok(MergedCloudVaultOutput {
        merged_vault: ParsedCloudVault {
            hosts: merged_hosts,
            keys: merged_keys,
            passwords: merged_passwords,
            snippets: merged_snippets,
            forwards: merged_forwards,
            pins: merged_pins,
            has_convergent_v2: is_v2,
        },
        outgoing_payload_json,
        output_schema_version: if is_v2 { Some(2) } else { None },
        needs_upload,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keygen::generate_ed25519_key;

    #[test]
    fn three_way_merges_and_losslessly_preserves_desktop_only_fields_and_collections() {
        let gen_key = generate_ed25519_key("ops@orbit".to_string()).unwrap();
        let pem = String::from_utf8(gen_key.private_key_openssh.clone()).unwrap();

        let desktop_json = json!({
            "hosts": [{
                "id": "h-desk-1",
                "label": "Tokyo K8s",
                "hostname": "10.88.1.5",
                "port": 2222,
                "username": "ec2-user",
                "group": "AWS/ap-northeast-1",
                "tags": ["k8s", "prod"],
                "os": "linux",
                "protocol": "ssh",
                "identityFileId": "k-desk-1",
                "theme": "dracula",
                "keepaliveInterval": 15,
                "sftpBookmarks": [{"id": "bm1", "path": "/etc/kubernetes", "label": "K8s"}],
                "pinned": true
            }, {
                "id": "h-serial-1",
                "label": "Router Console",
                "hostname": "",
                "username": "",
                "tags": [],
                "os": "linux",
                "protocol": "serial",
                "serialConfig": {"path": "/dev/ttyUSB0", "baudRate": 115200}
            }],
            "keys": [{
                "id": "k-desk-1",
                "label": "AWS Prod Key",
                "type": "ED25519",
                "privateKey": pem,
                "source": "generated",
                "category": "key",
                "created": 1700000000000u64
            }],
            "identities": [{
                "id": "id-pwd-1",
                "label": "Bastion Login",
                "username": "ops",
                "authMethod": "password",
                "password": "bastion-secret-password",
                "created": 1700000000100u64
            }],
            "snippets": [{
                "id": "sc-1",
                "label": "Auto Deploy",
                "command": "console.log('nct')",
                "kind": "script",
                "language": "javascript"
            }],
            "notes": [{"id": "note-1", "title": "Runbook", "content": "# Steps", "createdAt": 1, "updatedAt": 2}],
            "aiSessions": [{"id": "ai-1", "title": "Debug"}],
            "pluginSidecars": {"version": 1, "entries": [{"pluginId": "p1", "data": "abc"}]},
            "knownHosts": [{
                "id": "kh-1",
                "hostname": "10.88.1.5",
                "port": 2222,
                "keyType": "ssh-ed25519",
                "publicKey": gen_key.public_key_openssh,
                "discoveredAt": 1700000000200u64
            }],
            "portForwardingRules": [{
                "id": "pf-dyn-1",
                "label": "SOCKS Proxy",
                "type": "dynamic",
                "localPort": 1080,
                "bindAddress": "127.0.0.1",
                "status": "inactive",
                "createdAt": 1700000000300u64
            }],
            "syncedAt": 1700000000500u64
        })
        .to_string();

        // Android starts with 1 new local host + default built-in snippets
        let local_input = LocalVaultSyncInput {
            hosts: vec![CloudSyncHost {
                id: "h-android-1".to_string(),
                name: "Edge Node".to_string(),
                hostname: "192.168.1.50".to_string(),
                port: 22,
                username: "root".to_string(),
                group_raw: "edge".to_string(),
                tags: vec!["mobile".to_string()],
                favorite: false,
                last_connected_at: None,
                auth_key_id: None,
                auth_password_id: None,
                inline_password_utf8: None,
                jump_host_id: None,
                keepalive_interval_secs: 15,
                totp_uri: None,
            }],
            keys: Vec::new(),
            passwords: Vec::new(),
            snippets: vec![CloudSyncSnippet {
                id: "sn-df".to_string(),
                title: "Disk usage".to_string(),
                category: "System".to_string(),
                command: "df -h".to_string(),
            }],
            forwards: Vec::new(),
            pins: Vec::new(),
        };

        let merged = merge_and_build_orbit_sync_payload(
            None,
            Some(desktop_json),
            None,
            local_input,
            "android-dev-1".to_string(),
            1700000999000,
        )
        .unwrap();

        assert!(merged.needs_upload);
        assert_eq!(merged.merged_vault.hosts.len(), 2);
        assert_eq!(merged.merged_vault.hosts[0].group_raw, "AWS/ap-northeast-1");
        assert_eq!(merged.merged_vault.keys.len(), 1);
        assert_eq!(
            merged.merged_vault.keys[0].fingerprint_sha256,
            gen_key.fingerprint_sha256
        );
        assert_eq!(merged.merged_vault.passwords.len(), 1);
        assert_eq!(merged.merged_vault.pins.len(), 1);
        assert_eq!(
            merged.merged_vault.pins[0].fingerprint_sha256,
            gen_key.fingerprint_sha256
        );

        // Verify ALL Desktop-only collections and per-host properties survived untouched!
        let out_val: Value = serde_json::from_str(&merged.outgoing_payload_json).unwrap();
        assert_eq!(out_val["notes"][0]["title"], "Runbook");
        assert_eq!(out_val["aiSessions"][0]["id"], "ai-1");
        assert_eq!(out_val["pluginSidecars"]["entries"][0]["pluginId"], "p1");
        assert_eq!(out_val["portForwardingRules"][0]["type"], "dynamic");
        assert_eq!(out_val["snippets"][0]["kind"], "script");
        // Serial host + 2 SSH hosts = 3 total hosts in cloud JSON!
        assert_eq!(out_val["hosts"].as_array().unwrap().len(), 3);
        let tokyo = out_val["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"] == "h-desk-1")
            .unwrap();
        assert_eq!(tokyo["theme"], "dracula");
        assert_eq!(tokyo["keepaliveInterval"], 15);
        assert_eq!(tokyo["group"], "AWS/ap-northeast-1");
    }

    #[test]
    fn updates_convergent_sync_v2_envelope_and_roundtrips_cleanly() {
        // Construct a canonical v2 remote payload created by desktop device "desk-1"
        let mut init_state = ConvState {
            vector: BTreeMap::new(),
            dot_origins: BTreeMap::new(),
            hlc: Hlc {
                wall_time: 1700000000000,
                logical: 0,
            },
            collections: BTreeMap::new(),
            settings: BTreeMap::new(),
            string_collections: BTreeMap::new(),
        };
        let mut desk_host = Map::new();
        desk_host.insert("id".to_string(), json!("h-v2-1"));
        desk_host.insert("label".to_string(), json!("V2 Bastion"));
        desk_host.insert("hostname".to_string(), json!("10.9.0.1"));
        desk_host.insert("port".to_string(), json!(22));
        desk_host.insert("username".to_string(), json!("admin"));
        desk_host.insert("group".to_string(), json!("prod"));
        desk_host.insert("tags".to_string(), json!(["v2"]));
        desk_host.insert("os".to_string(), json!("linux"));
        desk_host.insert("protocol".to_string(), json!("ssh"));
        init_state.apply_entity_collection("hosts", &[desk_host], "desk-1", 1700000000100);

        let mut v2_root = Map::new();
        for col in [
            "hosts",
            "keys",
            "identities",
            "proxyProfiles",
            "monitorPanels",
            "snippets",
            "customGroups",
            "snippetPackages",
            "notes",
            "noteGroups",
            "portForwardingRules",
            "browserBookmarks",
            "groupConfigs",
            "knownHosts",
        ] {
            v2_root.insert(col.to_string(), Value::Array(Vec::new()));
        }
        v2_root.insert("syncedAt".to_string(), json!(1700000000100u64));
        materialize_and_encode_v2(&init_state, &mut v2_root);
        let remote_v2_json = serde_json::to_string(&Value::Object(v2_root)).unwrap();

        // Android adds a second host onto the v2 vault
        let local = LocalVaultSyncInput {
            hosts: vec![CloudSyncHost {
                id: "h-v2-android".to_string(),
                name: "Mobile Host".to_string(),
                hostname: "10.9.0.99".to_string(),
                port: 2222,
                username: "ubuntu".to_string(),
                group_raw: "edge".to_string(),
                tags: Vec::new(),
                favorite: true,
                last_connected_at: None,
                auth_key_id: None,
                auth_password_id: None,
                inline_password_utf8: None,
                jump_host_id: None,
                keepalive_interval_secs: 15,
                totp_uri: None,
            }],
            keys: Vec::new(),
            passwords: Vec::new(),
            snippets: Vec::new(),
            forwards: Vec::new(),
            pins: Vec::new(),
        };

        let merged = merge_and_build_orbit_sync_payload(
            None,
            Some(remote_v2_json),
            Some(2),
            local,
            "android-1".to_string(),
            1700000050000,
        )
        .unwrap();

        assert_eq!(merged.output_schema_version, Some(2));
        assert!(merged.merged_vault.has_convergent_v2);
        assert_eq!(merged.merged_vault.hosts.len(), 2);

        // Verify the emitted v2 JSON re-hydrates without error and tracks both devices in version vector
        let emitted_map = parse_payload_object(&merged.outgoing_payload_json).unwrap();
        let rehydrated = hydrate_convergent_state(&emitted_map).unwrap();
        assert!(rehydrated.vector.get("desk-1").copied().unwrap_or(0) > 0);
        assert!(rehydrated.vector.get("android-1").copied().unwrap_or(0) > 0);
        for (dev, &max_cnt) in &rehydrated.vector {
            let origins = rehydrated.dot_origins.get(dev).unwrap();
            assert_eq!(origins.len() as u64, max_cnt);
        }
    }
}
