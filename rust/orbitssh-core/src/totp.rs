use std::collections::BTreeMap;

use ring::hmac;
use zeroize::Zeroizing;

use crate::OrbitCoreError;

#[derive(Debug, Clone, uniffi::Record)]
pub struct TotpCodeResult {
    pub code: String,
    pub seconds_remaining: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ParsedSshConfigHost {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub proxy_jump_alias: Option<String>,
}

#[derive(Clone, Copy)]
enum TotpHashAlg {
    Sha1,
    Sha256,
    Sha512,
}

struct ParsedTotpConfig {
    secret: Zeroizing<Vec<u8>>,
    digits: u32,
    period: u64,
    alg: TotpHashAlg,
}

fn decode_base32_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>, OrbitCoreError> {
    let mut bits: u32 = 0;
    let mut bit_count: u32 = 0;
    let mut out = Zeroizing::new(Vec::new());

    for ch in raw.chars() {
        if ch == '=' || ch == ' ' || ch == '-' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => 26 + (ch as u32) - ('2' as u32),
            _ => {
                return Err(OrbitCoreError::InvalidInput {
                    detail: "Invalid Base32 character in TOTP secret".to_string(),
                });
            }
        };
        bits = (bits << 5) | val;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            out.push(((bits >> bit_count) & 0xFF) as u8);
        }
    }

    if out.is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "TOTP secret cannot be empty".to_string(),
        });
    }
    Ok(out)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_totp_input(uri_or_secret: &str) -> Result<ParsedTotpConfig, OrbitCoreError> {
    let trimmed = uri_or_secret.trim();
    if trimmed.is_empty() {
        return Err(OrbitCoreError::InvalidInput {
            detail: "TOTP configuration is empty".to_string(),
        });
    }

    if !trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let secret = decode_base32_secret(trimmed)?;
        return Ok(ParsedTotpConfig {
            secret,
            digits: 6,
            period: 30,
            alg: TotpHashAlg::Sha1,
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("otpauth://totp/") && !lower.starts_with("otpauth://totp?") {
        return Err(OrbitCoreError::InvalidInput {
            detail: "Only otpauth://totp URIs are supported".to_string(),
        });
    }

    let query = trimmed
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or(q))
        .ok_or_else(|| OrbitCoreError::InvalidInput {
            detail: "otpauth URI is missing query parameters".to_string(),
        })?;

    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.insert(k.to_ascii_lowercase(), percent_decode(v));
    }

    let secret_raw = params.get("secret").ok_or_else(|| OrbitCoreError::InvalidInput {
        detail: "otpauth URI is missing 'secret' parameter".to_string(),
    })?;
    let secret = decode_base32_secret(secret_raw)?;

    let digits = match params.get("digits").map(String::as_str) {
        Some(d) => {
            let parsed = d.parse::<u32>().map_err(|_| OrbitCoreError::InvalidInput {
                detail: "Invalid TOTP digits parameter".to_string(),
            })?;
            if !(6..=8).contains(&parsed) {
                return Err(OrbitCoreError::InvalidInput {
                    detail: "TOTP digits must be between 6 and 8".to_string(),
                });
            }
            parsed
        }
        None => 6,
    };

    let period = match params.get("period").map(String::as_str) {
        Some(p) => {
            let parsed = p.parse::<u64>().map_err(|_| OrbitCoreError::InvalidInput {
                detail: "Invalid TOTP period parameter".to_string(),
            })?;
            if !(10..=120).contains(&parsed) {
                return Err(OrbitCoreError::InvalidInput {
                    detail: "TOTP period must be between 10 and 120 seconds".to_string(),
                });
            }
            parsed
        }
        None => 30,
    };

    let alg = match params
        .get("algorithm")
        .map(|s| s.to_ascii_uppercase())
        .as_deref()
    {
        None | Some("SHA1") | Some("SHA-1") => TotpHashAlg::Sha1,
        Some("SHA256") | Some("SHA-256") => TotpHashAlg::Sha256,
        Some("SHA512") | Some("SHA-512") => TotpHashAlg::Sha512,
        Some(other) => {
            return Err(OrbitCoreError::InvalidInput {
                detail: format!("Unsupported TOTP hash algorithm: {other}"),
            });
        }
    };

    Ok(ParsedTotpConfig {
        secret,
        digits,
        period,
        alg,
    })
}

/// Normalizes a raw Base32 secret or `otpauth://totp/...` URI into a validated `otpauth://totp` URI
/// compatible with OrbitSSH Desktop's `HostTotpConfig.uri`.
#[uniffi::export]
pub fn normalize_host_totp_uri(label: String, uri_or_secret: String) -> Result<String, OrbitCoreError> {
    let trimmed = uri_or_secret.trim();
    let _ = parse_totp_input(trimmed)?;
    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        Ok(trimmed.to_string())
    } else {
        let clean_secret: String = trimmed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let safe_label: String = label
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
            .collect();
        let tag = if safe_label.is_empty() { "OrbitSSH" } else { &safe_label };
        Ok(format!("otpauth://totp/{tag}?secret={clean_secret}&digits=6&period=30"))
    }
}

/// Computes an RFC 6238 TOTP verification code at `unix_time_secs`.
#[uniffi::export]
pub fn generate_host_totp_code(
    uri_or_secret: String,
    unix_time_secs: u64,
) -> Result<TotpCodeResult, OrbitCoreError> {
    let cfg = parse_totp_input(&uri_or_secret)?;
    let counter = unix_time_secs / cfg.period;
    let seconds_remaining = (cfg.period - (unix_time_secs % cfg.period)) as u32;

    let ring_alg = match cfg.alg {
        TotpHashAlg::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        TotpHashAlg::Sha256 => hmac::HMAC_SHA256,
        TotpHashAlg::Sha512 => hmac::HMAC_SHA512,
    };

    let key = hmac::Key::new(ring_alg, &cfg.secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let mac = tag.as_ref();
    let offset = (mac[mac.len() - 1] & 0x0F) as usize;
    let binary = ((u32::from(mac[offset] & 0x7F)) << 24)
        | ((u32::from(mac[offset + 1])) << 16)
        | ((u32::from(mac[offset + 2])) << 8)
        | u32::from(mac[offset + 3]);

    let modulus = 10u32.pow(cfg.digits);
    let otp = binary % modulus;
    let code = format!("{:0width$}", otp, width = cfg.digits as usize);

    Ok(TotpCodeResult {
        code,
        seconds_remaining,
    })
}

#[derive(Default, Clone)]
struct PartialSshBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    proxy_jump: Option<String>,
}

fn split_config_directive(line: &str) -> Option<(String, String)> {
    // Strip unquoted `#` comments
    let mut in_quotes = false;
    let mut clean_end = line.len();
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            clean_end = idx;
            break;
        }
    }
    let trimmed = line[..clean_end].trim();
    if trimmed.is_empty() {
        return None;
    }

    let first_sep = trimmed
        .find(|c: char| c.is_whitespace() || c == '=')?;
    let key = trimmed[..first_sep].trim().to_ascii_lowercase();
    let mut rest = trimmed[first_sep..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    let unquoted = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(rest)
        .trim()
        .to_string();
    if key.is_empty() || unquoted.is_empty() {
        None
    } else {
        Some((key, unquoted))
    }
}

/// Parses an OpenSSH `~/.ssh/config` text into concrete host entries, applying global `Host *`
/// defaults and resolving single/chained `ProxyJump` hop aliases.
#[uniffi::export]
pub fn parse_openssh_config(config_text: String) -> Vec<ParsedSshConfigHost> {
    let mut blocks: Vec<PartialSshBlock> = Vec::new();
    let mut current = PartialSshBlock {
        patterns: vec!["*".to_string()],
        ..Default::default()
    };

    for raw_line in config_text.lines() {
        let Some((key, val)) = split_config_directive(raw_line) else {
            continue;
        };
        match key.as_str() {
            "host" => {
                blocks.push(current);
                let patterns = val
                    .split_whitespace()
                    .map(|s| s.trim_matches('"').to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                current = PartialSshBlock {
                    patterns,
                    ..Default::default()
                };
            }
            "match" => {
                blocks.push(current);
                // Ignore complex `Match exec` blocks by assigning an ignored wildcard marker
                current = PartialSshBlock {
                    patterns: vec!["!match".to_string()],
                    ..Default::default()
                };
            }
            "hostname" => {
                if current.hostname.is_none() {
                    current.hostname = Some(val);
                }
            }
            "user" => {
                if current.user.is_none() {
                    current.user = Some(val);
                }
            }
            "port" => {
                if current.port.is_none() {
                    if let Ok(p) = val.parse::<u16>() {
                        if p > 0 {
                            current.port = Some(p);
                        }
                    }
                }
            }
            "proxyjump" => {
                if current.proxy_jump.is_none() && val.to_ascii_lowercase() != "none" {
                    let last_hop = val
                        .split(',')
                        .next_back()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    current.proxy_jump = last_hop;
                }
            }
            _ => {}
        }
    }
    blocks.push(current);

    // Collect `Host *` global fallback values (first-match semantics per OpenSSH)
    let mut global_user: Option<String> = None;
    let mut global_port: Option<u16> = None;
    let mut global_jump: Option<String> = None;
    for b in &blocks {
        if b.patterns.iter().any(|p| p == "*") {
            if global_user.is_none() {
                global_user = b.user.clone();
            }
            if global_port.is_none() {
                global_port = b.port;
            }
            if global_jump.is_none() {
                global_jump = b.proxy_jump.clone();
            }
        }
    }

    let mut seen_aliases = BTreeMap::new();
    let mut result = Vec::new();
    for b in &blocks {
        for pat in &b.patterns {
            if pat.contains('*') || pat.contains('?') || pat.starts_with('!') {
                continue;
            }
            if seen_aliases.contains_key(pat) {
                continue;
            }
            seen_aliases.insert(pat.clone(), true);
            let raw_host = b.hostname.as_deref().unwrap_or(pat);
            let resolved_host = raw_host.replace("%h", pat);
            if resolved_host.trim().is_empty() {
                continue;
            }
            let port = b.port.or(global_port).unwrap_or(22);
            let username = b
                .user
                .clone()
                .or_else(|| global_user.clone())
                .unwrap_or_else(|| "root".to_string());
            let proxy_jump_alias = b
                .proxy_jump
                .clone()
                .or_else(|| global_jump.clone())
                .filter(|j| j != pat);

            result.push(ParsedSshConfigHost {
                alias: pat.clone(),
                hostname: resolved_host,
                port,
                username,
                proxy_jump_alias,
            });
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_rfc6238_totp_codes_for_sha1_and_otpauth_uris() {
        // RFC 6238 Appendix B SHA1 secret "12345678901234567890" == Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        let uri = "otpauth://totp/OrbitSSH:prod?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1";
        let r59 = generate_host_totp_code(uri.to_string(), 59).unwrap();
        assert_eq!(r59.code, "94287082");
        assert_eq!(r59.seconds_remaining, 1);

        let r1111111109 = generate_host_totp_code(uri.to_string(), 1_111_111_109).unwrap();
        assert_eq!(r1111111109.code, "07081804");

        // Bare Base32 6-digit default
        let norm = normalize_host_totp_uri("bastion-1".to_string(), "JBSW Y3DP-EHPK 3PXP".to_string()).unwrap();
        assert!(norm.starts_with("otpauth://totp/bastion-1?secret=JBSWY3DPEHPK3PXP"));
        let six = generate_host_totp_code(norm, 1_700_000_000).unwrap();
        assert_eq!(six.code.len(), 6);
    }

    #[test]
    fn parses_openssh_config_with_wildcards_and_proxyjump() {
        let cfg = r#"
            # Global defaults
            Host *
                User ops
                Port 2222

            Host bastion
                HostName 203.0.113.10
                Port 22
                User ec2-user

            Host prod-api prod-worker
                HostName 10.20.1.15
                ProxyJump bastion

            Host *.internal
                User ignored
        "#;

        let parsed = parse_openssh_config(cfg.to_string());
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].alias, "bastion");
        assert_eq!(parsed[0].hostname, "203.0.113.10");
        assert_eq!(parsed[0].port, 22);
        assert_eq!(parsed[0].username, "ec2-user");
        assert!(parsed[0].proxy_jump_alias.is_none());

        assert_eq!(parsed[1].alias, "prod-api");
        assert_eq!(parsed[1].port, 2222);
        assert_eq!(parsed[1].username, "ops");
        assert_eq!(parsed[1].proxy_jump_alias.as_deref(), Some("bastion"));
    }
}
