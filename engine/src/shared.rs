use isideload::{SideloadError, auth::apple_account::TwoFactorCallbackResponse};
use rootcause::prelude::*;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::Path,
    time::SystemTime,
};

pub(crate) fn profile_matches(
    d: &plist::Dictionary,
    team: &str,
    bundle: &str,
    udid: &str,
    cert: &[u8],
) -> bool {
    let strings_contain = |key: &str, s: &str, ignore_case: bool| {
        d.get(key).and_then(|v| v.as_array()).is_some_and(|a| {
            a.iter().any(|v| {
                v.as_string().is_some_and(|item| {
                    if ignore_case {
                        item.eq_ignore_ascii_case(s)
                    } else {
                        item == s
                    }
                })
            })
        })
    };
    strings_contain("TeamIdentifier", team, false)
        && strings_contain("ProvisionedDevices", udid, true)
        && d.get("Entitlements")
            .and_then(|v| v.as_dictionary())
            .and_then(|v| v.get("application-identifier"))
            .and_then(|v| v.as_string())
            == Some(format!("{team}.{bundle}").as_str())
        && d.get("DeveloperCertificates")
            .and_then(|v| v.as_array())
            .is_some_and(|a| a.iter().any(|v| v.as_data() == Some(cert)))
        && d.get("ExpirationDate")
            .and_then(|v| v.as_date())
            .is_some_and(|date| SystemTime::from(date) > SystemTime::now())
}

pub(crate) fn profile_has_app_group(d: &plist::Dictionary, group_id: &str) -> bool {
    d.get("Entitlements")
        .and_then(|v| v.as_dictionary())
        .and_then(|v| v.get("com.apple.security.application-groups"))
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.iter().any(|v| v.as_string() == Some(group_id)))
}

pub(crate) fn profile_has_increased_memory(d: &plist::Dictionary) -> bool {
    d.get("Entitlements")
        .and_then(|v| v.as_dictionary())
        .and_then(|v| v.get("com.apple.developer.kernel.increased-memory-limit"))
        .and_then(|v| v.as_boolean())
        == Some(true)
}

#[cfg(test)]
pub(crate) fn check_downloaded_profile(
    raw: &[u8],
    team: &str,
    bundle: &str,
    udid: &str,
    cert: &[u8],
) -> Result<(), Report> {
    check_downloaded_profile_entitlements(raw, team, bundle, udid, cert, None, false)
}

pub(crate) fn check_downloaded_profile_entitlements(
    raw: &[u8],
    team: &str,
    bundle: &str,
    udid: &str,
    cert: &[u8],
    expected_group: Option<&str>,
    expect_increased_memory: bool,
) -> Result<(), Report> {
    // Apple supplies a CMS-wrapped XML plist over validated TLS. This checks
    // content association/expiry, not an independent CMS trust-chain verdict.
    let start = raw
        .windows(5)
        .position(|w| w == b"<?xml")
        .ok_or_else(|| report!("profile_xml_missing"))?;
    let end = raw[start..]
        .windows(8)
        .position(|w| w == b"</plist>")
        .ok_or_else(|| report!("profile_xml_end_missing"))?
        + start
        + 8;
    let value = plist::Value::from_reader_xml(&raw[start..end])?;
    let Some(dict) = value.as_dictionary() else {
        bail!("profile_association_or_expiry_mismatch");
    };
    if !profile_matches(dict, team, bundle, udid, cert) {
        bail!("profile_association_or_expiry_mismatch");
    }
    if let Some(group_id) = expected_group
        && !profile_has_app_group(dict, group_id)
    {
        bail!("profile_app_group_missing");
    }
    if expect_increased_memory && !profile_has_increased_memory(dict) {
        bail!("profile_increased_memory_missing");
    }
    Ok(())
}

pub(crate) fn valid_bundle(s: &str) -> bool {
    s.len() <= 180
        && s.contains('.')
        && s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

pub(crate) fn valid_udid(s: &str) -> bool {
    (s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        || (s.len() == 25
            && s.as_bytes()[8] == b'-'
            && s.bytes()
                .enumerate()
                .all(|(i, b)| i == 8 || b.is_ascii_hexdigit()))
}

pub(crate) fn parse_code(s: &str) -> Option<TwoFactorCallbackResponse> {
    match s {
        "q" => Some(TwoFactorCallbackResponse::Abort),
        "d" => Some(TwoFactorCallbackResponse::SendToDevices),
        "r" => Some(TwoFactorCallbackResponse::ResendCode),
        _ if s.starts_with('p') => s[1..]
            .parse::<u32>()
            .ok()
            .filter(|x| *x > 0)
            .map(TwoFactorCallbackResponse::SendSms),
        _ if s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()) => {
            Some(TwoFactorCallbackResponse::SubmitCode(s.to_owned()))
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) fn write_new(path: &Path, data: &[u8]) -> Result<(), Report> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

pub(crate) fn pack_signed(root: &Path, output: &Path) -> Result<(), Report> {
    pack_signed_with_progress(root, output, |_| {})
}

pub(crate) fn pack_signed_with_progress<F: FnMut(f64)>(
    root: &Path,
    output: &Path,
    mut on_progress: F,
) -> Result<(), Report> {
    let file = OpenOptions::new().write(true).create_new(true).open(output)?;
    let mut writer = zip::ZipWriter::new(io::BufWriter::with_capacity(256 * 1024, file));
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    for entry in walkdir::WalkDir::new(root).sort_by_file_name() {
        let entry = entry?;
        if entry.file_type().is_symlink() {
            bail!("unsupported_archive_symlink");
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let len = entry.metadata()?.len();
        total_bytes = total_bytes.saturating_add(len);
        entries.push((entry.into_path(), len));
    }
    let mut packed_bytes = 0u64;
    let mut last_step = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for (path, len) in entries {
        let name = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        let name = apple_codesign_quick::bundle::rhinesign_ipa_name(&name);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(3))
            .large_file(len >= 0xffff_ffff)
            .unix_permissions(0o755);
        writer.start_file(name, opts)?;
        let mut src = fs::File::open(&path)?;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            packed_bytes = packed_bytes.saturating_add(n as u64);
            if total_bytes > 0 {
                let step = packed_bytes.saturating_mul(40) / total_bytes;
                if step > last_step {
                    last_step = step;
                    on_progress((packed_bytes as f64 / total_bytes as f64).min(1.0));
                }
            }
        }
    }
    on_progress(1.0);
    let mut out = writer.finish()?;
    out.flush()?;
    out.get_ref().sync_all()?;
    Ok(())
}

pub(crate) const PROTECTED_INFO_KEYS: [&str; 5] = [
    "LSSupportsGameMode",
    "CADisableMinimumFrameDurationOnPhone",
    "CFBundleVersion",
    "CFBundleShortVersionString",
    "CFBundleExecutable",
];

#[derive(Default)]
pub(crate) struct ArchiveSnapshot {
    pub expected_names: Vec<String>,
    pub protected_resources: Vec<(String, u64, u32)>,
    pub protected_info: Vec<(String, Vec<(&'static str, Option<plist::Value>)>)>,
}

pub(crate) fn is_macho_magic(magic: [u8; 4]) -> bool {
    [
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xca, 0xfe, 0xba, 0xbf],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xfe, 0xed, 0xfa, 0xce],
    ]
    .contains(&magic)
}

pub(crate) fn obsolete_store_signature(name: &str) -> bool {
    // The pinned signer removes SC_Info from executable bundles. It is obsolete
    // App Store signature metadata, not an application resource. Do not exempt
    // arbitrary resource directories that happen to be called SC_Info.
    name.split_once("/SC_Info/").is_some_and(|(bundle, _)| {
        bundle.ends_with(".app") || bundle.ends_with(".framework") || bundle.ends_with(".appex")
    })
}

pub(crate) fn verify_selected_resources_snapshot<F: FnMut(f64)>(
    snapshot: &ArchiveSnapshot,
    output: &Path,
    excluded: &std::collections::BTreeSet<String>,
    mut on_progress: F,
) -> Result<(), Report> {
    let file = fs::File::open(output).map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            report!("signed_partial_missing")
        } else {
            e.into()
        }
    })?;
    let mut signed = zip::ZipArchive::new(io::BufReader::with_capacity(256 * 1024, file))?;
    let mut total_bytes = 0u64;
    for i in 0..signed.len() {
        total_bytes = total_bytes.saturating_add(signed.by_index(i)?.size());
    }
    let mut names = std::collections::HashSet::new();
    let mut verified_bytes = 0u64;
    let mut last_step = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for i in 0..signed.len() {
        let mut f = signed.by_index(i)?;
        if !names.insert(f.name().to_owned()) || excluded.iter().any(|p| f.name().starts_with(p)) {
            bail!("duplicate_signed_entry");
        }
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            verified_bytes = verified_bytes.saturating_add(n as u64);
            if total_bytes > 0 {
                let step = verified_bytes.saturating_mul(30) / total_bytes;
                if step > last_step {
                    last_step = step;
                    on_progress((verified_bytes as f64 / total_bytes as f64).min(0.92));
                }
            }
        }
    }
    for name in &snapshot.expected_names {
        if !names.contains(name) {
            bail!("protected_resource_changed");
        }
    }
    for (name, expected_size, expected_crc) in &snapshot.protected_resources {
        let out = signed.by_name(name)?;
        if out.size() != *expected_size || out.crc32() != *expected_crc {
            bail!("protected_resource_changed");
        }
    }
    for (name, expected_keys) in &snapshot.protected_info {
        let mut new_file = signed.by_name(name)?;
        if new_file.size() > 8 * 1024 * 1024 {
            bail!("info_plist_too_large");
        }
        let mut new_bytes = Vec::new();
        new_file.read_to_end(&mut new_bytes)?;
        let new = plist::Value::from_reader(io::Cursor::new(new_bytes))?;
        for (key, old_val) in expected_keys {
            if old_val.as_ref() != new.as_dictionary().and_then(|d| d.get(*key)) {
                bail!("protected_info_key_changed");
            }
        }
    }
    on_progress(1.0);
    Ok(())
}

#[cfg(test)]
pub(crate) fn verify_resources(input: &Path, output: &Path) -> Result<(), Report> {
    verify_selected_resources(input, output, &std::collections::BTreeSet::new())
}
pub(crate) fn verify_selected_resources(
    input: &Path,
    output: &Path,
    excluded: &std::collections::BTreeSet<String>,
) -> Result<(), Report> {
    verify_selected_resources_with_progress(input, output, excluded, |_| {})
}
pub(crate) fn verify_selected_resources_with_progress<F: FnMut(f64)>(
    input: &Path,
    output: &Path,
    excluded: &std::collections::BTreeSet<String>,
    mut on_progress: F,
) -> Result<(), Report> {
    let mut original = zip::ZipArchive::new(io::BufReader::with_capacity(
        256 * 1024,
        fs::File::open(input)?,
    ))?;
    let mut signed = zip::ZipArchive::new(io::BufReader::with_capacity(
        256 * 1024,
        fs::File::open(output)?,
    ))?;
    let mut total_bytes = 0u64;
    for i in 0..signed.len() {
        total_bytes = total_bytes.saturating_add(signed.by_index(i)?.size());
    }
    // All files are decompressed to validate CRC. Original resource archives must
    // retain their exact decompressed size and CRC, independent of compression.
    let mut names = std::collections::HashSet::new();
    let mut verified_bytes = 0u64;
    let mut last_step = 0u64;
    let mut buf = vec![0u8; 256 * 1024];
    for i in 0..signed.len() {
        let mut f = signed.by_index(i)?;
        if !names.insert(f.name().to_owned()) || excluded.iter().any(|p| f.name().starts_with(p)) {
            bail!("duplicate_signed_entry");
        }
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            verified_bytes = verified_bytes.saturating_add(n as u64);
            if total_bytes > 0 {
                let step = verified_bytes.saturating_mul(30) / total_bytes;
                if step > last_step {
                    last_step = step;
                    on_progress((verified_bytes as f64 / total_bytes as f64).min(0.92));
                }
            }
        }
    }
    for i in 0..original.len() {
        let mut f = original.by_index(i)?;
        if f.is_dir() || excluded.iter().any(|p| f.name().starts_with(p)) {
            continue;
        }
        if !obsolete_store_signature(f.name())
            && !f.name().contains("/_CodeSignature/")
            && !names.contains(f.name())
        {
            bail!("protected_resource_changed");
        }
        if !f.is_dir()
            && !obsolete_store_signature(f.name())
            && !f.name().ends_with("Info.plist")
            && !f.name().ends_with("embedded.mobileprovision")
            && !f.name().contains("/_CodeSignature/")
            && !f.name().ends_with(".dylib")
        {
            let mut magic = [0u8; 4];
            let n = f.read(&mut magic)?;
            let macho = n == 4 && is_macho_magic(magic);
            if !macho {
                let out = signed.by_name(f.name())?;
                if out.size() != f.size() || out.crc32() != f.crc32() {
                    bail!("protected_resource_changed");
                }
            }
        }
        if f.name().ends_with(".app/Info.plist") || f.name().ends_with(".appex/Info.plist") {
            if f.size() > 8 * 1024 * 1024 {
                bail!("info_plist_too_large");
            }
            let mut old_bytes = Vec::new();
            f.read_to_end(&mut old_bytes)?;
            let old = plist::Value::from_reader(io::Cursor::new(old_bytes))?;
            let mut new_file = signed.by_name(f.name())?;
            if new_file.size() > 8 * 1024 * 1024 {
                bail!("info_plist_too_large");
            }
            let mut new_bytes = Vec::new();
            new_file.read_to_end(&mut new_bytes)?;
            let new = plist::Value::from_reader(io::Cursor::new(new_bytes))?;
            for key in PROTECTED_INFO_KEYS {
                if old.as_dictionary().and_then(|d| d.get(key))
                    != new.as_dictionary().and_then(|d| d.get(key))
                {
                    bail!("protected_info_key_changed");
                }
            }
        }
    }
    on_progress(1.0);
    Ok(())
}

pub(crate) fn is_anisette_identity_rejected(report: &Report) -> bool {
    report.iter_reports().any(|n| {
        n.downcast_current_context::<SideloadError>().is_some_and(|e| {
            matches!(
                e,
                SideloadError::AuthWithMessage(-29004 | -22410 | -332000, _)
            )
        })
    })
}

pub(crate) fn is_auth_29004_error(report: &Report) -> bool {
    report.iter_reports().any(|n| {
        n.downcast_current_context::<SideloadError>()
            .is_some_and(|e| matches!(e, SideloadError::AuthWithMessage(-29004, _)))
    })
}

pub(crate) fn is_auth_20970_error(report: &Report) -> bool {
    report.iter_reports().any(|n| {
        n.downcast_current_context::<SideloadError>()
            .is_some_and(|e| matches!(e, SideloadError::AuthWithMessage(-20970, _)))
    })
}

pub(crate) fn is_anisette_error(report: &Report) -> bool {
    report
        .iter_reports()
        .filter_map(|n| {
            n.downcast_current_context::<&str>()
                .copied()
                .or_else(|| n.downcast_current_context::<String>().map(String::as_str))
        })
        .any(|s| {
            matches!(
                s,
                "Failed to get anisette client info"
                    | "Failed to request /v3/client_info from anisette server"
                    | "anisette server returned an error for /v3/client_info"
                    | "Failed to parse /v3/client_info response"
                    | "Failed to connect to provisioning socket"
                    | "Timed out connecting to provisioning socket. Try a different anisette server."
                    | "Provisioning socket closed unexpectedly"
                    | "Anisette provisioning timed out"
                    | "Anisette provisioning failed: invalid identifier"
                    | "Anisette provisioning failed: start provisioning error"
                    | "Anisette provisioning failed: end provisioning error"
                    | "Failed to provision"
                    | "Failed to get anisette data for login"
                    | "Failed to get anisette headers"
            )
        })
}

pub(crate) fn is_transient_auth_network_error(report: &Report) -> bool {
    if report.iter_reports().any(|n| {
        n.downcast_current_context::<SideloadError>()
            .is_some_and(|e| matches!(e, SideloadError::AuthWithMessage(_, _)))
    }) {
        return false;
    }
    let contexts: Vec<&str> = report
        .iter_reports()
        .filter_map(|n| {
            n.downcast_current_context::<&str>()
                .copied()
                .or_else(|| n.downcast_current_context::<String>().map(String::as_str))
        })
        .collect();
    if contexts.iter().any(|&s| {
        matches!(
            s,
            "Received error response from grandslam"
                | "Received 429 Too Many Requests, no retries left"
                | "Received 503 Service Unavailable, no retries left"
                | "Trusted device 2FA rejected"
        )
    }) {
        return false;
    }
    contexts.iter().any(|&s| {
        matches!(
            s,
            "Failed to fetch URL Bag"
                | "Failed to read URL Bag response text"
                | "Failed to send grandslam request"
                | "Failed to read grandslam response as text"
                | "Failed to request /v3/client_info from anisette server"
                | "Failed to connect to provisioning socket"
                | "Timed out connecting to provisioning socket. Try a different anisette server."
        )
    })
}

fn is_tun_fake_ip_active() -> bool {
    use std::net::{IpAddr, ToSocketAddrs};
    ("gsa.apple.com", 443)
        .to_socket_addrs()
        .map(|addrs| {
            addrs.into_iter().any(|addr| match addr.ip() {
                IpAddr::V4(v4) => {
                    let o = v4.octets();
                    o[0] == 198 && (o[1] & 0xfe) == 18
                }
                IpAddr::V6(_) => false,
            })
        })
        .unwrap_or(false)
}

enum TransportHint {
    Timeout,
    Tls,
    Dns,
    Proxy,
    Refused,
    Reset,
}

fn classify_transport_hint(report: &Report) -> Option<TransportHint> {
    let joined = format!("{report} {report:?}").to_ascii_lowercase();
    if joined.contains("timed out") || joined.contains("timeout") {
        return Some(TransportHint::Timeout);
    }
    if joined.contains("tls")
        || joined.contains("certificate")
        || joined.contains("handshake")
        || joined.contains("schannel")
        || joined.contains("sec_e_")
        || joined.contains("ssl")
    {
        return Some(TransportHint::Tls);
    }
    if joined.contains("dns")
        || joined.contains("resolve")
        || joined.contains("lookup address")
        || joined.contains("no such host")
        || joined.contains("11001")
    {
        return Some(TransportHint::Dns);
    }
    if joined.contains("proxy") || joined.contains("tunnel") || joined.contains("407") {
        return Some(TransportHint::Proxy);
    }
    if joined.contains("refused") || joined.contains("10061") {
        return Some(TransportHint::Refused);
    }
    if joined.contains("reset")
        || joined.contains("closed")
        || joined.contains("eof")
        || joined.contains("broken pipe")
        || joined.contains("aborted")
        || joined.contains("incomplete")
        || joined.contains("10054")
        || joined.contains("10053")
    {
        return Some(TransportHint::Reset);
    }
    None
}

pub(crate) fn safe_error(report: &Report) -> String {
    safe_error_with_tun(report, None)
}

pub(crate) fn safe_error_with_tun(report: &Report, tun_override: Option<bool>) -> String {
    // Typed local failures are safe to classify without exposing paths or responses.
    let mut local_code = None;
    let mut corrupt_archive_data = false;
    for node in report.iter_reports() {
        if let Some(e) = node.downcast_current_context::<io::Error>() {
            if e.kind() == io::ErrorKind::InvalidData {
                corrupt_archive_data = true;
            }
            local_code = Some(format!(
                "IO/{:?}/{}",
                e.kind(),
                e.raw_os_error()
                    .map(|x| x.to_string())
                    .unwrap_or_else(|| "none".into())
            ));
        }
        if let Some(e) = node.downcast_current_context::<zip::result::ZipError>() {
            if matches!(
                e,
                zip::result::ZipError::InvalidArchive(_)
                    | zip::result::ZipError::UnsupportedArchive(_)
            ) {
                corrupt_archive_data = true;
            }
            local_code = Some(match e {
                zip::result::ZipError::Io(e) => {
                    if e.kind() == io::ErrorKind::InvalidData {
                        corrupt_archive_data = true;
                    }
                    format!(
                        "ZIP/IO/{:?}/{}",
                        e.kind(),
                        e.raw_os_error()
                            .map(|x| x.to_string())
                            .unwrap_or_else(|| "none".into())
                    )
                }
                _ => format!("ZIP/{e}"),
            });
        }
    }
    for node in report.iter_reports() {
        let context = node.downcast_current_context::<&str>().copied();
        let label = match context {
            Some("archive_extract_failed") => Some("本地 IPA 解包或组件检查失败，未登录 Apple"),
            Some("archive_pack_failed") => Some("本地 IPA 重新打包失败"),
            Some("archive_verify_failed") => Some("本地 IPA CRC、资源或属性校验失败"),
            Some("archive_save_failed") => Some("已签名 IPA 保存失败"),
            _ => None,
        };
        if let Some(label) = label {
            if context == Some("archive_extract_failed") && corrupt_archive_data {
                return "所选 IPA 内部存在损坏文件（ZIP 校验和或压缩流异常），尚未登录 Apple；请重新下载或修复原 IPA 后重试。原始 IPA 保留。".into();
            }
            if report.iter_reports().any(|n| {
                n.downcast_current_context::<&str>().copied() == Some("signed_partial_missing")
            }) {
                return "打包后的临时 IPA 文件丢失，可能被系统安全软件误报隔离；请检查隔离区或将程序目录加入信任后重试。原始 IPA 保留。".into();
            }
            let diagnostic = local_code.as_deref().unwrap_or("LOCAL/validation");
            return format!("{label}。诊断：{diagnostic}。原始 IPA 保留。");
        }
    }
    for node in report.iter_reports() {
        if let Some(err) = node.downcast_current_context::<SideloadError>() {
            match err {
                SideloadError::AuthWithMessage(-29004, _) => return "Apple 拒绝了当前认证环境身份（-29004），已自动轮换多个 Anisette 节点重试仍未放行；请先同步 Windows 系统时间，或稍后再试／切换网络代理。".into(),
                SideloadError::AuthWithMessage(-22410, _) => return "Apple 认证身份状态已失效（-22410）；请重新点击开始签名以刷新认证状态。".into(),
                SideloadError::AuthWithMessage(-332000, _) => return "Apple 认证服务临时返回异常（-332000），已自动切换节点重试仍未恢复；请稍后再试或切换网络。".into(),
                SideloadError::AuthWithMessage(-20970, _) => {
                    if tun_override.unwrap_or_else(is_tun_fake_ip_active) {
                        return "Apple 认证返回码：-20970（这不是一律代表密码错误）；检测到 VPN 虚拟网卡（TUN / Fake-IP）正在接管 Apple 域名，请关闭 VPN 的 TUN 模式（或切换节点）并核对账号密码与 Windows 系统时间后重试。".into();
                    }
                    return "Apple 认证返回码：-20970。这不是一律代表密码错误，请核对账号密码并同步 Windows 系统时间后重试。".into();
                }
                SideloadError::AuthWithMessage(code,_) => return format!("Apple 认证返回码：{code}。这不是一律代表密码错误。"),
                SideloadError::DeveloperError(7460,_) => return "Apple 个人开发证书数量已达上限（7460）；未自动吊销任何证书。取消后不会继续替换。".into(),
                SideloadError::DeveloperError(code,_) => return format!("Apple 开发服务返回码：{code}。未自动吊销任何证书。"),
                SideloadError::PlistParseError(_) => return "Apple 开发服务返回的数据格式无法解析；未输出原始响应。".into(),
                SideloadError::InvalidBundle(_) => return "IPA 主程序、包名或归档结构无效，尚未登录 Apple。".into(),
                _ => (),
            }
        }
    }
    for node in report.iter_reports() {
        if node.downcast_current_context::<idevice::IdeviceError>().is_some() {
            return "设备操作失败。请确认 Apple Mobile Device Service 已安装并运行，解锁并信任电脑；安装失败时也请检查签名、描述文件与设备容量。".into();
        }
    }
    // Match fixed contexts only (innermost specific causes before outer stage wrappers);
    // never return the underlying response, token or URL.
    let contexts: Vec<&str> = report
        .iter_reports()
        .filter_map(|node| {
            node.downcast_current_context::<&str>()
                .copied()
                .or_else(|| node.downcast_current_context::<String>().map(String::as_str))
        })
        .collect();
    for &s in contexts.iter().rev() {
        if let Some(rest) = s.strip_prefix("App token request failed with status code ")
            && let Ok(code) = rest.trim().parse::<i64>()
        {
            return format!("Apple 开发令牌服务返回状态码：{code}。请检查账号状态或稍后重试。");
        }
        if s.starts_with("Failed to deserialize app id response:") {
            return "Apple 开发服务返回的 App ID 列表格式异常；未输出原始响应。".into();
        }
        if s.starts_with("Additional authentication required:") {
            return "Apple 账号需要额外安全验证，请先在苹果官网或受信任设备完成验证后再试。".into();
        }
        if s.starts_with("Trusted device 2FA rejected") {
            return "Apple 拒绝了本次受信任设备双重认证请求；请先在苹果官网或手机设置确认账号状态后重试。".into();
        }
        let message = match s {
            "device_disconnected" => Some("所选 iPhone 已断开，请重新连接并刷新设备。"),
            "device_timeout" => Some("设备等待超时，请解锁手机并检查 USB 连接。"),
            "install_not_confirmed" => Some("安装尚未确认，没有向手机传输 IPA。"),
            "install_unsigned" => Some("主应用缺少签名资源和描述文件，请先签名，再安装。"),
            "install_profile_mismatch" => Some("主应用或扩展的包名与描述文件不匹配，请重新签名。"),
            "install_extension_profile_missing" => {
                Some("开发包中的扩展缺少独立描述文件，请重新签名。")
            }
            "install_wrong_device" => {
                Some("主应用或扩展的描述文件不包含所选 iPhone，请为该设备重新签名。")
            }
            "install_profile_expired" => Some("主应用或扩展的描述文件已过期，请重新签名。"),
            "invalid_install_archive" | "invalid_install_request" | "invalid_device" => {
                Some("IPA 或目标设备信息无效，安装已停止。")
            }
            "install_source_changed" => Some("传输期间 IPA 文件发生变化，请重新选择文件。"),
            "auth_timeout" => Some("Apple 登录等待超时（240 秒）；请检查网络及手机验证请求。"),
            "nested_permissions_present"
            | "signature_missing_der"
            | "signature_bad_directory"
            | "signature_missing"
            | "signature_team_mismatch"
            | "signature_bounds" => {
                Some("内置程序或动态库签名结构、团队或权限格式检查未通过；已停止输出 IPA。")
            }
            "replacement_not_confirmed" | "replacement_not_in_list" => {
                Some("证书替换未获有效确认或选择已失效；未执行该次撤销。")
            }
            "protected_key_storage_failed" => {
                Some("Windows 加密密钥存储失败；未继续申请新的签名资格。")
            }
            "extension_choice_cancelled" => Some("已取消扩展签名，未登录 Apple。"),
            "insufficient_app_ids" => {
                Some("可用 App ID 不足；未申请新证书或注册新应用。可重新选择仅签主应用。")
            }
            "invalid_bundle" => Some("目标应用包名（含团队后缀）格式无效或过长，已停止签名。"),
            "invalid_extension_id" | "unsupported_extension_layout" => {
                Some("扩展的标识或目录结构不受支持。未生成签名包。")
            }
            "archive_path_collision"
            | "invalid_bundle_executable"
            | "archive_size_invalid"
            | "info_plist_too_large" => Some("包内路径冲突、组件无效或体积异常，已停止处理。"),
            "invalid_ipa_archive"
            | "unsupported_archive_symlink"
            | "ipa_main_app_ambiguous"
            | "missing_bundle_id"
            | "invalid_bundle_id" => Some("IPA 主程序、包名或归档结构无效，尚未登录 Apple。"),
            "no_developer_team" => {
                Some("账户没有返回可用开发者团队，请检查 Apple 开发者条款及账户状态。")
            }
            "Failed to get anisette client info"
            | "Failed to get anisette data for 2FA"
            | "Failed to get anisette headers" => {
                Some("认证辅助服务连接失败；未将其解释为账号或密码错误。")
            }
            "Failed to request /v3/client_info from anisette server"
            | "anisette server returned an error for /v3/client_info"
            | "Failed to parse /v3/client_info response"
            | "Failed to connect to provisioning socket"
            | "Timed out connecting to provisioning socket. Try a different anisette server."
            | "Failed to provision"
            | "Failed to send identifier"
            | "Failed to send start provisioning request"
            | "Failed to send start provisioning data"
            | "Failed to send end provisioning request"
            | "Start provisioning response missing spim"
            | "End provisioning response missing ptm"
            | "End provisioning response missing tk"
            | "Failed to get anisette data for login"
            | "Anisette resync failed" => {
                Some("认证辅助服务（Anisette）初始化或连接失败；请检查网络或代理设置，这不代表账号密码错误。")
            }
            "Received 429 Too Many Requests, no retries left" => {
                if tun_override.unwrap_or_else(is_tun_fake_ip_active) {
                    Some("Apple 认证服务限流（HTTP 429）；检测到 VPN 虚拟网卡（TUN / Fake-IP）正在接管 Apple 域名，请关闭 VPN 的 TUN 模式（或切换节点）后重试。")
                } else {
                    Some("Apple 认证服务限流（HTTP 429）；若开启了代理请切换节点或对 Apple 域名直连，稍后重试。")
                }
            }
            "Received 503 Service Unavailable, no retries left" => {
                if tun_override.unwrap_or_else(is_tun_fake_ip_active) {
                    Some("Apple 认证服务持续返回 HTTP 503；检测到 VPN 虚拟网卡（TUN / Fake-IP）正在接管 Apple 域名，请关闭 VPN 的 TUN 模式（或切换节点）后重试。")
                } else {
                    Some("Apple 认证服务持续返回 HTTP 503（多次自动重试后仍被限流）；请切换网络或稍后再试。")
                }
            }
            "Received error response from grandslam" => {
                Some("Apple 认证服务返回 HTTP 错误（常见于代理节点触发 429 限流或 503）；请切换代理或直连 Apple 域名后重试。")
            }
            "Failed to send grandslam request"
            | "Failed to fetch URL Bag"
            | "Failed to read URL Bag response text"
            | "Failed to read grandslam response as text" => {
                if tun_override.unwrap_or_else(is_tun_fake_ip_active) {
                    Some("无法连接 Apple 认证服务（GrandSlam）；检测到 VPN 虚拟网卡（TUN / Fake-IP）正在接管 Apple 域名，请关闭 VPN 的 TUN 模式（或切换节点）后重试。")
                } else {
                    Some(match classify_transport_hint(report) {
                        Some(TransportHint::Timeout) => {
                            "无法连接 Apple 认证服务（GrandSlam，连接超时）；请检查网络、系统代理或防火墙设置。"
                        }
                        Some(TransportHint::Tls) => {
                            "无法连接 Apple 认证服务（GrandSlam，TLS 握手或证书校验失败）；请检查网络、系统代理或防火墙设置。"
                        }
                        Some(TransportHint::Dns) => {
                            "无法连接 Apple 认证服务（GrandSlam，域名解析失败）；请检查网络、系统代理或防火墙设置。"
                        }
                        Some(TransportHint::Proxy) => {
                            "无法连接 Apple 认证服务（GrandSlam，系统代理或隧道连接失败）；请检查网络、系统代理或防火墙设置。"
                        }
                        Some(TransportHint::Refused) => {
                            "无法连接 Apple 认证服务（GrandSlam，连接被目标或代理端口拒绝）；请检查网络、系统代理或防火墙设置。"
                        }
                        Some(TransportHint::Reset) => {
                            "无法连接 Apple 认证服务（GrandSlam，连接被重置或中途断开）；请检查网络、系统代理或防火墙设置。"
                        }
                        None => "无法连接 Apple 认证服务（GrandSlam）；请检查网络、系统代理或防火墙设置。",
                    })
                }
            }
            "Failed to parse URL Bag plist"
            | "Failed to parse grandslam response plist"
            | "grandslam response missing 'Response'"
            | "Unable to find key in URL bag" => {
                Some("Apple 认证服务返回的数据格式异常；未输出原始响应。")
            }
            "Trusted device 2FA rejected" => {
                Some("受信任设备验证码未通过，请重新输入最新 6 位验证码。")
            }
            "Failed to request trusted device 2fa"
            | "Trusted device 2FA request failed"
            | "Failed to submit trusted device 2fa code"
            | "Trusted device 2FA code submission failed"
            | "Failed to request SMS 2FA"
            | "Failed to submit SMS 2FA code" => {
                Some("Apple 双重认证请求失败；请检查网络或代理设置后重试。")
            }
            "Failed to decrypt SPD from login response"
            | "Failed to decrypt app token"
            | "Failed to parse decrypted SPD plist"
            | "Failed to parse decrypted app token plist" => {
                Some("Apple 登录会话解密或解析失败，请重新登录。")
            }
            "Failed to list development certificates"
            | "Failed to submit development CSR"
            | "Failed to revoke development certificate" => {
                Some("Apple 开发证书服务请求失败；未自动吊销任何证书，请检查网络或稍后重试。")
            }
            "Failed to list developer devices" | "Failed to add developer device" => {
                Some("Apple 设备登记服务请求失败；请检查 UDID、网络或代理设置。")
            }
            "Failed to add developer app ID"
            | "Failed to update developer app ID"
            | "Failed to download provisioning profile" => {
                Some("Apple App ID 或描述文件服务请求失败；请检查网络或稍后重试。")
            }
            "Failed to list developer app groups"
            | "Failed to add developer app group"
            | "Failed to assign developer app group" => {
                Some("Apple 应用组（App Groups）配置失败；可尝试取消勾选 App Groups 权限后重试，或检查 Apple 开发者账号权限。")
            }
            "profile_app_group_missing" => {
                Some("描述文件未包含已申请的 App Groups 应用组权限；可尝试取消勾选 App Groups 权限后重试。")
            }
            "Failed to request increased memory entitlement"
            | "Failed to add increased memory entitlement" => {
                Some("Apple 大内存权限（Increased Memory Limit）配置失败；可取消勾选大内存权限后重试。")
            }
            "profile_increased_memory_missing" => {
                Some("描述文件未包含已申请的大内存权限（Increased Memory Limit）；可取消勾选大内存权限后重试。")
            }
            "Failed to create storage directory"
            | "Failed to write data to file"
            | "Failed to read data from file" => {
                Some("本地认证缓存目录读写失败，请检查程序目录权限或磁盘空间。")
            }
            "Failed to get xcode token from Apple account"
            | "GrandSlam error during app token request"
            | "Failed to send app token request" => {
                Some("未能从 Apple 账号获取开发会话令牌；请检查网络、代理或重新登录。")
            }
            "SPD not available, cannot get adsid" => {
                Some("登录会话缺少账户标识，请重新登录并完成双重认证。")
            }
            "Failed to parse developer request plist"
            | "Failed to extract developer request result" => {
                Some("Apple 开发服务返回的数据格式无法解析；未输出原始响应。")
            }
            "Developer request failed" | "Failed to read developer request response text" => {
                Some("Apple 开发服务请求未成功；请检查网络、代理或稍后重试。")
            }
            "Failed to list developer teams" => {
                Some("无法读取 Apple 开发者团队列表；请检查网络、代理或开发者协议状态。")
            }
            "Failed to list developer app IDs" => {
                Some("无法读取团队 App ID 列表；请检查网络或稍后重试。")
            }
            "No 2FA code provided, aborting" => Some("双重认证已取消。"),
            "profile_association_or_expiry_mismatch" => {
                Some("描述文件的设备、团队、包名、签名或有效期校验失败，已停止签名。")
            }
            "protected_resource_changed" | "protected_info_key_changed" => {
                Some("签名后应用资源或受保护属性发生变化，校验未通过；未输出完成 IPA。")
            }
            _ => None,
        };
        if let Some(message) = message {
            return message.into();
        }
    }
    "当前步骤失败；可能涉及输入、网络、服务或文件。未输出原始认证响应，以免泄露会话。".into()
}

pub(crate) fn self_test() -> Result<(), Report> {
    assert!(valid_bundle("com.example.demo"));
    assert!(!valid_bundle("com..demo"));
    assert!(!valid_bundle("com.test/*"));
    assert!(valid_udid("00008150-0000000000000000"));
    assert!(!valid_udid("bad"));
    assert!(matches!(
        parse_code("123456"),
        Some(TwoFactorCallbackResponse::SubmitCode(_))
    ));
    assert!(matches!(parse_code("q"), Some(TwoFactorCallbackResponse::Abort)));
    assert!(parse_code("12345").is_none());
    assert!(parse_code("p0").is_none());
    assert!(matches!(
        parse_code("p2"),
        Some(TwoFactorCallbackResponse::SendSms(2))
    ));
    println!("离线自检通过；没有登录、网络请求、创建证书或修改系统工具/IPA。");
    Ok(())
}
