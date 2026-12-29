//! USB device discovery and streamed installation through Apple's local service.
use crate::{event, read_line, shared::valid_udid};
use idevice::{
    IdeviceService,
    afc::{AfcClient, opcode::AfcFopenMode},
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    provider::{IdeviceProvider, UsbmuxdProvider},
    usbmuxd::{Connection, UsbmuxdAddr},
};
use rootcause::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    udid: String,
    #[serde(default)]
    ipa: Option<PathBuf>,
    #[serde(default)]
    confirmed: bool,
}

async fn provider(udid: &str) -> Result<UsbmuxdProvider, Report> {
    if !valid_udid(udid) {
        bail!("invalid_device");
    }
    let addr = UsbmuxdAddr::default();
    let mut mux = addr.connect(0).await?;
    let device = mux
        .get_devices()
        .await?
        .into_iter()
        .find(|d| d.udid.eq_ignore_ascii_case(udid) && d.connection_type == Connection::Usb)
        .ok_or_else(|| report!("device_disconnected"))?;
    Ok(device.to_provider(addr, "RhineSign"))
}

async fn list() -> Result<(), Report> {
    let mut mux = UsbmuxdAddr::default().connect(0).await?;
    let rows: Vec<Value> = mux
        .get_devices()
        .await?
        .into_iter()
        .filter(|d| d.connection_type == Connection::Usb)
        .map(|d| json!({"udid":d.udid,"connection":"USB"}))
        .collect();
    event("devices", json!(rows));
    Ok(())
}

async fn connect(udid: &str) -> Result<(), Report> {
    let p = provider(udid).await?;
    let mut lock = LockdownClient::connect(&p).await?;
    let pairing = match p.get_pairing_file().await {
        Ok(record) => record,
        Err(_) => {
            event("stage", json!({"name":"请解锁 iPhone，并在手机上选择信任此电脑"}));
            let mut mux = UsbmuxdAddr::default().connect(0).await?;
            let buid = mux.get_buid().await?;
            let host = format!(
                "RhineSign-{}",
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
            );
            let record = lock.pair(host, buid, Some("RhineSign")).await?;
            mux.save_pair_record(&p.udid, record.clone().serialize()?).await?;
            record
        }
    };
    lock.start_session(&pairing).await?;
    let name = lock
        .get_value(Some("DeviceName"), None)
        .await?
        .as_string()
        .unwrap_or("iPhone")
        .to_owned();
    let version = lock
        .get_value(Some("ProductVersion"), None)
        .await?
        .as_string()
        .unwrap_or("")
        .to_owned();
    event("connected", json!({"udid":p.udid,"name":name,"version":version}));
    Ok(())
}

// Desktop installs allow profile-less store archives; device-bound builds
// must provision the main app and each bundled extension for this device.
fn validate_package(path: &Path, udid: &str) -> Result<(), Report> {
    if !valid_udid(udid)
        || !path.is_file()
        || path
            .extension()
            .and_then(|s| s.to_str())
            .is_none_or(|s| !s.eq_ignore_ascii_case("ipa"))
    {
        bail!("invalid_install_request");
    }
    let mut z = zip::ZipArchive::new(std::io::BufReader::with_capacity(
        256 * 1024,
        fs::File::open(path)?,
    ))?;
    let mut mains = Vec::new();
    let mut names = std::collections::HashSet::new();
    for i in 0..z.len() {
        let f = z.by_index(i)?;
        if f.enclosed_name().is_none() || !names.insert(f.name().to_owned()) {
            bail!("invalid_install_archive");
        }
        let p: Vec<_> = f.name().split('/').collect();
        if p.len() == 3 && p[0] == "Payload" && p[1].ends_with(".app") && p[2] == "Info.plist" {
            mains.push(p[1].to_owned());
        }
    }
    if mains.len() != 1 {
        bail!("invalid_install_archive");
    }
    let prefix = format!("Payload/{}/", mains[0]);
    let main_has_profile = names.contains(&format!("{prefix}embedded.mobileprovision"));
    if !main_has_profile && !names.contains(&format!("{prefix}_CodeSignature/CodeResources")) {
        bail!("install_unsigned");
    }
    let plugins = format!("{prefix}PlugIns/");
    let extensions: std::collections::BTreeSet<_> = names
        .iter()
        .filter_map(|n| {
            let (part, _) = n.strip_prefix(&plugins)?.split_once('/')?;
            part.ends_with(".appex").then(|| format!("{plugins}{part}/"))
        })
        .collect();

    // A local association check, not a CMS trust verdict. Store apps can lack
    // mobileprovision; a device-bound build must provision each extension.
    let mut device_bound = false;
    for bundle in std::iter::once(&prefix).chain(extensions.iter()) {
        let info_path = format!("{bundle}Info.plist");
        if !names.contains(&info_path) {
            bail!("invalid_install_archive");
        }
        let profile_path = format!("{bundle}embedded.mobileprovision");
        if !names.contains(&profile_path) {
            if device_bound {
                bail!("install_extension_profile_missing");
            }
            continue;
        }
        let info = crate::archive::info(&mut z, &info_path)?;
        let id = info
            .get("CFBundleIdentifier")
            .and_then(plist::Value::as_string)
            .filter(|id| !id.is_empty())
            .ok_or_else(|| report!("invalid_install_archive"))?;
        let profile = z.by_name(&profile_path)?;
        const LIMIT: u64 = 8 * 1024 * 1024;
        if profile.size() > LIMIT {
            bail!("invalid_install_archive");
        }
        let mut bytes = Vec::new();
        profile.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            bail!("invalid_install_archive");
        }
        let start = bytes
            .windows(5)
            .position(|v| v == b"<?xml")
            .ok_or_else(|| report!("invalid_install_archive"))?;
        let end = bytes[start..]
            .windows(8)
            .position(|v| v == b"</plist>")
            .ok_or_else(|| report!("invalid_install_archive"))?;
        let d: plist::Dictionary = plist::from_bytes(&bytes[start..start + end + 8])
            .map_err(|_| report!("invalid_install_archive"))?;
        if d.get("ExpirationDate")
            .and_then(plist::Value::as_date)
            .is_some_and(|v| SystemTime::from(v) <= SystemTime::now())
        {
            bail!("install_profile_expired");
        }
        if let Some(devices) = d.get("ProvisionedDevices") {
            let list = devices
                .as_array()
                .ok_or_else(|| report!("invalid_install_archive"))?;
            if !list
                .iter()
                .any(|v| v.as_string().is_some_and(|s| s.eq_ignore_ascii_case(udid)))
            {
                bail!("install_wrong_device");
            }
            if bundle == &prefix {
                device_bound = true;
            }
        }
        // The App ID prefix may be a historical seed ID, not the current team.
        let pattern = d
            .get("Entitlements")
            .and_then(plist::Value::as_dictionary)
            .and_then(|e| e.get("application-identifier"))
            .and_then(plist::Value::as_string)
            .and_then(|v| v.split_once('.'))
            .filter(|(seed, _)| !seed.is_empty())
            .map(|(_, pat)| pat)
            .ok_or_else(|| report!("install_profile_mismatch"))?;
        let wildcard = pattern.strip_suffix(".*").is_some_and(|base| {
            !base.is_empty()
                && !base.contains('*')
                && id
                    .strip_prefix(base)
                    .is_some_and(|s| s.starts_with('.') && s.len() > 1)
        });
        if pattern != "*" && pattern != id && !wildcard {
            bail!("install_profile_mismatch");
        }
    }
    Ok(())
}

async fn install(request: &Request) -> Result<(), Report> {
    if !request.confirmed {
        bail!("install_not_confirmed");
    }
    let path = request
        .ipa
        .as_ref()
        .ok_or_else(|| report!("invalid_install_request"))?
        .canonicalize()?;
    validate_package(&path, &request.udid)?;
    let p = provider(&request.udid).await?;
    let mut afc = AfcClient::connect(&p).await?;
    let staging = format!(
        "PublicStaging/RhineSign-{}-{}.ipa",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    );
    // Use one bounded buffer, independent of the IPA's size. Never extract or
    // read the whole package into RAM, and only remove this exact staging file.
    let operation = async {
        let mut src = fs::File::open(&path)?;
        let total = src.metadata()?.len();
        let mut sent = 0u64;
        let mut last_step = 0u64;
        let mut file = afc.open(&staging, AfcFopenMode::WrOnly).await?;
        let mut buffer = vec![0u8; 1024 * 1024];
        event("stage", json!({"name":"正在通过 USB 传输 IPA"}));
        let upload = async {
            loop {
                let n = src.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                file.write_entire(&buffer[..n]).await?;
                sent += n as u64;
                let step = sent.saturating_mul(140) / total.max(1);
                if step > last_step || sent >= total {
                    last_step = step;
                    event(
                        "progress",
                        json!({"value":(sent as f64/total.max(1)as f64*70.0).min(70.0)}),
                    );
                }
            }
            if sent != total || src.metadata()?.len() != total {
                bail!("install_source_changed");
            }
            Ok::<(), Report>(())
        }
        .await;
        let close = file.close().await;
        upload?;
        close?;
        event("stage", json!({"name":"正在等待 iPhone 完成安装"}));
        let mut ip = InstallationProxyClient::connect(&p).await?;
        let mut options = plist::Dictionary::new();
        options.insert("PackageType".into(), "Developer".into());
        ip.install_with_callback(
            staging.clone(),
            Some(plist::Value::Dictionary(options)),
            async |(percent, _)| {
                event("progress", json!({"value":70.0+percent as f64*0.3}));
            },
            (),
        )
        .await?;
        event("installed", json!({"path":path,"udid":p.udid}));
        Ok::<(), Report>(())
    }
    .await;
    let _ = afc.remove(&staging).await;
    operation
}

pub(crate) fn dispatch(command: &str) -> Result<(), Report> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let rt = tokio::runtime::Runtime::new()?;
    if command == "--devices" {
        return rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(12), list())
                .await
                .map_err(|_| report!("device_timeout"))?
        });
    }
    let request: Request = serde_json::from_str(&read_line()?)?;
    if command == "--connect-device" {
        return rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(90), connect(&request.udid))
                .await
                .map_err(|_| report!("device_timeout"))?
        });
    }
    if command == "--install" {
        return rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(60 * 30), install(&request))
                .await
                .map_err(|_| report!("device_timeout"))?
        });
    }
    bail!("invalid_install_request")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_requires_exact_request() {
        assert!(serde_json::from_str::<Request>(r#"{"udid":"bad","command":"delete"}"#).is_err());
        assert!(validate_package(Path::new("missing.ipa"), "bad").is_err());
    }
    #[test]
    fn no_device_zero_confirm() {
        let r = Request {
            udid: "bad".into(),
            ipa: None,
            confirmed: false,
        };
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt.block_on(install(&r)).is_err());
    }

    const DEVICE: &str = "00000000-0000000000000001";
    fn test_profile(pattern: &str, device: &str, expired: bool) -> Vec<u8> {
        let mut d = plist::Dictionary::new();
        let mut e = plist::Dictionary::new();
        e.insert("application-identifier".into(), format!("SEED.{pattern}").into());
        d.insert("Entitlements".into(), plist::Value::Dictionary(e));
        d.insert(
            "ProvisionedDevices".into(),
            plist::Value::Array(vec![device.into()]),
        );
        let expiry = if expired {
            UNIX_EPOCH
        } else {
            SystemTime::now() + Duration::from_secs(3600)
        };
        d.insert("ExpirationDate".into(), plist::Value::Date(expiry.into()));
        let mut bytes = b"TEST-CMS".to_vec();
        plist::Value::Dictionary(d).to_writer_xml(&mut bytes).unwrap();
        bytes
    }
    fn preflight(main: Option<&[u8]>, ext: Option<&[u8]>, seal: bool) -> Result<(), Report> {
        use std::io::Write;
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path =
            std::env::temp_dir().join(format!("rhinesign-install-{}-{stamp}.ipa", std::process::id()));
        let mut z = zip::ZipWriter::new(fs::File::create_new(&path).unwrap());
        let options = zip::write::SimpleFileOptions::default();
        for (suffix, id, profile) in [("", "org.app", main), ("PlugIns/X.appex/", "org.app.x", ext)] {
            let prefix = format!("Payload/Test.app/{suffix}");
            z.start_file(format!("{prefix}Info.plist"), options).unwrap();
            let mut d = plist::Dictionary::new();
            d.insert("CFBundleIdentifier".into(), id.into());
            plist::Value::Dictionary(d).to_writer_xml(&mut z).unwrap();
            if let Some(bytes) = profile {
                z.start_file(format!("{prefix}embedded.mobileprovision"), options)
                    .unwrap();
                z.write_all(bytes).unwrap();
            }
        }
        if seal {
            z.start_file("Payload/Test.app/_CodeSignature/CodeResources", options)
                .unwrap();
            z.write_all(b"fixture").unwrap();
        }
        drop(z.finish().unwrap());
        let result = validate_package(&path, DEVICE);
        fs::remove_file(path).unwrap();
        result
    }
    fn fails_with(result: Result<(), Report>, code: &str) {
        let error = result.unwrap_err();
        assert!(
            error
                .iter_reports()
                .any(|r| r.downcast_current_context::<&str>().copied() == Some(code)),
            "expected {code}"
        );
    }
    #[test]
    fn install_distinguishes_unsigned_from_profileless_store() {
        preflight(None, None, true).unwrap();
        fails_with(preflight(None, None, false), "install_unsigned");
    }
    #[test]
    fn install_accepts_exact_and_scoped_wildcard_identifiers() {
        for (a, b) in [("org.app", "org.app.x"), ("*", "org.app.*"), ("org.*", "*")] {
            preflight(
                Some(&test_profile(a, DEVICE, false)),
                Some(&test_profile(b, DEVICE, false)),
                true,
            )
            .unwrap();
        }
    }
    #[test]
    fn install_rejects_unrelated_profiles_or_missing_extension() {
        let main = test_profile("org.app", DEVICE, false);
        fails_with(
            preflight(Some(&main), None, true),
            "install_extension_profile_missing",
        );
        fails_with(
            preflight(Some(&test_profile("org.other", DEVICE, false)), None, true),
            "install_profile_mismatch",
        );
        for bad in ["org.app", "org.ap.*", "org.app.x.*", "org.*.x"] {
            fails_with(
                preflight(Some(&main), Some(&test_profile(bad, DEVICE, false)), true),
                "install_profile_mismatch",
            );
        }
    }
    #[test]
    fn install_rejects_expired_foreign_or_malformed_extension_profile() {
        let main = test_profile("org.app", DEVICE, false);
        fails_with(
            preflight(Some(&main), Some(&test_profile("*", DEVICE, true)), true),
            "install_profile_expired",
        );
        fails_with(
            preflight(Some(&main), Some(&test_profile("*", "other", false)), true),
            "install_wrong_device",
        );
        fails_with(
            preflight(Some(&main), Some(b"not a profile"), true),
            "invalid_install_archive",
        );
    }
}
