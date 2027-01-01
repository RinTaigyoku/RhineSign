//! GUI-only Apple ID authentication, provisioning and signing. No material export.
use isideload::dev::certificates::DevelopmentCertificate;
use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_ids::AppId,
        developer_session::{
            AppGroupsApi, AppIdsApi, DeveloperDeviceType, DeveloperSession, DevicesApi, TeamsApi,
        },
        teams::DeveloperTeam,
    },
    sideload::{
        application::{Application, SpecialApp},
        builder::MaxCertsBehavior,
        cert_identity::CertificateIdentity,
        sign,
    },
    util::{callbacks::MaxCertsCallbackBox, storage::SideloadingStorage},
};
use rootcause::prelude::*;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::PathBuf,
    time::{Duration, SystemTime},
};
use x509_cert::der::Encode;
use zeroize::{Zeroize, Zeroizing};
mod archive;
mod devices;
mod shared;
mod signature_guard;
use shared::*;

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    email: String,
    password: String,
    udid: String,
    ipa: PathBuf,
    work_dir: PathBuf,
    consent: bool,
    #[serde(default = "default_true")]
    app_groups: bool,
    #[serde(default)]
    increased_memory_limit: bool,
    #[serde(default)]
    file_sharing: bool,
    #[serde(default)]
    remove_device_limit: bool,
}
impl Drop for Config {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}
fn event(kind: &str, data: Value) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{}", json!({"type":kind,"data":data}));
    let _ = out.flush();
}
fn read_line() -> Result<Zeroizing<String>, Report> {
    let mut s = Zeroizing::new(String::new());
    if io::stdin().read_line(&mut s)? == 0 {
        bail!("input_closed");
    }
    if s.len() > 1024 * 1024 {
        bail!("input_too_large");
    }
    Ok(s)
}
fn ask(kind: &str, data: Value) -> Result<Value, Report> {
    event(kind, data);
    Ok(serde_json::from_str(&read_line()?)?)
}
fn stage(s: &str) {
    event("stage", json!({"name":s}));
}
struct ProtectedKeyStorage;
impl SideloadingStorage for ProtectedKeyStorage {
    fn store(&self, key: &str, value: &str) -> Result<(), Report> {
        let r = ask("storage", json!({"op":"store","key":key,"value":value}))?;
        if r.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("protected_key_storage_failed");
        }
        Ok(())
    }
    fn retrieve(&self, key: &str) -> Result<Option<String>, Report> {
        let r = ask("storage", json!({"op":"retrieve","key":key}))?;
        if r.get("ok").and_then(Value::as_bool) != Some(true) {
            bail!("protected_key_storage_failed");
        }
        Ok(r.get("value").and_then(Value::as_str).map(str::to_owned))
    }
}
#[cfg(test)]
fn original_bundle(path: &std::path::Path) -> Result<String, Report> {
    Ok(archive::Plan::inspect(path)?.id)
}
fn prepare_ids(app: &mut Application, old: &str, bundle: &str) -> Result<Vec<String>, Report> {
    app.update_bundle_id(old, bundle)?;
    let mut ids = vec![bundle.to_owned()];
    for ext in app.bundle.app_extensions() {
        let id = ext
            .bundle_identifier()
            .ok_or_else(|| report!("invalid_extension_id"))?;
        if !valid_bundle(id) || !id.starts_with(&format!("{bundle}.")) {
            bail!("invalid_extension_id");
        }
        ids.push(id.to_owned());
        ext.write_info()?;
    }
    app.bundle.write_info()?;
    Ok(ids)
}
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

static TWO_FACTOR_ENTERED: AtomicBool = AtomicBool::new(false);

const ANISETTE_SERVERS: &[&str] = &[
    "https://ani.iloader.app",
    "https://mac-ani.jkcoxson.com",
    "https://new.ani.sidestore.io",
    "https://ani3.stikstore.app",
    "https://ani.sidestore.io",
    "https://ani.stikstore.app",
    "https://ani.sidestore.app",
];

#[derive(Clone, Default)]
struct AnisetteMemoryBridge {
    state: Arc<Mutex<Option<String>>>,
}

impl AnisetteMemoryBridge {
    fn with_cached(value: Option<String>) -> Self {
        Self {
            state: Arc::new(Mutex::new(value)),
        }
    }
    fn snapshot(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

impl SideloadingStorage for AnisetteMemoryBridge {
    fn store(&self, key: &str, value: &str) -> Result<(), Report> {
        if key == isideload::anisette::remote_v3::ANISETTE_STATE_KEY {
            *self.state.lock().unwrap_or_else(|p| p.into_inner()) = Some(value.to_owned());
        }
        Ok(())
    }
    fn retrieve(&self, key: &str) -> Result<Option<String>, Report> {
        if key == isideload::anisette::remote_v3::ANISETTE_STATE_KEY {
            return Ok(self.snapshot());
        }
        Ok(None)
    }
    fn delete(&self, key: &str) -> Result<(), Report> {
        if key == isideload::anisette::remote_v3::ANISETTE_STATE_KEY {
            *self.state.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        Ok(())
    }
}

const ANISETTE_CACHE_VERSION: u64 = 3;

fn parse_anisette_cache(raw: &str) -> Option<(String, String, String)> {
    let parsed: Value = serde_json::from_str(raw).ok()?;
    if parsed.get("v").and_then(Value::as_u64) != Some(ANISETTE_CACHE_VERSION) {
        return None;
    }
    let url = parsed.get("url").and_then(Value::as_str)?;
    let state = parsed.get("state").and_then(Value::as_str)?;
    let serial = parsed.get("serial").and_then(Value::as_str)?;
    if ANISETTE_SERVERS.contains(&url)
        && !state.is_empty()
        && state.len() <= 24576
        && isideload::auth::grandslam::is_valid_mac_serial(serial)
    {
        Some((url.to_owned(), state.to_owned(), serial.to_owned()))
    } else {
        None
    }
}

fn load_anisette_cache() -> Option<(String, String, String)> {
    let r = ask("storage", json!({"op":"retrieve","key":"anisette_cache"})).ok()?;
    if r.get("ok").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let raw = r.get("value").and_then(Value::as_str)?;
    let parsed = parse_anisette_cache(raw);
    if parsed.is_none() {
        clear_anisette_cache();
    }
    parsed
}

fn save_anisette_cache(url: &str, state: &str, serial: &str) {
    if !ANISETTE_SERVERS.contains(&url)
        || state.is_empty()
        || state.len() > 24576
        || !isideload::auth::grandslam::is_valid_mac_serial(serial)
    {
        return;
    }
    let payload =
        json!({"v": ANISETTE_CACHE_VERSION, "url": url, "state": state, "serial": serial})
            .to_string();
    let _ = ask(
        "storage",
        json!({"op":"store","key":"anisette_cache","value":payload}),
    );
}

fn clear_anisette_cache() {
    let _ = ask("storage", json!({"op":"delete","key":"anisette_cache"}));
}

async fn two_factor(p: TwoFactorCallbackParams) -> Result<TwoFactorCallbackResponse, Report> {
    TWO_FACTOR_ENTERED.store(true, Ordering::SeqCst);
    let numbers: Vec<_> = p
        .numbers
        .iter()
        .map(|n| json!({"id":n.id,"tail":n.last_two_digits}))
        .collect();
    let answer = ask(
        "code",
        json!({"sms":p.sms,"numbers":numbers,"retry":p.last_error.is_some()}),
    )?;
    parse_code(answer.get("value").and_then(Value::as_str).unwrap_or("q"))
        .ok_or_else(|| report!("invalid_code").into())
}

async fn login_with_retry(email: &str, password: &str) -> Result<AppleAccount, Report> {
    const MAX_ATTEMPTS: usize = 10;
    const MAX_TRANSIENT_RETRIES: usize = 2;
    TWO_FACTOR_ENTERED.store(false, Ordering::SeqCst);
    let cached = load_anisette_cache();
    let mut plan: Vec<(&str, Option<(String, String)>)> = Vec::with_capacity(MAX_ATTEMPTS);
    let mut start_idx = 0usize;
    if let Some((cached_url, cached_state, cached_serial)) = cached {
        if let Some(pos) = ANISETTE_SERVERS.iter().position(|&u| u == cached_url) {
            plan.push((ANISETTE_SERVERS[pos], Some((cached_state, cached_serial))));
            start_idx = (pos + 1) % ANISETTE_SERVERS.len();
        }
    }
    let mut offset = 0usize;
    while plan.len() < MAX_ATTEMPTS {
        let idx = (start_idx + offset) % ANISETTE_SERVERS.len();
        plan.push((ANISETTE_SERVERS[idx], None));
        offset += 1;
    }

    let mut cache_cleared = false;
    let mut fresh_20970_retried = false;
    let mut transient_retries = 0usize;
    for (i, (url, cached_entry)) in plan.iter().enumerate() {
        let attempt = i + 1;
        let used_cached = cached_entry.is_some();
        let (cached_state, serial) = match cached_entry {
            Some((st, srl)) => (Some(st.clone()), srl.clone()),
            None => (None, isideload::auth::grandslam::generate_mac_serial()),
        };
        let bridge = AnisetteMemoryBridge::with_cached(cached_state);
        let provider =
            RemoteV3AnisetteProvider::new(url, Box::new(bridge.clone()), serial.clone())?;
        let builder = AppleAccount::builder(email)
            .err_429_retries(Some(8))
            .anisette_provider(provider);

        match builder.login(password, two_factor).await {
            Ok(account) => {
                if let Some(fresh_state) = bridge.snapshot() {
                    save_anisette_cache(url, &fresh_state, &serial);
                }
                return Ok(account);
            }
            Err(err) => {
                // If Apple already accepted the identity and moved into 2FA, keep the verified identity
                // and never silently restart login.
                if TWO_FACTOR_ENTERED.load(Ordering::SeqCst) {
                    if let Some(fresh_state) = bridge.snapshot() {
                        save_anisette_cache(url, &fresh_state, &serial);
                    }
                    return Err(err);
                }
                if used_cached
                    && !cache_cleared
                    && (is_anisette_identity_rejected(&err)
                        || is_anisette_error(&err)
                        || is_auth_20970_error(&err))
                {
                    clear_anisette_cache();
                    cache_cleared = true;
                }
                if attempt >= MAX_ATTEMPTS {
                    return Err(err);
                }
                if is_anisette_identity_rejected(&err)
                    || (used_cached && is_auth_20970_error(&err))
                {
                    if used_cached {
                        stage("已缓存认证身份失效，正在切换节点重新生成身份重试");
                    } else if is_auth_29004_error(&err) {
                        stage("Apple 拒绝当前认证身份（-29004），正在切换节点重新生成身份重试");
                    } else {
                        stage("Apple 认证服务临时返回异常，正在切换节点重新生成身份重试");
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                } else if is_auth_20970_error(&err) && !fresh_20970_retried {
                    // Allow one bounded retry with a brand-new node and random serial, never looping.
                    fresh_20970_retried = true;
                    stage("Apple 认证返回 -20970，正在切换节点并更换设备标识重试一次");
                    tokio::time::sleep(Duration::from_millis(600)).await;
                } else if is_anisette_error(&err) {
                    stage("主认证辅助服务连接波动，正在切换备用节点重试");
                    tokio::time::sleep(Duration::from_millis(800)).await;
                } else if is_transient_auth_network_error(&err)
                    && transient_retries < MAX_TRANSIENT_RETRIES
                {
                    transient_retries += 1;
                    match transient_retries {
                        1 => stage("连接 Apple 认证服务出现波动，正在自动重试（第 2/3 次）"),
                        _ => stage("连接 Apple 认证服务出现波动，正在自动重试（第 3/3 次）"),
                    }
                    let delay_ms = if transient_retries == 1 { 1500 } else { 2500 };
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                } else {
                    return Err(err);
                }
            }
        }
    }
    unreachable!()
}
fn approved_replacement(
    reply: &Value,
    certs: &[DevelopmentCertificate],
) -> Result<Option<Vec<String>>, Report> {
    if reply.get("action").and_then(Value::as_str) == Some("cancel") {
        return Ok(None);
    }
    if reply.get("confirmed").and_then(Value::as_bool) != Some(true) {
        bail!("replacement_not_confirmed");
    }
    let serial = reply
        .get("serial")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| report!("replacement_not_confirmed"))?;
    if !certs.iter().any(|c| c.serial_number.as_deref() == Some(serial)) {
        bail!("replacement_not_in_list");
    }
    Ok(Some(vec![serial.to_owned()]))
}
async fn max_certs(certs: Vec<DevelopmentCertificate>) -> Result<Option<Vec<String>>, Report> {
    let rows: Vec<_> = certs
        .iter()
        .filter(|c| c.serial_number.as_ref().is_some_and(|s| !s.is_empty()))
        .map(|c| {
            json!({
                "serial":c.serial_number,"name":c.name,"machine":c.machine_name,"status":c.status,
                "expires":c.expiration_date.as_ref().map(|d|format!("{d:?}"))
            })
        })
        .collect();
    stage("个人签名资格数量已满（7460）：等待选择；未撤销任何证书");
    let reply = ask("certificates", json!(rows))?;
    let selected = approved_replacement(&reply, &certs)?;
    if selected.is_some() {
        stage("已由你确认替换一张旧证书；正在向 Apple 提交并重新申请");
    }
    Ok(selected)
}
fn app_group_identifier(bundle: &str, team_id: &str, special: Option<&SpecialApp>) -> String {
    if matches!(special, Some(SpecialApp::SideStoreLc)) {
        format!("group.com.SideStore.SideStore.{team_id}")
    } else {
        format!("group.{bundle}")
    }
}

fn sync_alt_app_groups(app: &mut Application, group_id: &str) -> Result<(), Report> {
    let value = plist::Value::Array(vec![plist::Value::String(group_id.to_owned())]);
    if app.bundle.app_info.contains_key("ALTAppGroups") {
        app.bundle.app_info.insert("ALTAppGroups".into(), value.clone());
        app.bundle.write_info()?;
    }
    for ext in app.bundle.app_extensions_mut() {
        if ext.app_info.contains_key("ALTAppGroups") {
            ext.app_info.insert("ALTAppGroups".into(), value.clone());
            ext.write_info()?;
        }
    }
    Ok(())
}

fn apply_info_options(
    app: &mut Application,
    file_sharing: bool,
    remove_device_limit: bool,
) -> Result<(), Report> {
    let mut changed = false;
    if file_sharing {
        app.bundle
            .app_info
            .insert("UIFileSharingEnabled".into(), plist::Value::Boolean(true));
        app.bundle.app_info.insert(
            "LSSupportsOpeningDocumentsInPlace".into(),
            plist::Value::Boolean(true),
        );
        changed = true;
    }
    if remove_device_limit && app.bundle.app_info.remove("UISupportedDevices").is_some() {
        changed = true;
    }
    if changed {
        app.bundle.write_info()?;
    }
    Ok(())
}

fn sanitize_app_id_for_json(app_id: &AppId) -> AppId {
    let mut cleaned = app_id.clone();
    let safe_name: String = cleaned
        .name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == ' ')
        .collect();
    cleaned.name = if safe_name.trim().is_empty() {
        "App".to_owned()
    } else {
        safe_name.trim().to_owned()
    };
    cleaned
}

async fn ensure_app_id_group_feature(
    session: &mut DeveloperSession,
    team: &DeveloperTeam,
    app_id: &mut AppId,
) -> Result<(), Report> {
    let enabled = app_id
        .features
        .get("APG3427HIY")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false);
    if !enabled {
        let mut features = plist::Dictionary::new();
        features.insert("APG3427HIY".into(), plist::Value::Boolean(true));
        *app_id = session
            .update_app_id(team, app_id, features, DeveloperDeviceType::Ios)
            .await?;
    }
    Ok(())
}

fn check_quota(missing: usize, available: Option<i64>) -> Result<(), Report> {
    if let Some(remaining) = available.filter(|n| *n >= 0 && missing > *n as usize) {
        event("quota", json!({"needed":missing,"available":remaining}));
        bail!("insufficient_app_ids");
    }
    Ok(())
}
fn progress(value: f64) {
    event("progress", json!({"value": value.clamp(0.0, 100.0)}));
}
async fn run(c: &mut Config) -> Result<(), Report> {
    stage("检查所选 IPA 的主程序与包名");
    progress(2.0);
    let plan = archive::Plan::inspect(&c.ipa)?;
    let source_bundle = plan.id.clone();
    if !plan.watch_dirs.is_empty() {
        stage("已自动省略嵌套 Apple Watch 应用（不影响主应用与原 IPA）");
    }
    let omit = plan.choose()?;
    let excluded = plan.omitted(omit);
    stage("登录前解包并检查应用组件");
    progress(5.0);
    let (mut app, snapshot) = plan
        .extract_with_progress(&std::env::temp_dir(), omit, |p| progress(5.0 + p * 20.0))
        .context("archive_extract_failed")?;
    stage("Apple ID 登录 / 获取 Session（最多 240 秒）");
    progress(28.0);
    let mut account = tokio::time::timeout(
        Duration::from_secs(240),
        login_with_retry(&c.email, &c.password),
    )
    .await
    .map_err(|_| report!("auth_timeout"))??;
    c.password.zeroize();
    stage("读取个人开发者团队");
    progress(35.0);
    let mut session = DeveloperSession::from_account(&mut account).await?;
    let teams = session.list_teams().await?;
    if teams.is_empty() {
        bail!("no_developer_team");
    }
    let choice = if teams.len() == 1 {
        0
    } else {
        let choices: Vec<_> = teams
            .iter()
            .enumerate()
            .map(
                |(i, t)| json!({"index":i,"name":t.name.as_deref().unwrap_or("Unnamed"),"id":t.team_id}),
            )
            .collect();
        ask("teams", json!(choices))?
            .get("index")
            .and_then(Value::as_u64)
            .ok_or_else(|| report!("invalid_team"))? as usize
    };
    let team = teams.get(choice).ok_or_else(|| report!("invalid_team"))?;
    stage("核对目标包名与团队 App ID 额度");
    progress(40.0);
    let suffix = format!(".{}", team.team_id);
    let bundle = if source_bundle.ends_with(&suffix) {
        source_bundle.clone()
    } else {
        format!("{source_bundle}{suffix}")
    };
    if !valid_bundle(&bundle) {
        bail!("invalid_bundle");
    }
    let special = app.get_special_app();
    let requested = prepare_ids(&mut app, &source_bundle, &bundle)?;
    let ids = session.list_app_ids(team, DeveloperDeviceType::Ios).await?;
    let missing = requested
        .iter()
        .filter(|id| !ids.app_ids.iter().any(|a| a.identifier == **id))
        .count();
    check_quota(missing, ids.available_quantity)?;
    // Windows DPAPI protects the internal key for subsequent signs. No P12 UI/export.
    stage("申请个人开发签名资格（不自动吊销已有证书）");
    progress(44.0);
    let callback: MaxCertsCallbackBox = Box::new(|certs| Box::pin(max_certs(certs)));
    let identity = CertificateIdentity::retrieve(
        "RhineSign",
        &c.email,
        &mut session,
        team,
        &ProtectedKeyStorage,
        &MaxCertsBehavior::Prompt(callback),
    )
    .await?;
    stage("注册目标设备、App ID 并获取描述文件");
    progress(48.0);
    session
        .ensure_device_registered(team, "RhineSign iPhone", &c.udid, DeveloperDeviceType::Ios)
        .await?;
    let mut registered_ids = Vec::with_capacity(requested.len());
    for id in &requested {
        let app_id = if let Some(a) = ids.app_ids.iter().find(|a| a.identifier == *id) {
            a.clone()
        } else {
            session
                .add_app_id(team, &format!("RhineSign {id}"), id, DeveloperDeviceType::Ios)
                .await?
        };
        registered_ids.push(app_id);
    }
    let expected_group = if c.app_groups {
        stage("配置 App Groups 应用组权限");
        progress(52.0);
        let group_id = app_group_identifier(&bundle, &team.team_id, special.as_ref());
        let raw_name = app.main_app_name().unwrap_or_else(|_| "RhineSign".into());
        let group_name: String = raw_name.chars().take(48).collect();
        let app_group = session
            .ensure_app_group(team, &group_name, &group_id, DeveloperDeviceType::Ios)
            .await?;
        for app_id in &mut registered_ids {
            ensure_app_id_group_feature(&mut session, team, app_id).await?;
            session
                .assign_app_group(team, &app_group, app_id, DeveloperDeviceType::Ios)
                .await?;
        }
        sync_alt_app_groups(&mut app, &group_id)?;
        Some(group_id)
    } else {
        None
    };
    apply_info_options(&mut app, c.file_sharing, c.remove_device_limit)?;
    if c.increased_memory_limit {
        stage("配置大内存权限（Increased Memory Limit）");
        for (i, app_id) in registered_ids.iter().enumerate() {
            let safe_app_id = sanitize_app_id_for_json(app_id);
            if i == 0 {
                session
                    .add_increased_memory_limit(team, &safe_app_id)
                    .await?;
            } else {
                // App extensions have separate iOS memory limits; try best-effort without failing the main app.
                let _ = session
                    .add_increased_memory_limit(team, &safe_app_id)
                    .await;
            }
        }
    }
    let cert_der = identity.certificate.to_der()?;
    let mut main_profile = None;
    let mut extra = Vec::new();
    for (i, (id, app_id)) in requested.iter().zip(registered_ids.iter()).enumerate() {
        let signed = session
            .download_team_provisioning_profile(team, app_id, DeveloperDeviceType::Ios)
            .await?;
        check_downloaded_profile_entitlements(
            signed.encoded_profile.as_ref(),
            &team.team_id,
            id,
            &c.udid,
            &cert_der,
            expected_group.as_deref(),
            i == 0 && c.increased_memory_limit,
        )?;
        if i == 0 {
            main_profile = Some(signed);
        } else {
            let parsed =
                apple_codesign_quick::ProvisioningProfile::parse(signed.encoded_profile.as_ref())?;
            if !profile_matches(parsed.plist(), &team.team_id, id, &c.udid, &cert_der)
                || expected_group
                    .as_deref()
                    .is_some_and(|g| !profile_has_app_group(parsed.plist(), g))
            {
                bail!("profile_association_or_expiry_mismatch");
            }
            extra.push((id.clone(), signed, parsed.entitlements().clone()));
        }
    }
    let profile = main_profile.ok_or_else(|| report!("profile_association_or_expiry_mismatch"))?;
    let sign_special = match special {
        Some(SpecialApp::LiveContainer) | Some(SpecialApp::SideStoreLc) => special,
        _ => None,
    };
    stage("签名主程序、应用扩展与内置动态库");
    progress(54.0);
    sign::sign(
        &mut app,
        &identity,
        &profile,
        &mut extra,
        &sign_special,
        team,
        Some(|p: f32| async move {
            progress(54.0 + (p as f64).clamp(0.0, 1.0) * 6.0);
        }),
    )
    .await?;
    stage("核对主程序与所有内置库的权限格式、团队及签名结构");
    progress(60.0);
    let info = plist::Value::from_file(app.bundle.bundle_dir.join("Info.plist"))?;
    let executable = info
        .as_dictionary()
        .and_then(|d| d.get("CFBundleExecutable"))
        .and_then(plist::Value::as_string)
        .ok_or_else(|| report!("missing_executable"))?;
    signature_guard::bundle(&app.bundle.bundle_dir, executable, &team.team_id)?;
    let main_embedded = fs::read(app.bundle.bundle_dir.join("embedded.mobileprovision"))?;
    check_downloaded_profile_entitlements(
        &main_embedded,
        &team.team_id,
        &bundle,
        &c.udid,
        &cert_der,
        expected_group.as_deref(),
        c.increased_memory_limit,
    )?;
    for ext in app.bundle.app_extensions() {
        let id = ext
            .bundle_identifier()
            .ok_or_else(|| report!("invalid_extension_id"))?;
        let embedded = fs::read(ext.bundle_dir.join("embedded.mobileprovision"))?;
        check_downloaded_profile_entitlements(
            &embedded,
            &team.team_id,
            id,
            &c.udid,
            &cert_der,
            expected_group.as_deref(),
            false,
        )?;
    }
    let payload = app
        .bundle
        .bundle_dir
        .parent()
        .ok_or_else(|| report!("payload_missing"))?;
    if payload.file_name().and_then(|s| s.to_str()) != Some("Payload") {
        bail!("unexpected_payload_path");
    }
    let root = payload.parent().ok_or_else(|| report!("archive_root_missing"))?;
    let output_dir = c.work_dir.join("签名输出");
    fs::create_dir_all(&output_dir)?;
    let stamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_nanos();
    let output = output_dir.join(format!(
        "{}-RhineSign-{}.ipa",
        c.ipa.file_stem().unwrap_or_default().to_string_lossy(),
        stamp
    ));
    let partial = std::env::temp_dir().join("signed.ipa.partial");
    stage("重新打包并校验全部 CRC、资源和应用属性（大型 IPA 需要几分钟）");
    progress(62.0);
    let packed = (|| -> Result<(), Report> {
        pack_signed_with_progress(root, &partial, |p| progress(62.0 + p * 22.0))
            .context("archive_pack_failed")?;
        stage("校验重打包后的 CRC、资源和应用属性");
        progress(85.0);
        verify_selected_resources_snapshot(&snapshot, &partial, &excluded, |p| {
            progress(85.0 + p * 13.0)
        })
        .context("archive_verify_failed")?;
        stage("保存已签名 IPA");
        progress(99.0);
        if output.exists() {
            bail!("output_exists");
        }
        if let Err(err) = fs::rename(&partial, &output) {
            if err.kind() == io::ErrorKind::CrossesDevices || err.raw_os_error() == Some(17) {
                let mut src = fs::File::open(&partial).context("archive_save_failed")?;
                let mut dst = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&output)
                    .context("archive_save_failed")?;
                io::copy(&mut src, &mut dst).context("archive_save_failed")?;
                dst.sync_all().context("archive_save_failed")?;
                drop(src);
                let _ = fs::remove_file(&partial);
            } else {
                return Err(err).context("archive_save_failed")?;
            }
        }
        Ok(())
    })();
    if packed.is_err() {
        let _ = fs::remove_file(&partial);
    }
    packed?;
    event("done", json!({"path":output,"bundle":bundle,"app_group":expected_group,"increased_memory_limit":c.increased_memory_limit}));
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {
        event(
            "error",
            json!({"message":"签名引擎异常退出；未打印内部认证响应。"}),
        )
    }));
    if std::env::args().nth(1).as_deref() == Some("--self-test") {
        if self_test().is_err() {
            std::process::exit(1);
        }
        return;
    }
    // Credential-free reproduction of the same extraction/packing/verification path.
    if matches!(
        std::env::args().nth(1).as_deref(),
        Some("--check-repack" | "--check-signing-repack")
    ) {
        let result = (|| -> Result<(), Report> {
            let input = PathBuf::from(
                std::env::args_os()
                    .nth(2)
                    .ok_or_else(|| report!("ipa_required"))?,
            )
            .canonicalize()?;
            let workspace = PathBuf::from(
                std::env::args_os()
                    .nth(3)
                    .ok_or_else(|| report!("invalid_work_dir"))?,
            );
            if !workspace.is_absolute() || workspace.exists() {
                bail!("invalid_work_dir");
            }
            let plan = archive::Plan::inspect(&input)?;
            let omit = match std::env::args().nth(4).as_deref() {
                None | Some("--keep-extensions") => false,
                Some("--omit-extensions") => true,
                _ => bail!("invalid_form"),
            };
            let excluded = plan.omitted(omit);
            event(
                "inspection",
                json!({"extensions":plan.extensions.len(),"dylibs":plan.libraries,"frameworks":plan.frameworks,"mapped":plan.mapped,"omitted":excluded.len()}),
            );
            fs::create_dir_all(&workspace)?;
            unsafe {
                std::env::set_var("TEMP", &workspace);
                std::env::set_var("TMP", &workspace);
                std::env::set_var("TMPDIR", &workspace);
            }
            isideload::init()?;
            stage("离线解包检查：不登录 Apple，不修改签名");
            let mut app = plan.extract(&workspace, omit).context("archive_extract_failed")?;
            if std::env::args().nth(1).as_deref() == Some("--check-signing-repack") {
                stage("离线测试签名后重打包：仅处理副本，不登录 Apple");
                let old = app.main_bundle_id()?;
                let ids = prepare_ids(&mut app, &old, &format!("{old}.OFFLINETEST"))?;
                let mut settings = apple_codesign_quick::BundleSigningSettings::new(
                    "OFFLINETEST",
                    plist::Dictionary::new(),
                    None,
                );
                for id in ids.iter().skip(1) {
                    settings
                        .entitlements_by_bundle_id
                        .insert(id.clone(), plist::Dictionary::new());
                }
                apple_codesign_quick::sign_bundle(&app.bundle.bundle_dir, &settings)?;
                let main = app
                    .bundle
                    .app_info
                    .get("CFBundleExecutable")
                    .and_then(|v| v.as_string())
                    .ok_or_else(|| report!("invalid_bundle_executable"))?;
                let slices =
                    signature_guard::inspect_bundle(&app.bundle.bundle_dir, main, "OFFLINETEST", false)?;
                event(
                    "structure",
                    json!({"slices":slices,"bundles":ids.len(),"apple_authorized":false}),
                );
            }
            let root = app
                .bundle
                .bundle_dir
                .parent()
                .and_then(|p| p.parent())
                .ok_or_else(|| report!("archive_root_missing"))?;
            let packed = workspace.join("repacked.ipa");
            stage("离线重新打包检查");
            pack_signed(root, &packed).context("archive_pack_failed")?;
            stage("离线 CRC 与资源校验");
            verify_selected_resources(&input, &packed, &excluded).context("archive_verify_failed")?;
            event("done", json!({"offline_repack_verified":true}));
            Ok(())
        })();
        if let Err(e) = result {
            event("error", json!({"message":safe_error(&e)}));
            std::process::exit(1);
        }
        return;
    }
    if let Some(command) = std::env::args().nth(1) {
        if ["--devices", "--connect-device", "--install"]
            .contains(&command.as_str())
        {
            if let Err(error) = devices::dispatch(&command) {
                event("error", json!({"message":safe_error(&error)}));
                std::process::exit(1);
            }
            return;
        }
    }
    if std::env::args().nth(1).as_deref() != Some("--gui") {
        return;
    }
    let result = (|| -> Result<(), Report> {
        let mut c: Config = serde_json::from_str(&read_line()?)?;
        if !c.consent || c.email.trim().is_empty() || c.password.is_empty() || !valid_udid(&c.udid) {
            bail!("invalid_form");
        }
        if !c.work_dir.is_absolute() || !c.work_dir.is_dir() {
            bail!("invalid_work_dir");
        }
        c.ipa = c.ipa.canonicalize()?;
        if c.ipa
            .extension()
            .and_then(|s| s.to_str())
            .is_none_or(|s| !s.eq_ignore_ascii_case("ipa"))
        {
            bail!("ipa_required");
        }
        let tmp = c.work_dir.join("临时构建").join(format!(
            "run-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_nanos()
        ));
        fs::create_dir_all(&tmp)?;
        event("workspace", json!({"path":tmp}));
        // Set before Tokio creates threads; extraction stays beside the GUI on E:.
        unsafe {
            std::env::set_var("TEMP", &tmp);
            std::env::set_var("TMP", &tmp);
            std::env::set_var("TMPDIR", &tmp);
        }
        let _ = rustls::crypto::ring::default_provider().install_default();
        isideload::init()?;
        let runtime = tokio::runtime::Runtime::new()?;
        let result = runtime.block_on(run(&mut c));
        drop(runtime);
        // Only the exact run directory just created by this process is removed.
        let _ = fs::remove_dir_all(&tmp);
        result
    })();
    if let Err(e) = result {
        event("error", json!({"message":safe_error(&e)}));
        std::process::exit(1);
    }
}
#[cfg(test)]
include!("tests.rs");
