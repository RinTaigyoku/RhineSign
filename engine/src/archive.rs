//! One pass over ZIP metadata, followed by one bounded extraction in a fresh directory.
//! Windows-only aliases never become iOS resource names or signature keys.
use super::{Application, ask, shared::{ArchiveSnapshot, PROTECTED_INFO_KEYS, is_macho_magic, obsolete_store_signature}, valid_bundle};
use rootcause::prelude::*;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Cursor, Read, Seek, Write},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

const IO_BUF_SIZE: usize = 256 * 1024;

pub(crate) struct Plan {
    zip: ZipArchive<BufReader<File>>,
    pub id: String,
    main_local_dir: PathBuf,
    local_paths: HashMap<String, PathBuf>,
    pub watch_dirs: BTreeSet<String>,
    pub extensions: BTreeSet<String>,
    pub libraries: usize,
    pub frameworks: usize,
    pub mapped: usize,
}

fn windows_component(part: &str) -> Result<String, Report> {
    let stem = part
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end()
        .to_ascii_uppercase();
    let reserved = matches!(
        stem.as_str(),
        "CON" | "AUX" | "NUL" | "PRN" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|k| {
        stem.strip_prefix(k).is_some_and(|s| {
            (s.len() == 1 && s.as_bytes()[0].is_ascii_digit()) || matches!(s, "¹" | "²" | "³")
        })
    });
    if reserved
        || part.is_empty()
        || part.ends_with([' ', '.'])
        || part.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\\' | '/'
                        | ':'
                        | '\u{f000}'
                        | '\u{f02a}'
                        | '\u{f03f}'
                        | '\u{f03c}'
                        | '\u{f03e}'
                        | '\u{f07c}'
                        | '\u{f022}'
                )
        })
    {
        bail!("invalid_ipa_archive");
    }
    Ok(part
        .chars()
        .map(|c| match c {
            '*' => '\u{f02a}',
            '?' => '\u{f03f}',
            '<' => '\u{f03c}',
            '>' => '\u{f03e}',
            '|' => '\u{f07c}',
            '"' => '\u{f022}',
            _ => c,
        })
        .collect())
}
pub(crate) fn executable_name(name: &str) -> Result<(), Report> {
    if windows_component(name)? != name {
        bail!("invalid_bundle_executable");
    }
    Ok(())
}
fn local_path(name: &str) -> Result<PathBuf, Report> {
    name.strip_suffix('/')
        .unwrap_or(name)
        .split('/')
        .map(windows_component)
        .collect()
}
pub(crate) fn info<R: Read + Seek>(
    zip: &mut ZipArchive<R>,
    name: &str,
) -> Result<plist::Dictionary, Report> {
    let f = zip.by_name(name)?;
    if f.size() > 8 * 1024 * 1024 {
        bail!("info_plist_too_large");
    }
    let mut bytes = Vec::new();
    f.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 8 * 1024 * 1024 {
        bail!("info_plist_too_large");
    }
    Ok(plist::from_bytes(&bytes)?)
}
impl Plan {
    pub fn inspect(input: &Path) -> Result<Self, Report> {
        let mut zip = ZipArchive::new(BufReader::with_capacity(IO_BUF_SIZE, File::open(input)?))?;
        let mut exact_files = HashSet::new();
        let mut case_aliases: HashMap<(String, String), Vec<(String, String)>> = HashMap::new();
        let mut local_paths = HashMap::new();
        let mut roots = BTreeSet::new();
        let mut watch_dirs = BTreeSet::new();
        let mut extensions = BTreeSet::new();
        let mut frameworks = 0;
        let mut libraries = 0;
        let mut mapped = 0;
        let mut total = 0u64;
        let mut code_info = Vec::new();
        let mut info_bytes = 0u64;
        for index in 0..zip.len() {
            let f = zip.by_index(index)?;
            let n = f.name();
            if f.enclosed_name().is_none()
                || f.unix_mode().is_some_and(|mode| mode & 0o170000 == 0o120000)
            {
                bail!("invalid_ipa_archive");
            }
            let trimmed = n.strip_suffix('/').unwrap_or(n);
            if !f.is_dir() && !exact_files.insert(trimmed.to_owned()) {
                bail!("archive_path_collision");
            }
            let mut path = PathBuf::new();
            let mut parent_key = String::new();
            let mut collided_in_path = false;
            for part in trimmed.split('/') {
                let sanitized = windows_component(part)?;
                let lower = sanitized.to_lowercase();
                let entry = case_aliases
                    .entry((parent_key.clone(), lower))
                    .or_default();
                let alias = if let Some((_, existing)) = entry.iter().find(|(orig, _)| *orig == sanitized) {
                    existing.clone()
                } else {
                    let assigned = if entry.is_empty() {
                        sanitized.clone()
                    } else {
                        collided_in_path = true;
                        format!("{sanitized}{}", "\u{f000}".repeat(entry.len()))
                    };
                    entry.push((sanitized, assigned.clone()));
                    assigned
                };
                if !parent_key.is_empty() {
                    parent_key.push('/');
                }
                parent_key.push_str(&alias.to_lowercase());
                path.push(&alias);
            }
            local_paths.insert(n.to_owned(), path);
            if n.contains(['*', '?', '<', '>', '|', '"']) || collided_in_path {
                mapped += 1;
            }
            total = total
                .checked_add(f.size())
                .ok_or_else(|| report!("archive_size_invalid"))?;
            let parts: Vec<_> = n.trim_end_matches('/').split('/').collect();
            if parts.len() >= 2 && parts[0] == "Payload" && parts[1].ends_with(".app") {
                roots.insert(format!("Payload/{}/", parts[1]));
            }
            // Automatically detect and omit embedded Apple Watch companion apps (Payload/*.app/Watch/*)
            // because free personal signing cannot provision watchOS companion targets.
            if parts.len() >= 3
                && parts[0] == "Payload"
                && parts[1].ends_with(".app")
                && (parts.len() > 3 || f.is_dir())
                && (parts[2].eq_ignore_ascii_case("Watch")
                    || parts[2].eq_ignore_ascii_case("WatchPlaceholder"))
            {
                watch_dirs.insert(format!("Payload/{}/{}/", parts[1], parts[2]));
                continue;
            }
            if n.starts_with("Payload/") && n.split('/').skip(2).any(|part| part.ends_with(".app")) {
                bail!("unsupported_extension_layout");
            }
            for (i, part) in parts.iter().enumerate() {
                if part.ends_with(".appex") {
                    if i != 3
                        || parts[0] != "Payload"
                        || !parts[1].ends_with(".app")
                        || parts[2] != "PlugIns"
                    {
                        bail!("unsupported_extension_layout");
                    }
                    extensions.insert(format!("{}/", parts[..4].join("/")));
                }
            }
            if n.ends_with(".dylib") {
                libraries += 1;
            }
            if n.ends_with(".framework/Info.plist") {
                frameworks += 1;
            }
            // Match every sub-bundle traversed by the signer, including nonstandard suffixes.
            if parts.len() >= 3
                && parts.last().is_some_and(|p| p.eq_ignore_ascii_case("Info.plist"))
                && (parts[parts.len() - 2].ends_with(".app")
                    || parts[parts.len() - 2].ends_with(".framework")
                    || parts[parts.len() - 2].ends_with(".appex")
                    || ["Frameworks", "PlugIns"]
                        .iter()
                        .any(|x| parts[parts.len() - 3].eq_ignore_ascii_case(x)))
            {
                info_bytes = info_bytes.saturating_add(f.size());
                if info_bytes > 64 * 1024 * 1024 {
                    bail!("info_plist_too_large");
                }
                code_info.push(n.to_owned());
            }
        }
        if roots.len() != 1 {
            bail!("ipa_main_app_ambiguous");
        }
        let root = roots.into_iter().next().unwrap();
        let main_info_key = format!("{root}Info.plist");
        let main_local_dir = local_paths
            .get(&main_info_key)
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or(local_path(&root)?);
        let main = info(&mut zip, &main_info_key)?;
        let id = main
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
            .ok_or_else(|| report!("missing_bundle_id"))?
            .to_owned();
        if !valid_bundle(&id) {
            bail!("invalid_bundle_id");
        }
        let mut ids = HashSet::new();
        for n in &code_info {
            if local_paths
                .get(n)
                .is_some_and(|p| p.to_string_lossy().contains('\u{f000}'))
            {
                bail!("archive_path_collision");
            }
            let d = info(&mut zip, n)?;
            if let Some(exe) = d.get("CFBundleExecutable").and_then(|v| v.as_string()) {
                executable_name(exe)?;
                if let Some((dir, _)) = n.rsplit_once('/') {
                    let exe_entry = format!("{dir}/{exe}");
                    if local_paths
                        .get(&exe_entry)
                        .is_some_and(|p| p.to_string_lossy().contains('\u{f000}'))
                    {
                        bail!("archive_path_collision");
                    }
                }
            }
            if n.ends_with(".appex/Info.plist") {
                let ext = d
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .ok_or_else(|| report!("invalid_extension_id"))?;
                if !valid_bundle(ext)
                    || !ext.starts_with(&format!("{id}."))
                    || !ids.insert(ext.to_ascii_lowercase())
                {
                    bail!("invalid_extension_id");
                }
            }
        }
        if ids.len() != extensions.len() {
            bail!("unsupported_extension_layout");
        }
        if total > 128 * 1024 * 1024 * 1024 {
            bail!("archive_size_invalid");
        }
        Ok(Self {
            zip,
            id,
            main_local_dir,
            local_paths,
            watch_dirs,
            extensions,
            libraries,
            frameworks,
            mapped,
        })
    }
    pub fn choose(&self) -> Result<bool, Report> {
        if self.extensions.is_empty() {
            return Ok(false);
        }
        let answer = ask(
            "extensions",
            json!({"count":self.extensions.len(),"dylibs":self.libraries,"frameworks":self.frameworks}),
        )?;
        match answer.get("action").and_then(Value::as_str) {
            Some("keep") => Ok(false),
            Some("omit") => Ok(true),
            _ => bail!("extension_choice_cancelled"),
        }
    }
    pub fn omitted(&self, omit: bool) -> BTreeSet<String> {
        let mut out = self.watch_dirs.clone();
        if omit {
            out.extend(self.extensions.iter().cloned());
        }
        out
    }
    pub fn extract(self, work: &Path, omit: bool) -> Result<Application, Report> {
        Ok(self.extract_with_progress(work, omit, |_| {})?.0)
    }
    pub fn extract_with_progress<F: FnMut(f64)>(
        mut self,
        work: &Path,
        omit: bool,
        mut on_progress: F,
    ) -> Result<(Application, ArchiveSnapshot), Report> {
        let root = work.join("ipa-tree");
        fs::create_dir(&root)?;
        let excluded = self.omitted(omit);
        let mut total_bytes = 0u64;
        for i in 0..self.zip.len() {
            let f = self.zip.by_index(i)?;
            if !f.is_dir() && !excluded.iter().any(|x| f.name().starts_with(x)) {
                total_bytes = total_bytes.saturating_add(f.size());
            }
        }
        let mut snapshot = ArchiveSnapshot::default();
        let mut extracted_bytes = 0u64;
        let mut last_step = 0u64;
        let mut buf = vec![0u8; IO_BUF_SIZE];
        for i in 0..self.zip.len() {
            let mut f = self.zip.by_index(i)?;
            if f.is_dir() || excluded.iter().any(|x| f.name().starts_with(x)) {
                continue;
            }
            let entry_name = f.name().to_owned();
            let expected = f.size();
            let crc = f.crc32();
            let capture_info = entry_name.ends_with(".app/Info.plist")
                || entry_name.ends_with(".appex/Info.plist");
            if capture_info && expected > 8 * 1024 * 1024 {
                bail!("info_plist_too_large");
            }
            let rel = self
                .local_paths
                .get(&entry_name)
                .ok_or_else(|| report!("invalid_ipa_archive"))?;
            let file = root.join(rel);
            fs::create_dir_all(file.parent().ok_or_else(|| report!("invalid_ipa_archive"))?)?;
            let raw_out = OpenOptions::new().create_new(true).write(true).open(file)?;
            let mut out = BufWriter::with_capacity(IO_BUF_SIZE, raw_out);
            let mut written = 0u64;
            let mut head = [0u8; 4];
            let mut head_len = 0usize;
            let mut info_bytes = if capture_info {
                Vec::with_capacity(expected as usize)
            } else {
                Vec::new()
            };
            let limit = expected.saturating_add(1);
            loop {
                let to_read = ((limit - written) as usize).min(buf.len());
                if to_read == 0 {
                    break;
                }
                let n = f.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                if head_len < 4 {
                    let take = (4 - head_len).min(n);
                    head[head_len..head_len + take].copy_from_slice(&buf[..take]);
                    head_len += take;
                }
                if capture_info {
                    info_bytes.extend_from_slice(&buf[..n]);
                }
                out.write_all(&buf[..n])?;
                written += n as u64;
            }
            out.flush()?;
            if written != expected {
                bail!("invalid_ipa_archive");
            }
            if !obsolete_store_signature(&entry_name) && !entry_name.contains("/_CodeSignature/") {
                snapshot.expected_names.push(entry_name.clone());
                if !entry_name.ends_with("Info.plist")
                    && !entry_name.ends_with("embedded.mobileprovision")
                    && !entry_name.ends_with(".dylib")
                    && !(head_len == 4 && is_macho_magic(head))
                {
                    snapshot
                        .protected_resources
                        .push((entry_name.clone(), expected, crc));
                }
            }
            if capture_info {
                let parsed = plist::Value::from_reader(Cursor::new(info_bytes))?;
                let keys = PROTECTED_INFO_KEYS
                    .iter()
                    .map(|&k| (k, parsed.as_dictionary().and_then(|d| d.get(k)).cloned()))
                    .collect();
                snapshot.protected_info.push((entry_name, keys));
            }
            extracted_bytes = extracted_bytes.saturating_add(written);
            if total_bytes > 0 {
                let step = extracted_bytes.saturating_mul(40) / total_bytes;
                if step > last_step {
                    last_step = step;
                    on_progress((extracted_bytes as f64 / total_bytes as f64).min(1.0));
                }
            }
        }
        on_progress(1.0);
        let path = root.join(&self.main_local_dir);
        let app = Application::new(path)?;
        let expected_exts = if omit { 0 } else { self.extensions.len() };
        if app.main_bundle_id()? != self.id
            || app.bundle.app_extensions().len() != expected_exts
        {
            bail!("unsupported_extension_layout");
        }
        for bundle in std::iter::once(&app.bundle)
            .chain(app.bundle.app_extensions())
            .chain(app.bundle.frameworks())
        {
            let exe = bundle
                .app_info
                .get("CFBundleExecutable")
                .and_then(|v| v.as_string())
                .ok_or_else(|| report!("invalid_bundle_executable"))?;
            executable_name(exe)?;
            if !bundle.bundle_dir.join(exe).is_file() {
                bail!("invalid_bundle_executable");
            }
        }
        Ok((app, snapshot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_round_trip_and_reject_ambiguous_aliases() {
        let n = "Payload/App.app/\u{76f4}\u{64ad}/clip352*76?.mp4";
        let local = local_path(n).unwrap().to_string_lossy().replace('\\', "/");
        assert!(!local.contains('*'));
        assert_eq!(apple_codesign_quick::bundle::rhinesign_ipa_name(&local), n);
        for p in [
            "../escape",
            "app/./name",
            "C:/drive",
            "app\\file",
            "app/AUX.txt",
            "app/file. ",
            "app/\u{f02a}",
            "app//x",
            "/x",
        ] {
            assert!(local_path(p).is_err(), "{p}");
        }
        for p in ["../x", "dir/exe", "bad*name", "NUL"] {
            assert!(executable_name(p).is_err());
        }
    }
}
