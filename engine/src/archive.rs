//! One pass over ZIP metadata, followed by one bounded extraction in a fresh directory.
//! Windows-only aliases never become iOS resource names or signature keys.
use super::{Application, ask, valid_bundle};
use rootcause::prelude::*;
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
};
use zip::ZipArchive;

pub(crate) struct Plan {
    zip: ZipArchive<File>,
    pub id: String,
    pub root: String,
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
pub(crate) fn info(zip: &mut ZipArchive<File>, name: &str) -> Result<plist::Dictionary, Report> {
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
        let mut zip = ZipArchive::new(File::open(input)?)?;
        let mut seen = HashSet::new();
        let mut roots = BTreeSet::new();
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
            let path = local_path(n)?;
            if n.starts_with("Payload/") && n.split('/').skip(2).any(|part| part.ends_with(".app")) {
                bail!("unsupported_extension_layout");
            }
            if !seen.insert(path.to_string_lossy().to_lowercase()) {
                bail!("archive_path_collision");
            }
            if n.contains(['*', '?', '<', '>', '|', '"']) {
                mapped += 1;
            }
            total = total
                .checked_add(f.size())
                .ok_or_else(|| report!("archive_size_invalid"))?;
            let parts: Vec<_> = n.trim_end_matches('/').split('/').collect();
            if parts.len() >= 2 && parts[0] == "Payload" && parts[1].ends_with(".app") {
                roots.insert(format!("Payload/{}/", parts[1]));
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
        let main = info(&mut zip, &format!("{root}Info.plist"))?;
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
            let d = info(&mut zip, n)?;
            if let Some(exe) = d.get("CFBundleExecutable").and_then(|v| v.as_string()) {
                executable_name(exe)?;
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
            root,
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
        if omit {
            self.extensions.clone()
        } else {
            BTreeSet::new()
        }
    }
    pub fn extract(mut self, work: &Path, omit: bool) -> Result<Application, Report> {
        let root = work.join("ipa-tree");
        fs::create_dir(&root)?;
        let excluded = self.omitted(omit);
        for i in 0..self.zip.len() {
            let mut f = self.zip.by_index(i)?;
            if f.is_dir() || excluded.iter().any(|x| f.name().starts_with(x)) {
                continue;
            }
            let file = root.join(local_path(f.name())?);
            fs::create_dir_all(file.parent().ok_or_else(|| report!("invalid_ipa_archive"))?)?;
            let mut out = OpenOptions::new().create_new(true).write(true).open(file)?;
            let expected = f.size();
            if io::copy(&mut (&mut f).take(expected.saturating_add(1)), &mut out)? != expected {
                bail!("invalid_ipa_archive");
            }
        }
        let path = root.join(local_path(&self.root)?);
        let app = Application::new(path)?;
        if app.main_bundle_id()? != self.id
            || app.bundle.app_extensions().len() != self.extensions.len() - excluded.len()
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
        Ok(app)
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
