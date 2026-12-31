//! Reads what the engine wrote in results/. Never writes there.
//! The previous scans of a target are ZIP files in its backup/ folder (see core/history.py), read without extracting them.

use serde::Serialize;
use serde_json::{Map, Value};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use std::{fs, io, thread};
use zip::ZipArchive;

/// Fields of a host the interface shows. The others (raw outputs) can weigh megabytes.
const HOST_FIELDS: [&str; 22] = [
    "resolved_ips",
    "nmap_structured",
    "risk",
    "cms",
    "waf",
    "cves",
    "nuclei",
    "xss_findings",
    "sqli_findings",
    "cors_findings",
    "js_secrets",
    "open_redirects",
    "http_methods",
    "httpx",
    "security_headers",
    "cookies",
    "tls",
    "dom_xss",
    "jwt_findings",
    "takeover",
    "service_checks",
    "cloud_buckets",
];
/// Those that only an open report shows: together, they are long in the list of every scan.
const DETAIL_FIELDS: [&str; 12] = [
    "pages",
    "web_files",
    "not_visited",
    "dir_bruteforce",
    "robots_sitemap",
    "param_discovery",
    "login_forms",
    "screenshots",
    "checks",
    "theharvester",
    "masscan",
    "http",
];
const MAX_TEXT: usize = 600;
const MAX_FILES: usize = 5000;
const MAX_REPORT: u64 = 300 << 20;
/// A file shown in the app is held in memory.
const MAX_SHOWN: u64 = 150 << 20;

/// Files that show their content and cannot run anything. Others are only shown in their folder.
const SAFE_TO_OPEN: [&str; 14] =
    ["pdf", "json", "txt", "xml", "log", "md", "csv", "png", "jpg", "jpeg", "gif", "webp", "zip", "yaml"];

#[derive(Debug, Serialize)]
pub struct Listing {
    pub clients: Vec<String>,
    pub reports: Vec<Report>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    /// Path of the scan inside results/, with forward slashes.
    pub id: String,
    /// None for scans made by main.py without an output folder.
    pub client: Option<String>,
    pub target: String,
    /// ISO date from the report, or milliseconds from the folder.
    pub generated_at: Value,
    pub partial: bool,
    /// Hosts that an interrupted scan still has to analyse. None when it cannot be finished.
    pub remaining: Option<usize>,
    /// The scan was driven by an AI: it has its own report instead of hosts.
    pub ai: bool,
    pub error: Option<String>,
    pub hosts: Map<String, Value>,
    /// What was agreed for the target. Only in an open report, null without a scope.
    pub scope: Value,
    pub files: Vec<File>,
}

#[derive(Debug, Serialize)]
pub struct File {
    pub name: String,
    pub size: u64,
}

pub fn list(results: &Path) -> Listing {
    let mut listing = Listing { clients: vec![], reports: vec![] };
    for first in folders(results) {
        if is_scan(&results.join(&first)) {
            listing.reports.push(load(results, &first, None, false));
            continue;
        }
        for second in folders(&results.join(&first)) {
            if is_scan(&results.join(&first).join(&second)) {
                listing.reports.push(load(results, &format!("{first}/{second}"), Some(first.clone()), false));
            }
        }
        listing.clients.push(first);
    }
    listing
}

/// The last scan of a target, or a previous one: `version` is the name of its archive.
pub fn read(results: &Path, id: &str, version: Option<&str>) -> Result<Report, String> {
    let folder = resolve(results, id, None)?;
    let client = id.split_once('/').map(|(client, _)| client.to_string());
    let mut report = match version {
        None => {
            let mut report = load(results, id, client, true);
            collect_files(&folder, "", &mut report.files);
            // Shown as scans, not as files
            report.files.retain(|file| !file.name.starts_with("backup/"));
            report
        }
        Some(version) => {
            let mut archive = open_archive(results, id, version)?;
            let text = match read_entry(&mut archive, "report.json", MAX_REPORT) {
                Ok(text) => Ok(text),
                Err(None) => Err(ErrorKind::NotFound.into()),
                Err(Some(problem)) => Err(io::Error::other(problem)),
            };
            let mut report = parse(text, &folder, id, client, true);
            report.ai = version.starts_with("ai_");
            report.remaining = None;
            for index in 0..archive.len().min(MAX_FILES) {
                let Ok(entry) = archive.by_index_raw(index) else { continue };
                if let (true, Ok(name)) = (entry.is_file(), entry.name()) {
                    report.files.push(File { name: name.into_owned(), size: entry.size() });
                }
            }
            report
        }
    };
    report.files.sort_by_key(|file| (!file.name.starts_with("report."), file.name.contains('/'), file.name.clone()));
    Ok(report)
}

/// The content of a file of a scan, to show it in the app.
pub fn read_file(results: &Path, id: &str, file: &str, version: Option<&str>) -> Result<Vec<u8>, String> {
    let too_large = || format!("{file} is too large to be shown here.");
    if let Some(version) = version {
        let mut archive = open_archive(results, id, version)?;
        return read_entry(&mut archive, file, MAX_SHOWN)
            .map_err(|problem| problem.unwrap_or_else(|| "This file is not in the archive.".into()));
    }
    let path = resolve(results, id, Some(file))?;
    let size = fs::metadata(&path).map_err(|e| format!("{file} cannot be read: {e}"))?.len();
    if size > MAX_SHOWN {
        return Err(too_large());
    }
    read_shared(&path).map_err(|e| format!("{file} cannot be read: {e}"))
}

fn open_archive(results: &Path, id: &str, version: &str) -> Result<ZipArchive<fs::File>, String> {
    if version.contains(['/', '\\']) || !version.ends_with(".zip") {
        return Err(format!("Invalid scan: {version}"));
    }
    let path = resolve(results, id, Some(&format!("backup/{version}")))?;
    let file = fs::File::open(path).map_err(|e| format!("This scan cannot be read: {e}"))?;
    ZipArchive::new(file).map_err(|_| "The archive of this scan is damaged and cannot be read.".into())
}

/// Err(None) when the archive has no such file.
fn read_entry(archive: &mut ZipArchive<fs::File>, name: &str, limit: u64) -> Result<Vec<u8>, Option<String>> {
    let entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(zip::result::ZipError::FileNotFound) => return Err(None),
        Err(e) => return Err(Some(format!("{name} cannot be read: {e}"))),
    };
    let mut content = Vec::new();
    // The size that an archive announces can be wrong
    entry.take(limit + 1).read_to_end(&mut content).map_err(|e| Some(format!("{name} cannot be read: {e}")))?;
    if content.len() as u64 > limit {
        return Err(Some(format!("{name} is too large to be shown here.")));
    }
    Ok(content)
}

/// Turn a scan id, and a file of this scan, into a path that is guaranteed to be inside results/.
pub fn resolve(results: &Path, id: &str, file: Option<&str>) -> Result<PathBuf, String> {
    let mut path = results.to_path_buf();
    for part in [Some(id), file].into_iter().flatten() {
        let relative = Path::new(part);
        if part.is_empty() || !relative.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(format!("Invalid path: {part}"));
        }
        path.push(relative);
    }
    // Links may still lead elsewhere
    let inside = results.canonicalize().and_then(|root| Ok(path.canonicalize()?.starts_with(root)));
    match inside {
        Ok(true) => Ok(path.components().collect()),
        Ok(false) => Err(format!("Outside the results folder: {id}")),
        Err(_) => Err("This file no longer exists.".into()),
    }
}

pub fn safe_to_open(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| SAFE_TO_OPEN.contains(&extension.to_ascii_lowercase().as_str()))
}

fn folders(path: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(path)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    names.sort_by_key(|name| name.to_lowercase());
    names
}

fn is_scan(folder: &Path) -> bool {
    ["report.json", "target.txt", "ai_scan", "logs/recon.log"].iter().any(|name| folder.join(name).exists())
}

fn load(results: &Path, id: &str, client: Option<String>, details: bool) -> Report {
    let folder = results.join(id);
    let mut report = parse(read_shared(&folder.join("report.json")), &folder, id, client, details);
    report.ai = folder.join("ai_scan").is_dir();
    report
}

/// `text`: what report.json holds, in the folder or in an archive.
fn parse(text: io::Result<Vec<u8>>, folder: &Path, id: &str, client: Option<String>, details: bool) -> Report {
    let (mut data, error) = match text {
        Ok(text) => match serde_json::from_slice(&text) {
            Ok(Value::Object(data)) => (data, None),
            _ => (Map::new(), Some("report.json is damaged and cannot be read.".to_string())),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => (Map::new(), None),
        Err(e) => (Map::new(), Some(format!("report.json cannot be read: {e}"))),
    };
    let target = data
        .get("input_target")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| fs::read_to_string(folder.join("target.txt")).ok().map(|text| text.trim().to_string()))
        .filter(|target| !target.is_empty())
        .unwrap_or_else(|| id.rsplit('/').next().unwrap_or(id).to_string());
    let generated_at = data.remove("generated_at").filter(Value::is_string).unwrap_or_else(|| modified(folder));
    let partial = data.get("partial") == Some(&Value::Bool(true));
    let planned = data.get("resume").filter(|_| partial).and_then(|resume| resume["hosts"].as_array()).map(Vec::len);
    let hosts: Map<String, Value> = match data.remove("subdomains") {
        Some(Value::Object(hosts)) => hosts.into_iter().map(|(name, host)| (name, slim(host, details))).collect(),
        _ => Map::new(),
    };
    let scope = data.remove("scope").filter(|_| details).unwrap_or(Value::Null);
    Report {
        id: id.into(),
        client,
        target,
        generated_at,
        partial,
        remaining: planned.map(|count| count.saturating_sub(hosts.len())),
        ai: false,
        error,
        hosts,
        scope,
        files: vec![],
    }
}

/// On Windows, opening a file fails for an instant while the engine replaces it.
fn read_shared(path: &Path) -> io::Result<Vec<u8>> {
    let mut attempt = 0;
    loop {
        match fs::read(path) {
            Err(e) if e.kind() == ErrorKind::PermissionDenied && attempt < 10 => {
                attempt += 1;
                thread::sleep(Duration::from_millis(30));
            }
            result => return result,
        }
    }
}

fn modified(folder: &Path) -> Value {
    let time = fs::metadata(folder).and_then(|meta| meta.modified()).ok();
    time.and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(Value::Null, |age| (age.as_millis() as u64).into())
}

fn slim(host: Value, details: bool) -> Value {
    let Value::Object(mut host) = host else { return Value::Object(Map::new()) };
    let details: &[&str] = if details { &DETAIL_FIELDS } else { &[] };
    let fields = HOST_FIELDS.iter().chain(details);
    let mut kept: Map<String, Value> =
        fields.filter_map(|field| Some((field.to_string(), host.remove(*field)?))).collect();
    if let Some(dns) = host.remove("dns_audit") {
        kept.insert("dns_audit".into(), dns);
    }
    if let Some(Value::Object(addresses)) = host.remove("shodan") {
        // The banners are long and unused
        let vulns = addresses.into_iter().map(|(ip, mut info)| {
            (ip, serde_json::json!({ "vulns": info.get_mut("vulns").map_or(Value::Null, Value::take) }))
        });
        kept.insert("shodan".into(), Value::Object(vulns.collect()));
    }
    let mut kept = Value::Object(kept);
    shorten(&mut kept);
    kept
}

fn shorten(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let Some((end, _)) = text.char_indices().nth(MAX_TEXT) {
                text.truncate(end);
                text.push('…');
            }
        }
        Value::Array(items) => items.iter_mut().for_each(shorten),
        Value::Object(fields) => fields.values_mut().for_each(shorten),
        _ => {}
    }
}

fn collect_files(folder: &Path, prefix: &str, files: &mut Vec<File>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let (Ok(name), Ok(meta)) = (entry.file_name().into_string(), entry.metadata()) else { continue };
        let name = format!("{prefix}{name}");
        if files.len() >= MAX_FILES {
            return;
        }
        // metadata() of an entry does not follow links
        if meta.is_dir() {
            collect_files(&entry.path(), &format!("{name}/"), files);
        } else if meta.is_file() && !name.ends_with(".tmp") {
            files.push(File { name, size: meta.len() });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write(root: &Path, name: &str, content: impl AsRef<[u8]>) {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn report(target: &str, hosts: Value) -> String {
        json!({ "input_target": target, "generated_at": "2026-12-01T10:00:00", "subdomains": hosts }).to_string()
    }

    #[test]
    fn lists_every_kind_of_scan() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "acme/192.168.1.0_24/report.json", report("192.168.1.0/24", json!({ "192.168.1.1": {} })));
        write(root, "acme/broken/report.json", "{ \"input_target\": ");
        let resume = json!({ "hosts": ["a", "b", "c"], "options": {} });
        let stopped = json!({ "partial": true, "subdomains": { "a": {} }, "resume": resume });
        write(root, "acme/interrupted/report.json", stopped.to_string());
        write(root, "acme/ai/ai_scan/ai_report.md", "# Report");
        write(root, "acme/stopped/target.txt", "stopped.example\n");
        write(root, "legacy.example_20260101-101010/report.json", report("legacy.example", json!({})));
        fs::create_dir_all(root.join("empty-client")).unwrap();

        let listing = list(root);
        assert_eq!(listing.clients, ["acme", "empty-client"]);
        let by_id = |id: &str| listing.reports.iter().find(|r| r.id == id).unwrap_or_else(|| panic!("{id} is missing"));
        assert_eq!(listing.reports.len(), 6);
        assert_eq!(by_id("acme/interrupted").remaining, Some(2));
        assert_eq!(by_id("acme/192.168.1.0_24").remaining, None);
        assert_eq!(by_id("acme/192.168.1.0_24").target, "192.168.1.0/24");
        assert_eq!(by_id("acme/192.168.1.0_24").hosts.len(), 1);
        assert!(by_id("acme/broken").error.is_some());
        assert!(by_id("acme/ai").ai && by_id("acme/ai").generated_at.is_u64());
        assert_eq!(by_id("acme/stopped").target, "stopped.example");
        assert_eq!(by_id("legacy.example_20260101-101010").client, None);
        assert!(list(&root.join("nowhere")).reports.is_empty());
    }

    #[test]
    fn keeps_findings_and_drops_bulk() {
        let dir = tempfile::tempdir().unwrap();
        let host = json!({
            "pages": [{ "url": "x" }], "nmap_raw": "x", "takeover": { "warning": "w" },
            "dns_audit": { "wildcard": {} }, "nuclei": [{ "response": "é".repeat(5000) }],
            "shodan": { "192.0.2.1": { "vulns": ["CVE-2020-1"], "banners": ["x"] } },
        });
        write(dir.path(), "a/b/report.json", report("b", json!({ "h": host, "odd": null })));
        let report = read(dir.path(), "a/b", None).unwrap();
        let host = &report.hosts["h"];
        assert_eq!(host["pages"], json!([{ "url": "x" }]));
        assert!(host.get("nmap_raw").is_none());
        assert!(list(dir.path()).reports[0].hosts["h"].get("pages").is_none());
        assert_eq!(host["takeover"]["warning"], "w");
        assert_eq!(host["nuclei"][0]["response"].as_str().unwrap().chars().count(), MAX_TEXT + 1);
        assert_eq!(host["shodan"], json!({ "192.0.2.1": { "vulns": ["CVE-2020-1"] } }));
        assert_eq!(report.hosts["odd"], json!({}));
        assert!(report.scope.is_null());
        write(dir.path(), "a/c/report.json", json!({ "subdomains": {}, "scope": { "targets": ["x"] } }).to_string());
        assert_eq!(read(dir.path(), "a/c", None).unwrap().scope, json!({ "targets": ["x"] }));
    }

    #[test]
    fn lists_files_reports_first() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["nmap/a.txt", "report.pdf", "report.json", "report.json.tmp", "a.txt"] {
            write(dir.path(), &format!("a/b/{name}"), "12345");
        }
        write(dir.path(), "a/b/backup/b_20260101-101010.zip", "");
        let files = read(dir.path(), "a/b", None).unwrap().files;
        let names: Vec<_> = files.iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["report.json", "report.pdf", "a.txt", "nmap/a.txt"]);
        assert_eq!(files[0].size, 5);
    }

    #[test]
    fn reads_a_previous_scan_from_its_archive() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a/b/report.json", report("now.example", json!({})));
        write(dir.path(), "a/b/backup/broken.zip", "PK broken");
        write(dir.path(), "a/b/backup/notes.txt", "x");
        write(dir.path(), "a/secret.zip", "x");
        let path = dir.path().join("a/b/backup/ai_b_20260101-101010.zip");
        let mut made = zip::ZipWriter::new(fs::File::create(path).unwrap());
        for (name, content) in [
            ("report.json", report("before.example", json!({ "h": { "risk": { "score": 1 } } }))),
            ("nmap/a.txt", "é".into()),
        ] {
            made.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            io::Write::write_all(&mut made, content.as_bytes()).unwrap();
        }
        made.finish().unwrap();

        let version = Some("ai_b_20260101-101010.zip");
        let old = read(dir.path(), "a/b", version).unwrap();
        assert_eq!((old.target.as_str(), old.hosts.len(), old.ai), ("before.example", 1, true));
        assert_eq!(old.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["report.json", "nmap/a.txt"]);
        assert_eq!(read_file(dir.path(), "a/b", "nmap/a.txt", version).unwrap(), "é".as_bytes());
        assert!(read_file(dir.path(), "a/b", "report.json", None).unwrap().starts_with(b"{"));
        assert!(read_file(dir.path(), "a/b", "none.txt", version).is_err());
        for wrong in ["broken.zip", "none.zip", "notes.txt", "../../secret.zip", "..\\..\\secret.zip", ""] {
            assert!(read(dir.path(), "a/b", Some(wrong)).is_err(), "{wrong}");
        }
    }

    #[test]
    fn stays_inside_results() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("results");
        write(&root, "a/b/report.pdf", "");
        write(dir.path(), "secret.txt", "");
        assert!(resolve(&root, "a/b", Some("report.pdf")).unwrap().ends_with("a/b/report.pdf"));
        let absolute = dir.path().join("secret.txt").display().to_string();
        for (id, file) in [
            ("..", None),
            ("a/../..", None),
            ("", None),
            ("a/b", Some("../../../secret.txt")),
            ("a/b", Some(absolute.as_str())),
            ("a/b", Some("missing.pdf")),
            (absolute.as_str(), None),
        ] {
            assert!(resolve(&root, id, file).is_err(), "{id} {file:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_do_not_lead_outside() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("results");
        write(&root, "a/b/target.txt", "x");
        write(dir.path(), "secret.txt", "");
        std::os::unix::fs::symlink(dir.path().join("secret.txt"), root.join("a/b/link.txt")).unwrap();
        assert!(resolve(&root, "a/b", Some("link.txt")).is_err());
    }

    #[test]
    fn opens_only_inert_files() {
        assert!(safe_to_open(Path::new("a/report.PDF")));
        for name in ["a.exe", "a.bat", "a.html", "a.js", "a.lnk", "a.svg", "a", "a.pdf.cmd"] {
            assert!(!safe_to_open(Path::new(name)), "{name}");
        }
    }
}
