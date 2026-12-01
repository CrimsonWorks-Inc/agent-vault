//! `companion install | upgrade | open` and `browser install | upgrade | open`
//! on Windows x64. The commands, JSON and exit codes match the macOS ones in
//! [`crate::mac_apps`]; the archive is a ZIP instead of a `.dmg`, and the
//! install is per user.
//!
//! A release file is downloaded from this CLI's own GitHub release, checked
//! against `SHA256SUMS` (and, when `gh` is on `PATH`, against build
//! provenance), then extracted into a fresh directory beside the destination.
//! The destination comes from the LocalAppData known folder, not from the
//! process environment. A failure while swapping puts the previous copy back.
//!
//! The companion and browser ZIPs are unsigned. SmartScreen may warn; the
//! checksum and the provenance are the check (docs/windows.md).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::time::{Duration, Instant};

#[cfg(windows)]
use serde_json::json;
use serde_json::Value;

use av_core::errors::Exit;

use crate::CliError;
#[cfg(windows)]
use crate::{Context, Outcome};

/// Which app a release ZIP carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `agent-vault-companion.exe` at the archive root.
    Companion,
    /// Everything under the top-level `ioLite Browser` folder.
    Browser,
}

/// One app a Windows release carries.
#[derive(Debug)]
pub struct Product {
    /// The header an install prints above its steps, with the version.
    pub title: &'static str,
    /// What a message calls it.
    pub what: &'static str,
    /// What "is not installed" says.
    pub the_app: &'static str,
    /// The command group: `agent-vault <command> install`.
    pub command: &'static str,
    /// The release ZIP is `<asset_prefix>-<version>-windows-x64.zip`.
    pub asset_prefix: &'static str,
    /// Companion or browser.
    pub kind: Kind,
    /// The largest archive this app's could be.
    pub max_bytes: u64,
    /// The most entries the archive may contain.
    pub max_entries: usize,
    /// Whether an upgrade may close a running copy (and open it again).
    pub quit_to_replace: bool,
}

/// The companion, per user, beside the other programs.
pub static COMPANION: Product = Product {
    title: "agent-vault companion",
    what: "companion",
    the_app: "the companion app",
    command: "companion",
    asset_prefix: "agent-vault-companion",
    kind: Kind::Companion,
    max_bytes: 256 * 1024 * 1024,
    max_entries: 64,
    quit_to_replace: true,
};

/// ioLite Browser, per user. An upgrade never closes it.
pub static BROWSER: Product = Product {
    title: "ioLite Browser",
    what: "ioLite Browser",
    the_app: "ioLite Browser",
    command: "browser",
    asset_prefix: "iolite-browser",
    kind: Kind::Browser,
    max_bytes: 768 * 1024 * 1024,
    max_entries: 8192,
    quit_to_replace: false,
};

/// The repository whose releases carry the apps.
const REPO: &str = "CrimsonWorks-Inc/agent-vault";
/// This CLI's version: the apps it installs belong to the same release.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// `SHA256SUMS` lists a handful of files.
#[cfg(windows)]
const MAX_SUMS: u64 = 64 * 1024;
/// `release.json` is a short document.
const MAX_RELEASE_JSON: u64 = 64 * 1024;
/// The known-folder lookup. An environment variable is not this folder.
#[cfg(windows)]
const LOCAL_APP_DATA_SCRIPT: &str = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; [Environment]::GetFolderPath('LocalApplicationData')";

fn fail(message: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
        exit: Exit::Failure,
        next: None,
        problem: None,
        skew: false,
    }
}

fn fail_next(message: impl Into<String>, exit: Exit, next: impl Into<String>) -> CliError {
    CliError {
        message: message.into(),
        exit,
        next: Some(next.into()),
        problem: None,
        skew: false,
    }
}

/// The ZIP a release carries for `version`.
pub(crate) fn asset_name(p: &Product, version: &str) -> String {
    format!("{}-{version}-windows-x64.zip", p.asset_prefix)
}

/// Where a release's file is downloaded from.
pub(crate) fn release_url(version: &str, file: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/v{version}/{file}")
}

/// The digest `SHA256SUMS` lists for exactly `name`: 64 lowercase hex
/// digits on one line. A name listed twice, or a digest of another shape,
/// is no answer at all.
pub(crate) fn listed_digest(sums: &str, name: &str) -> Option<String> {
    let mut found = None;
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let (Some(digest), Some(file), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if file.strip_prefix('*').unwrap_or(file) != name {
            continue;
        }
        let plain = digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if found.is_some() || !plain {
            return None;
        }
        found = Some(digest.to_string());
    }
    found
}

/// Whether `bytes` are the file `SHA256SUMS` lists as `name`.
pub(crate) fn check_download(bytes: &[u8], sums: &str, name: &str) -> Result<(), CliError> {
    let Some(expected) = listed_digest(sums, name) else {
        return Err(fail(format!(
            "the release's SHA256SUMS does not list {name}; refusing to install"
        )));
    };
    if av_core::canon::sha256(bytes) != expected {
        return Err(fail(format!(
            "checksum mismatch for {name}: refusing to install"
        )));
    }
    Ok(())
}

fn version_parts(version: &str) -> Option<Vec<u64>> {
    if version.is_empty() || version.split('.').count() > 4 {
        return None;
    }
    version.split('.').map(|n| n.parse().ok()).collect()
}

/// Numeric compare. A Windows file version often has a trailing `.0`
/// (`0.8.0.0`) for the same release as this CLI (`0.8.0`).
pub(crate) fn cmp_versions(installed: &str, ours: &str) -> Option<std::cmp::Ordering> {
    let mut a = version_parts(installed)?;
    let mut b = version_parts(ours)?;
    let n = a.len().max(b.len());
    a.resize(n, 0);
    b.resize(n, 0);
    Some(a.cmp(&b))
}

pub(crate) fn version_matches(installed: &str, ours: &str) -> bool {
    cmp_versions(installed, ours) == Some(std::cmp::Ordering::Equal)
}

/// Whether the installed app is newer than this CLI's.
pub(crate) fn is_newer(installed: &str, ours: &str) -> bool {
    cmp_versions(installed, ours) == Some(std::cmp::Ordering::Greater)
}

/// What `install` and `upgrade` do about the app. There is no quarantine
/// mark on Windows, so a copy of this version stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plan {
    /// None is installed.
    Install,
    /// This version is installed.
    Keep,
    /// A newer one is installed.
    KeepNewer,
    /// An older or unreadable copy is replaced.
    Replace,
}

pub(crate) fn plan(installed: bool, version: Option<&str>, ours: &str) -> Plan {
    match version {
        _ if !installed => Plan::Install,
        Some(v) if is_newer(v, ours) => Plan::KeepNewer,
        Some(v) if version_matches(v, ours) => Plan::Keep,
        _ => Plan::Replace,
    }
}

fn install_plan(
    p: &Product,
    existing: bool,
    previous: Option<&str>,
    upgrade: bool,
) -> Result<Plan, CliError> {
    if upgrade && !existing {
        return Err(fail_next(
            format!("{} is not installed", p.the_app),
            Exit::NotFound,
            format!("agent-vault {} install", p.command),
        ));
    }
    if upgrade && previous.and_then(|v| cmp_versions(v, VERSION)).is_none() {
        return Err(fail(format!(
            "could not determine the installed {} version",
            p.what
        )));
    }
    Ok(plan(existing, previous, VERSION))
}

fn is_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| av_store::platform::is_link(&meta))
}

pub(crate) fn remove_any(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    #[cfg(not(windows))]
    let is_directory = meta.is_dir();
    #[cfg(windows)]
    let is_directory = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
        meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
    };
    if is_directory && !av_store::platform::is_link(&meta) {
        let _ = fs::remove_dir_all(path);
    } else if is_directory {
        let _ = fs::remove_dir(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, CliError> {
    let file =
        File::open(path).map_err(|e| fail(format!("could not read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(format!("could not read {}: {e}", path.display())))?;
    if bytes.len() as u64 > max {
        return Err(fail(format!("{} is too large", path.display())));
    }
    Ok(bytes)
}

// ---------------------------------------------------------------- ZIP

/// Why an entry name cannot be extracted. The text is the message.
fn reject_entry_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() || name.contains('\0') {
        return Err(fail("refusing a zip entry with an empty name"));
    }
    // A drive, an NTFS alternate stream, or a UNC path. Checked before the
    // leading-slash rule so `C:\...` and `\\server\...` keep this message.
    if name.starts_with("\\\\") || name.starts_with("//") || name.contains(':') {
        return Err(fail("refusing a drive or UNC zip entry"));
    }
    if name.starts_with('/') || name.starts_with('\\') {
        return Err(fail("refusing an absolute zip entry"));
    }
    let mut any = false;
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err(fail("refusing a zip entry that escapes the archive"));
        }
        if part.ends_with(['.', ' '])
            || part
                .chars()
                .any(|c| c.is_control() || "<>\"|?*".contains(c))
        {
            return Err(fail("refusing an invalid Windows zip entry"));
        }
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        let reserved = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            });
        if reserved {
            return Err(fail("refusing a Windows device name in the archive"));
        }
        any = true;
    }
    if !any {
        return Err(fail("refusing a zip entry with an empty name"));
    }
    Ok(())
}

fn under_browser(name: &str) -> bool {
    let name = name.trim_end_matches(['/', '\\']);
    name == "ioLite Browser"
        || name.starts_with("ioLite Browser/")
        || name.starts_with("ioLite Browser\\")
}

fn in_layout(kind: Kind, name: &str) -> bool {
    match kind {
        Kind::Companion => name == payload_name(kind),
        Kind::Browser => under_browser(name),
    }
}

/// A symlink (Unix mode in the high half) or a Windows reparse point.
fn is_zip_link(external: u32) -> bool {
    let unix_mode = external >> 16;
    let symlink = unix_mode & 0o170000 == 0o120000;
    let reparse = external & 0x400 != 0;
    symlink || reparse
}

fn safe_join(root: &Path, name: &str) -> Result<PathBuf, CliError> {
    reject_entry_name(name)?;
    let mut out = root.to_path_buf();
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        // `..` never reaches here: [`reject_entry_name`] refused it.
        out.push(part);
    }
    Ok(out)
}

pub(crate) struct Limits {
    entries: usize,
    total: u64,
}

struct ZipEntry {
    name: String,
    method: u16,
    crc: u32,
    compressed: u32,
    declared: u32,
    local_offset: u32,
    external: u32,
}

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at + 2)?.try_into().ok()?))
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < 22 {
        return None;
    }
    let start = data.len().saturating_sub(22 + 65535);
    let mut i = data.len() - 22;
    loop {
        if data.get(i..i + 4) == Some(b"PK\x05\x06") {
            let comment = read_u16(data, i + 20)? as usize;
            if i + 22 + comment == data.len() {
                return Some(i);
            }
        }
        if i == start {
            break;
        }
        i -= 1;
    }
    None
}

fn corrupt(detail: &str) -> CliError {
    fail(format!("refusing a corrupt archive ({detail})"))
}

fn parse_entries(data: &[u8], limit: usize) -> Result<(Vec<ZipEntry>, usize), CliError> {
    let eocd = find_eocd(data).ok_or_else(|| corrupt("no central directory"))?;
    if read_u16(data, eocd + 4).unwrap_or(0xffff) != 0
        || read_u16(data, eocd + 6).unwrap_or(0xffff) != 0
    {
        return Err(corrupt("split archives are not accepted"));
    }
    let disk_entries = read_u16(data, eocd + 8).ok_or_else(|| corrupt("central directory"))?;
    let total = read_u16(data, eocd + 10).ok_or_else(|| corrupt("central directory"))?;
    let cd_size = read_u32(data, eocd + 12).ok_or_else(|| corrupt("central directory"))? as usize;
    let cd_offset = read_u32(data, eocd + 16).ok_or_else(|| corrupt("central directory"))? as usize;
    if total == 0xffff || cd_size == 0xffff_ffff || cd_offset == 0xffff_ffff {
        return Err(fail(
            "refusing an archive that needs ZIP64; this release's ZIPs do not",
        ));
    }
    if disk_entries != total {
        return Err(corrupt("split archives are not accepted"));
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .filter(|end| *end <= eocd)
        .ok_or_else(|| corrupt("central directory"))?;
    if total as usize > limit {
        return Err(fail("refusing an archive with too many entries"));
    }
    let mut entries = Vec::with_capacity(total as usize);
    let mut at = cd_offset;
    while entries.len() < total as usize && at + 46 <= cd_end {
        if data.get(at..at + 4) != Some(b"PK\x01\x02") {
            return Err(corrupt("central directory entry"));
        }
        let flags = read_u16(data, at + 8).unwrap_or(0xffff);
        let method = read_u16(data, at + 10).unwrap_or(0xffff);
        let crc = read_u32(data, at + 16).unwrap_or(0);
        let compressed = read_u32(data, at + 20).unwrap_or(u32::MAX);
        let declared = read_u32(data, at + 24).unwrap_or(u32::MAX);
        let name_len = read_u16(data, at + 28).unwrap_or(0) as usize;
        let extra_len = read_u16(data, at + 30).unwrap_or(0) as usize;
        let comment_len = read_u16(data, at + 32).unwrap_or(0) as usize;
        let external = read_u32(data, at + 38).unwrap_or(0);
        let local_offset = read_u32(data, at + 42).unwrap_or(u32::MAX);
        let name_at = at + 46;
        let next = name_at
            .checked_add(name_len)
            .and_then(|n| n.checked_add(extra_len))
            .and_then(|n| n.checked_add(comment_len))
            .filter(|n| *n <= cd_end)
            .ok_or_else(|| corrupt("central directory entry"))?;
        if flags & 0x0001 != 0 {
            return Err(fail("refusing an encrypted archive"));
        }
        let name_bytes = data
            .get(name_at..name_at + name_len)
            .ok_or_else(|| corrupt("name"))?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| fail("refusing a zip entry whose name is not UTF-8"))?;
        entries.push(ZipEntry {
            name,
            method,
            crc,
            compressed,
            declared,
            local_offset,
            external,
        });
        at = next;
    }
    if at != cd_end || entries.len() != total as usize {
        return Err(corrupt("central directory"));
    }
    Ok((entries, cd_offset))
}

fn crc32(data: &[u8]) -> u32 {
    fn table() -> [u32; 256] {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                if c & 1 != 0 {
                    c = 0xedb8_8320 ^ (c >> 1);
                } else {
                    c >>= 1;
                }
                k += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    }
    let table = table();
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc = table[((crc ^ u32::from(*byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

fn inflate(method: u16, compressed: &[u8], declared: u64, cap: u64) -> Result<Vec<u8>, CliError> {
    let decoded;
    match method {
        0 => {
            if compressed.len() as u64 != declared {
                return Err(corrupt("stored entry length"));
            }
            decoded = compressed.to_vec();
        }
        8 => {
            decoded = read_deflate(compressed, declared.min(cap))?;
            if decoded.len() as u64 != declared {
                return Err(if decoded.len() as u64 > cap {
                    fail("refusing an archive that is too large")
                } else {
                    corrupt("deflate length")
                });
            }
        }
        _ => return Err(fail("refusing an archive entry compressed an unknown way")),
    }
    if decoded.len() as u64 > cap {
        return Err(fail("refusing an archive that is too large"));
    }
    Ok(decoded)
}

fn read_deflate(compressed: &[u8], allowed: u64) -> Result<Vec<u8>, CliError> {
    let mut decoded = Vec::new();
    flate2::read::DeflateDecoder::new(compressed)
        .take(allowed + 1)
        .read_to_end(&mut decoded)
        .map_err(|_| corrupt("deflate"))?;
    Ok(decoded)
}

fn local_name(data: &[u8], offset: usize) -> Result<(&str, usize), CliError> {
    if data.get(offset..offset + 4) != Some(b"PK\x03\x04") {
        return Err(corrupt("local header"));
    }
    let flags = read_u16(data, offset + 6).ok_or_else(|| corrupt("local header"))?;
    if flags & 0x0001 != 0 {
        return Err(fail(
            "refusing an archive entry whose local header is not complete",
        ));
    }
    let name_len = read_u16(data, offset + 26).ok_or_else(|| corrupt("local header"))? as usize;
    let extra_len = read_u16(data, offset + 28).ok_or_else(|| corrupt("local header"))? as usize;
    let name_at = offset + 30;
    let data_at = name_at
        .checked_add(name_len)
        .and_then(|n| n.checked_add(extra_len))
        .ok_or_else(|| corrupt("local header"))?;
    let name_bytes = data
        .get(name_at..name_at + name_len)
        .ok_or_else(|| corrupt("local header"))?;
    let name = std::str::from_utf8(name_bytes)
        .map_err(|_| fail("refusing a zip entry whose name is not UTF-8"))?;
    Ok((name, data_at))
}

/// Extract `data` into a fresh `root`. Nothing is written until every entry
/// has passed the name, link, count and declared-size checks. `cd_offset` is
/// the central-directory start, which entry payloads must not reach into.
pub(crate) fn extract(
    data: &[u8],
    root: &Path,
    kind: Kind,
    limits: &Limits,
) -> Result<(), CliError> {
    let (entries, cd_offset) = parse_entries(data, limits.entries)?;
    let mut declared_total = 0u64;
    for entry in &entries {
        reject_entry_name(&entry.name)?;
        if !in_layout(kind, &entry.name) {
            return Err(fail(format!(
                "refusing a zip entry outside the {} layout: {}",
                match kind {
                    Kind::Companion => "companion",
                    Kind::Browser => "ioLite Browser",
                },
                entry.name
            )));
        }
        if is_zip_link(entry.external) {
            return Err(fail("refusing a symlink or reparse point in the archive"));
        }
        if entry.method != 0 && entry.method != 8 {
            return Err(fail("refusing an archive entry compressed an unknown way"));
        }
        declared_total = declared_total.saturating_add(u64::from(entry.declared));
        if u64::from(entry.declared) > limits.total || declared_total > limits.total {
            return Err(fail("refusing an archive that is too large"));
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in &entries {
        let normalized = entry
            .name
            .split(['/', '\\'])
            .filter(|part| !part.is_empty() && *part != ".")
            .collect::<Vec<_>>()
            .join("/")
            .to_lowercase();
        if !seen.insert(normalized) {
            return Err(fail(format!(
                "refusing a zip entry listed twice: {}",
                entry.name
            )));
        }
        let path = safe_join(root, &entry.name)?;
        if entry.name.ends_with('/') || entry.name.ends_with('\\') {
            fs::create_dir_all(&path)
                .map_err(|e| fail(format!("could not make {}: {e}", path.display())))?;
            if is_reparse(&path) {
                return Err(fail(format!("refusing a link at {}", path.display())));
            }
            continue;
        }
        let offset = entry.local_offset as usize;
        let (local, data_at) = local_name(data, offset)?;
        if local != entry.name {
            return Err(fail(
                "refusing an archive whose local header name does not match the directory",
            ));
        }
        let data_end = data_at
            .checked_add(entry.compressed as usize)
            .filter(|end| *end <= cd_offset)
            .ok_or_else(|| corrupt("entry data"))?;
        let compressed = data
            .get(data_at..data_end)
            .ok_or_else(|| corrupt("entry data"))?;
        let decoded = inflate(
            entry.method,
            compressed,
            u64::from(entry.declared),
            limits.total,
        )?;
        if crc32(&decoded) != entry.crc {
            return Err(fail("refusing a corrupt archive entry"));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| fail(format!("could not make {}: {e}", parent.display())))?;
            if is_reparse(parent) {
                return Err(fail(format!("refusing a link at {}", parent.display())));
            }
        }
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|e| fail(format!("could not write {}: {e}", path.display())))?;
            file.write_all(&decoded)
                .map_err(|e| fail(format!("could not write {}: {e}", path.display())))?;
        }
        if is_reparse(&path) {
            remove_any(&path);
            return Err(fail(format!("refusing a link at {}", path.display())));
        }
    }
    Ok(())
}

// ------------------------------------------------------- file version

fn utf16_z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .chain([0, 0])
        .collect()
}

fn find_bytes(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    hay.get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|at| from + at)
}

/// The `FileVersion` string inside one `VS_VERSIONINFO` blob.
fn file_version_in_blob(blob: &[u8]) -> Option<String> {
    let key = utf16_z("FileVersion");
    let mut from = 0usize;
    while let Some(pos) = find_bytes(blob, &key, from) {
        if pos >= 6 {
            if let Some(value) = version_value(blob, pos, key.len()) {
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
        from = pos + 2;
    }
    None
}

fn version_value(blob: &[u8], key_at: usize, key_len: usize) -> Option<String> {
    let start = key_at - 6;
    let words = read_u16(blob, start + 2)? as usize;
    let mut val_at = key_at + key_len;
    let mis = (val_at - start) % 4;
    if mis != 0 {
        val_at += 4 - mis;
    }
    let byte_len = if words == 0 {
        blob.get(val_at..)?
            .as_chunks::<2>()
            .0
            .iter()
            .position(|c| *c == [0, 0])?
            * 2
    } else {
        words.checked_mul(2)?
    };
    let raw = blob.get(val_at..val_at + byte_len)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|c| *c != 0)
        .collect();
    String::from_utf16(&units).ok()
}

fn pe_rva_offset(image: &[u8], rva: u32) -> Option<usize> {
    if image.len() < 0x40 || image.get(..2) != Some(b"MZ") {
        return None;
    }
    let e_lfanew = read_u32(image, 0x3c)? as usize;
    if image.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }
    let coff = e_lfanew + 4;
    let sections = read_u16(image, coff + 2)? as usize;
    let opt_size = read_u16(image, coff + 16)? as usize;
    let section_table = coff + 20 + opt_size;
    for i in 0..sections {
        let s = section_table + i * 40;
        let virtual_size = read_u32(image, s + 8)?;
        let va = read_u32(image, s + 12)?;
        let raw_size = read_u32(image, s + 16)?;
        let raw = read_u32(image, s + 20)? as usize;
        let span = raw_size.max(virtual_size);
        if rva >= va && rva < va.saturating_add(span) {
            return Some(raw + (rva - va) as usize);
        }
    }
    None
}

fn version_resource(image: &[u8]) -> Option<&[u8]> {
    if image.len() < 0x40 || image.get(..2) != Some(b"MZ") {
        return None;
    }
    let e_lfanew = read_u32(image, 0x3c)? as usize;
    if image.get(e_lfanew..e_lfanew + 4) != Some(b"PE\0\0") {
        return None;
    }
    let coff = e_lfanew + 4;
    let opt = coff + 20;
    let magic = read_u16(image, opt)?;
    let dd = match magic {
        0x20b => opt + 112,
        0x10b => opt + 96,
        _ => return None,
    };
    let res_rva = read_u32(image, dd + 16)?;
    if res_rva == 0 {
        return None;
    }
    let res_file = pe_rva_offset(image, res_rva)?;
    walk_resource(image, res_file, 0, 0)
}

fn walk_resource(image: &[u8], res_file: usize, offset: usize, depth: usize) -> Option<&[u8]> {
    if depth > 3 {
        return None;
    }
    let base = res_file + offset;
    let named = read_u16(image, base + 12)? as usize;
    let ids = read_u16(image, base + 14)? as usize;
    for i in 0..named + ids {
        let entry = base + 16 + i * 8;
        let id = read_u32(image, entry)?;
        let off = read_u32(image, entry + 4)?;
        if depth == 0 && id != 16 {
            continue;
        }
        let child = (off & 0x7fff_ffff) as usize;
        if off & 0x8000_0000 != 0 {
            if let Some(found) = walk_resource(image, res_file, child, depth + 1) {
                return Some(found);
            }
        } else {
            let data = res_file + child;
            let rva = read_u32(image, data)?;
            let size = read_u32(image, data + 4)? as usize;
            let file_off = pe_rva_offset(image, rva)?;
            return image.get(file_off..file_off.checked_add(size)?);
        }
    }
    None
}

/// The executable's `FileVersion` string, from its version resource.
pub(crate) fn file_version(image: &[u8]) -> Option<String> {
    file_version_in_blob(version_resource(image)?)
}

pub(crate) fn read_file_version(path: &Path) -> Result<Option<String>, CliError> {
    let bytes = read_capped(path, COMPANION.max_bytes)?;
    Ok(file_version(&bytes))
}

// ------------------------------------------------------- checked stage

fn payload_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Companion => "agent-vault-companion.exe",
        Kind::Browser => "ioLite Browser",
    }
}

fn check_payload(p: &Product, staging: &Path) -> Result<PathBuf, CliError> {
    let payload = staging.join(payload_name(p.kind));
    if is_reparse(&payload) {
        return Err(fail(format!("refusing a link at {}", payload.display())));
    }
    match p.kind {
        Kind::Companion => {
            if !payload.is_file() {
                return Err(fail(
                    "the .zip has no agent-vault-companion.exe; refusing to install",
                ));
            }
            let Some(found) = read_file_version(&payload)? else {
                return Err(fail(
                    "the .zip's agent-vault-companion.exe has no readable file version; refusing to install",
                ));
            };
            if !version_matches(&found, VERSION) {
                return Err(fail(format!(
                    "the .zip holds companion {found}, not {VERSION}; refusing to install"
                )));
            }
        }
        Kind::Browser => {
            let exe = payload.join("ioLite Browser.exe");
            if !exe.symlink_metadata().is_ok_and(|m| m.is_file()) || is_reparse(&exe) {
                return Err(fail(
                    "the .zip has no ioLite Browser/ioLite Browser.exe; refusing to install",
                ));
            }
            let release = payload.join("release.json");
            let bytes = read_capped(&release, MAX_RELEASE_JSON)?;
            let value: Value = serde_json::from_slice(&bytes).map_err(|_| {
                fail("the .zip's release.json is not readable; refusing to install")
            })?;
            let got = value
                .get("agentVaultRelease")
                .and_then(Value::as_str)
                .unwrap_or("");
            if got != VERSION {
                return Err(fail(format!(
                    "the .zip holds ioLite Browser {got}, not {VERSION}; refusing to install"
                )));
            }
        }
    }
    Ok(payload)
}

/// Check a downloaded ZIP and extract it under `staging`. Returns the
/// payload path (the companion executable, or the browser directory).
pub(crate) fn stage_archive(
    p: &Product,
    zip: &Path,
    sums_text: &str,
    staging: &Path,
    say: &dyn Fn(&str),
    provenance: &dyn Fn(&Path) -> Option<bool>,
) -> Result<PathBuf, CliError> {
    let name = asset_name(p, VERSION);
    let bytes = read_capped(zip, p.max_bytes)?;
    check_download(&bytes, sums_text, &name)?;
    say("  checksum ok");
    match provenance(zip) {
        Some(false) => {
            return Err(fail_next(
                format!("gh attestation verify failed for {name}: refusing to install"),
                Exit::Failure,
                "gh auth status   (the check needs gh signed in)",
            ));
        }
        Some(true) => say(&format!(
            "  build provenance ok (built by {REPO}'s release workflow)"
        )),
        None => say("  (install the GitHub CLI, gh, to also verify where this .zip was built)"),
    }
    fs::create_dir(staging)
        .map_err(|e| fail(format!("could not make {}: {e}", staging.display())))?;
    let limits = Limits {
        entries: p.max_entries,
        total: p.max_bytes,
    };
    extract(&bytes, staging, p.kind, &limits)?;
    let payload = check_payload(p, staging)?;
    say("  app checked");
    Ok(payload)
}

fn sibling(dest: &Path, tag: &str) -> PathBuf {
    let name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("app");
    dest.with_file_name(format!(".{name}.{tag}-{}", std::process::id()))
}

/// Put `staged` at `dest` in one rename, moving an installed copy aside
/// first and back if the rename fails.
pub(crate) fn swap_in(staged: &Path, dest: &Path) -> std::io::Result<()> {
    if dest.symlink_metadata().is_err() {
        return fs::rename(staged, dest);
    }
    let old = sibling(dest, "old");
    if old.symlink_metadata().is_ok() {
        return Err(std::io::Error::other(format!(
            "previous copy remains at {}",
            old.display()
        )));
    }
    fs::rename(dest, &old)?;
    if let Err(e) = fs::rename(staged, dest) {
        if let Err(restore) = fs::rename(&old, dest) {
            return Err(std::io::Error::other(format!(
                "{e}; could not restore the previous copy from {}: {restore}",
                old.display()
            )));
        }
        return Err(e);
    }
    remove_any(&old);
    Ok(())
}

// ------------------------------------------------------- Windows only

#[cfg(windows)]
fn system_dir() -> Result<PathBuf, CliError> {
    av_store::mlock::winacl::system_folder(av_store::mlock::winacl::SystemFolder::System)
        .map_err(|e| fail(format!("could not resolve the system directory: {e}")))
}

#[cfg(windows)]
pub(crate) fn system_exe(name: &str) -> Result<PathBuf, CliError> {
    let path = system_dir()?.join(name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(fail(format!(
            "could not find {name} in the system directory"
        )))
    }
}

#[cfg(windows)]
pub(crate) fn powershell() -> Result<PathBuf, CliError> {
    let path = system_dir()?
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if path.is_file() {
        Ok(path)
    } else {
        Err(fail(
            "could not find Windows PowerShell in the system directory",
        ))
    }
}

/// LocalAppData from the known-folder API. The child environment cannot
/// redirect it: `LOCALAPPDATA` is removed before the lookup.
#[cfg(windows)]
pub(crate) fn local_app_data() -> Result<PathBuf, CliError> {
    let out = Command::new(powershell()?)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            LOCAL_APP_DATA_SCRIPT,
        ])
        .env_remove("LOCALAPPDATA")
        .env_remove("APPDATA")
        .output()
        .map_err(|e| fail(format!("could not resolve LocalAppData: {e}")))?;
    if !out.status.success() {
        return Err(fail("could not resolve LocalAppData"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let text = text.trim_start_matches('\u{feff}').trim();
    if text.is_empty() || text.contains('\n') || text.contains('\r') {
        return Err(fail("could not resolve LocalAppData"));
    }
    let path = PathBuf::from(text);
    if !path.is_absolute() {
        return Err(fail("could not resolve LocalAppData"));
    }
    Ok(path)
}

#[cfg(windows)]
fn programs_dir() -> Result<PathBuf, CliError> {
    Ok(local_app_data()?.join("Programs"))
}

/// Where this product is installed for the current user.
#[cfg(windows)]
pub(crate) fn destination(p: &Product) -> Result<PathBuf, CliError> {
    let programs = programs_dir()?;
    Ok(match p.kind {
        Kind::Companion => programs
            .join("agent-vault companion")
            .join("agent-vault-companion.exe"),
        Kind::Browser => programs.join("ioLite Browser"),
    })
}

#[cfg(windows)]
pub(crate) fn can_run_here(p: &Product) -> Result<(), CliError> {
    if cfg!(target_arch = "x86_64") {
        Ok(())
    } else {
        Err(CliError {
            exit: Exit::Usage,
            ..fail(format!("{} is built for 64-bit Windows only", p.the_app))
        })
    }
}

#[cfg(windows)]
fn is_installed(p: &Product, dest: &Path) -> bool {
    let exe = launch_path(p, dest);
    exe.symlink_metadata()
        .is_ok_and(|m| m.is_file() && !av_store::platform::is_link(&m))
}

#[cfg(windows)]
fn installed_version(p: &Product, dest: &Path) -> Option<String> {
    match p.kind {
        Kind::Companion => read_file_version(dest).ok().flatten(),
        Kind::Browser => {
            let bytes = read_capped(&dest.join("release.json"), MAX_RELEASE_JSON).ok()?;
            let value: Value = serde_json::from_slice(&bytes).ok()?;
            value
                .get("agentVaultRelease")
                .and_then(Value::as_str)
                .map(str::to_string)
        }
    }
}

#[cfg(windows)]
fn launch_path(p: &Product, dest: &Path) -> PathBuf {
    match p.kind {
        Kind::Companion => dest.to_path_buf(),
        Kind::Browser => dest.join("ioLite Browser.exe"),
    }
}

#[cfg(windows)]
pub(crate) fn pids_under(path: &Path, tree: bool) -> Result<Vec<u32>, CliError> {
    matching_pids(path, tree, None)
}

#[cfg(windows)]
fn reject_process_links(path: &Path) -> Result<(), CliError> {
    if path.ancestors().any(is_reparse) {
        return Err(fail(format!("refusing a link at {}", path.display())));
    }
    Ok(())
}

#[cfg(windows)]
fn strictly_below(candidate: &Path, root: &Path) -> bool {
    candidate != root && candidate.starts_with(root)
}

#[cfg(windows)]
fn matching_pids(path: &Path, tree: bool, pid: Option<u32>) -> Result<Vec<u32>, CliError> {
    let canonical_programs = if tree {
        let local = local_app_data()?;
        fs::canonicalize(local)
            .ok()
            .map(|root| root.join("Programs"))
    } else {
        None
    };
    reject_process_links(path)?;
    let canonical = fs::canonicalize(path).ok().filter(|candidate| {
        !tree
            || canonical_programs
                .as_ref()
                .is_some_and(|root| strictly_below(candidate, root))
    });
    reject_process_links(path)?;
    let script = r#"
$ErrorActionPreference = 'Stop'
function Normalize-ImagePath([string] $path) {
    $path -replace '^\\\\\?\\UNC\\', '\\' -replace '^\\\\\?\\', ''
}
$tree = $env:AV_APP_TREE -eq '1'
$paths = @($env:AV_APP_QUERY, $env:AV_APP_CANONICAL) |
  Where-Object { $_ } | ForEach-Object { Normalize-ImagePath $_ }
$processes = if ($env:AV_APP_PID) {
  Get-CimInstance Win32_Process -Filter ('ProcessId = ' + $env:AV_APP_PID)
} else {
  Get-CimInstance Win32_Process
}
foreach ($process in $processes) {
  if (-not $process.ExecutablePath) { continue }
  $exe = Normalize-ImagePath $process.ExecutablePath
  foreach ($path in $paths) {
    if ($exe.Equals($path, [StringComparison]::OrdinalIgnoreCase) -or
        ($tree -and $exe.StartsWith($path + '\', [StringComparison]::OrdinalIgnoreCase))) {
      Write-Output $process.ProcessId
      break
    }
  }
}
"#;
    let out = Command::new(powershell()?)
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .env("AV_APP_QUERY", path)
        .env(
            "AV_APP_CANONICAL",
            canonical.as_deref().unwrap_or(Path::new("")),
        )
        .env(
            "AV_APP_PID",
            pid.map(|pid| pid.to_string()).unwrap_or_default(),
        )
        .env("AV_APP_TREE", if tree { "1" } else { "0" })
        .env_remove("LOCALAPPDATA")
        .output()
        .map_err(|e| fail(format!("could not see whether the app is running: {e}")))?;
    if !out.status.success() {
        return Err(fail("could not see whether the app is running"));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut pids = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let pid = line
            .parse()
            .map_err(|_| fail("could not see whether the app is running"))?;
        pids.push(pid);
    }
    Ok(pids)
}

#[cfg(windows)]
pub(crate) fn running(p: &Product, dest: &Path) -> Result<bool, CliError> {
    let tree = p.kind == Kind::Browser;
    Ok(!pids_under(dest, tree)?.is_empty())
}

#[cfg(windows)]
fn taskkill(path: &Path, tree: bool, pid: u32, force: bool) -> bool {
    let Ok(exe) = system_exe("taskkill.exe") else {
        return false;
    };
    let mut args = vec!["/PID".to_string(), pid.to_string()];
    if force {
        args.push("/F".into());
    }
    if !matching_pids(path, tree, Some(pid)).is_ok_and(|pids| pids.contains(&pid)) {
        return false;
    }
    Command::new(exe)
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(windows)]
fn stop_running(p: &Product, dest: &Path) -> bool {
    let start = Instant::now();
    let mut forced = false;
    while start.elapsed() < Duration::from_secs(10) {
        let Ok(pids) = pids_under(dest, p.kind == Kind::Browser) else {
            return false;
        };
        if pids.is_empty() {
            return true;
        }
        for pid in pids {
            let _ = taskkill(dest, false, pid, forced);
        }
        if start.elapsed() > Duration::from_secs(3) {
            forced = true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    pids_under(dest, p.kind == Kind::Browser).is_ok_and(|pids| pids.is_empty())
}

#[cfg(windows)]
fn quit_it_first(p: &Product, app: &Path) -> CliError {
    fail_next(
        format!(
            "{} is open from {}; it is not replaced while it runs",
            p.what,
            app.display()
        ),
        Exit::Failure,
        format!("quit {}, then run this again", p.what),
    )
}

/// Refuse when the browser is open. The companion is closed instead.
#[cfg(windows)]
fn refuse_if_browser_is_open(p: &Product, dest: &Path) -> Result<(), CliError> {
    if p.quit_to_replace {
        return Ok(());
    }
    if running(p, dest)? {
        return Err(quit_it_first(p, dest));
    }
    Ok(())
}

/// Start `exe` with no console of this process. `spawn` does not wait.
#[cfg(windows)]
pub(crate) fn spawn_detached(exe: &Path, args: &[&str]) -> Result<(), CliError> {
    launch_detached(exe, args).map(|_| ())
}

#[cfg(windows)]
fn launch_detached(exe: &Path, args: &[&str]) -> Result<std::process::Child, CliError> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
    use windows_sys::Win32::System::Threading::{
        CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
    };

    let system = system_dir()?;
    let windows = system.parent().expect("System32 has a parent");
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env_clear()
        .env("SystemRoot", windows)
        .env("WINDIR", windows)
        .env("PATH", &system)
        .env("LOCALAPPDATA", local_app_data()?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for key in ["USERPROFILE", "APPDATA", "TEMP", "TMP"] {
        if let Some(value) = std::env::var_os(key) {
            cmd.env(key, value);
        }
    }
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    cmd.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
        .or_else(|e| {
            if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) {
                cmd.creation_flags(flags).spawn()
            } else {
                Err(e)
            }
        })
        .map_err(|e| fail(format!("Windows could not open {}: {e}", exe.display())))
}

#[cfg(windows)]
fn fetch(url: &str, to: &Path, max: u64) -> bool {
    let Ok(curl) = system_exe("curl.exe") else {
        return false;
    };
    download_command(&curl, url, to, max)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(windows)]
fn download_command(curl: &Path, url: &str, to: &Path, max: u64) -> Command {
    let mut command = Command::new(curl);
    command
        .args([
            "-q",
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--max-filesize",
            &max.to_string(),
            "-o",
        ])
        .arg(to)
        .arg(url);
    command
}

#[cfg(windows)]
fn gh_provenance(path: &Path) -> Option<bool> {
    match Command::new("gh")
        .args(["attestation", "verify"])
        .arg(path)
        .args(["--repo", REPO])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => Some(status.success()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(false),
    }
}

/// Download this CLI's release and install it at `dest`.
#[cfg(windows)]
fn install_at(
    p: &Product,
    dest: &Path,
    say: &dyn Fn(&str),
    no_open: bool,
) -> Result<bool, CliError> {
    let name = asset_name(p, VERSION);
    let parent = dest.parent().expect("install destination has a parent");
    let scratch = tempfile::tempdir_in(parent)
        .map_err(|e| fail(format!("could not make a temporary folder: {e}")))?;
    let zip = scratch.path().join(&name);
    let sums = scratch.path().join("SHA256SUMS");
    say(&format!("  downloading {}", release_url(VERSION, &name)));
    if !fetch(&release_url(VERSION, &name), &zip, p.max_bytes) {
        return Err(fail_next(
            format!(
                "could not download {name}: release v{VERSION} has no {}, or GitHub could not be reached",
                p.the_app
            ),
            Exit::Failure,
            format!("https://github.com/{REPO}/releases/tag/v{VERSION}"),
        ));
    }
    if !fetch(&release_url(VERSION, "SHA256SUMS"), &sums, MAX_SUMS) {
        return Err(fail(format!(
            "could not download release v{VERSION}'s SHA256SUMS"
        )));
    }
    let sums_text = String::from_utf8_lossy(&read_capped(&sums, MAX_SUMS)?).into_owned();
    replace_at(
        p,
        &zip,
        &sums_text,
        dest,
        say,
        &gh_provenance,
        (no_open, &[]),
    )
}

/// Check `zip`, swap its payload into `dest`, and open it when this install
/// should. Returns whether it was opened. The local ZIP is the test seam
/// for the download.
#[cfg(windows)]
pub(crate) fn replace_at(
    p: &Product,
    zip: &Path,
    sums_text: &str,
    dest: &Path,
    say: &dyn Fn(&str),
    provenance: &dyn Fn(&Path) -> Option<bool>,
    launch: (bool, &[&str]),
) -> Result<bool, CliError> {
    let (no_open, open_args) = launch;
    refuse_if_browser_is_open(p, dest)?;
    if let Some(parent) = dest.parent() {
        ensure_dir(parent)?;
    }
    if is_reparse(dest) {
        return Err(fail(format!("refusing a link at {}", dest.display())));
    }
    let staging = tempfile::tempdir_in(dest.parent().expect("install destination has a parent"))
        .map_err(|e| fail(format!("could not create a staging directory: {e}")))?;
    let payload = stage_archive(
        p,
        zip,
        sums_text,
        &staging.path().join("payload"),
        say,
        provenance,
    )?;
    // The browser may have opened while the archive was checked.
    refuse_if_browser_is_open(p, dest)?;
    let was_running = p.quit_to_replace && running(p, dest)?;
    if was_running {
        say(&format!("  quitting the running {}", p.what));
        if !stop_running(p, dest) {
            return Err(fail_next(
                format!("the running {} did not quit", p.what),
                Exit::Failure,
                "quit it from its menu, then run this again",
            ));
        }
    }
    swap_in(&payload, dest).map_err(|e| {
        if was_running {
            let _ = spawn_detached(&launch_path(p, dest), open_args);
        }
        fail_next(
            format!("could not put the app at {}: {e}", dest.display()),
            Exit::Failure,
            "check that you can write there",
        )
    })?;
    let opened =
        (!no_open || was_running) && spawn_detached(&launch_path(p, dest), open_args).is_ok();
    Ok(opened)
}

#[cfg(windows)]
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), CliError> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        ensure_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_reparse(dir) {
            return Err(fail(format!("refusing a link at {}", dir.display())));
        }
        if meta.is_dir() {
            return Ok(());
        }
        return Err(fail(format!("{} is not a directory", dir.display())));
    }
    fs::create_dir(dir).map_err(|e| fail(format!("could not make {}: {e}", dir.display())))
}

// Keep concurrent commands from planning against an installation that is
// changing. Windows releases the lock when the handle closes or CLI exits.
#[cfg(windows)]
fn install_lock(dest: &Path) -> Result<File, CliError> {
    let parent = dest.parent().expect("install destination has a parent");
    ensure_dir(parent)?;
    if is_reparse(dest) {
        return Err(fail(format!("refusing a link at {}", dest.display())));
    }
    let lock = dest.with_extension("install-lock");
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock)
        .map_err(|e| fail(format!("could not open the install lock: {e}")))?;
    file.try_lock()
        .map_err(|e| fail(format!("could not lock {}: {e}", dest.display())))?;
    Ok(file)
}

/// `<command> install` and `<command> upgrade`.
#[cfg(windows)]
pub fn install(ctx: &Context, p: &Product, upgrade: bool, no_open: bool) -> Outcome {
    can_run_here(p)?;
    let dest = destination(p)?;
    let _lock = install_lock(&dest)?;
    let existing = is_installed(p, &dest);
    let previous = existing.then(|| installed_version(p, &dest)).flatten();
    let say = |line: &str| {
        if !ctx.json {
            println!("{line}");
        }
    };
    let step = install_plan(p, existing, previous.as_deref(), upgrade)?;
    if let (true, Plan::Keep | Plan::KeepNewer) = (existing, step) {
        let opened = !no_open && spawn_detached(&launch_path(p, &dest), &[]).is_ok();
        let version = previous.clone().unwrap_or_default();
        let human = if step == Plan::KeepNewer {
            format!(
                "{} {version} is installed at {}, newer than this CLI ({VERSION}); left as it is",
                p.what,
                dest.display()
            )
        } else {
            format!("{} {version} is installed at {}", p.what, dest.display())
        };
        ctx.out(
            Some(&human),
            &json!({ "app": dest, "version": version, "changed": false, "opened": opened }),
        );
        return Ok(0);
    }
    // An app that may not be quit for this is asked about before the download.
    refuse_if_browser_is_open(p, &dest)?;
    say(&format!("{} {VERSION}", p.title));
    let opened = install_at(p, &dest, &say, no_open)?;
    let verb = match previous.as_deref() {
        None if !existing => "installed",
        Some(v) if version_matches(v, VERSION) => "replaced",
        _ => "upgraded",
    };
    let human = format!(
        "{} {} {VERSION} at {}{}",
        ctx.paint("32", verb),
        p.what,
        dest.display(),
        if opened { "; it is open" } else { "" }
    );
    ctx.out(
        Some(&human),
        &json!({
            "app": dest,
            "version": VERSION,
            "previous": previous,
            "changed": true,
            "opened": opened,
        }),
    );
    Ok(0)
}

/// `<command> open`.
#[cfg(windows)]
pub fn open(ctx: &Context, p: &Product) -> Outcome {
    can_run_here(p)?;
    let dest = destination(p)?;
    if !is_installed(p, &dest) {
        return Err(fail_next(
            format!("{} is not installed", p.the_app),
            Exit::NotFound,
            format!("agent-vault {} install", p.command),
        ));
    }
    let _lock = install_lock(&dest)?;
    spawn_detached(&launch_path(p, &dest), &[])?;
    let version = installed_version(p, &dest);
    let behind = version
        .as_deref()
        .is_some_and(|v| !version_matches(v, VERSION) && !is_newer(v, VERSION));
    let mut human = format!("opened {}", dest.display());
    if behind {
        human.push_str(&format!(
            "\n{} it is {} {}; this CLI is {VERSION}: agent-vault {} upgrade",
            ctx.paint("2", "note:"),
            p.what,
            version.as_deref().unwrap_or(""),
            p.command
        ));
    }
    ctx.out(
        Some(&human),
        &json!({ "app": dest, "version": version, "opened": true }),
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use std::process::Command;
    #[cfg(windows)]
    use std::time::{Duration, Instant};

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "av-win-apps-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    struct ZipSpec<'a> {
        name: &'a str,
        data: &'a [u8],
        method: u16,
        /// When set, the central directory claims this uncompressed size.
        declared: Option<u32>,
        external: u32,
        /// When set, the local header uses this name instead.
        local_name: Option<&'a str>,
    }

    fn zip_of(entries: &[ZipSpec<'_>]) -> Vec<u8> {
        let mut locals = Vec::new();
        let mut central = Vec::new();
        for entry in entries {
            let compressed = if entry.method == 8 {
                let mut enc =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(entry.data).unwrap();
                enc.finish().unwrap()
            } else {
                entry.data.to_vec()
            };
            let crc = crc32(entry.data);
            let declared = entry.declared.unwrap_or(entry.data.len() as u32);
            let local_name = entry.local_name.unwrap_or(entry.name).as_bytes();
            let offset = locals.len() as u32;
            locals.extend_from_slice(b"PK\x03\x04");
            locals.extend_from_slice(&20u16.to_le_bytes());
            locals.extend_from_slice(&0u16.to_le_bytes());
            locals.extend_from_slice(&entry.method.to_le_bytes());
            locals.extend_from_slice(&0u16.to_le_bytes());
            locals.extend_from_slice(&0u16.to_le_bytes());
            locals.extend_from_slice(&crc.to_le_bytes());
            locals.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            locals.extend_from_slice(&declared.to_le_bytes());
            locals.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
            locals.extend_from_slice(&0u16.to_le_bytes());
            locals.extend_from_slice(local_name);
            locals.extend_from_slice(&compressed);
            let name = entry.name.as_bytes();
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&entry.method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            central.extend_from_slice(&declared.to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&entry.external.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name);
        }
        let cd_offset = locals.len() as u32;
        let cd_size = central.len() as u32;
        let mut out = locals;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn file<'a>(name: &'a str, data: &'a [u8]) -> ZipSpec<'a> {
        ZipSpec {
            name,
            data,
            method: 0,
            declared: None,
            external: 0,
            local_name: None,
        }
    }

    fn limits_of(p: &Product) -> Limits {
        Limits {
            entries: p.max_entries,
            total: p.max_bytes,
        }
    }

    fn sums_for(name: &str, bytes: &[u8]) -> String {
        format!("{}  {name}\n", av_core::canon::sha256(bytes))
    }

    #[test]
    fn the_products_keep_the_command_names() {
        assert_eq!(COMPANION.command, "companion");
        assert_eq!(COMPANION.title, "agent-vault companion");
        assert_eq!(COMPANION.what, "companion");
        assert_eq!(COMPANION.the_app, "the companion app");
        assert!(COMPANION.quit_to_replace);
        assert_eq!(BROWSER.command, "browser");
        assert_eq!(BROWSER.title, "ioLite Browser");
        assert_eq!(BROWSER.what, "ioLite Browser");
        assert_eq!(BROWSER.the_app, "ioLite Browser");
        assert!(!BROWSER.quit_to_replace);
    }

    #[test]
    fn the_release_names_and_urls_are_this_version() {
        assert_eq!(
            asset_name(&COMPANION, "0.8.0"),
            "agent-vault-companion-0.8.0-windows-x64.zip"
        );
        assert_eq!(
            asset_name(&BROWSER, "0.8.0"),
            "iolite-browser-0.8.0-windows-x64.zip"
        );
        assert_eq!(
            release_url("0.8.0", "SHA256SUMS"),
            "https://github.com/CrimsonWorks-Inc/agent-vault/releases/download/v0.8.0/SHA256SUMS"
        );
    }

    #[test]
    fn sha256sums_gives_the_digest_of_exactly_that_file() {
        let name = "agent-vault-companion-0.8.0-windows-x64.zip";
        let other = "1".repeat(64);
        let sums =
            format!("{other}  agent-vault-0.8.0-x86_64-pc-windows-msvc.zip\n{DIGEST}  {name}\n");
        assert_eq!(listed_digest(&sums, name).as_deref(), Some(DIGEST));
        assert_eq!(
            listed_digest(&format!("{DIGEST} *{name}\n"), name).as_deref(),
            Some(DIGEST)
        );
        assert_eq!(listed_digest(&format!("{DIGEST}  x{name}\n"), name), None);
        assert_eq!(
            listed_digest(&format!("{DIGEST}  {name}.sig\n"), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{DIGEST}  {name}\n{DIGEST}  {name}\n"), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{}  {name}\n", &DIGEST[1..]), name),
            None
        );
        assert_eq!(
            listed_digest(&format!("{}  {name}\n", DIGEST.to_uppercase()), name),
            None
        );
    }

    #[test]
    fn a_download_is_installed_only_if_its_checksum_is_listed_for_it() {
        let name = asset_name(&COMPANION, VERSION);
        let bytes = b"the zip";
        let good = av_core::canon::sha256(bytes);
        let sums = format!("{good}  {name}\n");
        assert!(check_download(bytes, &sums, &name).is_ok());
        let tampered = check_download(b"the ziq", &sums, &name).unwrap_err();
        assert!(
            tampered.message.contains("checksum mismatch"),
            "{}",
            tampered.message
        );
        let unlisted = check_download(bytes, &format!("{good}  other.zip\n"), &name).unwrap_err();
        assert!(
            unlisted.message.contains("does not list"),
            "{}",
            unlisted.message
        );
    }

    #[test]
    fn upgrade_never_goes_back_a_version() {
        assert!(is_newer("0.8.1", "0.8.0"));
        assert!(is_newer("1.0.0", "0.9.9"));
        assert!(!is_newer("0.7.0", "0.8.0"));
        assert!(!is_newer("0.8.0", "0.8.0"));
        assert!(!is_newer("0.8.0.0", "0.8.0"));
        assert!(version_matches("0.8.0.0", "0.8.0"));
        assert!(!is_newer("garbage", "0.8.0"));
        assert_eq!(plan(false, None, "0.8.0"), Plan::Install);
        assert_eq!(plan(true, Some("0.8.0"), "0.8.0"), Plan::Keep);
        assert_eq!(plan(true, Some("0.8.0.0"), "0.8.0"), Plan::Keep);
        assert_eq!(plan(true, Some("0.7.0"), "0.8.0"), Plan::Replace);
        assert_eq!(plan(true, Some("0.9.0"), "0.8.0"), Plan::KeepNewer);
        assert_eq!(plan(true, None, "0.8.0"), Plan::Replace);
    }

    #[test]
    fn upgrade_requires_a_readable_installed_version() {
        for p in [&COMPANION, &BROWSER] {
            assert_eq!(
                install_plan(p, false, None, true).unwrap_err().exit,
                Exit::NotFound
            );
            for version in [None, Some("unreadable")] {
                assert!(install_plan(p, true, version, true).is_err());
                assert_eq!(
                    install_plan(p, true, version, false).unwrap(),
                    Plan::Replace
                );
            }
            assert_eq!(
                install_plan(p, true, Some(VERSION), true).unwrap(),
                Plan::Keep
            );
            assert_eq!(
                install_plan(p, true, Some("0.0.1"), true).unwrap(),
                Plan::Replace
            );
            assert_eq!(
                install_plan(p, true, Some("999.0.0"), true).unwrap(),
                Plan::KeepNewer
            );
        }
    }

    #[test]
    fn rejects_unsupported_zip_headers() {
        let zip = zip_of(&[file("agent-vault-companion.exe", b"valid")]);
        let end = find_eocd(&zip).unwrap();
        let central = read_u32(&zip, end + 16).unwrap() as usize;
        for (offset, value, expected) in [
            (end + 4, 1, "split archives"),
            (end + 6, 1, "split archives"),
            (end + 8, 0, "split archives"),
            (end + 10, 0xff, "ZIP64"),
            (end + 16, 0xff, "ZIP64"),
            (central + 8, 1, "encrypted archive"),
            (central + 46, 0xff, "not UTF-8"),
        ] {
            let mut changed = zip.clone();
            changed[offset] = value;
            if expected == "ZIP64" {
                let width = if offset == end + 10 { 2 } else { 4 };
                changed[offset..offset + width].fill(value);
            }
            let error = parse_entries(&changed, COMPANION.max_entries)
                .err()
                .unwrap();
            assert!(error.message.contains(expected), "{}", error.message);
        }

        let mut encrypted_local = zip.clone();
        encrypted_local[6] = 1;
        assert!(local_name(&encrypted_local, 0)
            .unwrap_err()
            .message
            .contains("local header"));
        let mut non_utf8_local = zip;
        non_utf8_local[30] = 0xff;
        assert!(local_name(&non_utf8_local, 0)
            .unwrap_err()
            .message
            .contains("not UTF-8"));
    }

    #[test]
    fn rejects_unknown_compression_before_writing_any_files() {
        let stage = tempfile::tempdir().unwrap();
        let mut unknown = file("ioLite Browser/other", b"unknown");
        unknown.method = 99;
        let zip = zip_of(&[file("ioLite Browser/ioLite Browser.exe", b"valid"), unknown]);
        let error = extract(&zip, stage.path(), Kind::Browser, &limits_of(&BROWSER)).unwrap_err();
        assert!(error.message.contains("compressed an unknown way"));
        assert_eq!(stage.path().read_dir().unwrap().count(), 0);
    }

    #[test]
    fn deflate_output_is_bounded_and_matches_the_declared_size() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&[0; 64]).unwrap();
        let compressed = encoder.finish().unwrap();
        assert_eq!(read_deflate(&compressed, 7).unwrap().len(), 8);
        for declared in [32, 128] {
            assert!(inflate(8, &compressed, declared, 256)
                .unwrap_err()
                .message
                .contains("deflate length"));
        }
        assert_eq!(inflate(8, &compressed, 64, 256).unwrap().len(), 64);
    }

    #[cfg(windows)]
    #[test]
    fn curl_ignores_configuration_and_uses_https_for_downloads_and_redirects() {
        let command = download_command(
            Path::new("curl.exe"),
            "https://example.test/release.zip",
            Path::new("release.zip"),
            42,
        );
        let args: Vec<_> = command.get_args().collect();
        assert_eq!(args[0], "-q");
        for flag in ["--proto", "--proto-redir"] {
            assert!(args
                .windows(2)
                .any(|pair| pair[0] == flag && pair[1] == "=https"));
        }
        assert!(args.iter().any(|arg| *arg == "--tlsv1.2"));
    }

    #[test]
    fn a_zip_slip_entry_is_refused() {
        let err = reject_entry_name("../escaped-agent-vault.txt").unwrap_err();
        assert!(err.message.contains("escapes"), "{}", err.message);
        let err = reject_entry_name("ioLite Browser/../../escaped-agent-vault.txt").unwrap_err();
        assert!(err.message.contains("escapes"), "{}", err.message);
        let root = temp_dir("slip");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let zip = zip_of(&[file("../escaped-agent-vault.txt", b"nope")]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("escapes"), "{}", err.message);
        assert!(!root.join("escaped-agent-vault.txt").exists());
        assert!(!stage.join("escaped-agent-vault.txt").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_absolute_zip_entry_is_refused() {
        for name in [
            r"C:\Windows\agent-vault-escaped.txt",
            "C:agent-vault-escaped.txt",
            r"\\server\share\agent-vault-escaped.txt",
            "//server/share/agent-vault-escaped.txt",
        ] {
            let err = reject_entry_name(name).unwrap_err();
            assert!(
                err.message.contains("drive or UNC"),
                "{name}: {}",
                err.message
            );
        }
        for name in [
            "/tmp/agent-vault-escaped.txt",
            r"\Windows\agent-vault-escaped.txt",
        ] {
            let err = reject_entry_name(name).unwrap_err();
            assert!(err.message.contains("absolute"), "{name}: {}", err.message);
        }
        let root = temp_dir("absolute");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let zip = zip_of(&[file("/tmp/agent-vault-escaped.txt", b"nope")]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("absolute"), "{}", err.message);
        assert!(!stage.join("tmp").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_zip_symlink_is_refused() {
        let root = temp_dir("link");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let mut spec = file("agent-vault-companion.exe", b"not really");
        spec.external = 0o120777 << 16;
        let zip = zip_of(&[spec]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("symlink"), "{}", err.message);
        let mut spec = file("agent-vault-companion.exe", b"not really");
        spec.external = 0x400;
        let zip = zip_of(&[spec]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("reparse"), "{}", err.message);
        assert!(!stage.join("agent-vault-companion.exe").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_companion_archive_contains_only_the_executable() {
        let root = tempfile::tempdir().unwrap();
        let zip = zip_of(&[file("extra.dll", b"unlisted")]);
        let error =
            extract(&zip, root.path(), Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(error.message.contains("outside the companion layout"));
    }

    #[test]
    fn windows_archive_names_cannot_alias_paths_or_devices() {
        for name in [
            "ioLite Browser/.. /x",
            "ioLite Browser/x.",
            "ioLite Browser/x?y",
        ] {
            assert!(reject_entry_name(name)
                .unwrap_err()
                .message
                .contains("invalid Windows"));
        }
        for name in [
            "ioLite Browser/NUL.txt",
            "ioLite Browser/Com1",
            "ioLite Browser/LPT².bin",
        ] {
            assert!(reject_entry_name(name)
                .unwrap_err()
                .message
                .contains("device name"));
        }
    }

    #[test]
    fn a_zip_entry_listed_twice_is_refused() {
        let root = temp_dir("twice");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let zip = zip_of(&[
            file("agent-vault-companion.exe", b"one"),
            file("agent-vault-companion.exe", b"two"),
        ]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("listed twice"), "{}", err.message);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_local_header_name_cannot_disagree() {
        let root = temp_dir("local-name");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let mut spec = file("agent-vault-companion.exe", b"x");
        spec.local_name = Some("../agent-vault-companion.exe");
        let zip = zip_of(&[spec]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(
            err.message.contains("does not match") || err.message.contains("escapes"),
            "{}",
            err.message
        );
        assert!(!root.join("agent-vault-companion.exe").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_archive_over_the_size_cap_is_refused() {
        let root = temp_dir("size");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let mut spec = file("agent-vault-companion.exe", b"tiny");
        spec.declared = Some((COMPANION.max_bytes as u32).saturating_add(1));
        let zip = zip_of(&[spec]);
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("too large"), "{}", err.message);
        assert!(!stage.join("agent-vault-companion.exe").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_archive_over_the_entry_cap_is_refused() {
        let root = temp_dir("count");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let limits = Limits {
            entries: 2,
            total: 1024,
        };
        let entries = [
            file("a.txt", b"a"),
            file("b.txt", b"b"),
            file("c.txt", b"c"),
        ];
        let zip = zip_of(&entries);
        let err = extract(&zip, &stage, Kind::Companion, &limits).unwrap_err();
        assert!(err.message.contains("too many"), "{}", err.message);
        assert_eq!(fs::read_dir(&stage).unwrap().count(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_corrupt_archive_entry_is_refused() {
        let root = temp_dir("crc");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let mut zip = zip_of(&[file("agent-vault-companion.exe", b"intact-bytes")]);
        let payload = b"intact-bytes";
        let at = zip
            .windows(payload.len())
            .position(|w| w == payload)
            .unwrap();
        zip[at] = b'j';
        let err = extract(&zip, &stage, Kind::Companion, &limits_of(&COMPANION)).unwrap_err();
        assert!(err.message.contains("corrupt"), "{}", err.message);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_browser_archive_must_keep_the_iolite_browser_layout() {
        let root = temp_dir("layout");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let zip = zip_of(&[
            file("readme.txt", b"no"),
            file("ioLite Browser/ioLite Browser.exe", b"x"),
        ]);
        let err = extract(&zip, &stage, Kind::Browser, &limits_of(&BROWSER)).unwrap_err();
        assert!(err.message.contains("outside"), "{}", err.message);
        let ok = zip_of(&[
            file("ioLite Browser/ioLite Browser.exe", b"x"),
            file("ioLite Browser/release.json", b"{}"),
        ]);
        extract(&ok, &stage, Kind::Browser, &limits_of(&BROWSER)).unwrap();
        assert!(stage.join("ioLite Browser").join("release.json").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn deflate_entries_extract_to_the_same_bytes() {
        let root = temp_dir("deflate");
        let stage = root.join("stage");
        fs::create_dir(&stage).unwrap();
        let mut spec = file(
            "ioLite Browser/release.json",
            b"{\"agentVaultRelease\":\"0\"}",
        );
        spec.method = 8;
        let zip = zip_of(&[spec]);
        extract(&zip, &stage, Kind::Browser, &limits_of(&BROWSER)).unwrap();
        assert_eq!(
            fs::read(stage.join("ioLite Browser").join("release.json")).unwrap(),
            b"{\"agentVaultRelease\":\"0\"}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn version_block(file_version: &str, product_version: &str) -> Vec<u8> {
        fn block(key: &str, wtype: u16, value_len: u16, value: &[u8], children: &[u8]) -> Vec<u8> {
            let mut raw = Vec::new();
            raw.extend_from_slice(&0u16.to_le_bytes());
            raw.extend_from_slice(&value_len.to_le_bytes());
            raw.extend_from_slice(&wtype.to_le_bytes());
            raw.extend_from_slice(&utf16_z(key));
            while raw.len() % 4 != 0 {
                raw.push(0);
            }
            raw.extend_from_slice(value);
            while raw.len() % 4 != 0 {
                raw.push(0);
            }
            raw.extend_from_slice(children);
            while raw.len() % 4 != 0 {
                raw.push(0);
            }
            let len = raw.len() as u16;
            raw[0..2].copy_from_slice(&len.to_le_bytes());
            raw
        }
        let string = |key: &str, value: &str| {
            let val = utf16_z(value);
            block(key, 1, (val.len() / 2) as u16, &val, &[])
        };
        let mut strings = string("FileVersion", file_version);
        strings.extend(string("ProductVersion", product_version));
        let table = block("040904B0", 1, 0, &[], &strings);
        let info = block("StringFileInfo", 1, 0, &[], &table);
        let translation = {
            let mut v = Vec::new();
            v.extend_from_slice(&0x0409u16.to_le_bytes());
            v.extend_from_slice(&0x04b0u16.to_le_bytes());
            block("Translation", 0, 4, &v, &[])
        };
        let vars = block("VarFileInfo", 1, 0, &[], &translation);
        let mut fixed = vec![0u8; 52];
        fixed[0..4].copy_from_slice(&0xfeef04bdu32.to_le_bytes());
        fixed[4..8].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        let parts = |text: &str| {
            let mut n = [0u16; 4];
            for (i, part) in text.split('.').take(4).enumerate() {
                n[i] = part.parse().unwrap_or(0);
            }
            n
        };
        let file = parts(file_version);
        let product = parts(product_version);
        let pack = |hi: u16, lo: u16| u32::from(hi) << 16 | u32::from(lo);
        fixed[8..12].copy_from_slice(&pack(file[0], file[1]).to_le_bytes());
        fixed[12..16].copy_from_slice(&pack(file[2], file[3]).to_le_bytes());
        fixed[16..20].copy_from_slice(&pack(product[0], product[1]).to_le_bytes());
        fixed[20..24].copy_from_slice(&pack(product[2], product[3]).to_le_bytes());
        fixed[28..32].copy_from_slice(&0x0004_0004u32.to_le_bytes());
        fixed[32..36].copy_from_slice(&1u32.to_le_bytes());
        let mut children = info;
        children.extend(vars);
        block("VS_VERSION_INFO", 0, 52, &fixed, &children)
    }

    fn align_up(n: usize, align: usize) -> usize {
        n.div_ceil(align) * align
    }

    /// A PE that loops at its entry point and carries `file_version`.
    fn loop_exe(file_version: &str) -> Vec<u8> {
        let blob = version_block(file_version, file_version);
        let blob_at = 88usize;
        let blob_rva = (0x2000 + blob_at) as u32;
        let mut resource = vec![0u8; blob_at];
        let put_u16 = |buf: &mut [u8], at: usize, v: u16| {
            buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
        };
        let put_u32 = |buf: &mut [u8], at: usize, v: u32| {
            buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
        };
        put_u16(&mut resource, 14, 1);
        put_u32(&mut resource, 16, 16);
        put_u32(&mut resource, 20, 24 | 0x8000_0000);
        put_u16(&mut resource, 24 + 14, 1);
        put_u32(&mut resource, 24 + 16, 1);
        put_u32(&mut resource, 24 + 20, 48 | 0x8000_0000);
        put_u16(&mut resource, 48 + 14, 1);
        put_u32(&mut resource, 48 + 16, 0x0409);
        put_u32(&mut resource, 48 + 20, 72);
        put_u32(&mut resource, 72, blob_rva);
        put_u32(&mut resource, 76, blob.len() as u32);
        resource.extend_from_slice(&blob);
        let virtual_size = resource.len();
        let raw_size = align_up(resource.len(), 0x200);
        resource.resize(raw_size, 0);

        let mut image = vec![0u8; 0x80];
        image[0] = b'M';
        image[1] = b'Z';
        image[0x18..0x1a].copy_from_slice(&0x40u16.to_le_bytes());
        image[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image.extend_from_slice(b"PE\0\0");
        image.extend_from_slice(&0x8664u16.to_le_bytes());
        image.extend_from_slice(&2u16.to_le_bytes());
        image.extend_from_slice(&0u32.to_le_bytes());
        image.extend_from_slice(&0u32.to_le_bytes());
        image.extend_from_slice(&0u32.to_le_bytes());
        image.extend_from_slice(&0xf0u16.to_le_bytes());
        image.extend_from_slice(&0x22u16.to_le_bytes());
        let opt_at = image.len();
        image.resize(opt_at + 0xf0, 0);
        let o = &mut image[opt_at..];
        o[0..2].copy_from_slice(&0x20bu16.to_le_bytes());
        o[4..8].copy_from_slice(&0x200u32.to_le_bytes());
        o[8..12].copy_from_slice(&(raw_size as u32).to_le_bytes());
        o[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        o[20..24].copy_from_slice(&0x1000u32.to_le_bytes());
        o[24..32].copy_from_slice(&0x1400_00000u64.to_le_bytes());
        o[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
        o[36..40].copy_from_slice(&0x200u32.to_le_bytes());
        o[40..42].copy_from_slice(&6u16.to_le_bytes());
        o[48..50].copy_from_slice(&6u16.to_le_bytes());
        let size_of_image = align_up(0x2000 + virtual_size, 0x1000) as u32;
        o[56..60].copy_from_slice(&size_of_image.to_le_bytes());
        o[60..64].copy_from_slice(&0x200u32.to_le_bytes());
        o[68..70].copy_from_slice(&3u16.to_le_bytes());
        o[70..72].copy_from_slice(&0x160u16.to_le_bytes());
        o[72..80].copy_from_slice(&0x10_0000u64.to_le_bytes());
        o[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        o[88..96].copy_from_slice(&0x10_0000u64.to_le_bytes());
        o[96..104].copy_from_slice(&0x1000u64.to_le_bytes());
        o[108..112].copy_from_slice(&16u32.to_le_bytes());
        o[128..132].copy_from_slice(&0x2000u32.to_le_bytes());
        o[132..136].copy_from_slice(&(raw_size as u32).to_le_bytes());
        let mut text = [0u8; 40];
        text[..5].copy_from_slice(b".text");
        text[8..12].copy_from_slice(&0x10u32.to_le_bytes());
        text[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
        text[16..20].copy_from_slice(&0x200u32.to_le_bytes());
        text[20..24].copy_from_slice(&0x200u32.to_le_bytes());
        text[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        image.extend_from_slice(&text);
        let mut rsrc = [0u8; 40];
        rsrc[..5].copy_from_slice(b".rsrc");
        rsrc[8..12].copy_from_slice(&(virtual_size as u32).to_le_bytes());
        rsrc[12..16].copy_from_slice(&0x2000u32.to_le_bytes());
        rsrc[16..20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        rsrc[20..24].copy_from_slice(&0x400u32.to_le_bytes());
        rsrc[36..40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        image.extend_from_slice(&rsrc);
        image.resize(0x200, 0);
        image.extend_from_slice(&[0xeb, 0xfe]);
        image.resize(0x400, 0);
        image.extend_from_slice(&resource);
        image
    }

    #[test]
    fn the_fixture_exe_reports_its_file_version() {
        let image = loop_exe("9.9.9");
        assert_eq!(file_version(&image).as_deref(), Some("9.9.9"));
        assert!(version_matches(
            file_version(&loop_exe(VERSION)).as_deref().unwrap(),
            VERSION
        ));
        assert!(!version_matches("9.9.9", VERSION));
    }

    fn write_zip(dir: &Path, bytes: &[u8]) -> (PathBuf, String) {
        let name = asset_name(&COMPANION, VERSION);
        let path = dir.join(&name);
        fs::write(&path, bytes).unwrap();
        (path, sums_for(&name, bytes))
    }

    #[test]
    fn a_version_mismatch_is_refused() {
        let root = temp_dir("version");
        let exe = loop_exe("9.9.9");
        let zip_bytes = zip_of(&[file("agent-vault-companion.exe", &exe)]);
        let (zip, sums) = write_zip(&root, &zip_bytes);
        let stage = root.join("stage");
        let err = stage_archive(&COMPANION, &zip, &sums, &stage, &|_| {}, &|_| None).unwrap_err();
        assert!(err.message.contains("9.9.9"), "{}", err.message);
        assert!(err.message.contains(VERSION), "{}", err.message);
        assert!(!stage.join("agent-vault-companion.exe").exists() || stage.exists());
        // A matching file version is accepted through staging. The swap is separate.
        let exe = loop_exe(VERSION);
        let zip_bytes = zip_of(&[file("agent-vault-companion.exe", &exe)]);
        let (zip, sums) = write_zip(&root, &zip_bytes);
        let _ = fs::remove_dir_all(&stage);
        let payload =
            stage_archive(&COMPANION, &zip, &sums, &stage, &|_| {}, &|_| Some(true)).unwrap();
        assert!(payload.ends_with("agent-vault-companion.exe"));
        let wrong = sums_for(&asset_name(&COMPANION, VERSION), b"nope");
        let err = stage_archive(
            &COMPANION,
            &zip,
            &wrong,
            &root.join("other"),
            &|_| {},
            &|_| None,
        )
        .unwrap_err();
        assert!(err.message.contains("checksum mismatch"), "{}", err.message);
        let err = stage_archive(
            &COMPANION,
            &zip,
            &sums,
            &root.join("prov"),
            &|_| {},
            &|_| Some(false),
        )
        .unwrap_err();
        assert!(err.message.contains("attestation"), "{}", err.message);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_browser_release_json_must_name_this_version() {
        let root = temp_dir("browser-ver");
        let release = br#"{"agentVaultRelease":"0.0.1","chromium":"160.0.8190.0"}"#;
        let zip_bytes = zip_of(&[
            file("ioLite Browser/ioLite Browser.exe", &loop_exe(VERSION)),
            file("ioLite Browser/release.json", release),
        ]);
        let name = asset_name(&BROWSER, VERSION);
        let zip = root.join(&name);
        fs::write(&zip, &zip_bytes).unwrap();
        let sums = sums_for(&name, &zip_bytes);
        let err = stage_archive(&BROWSER, &zip, &sums, &root.join("stage"), &|_| {}, &|_| {
            None
        })
        .unwrap_err();
        assert!(err.message.contains("0.0.1"), "{}", err.message);
        let release =
            format!("{{\"agentVaultRelease\":\"{VERSION}\",\"chromium\":\"160.0.8190.0\"}}");
        let zip_bytes = zip_of(&[
            file("ioLite Browser/ioLite Browser.exe", b"MZ"),
            file("ioLite Browser/release.json", release.as_bytes()),
        ]);
        fs::write(&zip, &zip_bytes).unwrap();
        let sums = sums_for(&name, &zip_bytes);
        let payload = stage_archive(&BROWSER, &zip, &sums, &root.join("good"), &|_| {}, &|_| {
            None
        })
        .unwrap();
        assert!(payload.join("ioLite Browser.exe").is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_swap_puts_the_installed_copy_back() {
        let root = temp_dir("swap");
        let dest = root.join("agent-vault-companion.exe");
        fs::write(&dest, b"old").unwrap();
        let err = swap_in(&root.join("missing"), &dest).unwrap_err();
        assert!(err.kind() == std::io::ErrorKind::NotFound);
        assert_eq!(fs::read(&dest).unwrap(), b"old");
        let staged = root.join("staged.exe");
        fs::write(&staged, b"new").unwrap();
        swap_in(&staged, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert!(!root
            .join(format!(
                ".agent-vault-companion.exe.old-{}",
                std::process::id()
            ))
            .exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    fn framework_csc() -> PathBuf {
        let system =
            av_store::mlock::winacl::system_folder(av_store::mlock::winacl::SystemFolder::System)
                .expect("system directory");
        let csc = system
            .parent()
            .expect("Windows directory")
            .join("Microsoft.NET")
            .join("Framework64")
            .join("v4.0.30319")
            .join("csc.exe");
        assert!(csc.is_file(), "missing {}", csc.display());
        csc
    }

    #[cfg(windows)]
    fn four_part(version: &str) -> String {
        let mut parts: Vec<&str> = version.split('.').collect();
        while parts.len() < 4 {
            parts.push("0");
        }
        parts.truncate(4);
        parts.join(".")
    }

    /// A real executable: `--smoke-tray` writes `smoke-ok` and exits; otherwise
    /// it stays running so an upgrade has something to close.
    #[cfg(windows)]
    fn compile_fixture(dir: &Path, version: &str) -> PathBuf {
        let src = dir.join("Fixture.cs");
        let file_version = four_part(version);
        fs::write(
            &src,
            format!(
                r#"
using System;
using System.IO;
using System.Reflection;
[assembly: AssemblyFileVersion("{file_version}")]
[assembly: AssemblyVersion("{file_version}")]
[assembly: AssemblyInformationalVersion("{version}")]
class Fixture {{
  static int Main(string[] args) {{
    if (args.Length == 1 && args[0] == "--smoke-tray") {{
      var where = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
      File.WriteAllText(Path.Combine(where, "smoke-ok"), "ok");
      return 0;
    }}
    if (args.Length == 1 && args[0] == "--check-env") {{
      return Environment.GetEnvironmentVariable("AV_TEST_PRIVATE_ENV") == null ? 0 : 1;
    }}
    System.Threading.Thread.Sleep(System.Threading.Timeout.Infinite);
    return 1;
  }}
}}
"#
            ),
        )
        .unwrap();
        let exe = dir.join("fixture.exe");
        let out = Command::new(framework_csc())
            .arg("/nologo")
            .arg("/target:winexe")
            .arg(format!("/out:{}", exe.display()))
            .arg(&src)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }

    #[cfg(windows)]
    fn powershell_file_version(path: &Path) -> String {
        let script = "(Get-Item -LiteralPath $env:AV_APP_QUERY).VersionInfo.FileVersion";
        let out = Command::new(powershell().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("AV_APP_QUERY", path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[cfg(windows)]
    #[test]
    fn the_install_directory_comes_from_the_known_folder_not_the_environment() {
        if std::env::var_os("AV_TEST_KNOWN_FOLDER").is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "mac_apps::tests::the_install_directory_comes_from_the_known_folder_not_the_environment", "--nocapture"])
                .env("AV_TEST_KNOWN_FOLDER", "1")
                .env("LOCALAPPDATA", r"C:\not-the-known-folder")
                .output()
                .unwrap();
            let output = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && output.contains("1 passed"),
                "{output}"
            );
            return;
        }
        let dir = local_app_data().unwrap();
        assert!(dir.is_absolute(), "{}", dir.display());
        assert!(dir.is_dir(), "{}", dir.display());
        let companion = destination(&COMPANION).unwrap();
        let browser = destination(&BROWSER).unwrap();
        assert_eq!(
            companion.parent().and_then(|p| p.parent()),
            Some(dir.join("Programs").as_path())
        );
        assert!(companion
            .ends_with(Path::new("agent-vault companion").join("agent-vault-companion.exe")));
        assert!(browser.ends_with("ioLite Browser"));
        assert_ne!(dir, PathBuf::from(r"C:\not-the-known-folder"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_reads_the_same_file_version_as_the_parser() {
        let root = temp_dir("ver-ps");
        let exe = compile_fixture(&root, VERSION);
        let ours = read_file_version(&exe).unwrap().unwrap();
        let windows = powershell_file_version(&exe);
        assert_eq!(ours, windows, "parser {ours} windows {windows}");
        assert!(version_matches(&ours, VERSION), "{ours} vs {VERSION}");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    fn process_exists(pid: u32) -> bool {
        let script = "if (Get-Process -Id $env:AV_PID -ErrorAction SilentlyContinue) { 'yes' } else { 'no' }";
        let Ok(out) = Command::new(powershell().unwrap())
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("AV_PID", pid.to_string())
            .output()
        else {
            return false;
        };
        String::from_utf8_lossy(&out.stdout).contains("yes")
    }

    /// Kills whatever is running from `path` when the test ends, including
    /// after a panic, so a fixture left sleeping does not outlive the test.
    #[cfg(windows)]
    struct Stop<'a> {
        path: &'a Path,
        tree: bool,
    }

    #[cfg(windows)]
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            let Ok(pids) = pids_under(self.path, self.tree) else {
                return;
            };
            for pid in pids {
                let _ = taskkill(self.path, self.tree, pid, true);
            }
        }
    }

    #[cfg(windows)]
    fn wait_until(mut pred: impl FnMut() -> bool) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        false
    }

    #[cfg(windows)]
    #[test]
    fn launched_apps_do_not_inherit_private_environment_variables() {
        const TEST: &str =
            "mac_apps::tests::launched_apps_do_not_inherit_private_environment_variables";
        const PRIVATE: &str = "AV_TEST_PRIVATE_ENV";
        if std::env::var_os(PRIVATE).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", TEST, "--nocapture"])
                .env(PRIVATE, "fixture-value")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}{stderr}"
            );
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let fixture = compile_fixture(root.path(), VERSION);
        assert!(launch_detached(&fixture, &["--check-env"])
            .unwrap()
            .wait()
            .unwrap()
            .success());
    }

    #[cfg(windows)]
    #[test]
    fn canonical_process_trees_stay_under_programs() {
        let programs = Path::new(r"C:\User\Programs");
        assert!(strictly_below(&programs.join("ioLite Browser"), programs));
        assert!(!strictly_below(programs, programs));
        assert!(!strictly_below(
            Path::new(r"C:\User\Programs Elsewhere"),
            programs
        ));
        assert!(!strictly_below(Path::new(r"C:\"), programs));
    }

    #[cfg(windows)]
    #[test]
    fn processes_match_the_full_image_path() {
        let root = tempfile::tempdir().unwrap();
        let built = compile_fixture(root.path(), VERSION);
        let installed = root.path().join("installed");
        let elsewhere = root.path().join("elsewhere");
        fs::create_dir(&installed).unwrap();
        fs::create_dir(&elsewhere).unwrap();
        let dest = installed.join("agent-vault-companion.exe");
        let other = elsewhere.join("agent-vault-companion.exe");
        fs::copy(&built, &dest).unwrap();
        fs::copy(&built, &other).unwrap();
        let mut first = launch_detached(&dest, &[]).unwrap();
        let mut second = launch_detached(&other, &[]).unwrap();
        let first_pid = first.id();
        let second_pid = second.id();
        let seen =
            wait_until(|| pids_under(&other, false).is_ok_and(|pids| pids.contains(&second_pid)));
        let matches = pids_under(&dest, false);
        let killed = taskkill(&dest, false, second_pid, true);
        let _ = first.kill();
        let _ = second.kill();
        first.wait().unwrap();
        second.wait().unwrap();
        assert!(seen, "the second fixture was running");
        assert_eq!(matches.unwrap(), vec![first_pid]);
        assert!(!killed, "the PID was rechecked against the install path");
    }

    #[cfg(windows)]
    #[test]
    fn a_running_companion_is_closed_and_reopened() {
        let root = temp_dir("reopen");
        let built = compile_fixture(&root, VERSION);
        let programs = root.join("Programs");
        let dest_dir = programs.join("agent-vault companion");
        fs::create_dir_all(&dest_dir).unwrap();
        let dest = dest_dir.join("agent-vault-companion.exe");
        let older = root.join("older");
        fs::create_dir(&older).unwrap();
        fs::copy(compile_fixture(&older, "0.0.1"), &dest).unwrap();
        assert_eq!(
            plan(
                true,
                installed_version(&COMPANION, &dest).as_deref(),
                VERSION
            ),
            Plan::Replace
        );
        let _stop = Stop {
            path: &dest,
            tree: false,
        };
        spawn_detached(&dest, &[]).unwrap();
        assert!(
            wait_until(|| pids_under(&dest, false)
                .map(|pids| !pids.is_empty())
                .unwrap_or(false)),
            "the installed companion did not start"
        );
        let old = pids_under(&dest, false).unwrap();
        let zip_bytes = zip_of(&[file(
            "agent-vault-companion.exe",
            &fs::read(&built).unwrap(),
        )]);
        let name = asset_name(&COMPANION, VERSION);
        let zip = root.join(&name);
        fs::write(&zip, &zip_bytes).unwrap();
        let sums = sums_for(&name, &zip_bytes);
        let opened = replace_at(
            &COMPANION,
            &zip,
            &sums,
            &dest,
            &|_| {},
            &|_| None,
            (true, &[]),
        )
        .unwrap();
        assert!(opened, "a running companion is opened again");
        assert!(wait_until(|| {
            let pids = pids_under(&dest, false).unwrap();
            !pids.is_empty()
                && pids.iter().all(|pid| !old.contains(pid))
                && old.iter().all(|pid| !process_exists(*pid))
        }));
        let new = pids_under(&dest, false).unwrap();
        assert!(!new.is_empty(), "the upgraded companion was not opened");
        assert!(new.iter().all(|pid| !old.contains(pid)));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn an_open_browser_is_not_replaced() {
        let root = temp_dir("browser-open");
        let built = compile_fixture(&root, VERSION);
        let dest = root.join("ioLite Browser");
        fs::create_dir_all(&dest).unwrap();
        fs::write(dest.join("marker.txt"), b"old").unwrap();
        let exe = dest.join("ioLite Browser.exe");
        fs::copy(&built, &exe).unwrap();
        let dest = fs::canonicalize(&dest).unwrap();
        let _stop = Stop {
            path: &dest,
            tree: true,
        };
        let mut child = launch_detached(&exe, &[]).unwrap();
        let pid = child.id();
        let found = wait_until(|| running(&BROWSER, &dest).unwrap());
        if !found {
            let out = Command::new(powershell().unwrap())
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "(Get-CimInstance Win32_Process -Filter $env:AV_TEST_PID).ExecutablePath",
                ])
                .env("AV_TEST_PID", format!("ProcessId = {pid}"))
                .output()
                .unwrap();
            let observed = String::from_utf8_lossy(&out.stdout);
            let exit = child.try_wait().unwrap();
            let _ = child.kill();
            let _ = child.wait();
            panic!("browser process {pid}: exit={exit:?}, path={observed:?}, expected={exe:?}");
        }
        let release =
            format!("{{\"agentVaultRelease\":\"{VERSION}\",\"chromium\":\"160.0.8190.0\"}}");
        let zip_bytes = zip_of(&[
            file(
                "ioLite Browser/ioLite Browser.exe",
                &fs::read(&built).unwrap(),
            ),
            file("ioLite Browser/release.json", release.as_bytes()),
        ]);
        let name = asset_name(&BROWSER, VERSION);
        let zip = root.join(&name);
        fs::write(&zip, &zip_bytes).unwrap();
        let sums = sums_for(&name, &zip_bytes);
        let err = replace_at(
            &BROWSER,
            &zip,
            &sums,
            &dest,
            &|_| {},
            &|_| None,
            (false, &[]),
        )
        .unwrap_err();
        assert!(
            err.message.contains("not replaced while it runs"),
            "{}",
            err.message
        );
        assert!(err.next.unwrap().contains("quit ioLite Browser"));
        assert_eq!(fs::read(dest.join("marker.txt")).unwrap(), b"old");
        assert!(running(&BROWSER, &dest).unwrap(), "the browser was quit");
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn installs_both_apps_from_local_fixture_zips_and_opens_the_companion() {
        let root = temp_dir("e2e");
        let built = compile_fixture(&root, VERSION);
        let bytes = fs::read(&built).unwrap();
        let programs = root.join("Programs");
        fs::create_dir_all(&programs).unwrap();
        let companion = programs
            .join("agent-vault companion")
            .join("agent-vault-companion.exe");
        let browser = programs.join("ioLite Browser");
        let release =
            format!("{{\"agentVaultRelease\":\"{VERSION}\",\"chromium\":\"160.0.8190.0\"}}");
        let companion_zip_bytes = zip_of(&[file("agent-vault-companion.exe", &bytes)]);
        let browser_zip_bytes = zip_of(&[
            file("ioLite Browser/ioLite Browser.exe", &bytes),
            file("ioLite Browser/release.json", release.as_bytes()),
            file("ioLite Browser/locales/en.txt", b"en"),
        ]);
        let companion_name = asset_name(&COMPANION, VERSION);
        let browser_name = asset_name(&BROWSER, VERSION);
        let companion_zip = root.join(&companion_name);
        let browser_zip = root.join(&browser_name);
        fs::write(&companion_zip, &companion_zip_bytes).unwrap();
        fs::write(&browser_zip, &browser_zip_bytes).unwrap();
        let opened = replace_at(
            &COMPANION,
            &companion_zip,
            &sums_for(&companion_name, &companion_zip_bytes),
            &companion,
            &|_| {},
            &|_| None,
            (false, &["--smoke-tray"]),
        )
        .unwrap();
        assert!(opened);
        let browser_opened = replace_at(
            &BROWSER,
            &browser_zip,
            &sums_for(&browser_name, &browser_zip_bytes),
            &browser,
            &|_| {},
            &|_| Some(true),
            (true, &[]),
        )
        .unwrap();
        assert!(!browser_opened, "no-open leaves the browser closed");
        assert!(browser.join("ioLite Browser.exe").is_file());
        assert!(browser.join("locales").join("en.txt").is_file());
        let smoke = companion.parent().unwrap().join("smoke-ok");
        assert!(
            wait_until(|| smoke.is_file()),
            "companion --smoke-tray did not write {}",
            smoke.display()
        );
        assert_eq!(fs::read(&smoke).unwrap(), b"ok");
        assert!(version_matches(
            &read_file_version(&companion).unwrap().unwrap(),
            VERSION
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(windows)]
    #[test]
    fn this_build_is_accepted_on_64_bit_windows() {
        assert!(can_run_here(&COMPANION).is_ok());
        assert!(can_run_here(&BROWSER).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn a_junction_is_refused_as_an_install_directory() {
        let root = temp_dir("junction");
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("secret.txt"), b"keep").unwrap();
        let link = root.join("link");
        let cmd = system_exe("cmd.exe").unwrap();
        let made = Command::new(cmd)
            .args(["/d", "/c", "mklink", "/j"])
            .arg(&link)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let process_error = pids_under(&link, true).unwrap_err();
        assert!(process_error.message.contains("refusing a link"));
        let err = ensure_dir(&link).unwrap_err();
        assert!(err.message.contains("refusing a link"), "{}", err.message);
        assert_eq!(fs::read(target.join("secret.txt")).unwrap(), b"keep");
        remove_any(&link);
        assert_eq!(fs::read(target.join("secret.txt")).unwrap(), b"keep");
        assert!(!link.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
