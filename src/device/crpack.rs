use std::{
    collections::HashSet,
    fs::File,
    io::{Cursor, Read, Seek},
    path::Path,
};

use anyhow::{Context, ensure};
use serde_json::{Map, Value};
use zip::{CompressionMethod, ZipArchive};

pub(crate) const MAX_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub(crate) const MAX_CHUNKS_PER_FILE: usize = 2_048;
const MAX_ARCHIVE_ENTRIES: usize = 16_384;
// Native Corona installs themes under `/data/canopus/m.corona/themes/<themeId>/<gen>/`.
// Reserve worst-case u32 generation directory length (`4294967295/`) so expanded native
// paths stay within the 255 UTF-8 byte limit (excluding NUL).
const NATIVE_THEME_ROOT_PREFIX: &str = "/data/canopus/m.corona/themes/";
const MAX_GENERATION_SEGMENT_LEN: usize = 10 + 1;
const MAX_NATIVE_PATH_BYTES: usize = 255;
const ZIP_MAGIC: &[u8; 4] = b"PK\x03\x04";
const RESOURCE_PACK_FORMAT: &str = "canopus-resource-pack";
const RESOURCE_PACK_VERSION: u64 = 1;

fn is_manifest_path(path: &str) -> bool {
    matches!(path, "corona.json" | "canora.json")
}

pub(crate) struct CrPackFile {
    pub(crate) path: String,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct CrPack {
    pub(crate) theme_id: String,
    pub(crate) files: Vec<CrPackFile>,
    pub(crate) total_bytes: usize,
}

/// Recognize the format from the ZIP contents, never from the filename extension.
pub(crate) fn is_crpack_archive(data: &[u8]) -> bool {
    if data.len() < ZIP_MAGIC.len() || &data[..ZIP_MAGIC.len()] != ZIP_MAGIC {
        return false;
    }

    let Ok(mut archive) = ZipArchive::new(Cursor::new(data)) else {
        return false;
    };
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return false;
    }

    let mut manifest_found = false;
    for index in 0..archive.len() {
        let Ok(entry) = archive.by_index(index) else {
            continue;
        };
        let Ok(entry_name) = entry.name() else {
            continue;
        };
        if !is_manifest_path(entry_name.as_ref()) || entry.is_dir() {
            continue;
        }
        if manifest_found
            || !is_regular_file(entry.unix_mode())
            || !supported_compression(entry.compression())
        {
            return false;
        }
        let declared_size = entry.size();
        if declared_size as usize > MAX_MANIFEST_BYTES {
            return false;
        }
        let Ok(manifest_bytes) = read_entry_bounded(entry, declared_size, MAX_MANIFEST_BYTES)
        else {
            return false;
        };
        if !has_supported_marker(&manifest_bytes) {
            return false;
        }
        manifest_found = true;
    }
    manifest_found
}

pub(crate) struct CrPackSummary {
    pub(crate) theme_id: String,
    #[cfg(test)]
    pub(crate) file_count: usize,
    pub(crate) total_unpacked_bytes: usize,
}

pub(crate) fn load_crpack(path: &Path) -> anyhow::Result<CrPack> {
    let file = File::open(path).context("failed to open CRPack")?;
    parse_crpack_archive(file)
}

pub(crate) fn inspect_crpack(path: &Path) -> anyhow::Result<CrPackSummary> {
    let file = File::open(path).context("failed to open CRPack")?;
    inspect_crpack_archive(file)
}

fn register_entry_path(
    files: &mut HashSet<String>,
    dirs: &mut HashSet<String>,
    relative_path: &str,
    is_directory: bool,
) -> anyhow::Result<()> {
    for ancestor in path_ancestors(relative_path) {
        ensure!(
            !files.contains(ancestor),
            "file-directory conflict in ZIP path: {relative_path}"
        );
        dirs.insert(ancestor.to_owned());
    }
    if is_directory {
        ensure!(
            !files.contains(relative_path),
            "file-directory conflict in ZIP path: {relative_path}"
        );
        dirs.insert(relative_path.to_owned());
    } else {
        ensure!(
            !files.contains(relative_path),
            "duplicate ZIP path: {relative_path}"
        );
        ensure!(
            !dirs.contains(relative_path),
            "file-directory conflict in ZIP path: {relative_path}"
        );
        files.insert(relative_path.to_owned());
    }
    Ok(())
}

fn reject_duplicate_regular_files<R: Read + Seek>(mut reader: R) -> anyhow::Result<R> {
    let mut iter = zip::unstable::read::ZipIterable::try_new(&mut reader, Default::default())
        .context("CRPack must be a readable ZIP archive")?;
    let mut seen_files = HashSet::new();
    for entry in iter.files().context("failed to read ZIP central directory")? {
        let entry = entry.context("invalid ZIP central directory entry")?;
        if entry.is_dir() {
            continue;
        }
        let raw_path = entry
            .name()
            .context("invalid ZIP entry path")?
            .into_owned();
        ensure!(
            seen_files.insert(raw_path.clone()),
            "duplicate ZIP path: {raw_path}"
        );
    }
    drop(iter);
    reader.rewind()?;
    Ok(reader)
}

pub(crate) fn inspect_crpack_archive<R: Read + Seek>(reader: R) -> anyhow::Result<CrPackSummary> {
    let mut archive = ZipArchive::new(reader).context("CRPack must be a readable ZIP archive")?;
    if archive.has_duplicate_names() {
        let reader = reject_duplicate_regular_files(archive.into_inner())?;
        archive = ZipArchive::new(reader).context("CRPack must be a readable ZIP archive")?;
    }
    ensure!(
        archive.len() <= MAX_ARCHIVE_ENTRIES,
        "CRPack has too many ZIP entries"
    );

    let mut files = HashSet::new();
    let mut dirs = HashSet::new();
    let mut total_bytes = 0usize;
    let mut manifest_bytes = None;
    let mut max_relative_path = 0usize;

    for index in 0..archive.len() {
        let mut entry = archive
            .by_index(index)
            .context("invalid or encrypted ZIP entry")?;
        let raw_path = entry
            .name()
            .context("invalid ZIP entry path")?
            .into_owned();
        ensure!(
            !raw_path.contains('\\'),
            "invalid-path: ZIP paths must not contain backslashes"
        );
        let is_directory = entry.is_dir();
        let relative_path = if is_directory {
            raw_path
                .strip_suffix('/')
                .context("invalid directory entry path")?
                .to_owned()
        } else {
            raw_path.clone()
        };
        ensure!(
            valid_relative_path(&relative_path),
            "invalid-path: {raw_path}"
        );
        ensure!(
            is_allowed_entry_type(entry.unix_mode(), is_directory),
            "ZIP symlinks and special entries are not allowed: {raw_path}"
        );
        register_entry_path(&mut files, &mut dirs, &relative_path, is_directory)?;
        if is_directory {
            continue;
        }

        ensure!(
            supported_compression(entry.compression()),
            "unsupported ZIP compression method: {raw_path}"
        );
        ensure!(
            relative_path != "mappings.tsv",
            "CRPack v1 must not contain mappings.tsv"
        );

        let declared_size = entry.size();
        let remaining_bytes = MAX_BYTES - total_bytes;
        if is_manifest_path(&relative_path) {
            ensure!(
                manifest_bytes.is_none(),
                "CRPack must contain exactly one root corona.json (legacy canora.json is also accepted)"
            );
            let entry_limit = remaining_bytes.min(MAX_MANIFEST_BYTES);
            let data = read_entry_bounded(&mut entry, declared_size, entry_limit)
                .with_context(|| format!("invalid or oversized ZIP entry: {relative_path}"))?;
            total_bytes += data.len();
            manifest_bytes = Some(data);
        } else {
            let len = verify_entry_stream(&mut entry, declared_size, remaining_bytes)
                .with_context(|| format!("invalid or oversized ZIP entry: {relative_path}"))?;
            total_bytes += len;
        }

        max_relative_path = max_relative_path.max(relative_path.len());
    }

    let manifest_bytes = manifest_bytes.context("CRPack must contain a root corona.json")?;
    let theme_id = parse_manifest_theme_id(&manifest_bytes)?;
    ensure!(!files.is_empty(), "empty CRPack");
    ensure!(
        NATIVE_THEME_ROOT_PREFIX.len()
            + theme_id.len()
            + 1
            + MAX_GENERATION_SEGMENT_LEN
            + max_relative_path
            <= MAX_NATIVE_PATH_BYTES,
        "resource path exceeds the Manager limit"
    );

    Ok(CrPackSummary {
        theme_id,
        #[cfg(test)]
        file_count: files.len(),
        total_unpacked_bytes: total_bytes,
    })
}

fn parse_crpack_archive<R: Read + Seek>(reader: R) -> anyhow::Result<CrPack> {
    let mut archive = ZipArchive::new(reader).context("CRPack must be a readable ZIP archive")?;
    if archive.has_duplicate_names() {
        let reader = reject_duplicate_regular_files(archive.into_inner())?;
        archive = ZipArchive::new(reader).context("CRPack must be a readable ZIP archive")?;
    }
    ensure!(
        archive.len() <= MAX_ARCHIVE_ENTRIES,
        "CRPack has too many ZIP entries"
    );

    let mut files = Vec::new();
    let mut seen_files = HashSet::new();
    let mut seen_dirs = HashSet::new();
    let mut total_bytes = 0usize;
    let mut manifest_bytes = None;

    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .context("invalid or encrypted ZIP entry")?;
        let raw_path = entry
            .name()
            .context("invalid ZIP entry path")?
            .into_owned();
        ensure!(
            !raw_path.contains('\\'),
            "invalid-path: ZIP paths must not contain backslashes"
        );
        let is_directory = entry.is_dir();
        let relative_path = if is_directory {
            raw_path
                .strip_suffix('/')
                .context("invalid directory entry path")?
                .to_owned()
        } else {
            raw_path.clone()
        };
        ensure!(
            valid_relative_path(&relative_path),
            "invalid-path: {raw_path}"
        );
        ensure!(
            is_allowed_entry_type(entry.unix_mode(), is_directory),
            "ZIP symlinks and special entries are not allowed: {raw_path}"
        );
        register_entry_path(&mut seen_files, &mut seen_dirs, &relative_path, is_directory)?;
        if is_directory {
            continue;
        }

        ensure!(
            supported_compression(entry.compression()),
            "unsupported ZIP compression method: {raw_path}"
        );
        ensure!(
            relative_path != "mappings.tsv",
            "CRPack v1 must not contain mappings.tsv"
        );

        let declared_size = entry.size();
        let remaining_bytes = MAX_BYTES - total_bytes;
        let mut entry_limit = remaining_bytes;
        if is_manifest_path(&relative_path) {
            entry_limit = entry_limit.min(MAX_MANIFEST_BYTES);
        }
        let data = read_entry_bounded(entry, declared_size, entry_limit)
            .with_context(|| format!("invalid or oversized ZIP entry: {relative_path}"))?;
        total_bytes += data.len();

        if is_manifest_path(&relative_path) {
            ensure!(
                manifest_bytes.is_none(),
                "CRPack must contain exactly one root corona.json (legacy canora.json is also accepted)"
            );
            manifest_bytes = Some(data.clone());
        }
        files.push(CrPackFile {
            path: relative_path,
            data,
        });
    }

    let manifest_bytes = manifest_bytes.context("CRPack must contain a root corona.json")?;
    let theme_id = parse_manifest_theme_id(&manifest_bytes)?;
    ensure!(!files.is_empty(), "empty CRPack");
    for file in &files {
        let full_len = NATIVE_THEME_ROOT_PREFIX.len()
            + theme_id.len()
            + 1
            + MAX_GENERATION_SEGMENT_LEN
            + file.path.len();
        ensure!(
            full_len <= MAX_NATIVE_PATH_BYTES,
            "resource path exceeds the Manager limit: {}",
            file.path
        );
    }

    Ok(CrPack {
        theme_id,
        files,
        total_bytes,
    })
}

fn verify_entry_stream<R: Read>(
    reader: R,
    declared_size: u64,
    max_bytes: usize,
) -> anyhow::Result<usize> {
    let declared_size = usize::try_from(declared_size).context("ZIP entry size is too large")?;
    ensure!(
        declared_size <= max_bytes,
        "ZIP entry exceeds its size limit"
    );
    let read_limit = u64::try_from(max_bytes)
        .context("ZIP entry limit is too large")?
        .saturating_add(1);
    let mut limited = reader.take(read_limit);
    let mut buf = [0u8; 4096];
    let mut actual = 0usize;
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        actual += n;
        ensure!(
            actual <= max_bytes,
            "actual decompressed size exceeds its limit"
        );
    }
    ensure!(
        actual == declared_size,
        "ZIP entry size does not match its contents"
    );
    Ok(actual)
}

fn path_ancestors(path: &str) -> impl Iterator<Item = &str> {
    let mut indices = path.match_indices('/').map(|(idx, _)| idx);
    std::iter::from_fn(move || indices.next().map(|idx| &path[..idx]))
}

fn read_entry_bounded<R: Read>(
    reader: R,
    declared_size: u64,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    let declared_size = usize::try_from(declared_size).context("ZIP entry size is too large")?;
    ensure!(
        declared_size <= max_bytes,
        "ZIP entry exceeds its size limit"
    );

    let capacity = declared_size.min(max_bytes);
    let read_limit = u64::try_from(max_bytes)
        .context("ZIP entry limit is too large")?
        .saturating_add(1);
    let mut data = Vec::with_capacity(capacity);
    reader.take(read_limit).read_to_end(&mut data)?;
    ensure!(
        data.len() <= max_bytes,
        "actual decompressed size exceeds its limit"
    );
    ensure!(
        data.len() == declared_size,
        "ZIP entry size does not match its contents"
    );
    Ok(data)
}

fn valid_relative_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    !path.is_empty()
        && !path.starts_with('/')
        && !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        && !path.contains(['\\', '\0'])
        && !bytes.iter().any(|b| b.is_ascii_control())
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn is_regular_file(mode: Option<u32>) -> bool {
    mode.is_none_or(|mode| {
        let file_type = mode & 0o170000;
        file_type == 0 || file_type == 0o100000
    })
}

fn is_allowed_entry_type(mode: Option<u32>, is_directory: bool) -> bool {
    mode.is_none_or(|mode| {
        let file_type = mode & 0o170000;
        file_type == 0 || file_type == if is_directory { 0o040000 } else { 0o100000 }
    })
}

fn supported_compression(method: CompressionMethod) -> bool {
    matches!(
        method,
        CompressionMethod::Stored | CompressionMethod::Deflated
    )
}

fn has_supported_marker(data: &[u8]) -> bool {
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return false;
    }
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return false;
    };
    value.get("format").and_then(Value::as_str) == Some(RESOURCE_PACK_FORMAT)
        && value.get("formatVersion").and_then(Value::as_u64) == Some(RESOURCE_PACK_VERSION)
}

// The Manager owns mapping-rule validation; the sender only parses fields needed to route the transfer.
fn parse_manifest_theme_id(data: &[u8]) -> anyhow::Result<String> {
    ensure!(
        !data.is_empty() && data.len() <= MAX_MANIFEST_BYTES,
        "corona.json must be between 1 byte and 64 KiB"
    );
    ensure!(
        !data.starts_with(&[0xef, 0xbb, 0xbf]),
        "corona.json must be UTF-8 without a BOM"
    );
    let value: Value =
        serde_json::from_slice(data).context("corona.json is not valid UTF-8 JSON")?;
    let object = value
        .as_object()
        .context("corona.json root must be an object")?;
    ensure!(
        required_string(object, "format")? == RESOURCE_PACK_FORMAT,
        "unsupported CRPack format"
    );
    ensure!(
        object.get("formatVersion").and_then(Value::as_u64) == Some(RESOURCE_PACK_VERSION),
        "unsupported CRPack formatVersion"
    );

    let theme_id = required_string(object, "themeId")?;
    ensure!(valid_theme_id(theme_id), "invalid CRPack themeId");
    Ok(theme_id.to_owned())
}

fn required_string<'a>(object: &'a Map<String, Value>, key: &str) -> anyhow::Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("corona.json {key} must be a string"))
}

pub(crate) fn valid_theme_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const VALID_MANIFEST: &[u8] = br#"{"format":"canopus-resource-pack","formatVersion":1,"themeId":"dark","name":"Dark","mappings":[{"source":"/resource/app/settings/","destination":"app/settings/"}]}"#;
    const EMPTY_MAPPING_MANIFEST: &[u8] = br#"{"format":"canopus-resource-pack","formatVersion":1,"themeId":"dark","name":"Dark","mappings":[]}"#;

    fn zip_with_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = ZipArchiveWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored);
        let mut seen = HashSet::new();
        let mut rewrites: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (idx, (name, data)) in entries.iter().enumerate() {
            if seen.insert(*name) {
                writer.start_file(*name, options).unwrap();
            } else {
                // zip 9.x rejects duplicate entry names on write; synthesize a
                // same-length placeholder and patch the raw ZIP bytes back so
                // tests can still exercise malformed duplicate-entry archives.
                let mut placeholder = name.as_bytes().to_vec();
                placeholder[0] = b'~';
                if placeholder.len() > 1 {
                    placeholder[1] = b'0' + (idx as u8 % 10);
                }
                let ph_str = String::from_utf8(placeholder.clone()).unwrap();
                writer.start_file(ph_str, options).unwrap();
                rewrites.push((placeholder, name.as_bytes().to_vec()));
            }
            writer.write_all(data).unwrap();
        }
        let mut bytes = writer.finish().unwrap().into_inner();
        for (from, to) in rewrites {
            let n = from.len();
            for i in 0..=bytes.len().saturating_sub(n) {
                if bytes[i..i + n] == from[..] {
                    bytes[i..i + n].copy_from_slice(&to);
                }
            }
        }
        bytes
    }

    use zip::ZipWriter as ZipArchiveWriter;

    #[test]
    fn recognizes_and_loads_crpack_without_extension_assumptions() {
        let bytes = zip_with_entries(&[
            ("corona.json", VALID_MANIFEST),
            ("app/settings/launcher.bin", b"asset"),
        ]);
        assert!(is_crpack_archive(&bytes));

        let pack = parse_crpack_archive(Cursor::new(bytes)).unwrap();
        assert_eq!(pack.theme_id, "dark");
        assert_eq!(pack.files.len(), 2);
        assert_eq!(pack.files[0].path, "corona.json");
        assert_eq!(pack.files[1].path, "app/settings/launcher.bin");
        assert_eq!(pack.files[1].data, b"asset");
        assert_eq!(pack.total_bytes, VALID_MANIFEST.len() + 5);
    }

    #[test]
    fn accepts_both_manifest_names_and_preserves_transfer_paths() {
        for name in ["corona.json", "canora.json"] {
            let bytes = zip_with_entries(&[(name, VALID_MANIFEST)]);
            assert!(is_crpack_archive(&bytes));
            let pack = parse_crpack_archive(Cursor::new(bytes)).unwrap();
            assert_eq!(pack.theme_id, "dark");
            assert_eq!(pack.files[0].path, name);
            assert_eq!(pack.files[0].data, VALID_MANIFEST);

            let nested = format!("dark/{name}");
            let bytes = zip_with_entries(&[(&nested, VALID_MANIFEST)]);
            assert!(!is_crpack_archive(&bytes));
            assert!(parse_crpack_archive(Cursor::new(bytes)).is_err());
        }
    }

    #[test]
    fn theme_ids_accept_64_ascii_characters_but_not_65_or_unsafe_names() {
        let theme_id = "a".repeat(64);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "format":"canopus-resource-pack", "formatVersion":1,
            "themeId":theme_id, "name":"Long ID", "mappings":[]
        }))
        .unwrap();
        let bytes = zip_with_entries(&[("corona.json", &manifest), ("icons/test.bin", b"asset")]);
        let pack = parse_crpack_archive(Cursor::new(bytes)).unwrap();
        assert_eq!(pack.theme_id, theme_id);
        for invalid in [
            "a".repeat(65),
            String::new(),
            "A".into(),
            "../dark".into(),
            "暗色".into(),
        ] {
            assert!(!valid_theme_id(&invalid));
            let mut value: Value = serde_json::from_slice(&manifest).unwrap();
            value["themeId"] = Value::String(invalid);
            assert!(parse_manifest_theme_id(&serde_json::to_vec(&value).unwrap()).is_err());
        }
    }

    #[test]
    fn rejects_conflicting_manifest_names() {
        for names in [
            ["corona.json", "canora.json"],
            ["canora.json", "corona.json"],
        ] {
            let bytes = zip_with_entries(&[(names[0], VALID_MANIFEST), (names[1], VALID_MANIFEST)]);
            assert!(!is_crpack_archive(&bytes));
            assert!(parse_crpack_archive(Cursor::new(bytes)).is_err());
        }
    }

    #[test]
    fn rejects_non_root_manifest_wrong_marker_and_unsupported_version() {
        let wrapped = zip_with_entries(&[("dark/corona.json", VALID_MANIFEST)]);
        assert!(!is_crpack_archive(&wrapped));
        assert!(parse_crpack_archive(Cursor::new(wrapped)).is_err());

        let wrong_format = br#"{"format":"other","formatVersion":1}"#;
        let wrong_version = br#"{"format":"canopus-resource-pack","formatVersion":2}"#;
        for manifest in [wrong_format.as_slice(), wrong_version.as_slice()] {
            let bytes = zip_with_entries(&[("corona.json", manifest)]);
            assert!(!is_crpack_archive(&bytes));
            assert!(parse_crpack_archive(Cursor::new(bytes)).is_err());
        }
    }

    #[test]
    fn rejects_legacy_mappings_duplicates_and_unsafe_paths() {
        let legacy = zip_with_entries(&[("mappings.tsv", b"old"), ("corona.json", VALID_MANIFEST)]);
        assert!(parse_crpack_archive(Cursor::new(legacy)).is_err());

        let duplicate = zip_with_entries(&[
            ("corona.json", VALID_MANIFEST),
            ("corona.json", VALID_MANIFEST),
        ]);
        assert!(parse_crpack_archive(Cursor::new(duplicate)).is_err());

        let traversal =
            zip_with_entries(&[("corona.json", VALID_MANIFEST), ("../evil.bin", b"bad")]);
        assert!(parse_crpack_archive(Cursor::new(traversal)).is_err());

        let backslash =
            zip_with_entries(&[("corona.json", VALID_MANIFEST), ("icons\\evil.bin", b"bad")]);
        assert!(parse_crpack_archive(Cursor::new(backslash)).is_err());

        let drive_path =
            zip_with_entries(&[("corona.json", VALID_MANIFEST), ("C:/evil.bin", b"bad")]);
        assert!(parse_crpack_archive(Cursor::new(drive_path)).is_err());
    }

    #[test]
    fn accepts_more_than_128_files_and_rejects_actual_size_overruns() {
        let mut writer = ZipArchiveWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored);
        writer.start_file("corona.json", options).unwrap();
        writer.write_all(EMPTY_MAPPING_MANIFEST).unwrap();
        for index in 0..256 {
            writer
                .start_file(format!("assets/{index}.bin"), options)
                .unwrap();
            writer.write_all(b"x").unwrap();
        }
        let bytes = writer.finish().unwrap().into_inner();
        // The container imposes no file-count cap; only the Interconnect transfer is bounded.
        assert!(parse_crpack_archive(Cursor::new(bytes)).is_ok());
        assert!(read_entry_bounded(&b"123456"[..], 5, 5).is_err());
    }

    #[test]
    fn leaves_mapping_semantics_to_the_device_manager() {
        let invalid_mapping_manifest = br#"{"format":"canopus-resource-pack","formatVersion":1,"themeId":"dark","name":"Dark","mappings":[{"source":"not-absolute","destination":"../outside/"}]}"#;
        let bytes = zip_with_entries(&[
            ("corona.json", invalid_mapping_manifest),
            ("app/settings/launcher.bin", b"asset"),
        ]);
        assert!(is_crpack_archive(&bytes));
        assert!(parse_crpack_archive(Cursor::new(bytes)).is_ok());
    }

    #[test]
    fn accepts_directory_entries_after_children_and_duplicate_directory_entries() {
        let mut writer = ZipArchiveWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored);
        writer.start_file("corona.json", options).unwrap();
        writer.write_all(VALID_MANIFEST).unwrap();
        writer
            .start_file("app/settings/launcher.bin", options)
            .unwrap();
        writer.write_all(b"asset").unwrap();
        // Explicit directory entries appearing after child files and repeated.
        writer.add_directory("app/", options).unwrap();
        writer.add_directory("ap_/", options).unwrap();
        writer.add_directory("app/settings/", options).unwrap();
        let mut bytes = writer.finish().unwrap().into_inner();
        for i in 0..=bytes.len().saturating_sub(4) {
            if &bytes[i..i + 4] == b"ap_/" {
                bytes[i..i + 4].copy_from_slice(b"app/");
            }
        }

        let summary = inspect_crpack_archive(Cursor::new(&bytes)).unwrap();
        assert_eq!(summary.theme_id, "dark");
        assert_eq!(summary.file_count, 2);

        let pack = parse_crpack_archive(Cursor::new(&bytes)).unwrap();
        assert_eq!(pack.theme_id, "dark");
        assert_eq!(pack.files.len(), 2);
    }

    #[test]
    fn rejects_file_directory_conflicts_and_duplicate_files_in_inspect_and_parse() {
        // File followed by child under same path
        let file_then_child = zip_with_entries(&[
            ("corona.json", VALID_MANIFEST),
            ("app", b"not-a-dir"),
            ("app/icon.bin", b"asset"),
        ]);
        assert!(inspect_crpack_archive(Cursor::new(&file_then_child)).is_err());
        assert!(parse_crpack_archive(Cursor::new(&file_then_child)).is_err());

        // Child followed by file colliding with ancestor dir
        let child_then_file = zip_with_entries(&[
            ("corona.json", VALID_MANIFEST),
            ("app/icon.bin", b"asset"),
            ("app", b"not-a-dir"),
        ]);
        assert!(inspect_crpack_archive(Cursor::new(&child_then_file)).is_err());
        assert!(parse_crpack_archive(Cursor::new(&child_then_file)).is_err());

        // File followed by explicit directory with same path
        let mut writer = ZipArchiveWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored);
        writer.start_file("corona.json", options).unwrap();
        writer.write_all(VALID_MANIFEST).unwrap();
        writer.start_file("app", options).unwrap();
        writer.write_all(b"not-a-dir").unwrap();
        writer.add_directory("app/", options).unwrap();
        let file_then_dir = writer.finish().unwrap().into_inner();
        assert!(inspect_crpack_archive(Cursor::new(&file_then_dir)).is_err());
        assert!(parse_crpack_archive(Cursor::new(&file_then_dir)).is_err());

        // Duplicate regular files still rejected
        let dup_file = zip_with_entries(&[
            ("corona.json", VALID_MANIFEST),
            ("app/icon.bin", b"a"),
            ("app/icon.bin", b"b"),
        ]);
        assert!(inspect_crpack_archive(Cursor::new(&dup_file)).is_err());
        assert!(parse_crpack_archive(Cursor::new(&dup_file)).is_err());
    }
}
