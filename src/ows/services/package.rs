use super::super::glyphix::valid_id;
use anyhow::{Context, Result, ensure};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::{Cursor, Read},
    str::from_utf8,
};
use zip::ZipArchive;

const MAX_PACKAGE: usize = 64 * 1024 * 1024;
const MAX_ICON: usize = 4 * 1024 * 1024;
const FACE_ID: &[u8] = b"OPPO_WF\0\0\0\0\0\x78\x56\x34\x12";
const FACE_PREFIX: &[u8] = b"com.heytap.wearable.enginewf.";

pub(super) struct Bundle<'a> {
    pub data: Cow<'a, [u8]>,
    pub icon: Option<Vec<u8>>,
}

pub(super) fn unpack(file: &[u8], face: bool) -> Result<Bundle<'_>> {
    ensure!(
        !file.is_empty() && file.len() <= MAX_PACKAGE,
        "安装文件为空或超过 64 MiB"
    );
    // 裸包不含独立图标，Glyphix 的内嵌图标由清单索引。
    if !file.starts_with(b"PK") {
        return Ok(Bundle {
            data: Cow::Borrowed(file),
            icon: None,
        });
    }
    // 每个压缩包仅含一个主文件，应用包可附带一张 PNG 图标。
    let mut archive = ZipArchive::new(Cursor::new(file))?;
    ensure!(
        (1..=4).contains(&archive.len()),
        "压缩包内的文件数量不符合要求"
    );
    let mut package = None;
    let mut icon = None;
    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        let path = entry.enclosed_name().context("压缩包内含无效文件名")?;
        if entry.is_dir() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let is_icon = !face && ext.eq_ignore_ascii_case("png");
        ensure!(
            is_icon || ext.eq_ignore_ascii_case(if face { "bin" } else { "pkg" }),
            "压缩包内含不支持的文件"
        );
        let limit = if is_icon { MAX_ICON } else { MAX_PACKAGE };
        let size = usize::try_from(entry.size())?;
        ensure!(size > 0 && size <= limit, "压缩包内文件为空或过大");
        let mut data = Vec::with_capacity(size);
        // 实际数据超过目录声明的长度时，超出的首字节也计入校验。
        entry.take(size as u64 + 1).read_to_end(&mut data)?;
        ensure!(data.len() == size, "压缩包内文件长度不符");
        if is_icon {
            ensure!(
                data.starts_with(b"\x89PNG\r\n\x1a\n") && icon.is_none(),
                "图标无效或重复"
            );
            icon = Some(data);
        } else {
            ensure!(package.is_none(), "压缩包内存在多个安装文件");
            package = Some(data);
        }
    }
    Ok(Bundle {
        data: Cow::Owned(package.context("压缩包内没有安装文件")?),
        icon,
    })
}

fn position(data: &[u8], marker: &[u8]) -> Option<usize> {
    data.windows(marker.len()).position(|s| s == marker)
}

pub(super) fn face(data: &[u8]) -> Result<(&str, &str)> {
    ensure!(data.starts_with(b"oppo"), "文件格式不符合 OPPO 表盘要求");
    let start = position(data, FACE_ID).context("缺少表盘 ID")? + FACE_ID.len();
    let id = data.get(start..start + 32).context("表盘 ID 不完整")?;
    ensure!(id.iter().all(u8::is_ascii_hexdigit), "无效的表盘 ID");
    let name = &data[position(data, FACE_PREFIX).context("缺少表盘包名")?..];
    let suffix = name[FACE_PREFIX.len()..]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
        .count();
    ensure!(
        (1..=255 - FACE_PREFIX.len()).contains(&suffix),
        "无效的表盘包名"
    );
    Ok((
        from_utf8(id)?,
        from_utf8(&name[..FACE_PREFIX.len() + suffix])?,
    ))
}

pub(super) fn signed_app(data: &[u8]) -> Result<&str> {
    ensure!(
        data.len() >= 48 && matches!(data, [0x30, 68..=72, 2, ..]),
        "文件格式不符合 OPPO Watch S 快应用要求"
    );
    let prefix = &data[..data.len().min(1024 * 1024)];
    ensure!(position(prefix, b"manifest.json").is_some(), "缺少应用清单");
    let start = position(prefix, b"pkg://").context("缺少应用包名")? + 6;
    let length = prefix[start..]
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || b"._-".contains(b))
        .count();
    let id = from_utf8(&prefix[start..start + length])?;
    ensure!(valid_id(id) && id.contains('.'), "无效的应用包名");
    Ok(id)
}

pub(super) struct Glyphix<'a> {
    pub id: &'a str,
    pub version: &'a str,
    pub icon: Option<&'a [u8]>,
}

fn manifest_string<'a>(data: &mut &'a [u8]) -> Result<&'a str> {
    let (length, tail) = data.split_at_checked(2).context("Glyphix 清单不完整")?;
    let (value, tail) = tail
        .split_at_checked(u16::from_le_bytes(length.try_into()?) as usize)
        .context("Glyphix 清单字段不完整")?;
    *data = tail;
    Ok(from_utf8(value)?)
}

pub(super) fn glyphix(data: &[u8]) -> Result<Glyphix<'_>> {
    ensure!(
        data.len() >= 32 && data.starts_with(b"CR\0\0"),
        "无效的 Glyphix 包头"
    );
    let word = |b: &[u8], offset: usize| {
        u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap()) as usize
    };
    let count = word(data, 4);
    ensure!((1..=8192).contains(&count), "无效的 Glyphix 目录长度");
    // 目录表与首个资源之间是连续的文件名区。
    let mut names = 32 + count * 16;
    let mut first = data.len();
    let mut manifest = None;
    let mut entries = HashMap::new();
    for row in data
        .get(32..names)
        .context("Glyphix 目录不完整")?
        .chunks_exact(16)
    {
        let offset = word(row, 4);
        let length = word(row, 8);
        let end = names
            .checked_add(word(row, 12))
            .context("Glyphix 文件名长度错误")?;
        first = first.min(offset);
        ensure!(end <= first, "Glyphix 目录与资源重叠");
        let name = from_utf8(&data[names..end])?;
        names = end;
        let bytes = data
            .get(offset..)
            .and_then(|rest| rest.get(..length))
            .context("Glyphix 资源不完整")?;
        ensure!(
            name.is_empty() || entries.insert(name, bytes).is_none(),
            "Glyphix 文件名重复"
        );
        // 无文件名的目录项以资源哈希标识 manifest.json。
        if name == "manifest.json" || (name.is_empty() && word(row, 0) == 0x704e7b48) {
            ensure!(manifest.replace(bytes).is_none(), "Glyphix 清单重复");
        }
    }

    let raw = manifest.context("缺少 Glyphix 应用清单")?;
    ensure!(
        raw.len() >= 16 && raw.starts_with(&[0xae, 0xb5, 0x68, 1]),
        "不支持的 Glyphix 清单"
    );
    // 二进制清单的前四个字符串依次为包名、应用名、版本号和可选的图标路径。
    let mut fields = &raw[16..];
    let id = manifest_string(&mut fields)?;
    let _name = manifest_string(&mut fields)?;
    let version = manifest_string(&mut fields)?;
    ensure!(
        valid_id(id) && !version.is_empty() && version.len() <= 512,
        "无效的 Glyphix 包名或版本号"
    );
    let icon = if fields.is_empty() {
        None
    } else {
        let path = manifest_string(&mut fields)?.trim_start_matches('/');
        entries.get(path).copied().filter(|b| b.len() <= MAX_ICON)
    };
    Ok(Glyphix { id, version, icon })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn face_requires_both_markers() {
        let id = b"0123456789abcdeffedcba9876543210";
        let mut bytes = [b"oppo".as_slice(), FACE_ID, id].concat();
        assert!(face(&bytes).is_err());
        bytes.extend(FACE_PREFIX);
        bytes.extend(b"Test_01\0");
        assert_eq!(
            face(&bytes).unwrap(),
            (
                "0123456789abcdeffedcba9876543210",
                "com.heytap.wearable.enginewf.Test_01"
            )
        );
        assert!(signed_app(&bytes).is_err());
    }
    #[test]
    fn reads_compiled_manifest_and_rejects_overlap() {
        let mut bytes = vec![0u8; 48];
        bytes[..4].copy_from_slice(b"CR\0\0");
        bytes[4] = 1;
        bytes[32..36].copy_from_slice(&0x704e7b48u32.to_le_bytes());
        bytes[36] = 48;
        bytes.extend([0xae, 0xb5, 0x68, 1]);
        bytes.resize(64, 0);
        for word in ["org.example.test", "Test", "1.0"] {
            bytes.extend((word.len() as u16).to_le_bytes());
            bytes.extend(word.as_bytes());
        }
        bytes[40] = (bytes.len() - 48) as u8;
        let info = glyphix(&bytes).unwrap();
        assert_eq!((info.id, info.version), ("org.example.test", "1.0"));
        bytes[36] = 47;
        assert!(glyphix(&bytes).is_err());
    }
    #[test]
    fn zip_is_unambiguous() {
        let archive = |names: &[&str]| {
            let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
            for &name in names {
                zip.start_file(name, zip::write::FileOptions::<()>::default())
                    .unwrap();
                zip.write_all(b"abc").unwrap();
            }
            zip.finish().unwrap().into_inner()
        };
        assert!(unpack(&archive(&["a.pkg", "b.pkg"]), false).is_err());
        assert!(unpack(&archive(&["a.pkg", "logo.png"]), false).is_err());
        assert!(unpack(&archive(&["../a.pkg"]), false).is_err());
        assert!(unpack(&archive(&["a.bin"]), false).is_err());
        assert_eq!(&*unpack(&archive(&["a.bin"]), true).unwrap().data, b"abc");
    }
}
