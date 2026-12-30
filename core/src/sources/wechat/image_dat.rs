//! 微信 4.x 本地图片 `.dat` 只读定位与解码（支持明文、XOR、V1 与 kvcomm 自动推导的 V2 AES-128-ECB）。
//! 解码结果写入应用私有 `media_cache/`（严格隔离于微信源目录与白名单根目录），供多模态模型与前端大图预览复用。

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    sync::RwLock,
    time::UNIX_EPOCH,
};

use aes::{
    Aes128,
    cipher::{BlockDecrypt, KeyInit},
};
use md5::{Digest, Md5};

use super::account::clean_wxid;
use crate::error::{CoreError, Result};

const V1_SIG: &[u8] = b"\x07\x08V1\x08\x07";
const V2_SIG: &[u8] = b"\x07\x08V2\x08\x07";
const V1_AES_KEY: &[u8; 16] = b"cfcd208495d565ef";
const MAX_IMAGE_BYTES: u64 = 32 * 1024 * 1024;

const MAGIC: &[(&str, &[u8])] = &[
    ("jpg", b"\xff\xd8\xff"),
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("gif", b"GIF87a"),
    ("gif", b"GIF89a"),
    ("webp", b"RIFF"),
    ("bmp", b"BM"),
];

pub struct DecodedImage {
    pub ext: &'static str,
    pub bytes: Vec<u8>,
}

type V2KeyEntry = ([u8; 16], Option<u8>);

/// 按账号 `clean_wxid` 隔离缓存已验证的 V2 `(aes_key, xor_key)`，避免切换账号串用密钥或重复扫描 `kvcomm`。
#[derive(Default)]
pub struct ImageDecoder {
    verified_v2: RwLock<HashMap<String, V2KeyEntry>>,
}

impl ImageDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// 定位并解码指定聊天与 MD5 的最高清可用图片到 `media_cache_dir`，返回可读的本地图片绝对路径。
    pub fn locate_and_decode(
        &self,
        data_root: &Path,
        account_dir: &Path,
        wxid: &str,
        chat_username: &str,
        md5_hex: &str,
        media_cache_dir: &Path,
    ) -> Option<PathBuf> {
        let md5_lower = md5_hex.trim().to_ascii_lowercase();
        if md5_lower.len() != 32 || !md5_lower.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let chat_hash = md5_hex_str(chat_username);
        let found = locate_best_image_dat(account_dir, &chat_hash, &md5_lower)?;
        let cache_stem = format!("{chat_hash}_{md5_lower}_{}", found.role);

        fs::create_dir_all(media_cache_dir).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(media_cache_dir, fs::Permissions::from_mode(0o700));
        }

        // 若该清晰度变体已缓存且非空，直接复用（避免每次轮询重复解密磁盘）
        for ext in ["jpg", "png", "webp", "gif", "bmp"] {
            let cached = media_cache_dir.join(format!("{cache_stem}.{ext}"));
            if let Ok(meta) = fs::symlink_metadata(&cached) {
                if meta.is_file() && meta.len() > 0 {
                    return fs::canonicalize(&cached).ok().or(Some(cached));
                }
            }
        }

        let raw = read_bounded(&found.path).ok()?;
        let decoded = self.decode_bytes(raw, data_root, wxid).ok()?;
        let target = media_cache_dir.join(format!("{cache_stem}.{}", decoded.ext));
        write_atomic_private(&target, &decoded.bytes).ok()?;
        fs::canonicalize(&target).ok().or(Some(target))
    }

    pub fn decode_bytes(
        &self,
        bytes: Vec<u8>,
        data_root: &Path,
        wxid: &str,
    ) -> Result<DecodedImage> {
        if bytes.starts_with(V2_SIG) {
            let acct_key = clean_wxid(wxid).to_string();
            let cached = self
                .verified_v2
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .get(&acct_key)
                .copied();
            if let Some((aes_key, xor_key)) = cached {
                if let Ok(img) = decode_with_key(bytes.clone(), Some(&aes_key), xor_key) {
                    return Ok(img);
                }
            }
            for (aes_key, xor_key) in kvcomm_v2_candidates(data_root, wxid) {
                if !v2_head_looks_valid(&bytes, &aes_key) {
                    continue;
                }
                if let Ok(img) = decode_with_key(bytes.clone(), Some(&aes_key), xor_key) {
                    self.verified_v2
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(acct_key, (aes_key, xor_key));
                    return Ok(img);
                }
            }
            return Err(CoreError::msg("未找到可用的微信 V2 图片解密密钥"));
        }
        decode_with_key(bytes, None, None)
    }
}

pub fn md5_hex_str(input: &str) -> String {
    let digest = Md5::digest(input.as_bytes());
    hex::encode(digest)
}

struct LocatedDat {
    path: PathBuf,
    role: &'static str,
}

/// 按清晰度优先（原图 > 高清 > 中图 > 缩略图）在 `msg/attach/<md5(chat)>/<YYYY-MM>/Img/` 查找图片 `.dat`。
fn locate_best_image_dat(
    account_dir: &Path,
    chat_hash: &str,
    md5_lower: &str,
) -> Option<LocatedDat> {
    let canon_account = fs::canonicalize(account_dir).ok()?;
    let attach_dir = canon_account.join("msg").join("attach").join(chat_hash);
    if !is_safe_dir_inside(&canon_account, &attach_dir) {
        return None;
    }

    let mut months: Vec<(String, PathBuf)> = fs::read_dir(&attach_dir)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            if !is_month_dir_name(&name) || !entry.file_type().ok()?.is_dir() {
                return None;
            }
            Some((name, entry.path()))
        })
        .collect();
    // 优先搜索最新月份目录
    months.sort_by(|a, b| b.0.cmp(&a.0));

    let variants: &[(&str, &str)] = &[
        ("", "orig"),
        ("_h", "hd"),
        ("_t_M", "mid"),
        ("_t", "thumb"),
    ];

    for &(suffix, role) in variants {
        let filename = format!("{md5_lower}{suffix}.dat");
        for (_, month_dir) in &months {
            let img_dir = month_dir.join("Img");
            if !is_safe_dir_inside(&canon_account, &img_dir) {
                continue;
            }
            let file = img_dir.join(&filename);
            let Ok(meta) = fs::symlink_metadata(&file) else {
                continue;
            };
            if meta.is_file() && meta.len() > 0 && has_no_symlink_escape(&canon_account, &file) {
                return Some(LocatedDat { path: file, role });
            }
        }
    }
    None
}

fn is_month_dir_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 7
        && b[4] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && name
            .get(5..)
            .and_then(|m| m.parse::<u8>().ok())
            .is_some_and(|m| (1..=12).contains(&m))
}

fn is_safe_dir_inside(root: &Path, dir: &Path) -> bool {
    let Ok(rel) = dir.strip_prefix(root) else {
        return false;
    };
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return false;
        };
        cur.push(part);
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            return false;
        };
        if !meta.is_dir() {
            return false;
        }
    }
    fs::canonicalize(dir).is_ok_and(|c| c.starts_with(root))
}

fn has_no_symlink_escape(root: &Path, file: &Path) -> bool {
    fs::canonicalize(file).is_ok_and(|c| c.starts_with(root))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_IMAGE_BYTES {
        return Err(CoreError::msg("图片文件为空或超过体积限制"));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_IMAGE_BYTES {
        return Err(CoreError::msg("图片文件超过体积限制"));
    }
    Ok(buf)
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| CoreError::msg("缺少缓存父目录"))?;
    let tmp = parent.join(format!(".img-{}.tmp", uuid::Uuid::new_v4().simple()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn nearby_kvcomm_dirs(data_root: &Path) -> Vec<PathBuf> {
    fn collect(dir: &Path, depth: usize, dirs: &mut Vec<PathBuf>) {
        if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return;
        }
        if dir.file_name().is_some_and(|n| n == "kvcomm") {
            dirs.push(dir.to_owned());
        } else if depth > 0 {
            for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    collect(&entry.path(), depth - 1, dirs);
                }
            }
        }
    }
    let mut dirs = Vec::new();
    if let Some(parent) = data_root.parent() {
        collect(&parent.join("app_data"), 4, &mut dirs);
    }
    #[cfg(windows)]
    {
        for base in data_root.ancestors().take(2) {
            for rel in ["kvcomm", "net/kvcomm", "ilink/kvcomm"] {
                dirs.push(base.join(rel));
            }
        }
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let root = PathBuf::from(appdata).join("Tencent/xwechat");
            dirs.push(root.join("net/kvcomm"));
            dirs.push(root.join("ilink/kvcomm"));
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for base in data_root.ancestors().take(2) {
            for rel in ["kvcomm", "net/kvcomm", "ilink/kvcomm"] {
                dirs.push(base.join(rel));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            for base in [home.join(".local/share"), home.join(".config")] {
                let root = base.join("xwechat");
                dirs.push(root.join("net/kvcomm"));
                dirs.push(root.join("ilink/kvcomm"));
            }
        }
    }
    dirs
}

fn kvcomm_v2_candidates(data_root: &Path, wxid: &str) -> Vec<([u8; 16], Option<u8>)> {
    let mut codes = Vec::new();
    for dir in nearby_kvcomm_dirs(data_root) {
        if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            continue;
        }
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let Some((code, _)) = name.to_str().and_then(|s| {
                s.strip_prefix("key_")?
                    .strip_suffix(".statistic")?
                    .split_once('_')
            }) else {
                continue;
            };
            if !code.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let (Ok(code), Ok(meta)) = (code.parse::<u64>(), entry.metadata()) {
                if meta.is_file() {
                    codes.push((meta.modified().unwrap_or(UNIX_EPOCH), code));
                }
            }
        }
    }
    codes.sort_unstable_by(|a, b| b.cmp(a));
    let mut seen = HashSet::new();
    let clean = clean_wxid(wxid);
    let mut keys = Vec::new();
    for (_, code) in codes {
        if !seen.insert(code) {
            continue;
        }
        for name in std::iter::once(clean).chain((clean != wxid).then_some(wxid)) {
            let hash = md5_hex_str(&format!("{code}{name}"));
            let mut aes = [0u8; 16];
            aes.copy_from_slice(&hash.as_bytes()[..16]);
            keys.push((aes, Some(code as u8)));
        }
    }
    keys
}

fn v2_head_looks_valid(bytes: &[u8], aes_key: &[u8; 16]) -> bool {
    if bytes.len() < 31 {
        return false;
    }
    let mut head: [u8; 16] = bytes[15..31].try_into().unwrap();
    Aes128::new(aes_key.into()).decrypt_block((&mut head).into());
    let size = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
    size < 12 || identify(&head, 0).is_some()
}

fn identify(bytes: &[u8], key: u8) -> Option<&'static str> {
    let matches = |offset: usize, magic: &[u8]| {
        bytes
            .get(offset..offset + magic.len())
            .is_some_and(|head| head.iter().zip(magic).all(|(a, b)| a ^ key == *b))
    };
    MAGIC.iter().find_map(|&(ext, magic)| {
        (matches(0, magic) && (ext != "webp" || matches(8, b"WEBP"))).then_some(ext)
    })
}

fn tail_key(image_type: &str, bytes: &[u8], size: usize) -> Option<u8> {
    if image_type == "jpg" && size >= 2 {
        let tail = &bytes[bytes.len() - size..];
        for extra in [0, 24, 16, 32] {
            if tail.len() >= extra + 2 {
                let i = tail.len() - extra - 2;
                if tail[i] ^ 0xff == tail[i + 1] ^ 0xd9 {
                    return Some(tail[i] ^ 0xff);
                }
            }
        }
        return None;
    }
    let suffix: &[u8] = match image_type {
        "jpg" => b"\xff\xd9",
        "png" => b"IEND\xaeB\x60\x82",
        "gif" if size >= 2 => b"\0\x3b",
        _ => return None,
    };
    let n = size.min(suffix.len());
    let key = bytes.last()? ^ suffix.last()?;
    bytes[bytes.len() - n..]
        .iter()
        .zip(&suffix[suffix.len() - n..])
        .all(|(a, b)| a ^ key == *b)
        .then_some(key)
}

fn validate_image(kind: &str, bytes: &[u8]) -> Result<()> {
    let valid = match kind {
        "jpg" => {
            if bytes.len() < 8 || !bytes.starts_with(b"\xff\xd8\xff") {
                false
            } else {
                // 校验尾部 64 字节窗口内存在 EOI 标记 FF D9，避免多 MB 图片尾部 XOR 错误时正文随机字节误匹配
                let tail_start = bytes.len().saturating_sub(64).max(3);
                bytes[tail_start..].windows(2).any(|s| s == b"\xff\xd9")
            }
        }
        "png" => bytes.len() >= 16 && bytes.ends_with(b"IEND\xaeB\x60\x82"),
        "gif" => bytes.len() >= 8 && bytes.ends_with(b";"),
        "webp" => {
            bytes.len() >= 16
                && bytes.starts_with(b"RIFF")
                && &bytes[8..12] == b"WEBP"
                && u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize == bytes.len() - 8
        }
        "bmp" => bytes.len() >= 54 && bytes.starts_with(b"BM"),
        _ => true,
    };
    if !valid {
        return Err(CoreError::msg("解密后的图片结构不完整"));
    }
    Ok(())
}

pub fn decode_with_key(
    mut bytes: Vec<u8>,
    v2_aes: Option<&[u8; 16]>,
    xor_hint: Option<u8>,
) -> Result<DecodedImage> {
    if !bytes.starts_with(V1_SIG) && !bytes.starts_with(V2_SIG) {
        if let Some(ext) = identify(&bytes, 0) {
            validate_image(ext, &bytes)?;
            return Ok(DecodedImage { ext, bytes });
        }
        let (key, ext) = MAGIC
            .iter()
            .find_map(|(_, magic)| {
                let key = xor_hint.unwrap_or(*bytes.first()? ^ magic[0]);
                identify(&bytes, key).map(|ext| (key, ext))
            })
            .ok_or_else(|| CoreError::msg("无法识别图片文件头"))?;
        bytes.iter_mut().for_each(|b| *b ^= key);
        validate_image(ext, &bytes)?;
        return Ok(DecodedImage { ext, bytes });
    }

    if bytes.len() < 15 {
        return Err(CoreError::msg("V1/V2 图片头部截断"));
    }
    let aes_size = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
    let xor_size = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let key = if bytes.starts_with(V1_SIG) {
        V1_AES_KEY
    } else {
        v2_aes.ok_or_else(|| CoreError::msg("缺少 V2 图片 AES 密钥"))?
    };

    let cipher = Aes128::new(key.into());
    let end = bytes
        .len()
        .checked_sub(xor_size)
        .ok_or_else(|| CoreError::msg("图片 XOR 段截断"))?;
    let aligned = aes_size
        .checked_next_multiple_of(16)
        .ok_or_else(|| CoreError::msg("图片 AES 长度溢出"))?;
    if aes_size == 0 || aligned > end.saturating_sub(15) {
        return Err(CoreError::msg("图片 AES 段截断或长度无效"));
    }

    let mut raw = 15 + aligned;
    for block in bytes[15..raw].as_chunks_mut::<16>().0 {
        cipher.decrypt_block(block.into());
    }
    if aligned == aes_size && end - raw >= 16 {
        let mut next: [u8; 16] = bytes[raw..raw + 16].try_into().unwrap();
        cipher.decrypt_block((&mut next).into());
        if next == [16; 16] {
            raw += 16;
        }
    } else if aligned != aes_size {
        let pad = (aligned - aes_size) as u8;
        if !bytes[15 + aes_size..raw].iter().all(|&b| b == pad) {
            return Err(CoreError::msg("图片 AES 填充无效"));
        }
    }

    bytes.copy_within(15..15 + aes_size, 0);
    bytes.copy_within(raw.., aes_size);
    bytes.truncate(aes_size + bytes.len() - raw);

    let ext = identify(&bytes, 0).ok_or_else(|| CoreError::msg("解密后图片魔数无效"))?;
    if xor_size > 0 {
        let start = bytes.len() - xor_size;
        let mut decoded_ok = false;
        if let Some(hint) = xor_hint {
            bytes[start..].iter_mut().for_each(|b| *b ^= hint);
            if validate_image(ext, &bytes).is_ok() {
                decoded_ok = true;
            } else {
                // 撤销错误的 hint，回退到按文件尾魔数推导 XOR 密钥
                bytes[start..].iter_mut().for_each(|b| *b ^= hint);
            }
        }
        if !decoded_ok {
            let xk = tail_key(ext, &bytes, xor_size)
                .ok_or_else(|| CoreError::msg("无法推导图片尾部 XOR 密钥"))?;
            bytes[start..].iter_mut().for_each(|b| *b ^= xk);
            validate_image(ext, &bytes)?;
        }
    } else {
        validate_image(ext, &bytes)?;
    }
    Ok(DecodedImage { ext, bytes })
}

/// 清理超过指定天数的解密图片缓存，防止长期运行占满磁盘（不跟随符号链接）。
pub fn prune_media_cache(media_cache_dir: &Path, max_age_secs: u64) {
    let Ok(entries) = fs::read_dir(media_cache_dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let expired = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age.as_secs() > max_age_secs);
        if expired {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_plaintext_and_xor_png() {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0u8; 16]);
        png.extend_from_slice(b"IEND\xaeB\x60\x82");

        let plain = decode_with_key(png.clone(), None, None).unwrap();
        assert_eq!(plain.ext, "png");
        assert_eq!(plain.bytes, png);

        let xored: Vec<u8> = png.iter().map(|b| b ^ 0x5c).collect();
        let dec = decode_with_key(xored, None, None).unwrap();
        assert_eq!(dec.ext, "png");
        assert_eq!(dec.bytes, png);
    }

    #[test]
    fn jpeg_validation_checks_tail_and_v1_falls_back_from_wrong_xor_hint() {
        use aes::cipher::BlockEncrypt;

        // M5: JPEG 正文中间出现 FF D9 但尾部损坏必须拒绝
        let mut bad_jpg = b"\xff\xd8\xff\xe0".to_vec();
        bad_jpg.extend_from_slice(b"\xff\xd9");
        bad_jpg.extend_from_slice(&[0x41u8; 128]);
        assert!(validate_image("jpg", &bad_jpg).is_err());

        // 构造合法 V1（AES-128-ECB + 尾部 XOR），传入错误 xor_hint 时应自动回退到 tail_key 成功解码
        let mut plain_png = b"\x89PNG\r\n\x1a\n".to_vec();
        plain_png.extend_from_slice(&[0x22u8; 24]);
        plain_png.extend_from_slice(b"IEND\xaeB\x60\x82");
        let aes_size = 16usize;
        let tail_xor_key = 0x73u8;
        let mut block: [u8; 16] = plain_png[..16].try_into().unwrap();
        Aes128::new(V1_AES_KEY.into()).encrypt_block((&mut block).into());
        let xor_tail: Vec<u8> = plain_png[16..].iter().map(|b| b ^ tail_xor_key).collect();

        let mut v1 = Vec::new();
        v1.extend_from_slice(V1_SIG);
        v1.extend_from_slice(&(aes_size as u32).to_le_bytes());
        v1.extend_from_slice(&(xor_tail.len() as u32).to_le_bytes());
        v1.push(0); // 15th header byte
        v1.extend_from_slice(&block);
        v1.extend_from_slice(&xor_tail);

        let decoded = decode_with_key(v1, None, Some(0x11)).unwrap();
        assert_eq!(decoded.ext, "png");
        assert_eq!(decoded.bytes, plain_png);
    }
}
