//! 微信 4.x SQLCipher 4 页解密（AES-256-CBC + HMAC-SHA512）与 WAL 事务回放。
//!
//! 算法参考 `wechatmate-poc/wxkit-src`（MIT）：
//! - 页大小 4096 字节，首页前 16 字节为 salt，每页末尾 80 字节为 16B IV + 64B HMAC-SHA512；
//! - Raw 模式直接使用 32 字节主密钥；Passphrase 模式经 PBKDF2-HMAC-SHA512（256,000 轮）派生；
//! - MAC 密钥经 PBKDF2-HMAC-SHA512(key, salt ^ 0x3a, 2 轮) 派生，MAC 覆盖密文区 + 小端页号；
//! - WAL 帧严格校验连续校验和链与提交边界，丢弃未提交/截断尾帧，并将输出库 header[18..20] 置为 [1, 1]。

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

use aes::Aes256;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac_array;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use zeroize::Zeroize;

use super::account::SQLITE_HEADER;
use crate::error::{CoreError, Result};

pub const PAGE_SIZE: usize = 4096;
const IV_OFFSET: usize = PAGE_SIZE - 80;
const MAC_OFFSET: usize = PAGE_SIZE - 64;
/// SQLite 在 1 GiB 偏移处保留的锁字节页（可能为空全零页）。
const LOCK_BYTE_PAGE: usize = 0x4000_0000 / PAGE_SIZE + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyMode {
    Raw,
    Passphrase,
}

struct PageCipher {
    key: [u8; 32],
    mac_key: [u8; 32],
}

impl Drop for PageCipher {
    fn drop(&mut self) {
        self.key.zeroize();
        self.mac_key.zeroize();
    }
}

impl PageCipher {
    fn new(input: &[u8; 32], salt: &[u8; 16], mode: KeyMode) -> Self {
        let key = match mode {
            KeyMode::Raw => *input,
            KeyMode::Passphrase => pbkdf2_hmac_array::<Sha512, 32>(input, salt, 256_000),
        };
        let mac_key = pbkdf2_hmac_array::<Sha512, 32>(&key, &salt.map(|b| b ^ 0x3a), 2);
        Self { key, mac_key }
    }

    fn authenticates(&self, image: &[u8], page_no: u32) -> bool {
        if image.len() != PAGE_SIZE {
            return false;
        }
        let offset = if page_no == 1 { 16 } else { 0 };
        let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(&self.mac_key) else {
            return false;
        };
        mac.update(&image[offset..MAC_OFFSET]);
        mac.update(&page_no.to_le_bytes());
        mac.verify_slice(&image[MAC_OFFSET..]).is_ok()
    }

    fn decrypt_page_image(&self, image: &[u8], page_no: u32) -> Result<Vec<u8>> {
        if !self.authenticates(image, page_no) {
            return Err(CoreError::msg(format!(
                "数据库第 {page_no} 页 HMAC 校验失败（密钥不匹配或文件正在写入）"
            )));
        }
        let mut output = image.to_vec();
        let offset = if page_no == 1 {
            output[..16].copy_from_slice(SQLITE_HEADER);
            16
        } else {
            0
        };
        cbc::Decryptor::<Aes256>::new_from_slices(&self.key, &image[IV_OFFSET..MAC_OFFSET])
            .map_err(|_| CoreError::msg("初始化 AES-256-CBC 解密器失败"))?
            .decrypt_padded_mut::<NoPadding>(&mut output[offset..IV_OFFSET])
            .map_err(|_| CoreError::msg(format!("数据库第 {page_no} 页 AES 解密失败")))?;
        output[IV_OFFSET..].fill(0);
        Ok(output)
    }

    fn append_database_page(
        &self,
        output: &mut Vec<u8>,
        image: &[u8],
        page_no: usize,
    ) -> Result<()> {
        if page_no == LOCK_BYTE_PAGE && image.iter().all(|&byte| byte == 0) {
            output.extend_from_slice(image);
        } else {
            let num = u32::try_from(page_no)
                .map_err(|_| CoreError::msg("数据库页号超出 u32 范围"))?;
            output.extend(self.decrypt_page_image(image, num)?);
        }
        Ok(())
    }
}

pub fn read_page(path: &Path) -> Result<[u8; PAGE_SIZE]> {
    let mut page = [0u8; PAGE_SIZE];
    File::open(path)?.read_exact(&mut page)?;
    Ok(page)
}

/// 通过第 1 页 HMAC-SHA512 精确验证候选密钥（零误报）。
pub fn verify_page_key(page: &[u8], key: &[u8; 32], preferred: KeyMode) -> Option<KeyMode> {
    if page.len() != PAGE_SIZE || page.starts_with(SQLITE_HEADER) {
        return None;
    }
    let salt: [u8; 16] = page[..16].try_into().ok()?;
    let other = match preferred {
        KeyMode::Raw => KeyMode::Passphrase,
        KeyMode::Passphrase => KeyMode::Raw,
    };
    [preferred, other]
        .into_iter()
        .find(|mode| PageCipher::new(key, &salt, *mode).authenticates(page, 1))
}

pub fn verify_db_key(path: &Path, key: &[u8; 32], preferred: KeyMode) -> Result<Option<KeyMode>> {
    Ok(verify_page_key(&read_page(path)?, key, preferred))
}

fn database_page_count(header: &[u8], pages: &[[u8; PAGE_SIZE]]) -> usize {
    let count = u32::from_be_bytes(header[28..32].try_into().unwrap()) as usize;
    if header[16..18] == (PAGE_SIZE as u16).to_be_bytes()
        && header[24..28] == header[92..96]
        && (1..pages.len()).contains(&count)
        && pages[count..].as_flattened().iter().all(|&b| b == 0)
    {
        count
    } else {
        pages.len()
    }
}

fn word_be(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes[..4].try_into().unwrap())
}

pub fn wal_checksum(data: &[u8], mut a: u32, mut b: u32, big: bool) -> (u32, u32) {
    let read = |bytes: &[u8]| {
        let value = bytes.try_into().unwrap();
        if big {
            u32::from_be_bytes(value)
        } else {
            u32::from_le_bytes(value)
        }
    };
    for pair in data.as_chunks::<8>().0 {
        a = a.wrapping_add(read(&pair[..4])).wrapping_add(b);
        b = b.wrapping_add(read(&pair[4..])).wrapping_add(a);
    }
    (a, b)
}

struct WalTransaction<'a> {
    db_size_after: u32,
    pages: Vec<(u32, &'a [u8])>,
}

fn collect_wal_transactions(wal: &[u8], page_size: usize) -> Vec<WalTransaction<'_>> {
    let mut transactions = Vec::new();
    if wal.len() < 32 {
        return transactions;
    }
    let big = match word_be(wal) {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return transactions,
    };
    let mut chain = wal_checksum(&wal[..24], 0, 0, big);
    if word_be(&wal[4..]) != 3007000
        || word_be(&wal[8..]) as usize != page_size
        || chain != (word_be(&wal[24..]), word_be(&wal[28..]))
    {
        return transactions;
    }
    let mut pending = Vec::new();
    for frame in wal[32..].chunks_exact(24 + page_size) {
        let page_no = word_be(frame);
        let commit_size = word_be(&frame[4..]);
        if page_no == 0 || frame[8..16] != wal[16..24] {
            break;
        }
        let mid = wal_checksum(&frame[..8], chain.0, chain.1, big);
        chain = wal_checksum(&frame[24..], mid.0, mid.1, big);
        if chain != (word_be(&frame[16..]), word_be(&frame[20..])) {
            break;
        }
        pending.push((page_no, &frame[24..]));
        if commit_size != 0 {
            transactions.push(WalTransaction {
                db_size_after: commit_size,
                pages: std::mem::take(&mut pending),
            });
        }
    }
    transactions
}

fn replay_with_base_pages(
    db: &mut Vec<u8>,
    wal: &[u8],
    page_size: usize,
    source_pages: usize,
    mut decode: impl FnMut(u32, &[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    for tx in collect_wal_transactions(wal, page_size) {
        let count = tx.db_size_after as usize;
        let length = count
            .checked_mul(page_size)
            .ok_or_else(|| CoreError::msg("WAL 提交页数溢出"))?;
        let base_pages = (db.len() / page_size).max(source_pages);
        if count > base_pages + tx.pages.len() + 1 {
            return Err(CoreError::msg("WAL 提交页数异常"));
        }
        let mut decoded = Vec::with_capacity(tx.pages.len());
        for (page_no, image) in tx.pages {
            if page_no > tx.db_size_after {
                return Err(CoreError::msg("WAL 页号越界"));
            }
            let bytes = decode(page_no, image)?;
            if bytes.len() != page_size {
                return Err(CoreError::msg("WAL 解密页长度异常"));
            }
            decoded.push(((page_no as usize - 1) * page_size, bytes));
        }
        db.resize(length, 0);
        for (offset, bytes) in decoded {
            db[offset..offset + page_size].copy_from_slice(&bytes);
        }
    }
    Ok(())
}

/// 将加密（或明文）SQLite 主库 + WAL 字节解密合并为独立明文 SQLite 字节。
pub fn decrypt_db_bytes(
    source: &[u8],
    log: &[u8],
    material: Option<(&[u8; 32], KeyMode)>,
) -> Result<Vec<u8>> {
    if source.len() < 100 {
        return Err(CoreError::msg("微信数据库文件头过短"));
    }
    let mut output = if source.starts_with(SQLITE_HEADER) {
        let size = match u16::from_be_bytes([source[16], source[17]]) {
            1 => 65536,
            other => usize::from(other),
        };
        if !(512..=65536).contains(&size)
            || !size.is_power_of_two()
            || !source.len().is_multiple_of(size)
        {
            return Err(CoreError::msg("SQLite 页大小或文件长度无效"));
        }
        let mut db = source.to_vec();
        let base_pages = db.len() / size;
        replay_with_base_pages(&mut db, log, size, base_pages, |_, image| {
            Ok(image.to_vec())
        })?;
        db
    } else {
        if !source.len().is_multiple_of(PAGE_SIZE) {
            return Err(CoreError::msg("加密数据库文件长度不是 4096 字节的整数倍"));
        }
        let (key, mode) = material
            .ok_or_else(|| CoreError::msg("缺少此微信数据库的密钥，请先采集微信密钥"))?;
        let salt: [u8; 16] = source[..16]
            .try_into()
            .map_err(|_| CoreError::msg("无法读取数据库 salt"))?;
        let cipher = PageCipher::new(key, &salt, mode);
        let pages = source.as_chunks::<PAGE_SIZE>().0;
        let mut db = cipher.decrypt_page_image(&pages[0], 1)?;
        let count = database_page_count(&db, pages);
        db.reserve_exact((count - 1) * PAGE_SIZE);
        for (index, image) in pages[..count].iter().enumerate().skip(1) {
            cipher.append_database_page(&mut db, image, index + 1)?;
        }
        replay_with_base_pages(&mut db, log, PAGE_SIZE, pages.len(), |n, image| {
            cipher.decrypt_page_image(image, n)
        })?;
        db
    };
    if !output.starts_with(SQLITE_HEADER) {
        return Err(CoreError::msg("解密后的快照 SQLite 文件头无效"));
    }
    // 独立快照已包含 WAL 全部提交，置为 rollback journal 模式令只读连接不创建 -wal/-shm
    output[18..20].copy_from_slice(&[1, 1]);
    Ok(output)
}

/// 按页流式解密主库文件并直接在目标快照文件上回放已提交 WAL 事务，
/// 避免将数 GB 微信主库同时以密文+明文两份常驻内存（峰值内存降至 O(WAL + 4 KiB)）。
pub fn decrypt_db_file_streaming(
    source_path: &Path,
    wal_bytes: &[u8],
    material: Option<(&[u8; 32], KeyMode)>,
    dest_path: &Path,
) -> Result<()> {
    let mut src = File::open(source_path)?;
    let source_len = src.metadata()?.len() as usize;
    if source_len < 100 {
        return Err(CoreError::msg("微信数据库文件头过短"));
    }

    let mut header_probe = [0u8; 100];
    src.read_exact(&mut header_probe)?;
    src.seek(SeekFrom::Start(0))?;

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let out_file = opts.open(dest_path)?;

    let res: Result<()> = (|| {
        if header_probe.starts_with(SQLITE_HEADER) {
            let page_size = match u16::from_be_bytes([header_probe[16], header_probe[17]]) {
                1 => 65536,
                other => usize::from(other),
            };
            if !(512..=65536).contains(&page_size)
                || !page_size.is_power_of_two()
                || !source_len.is_multiple_of(page_size)
            {
                return Err(CoreError::msg("SQLite 页大小或文件长度无效"));
            }
            {
                let mut reader = BufReader::with_capacity(64 * 1024, &mut src);
                let mut writer = BufWriter::with_capacity(64 * 1024, &out_file);
                std::io::copy(&mut reader, &mut writer)?;
                writer.flush()?;
            }
            let base_pages = source_len / page_size;
            replay_wal_to_file(&out_file, wal_bytes, page_size, base_pages, |_, image| {
                Ok(image.to_vec())
            })?;
        } else {
            if !source_len.is_multiple_of(PAGE_SIZE) {
                return Err(CoreError::msg("加密数据库文件长度不是 4096 字节的整数倍"));
            }
            let (key, mode) = material
                .ok_or_else(|| CoreError::msg("缺少此微信数据库的密钥，请先采集微信密钥"))?;
            let total_pages = source_len / PAGE_SIZE;
            if total_pages == 0 {
                return Err(CoreError::msg("微信数据库为空"));
            }

            let mut page_buf = [0u8; PAGE_SIZE];
            src.read_exact(&mut page_buf)?;
            let salt: [u8; 16] = page_buf[..16]
                .try_into()
                .map_err(|_| CoreError::msg("无法读取数据库 salt"))?;
            let cipher = PageCipher::new(key, &salt, mode);
            let page1 = cipher.decrypt_page_image(&page_buf, 1)?;
            if !page1.starts_with(SQLITE_HEADER) {
                return Err(CoreError::msg("解密后的快照 SQLite 文件头无效"));
            }

            let declared_count = u32::from_be_bytes(page1[28..32].try_into().unwrap()) as usize;
            let may_have_zero_tail = page1[16..18] == (PAGE_SIZE as u16).to_be_bytes()
                && page1[24..28] == page1[92..96]
                && (1..total_pages).contains(&declared_count);

            {
                let mut reader = BufReader::with_capacity(64 * 1024, &mut src);
                let mut writer = BufWriter::with_capacity(64 * 1024, &out_file);
                writer.write_all(&page1)?;
                let mut effective_pages = total_pages;
                for page_no in 2..=total_pages {
                    reader.read_exact(&mut page_buf)?;
                    if may_have_zero_tail && page_no > declared_count {
                        if page_buf.iter().all(|&b| b == 0) {
                            // 验证其余尾部页均为全零填充（与 database_page_count 一致）
                            let mut all_zero = true;
                            for _ in (page_no + 1)..=total_pages {
                                reader.read_exact(&mut page_buf)?;
                                if !page_buf.iter().all(|&b| b == 0) {
                                    all_zero = false;
                                    break;
                                }
                            }
                            if all_zero {
                                effective_pages = declared_count;
                                break;
                            }
                            return Err(CoreError::msg("数据库尾部存在非预期非零页"));
                        }
                    }
                    if page_no == LOCK_BYTE_PAGE && page_buf.iter().all(|&b| b == 0) {
                        writer.write_all(&page_buf)?;
                    } else {
                        let num = u32::try_from(page_no)
                            .map_err(|_| CoreError::msg("数据库页号超出 u32 范围"))?;
                        let plain = cipher.decrypt_page_image(&page_buf, num)?;
                        writer.write_all(&plain)?;
                    }
                }
                writer.flush()?;
                let _ = effective_pages;
            }

            replay_wal_to_file(&out_file, wal_bytes, PAGE_SIZE, total_pages, |n, image| {
                cipher.decrypt_page_image(image, n)
            })?;
        }

        // 将 rollback journal 标志位置为 [1, 1]，确保只读打开时不创建 -wal/-shm
        let mut f = &out_file;
        let mut magic = [0u8; 16];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut magic)?;
        if &magic != SQLITE_HEADER {
            return Err(CoreError::msg("解密后的快照 SQLite 文件头无效"));
        }
        f.seek(SeekFrom::Start(18))?;
        f.write_all(&[1, 1])?;
        f.flush()?;
        Ok(())
    })();

    if res.is_err() {
        drop(out_file);
        let _ = fs::remove_file(dest_path);
    }
    res
}

fn replay_wal_to_file(
    mut file: &File,
    wal: &[u8],
    page_size: usize,
    source_pages: usize,
    mut decode: impl FnMut(u32, &[u8]) -> Result<Vec<u8>>,
) -> Result<()> {
    let mut current_pages = (file.metadata()?.len() as usize) / page_size;
    for tx in collect_wal_transactions(wal, page_size) {
        let count = tx.db_size_after as usize;
        let length = count
            .checked_mul(page_size)
            .ok_or_else(|| CoreError::msg("WAL 提交页数溢出"))?;
        let base_pages = current_pages.max(source_pages);
        if count > base_pages + tx.pages.len() + 1 {
            return Err(CoreError::msg("WAL 提交页数异常"));
        }
        let mut decoded = Vec::with_capacity(tx.pages.len());
        for (page_no, image) in tx.pages {
            if page_no > tx.db_size_after {
                return Err(CoreError::msg("WAL 页号越界"));
            }
            let bytes = decode(page_no, image)?;
            if bytes.len() != page_size {
                return Err(CoreError::msg("WAL 解密页长度异常"));
            }
            decoded.push(((page_no as u64 - 1) * page_size as u64, bytes));
        }
        file.set_len(length as u64)?;
        for (offset, bytes) in decoded {
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&bytes)?;
        }
        current_pages = count;
    }
    Ok(())
}

/// 测试辅助：为明文 SQLite 库启用 SQLCipher 4 同款的每页 80 字节保留区（`header[20] = 80`），
/// 避免 SQLite 将表单元写入页末 80 字节（IV + HMAC 区域）。调用后继续切换 WAL 也会保留该配置。
pub fn set_sqlite_reserve_bytes_for_test(conn: &rusqlite::Connection) {
    conn.execute_batch("PRAGMA page_size=4096;").unwrap();
    let mut reserve: std::ffi::c_int = (PAGE_SIZE - IV_OFFSET) as std::ffi::c_int;
    let rc = unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_RESERVE_BYTES,
            (&mut reserve as *mut std::ffi::c_int).cast(),
        )
    };
    assert_eq!(
        rc,
        rusqlite::ffi::SQLITE_OK,
        "SQLITE_FCNTL_RESERVE_BYTES failed"
    );
    conn.execute_batch("VACUUM;").unwrap();
}

/// 测试辅助：按 SQLCipher 4 规则加密明文 SQLite（要求已调用 `set_sqlite_reserve_bytes_for_test` 留出每页末 80 字节保留区）。
pub fn encrypt_page_for_test(
    plain_page: &[u8; PAGE_SIZE],
    page_no: u32,
    key: &[u8; 32],
    salt: &[u8; 16],
    iv: &[u8; 16],
    mode: KeyMode,
) -> [u8; PAGE_SIZE] {
    use cbc::cipher::BlockEncryptMut;
    let cipher = PageCipher::new(key, salt, mode);
    let mut out = *plain_page;
    let offset = if page_no == 1 {
        out[..16].copy_from_slice(salt);
        16
    } else {
        0
    };
    cbc::Encryptor::<Aes256>::new_from_slices(&cipher.key, iv)
        .unwrap()
        .encrypt_padded_mut::<NoPadding>(&mut out[offset..IV_OFFSET], IV_OFFSET - offset)
        .unwrap();
    out[IV_OFFSET..MAC_OFFSET].copy_from_slice(iv);
    let mut mac = Hmac::<Sha512>::new_from_slice(&cipher.mac_key).unwrap();
    mac.update(&out[offset..MAC_OFFSET]);
    mac.update(&page_no.to_le_bytes());
    let tag = mac.finalize().into_bytes();
    out[MAC_OFFSET..].copy_from_slice(&tag);
    out
}

/// 测试辅助：加密整个明文 SQLite 数据库字节（要求每页末 80 字节未占用，例如小测试库或设置 reserve=80）。
pub fn encrypt_db_for_test(
    plain_db: &[u8],
    key: &[u8; 32],
    salt: &[u8; 16],
    mode: KeyMode,
) -> Vec<u8> {
    assert!(
        plain_db.len().is_multiple_of(PAGE_SIZE),
        "test db must be multiple of 4096"
    );
    let mut out = Vec::with_capacity(plain_db.len());
    for (idx, chunk) in plain_db.as_chunks::<PAGE_SIZE>().0.iter().enumerate() {
        let page_no = (idx + 1) as u32;
        let plain = *chunk;
        // 加密前页末 80 字节留空（与 SQLCipher reserve=80 一致）
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&page_no.to_le_bytes());
        iv[4..8].copy_from_slice(&salt[..4]);
        let enc = encrypt_page_for_test(&plain, page_no, key, salt, &iv, mode);
        out.extend_from_slice(&enc);
    }
    out
}

/// 测试辅助：将明文 SQLite WAL 文件中的所有帧按 SQLCipher 4 加密并重算 WAL 校验和链。
pub fn encrypt_wal_for_test(
    plain_wal: &[u8],
    key: &[u8; 32],
    salt: &[u8; 16],
    mode: KeyMode,
) -> Vec<u8> {
    if plain_wal.len() < 32 {
        return Vec::new();
    }
    let big = match word_be(plain_wal) {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Vec::new(),
    };
    let mut out = plain_wal[..32].to_vec();
    let mut chain = wal_checksum(&out[..24], 0, 0, big);
    out[24..28].copy_from_slice(&chain.0.to_be_bytes());
    out[28..32].copy_from_slice(&chain.1.to_be_bytes());

    let mut frame_idx = 0u32;
    for frame in plain_wal[32..].as_chunks::<{ 24 + PAGE_SIZE }>().0 {
        let page_no = word_be(frame);
        if page_no == 0 || frame[8..16] != plain_wal[16..24] {
            break;
        }
        frame_idx += 1;
        let mut plain_page = [0u8; PAGE_SIZE];
        plain_page.copy_from_slice(&frame[24..]);
        let mut iv = [0u8; 16];
        iv[..4].copy_from_slice(&page_no.to_le_bytes());
        iv[4..8].copy_from_slice(&frame_idx.to_le_bytes());
        let enc_page = encrypt_page_for_test(&plain_page, page_no, key, salt, &iv, mode);

        let mut header = [0u8; 24];
        header.copy_from_slice(&frame[..24]);
        let mid = wal_checksum(&header[..8], chain.0, chain.1, big);
        chain = wal_checksum(&enc_page, mid.0, mid.1, big);
        header[16..20].copy_from_slice(&chain.0.to_be_bytes());
        header[20..24].copy_from_slice(&chain.1.to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&enc_page);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_sqlcipher_raw_and_passphrase_modes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("plain.db");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA page_size=4096; CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO t VALUES(1, 'hello wechat');",
            )
            .unwrap();
            set_sqlite_reserve_bytes_for_test(&conn);
        }
        let plain = std::fs::read(&db_path).unwrap();
        let key = [0x42u8; 32];
        let salt = [0x11u8; 16];

        for mode in [KeyMode::Raw, KeyMode::Passphrase] {
            let enc = encrypt_db_for_test(&plain, &key, &salt, mode);
            assert!(!enc.starts_with(SQLITE_HEADER));
            assert_eq!(verify_page_key(&enc[..PAGE_SIZE], &key, KeyMode::Raw), Some(mode));
            assert_eq!(verify_page_key(&enc[..PAGE_SIZE], &[0x99u8; 32], mode), None);

            let dec = decrypt_db_bytes(&enc, &[], Some((&key, mode))).unwrap();
            let out_path = dir.path().join(format!("dec_{mode:?}.db"));
            std::fs::write(&out_path, &dec).unwrap();
            let conn = rusqlite::Connection::open_with_flags(
                &out_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )
            .unwrap();
            let val: String = conn
                .query_row("SELECT val FROM t WHERE id=1", [], |r| r.get(0))
                .unwrap();
            assert_eq!(val, "hello wechat");
        }
    }

    #[test]
    fn roundtrip_sqlcipher_encrypted_wal_replay() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wal_plain.db");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA page_size=4096; CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO t VALUES(1, 'base row');",
        )
        .unwrap();
        set_sqlite_reserve_bytes_for_test(&conn);
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO t VALUES(2, 'from wal frame');",
        )
        .unwrap();
        let plain_db = std::fs::read(&db_path).unwrap();
        let plain_wal = std::fs::read(dir.path().join("wal_plain.db-wal")).unwrap();
        assert!(plain_wal.len() > 32, "WAL file should contain uncommitted frames");
        drop(conn);

        let key = [0x37u8; 32];
        let salt = [0x22u8; 16];
        let enc_db = encrypt_db_for_test(&plain_db, &key, &salt, KeyMode::Raw);
        let enc_wal = encrypt_wal_for_test(&plain_wal, &key, &salt, KeyMode::Raw);

        let dec = decrypt_db_bytes(&enc_db, &enc_wal, Some((&key, KeyMode::Raw))).unwrap();
        let out_path = dir.path().join("wal_dec.db");
        std::fs::write(&out_path, &dec).unwrap();
        let ro = rusqlite::Connection::open_with_flags(
            &out_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let vals: Vec<String> = {
            let mut stmt = ro.prepare("SELECT val FROM t ORDER BY id").unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        assert_eq!(vals, vec!["base row", "from wal frame"]);
    }

    #[test]
    fn preserves_only_empty_sqlite_lock_byte_page() {
        let cipher = PageCipher::new(&[1; 32], &[2; 16], KeyMode::Raw);
        let mut image = [0u8; PAGE_SIZE];
        let mut output = Vec::new();

        assert!(cipher
            .append_database_page(&mut output, &image, LOCK_BYTE_PAGE - 1)
            .is_err());
        cipher
            .append_database_page(&mut output, &image, LOCK_BYTE_PAGE)
            .unwrap();
        assert_eq!(output, image);

        image[0] = 1;
        assert!(cipher
            .append_database_page(&mut output, &image, LOCK_BYTE_PAGE)
            .is_err());
    }
}
