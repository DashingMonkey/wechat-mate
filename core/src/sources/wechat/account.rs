//! 微信 4.x 本地账号目录与 SQLCipher 数据库发现（Windows / macOS / Linux）。

use std::{
    collections::HashSet,
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

pub const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeChatAccount {
    /// 账号目录名（通常为 `wxid_xxx` 或带 4 位设备十六进制后缀 `wxid_xxx_1a2b`）
    pub wxid: String,
    /// 剥离 `_xxxx` 设备后缀后的逻辑 wxid
    pub clean_wxid: String,
    /// `xwechat_files` 数据根目录
    pub data_root: PathBuf,
    /// 单个账号目录（`<data_root>/<wxid>`）
    pub account_dir: PathBuf,
    /// `<account_dir>/db_storage`
    pub storage_dir: PathBuf,
    /// 账号数据库最近修改时间（Unix 秒）
    pub latest_mtime: u64,
}

#[derive(Debug, Clone)]
pub struct WeChatDb {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub category: &'static str,
    pub required: bool,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u128,
    pub wal_size_bytes: Option<u64>,
    pub wal_mtime_secs: Option<u64>,
    pub wal_mtime_nanos: Option<u128>,
    pub is_plaintext: bool,
    pub salt_hex: Option<String>,
}

/// 剥离微信 4.x 账号目录末尾追加的 `_<4位hex>` 设备后缀。
/// 注意保留 `wxid_<hex>` 本身（前缀为 `wxid` 时 `_<hex>` 是账号 ID 主体而非设备后缀）。
pub fn clean_wxid(wxid: &str) -> &str {
    wxid.rsplit_once('_')
        .filter(|(base, suffix)| {
            !base.is_empty()
                && !base.eq_ignore_ascii_case("wxid")
                && suffix.len() == 4
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .map_or(wxid, |(base, _)| base)
}

/// 判断消息发送者是否为当前登录账号本人（仅对本地目录名 `account_wxid` 剥离 4 位设备后缀，
/// 绝不裁剪消息内真实发送者 ID，防止 `ops_2024` 与 `ops_2025` 等自定义微信号误判为同一人）。
pub fn is_self_wxid(account_wxid: &str, sender: &str) -> bool {
    let a = account_wxid.trim();
    let s = sender.trim();
    if a.is_empty() || s.is_empty() {
        return false;
    }
    a == s || clean_wxid(a) == s
}

/// 判断会话 ID 是否为群聊（覆盖普通微信群 `@chatroom` 与企业微信互通群 `@im.chatroom`）。
pub fn is_chatroom(username: &str) -> bool {
    username.ends_with("@chatroom") || username.ends_with("@im.chatroom")
}

/// 核心聊天库：联系人、会话与全部数字消息分片。
pub fn is_chat_db(rel_path: &str) -> bool {
    matches!(rel_path, "contact/contact.db" | "session/session.db") || is_message_shard(rel_path)
}

pub fn is_message_shard(rel_path: &str) -> bool {
    rel_path
        .strip_prefix("message/message_")
        .or_else(|| rel_path.strip_prefix("message/msg_"))
        .and_then(|s| s.strip_suffix(".db"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

pub fn is_resource_db(rel_path: &str) -> bool {
    rel_path == "message/message_resource.db"
}

pub fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub fn wal_metadata(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(suffixed(path, "-wal")) {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(CoreError::msg(format!(
                    "WAL 路径不是普通文件：{}",
                    path.display()
                )));
            }
            Ok(Some(meta))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn meta_mtime(meta: &Metadata) -> (u64, u128) {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.as_nanos()))
        .unwrap_or((0, 0))
}

/// 返回各平台默认的微信 4.x `xwechat_files` 候选目录列表（按优先级去重）。
pub fn default_data_roots() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !candidates.iter().any(|existing| existing == &p) {
            candidates.push(p);
        }
    };

    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let cfg_path = appdata
                .join("Tencent")
                .join("xwechat")
                .join("config")
                .join("global_config");
            if let Ok(bytes) = fs::read(&cfg_path) {
                for custom in extract_windows_custom_roots(&bytes) {
                    push_unique(custom);
                }
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            push_unique(home.join("xwechat_files"));
            push_unique(home.join("Documents").join("xwechat_files"));
        }
        if let Some(docs) = dirs::document_dir() {
            push_unique(docs.join("xwechat_files"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            push_unique(home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files"));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let xdg_cfg = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".config"));
            if let Ok(text) = fs::read_to_string(xdg_cfg.join("user-dirs.dirs")) {
                if let Some(doc_dir) = text.lines().find_map(|line| {
                    let val = line
                        .trim()
                        .strip_prefix("XDG_DOCUMENTS_DIR=")?
                        .trim()
                        .strip_prefix('"')?
                        .strip_suffix('"')?;
                    if let Some(rel) = val.strip_prefix("$HOME/") {
                        return Some(home.join(rel));
                    }
                    if val == "$HOME" {
                        return Some(home.clone());
                    }
                    let p = PathBuf::from(val);
                    p.is_absolute().then_some(p)
                }) {
                    push_unique(doc_dir.join("xwechat_files"));
                }
            }
            push_unique(home.join("Documents/xwechat_files"));
            push_unique(home.join("文档/xwechat_files"));
        }
    }

    candidates.into_iter().filter(|p| p.is_dir()).collect()
}

/// 在给定目录（可为 `xwechat_files` 根或单个账号目录）或本机默认目录中发现全部微信 4.x 账号。
pub fn discover_accounts(configured_dir: Option<&Path>) -> Vec<WeChatAccount> {
    let mut accounts = Vec::new();
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();

    let mut try_add_account = |account_dir: PathBuf, data_root: PathBuf| {
        let storage_dir = account_dir.join("db_storage");
        let is_real_dir = account_dir
            .symlink_metadata()
            .is_ok_and(|m| m.is_dir())
            && storage_dir.symlink_metadata().is_ok_and(|m| m.is_dir());
        if !is_real_dir {
            return;
        }
        let canon = fs::canonicalize(&account_dir).unwrap_or_else(|_| account_dir.clone());
        if !seen_dirs.insert(canon) {
            return;
        }
        let Some(wxid) = account_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
        else {
            return;
        };
        let latest_mtime = latest_chat_mtime(&storage_dir);
        let clean = clean_wxid(&wxid).to_string();
        accounts.push(WeChatAccount {
            wxid,
            clean_wxid: clean,
            data_root,
            account_dir,
            storage_dir,
            latest_mtime,
        });
    };

    if let Some(dir) = configured_dir {
        if dir.join("db_storage").is_dir() {
            let root = dir
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| dir.to_path_buf());
            try_add_account(dir.to_path_buf(), root);
        } else if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    try_add_account(entry.path(), dir.to_path_buf());
                }
            }
        }
    } else {
        for root in default_data_roots() {
            if let Ok(entries) = fs::read_dir(&root) {
                for entry in entries.flatten() {
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        try_add_account(entry.path(), root.clone());
                    }
                }
            }
        }
    }

    accounts.sort_by(|a, b| {
        b.latest_mtime
            .cmp(&a.latest_mtime)
            .then_with(|| a.wxid.cmp(&b.wxid))
    });
    accounts
}

fn latest_chat_mtime(storage_dir: &Path) -> u64 {
    let mut latest = 0u64;
    for sub in ["session/session.db", "contact/contact.db", "message/message_0.db"] {
        let path = storage_dir.join(sub);
        if let Ok(m) = fs::metadata(&path) {
            latest = latest.max(meta_mtime(&m).0);
        }
        if let Ok(m) = fs::metadata(suffixed(&path, "-wal")) {
            latest = latest.max(meta_mtime(&m).0);
        }
    }
    if let Ok(entries) = fs::read_dir(storage_dir.join("message")) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("db") {
                if let Ok(m) = entry.metadata() {
                    latest = latest.max(meta_mtime(&m).0);
                }
                if let Ok(m) = fs::metadata(suffixed(&path, "-wal")) {
                    latest = latest.max(meta_mtime(&m).0);
                }
            }
        }
    }
    latest
}

/// 扫描单个微信账号 `db_storage/` 下的聊天相关数据库（必需库 + 可选 `message_resource.db`）。
pub fn scan_chat_databases(account: &WeChatAccount) -> Result<Vec<WeChatDb>> {
    let mut dirs = vec![account.storage_dir.clone()];
    let mut databases = Vec::new();

    while let Some(dir) = dirs.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ty) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if ty.is_dir() {
                dirs.push(path);
                continue;
            }
            if !ty.is_file() || path.extension().and_then(|s| s.to_str()) != Some("db") {
                continue;
            }
            let Ok(rel) = path.strip_prefix(&account.storage_dir) else {
                continue;
            };
            let Some(rel_path) = rel
                .iter()
                .map(|s| s.to_str())
                .collect::<Option<Vec<_>>>()
                .map(|parts| parts.join("/"))
            else {
                continue;
            };

            let required = is_chat_db(&rel_path);
            let optional_resource = is_resource_db(&rel_path);
            if !required && !optional_resource {
                continue;
            }

            let meta = entry.metadata()?;
            // 跳过不足一页（< 4096B）的空/未初始化占位分片，避免与采集器和解密器口径不一致导致死锁
            if meta.len() < 4096 {
                continue;
            }
            let mut header = [0u8; 16];
            {
                let mut f = File::open(&path)?;
                f.read_exact(&mut header)?;
            }
            let is_plaintext = &header == SQLITE_HEADER;
            let salt_hex = (!is_plaintext).then(|| hex::encode(header));
            let (mtime_secs, mtime_nanos) = meta_mtime(&meta);
            let wal = wal_metadata(&path)?;
            let wal_mtime = wal.as_ref().map(meta_mtime);

            let category = match rel_path.split_once('/').map(|(d, _)| d) {
                Some("contact") => "contact",
                Some("session") => "session",
                Some("message") => "message",
                _ => "other",
            };

            databases.push(WeChatDb {
                rel_path,
                abs_path: path,
                category,
                required,
                size_bytes: meta.len(),
                mtime_secs,
                mtime_nanos,
                wal_size_bytes: wal.as_ref().map(Metadata::len),
                wal_mtime_secs: wal_mtime.map(|(s, _)| s),
                wal_mtime_nanos: wal_mtime.map(|(_, ns)| ns),
                is_plaintext,
                salt_hex,
            });
        }
    }

    databases.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(databases)
}

/// 辅助函数：按 `configured_dir` 和 `configured_wxid` 定位唯一目标微信账号。
pub fn resolve_account(
    configured_dir: &str,
    configured_wxid: &str,
) -> Result<WeChatAccount> {
    let dir_trimmed = configured_dir.trim();
    let wxid_trimmed = configured_wxid.trim();
    let explicit_dir = (!dir_trimmed.is_empty()).then(|| Path::new(dir_trimmed));

    if let Some(dir) = explicit_dir {
        if !dir.is_dir() {
            return Err(CoreError::msg(format!(
                "指定的微信数据目录不存在：{}",
                dir.display()
            )));
        }
    }

    let accounts = discover_accounts(explicit_dir);
    if accounts.is_empty() {
        return Err(CoreError::msg(
            "未发现本机微信 4.x 账号目录（请确认已登录微信 4.x 桌面端，或在设置中指定 xwechat_files 目录）",
        ));
    }

    if !wxid_trimmed.is_empty() {
        if let Some(found) = accounts.iter().find(|a| {
            a.wxid.eq_ignore_ascii_case(wxid_trimmed)
                || a.clean_wxid.eq_ignore_ascii_case(wxid_trimmed)
        }) {
            return Ok(found.clone());
        }
        return Err(CoreError::msg(format!(
            "未找到指定的微信账号「{wxid_trimmed}」（当前检测到：{}）",
            accounts
                .iter()
                .map(|a| a.wxid.as_str())
                .collect::<Vec<_>>()
                .join("、")
        )));
    }

    Ok(accounts[0].clone())
}

#[cfg(windows)]
fn extract_windows_custom_roots(raw: &[u8]) -> Vec<PathBuf> {
    let text = String::from_utf8_lossy(raw);
    let mut out = Vec::new();
    for segment in text.split(|c: char| c.is_control() || c == '\0') {
        let s = segment.trim();
        let bytes = s.as_bytes();
        if bytes.len() >= 4
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            let p = PathBuf::from(s);
            if p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("xwechat_files"))
            {
                out.push(p);
            } else {
                out.push(p.join("xwechat_files"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_wxid_and_self_matching_handle_device_suffixes() {
        assert_eq!(clean_wxid("wxid_abc123_9f0a"), "wxid_abc123");
        assert_eq!(clean_wxid("wxid_abc123"), "wxid_abc123");
        assert_eq!(clean_wxid("wxid_123456"), "wxid_123456");
        assert!(is_self_wxid("wxid_abc_1a2b", "wxid_abc"));
        assert!(is_self_wxid("wxid_abc_1a2b", "wxid_abc_1a2b"));
        assert!(!is_self_wxid("wxid_abc_1a2b", "wxid_other"));
        // 绝不能裁剪对方自定义微信号（如 ops_2024 vs ops_2025）误判为同一人
        assert!(!is_self_wxid("ops_2024", "ops_2025"));
        assert!(!is_self_wxid("dev_cafe", "dev_beef"));
        assert!(is_self_wxid("ops_2024_9f0a", "ops_2024"));
        assert!(is_chatroom("12345@chatroom"));
        assert!(is_chatroom("12345@im.chatroom"));
        assert!(!is_chatroom("wxid_abc"));
    }

    #[test]
    fn chat_db_scope_matches_expected_files() {
        assert!(is_chat_db("contact/contact.db"));
        assert!(is_chat_db("session/session.db"));
        assert!(is_chat_db("message/message_0.db"));
        assert!(is_chat_db("message/msg_12.db"));
        assert!(!is_chat_db("message/message_fts.db"));
        assert!(!is_chat_db("message/message_resource.db"));
        assert!(is_resource_db("message/message_resource.db"));
    }
}
