//! 微信数据库密钥安全存储：复用 `SecretVault`（AES-256-GCM + Windows DPAPI / Unix 0600），
//! 绝不以明文落盘，也不向前端回传任何密钥材料。

use std::{
    collections::{BTreeMap, HashMap},
    fmt, io,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::{
    account::{SQLITE_HEADER, WeChatDb},
    crypto::{KeyMode, read_page, verify_page_key},
};
use crate::{
    error::{CoreError, Result},
    secrets::SecretVault,
};

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredDbKey {
    pub key_hex: String,
    pub mode: KeyMode,
    pub salt_hex: String,
    pub verified_at: u64,
}

impl fmt::Debug for StoredDbKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDbKey")
            .field("key_hex", &"<redacted>")
            .field("mode", &self.mode)
            .field("salt_hex", &self.salt_hex)
            .field("verified_at", &self.verified_at)
            .finish()
    }
}

impl Drop for StoredDbKey {
    fn drop(&mut self) {
        self.key_hex.zeroize();
    }
}

impl StoredDbKey {
    pub fn key_bytes(&self) -> Result<Zeroizing<[u8; 32]>> {
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(&self.key_hex, key.as_mut())
            .map_err(|_| CoreError::msg("凭据库中保存的微信数据库密钥格式无效"))?;
        Ok(key)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccountKeyMap {
    pub version: u32,
    pub wxid: String,
    pub updated_at: u64,
    pub keys: BTreeMap<String, StoredDbKey>,
}

impl fmt::Debug for AccountKeyMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountKeyMap")
            .field("version", &self.version)
            .field("wxid", &self.wxid)
            .field("updated_at", &self.updated_at)
            .field("key_count", &self.keys.len())
            .finish()
    }
}

impl AccountKeyMap {
    fn empty(wxid: &str) -> Self {
        Self {
            version: 1,
            wxid: wxid.to_string(),
            updated_at: 0,
            keys: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbKeyStatus {
    Plaintext,
    Valid,
    Stale,
    Missing,
}

impl DbKeyStatus {
    pub fn is_readable(self) -> bool {
        matches!(self, Self::Plaintext | Self::Valid)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Valid => "valid",
            Self::Stale => "stale",
            Self::Missing => "missing",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DbKeyDetail {
    pub rel_path: String,
    pub status: String,
    pub required: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KeyCoverageReport {
    /// ready | partial | stale | missing
    pub key_state: String,
    pub readable: usize,
    pub missing_or_stale: usize,
    pub total: usize,
    pub optional_readable: usize,
    pub optional_total: usize,
    /// 当前账号在加密凭据库中是否存在已保存的微信数据库密钥（供前端精确决定是否显示「清除密钥」）
    #[serde(default)]
    pub has_stored_keys: bool,
    pub details: Vec<DbKeyDetail>,
}

impl KeyCoverageReport {
    pub fn is_ready(&self) -> bool {
        self.key_state == "ready"
    }
}

/// 缓存键只存密钥的 SHA-256 摘要，绝不在内存缓存中长期滞留明文 `key_hex`。
type VerifyCacheKey = (PathBuf, String, [u8; 32], KeyMode);

fn key_hex_digest(key_hex: &str) -> [u8; 32] {
    let digest = Sha256::digest(key_hex.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// 基于 `SecretVault` 的微信数据库密钥库（带进程内写锁与基于摘要的验证缓存）。
pub struct WeChatKeyStore {
    vault: Arc<SecretVault>,
    write_lock: Mutex<()>,
    verify_cache: RwLock<HashMap<VerifyCacheKey, bool>>,
}

impl WeChatKeyStore {
    pub fn new(vault: Arc<SecretVault>) -> Self {
        Self {
            vault,
            write_lock: Mutex::new(()),
            verify_cache: RwLock::new(HashMap::new()),
        }
    }

    fn vault_slot(wxid: &str) -> String {
        format!("wechat_db_keys:{}", wxid.trim())
    }

    pub fn load(&self, wxid: &str) -> Result<AccountKeyMap> {
        let slot = Self::vault_slot(wxid);
        let Some(raw) = self.vault.get_zeroizing(&slot)? else {
            return Ok(AccountKeyMap::empty(wxid));
        };
        let parsed: AccountKeyMap = serde_json::from_str(&raw)
            .map_err(|_| CoreError::msg("微信数据库密钥记录格式无效，请重新采集密钥"))?;
        if parsed.version != 1 || parsed.wxid != wxid {
            return Ok(AccountKeyMap::empty(wxid));
        }
        Ok(parsed)
    }

    fn save(&self, map: &AccountKeyMap) -> Result<()> {
        let slot = Self::vault_slot(&map.wxid);
        let json = Zeroizing::new(serde_json::to_string(map)?);
        self.vault.set(&slot, &json)
    }

    pub fn clear(&self, wxid: &str) -> Result<()> {
        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let slot = Self::vault_slot(wxid);
        self.vault.delete(&slot)?;
        self.verify_cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        Ok(())
    }

    /// 校验候选密钥与指定数据库第 1 页 HMAC，通过后合并写入加密凭据库（受 `write_lock` 串行保护）。
    pub fn merge_verified_key(
        &self,
        wxid: &str,
        db: &WeChatDb,
        key: &[u8; 32],
        hint: KeyMode,
    ) -> Result<bool> {
        let saved = self.merge_verified_keys(wxid, &[(db, key, hint)])?;
        Ok(saved > 0)
    }

    /// 批量校验并原子合并写入多个数据库密钥，仅执行一次 `SecretVault` 持久化，避免并发 Lost Update。
    pub fn merge_verified_keys(
        &self,
        wxid: &str,
        entries: &[(&WeChatDb, &[u8; 32], KeyMode)],
    ) -> Result<usize> {
        if entries.is_empty() {
            return Ok(0);
        }
        let mut verified = Vec::with_capacity(entries.len());
        for &(db, key, hint) in entries {
            let page = read_page(&db.abs_path)?;
            let Some(mode) = verify_page_key(&page, key, hint) else {
                continue;
            };
            let salt_hex = hex::encode(&page[..16]);
            let key_hex = Zeroizing::new(hex::encode(key));
            let digest = key_hex_digest(&key_hex);
            verified.push((db.rel_path.clone(), db.abs_path.clone(), salt_hex, key_hex, digest, mode));
        }
        if verified.is_empty() {
            return Ok(0);
        }

        let _guard = self.write_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut map = self.load(wxid)?;
        let ts = now_secs();
        let count = verified.len();
        let mut cache_updates = Vec::with_capacity(count);
        for (rel_path, abs_path, salt_hex, key_hex, digest, mode) in verified {
            map.keys.insert(
                rel_path,
                StoredDbKey {
                    key_hex: (*key_hex).clone(),
                    mode,
                    salt_hex: salt_hex.clone(),
                    verified_at: ts,
                },
            );
            cache_updates.push((abs_path, salt_hex, digest, mode));
        }
        map.updated_at = ts;
        self.save(&map)?;
        let mut cache = self.verify_cache.write().unwrap_or_else(|p| p.into_inner());
        for k in cache_updates {
            cache.insert(k, true);
        }
        Ok(count)
    }

    pub fn inspect_db_status(&self, db: &WeChatDb, map: &AccountKeyMap) -> Result<DbKeyStatus> {
        if db.is_plaintext {
            return Ok(DbKeyStatus::Plaintext);
        }
        let Some(stored) = map.keys.get(&db.rel_path) else {
            return Ok(DbKeyStatus::Missing);
        };
        let Some(current_salt) = db.salt_hex.as_deref() else {
            return Ok(DbKeyStatus::Missing);
        };
        if stored.salt_hex != current_salt {
            return Ok(DbKeyStatus::Stale);
        }
        let cache_key = (
            db.abs_path.clone(),
            current_salt.to_string(),
            key_hex_digest(&stored.key_hex),
            stored.mode,
        );
        if let Some(&cached_ok) = self
            .verify_cache
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&cache_key)
        {
            return Ok(if cached_ok {
                DbKeyStatus::Valid
            } else {
                DbKeyStatus::Stale
            });
        }
        let page = read_page(&db.abs_path)?;
        if page.starts_with(SQLITE_HEADER) {
            return Ok(DbKeyStatus::Plaintext);
        }
        let Ok(key_bytes) = stored.key_bytes() else {
            return Ok(DbKeyStatus::Stale);
        };
        let valid = verify_page_key(&page, &key_bytes, stored.mode) == Some(stored.mode);
        self.verify_cache
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(cache_key, valid);
        Ok(if valid {
            DbKeyStatus::Valid
        } else {
            DbKeyStatus::Stale
        })
    }

    pub fn inspect_coverage(&self, wxid: &str, dbs: &[WeChatDb]) -> Result<KeyCoverageReport> {
        let map = self.load(wxid)?;
        let mut readable = 0usize;
        let mut missing = 0usize;
        let mut stale = 0usize;
        let mut total = 0usize;
        let mut optional_readable = 0usize;
        let mut optional_total = 0usize;
        let mut details = Vec::with_capacity(dbs.len());

        for db in dbs {
            let status = match self.inspect_db_status(db, &map) {
                Ok(s) => s,
                Err(CoreError::Io(e)) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if db.required {
                total += 1;
                match status {
                    DbKeyStatus::Plaintext | DbKeyStatus::Valid => readable += 1,
                    DbKeyStatus::Stale => stale += 1,
                    DbKeyStatus::Missing => missing += 1,
                }
            } else {
                optional_total += 1;
                if status.is_readable() {
                    optional_readable += 1;
                }
            }
            details.push(DbKeyDetail {
                rel_path: db.rel_path.clone(),
                status: status.as_str().to_string(),
                required: db.required,
            });
        }

        let missing_or_stale = missing + stale;
        let key_state = if total == 0 {
            "missing"
        } else if missing_or_stale == 0 {
            "ready"
        } else if readable == 0 && stale > 0 && missing == 0 {
            "stale"
        } else if readable > 0 {
            "partial"
        } else if stale > 0 {
            "stale"
        } else {
            "missing"
        }
        .to_string();

        Ok(KeyCoverageReport {
            key_state,
            readable,
            missing_or_stale,
            total,
            optional_readable,
            optional_total,
            has_stored_keys: !map.keys.is_empty(),
            details,
        })
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
