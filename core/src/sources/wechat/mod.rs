//! 微信 4.x 本地 SQLCipher 只读数据源适配器：
//! 账号发现、SQLCipher 4 + WAL 解密快照、安全密钥库与进程密钥采集、`ChatSource` 契约实现。

pub mod account;
pub mod capture;
pub mod crypto;
pub mod image_dat;
pub mod keyscan;
pub mod keystore;
pub mod snapshot;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    chat::{
        ChatConversation, ChatSource, DEFAULT_WECHAT_SOURCE_ID, SourceCaps, SourceMeta,
        SourceSession,
    },
    error::{CoreError, Result},
    secrets::SecretVault,
};

use self::{
    account::{WeChatAccount, discover_accounts, resolve_account, scan_chat_databases},
    capture::{
        CaptureResult, capture_missing_keys, cleanup_capture_cache, is_wechat_running,
        platform_capture_hint,
    },
    image_dat::{ImageDecoder, prune_media_cache},
    keystore::{KeyCoverageReport, WeChatKeyStore},
    snapshot::WeChatSession,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeChatConfig {
    /// 可选：手动指定的微信 `xwechat_files` 目录或单个账号目录（留空自动发现）
    pub dir: String,
    /// 可选：指定微信账号目录名 / wxid（留空自动选最近活跃账号）
    pub wxid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WeChatKeyStatusView {
    pub detected: bool,
    pub account_dir: Option<String>,
    pub data_root: Option<String>,
    pub wxid: Option<String>,
    pub available_accounts: Vec<String>,
    pub wechat_running: bool,
    pub capture_hint: String,
    pub coverage: KeyCoverageReport,
    pub error: Option<String>,
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn cleanup_snapshots_in_dir(snapshots_dir: &Path) {
    let Ok(entries) = fs::read_dir(snapshots_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("wechat_") {
            if path.is_dir() {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

/// 微信 4.x 本地只读 SQLCipher 数据源。
pub struct WeChatSource {
    id: String,
    snapshots_dir: PathBuf,
    media_cache_dir: PathBuf,
    capture_cache_dir: PathBuf,
    keystore: Arc<WeChatKeyStore>,
    image_decoder: Arc<ImageDecoder>,
    config: RwLock<WeChatConfig>,
    config_gen: AtomicU64,
    resolved: Mutex<Option<WeChatAccount>>,
}

impl WeChatSource {
    pub fn new(
        id: impl Into<String>,
        data_dir: &Path,
        vault: Arc<SecretVault>,
        config: WeChatConfig,
    ) -> Result<Self> {
        let snapshots_dir = data_dir.join("snapshots");
        let media_cache_dir = data_dir.join("media_cache");
        let capture_cache_dir = data_dir.join("capture_cache");
        ensure_private_dir(&snapshots_dir)?;
        ensure_private_dir(&media_cache_dir)?;
        let audit_dir = snapshots_dir.join("audit");
        if audit_dir.exists() {
            let _ = ensure_private_dir(&audit_dir);
        }
        // 启动时立即清理异常退出可能残留的历史明文快照与 macOS 临时采集副本，并按 30 天 TTL 裁剪图片缓存
        cleanup_snapshots_in_dir(&snapshots_dir);
        cleanup_snapshots_in_dir(&audit_dir);
        cleanup_capture_cache(&capture_cache_dir);
        prune_media_cache(&media_cache_dir, 30 * 24 * 60 * 60);

        Ok(Self {
            id: id.into(),
            snapshots_dir,
            media_cache_dir,
            capture_cache_dir,
            keystore: Arc::new(WeChatKeyStore::new(vault)),
            image_decoder: Arc::new(ImageDecoder::new()),
            config: RwLock::new(config),
            config_gen: AtomicU64::new(0),
            resolved: Mutex::new(None),
        })
    }

    pub fn default_main(
        data_dir: &Path,
        vault: Arc<SecretVault>,
        dir: String,
        wxid: String,
    ) -> Result<Self> {
        Self::new(
            DEFAULT_WECHAT_SOURCE_ID,
            data_dir,
            vault,
            WeChatConfig { dir, wxid },
        )
    }

    pub fn keystore(&self) -> &Arc<WeChatKeyStore> {
        &self.keystore
    }

    pub fn update_config(&self, dir: String, wxid: String) {
        let next_dir = dir.trim().to_string();
        let next_wxid = wxid.trim().to_string();
        let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
        if cfg.dir != next_dir || cfg.wxid != next_wxid {
            cfg.dir = next_dir;
            cfg.wxid = next_wxid;
            self.config_gen.fetch_add(1, Ordering::SeqCst);
            *self.resolved.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
    }

    pub fn resolve_account(&self) -> Result<WeChatAccount> {
        let (gen_before, cfg) = {
            let guard = self.config.read().unwrap_or_else(|p| p.into_inner());
            (self.config_gen.load(Ordering::SeqCst), guard.clone())
        };
        // 复用已缓存的账号解析结果，避免每 5 秒轮询反复全盘扫描 xwechat_files
        {
            let cached = self.resolved.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(ref acc) = *cached {
                if acc.storage_dir.is_dir() {
                    return Ok(acc.clone());
                }
            }
        }
        let resolved = resolve_account(&cfg.dir, &cfg.wxid)?;
        let _guard = self.config.read().unwrap_or_else(|p| p.into_inner());
        if self.config_gen.load(Ordering::SeqCst) == gen_before {
            *self.resolved.lock().unwrap_or_else(|p| p.into_inner()) = Some(resolved.clone());
        }
        Ok(resolved)
    }

    /// 轻量版密钥状态检查（供 `bootstrap`/`source_status`/`poll` 高频调用）：
    /// 复用缓存账号且**不派生 `/bin/ps` 或 Windows 进程快照**，避免单周期重复子进程与磁盘扫描风暴。
    pub fn inspect_key_status_light(&self) -> WeChatKeyStatusView {
        self.inspect_key_status_inner(false)
    }

    /// 完整密钥状态检查（供设置页 `source.keyStatus` RPC 调用）：包含候选账号发现与微信进程运行状态。
    pub fn inspect_key_status(&self) -> WeChatKeyStatusView {
        self.inspect_key_status_inner(true)
    }

    fn inspect_key_status_inner(&self, include_runtime_probe: bool) -> WeChatKeyStatusView {
        let cfg = self.config.read().unwrap_or_else(|p| p.into_inner()).clone();
        let (available_accounts, running) = if include_runtime_probe {
            let explicit_dir = (!cfg.dir.trim().is_empty()).then(|| PathBuf::from(cfg.dir.trim()));
            let list = discover_accounts(explicit_dir.as_deref())
                .into_iter()
                .map(|a| a.wxid)
                .collect();
            (list, is_wechat_running())
        } else {
            (Vec::new(), false)
        };
        let hint = platform_capture_hint().to_string();

        match self.resolve_account() {
            Ok(account) => match scan_chat_databases(&account) {
                Ok(dbs) => match self.keystore.inspect_coverage(&account.wxid, &dbs) {
                    Ok(coverage) => WeChatKeyStatusView {
                        detected: true,
                        account_dir: Some(account.account_dir.to_string_lossy().to_string()),
                        data_root: Some(account.data_root.to_string_lossy().to_string()),
                        wxid: Some(account.wxid),
                        available_accounts,
                        wechat_running: running,
                        capture_hint: hint,
                        coverage,
                        error: None,
                    },
                    Err(err) => WeChatKeyStatusView {
                        detected: true,
                        account_dir: Some(account.account_dir.to_string_lossy().to_string()),
                        data_root: Some(account.data_root.to_string_lossy().to_string()),
                        wxid: Some(account.wxid),
                        available_accounts,
                        wechat_running: running,
                        capture_hint: hint,
                        coverage: KeyCoverageReport::default(),
                        error: Some(err.to_string()),
                    },
                },
                Err(err) => WeChatKeyStatusView {
                    detected: true,
                    account_dir: Some(account.account_dir.to_string_lossy().to_string()),
                    data_root: Some(account.data_root.to_string_lossy().to_string()),
                    wxid: Some(account.wxid),
                    available_accounts,
                    wechat_running: running,
                    capture_hint: hint,
                    coverage: KeyCoverageReport::default(),
                    error: Some(err.to_string()),
                },
            },
            Err(err) => WeChatKeyStatusView {
                detected: false,
                account_dir: None,
                data_root: None,
                wxid: None,
                available_accounts,
                wechat_running: running,
                capture_hint: hint,
                coverage: KeyCoverageReport::default(),
                error: Some(err.to_string()),
            },
        }
    }

    /// 显式执行本机微信数据库密钥采集，并将经 HMAC 验证的密钥加密保存到 `SecretVault`。
    pub fn capture_keys(
        &self,
        timeout_secs: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<CaptureResult> {
        let account = self.resolve_account()?;
        let dbs = scan_chat_databases(&account)?;
        if dbs.is_empty() {
            return Err(CoreError::msg(
                "在微信账号目录中未找到聊天数据库（db_storage/contact、session、message）",
            ));
        }
        let timeout = Duration::from_secs(timeout_secs.clamp(10, 300));
        capture_missing_keys(
            &account,
            &dbs,
            &self.keystore,
            &self.capture_cache_dir,
            timeout,
            cancel,
        )
    }

    pub fn clear_keys(&self) -> Result<()> {
        let account = self.resolve_account()?;
        self.keystore.clear(&account.wxid)
    }

    fn compute_fingerprint(account: &WeChatAccount, dbs: &[account::WeChatDb], key_ts: u64) -> String {
        let mut hash = Sha256::new();
        hash.update(account.wxid.as_bytes());
        hash.update(key_ts.to_le_bytes());
        for db in dbs {
            hash.update(db.rel_path.as_bytes());
            hash.update([0]);
            hash.update(db.size_bytes.to_le_bytes());
            hash.update(db.mtime_nanos.to_le_bytes());
            hash.update(db.wal_size_bytes.unwrap_or(0).to_le_bytes());
            hash.update(db.wal_mtime_nanos.unwrap_or(0).to_le_bytes());
            if let Some(ref salt) = db.salt_hex {
                hash.update(salt.as_bytes());
            }
        }
        hex::encode(hash.finalize())
    }

    fn open_in_dir(&self, out_dir: &Path) -> Result<Box<dyn SourceSession + '_>> {
        let account = self.resolve_account()?;
        let dbs = scan_chat_databases(&account)?;
        let coverage = self.keystore.inspect_coverage(&account.wxid, &dbs)?;
        if !coverage.is_ready() {
            return Err(CoreError::msg(format!(
                "微信数据库密钥尚未就绪（{}，核心库 {}/{} 可读），请前往「设置 → 微信数据源」点击「采集微信密钥」",
                coverage.key_state, coverage.readable, coverage.total
            )));
        }
        let key_map = self.keystore.load(&account.wxid)?;
        let session = WeChatSession::open(
            self.id.clone(),
            account,
            &dbs,
            &key_map,
            out_dir,
            self.media_cache_dir.clone(),
            self.image_decoder.clone(),
        )?;
        Ok(Box::new(session))
    }
}

impl ChatSource for WeChatSource {
    fn id(&self) -> &str {
        &self.id
    }

    fn platform(&self) -> &str {
        "wechat"
    }

    fn platform_label(&self) -> &str {
        "微信"
    }

    fn capabilities(&self) -> SourceCaps {
        SourceCaps {
            recall_lookup: true,
            history_query: true,
            images: true,
            mentions_me: true,
            quote_ref: true,
            participant_aliases: true,
        }
    }

    fn inspect_fingerprint(&self) -> Result<(SourceMeta, Option<String>)> {
        let account = self.resolve_account()?;
        let dbs = scan_chat_databases(&account)?;
        let coverage = self.keystore.inspect_coverage(&account.wxid, &dbs)?;
        if !coverage.is_ready() {
            return Err(CoreError::msg(format!(
                "微信数据库密钥尚未就绪（核心库 {}/{} 可读），请前往「设置 → 微信数据源」点击「采集微信密钥」",
                coverage.readable, coverage.total
            )));
        }
        let key_map = self.keystore.load(&account.wxid)?;
        let fp = Self::compute_fingerprint(&account, &dbs, key_map.updated_at);
        let meta = SourceMeta {
            configured: true,
            dir: Some(account.account_dir.to_string_lossy().to_string()),
            version: Some("4.x".to_string()),
            uid: Some(account.wxid),
        };
        Ok((meta, Some(fp)))
    }

    fn open(&self) -> Result<Box<dyn SourceSession + '_>> {
        self.open_in_dir(&self.snapshots_dir)
    }

    fn open_for_audit(&self) -> Result<Box<dyn SourceSession + '_>> {
        self.open_in_dir(&self.snapshots_dir.join("audit"))
    }

    fn list_conversations_only(&self) -> Result<(SourceMeta, Vec<ChatConversation>)> {
        let account = self.resolve_account()?;
        let dbs = scan_chat_databases(&account)?;
        let key_map = self.keystore.load(&account.wxid)?;
        for needed in ["contact/contact.db", "session/session.db"] {
            if let Some(db) = dbs.iter().find(|d| d.rel_path == needed) {
                let readable = self
                    .keystore
                    .inspect_db_status(db, &key_map)?
                    .is_readable();
                if !readable {
                    return Err(CoreError::msg(
                        "微信数据库密钥尚未就绪，请先前往「设置 → 微信数据源」点击「采集微信密钥」",
                    ));
                }
            }
        }
        let conversations = WeChatSession::list_conversations_only(
            &self.id,
            &account,
            &dbs,
            &key_map,
            &self.snapshots_dir,
        )?;
        let meta = SourceMeta {
            configured: true,
            dir: Some(account.account_dir.to_string_lossy().to_string()),
            version: Some("4.x".to_string()),
            uid: Some(account.wxid),
        };
        Ok((meta, conversations))
    }

    fn allowed_image_roots(&self) -> Vec<PathBuf> {
        fs::canonicalize(&self.media_cache_dir)
            .map(|p| vec![p])
            .unwrap_or_else(|_| vec![self.media_cache_dir.clone()])
    }

    fn cleanup(&self) {
        cleanup_snapshots_in_dir(&self.snapshots_dir);
        cleanup_snapshots_in_dir(&self.snapshots_dir.join("audit"));
        cleanup_capture_cache(&self.capture_cache_dir);
        prune_media_cache(&self.media_cache_dir, 30 * 24 * 60 * 60);
    }
}
