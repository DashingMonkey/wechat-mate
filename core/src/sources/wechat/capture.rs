//! 微信 4.x 本地数据库密钥采集（原生实现，无需外部子进程）：
//! - Windows：只读扫描运行中微信进程内存（`Weixin.exe` / `WeChat.exe` / `WeChatAppEx.exe`），
//!   支持 4.1+ `WCDB Config.Cipher` XOR 混淆与明文 `x'<hex>'`，无需退出微信；
//! - macOS：通过内置编译的 `wechat_key_dumper.dylib` 对临时重签名副本做 `DYLD_INSERT_LIBRARIES` 采集
//!   （要求先退出原微信客户端，采集完成后自动关闭临时副本）；
//! - Linux：只读扫描当前用户拥有的微信进程 `/proc/<pid>/mem`。

use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::{
    account::{WeChatAccount, WeChatDb},
    keystore::{KeyCoverageReport, WeChatKeyStore},
};
use crate::error::Result;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureResult {
    pub wxid: String,
    pub captured: usize,
    pub pending_required: usize,
    pub pending_optional: usize,
    pub timed_out: bool,
    pub coverage: KeyCoverageReport,
    pub message: String,
}

pub fn platform_capture_hint() -> &'static str {
    #[cfg(windows)]
    {
        "保持微信桌面端处于登录状态，点击「采集微信密钥」即可只读扫描当前微信进程并加密保存密钥（无需退出微信）。"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS 采集密钥前请先完全退出微信（⌘Q），点击「采集微信密钥」后将启动临时微信副本，请在弹出窗口中登录一次完成采集。"
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        "保持微信桌面端处于登录状态，点击「采集微信密钥」将扫描当前用户微信进程内存并加密保存密钥。"
    }
}

pub fn is_wechat_running() -> bool {
    platform_impl::is_wechat_running()
}

/// 清理 macOS 密钥采集期间可能残留的临时重签名副本或缓存目录。
pub fn cleanup_capture_cache(cache_dir: &Path) {
    if cache_dir.exists() {
        let _ = std::fs::remove_dir_all(cache_dir);
    }
}

pub fn capture_missing_keys(
    account: &WeChatAccount,
    dbs: &[WeChatDb],
    keystore: &WeChatKeyStore,
    cache_dir: &Path,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<CaptureResult> {
    let initial = keystore.inspect_coverage(&account.wxid, dbs)?;
    let map = keystore.load(&account.wxid)?;
    let targets: Vec<&WeChatDb> = dbs
        .iter()
        .filter(|db| {
            !db.is_plaintext
                && db.size_bytes >= 4096
                && !keystore
                    .inspect_db_status(db, &map)
                    .map(|s| s.is_readable())
                    .unwrap_or(false)
        })
        .collect();

    if targets.is_empty() {
        return Ok(CaptureResult {
            wxid: account.wxid.clone(),
            captured: 0,
            pending_required: 0,
            pending_optional: 0,
            timed_out: false,
            coverage: initial,
            message: "全部微信数据库密钥均已就绪，无需重复采集".to_string(),
        });
    }

    let summary =
        platform_impl::capture_keys(account, &targets, keystore, cache_dir, timeout, cancel)?;
    let coverage = keystore.inspect_coverage(&account.wxid, dbs)?;
    let pending_required = coverage.missing_or_stale;
    let pending_optional = coverage
        .optional_total
        .saturating_sub(coverage.optional_readable);

    let message = if coverage.is_ready() {
        if summary.captured > 0 {
            format!(
                "已成功采集 {} 个微信数据库密钥，聊天核心库（{}/{}）全部就绪",
                summary.captured, coverage.readable, coverage.total
            )
        } else {
            format!(
                "聊天核心库（{}/{}）密钥已就绪",
                coverage.readable, coverage.total
            )
        }
    } else if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        format!(
            "密钥采集已取消（已捕获 {} 个，仍有 {} 个核心库缺少有效密钥）",
            summary.captured, pending_required
        )
    } else if summary.timed_out {
        format!(
            "密钥采集超时（已捕获 {} 个，核心库 {}/{} 可读；请确认微信已登录并打开过聊天窗口后重试）",
            summary.captured, coverage.readable, coverage.total
        )
    } else {
        format!(
            "已捕获 {} 个密钥，核心库 {}/{} 可读（仍有 {} 个核心库尚未采集到，请先在微信中打开几个聊天后重试）",
            summary.captured, coverage.readable, coverage.total, pending_required
        )
    };

    Ok(CaptureResult {
        wxid: account.wxid.clone(),
        captured: summary.captured,
        pending_required,
        pending_optional,
        timed_out: summary.timed_out,
        coverage,
        message,
    })
}

struct PlatformCaptureSummary {
    captured: usize,
    timed_out: bool,
}

#[cfg(windows)]
mod platform_impl {
    use super::*;
    use crate::error::CoreError;
    use crate::sources::wechat::keyscan::{
        MultiTargetMatcher, extract_config_cipher_candidates, extract_key_candidates,
    };
    use std::collections::{BTreeMap, HashSet};
    use std::ffi::c_void;
    use std::thread;
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };
    use zeroize::Zeroizing;

    #[cfg(target_pointer_width = "64")]
    const MAX_USER_ADDRESS: usize = 0x0000_7FFF_FFFF_FFFF;
    #[cfg(target_pointer_width = "32")]
    const MAX_USER_ADDRESS: usize = 0x7FFF_FFFF;
    const CHUNK_SIZE: usize = 1024 * 1024;
    const OVERLAP: usize = 256;
    const MAX_REGION_SIZE: usize = 1024 * 1024 * 1024;

    const CONFIG_CIPHER_NAME: &[u8] = b"com.Tencent.WCDB.Config.Cipher";
    const CONFIG_CIPHER_XOR_MASK: [u8; 32] = [
        0xd2, 0xc7, 0x44, 0x24, 0x58, 0x02, 0x00, 0x00, 0x00, 0x48, 0x89, 0x44, 0x24, 0x50, 0x48,
        0x8b, 0x45, 0x00, 0x48, 0x84, 0x4c, 0x24, 0x48, 0x48, 0x89, 0x44, 0x25, 0x40, 0x48, 0x58,
        0x4c, 0x24,
    ];
    const CONFIG_CIPHER_BLOB_MAX: usize = 1024;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !is_invalid_handle(self.0) {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn is_invalid_handle(handle: HANDLE) -> bool {
        let raw = handle as usize;
        raw == 0 || raw == usize::MAX
    }

    fn wechat_process_priority(name: &str) -> Option<u8> {
        let stem = name
            .trim()
            .to_ascii_lowercase()
            .trim_end_matches(".exe")
            .to_string();
        match stem.as_str() {
            "weixin" | "wechat" => Some(0),
            "wechatplayer" => Some(1),
            "wechatappex" => Some(2),
            _ => None,
        }
    }

    /// 返回微信进程 PID 列表，主进程（`Weixin.exe`/`WeChat.exe`）严格排在小程序渲染进程之前，避免被大内存子进程拖超时。
    fn wechat_pids() -> Vec<u32> {
        let mut entries: Vec<(u8, u32)> = Vec::new();
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if is_invalid_handle(snapshot) {
                return Vec::new();
            }
            let _guard = HandleGuard(snapshot);
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snapshot, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    if let Some(prio) = wechat_process_priority(&name) {
                        entries.push((prio, entry.th32ProcessID));
                    }
                    if Process32NextW(snapshot, &mut entry) == 0 {
                        break;
                    }
                }
            }
        }
        entries.sort_unstable();
        entries.dedup_by_key(|(_, pid)| *pid);
        entries.into_iter().map(|(_, pid)| pid).collect()
    }

    pub fn is_wechat_running() -> bool {
        !wechat_pids().is_empty()
    }

    fn open_process_for_read(pid: u32) -> Result<HANDLE> {
        let mut handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
        if is_invalid_handle(handle) {
            handle =
                unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) };
        }
        if is_invalid_handle(handle) {
            return Err(CoreError::msg(format!(
                "无法只读打开微信进程（pid={pid}），请确认权限充足"
            )));
        }
        Ok(handle)
    }

    fn is_readable_protection(protect: u32) -> bool {
        if protect & PAGE_GUARD != 0 {
            return false;
        }
        let page = protect & 0xFF;
        matches!(
            page,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn is_writable_heap_protection(protect: u32) -> bool {
        if protect & PAGE_GUARD != 0 {
            return false;
        }
        let page = protect & 0xFF;
        matches!(
            page,
            PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        )
    }

    fn visit_readable_chunks(
        handle: HANDLE,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
        writable_heap_only: bool,
        mut visit: impl FnMut(usize, &[u8]) -> bool,
        carry: usize,
    ) {
        let mut buffer = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        let mut address: usize = 0;
        let mut pending: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut pending_base: usize = 0;
        while address <= MAX_USER_ADDRESS {
            if Instant::now() >= deadline || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return;
            }
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            let queried = unsafe {
                VirtualQueryEx(
                    handle,
                    address as *const c_void,
                    &mut info,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if queried == 0 {
                break;
            }
            let base = info.BaseAddress as usize;
            let size = info.RegionSize;
            let Some(next) = base.checked_add(size) else {
                break;
            };
            let next = next.max(address + 1);

            let region_ok = if writable_heap_only {
                info.State == MEM_COMMIT
                    && info.Type != MEM_IMAGE
                    && is_writable_heap_protection(info.Protect)
            } else {
                info.State == MEM_COMMIT && is_readable_protection(info.Protect)
            };

            if region_ok && size > 0 && size <= MAX_REGION_SIZE {
                let end = (base + size).min(MAX_USER_ADDRESS + 1);
                let mut offset = base;
                while offset < end {
                    if Instant::now() >= deadline
                        || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                    {
                        return;
                    }
                    let wanted = (end - offset).min(buffer.len());
                    let mut read = 0usize;
                    let ok = unsafe {
                        ReadProcessMemory(
                            handle,
                            offset as *const c_void,
                            buffer.as_mut_ptr() as *mut c_void,
                            wanted,
                            &mut read,
                        )
                    };
                    if ok == 0 || read == 0 {
                        break;
                    }
                    if pending.is_empty() {
                        pending_base = offset;
                    }
                    pending.extend_from_slice(&buffer[..read]);
                    if !visit(pending_base, &pending) {
                        return;
                    }
                    if pending.len() > carry {
                        let drop_n = pending.len() - carry;
                        pending.drain(..drop_n);
                        pending_base += drop_n;
                    }
                    offset += read;
                }
                pending.clear();
            }
            address = next;
        }
    }

    fn read_remote(handle: HANDLE, base: usize, size: usize) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; size];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                base as *const c_void,
                buf.as_mut_ptr() as *mut c_void,
                size,
                &mut read,
            )
        };
        if ok == 0 || read != size {
            return None;
        }
        Some(buf)
    }

    fn remote_u64(data: &[u8], offset: usize) -> u64 {
        if offset + 8 > data.len() {
            return 0;
        }
        u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
    }

    fn persist_hits(
        keystore: &WeChatKeyStore,
        wxid: &str,
        db_map: &BTreeMap<&str, &WeChatDb>,
        hits: Vec<(String, Zeroizing<[u8; 32]>, crate::sources::wechat::crypto::KeyMode)>,
        captured: &mut usize,
    ) -> Result<()> {
        let mut batch = Vec::with_capacity(hits.len());
        for (rel, key, mode) in &hits {
            if let Some(&db) = db_map.get(rel.as_str()) {
                batch.push((db, &**key, *mode));
            }
        }
        *captured += keystore.merge_verified_keys(wxid, &batch)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_pid_config_cipher(
        handle: HANDLE,
        matcher: &mut MultiTargetMatcher,
        keystore: &WeChatKeyStore,
        wxid: &str,
        db_map: &BTreeMap<&str, &WeChatDb>,
        captured: &mut usize,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let mut needle_addrs: HashSet<u64> = HashSet::new();
        visit_readable_chunks(
            handle,
            deadline,
            cancel,
            false,
            |base, data| {
                if data.len() < CONFIG_CIPHER_NAME.len() {
                    return true;
                }
                let mut pos = data
                    .windows(CONFIG_CIPHER_NAME.len())
                    .position(|w| w == CONFIG_CIPHER_NAME);
                while let Some(p) = pos {
                    needle_addrs.insert((base + p) as u64);
                    pos = data[p + 1..]
                        .windows(CONFIG_CIPHER_NAME.len())
                        .position(|w| w == CONFIG_CIPHER_NAME)
                        .map(|rp| p + 1 + rp);
                }
                true
            },
            CONFIG_CIPHER_NAME.len() - 1,
        );
        if needle_addrs.is_empty() {
            return Ok(());
        }

        let mut seen_blobs: HashSet<Vec<u8>> = HashSet::new();
        let mut persist_err: Option<CoreError> = None;
        // 指针结构位于可写堆页且按指针宽度对齐，跳过只读代码镜像并按 8 字节步进扫描，性能提升一个数量级
        visit_readable_chunks(
            handle,
            deadline,
            cancel,
            true,
            |base, data| {
                if matcher.is_empty() || persist_err.is_some() || data.len() < 16 {
                    return false;
                }
                let align = std::mem::size_of::<u64>();
                let start_off = (align - (base % align)) % align;
                let mut off = start_off;
                while off + 16 <= data.len() {
                    let ptr = remote_u64(data, off);
                    off += align;
                    if !needle_addrs.contains(&ptr) {
                        continue;
                    }
                    let cur = off - align;
                    if remote_u64(data, cur + 8) != CONFIG_CIPHER_NAME.len() as u64 {
                        continue;
                    }
                    let qaddr = base + cur;
                    let Some(node) = read_remote(handle, qaddr.saturating_sub(0x10), 0x50) else {
                        continue;
                    };
                    if remote_u64(&node, 0x18) != CONFIG_CIPHER_NAME.len() as u64 {
                        continue;
                    }
                    let config_ptr = remote_u64(&node, 0x28) as usize;
                    if !(0x10000..MAX_USER_ADDRESS).contains(&config_ptr) {
                        continue;
                    }
                    let Some(obj) = read_remote(handle, config_ptr + 0x88, 0x28) else {
                        continue;
                    };
                    let data_ptr = remote_u64(&obj, 0x8) as usize;
                    let data_len = remote_u64(&obj, 0x10) as usize;
                    if data_len == 0
                        || data_len > CONFIG_CIPHER_BLOB_MAX
                        || !(0x10000..MAX_USER_ADDRESS).contains(&data_ptr)
                    {
                        continue;
                    }
                    let Some(blob) = read_remote(handle, data_ptr, data_len) else {
                        continue;
                    };
                    if !seen_blobs.insert(blob.clone()) {
                        continue;
                    }
                    for cand in extract_config_cipher_candidates(&blob, &CONFIG_CIPHER_XOR_MASK) {
                        let hits = matcher.try_candidate(&cand);
                        if !hits.is_empty() {
                            if let Err(err) =
                                persist_hits(keystore, wxid, db_map, hits, captured)
                            {
                                persist_err = Some(err);
                                return false;
                            }
                            if matcher.is_empty() {
                                return false;
                            }
                        }
                    }
                }
                true
            },
            16,
        );
        if let Some(err) = persist_err {
            return Err(err);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_pid_plain(
        handle: HANDLE,
        matcher: &mut MultiTargetMatcher,
        keystore: &WeChatKeyStore,
        wxid: &str,
        db_map: &BTreeMap<&str, &WeChatDb>,
        captured: &mut usize,
        deadline: Instant,
        cancel: Option<&AtomicBool>,
    ) -> Result<()> {
        let mut persist_err: Option<CoreError> = None;
        visit_readable_chunks(
            handle,
            deadline,
            cancel,
            true,
            |_base, data| {
                if matcher.is_empty() || persist_err.is_some() {
                    return false;
                }
                for cand in extract_key_candidates(data) {
                    let hits = matcher.try_candidate(&cand);
                    if !hits.is_empty() {
                        if let Err(err) = persist_hits(keystore, wxid, db_map, hits, captured) {
                            persist_err = Some(err);
                            return false;
                        }
                        if matcher.is_empty() {
                            return false;
                        }
                    }
                }
                true
            },
            OVERLAP,
        );
        if let Some(err) = persist_err {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn capture_keys(
        account: &WeChatAccount,
        targets: &[&WeChatDb],
        keystore: &WeChatKeyStore,
        _cache_dir: &Path,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<PlatformCaptureSummary> {
        let pids = wechat_pids();
        if pids.is_empty() {
            return Err(CoreError::msg(
                "未检测到运行中的微信桌面端，请先启动并登录微信后再点击「采集微信密钥」",
            ));
        }
        let mut matcher = MultiTargetMatcher::from_dbs(targets)?;
        if matcher.is_empty() {
            return Ok(PlatformCaptureSummary {
                captured: 0,
                timed_out: false,
            });
        }
        let db_map: BTreeMap<&str, &WeChatDb> = targets
            .iter()
            .copied()
            .map(|d| (d.rel_path.as_str(), d))
            .collect();
        let deadline = Instant::now() + timeout;
        let mut captured = 0usize;
        let mut timed_out = false;

        loop {
            let current_pids = wechat_pids();
            if current_pids.is_empty() {
                break;
            }
            let mut opened_any = false;
            let mut last_open_err: Option<CoreError> = None;

            for pid in current_pids {
                if matcher.is_empty()
                    || Instant::now() >= deadline
                    || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                {
                    break;
                }
                let handle = match open_process_for_read(pid) {
                    Ok(h) => {
                        opened_any = true;
                        h
                    }
                    Err(err) => {
                        last_open_err = Some(err);
                        continue;
                    }
                };
                let _guard = HandleGuard(handle);

                scan_pid_config_cipher(
                    handle,
                    &mut matcher,
                    keystore,
                    &account.wxid,
                    &db_map,
                    &mut captured,
                    deadline,
                    cancel,
                )?;
                if matcher.is_empty()
                    || Instant::now() >= deadline
                    || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                {
                    break;
                }
                scan_pid_plain(
                    handle,
                    &mut matcher,
                    keystore,
                    &account.wxid,
                    &db_map,
                    &mut captured,
                    deadline,
                    cancel,
                )?;
            }

            if !opened_any {
                return Err(last_open_err.unwrap_or_else(|| {
                    CoreError::msg(
                        "无法只读打开任何微信进程（请确认未以更高权限运行微信，且未被安全软件拦截）",
                    )
                }));
            }

            // 所有必需聊天库均已采齐后，完成本轮所有 PID 扫描即可快速结束，不必干等可选资源库超时
            if matcher.is_empty() || matcher.remaining_required_len() == 0 {
                break;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            thread::sleep(Duration::from_millis(800));
        }

        Ok(PlatformCaptureSummary {
            captured,
            timed_out,
        })
    }
}

#[cfg(target_os = "macos")]
mod platform_impl {
    use super::*;
    use crate::error::CoreError;
    use crate::sources::wechat::crypto::KeyMode;
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions};
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::thread;
    use std::time::Instant;
    use tempfile::NamedTempFile;
    use zeroize::Zeroizing;

    static KEY_DUMPER_DYLIB: &[u8] = include_bytes!(env!("WECHAT_KEY_DUMPER_DYLIB_PATH"));

    fn default_wechat_app() -> PathBuf {
        let mut candidates = vec![
            PathBuf::from("/Applications/WeChat.app"),
            PathBuf::from("/Applications/微信.app"),
        ];
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join("Applications/WeChat.app"));
            candidates.push(home.join("Applications/微信.app"));
        }
        candidates
            .into_iter()
            .find(|p| p.is_dir())
            .unwrap_or_else(|| PathBuf::from("/Applications/WeChat.app"))
    }

    fn wechat_is_running_app(wechat_app: &Path, extra_app: Option<&Path>) -> bool {
        let mut needles = vec![
            format!("{}/", wechat_app.display()),
            format!("{}/Contents/", wechat_app.display()),
        ];
        if let Some(extra) = extra_app {
            needles.push(format!("{}/", extra.display()));
            needles.push(format!("{}/Contents/", extra.display()));
        }
        let Ok(out) = Command::new("/bin/ps").args(["-A", "-o", "args="]).output() else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .any(|line| needles.iter().any(|n| line.contains(n)))
    }

    pub fn is_wechat_running() -> bool {
        let app = default_wechat_app();
        app.is_dir() && wechat_is_running_app(&app, None)
    }

    fn codesign_is_adhoc(app_path: &Path) -> bool {
        let Ok(out) = Command::new("/usr/bin/codesign")
            .arg("-dvv")
            .arg(app_path)
            .output()
        else {
            return false;
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        text.contains("Signature=adhoc")
    }

    /// 临时重签名 WeChat.app 副本守卫：退出采集（无论成功、超时、取消或报错）后立即删除弱签名副本，不在磁盘长期滞留。
    struct TempAppCopyGuard {
        path: Option<PathBuf>,
    }
    impl Drop for TempAppCopyGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.path {
                let _ = fs::remove_dir_all(p);
            }
        }
    }

    /// 含明文密钥的临时文件守卫：退出前先用零字节覆写文件内容再删除。
    struct SensitiveFileGuard {
        path: PathBuf,
    }
    impl Drop for SensitiveFileGuard {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.path) {
                if meta.is_file() && meta.len() > 0 {
                    if let Ok(mut f) = OpenOptions::new().write(true).open(&self.path) {
                        let zeros = vec![0u8; (meta.len() as usize).min(1024 * 1024)];
                        let _ = f.seek(SeekFrom::Start(0));
                        let _ = f.write_all(&zeros);
                        let _ = f.sync_all();
                    }
                }
            }
            let _ = fs::remove_file(&self.path);
        }
    }

    fn ensure_runnable_copy(
        src_app: &Path,
        cache_dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<(PathBuf, TempAppCopyGuard)> {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::cancelled());
        }
        if codesign_is_adhoc(src_app) {
            return Ok((src_app.to_path_buf(), TempAppCopyGuard { path: None }));
        }
        fs::create_dir_all(cache_dir)?;
        let _ = fs::set_permissions(cache_dir, fs::Permissions::from_mode(0o700));
        let nonce = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let temp_root = cache_dir.join(format!("app_{nonce}"));
        fs::create_dir_all(&temp_root)?;
        let _ = fs::set_permissions(&temp_root, fs::Permissions::from_mode(0o700));
        let guard = TempAppCopyGuard {
            path: Some(temp_root.clone()),
        };
        let cache_app = temp_root.join("WeChat.app");

        let status = Command::new("/bin/cp")
            .arg("-R")
            .arg(src_app)
            .arg(&cache_app)
            .status()
            .map_err(|e| CoreError::msg(format!("复制 WeChat.app 失败：{e}")))?;
        if !status.success() {
            return Err(CoreError::msg("复制 WeChat.app 到私有缓存失败"));
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::cancelled());
        }
        let _ = Command::new("/usr/bin/xattr")
            .arg("-cr")
            .arg(&cache_app)
            .status();
        let status = Command::new("/usr/bin/codesign")
            .args(["--force", "--deep", "--sign", "-"])
            .arg(&cache_app)
            .status()
            .map_err(|e| CoreError::msg(format!("ad-hoc 重签名失败：{e}")))?;
        if !status.success() {
            return Err(CoreError::msg(
                "WeChat 临时副本 ad-hoc 重签名失败（请确认已安装 Xcode Command Line Tools）",
            ));
        }
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(CoreError::cancelled());
        }
        Ok((cache_app, guard))
    }

    fn create_private_file(path: &Path, contents: &[u8]) -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        file.write_all(contents)?;
        file.flush()?;
        Ok(())
    }

    fn parse_key_line(line: &str) -> Option<(&str, KeyMode, Zeroizing<[u8; 32]>)> {
        let mut parts = line.trim_end_matches(['\r', '\n']).split('\t');
        let rel = parts.next()?;
        let mode = match parts.next()? {
            "raw" => KeyMode::Raw,
            "passphrase" => KeyMode::Passphrase,
            _ => return None,
        };
        let key_hex = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(key_hex, key.as_mut()).ok()?;
        Some((rel, mode, key))
    }

    struct ChildGuard {
        child: Child,
        terminated: bool,
    }
    impl ChildGuard {
        fn new(child: Child) -> Self {
            Self {
                child,
                terminated: false,
            }
        }
        fn has_exited(&mut self) -> bool {
            self.child.try_wait().ok().flatten().is_some()
        }
        fn terminate(&mut self) {
            if self.terminated {
                return;
            }
            self.terminated = true;
            let _ = Command::new("/bin/kill")
                .arg("-TERM")
                .arg(self.child.id().to_string())
                .status();
            for _ in 0..10 {
                if self.child.try_wait().ok().flatten().is_some() {
                    return;
                }
                thread::sleep(Duration::from_millis(250));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            self.terminate();
        }
    }

    pub(super) fn capture_keys(
        account: &WeChatAccount,
        targets: &[&WeChatDb],
        keystore: &WeChatKeyStore,
        cache_dir: &Path,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<PlatformCaptureSummary> {
        let wechat_app = default_wechat_app();
        if !wechat_app.is_dir() {
            return Err(CoreError::msg(format!(
                "未找到微信客户端：{}",
                wechat_app.display()
            )));
        }
        if wechat_is_running_app(&wechat_app, Some(cache_dir)) {
            return Err(CoreError::msg(
                "检测到微信（或历史采集副本）正在运行：macOS 采集密钥前请先完全退出微信（⌘Q），然后重新点击「采集微信密钥」",
            ));
        }

        let mut pending: BTreeMap<&str, &WeChatDb> = targets
            .iter()
            .copied()
            .filter(|db| !db.is_plaintext && db.salt_hex.is_some())
            .map(|db| (db.rel_path.as_str(), db))
            .collect();
        if pending.is_empty() {
            return Ok(PlatformCaptureSummary {
                captured: 0,
                timed_out: false,
            });
        }

        let work_dir = tempfile::Builder::new()
            .prefix("wechatmate_keycap_")
            .tempdir()?;
        fs::set_permissions(work_dir.path(), fs::Permissions::from_mode(0o700))?;

        let manifest_path = work_dir.path().join("manifest.tsv");
        let mut manifest = String::new();
        for db in pending.values() {
            if let Some(salt_hex) = &db.salt_hex {
                manifest.push_str(salt_hex);
                manifest.push('\t');
                manifest.push_str(&db.rel_path);
                manifest.push('\n');
            }
        }
        create_private_file(&manifest_path, manifest.as_bytes())?;

        let keys_out_path = work_dir.path().join("keys.tsv");
        create_private_file(&keys_out_path, b"")?;
        let _keys_file_guard = SensitiveFileGuard {
            path: keys_out_path.clone(),
        };

        let log_path = work_dir.path().join("capture.log");
        create_private_file(&log_path, b"")?;

        let mut dylib_file: NamedTempFile = tempfile::Builder::new()
            .prefix("wechatmate_key_dumper_")
            .suffix(".dylib")
            .tempfile()?;
        dylib_file.write_all(KEY_DUMPER_DYLIB)?;
        dylib_file.flush()?;

        // 注意守卫声明顺序：_app_copy_guard 先声明（后释放），guard（子进程）后声明（先终止），
        // 确保先杀掉临时 WeChat 进程再删除临时重签名副本。
        let (run_app, _app_copy_guard) = ensure_runnable_copy(&wechat_app, cache_dir, cancel)?;
        let child = Command::new(run_app.join("Contents/MacOS/WeChat"))
            .env("WECHATMATE_SALT_MANIFEST", &manifest_path)
            .env("WECHATMATE_KEYS_OUT", &keys_out_path)
            .env("WECHATMATE_KEY_LOG", &log_path)
            .env("DYLD_INSERT_LIBRARIES", dylib_file.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| CoreError::msg(format!("启动临时 WeChat 副本失败：{e}")))?;
        let mut guard = ChildGuard::new(child);

        let deadline = Instant::now() + timeout;
        let mut processed_bytes = 0u64;
        let mut captured = 0usize;
        let mut timed_out = false;
        let mut required_done_at: Option<Instant> = None;

        loop {
            // 按字节偏移 + 完整 '\n' 换行边界增量读取，彻底杜绝半行截断永久跳过密钥
            if let Ok(mut f) = fs::File::open(&keys_out_path) {
                if f.seek(SeekFrom::Start(processed_bytes)).is_ok() {
                    let mut chunk = Zeroizing::new(Vec::new());
                    if f.read_to_end(&mut chunk).is_ok() && !chunk.is_empty() {
                        if let Some(last_nl) = chunk.iter().rposition(|&b| b == b'\n') {
                            let complete = &chunk[..=last_nl];
                            let text = Zeroizing::new(
                                String::from_utf8_lossy(complete).into_owned(),
                            );
                            let mut parsed_batch: Vec<(&WeChatDb, Zeroizing<[u8; 32]>, KeyMode)> =
                                Vec::new();
                            let mut matched_rels: Vec<String> = Vec::new();
                            for line in text.lines() {
                                if let Some((rel, mode, key)) = parse_key_line(line) {
                                    if let Some(&db) = pending.get(rel) {
                                        if !matched_rels.iter().any(|r| r == rel) {
                                            parsed_batch.push((db, key, mode));
                                            matched_rels.push(rel.to_string());
                                        }
                                    }
                                }
                            }
                            if !parsed_batch.is_empty() {
                                let refs: Vec<(&WeChatDb, &[u8; 32], KeyMode)> = parsed_batch
                                    .iter()
                                    .map(|(db, key, mode)| (*db, &**key, *mode))
                                    .collect();
                                let saved =
                                    keystore.merge_verified_keys(&account.wxid, &refs)?;
                                if saved > 0 {
                                    // 按实际已通过 HMAC 落盘的键从 pending 中移除
                                    let updated_map = keystore.load(&account.wxid)?;
                                    for rel in matched_rels {
                                        if let Some(&db) = pending.get(rel.as_str()) {
                                            if keystore
                                                .inspect_db_status(db, &updated_map)
                                                .is_ok_and(|s| s.is_readable())
                                            {
                                                pending.remove(rel.as_str());
                                                captured += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            processed_bytes += (last_nl + 1) as u64;
                        }
                    }
                }
            }

            if pending.is_empty() {
                thread::sleep(Duration::from_millis(800));
                break;
            }
            let remaining_required = pending.values().filter(|d| d.required).count();
            if remaining_required == 0 {
                let done_at = *required_done_at.get_or_insert_with(Instant::now);
                // 核心聊天库采齐后宽限 2.5 秒顺带抓取可选资源库，然后自动结束临时微信
                if done_at.elapsed() >= Duration::from_millis(2500) {
                    break;
                }
            }
            if guard.has_exited() || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }

        guard.terminate();

        Ok(PlatformCaptureSummary {
            captured,
            timed_out,
        })
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform_impl {
    use super::*;
    use crate::error::CoreError;
    use crate::sources::wechat::keyscan::{MultiTargetMatcher, extract_key_candidates};
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io;
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::thread;
    use std::time::Instant;
    use zeroize::Zeroizing;

    fn wechat_comm_priority(name: &str) -> Option<u8> {
        match name.trim().to_ascii_lowercase().as_str() {
            "wechat" | "weixin" => Some(0),
            "wechatappex" => Some(1),
            _ => None,
        }
    }

    fn wechat_pids() -> Vec<u32> {
        let Ok(self_uid) = fs::metadata("/proc/self").map(|m| m.uid()) else {
            return Vec::new();
        };
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut pids: Vec<(u8, u32)> = Vec::new();
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
            else {
                continue;
            };
            if fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() == self_uid) {
                if let Ok(comm) = fs::read_to_string(format!("/proc/{pid}/comm")) {
                    if let Some(prio) = wechat_comm_priority(&comm) {
                        pids.push((prio, pid));
                    }
                }
            }
        }
        pids.sort_unstable();
        pids.into_iter().map(|(_, pid)| pid).collect()
    }

    pub fn is_wechat_running() -> bool {
        !wechat_pids().is_empty()
    }

    pub(super) fn capture_keys(
        account: &WeChatAccount,
        targets: &[&WeChatDb],
        keystore: &WeChatKeyStore,
        _cache_dir: &Path,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<PlatformCaptureSummary> {
        let pids = wechat_pids();
        if pids.is_empty() {
            return Err(CoreError::msg(
                "未检测到运行中的 Linux 微信进程，请先登录微信后重试",
            ));
        }
        let mut matcher = MultiTargetMatcher::from_dbs(targets)?;
        let db_map: BTreeMap<&str, &WeChatDb> = targets
            .iter()
            .copied()
            .map(|d| (d.rel_path.as_str(), d))
            .collect();
        let deadline = Instant::now() + timeout;
        let mut captured = 0usize;
        let mut timed_out = false;

        loop {
            let mut opened_any = false;
            let mut saw_perm_denied = false;
            for pid in wechat_pids() {
                if matcher.is_empty()
                    || Instant::now() >= deadline
                    || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                {
                    break;
                }
                let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
                    continue;
                };
                let mem = match File::open(format!("/proc/{pid}/mem")) {
                    Ok(f) => {
                        opened_any = true;
                        f
                    }
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        saw_perm_denied = true;
                        continue;
                    }
                    Err(_) => continue,
                };
                let mut buffer = Zeroizing::new(vec![0u8; 1024 * 1024]);
                for line in maps.lines() {
                    let mut parts = line.split_whitespace();
                    let (Some(range), Some(perms)) = (parts.next(), parts.next()) else {
                        continue;
                    };
                    if !perms.starts_with('r') {
                        continue;
                    }
                    let Some((s, e)) = range.split_once('-') else {
                        continue;
                    };
                    let (Ok(start), Ok(end)) =
                        (u64::from_str_radix(s, 16), u64::from_str_radix(e, 16))
                    else {
                        continue;
                    };
                    let mut offset = start;
                    let mut tail = Zeroizing::new(Vec::new());
                    while offset < end {
                        if matcher.is_empty()
                            || Instant::now() >= deadline
                            || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
                        {
                            break;
                        }
                        let wanted = ((end - offset) as usize).min(buffer.len());
                        let Ok(read) = mem.read_at(&mut buffer[..wanted], offset) else {
                            break;
                        };
                        if read == 0 {
                            break;
                        }
                        tail.extend_from_slice(&buffer[..read]);
                        for cand in extract_key_candidates(&tail) {
                            for (rel, key, mode) in matcher.try_candidate(&cand) {
                                if let Some(&db) = db_map.get(rel.as_str()) {
                                    if keystore.merge_verified_key(
                                        &account.wxid,
                                        db,
                                        &key,
                                        mode,
                                    )? {
                                        captured += 1;
                                    }
                                }
                            }
                        }
                        if tail.len() > 256 {
                            let drop_n = tail.len() - 256;
                            tail.drain(..drop_n);
                        }
                        offset += read as u64;
                    }
                }
            }

            if !opened_any && saw_perm_denied {
                return Err(CoreError::msg(
                    "无权读取 Linux 微信进程内存（/proc/<pid>/mem 返回 EPERM，请检查 kernel.yama.ptrace_scope 或授予 CAP_SYS_PTRACE）",
                ));
            }

            if matcher.is_empty() || matcher.remaining_required_len() == 0 {
                break;
            }
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break;
            }
            thread::sleep(Duration::from_secs(1));
        }

        Ok(PlatformCaptureSummary {
            captured,
            timed_out,
        })
    }
}
