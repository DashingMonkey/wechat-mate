//! 本机微信 4.x 本地数据库只读诊断：
//! 发现微信账号、检查密钥覆盖情况（可选 `--capture-keys` 采集密钥）、解密只读快照并统计会话与近 24 小时消息。
//! 用法：cargo run -p wechat-mate-core --example scan [-- --capture-keys] [--dir <xwechat_files>] [--wxid <wxid>]

use std::{path::PathBuf, sync::Arc, time::Duration};

use chrono::{Local, TimeZone};
use wechat_mate_core::{
    ChatSource, ConvKind,
    secrets::SecretVault,
    wechat::{WeChatConfig, WeChatSource, account},
};

fn fmt_ms(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "-".into())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut dir = String::new();
    let mut wxid = String::new();
    let mut capture_keys = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--capture-keys" => capture_keys = true,
            "--dir" => dir = args.next().unwrap_or_default(),
            "--wxid" => wxid = args.next().unwrap_or_default(),
            other if !other.starts_with('-') && dir.is_empty() => dir = other.to_string(),
            _ => {}
        }
    }

    let explicit_dir = (!dir.is_empty()).then(|| PathBuf::from(&dir));
    let accounts = account::discover_accounts(explicit_dir.as_deref());
    println!("发现 {} 个微信 4.x 账号目录：", accounts.len());
    for a in &accounts {
        println!(
            "  - {} (clean={}) dir={}",
            a.wxid,
            a.clean_wxid,
            a.account_dir.display()
        );
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("wechatmate-scan-")
        .tempdir()
        .expect("创建临时目录失败");
    let vault = Arc::new(SecretVault::new(temp_dir.path()).expect("初始化本地凭据库失败"));
    let source = WeChatSource::new(
        wechat_mate_core::DEFAULT_WECHAT_SOURCE_ID,
        temp_dir.path(),
        vault,
        WeChatConfig { dir, wxid },
    )
    .expect("初始化微信数据源失败");

    let mut status = source.inspect_key_status();
    if !status.detected {
        eprintln!(
            "未检测到可用微信账号：{}",
            status.error.unwrap_or_else(|| "未知错误".into())
        );
        return;
    }
    println!(
        "目标账号：{} | 目录：{} | 密钥状态：{}（核心库 {}/{} 可读）",
        status.wxid.as_deref().unwrap_or("-"),
        status.account_dir.as_deref().unwrap_or("-"),
        status.coverage.key_state,
        status.coverage.readable,
        status.coverage.total,
    );

    if !status.coverage.is_ready() {
        if !capture_keys {
            eprintln!(
                "核心库密钥未就绪，如需采集密钥请附加 `--capture-keys` 参数。\n提示：{}",
                status.capture_hint
            );
            return;
        }
        println!("正在采集微信数据库密钥...");
        match source.capture_keys(if cfg!(target_os = "macos") { 120 } else { 30 }, None) {
            Ok(res) => {
                println!("{}", res.message);
                status = source.inspect_key_status();
            }
            Err(err) => {
                eprintln!("采集密钥失败：{err}");
                return;
            }
        }
    }

    if !status.coverage.is_ready() {
        eprintln!("核心库仍未全部就绪，中止快照诊断。");
        return;
    }

    let session = match source.open() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("打开只读解密快照失败：{err}");
            return;
        }
    };
    let convs = session.conversations().unwrap_or_default();
    let stats = session.stats().unwrap_or_default();
    let groups = convs.iter().filter(|c| c.kind == ConvKind::Group).count();
    let singles = convs.len() - groups;
    println!(
        "只读快照：{} 个会话（群 {} / 单聊 {}），{} 条消息，最新消息时间 {}",
        convs.len(),
        groups,
        singles,
        stats.message_count,
        fmt_ms(stats.latest_message_at)
    );

    let since = stats
        .latest_message_at
        .saturating_sub(Duration::from_secs(24 * 3600).as_millis() as i64);
    let messages = session.fetch_since(since, 1000).unwrap_or_default();
    let mentions = messages
        .iter()
        .filter(|m| m.mentions.me && !m.is_mine && !m.is_system)
        .count();
    let singles_msgs = messages
        .iter()
        .filter(|m| {
            session
                .conversation(m.conv_id())
                .ok()
                .flatten()
                .is_some_and(|c| c.kind == ConvKind::Direct)
                && !m.is_mine
                && !m.is_system
        })
        .count();
    println!(
        "最近 24 小时：{} 条消息，群聊 @我 {} 条，单聊收到 {} 条",
        messages.len(),
        mentions,
        singles_msgs
    );
    for m in messages.iter().rev().take(5) {
        let conv_type = session
            .conversation(m.conv_id())
            .ok()
            .flatten()
            .map(|c| c.kind.as_str())
            .unwrap_or("unknown");
        println!(
            "  [{}] {} | mention={} | images={} | len={} chars",
            conv_type,
            fmt_ms(m.created_at),
            m.mentions.me,
            m.images.len(),
            m.text.chars().count()
        );
    }
}
