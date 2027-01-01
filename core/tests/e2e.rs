//! 端到端集成测试：
//! 构造真实 SQLCipher 4 加密的微信 4.x 数据库（含 contact.db、session.db、message_0.db + 加密 WAL 与 `.dat` 图片）
//! → 写入加密凭据库 → 扫描消息 → 多对多项目绑定与两阶段 AI 分诊/分析 → 引用追问、撤回忽略与审计导出。

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
};

use rusqlite::{Connection, params};
use wechat_mate_core::{
    ChatSource, DEFAULT_WECHAT_SOURCE_ID, Service,
    model::{
        AuditExportInput, AuditTodoExportInput, BindingInput, ModelSaveInput, ProjectInput,
        Settings, now_ms,
    },
    secrets::SecretVault,
    sources::wechat::{
        WeChatConfig, WeChatSource,
        account::{resolve_account, scan_chat_databases},
        crypto::{
            KeyMode, encrypt_db_for_test, encrypt_wal_for_test, set_sqlite_reserve_bytes_for_test,
        },
        image_dat::md5_hex_str,
        keystore::WeChatKeyStore,
    },
};

const MY_WXID: &str = "wxid_me";
const GROUP_CID: &str = "52890123456@chatroom";
const PEER_WXID: &str = "wxid_zhangsan";
const IMG_MD5: &str = "0123456789abcdef0123456789abcdef";

const CONTACT_KEY: [u8; 32] = [0x11; 32];
const SESSION_KEY: [u8; 32] = [0x22; 32];
const MESSAGE_KEY: [u8; 32] = [0x33; 32];

/// 启动本地 OpenAI 兼容 mock 服务：
/// - Stage 1 分诊请求：针对包含「补充一下」的追问返回 `append`，其余返回 400 触发本地启发式兜底；
/// - Stage 2 分析请求：第一轮调用只读工具 `list_dir`，第二轮输出标准 `## 定位结论` + `## 建议回复`。
fn start_mock_llm_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
                if header_end.is_none()
                    && let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let headers = String::from_utf8_lossy(&req[..pos]);
                    for line in headers.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("content-length")
                        {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                if let Some(end) = header_end
                    && req.len() >= end + content_len
                {
                    break;
                }
            }
            let body_bytes = header_end.map(|e| &req[e..]).unwrap_or(&[]);
            let parsed: serde_json::Value =
                serde_json::from_slice(body_bytes).unwrap_or(serde_json::Value::Null);
            let is_detection = parsed.get("tools").is_some();
            let (status, body) = if is_detection {
                let msg_count = parsed
                    .get("messages")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if msg_count <= 2 {
                    (
                        "200 OK",
                        r#"{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":"","tool_calls":[{"id":"call_1","type":"function","function":{"name":"list_dir","arguments":"{}"}}]}}],"usage":{"prompt_tokens":1200,"completion_tokens":180,"total_tokens":1380,"prompt_tokens_details":{"cached_tokens":600}}}"#
                            .to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        r###"{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"## 定位结论\n- **根因定位**：在本地项目定位到核心处理分支空值判断缺失。\n## 建议回复\n已定位原因，稍后补上判空修复。"}}],"usage":{"prompt_tokens":1800,"completion_tokens":320,"total_tokens":2120,"prompt_tokens_details":{"cached_tokens":1100},"completion_tokens_details":{"reasoning_tokens":150}}}"###
                            .to_string(),
                    )
                }
            } else {
                let user_prompt = parsed
                    .pointer("/messages/1/content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let current_msg = user_prompt
                    .split("【当前消息】\n\"\"\"\n")
                    .nth(1)
                    .and_then(|s| s.split("\n\"\"\"").next())
                    .unwrap_or("");
                let existing_task_id = user_prompt
                    .split("- task_id=")
                    .nth(1)
                    .and_then(|s| s.split(" | ").next())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(tid) = existing_task_id
                    && current_msg.contains("补充一下")
                {
                    let decision = serde_json::json!({
                        "action": "append",
                        "targetTaskId": tid,
                        "intent": "bug",
                        "title": "补充排查线索",
                        "projectIds": [],
                        "needFallback": false,
                        "contextSummary": "",
                        "routingMode": "bound",
                        "routingReason": "同会话后续补充，归并到已有任务"
                    });
                    let payload = serde_json::json!({
                        "choices": [{
                            "finish_reason": "stop",
                            "message": {
                                "role": "assistant",
                                "content": decision.to_string()
                            }
                        }],
                        "usage": {
                            "prompt_tokens": 500,
                            "completion_tokens": 100,
                            "total_tokens": 600
                        }
                    });
                    ("200 OK", payload.to_string())
                } else {
                    (
                        "400 Bad Request",
                        r#"{"error":{"message":"mock triage fallback"}}"#.to_string(),
                    )
                }
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://{addr}/v1")
}

fn configure_mock_model(service: &Service, base_url: &str) {
    service
        .save_model_settings(ModelSaveInput {
            preset_id: Some("ollama".into()),
            base_url: base_url.to_string(),
            model: "mock-model".into(),
            thinking: Some("default".into()),
            timeout_secs: Some(15),
            api_key: None,
            clear_key: false,
        })
        .unwrap();
}

fn write_encrypted_sqlite(
    work_dir: &Path,
    plain_name: &str,
    dest_db: &Path,
    key: &[u8; 32],
    salt: &[u8; 16],
    init: impl FnOnce(&Connection),
) {
    let plain_path = work_dir.join(plain_name);
    {
        let conn = Connection::open(&plain_path).unwrap();
        init(&conn);
        set_sqlite_reserve_bytes_for_test(&conn);
    }
    let plain = fs::read(&plain_path).unwrap();
    let enc = encrypt_db_for_test(&plain, key, salt, KeyMode::Raw);
    fs::write(dest_db, enc).unwrap();
}

/// 构造一个完整的加密微信 4.x 账号目录（含 contact.db、session.db、message_0.db + 加密 WAL、XOR `.dat` 截图）。
fn create_wechat_account(root: &Path, with_wal_followup: bool) -> PathBuf {
    let xwechat_root = root.join("xwechat_files");
    let account_dir = xwechat_root.join(format!("{MY_WXID}_1a2b"));
    let db_root = account_dir.join("db_storage");
    fs::create_dir_all(db_root.join("contact")).unwrap();
    fs::create_dir_all(db_root.join("session")).unwrap();
    fs::create_dir_all(db_root.join("message")).unwrap();

    // 写入群聊内一张 XOR 编码的 PNG .dat 文件
    let group_hash = md5_hex_str(GROUP_CID);
    let peer_hash = md5_hex_str(PEER_WXID);
    let img_dir = account_dir
        .join("msg")
        .join("attach")
        .join(&group_hash)
        .join("2026-12")
        .join("Img");
    fs::create_dir_all(&img_dir).unwrap();
    let png = b"\x89PNG\r\n\x1a\nwechat-screenshotIEND\xaeB\x60\x82";
    let dat: Vec<u8> = png.iter().map(|b| b ^ 0x3C).collect();
    fs::write(img_dir.join(format!("{IMG_MD5}.dat")), dat).unwrap();

    let base_secs = (now_ms() / 1000) - 600;

    // 1) contact.db
    write_encrypted_sqlite(
        root,
        "contact_plain.db",
        &db_root.join("contact").join("contact.db"),
        &CONTACT_KEY,
        &[0xB1; 16],
        |conn| {
            conn.execute_batch(
                "CREATE TABLE contact(username TEXT, nick_name TEXT, remark TEXT, alias TEXT, local_type INTEGER, verify_flag INTEGER, extra_buffer BLOB);
                 CREATE TABLE chat_room(username TEXT, ext_buffer BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO contact VALUES (?1, '我自己', '', '', 1, 0, NULL), (?2, '张三', '张三（后端）', '', 1, 0, NULL), (?3, '电商中台研发群', '', '', 2, 0, NULL)",
                params![MY_WXID, PEER_WXID, GROUP_CID],
            )
            .unwrap();
        },
    );

    // 2) session.db
    write_encrypted_sqlite(
        root,
        "session_plain.db",
        &db_root.join("session").join("session.db"),
        &SESSION_KEY,
        &[0xB2; 16],
        |conn| {
            conn.execute_batch(
                "CREATE TABLE SessionTable(username TEXT, sort_timestamp INTEGER, last_timestamp INTEGER, summary TEXT, is_hidden INTEGER);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO SessionTable VALUES (?1, ?2, ?2, '下单接口报 500', 0), (?3, ?4, ?4, '推荐 SQL', 0)",
                params![GROUP_CID, base_secs + 70, PEER_WXID, base_secs + 25],
            )
            .unwrap();
        },
    );

    // 3) message_0.db（可选附加加密 WAL 帧）
    let group_table = format!("Msg_{group_hash}");
    let peer_table = format!("Msg_{peer_hash}");
    let msg_plain = root.join("message_0_plain.db");
    let msg_salt = [0xB3u8; 16];
    {
        let conn = Connection::open(&msg_plain).unwrap();
        conn.execute_batch(&format!(
            "CREATE TABLE Name2Id(rowid INTEGER PRIMARY KEY, user_name TEXT);
             CREATE TABLE {group_table}(
               local_id INTEGER PRIMARY KEY, server_id INTEGER, sort_seq INTEGER, create_time INTEGER,
               local_type INTEGER, real_sender_id INTEGER, source TEXT, message_content TEXT,
               compress_content BLOB, WCDB_CT_message_content INTEGER, WCDB_CT_source INTEGER
             );
             CREATE TABLE {peer_table}(
               local_id INTEGER PRIMARY KEY, server_id INTEGER, sort_seq INTEGER, create_time INTEGER,
               local_type INTEGER, real_sender_id INTEGER, source TEXT, message_content TEXT,
               compress_content BLOB, WCDB_CT_message_content INTEGER, WCDB_CT_source INTEGER
             );"
        ))
        .unwrap();
        conn.execute(
            "INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?1), (2, ?2)",
            params![MY_WXID, PEER_WXID],
        )
        .unwrap();

        let at_me_source = format!("<msgsource><atuserlist>{MY_WXID}</atuserlist></msgsource>");

        // 1) 群里 @我 → 命中群绑定并新建待办
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (1, 1001, ?1, ?2, 1, 2, ?3, '@我自己\u{2005}下单接口报 500 了，是不是 bug？', NULL, 0, 0)"),
            params![(base_secs + 10) * 1000, base_secs + 10, at_me_source],
        )
        .unwrap();
        // 2) 群里没 @我 → 忽略
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (2, 1002, ?1, ?2, 1, 2, '', '今天下午开会', NULL, 0, 0)"),
            params![(base_secs + 12) * 1000, base_secs + 12],
        )
        .unwrap();
        // 3) 我自己发的 → 归并到已有未完成任务时间线
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (3, 1003, ?1, ?2, 1, 1, '', '我先看一下 OrderService', NULL, 0, 0)"),
            params![(base_secs + 25) * 1000, base_secs + 25],
        )
        .unwrap();
        // 4) 群内引用 1001 并 @我 补充线索
        let quote_xml = "<msg><appmsg><title>补充一下：优惠券计算好像有空指针</title><type>57</type><refermsg><svrid>1001</svrid><displayname>张三（后端）</displayname><content>下单接口报 500 了</content></refermsg></appmsg></msg>";
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (4, 1004, ?1, ?2, 244813135921, 2, ?3, ?4, NULL, 0, 0)"),
            params![(base_secs + 40) * 1000, base_secs + 40, at_me_source, quote_xml],
        )
        .unwrap();
        // 5) 群内附图消息（验证 .dat 解码）
        let img_xml = format!("<msg><img md5=\"{IMG_MD5}\" /></msg>");
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (5, 1005, ?1, ?2, 3, 2, '', ?3, NULL, 0, 0)"),
            params![(base_secs + 45) * 1000, base_secs + 45, img_xml],
        )
        .unwrap();
        // 6) 已撤回消息 + 对应 revokemsg 系统提示
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (6, 1006, ?1, ?2, 1, 2, ?3, '@我自己\u{2005}这条马上撤回', NULL, 0, 0)"),
            params![(base_secs + 50) * 1000, base_secs + 50, at_me_source],
        )
        .unwrap();
        conn.execute(
            &format!("INSERT INTO {group_table} VALUES (7, 1007, ?1, ?2, 10000, 2, '', '<sysmsg type=\"revokemsg\"><revokemsg><newmsgid>1006</newmsgid></revokemsg></sysmsg>', NULL, 0, 0)"),
            params![(base_secs + 52) * 1000, base_secs + 52],
        )
        .unwrap();

        // 单聊：我先主动发起提问，随后对方发来 SQL 请求
        conn.execute(
            &format!("INSERT INTO {peer_table} VALUES (1, 2001, ?1, ?2, 1, 1, '', '首页推荐那块的数据口径帮我看下', NULL, 0, 0)"),
            params![(base_secs + 15) * 1000, base_secs + 15],
        )
        .unwrap();
        conn.execute(
            &format!("INSERT INTO {peer_table} VALUES (2, 2002, ?1, ?2, 1, 2, '', '能不能把首页推荐相关的 sql 发我一下', NULL, 0, 0)"),
            params![(base_secs + 20) * 1000, base_secs + 20],
        )
        .unwrap();

        set_sqlite_reserve_bytes_for_test(&conn);

        if with_wal_followup {
            conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;")
                .unwrap();
            conn.execute(
                &format!("INSERT INTO {group_table} VALUES (8, 1008, ?1, ?2, 1, 2, ?3, '@我自己\u{2005}来自加密 WAL 事务帧的最新追问', NULL, 0, 0)"),
                params![(base_secs + 65) * 1000, base_secs + 65, at_me_source],
            )
            .unwrap();
            let plain_db = fs::read(&msg_plain).unwrap();
            let plain_wal = fs::read(root.join("message_0_plain.db-wal")).unwrap();
            let enc_db = encrypt_db_for_test(&plain_db, &MESSAGE_KEY, &msg_salt, KeyMode::Raw);
            let enc_wal = encrypt_wal_for_test(&plain_wal, &MESSAGE_KEY, &msg_salt, KeyMode::Raw);
            fs::write(db_root.join("message").join("message_0.db"), enc_db).unwrap();
            fs::write(db_root.join("message").join("message_0.db-wal"), enc_wal).unwrap();
        } else {
            drop(conn);
            let plain_db = fs::read(&msg_plain).unwrap();
            let enc_db = encrypt_db_for_test(&plain_db, &MESSAGE_KEY, &msg_salt, KeyMode::Raw);
            fs::write(db_root.join("message").join("message_0.db"), enc_db).unwrap();
        }
    }

    account_dir
}

/// 将 3 个加密微信测试库的密钥写入指定 `data_dir` 的 `SecretVault`。
fn seed_wechat_keys(data_dir: &Path, account_dir: &Path) {
    fs::create_dir_all(data_dir).unwrap();
    let vault = Arc::new(SecretVault::new(data_dir).unwrap());
    let ks = WeChatKeyStore::new(vault);
    let account = resolve_account(&account_dir.to_string_lossy(), MY_WXID).unwrap();
    let dbs = scan_chat_databases(&account).unwrap();
    for db in &dbs {
        let key = if db.rel_path.contains("contact") {
            &CONTACT_KEY
        } else if db.rel_path.contains("session") {
            &SESSION_KEY
        } else {
            &MESSAGE_KEY
        };
        assert!(
            ks.merge_verified_key(&account.wxid, db, key, KeyMode::Raw)
                .unwrap(),
            "failed to seed key for {}",
            db.rel_path
        );
    }
}

#[test]
fn wechat_snapshot_decrypts_sqlcipher_wal_mentions_quotes_recalls_and_dat_images() {
    let root = tempfile::tempdir().unwrap();
    let account_dir = create_wechat_account(root.path(), true);
    let data_dir = root.path().join("app-data");
    seed_wechat_keys(&data_dir, &account_dir);

    let vault = Arc::new(SecretVault::new(&data_dir).unwrap());
    let src = WeChatSource::new(
        DEFAULT_WECHAT_SOURCE_ID,
        &data_dir,
        vault,
        WeChatConfig {
            dir: account_dir.to_string_lossy().to_string(),
            wxid: MY_WXID.into(),
        },
    )
    .unwrap();

    let key_status = src.inspect_key_status();
    assert!(key_status.detected);
    assert!(key_status.coverage.is_ready());
    assert_eq!(key_status.coverage.readable, 3);
    assert_eq!(key_status.coverage.total, 3);

    {
        let sess = src.open().unwrap();
        assert_eq!(sess.me().id, MY_WXID);
        assert!(sess.me().names.iter().any(|n| n == "我自己"));

        let convs = sess.conversations().unwrap();
        assert_eq!(convs.len(), 2);
        assert_eq!(
            sess.conversation(GROUP_CID).unwrap().unwrap().title,
            "电商中台研发群"
        );
        let peer_conv = sess.conversation(PEER_WXID).unwrap().unwrap();
        assert_eq!(peer_conv.title, "张三（后端）");
        assert_eq!(peer_conv.peer_id, PEER_WXID);

        let msgs = sess.fetch_since(0, 100).unwrap();
        // 1001, 1002, 1003, 1004, 1005, 1008(WAL), 2001, 2002（1006 已撤回，1007 为系统撤回提示均不在普通流）
        assert!(msgs.iter().any(|m| m.msg_id() == "1008" && m.text.contains("加密 WAL 事务帧")));
        assert!(msgs.iter().all(|m| m.msg_id() != "1006"));

        let m1 = msgs.iter().find(|m| m.msg_id() == "1001").unwrap();
        assert!(m1.mentions.me);
        assert_eq!(m1.sender_name, "张三（后端）");

        let m3 = msgs.iter().find(|m| m.msg_id() == "1003").unwrap();
        assert!(m3.is_mine);

        let m4 = msgs.iter().find(|m| m.msg_id() == "1004").unwrap();
        assert!(m4.mentions.me);
        let quote = m4.quote.as_ref().expect("应解析出 <refermsg> 引用目标");
        assert_eq!(quote.msg_id.as_deref(), Some("1001"));

        let m5 = msgs.iter().find(|m| m.msg_id() == "1005").unwrap();
        assert_eq!(m5.images.len(), 1, "应解码 XOR .dat 截图到 media_cache");
        assert!(fs::read(&m5.images[0]).unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));

        let recalled = sess
            .recalled(&[
                wechat_mate_core::MsgRef::new(DEFAULT_WECHAT_SOURCE_ID, GROUP_CID, "1001"),
                wechat_mate_core::MsgRef::new(DEFAULT_WECHAT_SOURCE_ID, GROUP_CID, "1006"),
            ])
            .unwrap();
        assert!(recalled.contains(&wechat_mate_core::MsgRef::new(
            DEFAULT_WECHAT_SOURCE_ID,
            GROUP_CID,
            "1006"
        )));
        assert!(!recalled.contains(&wechat_mate_core::MsgRef::new(
            DEFAULT_WECHAT_SOURCE_ID,
            GROUP_CID,
            "1001"
        )));
    }

    // Session drop 后必须彻底销毁临时解密快照目录
    let snapshot_entries = fs::read_dir(data_dir.join("snapshots"))
        .map(|it| it.flatten().count())
        .unwrap_or(0);
    assert_eq!(snapshot_entries, 0, "Session 释放后不应残留明文快照");
}

#[test]
fn service_ingests_wechat_projects_bindings_and_runs_detection() {
    let root = tempfile::tempdir().unwrap();
    let account_dir = create_wechat_account(root.path(), false);
    let data_dir = root.path().join("app-data");
    seed_wechat_keys(&data_dir, &account_dir);

    let shop_dir = root.path().join("repo-shop");
    let rec_dir = root.path().join("repo-rec");
    let billing_dir = root.path().join("repo-billing");
    fs::create_dir_all(&shop_dir).unwrap();
    fs::create_dir_all(&rec_dir).unwrap();
    fs::create_dir_all(&billing_dir).unwrap();
    let shop_path = shop_dir.to_string_lossy().to_string();
    let rec_path = rec_dir.to_string_lossy().to_string();
    let billing_path = billing_dir.to_string_lossy().to_string();

    let mock_url = start_mock_llm_server();
    let service = Service::new(&data_dir, "test").unwrap();
    configure_mock_model(&service, &mock_url);
    service
        .save_settings(Settings {
            wechat_dir: account_dir.to_string_lossy().to_string(),
            wxid: MY_WXID.to_string(),
            audit_enabled: true,
            ..Settings::default()
        })
        .unwrap();

    let shop = service
        .save_project(ProjectInput {
            id: None,
            name: "电商订单服务".into(),
            aliases: vec!["shop".into(), "OrderService".into()],
            path: shop_path.clone(),
            notes: "订单与优惠券核心".into(),
        })
        .unwrap();
    let rec = service
        .save_project(ProjectInput {
            id: None,
            name: "首页推荐服务".into(),
            aliases: vec!["rec".into(), "推荐".into()],
            path: rec_path.clone(),
            notes: "推荐召回与 SQL 报表".into(),
        })
        .unwrap();

    service
        .save_binding(BindingInput {
            id: None,
            source: Some(DEFAULT_WECHAT_SOURCE_ID.into()),
            kind: "group".into(),
            target_id: GROUP_CID.into(),
            target_name: "电商中台研发群".into(),
            project_ids: vec![shop.id.clone()],
            trigger_mode: None,
            hint: "本群看 release/1.2 分支".into(),
            enabled: true,
        })
        .unwrap();
    service
        .save_binding(BindingInput {
            id: None,
            source: Some(DEFAULT_WECHAT_SOURCE_ID.into()),
            kind: "direct".into(),
            target_id: PEER_WXID.into(),
            target_name: "张三（后端）".into(),
            project_ids: vec![rec.id.clone(), shop.id.clone()],
            trigger_mode: None,
            hint: String::new(),
            enabled: true,
        })
        .unwrap();

    // 游标从 0 开始回放
    {
        let conn = Connection::open(data_dir.join("wechatmate.db")).unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('cursor_ms:wechat:main', '0')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [],
        )
        .unwrap();
    }

    let changed = service.poll_source(true).unwrap();
    assert!(changed);
    let snapshot_files = fs::read_dir(data_dir.join("snapshots"))
        .map(|it| it.flatten().count())
        .unwrap_or(0);
    assert_eq!(snapshot_files, 0, "轮询结束后不应残留明文快照");

    let bootstrap = service.bootstrap().unwrap();
    assert_eq!(bootstrap.source.platform, "wechat");
    assert_eq!(bootstrap.source.key_state.as_deref(), Some("ready"));
    assert_eq!(bootstrap.source.readable_dbs, Some(3));
    assert_eq!(bootstrap.todos.len(), 2);
    assert_eq!(bootstrap.source.conversation_count, 2);

    let shop_todo = bootstrap.todos.iter().find(|t| t.cid == GROUP_CID).unwrap();
    assert_eq!(shop_todo.project_path, shop_path);
    assert_eq!(shop_todo.intent, "bug");
    assert_eq!(shop_todo.custom_prompt, "本群看 release/1.2 分支");
    assert!(
        shop_todo.messages.len() >= 2,
        "后续讨论与引用追问应自动归并到同一任务时间线"
    );

    let direct_todo = bootstrap.todos.iter().find(|t| t.cid == PEER_WXID).unwrap();
    assert_eq!(direct_todo.intent, "sql");
    assert_eq!(direct_todo.trigger, "direct");
    assert_eq!(direct_todo.messages.len(), 2);
    assert!(direct_todo.messages[0].is_mine);
    assert!(direct_todo.messages[1].content.contains("sql"));

    // 再次同步不重复生成
    assert!(!service.poll_source(true).unwrap());
    assert_eq!(service.list_todos().unwrap().len(), 2);

    // 真实分析链路检测（对接本地 mock OpenAI 接口）
    let mut saw_detecting_in_hook = false;
    let mut live_token_snapshots: Vec<u64> = Vec::new();
    let processed = service
        .run_one_detection_with_hook(|| {
            let snapshot = service.list_todos().unwrap();
            if let Some(detecting) = snapshot.iter().find(|t| t.status == "detecting") {
                saw_detecting_in_hook = true;
                if let Some(u) = &detecting.usage {
                    live_token_snapshots.push(u.total_tokens);
                }
            }
        })
        .unwrap();
    assert!(processed);
    assert!(saw_detecting_in_hook);
    assert!(live_token_snapshots.len() >= 2);

    let after = service.bootstrap().unwrap();
    let reviewing_todo = after.todos.iter().find(|t| t.status == "reviewing").unwrap();
    let usage = reviewing_todo.usage.as_ref().unwrap();
    let expected_base = if reviewing_todo.cid == GROUP_CID { 600 } else { 0 };
    assert_eq!(usage.total_tokens, expected_base + 3500);
    assert_eq!(usage.cached_input_tokens, Some(1700));
    assert_eq!(usage.reasoning_tokens, Some(150));
    assert_eq!(reviewing_todo.usage_model, "mock-model");

    // 单任务与批量审计导出（WeChatMate 命名与内容验证）
    let todo_export = service
        .export_todo_audit_markdown(&AuditTodoExportInput {
            todo_id: reviewing_todo.id.clone(),
            redact: false,
            redact_projects: false,
        })
        .unwrap();
    assert!(todo_export.suggested_filename.starts_with("wechatmate-task-"));
    assert!(todo_export.markdown.contains("已定位原因"));

    let batch_export = service
        .export_audit_markdown(&AuditExportInput {
            cids: vec![GROUP_CID.into(), PEER_WXID.into()],
            targets: vec![],
            days: 7,
            redact: true,
            redact_projects: false,
            include_bots: false,
            compact: false,
        })
        .unwrap();
    assert!(batch_export.suggested_filename.starts_with("wechatmate-audit-"));
    assert_eq!(batch_export.conversation_count, 2);

    // 完成、作废、停止、改派、绑定候选沉淀
    let completed = service
        .complete_todo(&reviewing_todo.id, Some("已改好的回复".into()))
        .unwrap();
    assert_eq!(completed.status, "done");

    let other_todo = after.todos.iter().find(|t| t.id != reviewing_todo.id).unwrap();
    assert_eq!(service.void_todo(&other_todo.id).unwrap().status, "voided");

    let billing = service
        .save_project(ProjectInput {
            id: None,
            name: "计费对账服务".into(),
            aliases: vec!["billing".into()],
            path: billing_path,
            notes: "计费与账单".into(),
        })
        .unwrap();
    service
        .set_todo_projects(&reviewing_todo.id, std::slice::from_ref(&billing.id))
        .unwrap();
    service.recheck_todo(&reviewing_todo.id).unwrap();
    assert!(service.run_one_detection().unwrap());
    let candidates = service.todo_binding_candidates(&reviewing_todo.id).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].id, billing.id);
    let binding = service
        .remember_todo_projects(&reviewing_todo.id, std::slice::from_ref(&billing.id))
        .unwrap()
        .unwrap();
    assert!(binding.auto_project_ids.contains(&billing.id));
}

#[test]
fn service_saves_model_settings_and_keeps_key_out_of_settings() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("app-data");
    let service = Service::new(&data_dir, "test").unwrap();
    let info = service.model_info();
    assert!(!info.has_key);
    assert_eq!(info.preset_id, "deepseek");

    let saved = service
        .save_model_settings(ModelSaveInput {
            preset_id: Some("deepseek".into()),
            base_url: "https://api.deepseek.com/".into(),
            model: "deepseek-flash".into(),
            thinking: Some("medium".into()),
            timeout_secs: Some(5),
            api_key: Some("sk-secret-123".into()),
            clear_key: false,
        })
        .unwrap();
    assert!(saved.has_key);
    assert_eq!(saved.timeout_secs, 15);

    // 跨源切换必须清空旧 Key
    let saved_cross_origin = service
        .save_model_settings(ModelSaveInput {
            preset_id: Some("glm".into()),
            base_url: "https://open.bigmodel.cn/api/paas/v4".into(),
            model: "glm-5.3-flash".into(),
            thinking: Some("disabled".into()),
            timeout_secs: Some(90),
            api_key: None,
            clear_key: false,
        })
        .unwrap();
    assert!(!saved_cross_origin.has_key);

    let saved2 = service
        .save_model_settings(ModelSaveInput {
            preset_id: Some("glm".into()),
            base_url: "https://open.bigmodel.cn/api/paas/v4".into(),
            model: "glm-5.3-flash".into(),
            thinking: Some("disabled".into()),
            timeout_secs: Some(90),
            api_key: Some("glm-secret-456".into()),
            clear_key: false,
        })
        .unwrap();
    assert!(saved2.has_key);

    let conn = Connection::open(data_dir.join("wechatmate.db")).unwrap();
    let raw: String = conn
        .query_row(
            "SELECT value FROM settings WHERE key = 'model'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!raw.contains("sk-secret-123"));
    assert!(!raw.contains("glm-secret-456"));
    drop(conn);

    let service2 = Service::new(&data_dir, "test").unwrap();
    assert!(service2.model_info().has_key);
}

#[test]
fn service_pauses_until_projects_and_ai_are_ready_and_reports_missing_keys() {
    let root = tempfile::tempdir().unwrap();
    let account_dir = create_wechat_account(root.path(), false);
    let data_dir = root.path().join("app-data");
    let repo_dir = root.path().join("repo-a");
    fs::create_dir_all(&repo_dir).unwrap();

    let service = Service::new(&data_dir, "test").unwrap();
    service
        .save_settings(Settings {
            wechat_dir: account_dir.to_string_lossy().to_string(),
            wxid: MY_WXID.to_string(),
            ..Settings::default()
        })
        .unwrap();

    // 未配置项目且未配置 AI 且未采集密钥：先提示缺项目/AI，同时 keyStatus 准确报告 missing (0/3)
    let key_status = service.wechat_key_status();
    assert!(key_status.detected);
    assert_eq!(key_status.coverage.key_state, "missing");
    assert_eq!(key_status.coverage.readable, 0);
    assert_eq!(key_status.coverage.total, 3);

    service.poll_source(true).unwrap();
    let st = service.source_status();
    assert!(st.paused);
    assert_eq!(st.key_state.as_deref(), Some("missing"));

    // 配好项目与模型但仍未采集密钥：轮询会返回缺密钥错误，且不崩溃
    service
        .save_project(ProjectInput {
            id: None,
            name: "测试项目".into(),
            aliases: vec![],
            path: repo_dir.to_string_lossy().to_string(),
            notes: String::new(),
        })
        .unwrap();
    let mock_url = start_mock_llm_server();
    configure_mock_model(&service, &mock_url);
    assert!(service.poll_source(true).is_err());

    // 写入密钥后立刻恢复就绪，并支持清除密钥
    seed_wechat_keys(&data_dir, &account_dir);
    assert_eq!(service.wechat_key_status().coverage.key_state, "ready");
    assert!(service.poll_source(true).is_ok());
    assert!(service.source_status().ok);

    service.clear_wechat_keys().unwrap();
    assert_eq!(service.wechat_key_status().coverage.key_state, "missing");
}

#[test]
fn wechat_regressions_empty_shard_im_chatroom_non_revoke_10002_multishard_and_delayed_image() {
    let root = tempfile::tempdir().unwrap();
    let xwechat_root = root.path().join("xwechat_files");
    let account_dir = xwechat_root.join(format!("{MY_WXID}_1a2b"));
    let db_root = account_dir.join("db_storage");
    fs::create_dir_all(db_root.join("contact")).unwrap();
    fs::create_dir_all(db_root.join("session")).unwrap();
    fs::create_dir_all(db_root.join("message")).unwrap();

    // C1: 0 字节未初始化分片 message_9.db 不得阻断密钥就绪或引发死锁
    fs::write(db_root.join("message").join("message_9.db"), b"").unwrap();

    let im_room = "99887766@im.chatroom";
    let openim_peer = "788130001@openim";
    let im_hash = md5_hex_str(im_room);
    let im_table = format!("Msg_{im_hash}");
    let base_secs = (now_ms() / 1000) - 300;
    let delayed_md5 = "11223344556677889900aabbccddeeff";

    let shard0_key = [0x44u8; 32];
    let shard1_key = [0x55u8; 32];

    write_encrypted_sqlite(
        root.path(),
        "reg_contact.db",
        &db_root.join("contact").join("contact.db"),
        &CONTACT_KEY,
        &[0xC1; 16],
        |conn| {
            conn.execute_batch(
                "CREATE TABLE contact(username TEXT, nick_name TEXT, remark TEXT, alias TEXT, local_type INTEGER, verify_flag INTEGER, extra_buffer BLOB);
                 CREATE TABLE chat_room(username TEXT, ext_buffer BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO contact VALUES (?1, '我自己', '', '', 1, 0, NULL), (?2, '客户小李', '', '', 1, 0, NULL), (?3, '企业微信项目支持群', '', '', 2, 0, NULL)",
                params![MY_WXID, openim_peer, im_room],
            )
            .unwrap();
        },
    );

    write_encrypted_sqlite(
        root.path(),
        "reg_session.db",
        &db_root.join("session").join("session.db"),
        &SESSION_KEY,
        &[0xC2; 16],
        |conn| {
            conn.execute_batch(
                "CREATE TABLE SessionTable(username TEXT, sort_timestamp INTEGER, last_timestamp INTEGER, summary TEXT, is_hidden INTEGER);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO SessionTable VALUES (?1, ?2, ?2, '最新消息', 0)",
                params![im_room, base_secs + 100],
            )
            .unwrap();
        },
    );

    let at_me = format!("<msgsource><atuserlist>{MY_WXID}</atuserlist></msgsource>");

    // 分片 0：含同秒内 3 条消息（ms=100, 400, 700）+ 非撤回 10002（携带 live msg 5001 的 <msgid>）
    write_encrypted_sqlite(
        root.path(),
        "reg_msg_0.db",
        &db_root.join("message").join("message_0.db"),
        &shard0_key,
        &[0xC3; 16],
        |conn| {
            conn.execute_batch(&format!(
                "CREATE TABLE Name2Id(rowid INTEGER PRIMARY KEY, user_name TEXT);
                 CREATE TABLE {im_table}(
                   local_id INTEGER PRIMARY KEY, server_id INTEGER, sort_seq INTEGER, create_time INTEGER,
                   local_type INTEGER, real_sender_id INTEGER, source TEXT, message_content TEXT,
                   compress_content BLOB, WCDB_CT_message_content INTEGER, WCDB_CT_source INTEGER
                 );"
            ))
            .unwrap();
            conn.execute(
                "INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?1), (2, ?2)",
                params![MY_WXID, openim_peer],
            )
            .unwrap();
            let same_sec = base_secs + 10;
            // 同秒前半段（ms=100），带企业微信发送者前缀与 @我
            conn.execute(
                &format!("INSERT INTO {im_table} VALUES (1, 5001, ?1, ?2, 1, 2, ?3, ?4, NULL, 0, 0)"),
                params![
                    same_sec * 1000 + 100,
                    same_sec,
                    at_me,
                    format!("{openim_peer}:\n@我自己\u{2005}企业微信群首条消息")
                ],
            )
            .unwrap();
            // 同秒中段（ms=400）
            conn.execute(
                &format!("INSERT INTO {im_table} VALUES (2, 5002, ?1, ?2, 1, 2, ?3, ?4, NULL, 0, 0)"),
                params![
                    same_sec * 1000 + 400,
                    same_sec,
                    at_me,
                    format!("{openim_peer}:\n@我自己\u{2005}同秒第二条消息")
                ],
            )
            .unwrap();
            // 同秒后段（ms=700）
            conn.execute(
                &format!("INSERT INTO {im_table} VALUES (3, 5003, ?1, ?2, 1, 2, ?3, ?4, NULL, 0, 0)"),
                params![
                    same_sec * 1000 + 700,
                    same_sec,
                    at_me,
                    format!("{openim_peer}:\n@我自己\u{2005}同秒第三条消息")
                ],
            )
            .unwrap();
            // C4: 非撤回 10002 系统消息携带 <msgid>5001</msgid>，绝不能把 5001 误标为已撤回
            conn.execute(
                &format!("INSERT INTO {im_table} VALUES (4, 5004, ?1, ?2, 10002, 2, '', '<sysmsg type=\"pat\"><pat><msgid>5001</msgid><template>拍了拍你</template></pat></sysmsg>', NULL, 0, 0)"),
                params![(same_sec + 1) * 1000, same_sec + 1],
            )
            .unwrap();
        },
    );

    // 分片 1：较新分片含 1 条图片消息（属性带 cdnthumbmd5 碰撞项且 .dat 延迟落盘）
    write_encrypted_sqlite(
        root.path(),
        "reg_msg_1.db",
        &db_root.join("message").join("message_1.db"),
        &shard1_key,
        &[0xC4; 16],
        |conn| {
            conn.execute_batch(&format!(
                "CREATE TABLE Name2Id(rowid INTEGER PRIMARY KEY, user_name TEXT);
                 CREATE TABLE {im_table}(
                   local_id INTEGER PRIMARY KEY, server_id INTEGER, sort_seq INTEGER, create_time INTEGER,
                   local_type INTEGER, real_sender_id INTEGER, source TEXT, message_content TEXT,
                   compress_content BLOB, WCDB_CT_message_content INTEGER, WCDB_CT_source INTEGER
                 );"
            ))
            .unwrap();
            conn.execute(
                "INSERT INTO Name2Id(rowid, user_name) VALUES (1, ?1), (2, ?2)",
                params![MY_WXID, openim_peer],
            )
            .unwrap();
            let img_xml = format!(
                "{openim_peer}:\n<msg><img cdnthumbmd5=\"ffffffffffffffffffffffffffffffff\" md5=\"{delayed_md5}\" /></msg>"
            );
            conn.execute(
                &format!("INSERT INTO {im_table} VALUES (10, 6001, ?1, ?2, 3, 2, '', ?3, NULL, 0, 0)"),
                params![(base_secs + 30) * 1000, base_secs + 30, img_xml],
            )
            .unwrap();
        },
    );

    let data_dir = root.path().join("app-data");
    fs::create_dir_all(&data_dir).unwrap();
    let vault = Arc::new(SecretVault::new(&data_dir).unwrap());
    let ks = WeChatKeyStore::new(vault.clone());
    let account = resolve_account(&account_dir.to_string_lossy(), MY_WXID).unwrap();
    let dbs = scan_chat_databases(&account).unwrap();
    // C1: 0 字节的 message_9.db 已被跳过，仅 4 个有效库（contact, session, message_0, message_1）
    assert_eq!(dbs.len(), 4);
    let mut batch_keys = Vec::new();
    for db in &dbs {
        let key = if db.rel_path.contains("contact") {
            &CONTACT_KEY
        } else if db.rel_path.contains("session") {
            &SESSION_KEY
        } else if db.rel_path.contains("message_0") {
            &shard0_key
        } else {
            &shard1_key
        };
        batch_keys.push((db, key, KeyMode::Raw));
    }
    assert_eq!(ks.merge_verified_keys(&account.wxid, &batch_keys).unwrap(), 4);

    let src = WeChatSource::new(
        DEFAULT_WECHAT_SOURCE_ID,
        &data_dir,
        vault,
        WeChatConfig {
            dir: account_dir.to_string_lossy().to_string(),
            wxid: MY_WXID.into(),
        },
    )
    .unwrap();
    let key_view = src.inspect_key_status();
    assert!(key_view.coverage.is_ready());
    assert!(key_view.coverage.has_stored_keys);
    assert_eq!(key_view.coverage.total, 4);

    let sess = src.open().unwrap();
    // C3: @im.chatroom 识别为群聊
    let conv = sess.conversation(im_room).unwrap().unwrap();
    assert_eq!(conv.kind, wechat_mate_core::ConvKind::Group);

    // C4 + H3: 5001 不应被 10002 pat 误判为撤回；同秒游标从 ms=350 开始 limit=2 精确拉到 5002 和 5003
    let all_msgs = sess.fetch_since(0, 20).unwrap();
    let m5001 = all_msgs.iter().find(|m| m.msg_id() == "5001").expect("5001 不得被非撤回 10002 隐藏");
    assert!(m5001.mentions.me, "@im.chatroom 群内 @我 必须生效");
    assert!(
        !m5001.text.contains("788130001@openim"),
        "企业微信群消息前缀必须被剥离：{}",
        m5001.text
    );
    assert!(all_msgs.iter().any(|m| m.msg_id() == "6001"), "跨分片 message_1.db 消息应合并返回");

    let mid_sec_cursor = (base_secs + 10) * 1000 + 350;
    let paged = sess.fetch_since(mid_sec_cursor, 2).unwrap();
    assert_eq!(paged.len(), 2);
    assert_eq!(paged[0].msg_id(), "5002");
    assert_eq!(paged[1].msg_id(), "5003");

    let recalled = sess
        .recalled(&[wechat_mate_core::MsgRef::new(
            DEFAULT_WECHAT_SOURCE_ID,
            im_room,
            "5001",
        )])
        .unwrap();
    assert!(recalled.is_empty(), "非撤回 10002 绝不得令 5001 出现在 recalled() 中");

    // M1 + M2: 图片 .dat 尚未落盘 -> latest_images_for 返回 has_unready_files = true；落盘后立刻解出
    let img_ref = wechat_mate_core::MsgRef::new(DEFAULT_WECHAT_SOURCE_ID, im_room, "6001");
    let batch1 = sess.latest_images_for(&[(img_ref.clone(), vec![])]).unwrap();
    assert!(batch1.images.is_empty());
    assert!(batch1.has_unready_files, "图片 .dat 尚未落盘时必须返回 has_unready_files=true 以触发延迟重试");

    let attach_dir = account_dir
        .join("msg")
        .join("attach")
        .join(&im_hash)
        .join("2026-12")
        .join("Img");
    fs::create_dir_all(&attach_dir).unwrap();
    let png = b"\x89PNG\r\n\x1a\ndelayed-imgIEND\xaeB\x60\x82";
    let dat: Vec<u8> = png.iter().map(|b| b ^ 0x42).collect();
    fs::write(attach_dir.join(format!("{delayed_md5}.dat")), dat).unwrap();

    let batch2 = sess.latest_images_for(&[(img_ref.clone(), vec![])]).unwrap();
    assert!(!batch2.has_unready_files);
    assert_eq!(batch2.images.get(&img_ref).map(Vec::len), Some(1));
    drop(sess);

    // M6: 验证 all_source_statuses 包含微信密钥状态，且切换目录后清空旧游标
    let svc = Service::new(&data_dir, "test").unwrap();
    svc.save_settings(Settings {
        wechat_dir: account_dir.to_string_lossy().to_string(),
        wxid: MY_WXID.to_string(),
        ..Settings::default()
    })
    .unwrap();
    let all_st = svc.all_source_statuses();
    assert_eq!(all_st[0].key_state.as_deref(), Some("ready"));
    assert_eq!(all_st[0].total_dbs, Some(4));

    let _ = svc.reset_cursor().unwrap();
    assert!(svc.source_status().cursor_ms.is_some());
    svc.save_settings(Settings {
        wechat_dir: root.path().join("other_wechat_dir").to_string_lossy().to_string(),
        wxid: "wxid_other".to_string(),
        ..Settings::default()
    })
    .unwrap();
    assert!(
        svc.source_status().cursor_ms.is_none(),
        "切换微信账号/目录后必须清理旧账号游标，防止新账号漏拉近期消息"
    );
}

#[test]
fn manual_refresh_syncs_conversations_without_model_or_projects_and_stays_paused() {
    let root = tempfile::tempdir().unwrap();
    let account_dir = create_wechat_account(root.path(), false);
    let data_dir = root.path().join("app-data");

    let service = Service::new(&data_dir, "test").unwrap();
    service
        .save_settings(Settings {
            wechat_dir: account_dir.to_string_lossy().to_string(),
            wxid: MY_WXID.to_string(),
            ..Settings::default()
        })
        .unwrap();

    // 1) 未配项目、未配模型且未采集密钥时：手动同步应明确提示先采集密钥
    let err = service.refresh_source_manual().unwrap_err().to_string();
    assert!(
        err.contains("采集微信密钥"),
        "缺密钥时手动同步应明确提示采集密钥，实际：{err}"
    );

    // 2) 仅写入 contact.db + session.db 密钥（不给 message_0.db 密钥），验证只解密联系人/会话库即可拉出会话列表
    let vault = Arc::new(SecretVault::new(&data_dir).unwrap());
    let ks = WeChatKeyStore::new(vault);
    let acc = resolve_account(&account_dir.to_string_lossy(), MY_WXID).unwrap();
    for db in scan_chat_databases(&acc).unwrap() {
        if db.rel_path == "contact/contact.db" {
            assert!(ks.merge_verified_key(&acc.wxid, &db, &CONTACT_KEY, KeyMode::Raw).unwrap());
        } else if db.rel_path == "session/session.db" {
            assert!(ks.merge_verified_key(&acc.wxid, &db, &SESSION_KEY, KeyMode::Raw).unwrap());
        }
    }

    let st = service.refresh_source_manual().unwrap();
    assert!(st.paused, "未配项目/模型时手动拉取会话目录后仍应保持暂停监听态");
    assert!(st.conversation_count > 0, "应同步出微信会话目录");

    let boot = service.bootstrap().unwrap();
    assert!(boot.source.paused);
    assert!(!boot.conversations.is_empty(), "bootstrap 应包含刚同步的会话列表");
    assert!(boot.todos.is_empty(), "暂停监听态不得读取消息或创建待办");
    assert!(boot.cursor_ms.is_none(), "暂停监听态不得推进消息游标");

    // 3) 补齐全部密钥、项目与模型，将游标推进到最新（模拟 0 新消息）-> 从暂停恢复时 poll_source 应返回 Ok(true)
    seed_wechat_keys(&data_dir, &account_dir);
    let repo_dir = root.path().join("repo-wx-auto");
    fs::create_dir_all(&repo_dir).unwrap();
    service
        .save_project(ProjectInput {
            id: None,
            name: "微信自动恢复项目".into(),
            aliases: vec![],
            path: repo_dir.to_string_lossy().to_string(),
            notes: String::new(),
        })
        .unwrap();
    let mock_url = start_mock_llm_server();
    configure_mock_model(&service, &mock_url);
    let _ = service.reset_cursor().unwrap();
    assert!(
        service.poll_source(false).unwrap(),
        "从暂停态恢复监听即使无新消息也应返回 Ok(true) 以推送前端刷新状态"
    );
    let resumed_st = service.source_status();
    assert!(!resumed_st.paused);
    assert!(resumed_st.ok);
}
