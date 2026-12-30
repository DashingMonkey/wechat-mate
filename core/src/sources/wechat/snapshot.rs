//! 微信 4.x 只读解密快照与 `SourceSession` 实现：
//! - 将 `contact.db`、`session.db`、全部 `message_*.db` 分片及可选 `message_resource.db` 解密到独立临时目录；
//! - 严格只读打开（`SQLITE_OPEN_READ_ONLY` + `PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;`）；
//! - 完整支持 WCDB zstd 解压、群 `@我`/`@所有人`/`@他人` 解析、引用回复 (`<refermsg>`) 归一化、
//!   撤回消息 (`<revokemsg><newmsgid>`) 识别与 `.dat` 图片解密。

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    thread,
    time::{Duration, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, params, types::ValueRef};

use super::{
    account::{
        SQLITE_HEADER, WeChatAccount, WeChatDb, is_chatroom, is_message_shard, is_self_wxid,
        suffixed, wal_metadata,
    },
    crypto::decrypt_db_file_streaming,
    image_dat::{ImageDecoder, md5_hex_str},
    keystore::{AccountKeyMap, StoredDbKey},
};
use crate::{
    chat::{
        ChatConversation, ChatMessage, ConvKind, LatestImagesBatch, Mentions, MsgRef, QuoteRef,
        SelfIdentity, SourceConvActivity, SourceSession, SourceStats,
    },
    error::{CoreError, Result},
};

const TEXT_LIMIT: usize = 4 * 1024 * 1024;
const ZSTD_MAGIC: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];

// --------------------------------------------------------------------------- WCDB zstd 解码

fn bounded_zstd_window(frame: &[u8]) -> Option<bool> {
    let (&descriptor, rest) = frame.strip_prefix(ZSTD_MAGIC)?.split_first()?;
    if descriptor & 0x20 == 0 {
        let window = *rest.first()?;
        let base = 1u64 << (10 + (window >> 3));
        return Some(base + base / 8 * u64::from(window & 7) <= TEXT_LIMIT as u64);
    }
    let start = [0, 1, 2, 4][usize::from(descriptor & 3)];
    let width = [1, 2, 4, 8][usize::from(descriptor >> 6)];
    let mut size = [0u8; 8];
    size[..width].copy_from_slice(rest.get(start..start + width)?);
    Some(u64::from_le_bytes(size) <= (TEXT_LIMIT - if width == 2 { 256 } else { 0 }) as u64)
}

pub fn decode_wcdb_text(value: ValueRef<'_>, compression_type: Option<i64>) -> String {
    let bytes = match value {
        ValueRef::Text(b) | ValueRef::Blob(b) => b,
        _ => return String::new(),
    };
    if bytes.is_empty() {
        return String::new();
    }
    if compression_type != Some(4) && !bytes.starts_with(ZSTD_MAGIC) {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    if bounded_zstd_window(bytes) != Some(true) {
        return String::new();
    }
    let Ok(decoder) = ruzstd::decoding::StreamingDecoder::new(bytes) else {
        return String::new();
    };
    let mut output = Vec::new();
    if decoder
        .take(TEXT_LIMIT as u64 + 1)
        .read_to_end(&mut output)
        .is_err()
        || output.len() > TEXT_LIMIT
    {
        return String::new();
    }
    String::from_utf8_lossy(&output).into_owned()
}

// --------------------------------------------------------------------------- 极简 XML / Protobuf 解析

fn xml_element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    while let Some((_, tail)) = rest.split_once(&open) {
        if tail.starts_with('>') || tail.starts_with('/') || tail.starts_with(char::is_whitespace) {
            let (tag_head, after_open) = tail.split_once('>')?;
            // 跳过自闭合标签（如 `<title />` / `<refermsg/>`），避免错配到后续同名闭合标签
            if tag_head.trim_end().ends_with('/') {
                rest = after_open;
                continue;
            }
            return after_open.split_once(&close).map(|(s, _)| s.trim());
        }
        rest = tail;
    }
    None
}

fn xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let text = xml_element(xml, tag)?;
    let value = if let Some(cdata) = text
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        cdata.to_owned()
    } else {
        unescape_xml(text)
    };
    (!value.is_empty()).then_some(value)
}

fn unescape_xml(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#x20;", " ")
        .replace("&#x0A;", "\n")
        .replace("&#10;", "\n")
        .replace("&amp;", "&")
}

/// 从 `<img ... md5="xxx" .../>` 等 XML 元素中提取指定属性值（严格要求属性名前为空白边界，
/// 防止 `cdnthumbmd5="..."` 误命中 `md5`）。
fn xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{tag}");
    let mut rest = xml;
    while let Some((_, tail)) = rest.split_once(&open) {
        if tail.starts_with('>') || tail.starts_with(char::is_whitespace) || tail.starts_with('/') {
            let head = tail.split_once('>').map(|(h, _)| h).unwrap_or(tail);
            for quote in ['"', '\''] {
                let needle = format!("{attr}={quote}");
                let mut offset = 0usize;
                while let Some(rel) = head[offset..].find(&needle) {
                    let pos = offset + rel;
                    let boundary_ok = pos > 0
                        && head.as_bytes()[pos - 1].is_ascii_whitespace();
                    let val_start = pos + needle.len();
                    if boundary_ok {
                        if let Some(end_rel) = head[val_start..].find(quote) {
                            let trimmed = head[val_start..val_start + end_rel].trim();
                            if !trimmed.is_empty() {
                                return Some(unescape_xml(trimmed));
                            }
                        }
                    }
                    offset = val_start;
                }
            }
        }
        rest = tail;
    }
    None
}

fn pb_varint(input: &mut &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, tail) = input.split_first()?;
        *input = tail;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

fn pb_top_level_bytes(mut input: &[u8], wanted: u64) -> Option<Vec<&[u8]>> {
    let mut fields = Vec::new();
    let mut groups = Vec::new();
    while !input.is_empty() {
        let key = pb_varint(&mut input)?;
        let field = key >> 3;
        if !(1..1 << 29).contains(&field) {
            return None;
        }
        match key & 7 {
            0 => {
                pb_varint(&mut input)?;
            }
            1 => input = input.get(8..)?,
            2 => {
                let len = usize::try_from(pb_varint(&mut input)?).ok()?;
                let (value, rest) = input.split_at_checked(len)?;
                input = rest;
                if field == wanted && groups.is_empty() {
                    fields.push(value);
                }
            }
            3 => groups.push(field),
            4 if groups.pop() == Some(field) => {}
            5 => input = input.get(4..)?,
            _ => return None,
        }
    }
    groups.is_empty().then_some(fields)
}

fn md5_from_resource_packed(packed: &[u8]) -> Option<String> {
    for outer in pb_top_level_bytes(packed, 2)? {
        for inner in pb_top_level_bytes(outer, 1)? {
            let text = std::str::from_utf8(inner).ok()?.trim();
            if text.len() == 32 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(text.to_ascii_lowercase());
            }
        }
    }
    None
}

fn nonempty_utf8(bytes: &[u8]) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?.trim();
    (!value.is_empty() && !value.contains('\0')).then(|| value.to_owned())
}

// --------------------------------------------------------------------------- 数据库快照构建

#[derive(PartialEq, Eq)]
struct DbStamp {
    size: u64,
    mtime_nanos: u128,
    wal_size: Option<u64>,
    wal_mtime_nanos: Option<u128>,
    salt: [u8; 16],
}

fn read_db_stamp(path: &Path) -> Result<DbStamp> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    if meta.len() < 4096 {
        return Err(CoreError::msg(format!(
            "微信数据库不足一页（{}）：{}",
            meta.len(),
            path.display()
        )));
    }
    let mut salt = [0u8; 16];
    file.read_exact(&mut salt)?;
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let wal = wal_metadata(path)?;
    let wal_size = wal.as_ref().map(|m| m.len());
    let wal_mtime_nanos = wal.as_ref().map(|m| {
        m.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    });
    Ok(DbStamp {
        size: meta.len(),
        mtime_nanos,
        wal_size,
        wal_mtime_nanos,
        salt,
    })
}

fn decrypt_single_db_to_file(
    db: &WeChatDb,
    stored: Option<&StoredDbKey>,
    out_path: &Path,
) -> Result<()> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut last_err: Option<CoreError> = None;
    for attempt in 1..=3u64 {
        let before = match read_db_stamp(&db.abs_path) {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(err);
                if attempt < 3 {
                    thread::sleep(Duration::from_millis(60 * attempt));
                }
                continue;
            }
        };
        // 确定性密钥缺失或过期错误无需休眠重试，立即返回
        let material = if &before.salt == SQLITE_HEADER {
            None
        } else {
            let s = stored.ok_or_else(|| {
                CoreError::msg(format!(
                    "缺少微信数据库 {} 的密钥，请先采集微信密钥",
                    db.rel_path
                ))
            })?;
            let current_salt = hex::encode(before.salt);
            if s.salt_hex != current_salt {
                return Err(CoreError::msg(format!(
                    "微信数据库 {} 的密钥已过期（salt 已变化），请重新采集微信密钥",
                    db.rel_path
                )));
            }
            Some((s.key_bytes()?, s.mode))
        };

        let res = (|| -> Result<()> {
            // 严格处理 WAL 读取错误：仅在 NotFound 时视为空（且随后由 stamp 复检发现 WAL 消失并重试），
            // 绝不静默吞掉权限/共享锁 I/O 错误导致丢失未 checkpoint 的最新消息。
            let wal_bytes = if before.wal_size.is_some() {
                match fs::read(suffixed(&db.abs_path, "-wal")) {
                    Ok(bytes) => bytes,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => return Err(e.into()),
                }
            } else {
                Vec::new()
            };
            decrypt_db_file_streaming(
                &db.abs_path,
                &wal_bytes,
                material.as_ref().map(|(k, m)| (&**k, *m)),
                out_path,
            )?;
            if read_db_stamp(&db.abs_path)? != before {
                return Err(CoreError::msg("读取期间微信源文件或 WAL 发生并发写入"));
            }
            Ok(())
        })();
        match res {
            Ok(()) => return Ok(()),
            Err(err) => {
                let _ = fs::remove_file(out_path);
                last_err = Some(err);
                if attempt < 3 {
                    thread::sleep(Duration::from_millis(60 * attempt));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| CoreError::msg(format!("解密 {} 失败", db.rel_path))))
}

fn open_readonly_sqlite(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    Ok(conn)
}

fn has_table(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name=?1 COLLATE NOCASE)",
        [name],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| n != 0)
    .unwrap_or(false)
}

fn table_columns_lower(conn: &Connection, table: &str) -> HashSet<String> {
    let Ok(mut stmt) = conn.prepare("SELECT lower(name) FROM pragma_table_info(?1)") else {
        return HashSet::new();
    };
    stmt.query_map([table], |r| r.get::<_, String>(0))
        .ok()
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

// --------------------------------------------------------------------------- 联系人与会话模型

#[derive(Debug, Clone)]
struct ContactEntry {
    username: String,
    display_name: String,
    remark: String,
    nick_name: String,
    alias: String,
    is_group: bool,
    is_bot: bool,
    member_count: i64,
}

#[derive(Default)]
struct ContactBook {
    contacts: HashMap<String, ContactEntry>,
    /// `(room_username, member_username) -> 群内昵称`
    cards: HashMap<String, HashMap<String, String>>,
    /// `room_username -> member_usernames`
    members: HashMap<String, Vec<String>>,
}

pub fn is_bot_or_system_username(username: &str) -> bool {
    let u = username.trim();
    if u.is_empty() {
        return true;
    }
    if u.starts_with("gh_") {
        return true;
    }
    matches!(
        u,
        "filehelper"
            | "weixin"
            | "fmessage"
            | "newsapp"
            | "medianote"
            | "floatbottle"
            | "qmessage"
            | "tmessage"
            | "qqmail"
            | "mphelper"
            | "notifymessage"
            | "chatroom_session_box"
            | "weixinguanhaozhushou"
            | "brandsessionholder"
            | "brandservicesessionholder"
            | "@placeholder_foldgroup"
            | "qqsafe"
            | "exmail_tool"
            | "weibo"
            | "qqsync"
            | "lbsapp"
            | "shakeapp"
            | "voiceinputapp"
            | "linkedinplugin"
            | "officialaccounts"
            | "service_officialaccounts"
    )
}

impl ContactBook {
    fn load(contact_db: &Connection, session_db: Option<&Connection>) -> Result<Self> {
        let mut book = Self::default();
        for table in ["contact", "stranger"] {
            if !has_table(contact_db, table) {
                continue;
            }
            let cols = table_columns_lower(contact_db, table);
            let col = |name: &'static str| -> &'static str {
                if cols.contains(name) {
                    name
                } else {
                    "NULL"
                }
            };
            let sql = format!(
                "SELECT username, {}, {}, {}, {} FROM {table} WHERE username IS NOT NULL AND username != '' ORDER BY rowid",
                col("local_type"),
                col("remark"),
                col("nick_name"),
                col("alias"),
            );
            let mut stmt = contact_db.prepare(&sql)?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let username: String = row.get::<_, Option<String>>(0)?.unwrap_or_default();
                if username.is_empty() || book.contacts.contains_key(&username) {
                    continue;
                }
                let remark = row.get::<_, Option<String>>(2)?.unwrap_or_default();
                let nick_name = row.get::<_, Option<String>>(3)?.unwrap_or_default();
                let alias = row.get::<_, Option<String>>(4)?.unwrap_or_default();
                let is_group = is_chatroom(&username);
                let is_bot = !is_group && is_bot_or_system_username(&username);
                let display_name = [&remark, &nick_name, &alias]
                    .into_iter()
                    .find(|s| !s.trim().is_empty())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|| username.clone());
                book.contacts.insert(
                    username.clone(),
                    ContactEntry {
                        username,
                        display_name,
                        remark,
                        nick_name,
                        alias,
                        is_group,
                        is_bot,
                        member_count: 0,
                    },
                );
            }
        }

        if has_table(contact_db, "chat_room")
            && has_table(contact_db, "chatroom_member")
            && has_table(contact_db, "name2id")
        {
            if let Ok(mut stmt) = contact_db.prepare(
                "SELECT DISTINCT r.username, n.username \
                 FROM chat_room r \
                 LEFT JOIN chatroom_member m ON m.room_id = r.id \
                 LEFT JOIN (SELECT rowid AS member_id, username FROM name2id) n ON n.member_id = m.member_id \
                 WHERE r.username IS NOT NULL",
            ) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(row)) = rows.next() {
                        let Ok(room) = row.get::<_, String>(0) else {
                            continue;
                        };
                        let members = book.members.entry(room.clone()).or_default();
                        if let Ok(Some(member)) = row.get::<_, Option<String>>(1) {
                            if !member.is_empty() && !members.contains(&member) {
                                members.push(member);
                            }
                        }
                        let count = members.len() as i64;
                        book.contacts
                            .entry(room.clone())
                            .or_insert_with(|| ContactEntry {
                                username: room.clone(),
                                display_name: room.clone(),
                                remark: String::new(),
                                nick_name: String::new(),
                                alias: String::new(),
                                is_group: true,
                                is_bot: false,
                                member_count: count,
                            })
                            .member_count = count;
                    }
                }
            }
        }

        if has_table(contact_db, "chat_room") {
            let cols = table_columns_lower(contact_db, "chat_room");
            for col in ["ext_buffer", "room_data"] {
                if !cols.contains(col) {
                    continue;
                }
                let sql = format!(
                    "SELECT username, {col} FROM chat_room WHERE username IS NOT NULL"
                );
                if let Ok(mut stmt) = contact_db.prepare(&sql) {
                    if let Ok(mut rows) = stmt.query([]) {
                        while let Ok(Some(row)) = rows.next() {
                            let Ok(room) = row.get::<_, String>(0) else {
                                continue;
                            };
                            let Ok(ValueRef::Blob(buf)) = row.get_ref(1) else {
                                continue;
                            };
                            for member in pb_top_level_bytes(buf, 1).unwrap_or_default() {
                                let field = |n| {
                                    nonempty_utf8(pb_top_level_bytes(member, n)?.first()?)
                                };
                                if let Some(id) = field(1) {
                                    let members = book.members.entry(room.clone()).or_default();
                                    if !members.contains(&id) {
                                        members.push(id.clone());
                                    }
                                    if let Some(card) = field(2) {
                                        book.cards
                                            .entry(room.clone())
                                            .or_default()
                                            .insert(id, card);
                                    }
                                }
                            }
                            if let Some(members) = book.members.get(&room) {
                                let count = members.len() as i64;
                                book.contacts
                                    .entry(room.clone())
                                    .or_insert_with(|| ContactEntry {
                                        username: room.clone(),
                                        display_name: room.clone(),
                                        remark: String::new(),
                                        nick_name: String::new(),
                                        alias: String::new(),
                                        is_group: true,
                                        is_bot: false,
                                        member_count: count,
                                    })
                                    .member_count = count;
                            }
                        }
                    }
                }
            }

            if has_table(contact_db, "chatroom_member") && has_table(contact_db, "name2id") {
                let mcols = table_columns_lower(contact_db, "chatroom_member");
                if let Some(col) = ["display_name", "room_nickname", "nick_name"]
                    .into_iter()
                    .find(|k| mcols.contains(*k))
                {
                    let sql = format!(
                        "SELECT r.username, n.username, m.{col} \
                         FROM chatroom_member m \
                         JOIN chat_room r ON r.id = m.room_id \
                         JOIN name2id n ON n.rowid = m.member_id \
                         WHERE trim(m.{col}) != '' AND r.username IS NOT NULL AND n.username IS NOT NULL"
                    );
                    if let Ok(mut stmt) = contact_db.prepare(&sql) {
                        if let Ok(mut rows) = stmt.query([]) {
                            while let Ok(Some(row)) = rows.next() {
                                if let (Ok(room), Ok(user), Ok(card)) = (
                                    row.get::<_, String>(0),
                                    row.get::<_, String>(1),
                                    row.get::<_, String>(2),
                                ) {
                                    book.cards.entry(room).or_default().insert(user, card);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 从 SessionNoContactInfoTable 补全未命名群聊标题
        if let Some(sess) = session_db {
            if has_table(sess, "SessionNoContactInfoTable") {
                if let Ok(mut stmt) = sess.prepare(
                    "SELECT username, session_title FROM SessionNoContactInfoTable \
                     WHERE (username LIKE '%@chatroom' OR username LIKE '%@im.chatroom') \
                     AND trim(session_title) != ''",
                ) {
                    if let Ok(mut rows) = stmt.query([]) {
                        while let Ok(Some(row)) = rows.next() {
                            if let (Ok(room), Ok(title)) =
                                (row.get::<_, String>(0), row.get::<_, String>(1))
                            {
                                let entry = book.contacts.entry(room.clone()).or_insert_with(
                                    || ContactEntry {
                                        username: room.clone(),
                                        display_name: room.clone(),
                                        remark: String::new(),
                                        nick_name: String::new(),
                                        alias: String::new(),
                                        is_group: true,
                                        is_bot: false,
                                        member_count: 0,
                                    },
                                );
                                if entry.display_name == entry.username {
                                    entry.display_name = title.trim().to_string();
                                }
                            }
                        }
                    }
                }
            }
        }

        // 对仍以 `xxx@chatroom` 为显示名的未命名群聊，用前 4 位群成员昵称拼接可读名称
        let unnamed_rooms: Vec<String> = book
            .contacts
            .iter()
            .filter(|(_, c)| c.is_group && c.display_name == c.username)
            .map(|(k, _)| k.clone())
            .collect();
        for room in unnamed_rooms {
            if let Some(members) = book.members.get(&room) {
                let sample_names: Vec<String> = members
                    .iter()
                    .take(4)
                    .map(|m| book.display_name_in_room(&room, m))
                    .filter(|s| !s.is_empty())
                    .collect();
                if !sample_names.is_empty() {
                    if let Some(entry) = book.contacts.get_mut(&room) {
                        entry.display_name = sample_names.join("、");
                    }
                }
            }
        }

        Ok(book)
    }

    fn display_name(&self, username: &str) -> String {
        self.contacts
            .get(username)
            .map(|c| c.display_name.clone())
            .unwrap_or_else(|| username.to_string())
    }

    fn card(&self, room: &str, user: &str) -> Option<&str> {
        self.cards.get(room)?.get(user).map(String::as_str)
    }

    fn display_name_in_room(&self, room: &str, user: &str) -> String {
        if let Some(card) = self.card(room, user) {
            if !card.trim().is_empty() {
                return card.trim().to_string();
            }
        }
        self.display_name(user)
    }

    /// 仅收集本人的全局昵称/备注/微信号（不把 A 群名片混入全局列表，防止在 B 群兜底 `@昵称` 串群误触）。
    fn self_names(&self, account_wxid: &str) -> Vec<String> {
        let mut names = Vec::new();
        let mut push_unique = |raw: &str| {
            let t = raw.trim();
            if !t.is_empty() && !names.iter().any(|x| x == t) {
                names.push(t.to_string());
            }
        };
        for (username, c) in &self.contacts {
            if is_self_wxid(account_wxid, username) {
                push_unique(&c.remark);
                push_unique(&c.nick_name);
                push_unique(&c.alias);
            }
        }
        names
    }

    fn participant_alias_groups(
        &self,
        account_wxid: &str,
        user_ids: &HashSet<String>,
    ) -> Vec<Vec<String>> {
        let mut sorted: Vec<&String> = user_ids
            .iter()
            .filter(|u| !u.is_empty() && !is_self_wxid(account_wxid, u))
            .collect();
        sorted.sort();
        let mut groups = Vec::new();
        for uid in sorted {
            let mut aliases = Vec::new();
            let mut push_unique = |raw: &str| {
                let t = raw.trim();
                if !t.is_empty() && !aliases.iter().any(|x| x == t) {
                    aliases.push(t.to_string());
                }
            };
            if let Some(c) = self.contacts.get(uid) {
                push_unique(&c.remark);
                push_unique(&c.nick_name);
                push_unique(&c.alias);
            }
            let mut g_cards: Vec<&String> = self
                .cards
                .values()
                .filter_map(|map| map.get(uid))
                .collect();
            g_cards.sort();
            for card in g_cards {
                push_unique(card);
            }
            if !aliases.is_empty() {
                groups.push(aliases);
            }
        }
        groups
    }
}

// --------------------------------------------------------------------------- 消息分片封装

struct OpenShard {
    shard_tag: String,
    conn: Connection,
    senders: HashMap<i64, String>,
    /// `table_name (Msg_<md5>) -> chat_username`
    tables: BTreeMap<String, String>,
    /// `chat_username -> table_name`
    chat_to_table: HashMap<String, String>,
    /// 每张表是否包含 `source` / `WCDB_CT_source` / `compress_content` / `WCDB_CT_message_content`
    table_cols: HashMap<String, TableColumnFlags>,
}

#[derive(Clone, Copy, Default)]
struct TableColumnFlags {
    has_source: bool,
    has_wcdb_ct_source: bool,
    has_compress_content: bool,
    has_wcdb_ct_message_content: bool,
}

fn msg_table_name(username: &str) -> String {
    format!("Msg_{}", md5_hex_str(username))
}

fn is_msg_table(name: &str) -> bool {
    name.strip_prefix("Msg_")
        .is_some_and(|hash| hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn load_open_shard(
    rel_path: &str,
    snap_path: &Path,
    contact_hash_map: &HashMap<String, String>,
) -> Result<OpenShard> {
    let conn = open_readonly_sqlite(snap_path)?;
    let table_names: Vec<String> = conn
        .prepare("SELECT name FROM main.sqlite_schema WHERE type='table' AND name GLOB 'Msg_*'")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<_>>()?;

    let mut senders = HashMap::new();
    if !table_names.is_empty() && has_table(&conn, "Name2Id") {
        if let Ok(mut stmt) =
            conn.prepare("SELECT rowid, user_name FROM Name2Id WHERE user_name IS NOT NULL")
        {
            if let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            {
                for pair in rows.flatten() {
                    senders.insert(pair.0, pair.1);
                }
            }
        }
    }

    let sender_hash_map: HashMap<String, String> = senders
        .values()
        .map(|u| (msg_table_name(u), u.clone()))
        .collect();

    let mut tables = BTreeMap::new();
    let mut chat_to_table = HashMap::new();
    let mut table_cols = HashMap::new();
    for tbl in table_names {
        if !is_msg_table(&tbl) {
            continue;
        }
        let username = sender_hash_map
            .get(&tbl)
            .or_else(|| contact_hash_map.get(&tbl))
            .cloned()
            .unwrap_or_else(|| tbl.clone());
        let cols = table_columns_lower(&conn, &tbl);
        table_cols.insert(
            tbl.clone(),
            TableColumnFlags {
                has_source: cols.contains("source"),
                has_wcdb_ct_source: cols.contains("wcdb_ct_source"),
                has_compress_content: cols.contains("compress_content"),
                has_wcdb_ct_message_content: cols.contains("wcdb_ct_message_content"),
            },
        );
        chat_to_table.insert(username.clone(), tbl.clone());
        tables.insert(tbl, username);
    }

    let shard_tag = rel_path
        .rsplit('/')
        .next()
        .unwrap_or(rel_path)
        .trim_end_matches(".db")
        .to_string();

    Ok(OpenShard {
        shard_tag,
        conn,
        senders,
        tables,
        chat_to_table,
        table_cols,
    })
}

// --------------------------------------------------------------------------- 临时明文快照目录守卫

struct SnapshotDirGuard {
    dir: PathBuf,
}

impl Drop for SnapshotDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// --------------------------------------------------------------------------- 延迟解密消息分片与资源库

struct LazyShard {
    db: WeChatDb,
    shard_tag: String,
    stored_key: Option<StoredDbKey>,
    snap_path: PathBuf,
    opened: Mutex<Option<OpenShard>>,
}

impl LazyShard {
    /// 返回该分片（含 `-wal`）的最新修改时间戳（秒），供增量轮询跳过远早于游标的历史归档分片。
    fn latest_mtime_secs(&self) -> u64 {
        self.db
            .mtime_secs
            .max(self.db.wal_mtime_secs.unwrap_or(0))
    }

    fn is_opened(&self) -> bool {
        self.opened
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
    }
}

struct LazyResourceDb {
    meta: Option<(WeChatDb, Option<StoredDbKey>, PathBuf)>,
    /// `None` = 尚未尝试打开；`Some(conn_opt)` = 已尝试（可能无密钥/不存在而为 `None`）
    opened: Mutex<Option<Option<Connection>>>,
}

// --------------------------------------------------------------------------- WeChatSession

/// 单次只读微信快照会话。
/// 字段顺序保证所有 SQLite `Connection`（位于 `shards` 与 `resource_db` 内）均先于 `_guard` 释放，
/// 确保 Windows 上清理临时目录不因文件句柄占用失败。
pub struct WeChatSession {
    source_id: String,
    account: WeChatAccount,
    contacts: ContactBook,
    contact_hash_map: HashMap<String, String>,
    conversations: Vec<ChatConversation>,
    conv_by_id: HashMap<String, ChatConversation>,
    shards: Vec<LazyShard>,
    resource_db: LazyResourceDb,
    self_names_cache: Vec<String>,
    image_decoder: Arc<ImageDecoder>,
    media_cache_dir: PathBuf,
    allowed_roots: Vec<PathBuf>,
    /// 按需打开分片后聚合缓存的已知撤回消息：`conv_id -> HashSet<server_id_str>`
    recalled_by_conv: RwLock<HashMap<String, HashSet<String>>>,
    _guard: SnapshotDirGuard,
}

fn to_ms(ts: i64) -> i64 {
    if ts <= 0 {
        0
    } else if ts >= 10_000_000_000 {
        ts
    } else {
        ts.saturating_mul(1000)
    }
}

fn ms_to_secs_floor(ms: i64) -> i64 {
    ms.div_euclid(1000)
}

fn ms_to_secs_ceil(ms: i64) -> i64 {
    ms.saturating_add(999).div_euclid(1000)
}

fn message_timestamp_ms(create_time: i64, sort_seq: i64) -> i64 {
    let base_ms = to_ms(create_time);
    if base_ms > 0 && sort_seq >= base_ms && sort_seq < base_ms.saturating_add(1000) {
        sort_seq
    } else {
        base_ms
    }
}

fn strip_group_sender_prefix<'a>(
    body: &'a str,
    sender: Option<&'a str>,
    is_group: bool,
) -> (Option<&'a str>, &'a str) {
    if is_group {
        if let Some((prefix, text)) = body.split_once(":\n") {
            let valid = !prefix.is_empty()
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-@.".contains(&b));
            if valid && (sender.is_none() || sender == Some(prefix) || prefix.starts_with("wxid_"))
            {
                return (sender.or(Some(prefix)), text);
            }
        }
    }
    (sender, body)
}

fn effective_subtype(base: u32, sub: u32, body: &str) -> u32 {
    if base == 49 && sub == 0 {
        let app = xml_element(body, "appmsg").unwrap_or(body);
        let ty = xml_tag_text(app, "type")
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);
        if ty == 0 && (app.contains("<finderFeed>") || app.contains("<finderfeed>")) {
            return 51;
        }
        ty
    } else {
        sub
    }
}

/// 严格校验撤回语义：`local_type == 10002` 是通用 `<sysmsg>` 类型（还包含拍一拍、入群模板等），
/// 绝不能对全部 `10002` 一律判为撤回。
fn is_revoke_message(base: u32, body: &str) -> bool {
    if !matches!(base, 10000 | 10002) {
        return false;
    }
    body.contains("<revokemsg")
        || body.contains("type=\"revokemsg\"")
        || body.contains("type='revokemsg'")
        || body.contains("撤回了一条消息")
        || body.to_ascii_lowercase().contains("recalled a message")
}

/// 仅从 `<revokemsg>...</revokemsg>` 块内提取被撤回消息 ID，绝不回退到全文任意 `<msgid>`。
fn extract_revoked_target_id(body: &str) -> Option<String> {
    let block = xml_element(body, "revokemsg")?;
    for tag in ["newmsgid", "msgid"] {
        if let Some(id) = xml_tag_text(block, tag) {
            let trimmed = id.trim();
            if !trimmed.is_empty() && trimmed != "0" {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn parse_mentions(
    account_wxid: &str,
    source_xml: &str,
    reply_text: &str,
    is_group: bool,
    self_names_in_room: &[String],
) -> Mentions {
    let mut mentions = Mentions::default();
    if !is_group {
        return mentions;
    }
    let mut parsed_list = false;
    if let Some(at_raw) = xml_tag_text(source_xml, "atuserlist") {
        for raw_item in at_raw.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                continue;
            }
            parsed_list = true;
            if item.eq_ignore_ascii_case("announcement@all")
                || item.eq_ignore_ascii_case("notify@all")
                || item == "all"
            {
                mentions.all = true;
            } else if is_self_wxid(account_wxid, item) {
                mentions.me = true;
            } else {
                mentions.others = true;
            }
        }
    }
    if reply_text.contains("@所有人")
        || reply_text.contains("@All\u{2005}")
        || reply_text.contains("@all\u{2005}")
    {
        mentions.all = true;
    }
    // 兜底：若某些客户端版本或测试样例未写 `<atuserlist>`，检测群聊正文中的 `@我的群昵称\u{2005}` / `@我的昵称 `
    if !parsed_list && !mentions.me {
        for name in self_names_in_room {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pat = format!("@{trimmed}");
            let mut rest = reply_text;
            while let Some(pos) = rest.find(&pat) {
                let after = &rest[pos + pat.len()..];
                let boundary_ok = after.is_empty()
                    || after.starts_with('\u{2005}')
                    || after.starts_with(' ')
                    || after.starts_with('\n')
                    || after.starts_with('\r')
                    || after.starts_with('\t')
                    || after.starts_with('，')
                    || after.starts_with(',')
                    || after.starts_with('：')
                    || after.starts_with(':');
                if boundary_ok {
                    mentions.me = true;
                    break;
                }
                rest = after;
            }
            if mentions.me {
                break;
            }
        }
    }
    mentions
}

fn format_appmsg_content(
    sub: u32,
    body: &str,
    contacts: &ContactBook,
    conv_id: &str,
) -> (String, String, Option<QuoteRef>, u8) {
    let app = xml_element(body, "appmsg").unwrap_or(body);
    match sub {
        // 引用回复
        57 => {
            let reply_body = xml_tag_text(app, "title").unwrap_or_default().trim().to_string();
            let quote = xml_element(app, "refermsg").map(|ref_xml| {
                let svrid = xml_tag_text(ref_xml, "svrid")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "0");
                let raw_speaker = xml_tag_text(ref_xml, "displayname").or_else(|| {
                    xml_tag_text(ref_xml, "chatusr")
                        .or_else(|| xml_tag_text(ref_xml, "fromusr"))
                        .map(|u| contacts.display_name_in_room(conv_id, &u))
                });
                let raw_content = xml_tag_text(ref_xml, "content").unwrap_or_default();
                let quoted_text = if raw_content.trim_start().starts_with('<') {
                    xml_tag_text(&raw_content, "title")
                        .unwrap_or_else(|| "[引用消息]".to_string())
                } else if is_chatroom(conv_id) {
                    strip_group_sender_prefix(&raw_content, None, true)
                        .1
                        .to_string()
                } else {
                    raw_content
                };
                QuoteRef {
                    msg_id: svrid,
                    sender_name: raw_speaker.filter(|s| !s.trim().is_empty()),
                    text: quoted_text.trim().to_string(),
                }
            });
            let text = match &quote {
                Some(q) if !q.text.is_empty() => {
                    let prefix = match &q.sender_name {
                        Some(name) if !name.is_empty() => format!("> {name}：{}", q.text),
                        _ => format!("> {}", q.text),
                    };
                    if reply_body.is_empty() {
                        prefix
                    } else {
                        format!("{prefix}\n{reply_body}")
                    }
                }
                _ => reply_body.clone(),
            };
            (text, reply_body, quote, 1)
        }
        // 文件
        6 => {
            let name = xml_tag_text(app, "title").unwrap_or_default();
            let text = if name.is_empty() {
                "[文件]".to_string()
            } else {
                format!("[文件: {name}]")
            };
            (text.clone(), text, None, 0)
        }
        // 合并转发聊天记录
        19 => {
            let title = xml_tag_text(app, "title").unwrap_or_else(|| "聊天记录".into());
            let des = xml_tag_text(app, "des").unwrap_or_default();
            let text = if des.is_empty() {
                format!("[聊天记录] {title}")
            } else {
                format!("[聊天记录] {title}\n{des}")
            };
            (text.clone(), text, None, 0)
        }
        // 小程序
        33 | 36 => {
            let title = xml_tag_text(app, "title").unwrap_or_default();
            let text = if title.is_empty() {
                "[小程序]".to_string()
            } else {
                format!("[小程序] {title}")
            };
            (text.clone(), text, None, 0)
        }
        // 视频号
        51 => {
            let feed = xml_element(app, "finderFeed").or_else(|| xml_element(app, "finderfeed"));
            let mut parts = vec!["[视频号]".to_string()];
            if let Some(f) = feed {
                if let Some(nick) = xml_tag_text(f, "nickname") {
                    parts.push(nick);
                }
                if let Some(desc) = xml_tag_text(f, "desc") {
                    parts.push(desc);
                }
            } else if let Some(title) = xml_tag_text(app, "title") {
                parts.push(title);
            }
            let text = parts.join(" ");
            (text.clone(), text, None, 0)
        }
        // 转账 / 红包
        2000 | 2001 => {
            let label = if sub == 2000 { "转账" } else { "红包" };
            let pay = xml_element(app, "wcpayinfo").unwrap_or(app);
            let mut parts = vec![format!("[{label}]")];
            for tag in ["feedesc", "pay_memo", "sendertitle", "receivertitle"] {
                if let Some(v) = xml_tag_text(pay, tag) {
                    parts.push(v);
                }
            }
            let text = parts.join(" ");
            (text.clone(), text, None, 0)
        }
        // 链接 / 其他 appmsg
        _ => {
            let mut parts = Vec::new();
            for tag in ["title", "des", "url"] {
                if let Some(v) = xml_tag_text(app, tag) {
                    parts.push(v);
                }
            }
            let text = if parts.is_empty() {
                "[链接]".to_string()
            } else {
                parts.join("\n")
            };
            (text.clone(), text, None, 0)
        }
    }
}

struct ParsedRow {
    msg: ChatMessage,
    server_id: i64,
    local_id: i64,
    sort_seq: i64,
    create_time: i64,
    shard_tag: String,
    is_revoke: bool,
    /// 延迟图片解码所需的原始 XML（仅对 `base == 3` 且未立即解码时保留，避免截断前浪费磁盘与 CPU）
    deferred_img_body: Option<String>,
}

fn filter_visible_conversations(
    account_wxid: &str,
    conversations: &[ChatConversation],
) -> Vec<ChatConversation> {
    conversations
        .iter()
        .filter(|c| {
            if c.kind == ConvKind::Group {
                return true;
            }
            if c.is_bot {
                return false;
            }
            !is_self_wxid(account_wxid, &c.peer_id)
        })
        .cloned()
        .collect()
}

fn load_contacts_and_conversations(
    source_id: &str,
    dbs: &[WeChatDb],
    key_map: &AccountKeyMap,
    snap_dir: &Path,
) -> Result<(
    ContactBook,
    Vec<ChatConversation>,
    HashMap<String, ChatConversation>,
)> {
    let find_db = |rel: &str| dbs.iter().find(|d| d.rel_path == rel);

    let contact_db_meta = find_db("contact/contact.db")
        .ok_or_else(|| CoreError::msg("微信账号目录缺少 contact/contact.db"))?;
    let contact_snap = snap_dir.join("contact.db");
    decrypt_single_db_to_file(
        contact_db_meta,
        key_map.keys.get("contact/contact.db"),
        &contact_snap,
    )?;
    let contact_conn = open_readonly_sqlite(&contact_snap)?;

    let session_conn = if let Some(sess_meta) = find_db("session/session.db") {
        let sess_snap = snap_dir.join("session.db");
        decrypt_single_db_to_file(
            sess_meta,
            key_map.keys.get("session/session.db"),
            &sess_snap,
        )?;
        Some(open_readonly_sqlite(&sess_snap)?)
    } else {
        None
    };

    let contacts = ContactBook::load(&contact_conn, session_conn.as_ref())?;
    drop(contact_conn);

    // 加载会话列表
    let mut conversations = Vec::new();
    let mut conv_by_id = HashMap::new();
    if let Some(ref sess_conn) = session_conn {
        if has_table(sess_conn, "SessionTable") {
            let (title_col, join_clause) = if has_table(sess_conn, "SessionNoContactInfoTable") {
                (
                    "t.session_title",
                    "LEFT JOIN SessionNoContactInfoTable t ON t.username = s.username",
                )
            } else {
                ("NULL", "")
            };
            let sql = format!(
                "SELECT s.username, {title_col}, coalesce(s.last_timestamp, 0), coalesce(s.sort_timestamp, 0) \
                 FROM SessionTable s {join_clause} \
                 WHERE s.username IS NOT NULL AND s.username != '' \
                 ORDER BY coalesce(s.sort_timestamp, 0) DESC, coalesce(s.last_timestamp, 0) DESC"
            );
            if let Ok(mut stmt) = sess_conn.prepare(&sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    while let Ok(Some(row)) = rows.next() {
                        let Ok(username) = row.get::<_, String>(0) else {
                            continue;
                        };
                        if username.is_empty() || conv_by_id.contains_key(&username) {
                            continue;
                        }
                        let sess_title = row
                            .get::<_, Option<String>>(1)
                            .ok()
                            .flatten()
                            .unwrap_or_default();
                        let last_ts = row.get::<_, i64>(2).unwrap_or(0);
                        let sort_ts = row.get::<_, i64>(3).unwrap_or(0);
                        let last_active = to_ms(last_ts.max(sort_ts));

                        let contact = contacts.contacts.get(&username);
                        let is_group = is_chatroom(&username);
                        let is_bot = !is_group
                            && (is_bot_or_system_username(&username)
                                || contact.is_some_and(|c| c.is_bot));
                        let title = contact
                            .map(|c| c.display_name.as_str())
                            .filter(|n| !n.is_empty() && *n != username)
                            .or_else(|| {
                                let t = sess_title.trim();
                                (!t.is_empty()).then_some(t)
                            })
                            .unwrap_or(&username)
                            .to_string();
                        let member_count = if is_group {
                            contact.map(|c| c.member_count).unwrap_or(0)
                        } else {
                            2
                        };
                        let nick_name = if is_group {
                            String::new()
                        } else {
                            contact
                                .map(|c| c.nick_name.trim())
                                .filter(|n| !n.is_empty() && *n != title)
                                .unwrap_or("")
                                .to_string()
                        };
                        let conv = ChatConversation {
                            source: source_id.to_string(),
                            conv_id: username.clone(),
                            kind: if is_group {
                                ConvKind::Group
                            } else {
                                ConvKind::Direct
                            },
                            title,
                            nick_name,
                            peer_id: if is_group {
                                String::new()
                            } else {
                                username.clone()
                            },
                            member_count,
                            last_active,
                            is_bot,
                        };
                        conv_by_id.insert(username, conv.clone());
                        conversations.push(conv);
                    }
                }
            }
        }
    }
    drop(session_conn);

    Ok((contacts, conversations, conv_by_id))
}

impl WeChatSession {
    /// 仅解密 `contact.db` 与 `session.db` 读取会话目录，不触碰任何消息分片，读完即销毁临时目录。
    pub fn list_conversations_only(
        source_id: &str,
        account: &WeChatAccount,
        dbs: &[WeChatDb],
        key_map: &AccountKeyMap,
        snapshots_dir: &Path,
    ) -> Result<Vec<ChatConversation>> {
        fs::create_dir_all(snapshots_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(snapshots_dir, fs::Permissions::from_mode(0o700));
        }

        let nonce = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let snap_dir =
            snapshots_dir.join(format!("wechat_conv_{}_{}", crate::model::now_ms(), nonce));
        fs::create_dir_all(&snap_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700));
        }
        let _guard = SnapshotDirGuard {
            dir: snap_dir.clone(),
        };

        let (_, conversations, _) =
            load_contacts_and_conversations(source_id, dbs, key_map, &snap_dir)?;
        Ok(filter_visible_conversations(&account.wxid, &conversations))
    }

    pub fn open(
        source_id: String,
        account: WeChatAccount,
        dbs: &[WeChatDb],
        key_map: &AccountKeyMap,
        snapshots_dir: &Path,
        media_cache_dir: PathBuf,
        image_decoder: Arc<ImageDecoder>,
    ) -> Result<Self> {
        fs::create_dir_all(snapshots_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(snapshots_dir, fs::Permissions::from_mode(0o700));
        }

        let nonce = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let snap_dir = snapshots_dir.join(format!("wechat_{}_{}", crate::model::now_ms(), nonce));
        fs::create_dir_all(&snap_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&snap_dir, fs::Permissions::from_mode(0o700));
        }
        let guard = SnapshotDirGuard {
            dir: snap_dir.clone(),
        };

        let find_db = |rel: &str| dbs.iter().find(|d| d.rel_path == rel);
        let (contacts, conversations, conv_by_id) =
            load_contacts_and_conversations(&source_id, dbs, key_map, &snap_dir)?;

        // 仅构建分片元数据，按需流式解密打开（避免每 5 秒轮询全量解密历史归档分片）
        let mut msg_dbs: Vec<&WeChatDb> = dbs
            .iter()
            .filter(|d| is_message_shard(&d.rel_path))
            .collect();
        msg_dbs.sort_by_key(|db| {
            let n = db
                .rel_path
                .trim_start_matches("message/message_")
                .trim_start_matches("message/msg_")
                .trim_end_matches(".db")
                .trim_start_matches('0');
            std::cmp::Reverse((n.len(), n))
        });

        if msg_dbs.is_empty() {
            return Err(CoreError::msg(
                "未找到可读的微信消息分片（message/message_*.db）",
            ));
        }

        let contact_hash_map: HashMap<String, String> = contacts
            .contacts
            .keys()
            .chain(conv_by_id.keys())
            .map(|u| (msg_table_name(u), u.clone()))
            .collect();

        let mut shards = Vec::with_capacity(msg_dbs.len());
        for (idx, mdb) in msg_dbs.iter().enumerate() {
            let shard_tag = mdb
                .rel_path
                .rsplit('/')
                .next()
                .unwrap_or(&mdb.rel_path)
                .trim_end_matches(".db")
                .to_string();
            shards.push(LazyShard {
                db: (*mdb).clone(),
                shard_tag,
                stored_key: key_map.keys.get(&mdb.rel_path).cloned(),
                snap_path: snap_dir.join(format!("msg_shard_{idx}.db")),
                opened: Mutex::new(None),
            });
        }

        // 可选延迟解密 message_resource.db（仅当图片消息缺少内联 md5 属性时才打开）
        let resource_db = LazyResourceDb {
            meta: find_db("message/message_resource.db").map(|res_meta| {
                (
                    res_meta.clone(),
                    key_map.keys.get("message/message_resource.db").cloned(),
                    snap_dir.join("message_resource.db"),
                )
            }),
            opened: Mutex::new(None),
        };

        let self_names_cache = contacts.self_names(&account.wxid);
        fs::create_dir_all(&media_cache_dir)?;
        let allowed_roots = fs::canonicalize(&media_cache_dir)
            .map(|p| vec![p])
            .unwrap_or_else(|_| vec![media_cache_dir.clone()]);

        Ok(Self {
            source_id,
            account,
            contacts,
            contact_hash_map,
            conversations,
            conv_by_id,
            shards,
            resource_db,
            self_names_cache,
            image_decoder,
            media_cache_dir,
            allowed_roots,
            recalled_by_conv: RwLock::new(HashMap::new()),
            _guard: guard,
        })
    }

    fn scan_shard_recalled_ids(shard: &OpenShard) -> HashMap<String, HashSet<String>> {
        let mut recalled: HashMap<String, HashSet<String>> = HashMap::new();
        for (table, conv_id) in &shard.tables {
            let flags = shard
                .table_cols
                .get(table)
                .copied()
                .unwrap_or_default();
            let compress_col = if flags.has_compress_content {
                "compress_content"
            } else {
                "NULL"
            };
            let ct_col = if flags.has_wcdb_ct_message_content {
                "WCDB_CT_message_content"
            } else {
                "NULL"
            };
            let escaped = table.replace('"', "\"\"");
            let sql = format!(
                "SELECT coalesce(server_id, 0), local_type, message_content, {compress_col}, {ct_col} \
                 FROM \"{escaped}\" WHERE (local_type & 4294967295) IN (10000, 10002)"
            );
            let Ok(mut stmt) = shard.conn.prepare(&sql) else {
                continue;
            };
            let Ok(mut rows) = stmt.query([]) else {
                continue;
            };
            while let Ok(Some(row)) = rows.next() {
                let server_id = row.get::<_, i64>(0).unwrap_or(0);
                let raw_type = row.get::<_, i64>(1).unwrap_or(0) as u64;
                let base = raw_type as u32;
                let ct = row.get::<_, Option<i64>>(4).ok().flatten();
                let mut body = decode_wcdb_text(row.get_ref(2).unwrap_or(ValueRef::Null), ct);
                if body.is_empty() {
                    body = decode_wcdb_text(row.get_ref(3).unwrap_or(ValueRef::Null), None);
                }
                if !is_revoke_message(base, &body) {
                    continue;
                }
                let set = recalled.entry(conv_id.clone()).or_default();
                if let Some(target_id) = extract_revoked_target_id(&body) {
                    set.insert(target_id);
                }
                if server_id != 0 {
                    set.insert(server_id.to_string());
                }
            }
        }
        recalled
    }

    /// 按需解密并打开指定下标的分片；首次打开时顺带扫描该分片内的撤回索引并合入 `recalled_by_conv`。
    fn with_shard<T>(
        &self,
        shard_idx: usize,
        f: impl FnOnce(&OpenShard) -> Result<T>,
    ) -> Result<T> {
        let lazy = &self.shards[shard_idx];
        let mut guard = lazy.opened.lock().unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            decrypt_single_db_to_file(&lazy.db, lazy.stored_key.as_ref(), &lazy.snap_path)?;
            let open_shard =
                load_open_shard(&lazy.db.rel_path, &lazy.snap_path, &self.contact_hash_map)?;
            let shard_recalled = Self::scan_shard_recalled_ids(&open_shard);
            if !shard_recalled.is_empty() {
                let mut map = self
                    .recalled_by_conv
                    .write()
                    .unwrap_or_else(|p| p.into_inner());
                for (cid, ids) in shard_recalled {
                    map.entry(cid).or_default().extend(ids);
                }
            }
            *guard = Some(open_shard);
        }
        f(guard.as_ref().expect("shard just initialized"))
    }

    /// 判断某分片是否可能包含 `since_ms` 之后的数据（留出 1 小时安全裕量防止文件系统时间戳偏差）。
    fn shard_may_contain_since(lazy: &LazyShard, since_ms: i64) -> bool {
        if since_ms <= 0 {
            return true;
        }
        let mtime = lazy.latest_mtime_secs();
        if mtime == 0 {
            return true;
        }
        let floor_secs = ms_to_secs_floor(since_ms);
        if floor_secs <= 3600 {
            return true;
        }
        mtime >= (floor_secs - 3600) as u64
    }

    fn lookup_resource_md5(
        &self,
        conv_id: &str,
        server_id: i64,
        local_id: i64,
        create_time: i64,
    ) -> Option<String> {
        let mut guard = self
            .resource_db
            .opened
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if guard.is_none() {
            let conn = self.resource_db.meta.as_ref().and_then(|(meta, key, snap)| {
                decrypt_single_db_to_file(meta, key.as_ref(), snap).ok()?;
                open_readonly_sqlite(snap).ok()
            });
            *guard = Some(conn);
        }
        let conn = guard.as_ref().and_then(|opt| opt.as_ref())?;
        if !has_table(conn, "MessageResourceInfo") || !has_table(conn, "ChatName2Id") {
            return None;
        }
        let packed: Option<Vec<u8>> = if server_id > 0 {
            conn.query_row(
                "SELECT CASE WHEN length(i.packed_info) <= 65536 THEN i.packed_info END \
                 FROM MessageResourceInfo i \
                 JOIN ChatName2Id c ON c.rowid = i.chat_id \
                 WHERE c.user_name = ?1 AND i.message_svr_id = ?2 LIMIT 1",
                params![conv_id, server_id],
                |r| r.get(0),
            )
            .ok()
            .flatten()
        } else {
            conn.query_row(
                "SELECT CASE WHEN length(i.packed_info) <= 65536 THEN i.packed_info END \
                 FROM MessageResourceInfo i \
                 JOIN ChatName2Id c ON c.rowid = i.chat_id \
                 WHERE c.user_name = ?1 AND i.message_local_id = ?2 AND i.message_create_time = ?3 LIMIT 1",
                params![conv_id, local_id, create_time],
                |r| r.get(0),
            )
            .ok()
            .flatten()
        };
        packed.as_deref().and_then(md5_from_resource_packed)
    }

    fn resolve_image_for_message(
        &self,
        conv_id: &str,
        body: &str,
        server_id: i64,
        local_id: i64,
        create_time: i64,
    ) -> Vec<String> {
        let md5 = xml_attr(body, "img", "md5")
            .or_else(|| self.lookup_resource_md5(conv_id, server_id, local_id, create_time));
        let Some(md5) = md5 else {
            return Vec::new();
        };
        match self.image_decoder.locate_and_decode(
            &self.account.data_root,
            &self.account.account_dir,
            &self.account.wxid,
            conv_id,
            &md5,
            &self.media_cache_dir,
        ) {
            Some(path) => vec![path.to_string_lossy().to_string()],
            None => Vec::new(),
        }
    }

    fn parse_row(
        &self,
        shard: &OpenShard,
        conv_id: &str,
        row: &rusqlite::Row<'_>,
        resolve_images: bool,
    ) -> rusqlite::Result<ParsedRow> {
        let local_id: i64 = row.get(0)?;
        let server_id: i64 = row.get(1)?;
        let sort_seq: i64 = row.get(2)?;
        let create_time: i64 = row.get(3)?;
        let raw_type = row.get::<_, i64>(4)? as u64;
        let base = raw_type as u32;
        let sub = (raw_type >> 32) as u32;
        let real_sender_id: Option<i64> = row.get(5)?;
        let ct_msg: Option<i64> = row.get(8)?;
        let mut raw_content = decode_wcdb_text(row.get_ref(6)?, ct_msg);
        if raw_content.is_empty() {
            raw_content = decode_wcdb_text(row.get_ref(7)?, None);
        }
        let ct_src: Option<i64> = row.get(10)?;
        let source_xml = decode_wcdb_text(row.get_ref(9)?, ct_src);

        let is_group = is_chatroom(conv_id);
        let mapped_sender = real_sender_id
            .and_then(|id| shard.senders.get(&id))
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty());
        let (sender_opt, body) = strip_group_sender_prefix(&raw_content, mapped_sender, is_group);

        // 单聊若 real_sender_id 未解析出发送人，兜底使用会话对方 ID（非本人时）
        let sender_id = sender_opt
            .map(str::to_string)
            .unwrap_or_else(|| {
                if !is_group {
                    conv_id.to_string()
                } else {
                    String::new()
                }
            });
        let is_mine = is_self_wxid(&self.account.wxid, &sender_id);
        let sender_is_bot = !is_mine && !sender_id.is_empty() && is_bot_or_system_username(&sender_id);
        let sender_name = if is_mine {
            "我".to_string()
        } else if sender_id.is_empty() {
            String::new()
        } else if is_group {
            self.contacts.display_name_in_room(conv_id, &sender_id)
        } else {
            self.contacts.display_name(&sender_id)
        };

        let is_revoke = is_revoke_message(base, body);
        let is_system = is_revoke || matches!(base, 10000 | 10002);

        let mut images = Vec::new();
        let mut deferred_img_body = None;
        let (text, reply_body, quote, merge_bucket) = if is_system {
            let notice = xml_tag_text(body, "replacemsg")
                .or_else(|| xml_tag_text(body, "plain"))
                .unwrap_or_else(|| {
                    if body.trim_start().starts_with('<') {
                        "[系统消息]".to_string()
                    } else {
                        body.trim().to_string()
                    }
                });
            (notice.clone(), notice, None, 0)
        } else {
            match base {
                1 => {
                    let t = body.trim().to_string();
                    (t.clone(), t, None, 0)
                }
                3 => {
                    if resolve_images {
                        images = self.resolve_image_for_message(
                            conv_id,
                            body,
                            server_id,
                            local_id,
                            create_time,
                        );
                    } else {
                        deferred_img_body = Some(body.to_string());
                    }
                    let t = "[图片]".to_string();
                    (t.clone(), t, None, 0)
                }
                34 => {
                    let t = "[语音]".to_string();
                    (t.clone(), t, None, 0)
                }
                43 | 62 => {
                    let t = "[视频]".to_string();
                    (t.clone(), t, None, 0)
                }
                47 => {
                    let t = "[表情]".to_string();
                    (t.clone(), t, None, 0)
                }
                42 | 66 => {
                    let nick = xml_attr(body, "msg", "nickname").unwrap_or_default();
                    let t = if nick.is_empty() {
                        "[名片]".to_string()
                    } else {
                        format!("[名片: {nick}]")
                    };
                    (t.clone(), t, None, 0)
                }
                48 => {
                    let label = xml_attr(body, "location", "poiname")
                        .or_else(|| xml_attr(body, "location", "label"))
                        .unwrap_or_default();
                    let t = if label.is_empty() {
                        "[位置]".to_string()
                    } else {
                        format!("[位置: {label}]")
                    };
                    (t.clone(), t, None, 0)
                }
                49 => {
                    let eff_sub = effective_subtype(base, sub, body);
                    format_appmsg_content(eff_sub, body, &self.contacts, conv_id)
                }
                _ => {
                    let t = if body.trim_start().starts_with('<') {
                        xml_tag_text(body, "title").unwrap_or_else(|| "[其他消息]".to_string())
                    } else {
                        body.trim().to_string()
                    };
                    (t.clone(), t, None, 0)
                }
            }
        };

        let mut self_room_names = self.self_names_cache.clone();
        if is_group {
            if let Some(room_cards) = self.contacts.cards.get(conv_id) {
                for (u, card) in room_cards {
                    if is_self_wxid(&self.account.wxid, u)
                        && !card.trim().is_empty()
                        && !self_room_names.iter().any(|x| x == card.trim())
                    {
                        self_room_names.push(card.trim().to_string());
                    }
                }
            }
        }
        let mentions = parse_mentions(
            &self.account.wxid,
            &source_xml,
            &reply_body,
            is_group,
            &self_room_names,
        );

        let msg_id = if server_id != 0 {
            server_id.to_string()
        } else {
            format!("local:{}:{local_id}", shard.shard_tag)
        };
        let created_at = message_timestamp_ms(create_time, sort_seq);

        Ok(ParsedRow {
            msg: ChatMessage {
                msg_ref: MsgRef::new(&self.source_id, conv_id, msg_id),
                sender_id,
                sender_name,
                sender_is_bot,
                created_at,
                text,
                reply_body,
                quote,
                images,
                mentions,
                is_mine,
                is_system,
                merge_bucket,
            },
            server_id,
            local_id,
            sort_seq,
            create_time,
            shard_tag: shard.shard_tag.clone(),
            is_revoke,
            deferred_img_body,
        })
    }

    fn build_select_sql(table: &str, flags: TableColumnFlags, where_clause: &str, order_limit: &str) -> String {
        let escaped = table.replace('"', "\"\"");
        let compress_col = if flags.has_compress_content {
            "compress_content"
        } else {
            "NULL"
        };
        let ct_msg_col = if flags.has_wcdb_ct_message_content {
            "WCDB_CT_message_content"
        } else {
            "NULL"
        };
        let src_col = if flags.has_source { "source" } else { "NULL" };
        let ct_src_col = if flags.has_wcdb_ct_source {
            "WCDB_CT_source"
        } else {
            "NULL"
        };
        format!(
            "SELECT local_id, coalesce(server_id, 0), coalesce(sort_seq, 0), create_time, local_type, \
             real_sender_id, message_content, {compress_col}, {ct_msg_col}, {src_col}, {ct_src_col} \
             FROM \"{escaped}\" {where_clause} {order_limit}"
        )
    }

    fn is_row_recalled(&self, conv_id: &str, row: &ParsedRow) -> bool {
        if row.is_revoke {
            return true;
        }
        if row.server_id != 0 {
            let guard = self
                .recalled_by_conv
                .read()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(set) = guard.get(conv_id) {
                if set.contains(&row.server_id.to_string()) {
                    return true;
                }
            }
        }
        false
    }

    fn materialize_deferred_images(&self, rows: &mut [ParsedRow]) {
        for row in rows {
            if let Some(body) = row.deferred_img_body.take() {
                row.msg.images = self.resolve_image_for_message(
                    row.msg.conv_id(),
                    &body,
                    row.server_id,
                    row.local_id,
                    row.create_time,
                );
            }
        }
    }

    fn query_conv_range(
        &self,
        conv_id: &str,
        since_ms: i64,
        until_ms: i64,
        limit: usize,
        skip_system: bool,
        resolve_images: bool,
    ) -> Result<Vec<ChatMessage>> {
        let since_secs = ms_to_secs_floor(since_ms);
        let until_secs = ms_to_secs_ceil(until_ms);
        let mut collected: Vec<ParsedRow> = Vec::new();
        let mut seen_servers: HashSet<i64> = HashSet::new();
        let mut seen_locals: HashSet<(String, i64)> = HashSet::new();

        for idx in 0..self.shards.len() {
            if !Self::shard_may_contain_since(&self.shards[idx], since_ms) {
                continue;
            }
            self.with_shard(idx, |shard| {
                let Some(table) = shard.chat_to_table.get(conv_id) else {
                    return Ok(());
                };
                let flags = shard.table_cols.get(table).copied().unwrap_or_default();
                let sys_filter = if skip_system {
                    " AND (local_type & 4294967295) NOT IN (10000, 10002)"
                } else {
                    ""
                };

                if limit == 0 {
                    let sql = Self::build_select_sql(
                        table,
                        flags,
                        &format!("WHERE create_time >= ?1 AND create_time <= ?2{sys_filter}"),
                        "ORDER BY create_time ASC, sort_seq ASC, local_id ASC",
                    );
                    let mut stmt = shard.conn.prepare(&sql)?;
                    let mut rows = stmt.query(params![since_secs, until_secs])?;
                    while let Some(row) = rows.next()? {
                        let parsed = self.parse_row(shard, conv_id, row, false)?;
                        if parsed.msg.created_at < since_ms || parsed.msg.created_at > until_ms {
                            continue;
                        }
                        if self.is_row_recalled(conv_id, &parsed) {
                            continue;
                        }
                        if skip_system && parsed.msg.is_system {
                            continue;
                        }
                        if parsed.server_id != 0 {
                            if !seen_servers.insert(parsed.server_id) {
                                continue;
                            }
                        } else if !seen_locals.insert((parsed.shard_tag.clone(), parsed.local_id)) {
                            continue;
                        }
                        collected.push(parsed);
                    }
                } else {
                    // 倒序游标分页：避免末尾存在大量撤回或毫秒边界消息时截断有效上下文
                    let batch = limit.clamp(64, 512);
                    let mut valid_in_shard = 0usize;
                    let mut last_key: Option<(i64, i64, i64)> = None;
                    loop {
                        let (where_clause, use_keyset) = if last_key.is_some() {
                            (
                                format!(
                                    "WHERE create_time >= ?1 AND create_time <= ?2{sys_filter} \
                                     AND (create_time < ?3 OR (create_time = ?3 AND (coalesce(sort_seq, 0) < ?4 \
                                     OR (coalesce(sort_seq, 0) = ?4 AND local_id < ?5))))"
                                ),
                                true,
                            )
                        } else {
                            (
                                format!("WHERE create_time >= ?1 AND create_time <= ?2{sys_filter}"),
                                false,
                            )
                        };
                        let sql = Self::build_select_sql(
                            table,
                            flags,
                            &where_clause,
                            &format!("ORDER BY create_time DESC, coalesce(sort_seq, 0) DESC, local_id DESC LIMIT {batch}"),
                        );
                        let mut stmt = shard.conn.prepare(&sql)?;
                        let mut rows = if use_keyset {
                            let (ct, seq, lid) = last_key.unwrap();
                            stmt.query(params![since_secs, until_secs, ct, seq, lid])?
                        } else {
                            stmt.query(params![since_secs, until_secs])?
                        };
                        let mut raw_seen = 0usize;
                        while let Some(row) = rows.next()? {
                            raw_seen += 1;
                            let parsed = self.parse_row(shard, conv_id, row, false)?;
                            last_key = Some((parsed.create_time, parsed.sort_seq, parsed.local_id));
                            if parsed.msg.created_at < since_ms || parsed.msg.created_at > until_ms {
                                continue;
                            }
                            if self.is_row_recalled(conv_id, &parsed) {
                                continue;
                            }
                            if skip_system && parsed.msg.is_system {
                                continue;
                            }
                            if parsed.server_id != 0 {
                                if !seen_servers.insert(parsed.server_id) {
                                    continue;
                                }
                            } else if !seen_locals
                                .insert((parsed.shard_tag.clone(), parsed.local_id))
                            {
                                continue;
                            }
                            collected.push(parsed);
                            valid_in_shard += 1;
                            if valid_in_shard >= limit {
                                break;
                            }
                        }
                        if valid_in_shard >= limit || raw_seen < batch {
                            break;
                        }
                    }
                }
                Ok(())
            })?;
        }

        collected.sort_by(|a, b| {
            a.msg
                .created_at
                .cmp(&b.msg.created_at)
                .then(a.sort_seq.cmp(&b.sort_seq))
                .then(a.local_id.cmp(&b.local_id))
        });
        if limit > 0 && collected.len() > limit {
            let skip = collected.len() - limit;
            collected.drain(0..skip);
        }
        if resolve_images {
            self.materialize_deferred_images(&mut collected);
        }
        Ok(collected.into_iter().map(|r| r.msg).collect())
    }
}

impl SourceSession for WeChatSession {
    fn me(&self) -> SelfIdentity {
        SelfIdentity {
            id: self.account.clean_wxid.clone(),
            names: self.self_names_cache.clone(),
        }
    }

    fn conversations(&self) -> Result<Vec<ChatConversation>> {
        Ok(filter_visible_conversations(
            &self.account.wxid,
            &self.conversations,
        ))
    }

    fn conversation(&self, conv_id: &str) -> Result<Option<ChatConversation>> {
        if let Some(conv) = self.conv_by_id.get(conv_id) {
            return Ok(Some(conv.clone()));
        }
        // 兜底：若会话尚未出现在 SessionTable 但存在于联系人库，按需构造会话元信息（无需强行解密全部分片）
        if let Some(contact) = self.contacts.contacts.get(conv_id) {
            let is_group = is_chatroom(conv_id);
            let nick_name = if is_group {
                String::new()
            } else {
                let n = contact.nick_name.trim();
                if !n.is_empty() && n != contact.display_name {
                    n.to_string()
                } else {
                    String::new()
                }
            };
            return Ok(Some(ChatConversation {
                source: self.source_id.clone(),
                conv_id: conv_id.to_string(),
                kind: if is_group {
                    ConvKind::Group
                } else {
                    ConvKind::Direct
                },
                title: contact.display_name.clone(),
                nick_name,
                peer_id: if is_group {
                    String::new()
                } else {
                    conv_id.to_string()
                },
                member_count: if is_group { contact.member_count } else { 2 },
                last_active: 0,
                is_bot: contact.is_bot,
            }));
        }
        Ok(None)
    }

    fn fetch_since(&self, cursor_ms: i64, limit: usize) -> Result<Vec<ChatMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let cursor_secs = ms_to_secs_floor(cursor_ms);
        let batch = limit.clamp(64, 512);
        let mut collected: Vec<ParsedRow> = Vec::new();
        let mut seen_servers: HashSet<(String, i64)> = HashSet::new();
        let mut seen_locals: HashSet<(String, String, i64)> = HashSet::new();

        for idx in 0..self.shards.len() {
            if !Self::shard_may_contain_since(&self.shards[idx], cursor_ms) {
                continue;
            }
            self.with_shard(idx, |shard| {
                for (table, conv_id) in &shard.tables {
                    let flags = shard.table_cols.get(table).copied().unwrap_or_default();
                    let mut valid_in_table = 0usize;
                    let mut last_key: Option<(i64, i64, i64)> = None;
                    // 升序 keyset 分页：同秒内前半段消息被过滤或存在大量撤回时自动翻页，彻底消除游标饥饿
                    loop {
                        let (where_clause, use_keyset) = if last_key.is_some() {
                            (
                                "WHERE create_time >= ?1 \
                                 AND (create_time > ?2 OR (create_time = ?2 AND (coalesce(sort_seq, 0) > ?3 \
                                 OR (coalesce(sort_seq, 0) = ?3 AND local_id > ?4))))",
                                true,
                            )
                        } else {
                            ("WHERE create_time >= ?1", false)
                        };
                        let sql = Self::build_select_sql(
                            table,
                            flags,
                            where_clause,
                            &format!("ORDER BY create_time ASC, coalesce(sort_seq, 0) ASC, local_id ASC LIMIT {batch}"),
                        );
                        let Ok(mut stmt) = shard.conn.prepare(&sql) else {
                            break;
                        };
                        let rows_res = if use_keyset {
                            let (ct, seq, lid) = last_key.unwrap();
                            stmt.query(params![cursor_secs, ct, seq, lid])
                        } else {
                            stmt.query(params![cursor_secs])
                        };
                        let Ok(mut rows) = rows_res else {
                            break;
                        };
                        let mut raw_seen = 0usize;
                        while let Ok(Some(row)) = rows.next() {
                            raw_seen += 1;
                            // 先不解码图片（resolve_images = false），待全部分片合并截断到 limit 后再解码
                            let Ok(parsed) = self.parse_row(shard, conv_id, row, false) else {
                                continue;
                            };
                            last_key = Some((parsed.create_time, parsed.sort_seq, parsed.local_id));
                            if parsed.msg.created_at < cursor_ms {
                                continue;
                            }
                            if self.is_row_recalled(conv_id, &parsed) {
                                continue;
                            }
                            if parsed.server_id != 0 {
                                if !seen_servers.insert((conv_id.clone(), parsed.server_id)) {
                                    continue;
                                }
                            } else if !seen_locals.insert((
                                conv_id.clone(),
                                parsed.shard_tag.clone(),
                                parsed.local_id,
                            )) {
                                continue;
                            }
                            collected.push(parsed);
                            valid_in_table += 1;
                            if valid_in_table >= limit {
                                break;
                            }
                        }
                        if valid_in_table >= limit || raw_seen < batch {
                            break;
                        }
                    }
                }
                Ok(())
            })?;
        }

        collected.sort_by(|a, b| {
            a.msg
                .created_at
                .cmp(&b.msg.created_at)
                .then(a.sort_seq.cmp(&b.sort_seq))
                .then(a.local_id.cmp(&b.local_id))
        });
        if collected.len() > limit {
            collected.truncate(limit);
        }
        // 仅对最终保留的 <= limit 条消息按需解码 .dat 图片
        self.materialize_deferred_images(&mut collected);
        Ok(collected.into_iter().map(|r| r.msg).collect())
    }

    fn history(
        &self,
        conv_id: &str,
        since_ms: i64,
        until_ms: i64,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        self.query_conv_range(conv_id, since_ms, until_ms, limit, false, true)
    }

    fn recent_before(
        &self,
        conv_id: &str,
        before_or_at_ms: i64,
        window_ms: i64,
        limit: usize,
    ) -> Result<Vec<ChatMessage>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let since_ms = before_or_at_ms.saturating_sub(window_ms);
        let rows = self.query_conv_range(conv_id, since_ms, before_or_at_ms, limit, true, false)?;
        Ok(rows
            .into_iter()
            .filter(|m| !m.text.trim().is_empty() || !m.images.is_empty())
            .collect())
    }

    fn recalled(&self, refs: &[MsgRef]) -> Result<HashSet<MsgRef>> {
        if refs.is_empty() {
            return Ok(HashSet::new());
        }
        // 确保近期活跃分片（7 天内有写入，或至少最新 1 个分片）已打开以构建撤回索引，避免拖开数年归档分片
        let recent_cutoff = (crate::model::now_ms() / 1000).saturating_sub(7 * 86_400) as u64;
        for idx in 0..self.shards.len() {
            let should_open = idx == 0
                || self.shards[idx].is_opened()
                || self.shards[idx].latest_mtime_secs() >= recent_cutoff
                || self.shards[idx].latest_mtime_secs() == 0;
            if should_open {
                let _ = self.with_shard(idx, |_| Ok(()));
            }
        }
        let mut out = HashSet::new();
        let guard = self
            .recalled_by_conv
            .read()
            .unwrap_or_else(|p| p.into_inner());
        for r in refs {
            if r.source != self.source_id {
                continue;
            }
            if let Some(set) = guard.get(&r.conv_id) {
                if set.contains(&r.msg_id) {
                    out.insert(r.clone());
                }
            }
        }
        Ok(out)
    }

    fn latest_images_for(
        &self,
        candidates: &[(MsgRef, Vec<String>)],
    ) -> Result<LatestImagesBatch> {
        let mut images = HashMap::new();
        let mut has_unready_files = false;

        for (msg_ref, existing) in candidates {
            if msg_ref.source != self.source_id {
                continue;
            }
            // 同时支持 server_id（数字）与本地临时 ID（local:<shard_tag>:<local_id>）
            enum LookupId<'a> {
                Server(i64),
                Local(&'a str, i64),
            }
            let lookup = if let Some(rest) = msg_ref.msg_id.strip_prefix("local:") {
                let Some((tag, lid_str)) = rest.rsplit_once(':') else {
                    continue;
                };
                let Ok(lid) = lid_str.parse::<i64>() else {
                    continue;
                };
                LookupId::Local(tag, lid)
            } else {
                let Ok(sid) = msg_ref.msg_id.parse::<i64>() else {
                    continue;
                };
                if sid <= 0 {
                    continue;
                }
                LookupId::Server(sid)
            };

            for idx in 0..self.shards.len() {
                if let LookupId::Local(tag, _) = lookup {
                    if self.shards[idx].shard_tag != tag {
                        continue;
                    }
                }
                let found = self.with_shard(idx, |shard| {
                    let Some(table) = shard.chat_to_table.get(&msg_ref.conv_id) else {
                        return Ok(None);
                    };
                    let flags = shard.table_cols.get(table).copied().unwrap_or_default();
                    let (where_clause, param_val) = match lookup {
                        LookupId::Server(sid) => (
                            "WHERE server_id = ?1 AND (local_type & 4294967295) = 3",
                            sid,
                        ),
                        LookupId::Local(_, lid) => (
                            "WHERE local_id = ?1 AND (local_type & 4294967295) = 3",
                            lid,
                        ),
                    };
                    let sql = Self::build_select_sql(table, flags, where_clause, "LIMIT 1");
                    let Ok(mut stmt) = shard.conn.prepare(&sql) else {
                        return Ok(None);
                    };
                    if let Ok(mut rows) = stmt.query(params![param_val]) {
                        if let Ok(Some(row)) = rows.next() {
                            if let Ok(parsed) = self.parse_row(shard, &msg_ref.conv_id, row, true) {
                                return Ok(Some(parsed.msg.images));
                            }
                        }
                    }
                    Ok(None)
                })?;

                if let Some(resolved_imgs) = found {
                    let only_thumb = !resolved_imgs.is_empty()
                        && resolved_imgs.iter().all(|p| p.contains("_thumb."));
                    if resolved_imgs.is_empty() || only_thumb {
                        has_unready_files = true;
                    }
                    if !resolved_imgs.is_empty() && resolved_imgs != *existing {
                        images.insert(msg_ref.clone(), resolved_imgs);
                    }
                    break;
                }
            }
        }
        Ok(LatestImagesBatch {
            images,
            has_unready_files,
        })
    }

    fn participant_aliases(&self, user_ids: &HashSet<String>) -> Vec<Vec<String>> {
        self.contacts
            .participant_alias_groups(&self.account.wxid, user_ids)
    }

    fn active_conversations_since(
        &self,
        since_ms: i64,
        include_bots: bool,
    ) -> Result<Vec<SourceConvActivity>> {
        let since_secs = ms_to_secs_floor(since_ms);
        let mut counts: HashMap<String, (i64, i64, i64)> = HashMap::new();
        let mut seen_servers: HashSet<(String, i64)> = HashSet::new();

        for idx in 0..self.shards.len() {
            if !Self::shard_may_contain_since(&self.shards[idx], since_ms) {
                continue;
            }
            self.with_shard(idx, |shard| {
                for (table, conv_id) in &shard.tables {
                    if !include_bots && is_bot_or_system_username(conv_id) {
                        continue;
                    }
                    let flags = shard.table_cols.get(table).copied().unwrap_or_default();
                    let sql = Self::build_select_sql(table, flags, "WHERE create_time >= ?1", "");
                    let Ok(mut stmt) = shard.conn.prepare(&sql) else {
                        continue;
                    };
                    let Ok(mut rows) = stmt.query(params![since_secs]) else {
                        continue;
                    };
                    while let Ok(Some(row)) = rows.next() {
                        let Ok(parsed) = self.parse_row(shard, conv_id, row, false) else {
                            continue;
                        };
                        if parsed.msg.created_at < since_ms
                            || parsed.msg.is_system
                            || self.is_row_recalled(conv_id, &parsed)
                        {
                            continue;
                        }
                        if !include_bots && parsed.msg.sender_is_bot {
                            continue;
                        }
                        if parsed.server_id != 0
                            && !seen_servers.insert((conv_id.clone(), parsed.server_id))
                        {
                            continue;
                        }
                        let entry = counts.entry(conv_id.clone()).or_insert((0, 0, 0));
                        entry.0 += 1;
                        if parsed.msg.is_mine {
                            entry.1 += 1;
                        }
                        entry.2 = entry.2.max(parsed.msg.created_at);
                    }
                }
                Ok(())
            })?;
        }

        let mut out = Vec::with_capacity(counts.len());
        for (conv_id, (msg_count, my_count, last_at)) in counts {
            let conv = self.conv_by_id.get(&conv_id);
            let is_group = is_chatroom(&conv_id);
            let is_bot = conv
                .map(|c| c.is_bot)
                .unwrap_or_else(|| !is_group && is_bot_or_system_username(&conv_id));
            if !include_bots && is_bot {
                continue;
            }
            if !is_group && is_self_wxid(&self.account.wxid, &conv_id) {
                continue;
            }
            out.push(SourceConvActivity {
                source: self.source_id.clone(),
                conv_id: conv_id.clone(),
                kind: if is_group {
                    ConvKind::Group
                } else {
                    ConvKind::Direct
                },
                title: conv
                    .map(|c| c.title.clone())
                    .unwrap_or_else(|| self.contacts.display_name(&conv_id)),
                peer_id: if is_group { String::new() } else { conv_id },
                message_count: msg_count,
                my_message_count: my_count,
                last_message_at: last_at,
            });
        }
        out.sort_by(|a, b| {
            b.last_message_at
                .cmp(&a.last_message_at)
                .then(b.message_count.cmp(&a.message_count))
        });
        Ok(out)
    }

    fn messages_for_convs_in_range(
        &self,
        conv_ids: &[String],
        since_ms: i64,
        until_ms: i64,
    ) -> Result<HashMap<String, Vec<ChatMessage>>> {
        let mut map = HashMap::new();
        for cid in conv_ids {
            let msgs = self.query_conv_range(cid, since_ms, until_ms, 0, false, false)?;
            map.insert(cid.clone(), msgs);
        }
        Ok(map)
    }

    fn stats(&self) -> Result<SourceStats> {
        let mut total = 0i64;
        let mut latest = self
            .conversations
            .iter()
            .map(|c| c.last_active)
            .max()
            .unwrap_or(0);
        // 仅统计已按需打开的分片（若尚未打开任何分片则打开最新 1 个分片），避免为展示计数强行解密所有历史归档分片
        let any_opened = self.shards.iter().any(LazyShard::is_opened);
        for idx in 0..self.shards.len() {
            if !self.shards[idx].is_opened() && (any_opened || idx > 0) {
                continue;
            }
            self.with_shard(idx, |shard| {
                for table in shard.tables.keys() {
                    let escaped = table.replace('"', "\"\"");
                    let sql = format!(
                        "SELECT count(*), coalesce(max(create_time), 0) FROM \"{escaped}\""
                    );
                    if let Ok((cnt, max_ts)) = shard
                        .conn
                        .query_row(&sql, [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
                    {
                        total = total.saturating_add(cnt);
                        latest = latest.max(to_ms(max_ts));
                    }
                }
                Ok(())
            })?;
        }
        Ok(SourceStats {
            message_count: total,
            latest_message_at: latest,
        })
    }

    fn allowed_image_roots(&self) -> Vec<PathBuf> {
        self.allowed_roots.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wechat_mentions_from_source_xml_and_text_fallback() {
        let xml_me = "<msgsource><atuserlist><![CDATA[wxid_me,wxid_other]]></atuserlist></msgsource>";
        let m = parse_mentions("wxid_me_1a2b", xml_me, "@我 看一下", true, &["小明".into()]);
        assert!(m.me);
        assert!(!m.all);
        assert!(m.others);

        let xml_all = "<msgsource><atuserlist>announcement@all</atuserlist></msgsource>";
        let m_all = parse_mentions("wxid_me_1a2b", xml_all, "@所有人 通知", true, &[]);
        assert!(!m_all.me);
        assert!(m_all.all);
        assert!(!m_all.others);

        let m_fallback = parse_mentions(
            "wxid_me_1a2b",
            "",
            "@小明\u{2005}帮忙查一下订单接口",
            true,
            &["小明".into()],
        );
        assert!(m_fallback.me);
    }

    #[test]
    fn parses_wechat_quote_and_revoke_xml() {
        let contacts = ContactBook::default();
        let quote_xml = "<msg><appmsg><title>已复现，麻烦看下</title><type>57</type><refermsg><type>1</type><svrid>987654321</svrid><displayname>张三</displayname><content>订单接口报 500</content></refermsg></appmsg></msg>";
        let (text, reply, quote, bucket) = format_appmsg_content(57, quote_xml, &contacts, "room@chatroom");
        assert_eq!(reply, "已复现，麻烦看下");
        assert_eq!(bucket, 1);
        assert!(text.starts_with("> 张三：订单接口报 500\n"));
        let q = quote.unwrap();
        assert_eq!(q.msg_id.as_deref(), Some("987654321"));
        assert_eq!(q.sender_name.as_deref(), Some("张三"));
        assert_eq!(q.text, "订单接口报 500");

        let revoke_xml = "<sysmsg type=\"revokemsg\"><revokemsg><session>room@chatroom</session><msgid>111</msgid><newmsgid>987654321</newmsgid><replacemsg><![CDATA[\"张三\" 撤回了一条消息]]></replacemsg></revokemsg></sysmsg>";
        assert!(is_revoke_message(10002, revoke_xml));
        assert_eq!(extract_revoked_target_id(revoke_xml).as_deref(), Some("987654321"));

        // C4: 非撤回 10002 系统消息（拍一拍/入群模板含 <msgid>）绝不能误判为撤回
        let pat_xml = "<sysmsg type=\"pat\"><pat><fromusername>wxid_a</fromusername><msgid>987654321</msgid><template><![CDATA[拍了拍我]]></template></pat></sysmsg>";
        assert!(!is_revoke_message(10002, pat_xml));
        assert_eq!(extract_revoked_target_id(pat_xml), None);

        // M2: xml_attr 不得被 cdnthumbmd5 等后缀子串碰撞；xml_element 必须跳过自闭合标签
        let img_xml = "<msg><img cdnthumbmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" /></msg>";
        assert_eq!(
            xml_attr(img_xml, "img", "md5").as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        let self_closing = "<root><title /><title>真实标题</title></root>";
        assert_eq!(xml_tag_text(self_closing, "title").as_deref(), Some("真实标题"));

        // C3 + M2: 企业微信互通群 @im.chatroom 引用内容剥离发送者前缀
        let im_quote = "<msg><appmsg><title>收到我查一下</title><type>57</type><refermsg><type>1</type><svrid>555</svrid><displayname>李四</displayname><content>788130001@openim:\n请看下账单接口</content></refermsg></appmsg></msg>";
        let (_, _, q_im, _) = format_appmsg_content(57, im_quote, &contacts, "9988@im.chatroom");
        assert_eq!(q_im.unwrap().text, "请看下账单接口");
    }
}
