# AnyMail · 协议兼容层与第三方客户端配置

> 状态：**拟定（v0.1 草案）**
> 基线：HEAD `9f8e181`
> 约束：**保留 SMTP / IMAP / POP3 供第三方应用直连发信与收信，但功能不全**；允许裁剪能力面，不允许行为不一致。
> 已实现：`anymail-smtp`（收信 :25、submission :587、STARTTLS、SPF、灰名单、反中继、DMARC 执行）、`anymail-imap`（IMAP4rev1 子集 :143 / :993）。
> 待实现：POP3 crate、进程内 Service 层抽取、协议开关与应用专用密码、HTTPS API 挂接。

---

## 1. 定位：兼容入口，不是主路径

`api.xxx.com` 的 HTTPS API 是一等公民；三个协议是**留给第三方邮件客户端的兼容入口**，与「桌面应用」平级，只是入站方式不同。

```
              ┌────────── HTTPS API /api/v1/* ──────────┐
   Web / 桌面 / 脚本 ─────►│                             │
              └──────────────► Service 层 ◄─────────────┘
                                  ▲
                    ┌─────────────┼─────────────┐
              SMTP handler   IMAP handler   POP3 handler
              (:25/:587)     (:143/:993)   (:110/:995)
                    ▲              ▲             ▲
                        第三方邮件客户端 / 老系统
```

**硬原则：三个协议 handler 不直接操作 Maildir / SQLite**，一律在进程内调用 Service 层。这样发信后端从 Python sidecar 切回纯 Rust 时，协议层一行不用改；API 发信和 SMTP 发信天然同路径。

---

## 2. 能力裁剪矩阵

「功能不全」要**主动声明**，别让用户自己撞。

### SMTP

| 分类 | 内容 |
|---|---|
| ✅ 必须保证 | `AUTH PLAIN/LOGIN`、`STARTTLS`、`EHLO/MAIL/RCPT/DATA`、反开放中继、`MAIL FROM` 与登录地址绑定、落 `outbound_queue` |
| ⚠️ 有限 | Bcc 剥离（已兼容 LF）、客户端自带 `Message-ID`/`Date` 的可靠性、`Received` 与 `Authentication-Results` 由服务端追加 |
| ❌ 不支持 | `DSN` 显式请求、`8BITMIME`、`SMTPUTF8`、`CHUNKING/BDAT`、客户端侧 DKIM（服务端统一签）、`DELIVERBY` |

### IMAP

| 分类 | 内容 |
|---|---|
| ✅ 必须保证 | `LOGIN`、`LIST`、`SELECT`、`FETCH`、`SEARCH`、`STORE`、`COPY`、`APPEND`、`EXPUNGE`、UID 稳定性、文件夹管理 |
| ⚠️ 有限 | **无 `IDLE`**（客户端退化为轮询，桌面/Web 走 `/api/v1/events` SSE 补推送）、服务端线程排序（客户端按日期排） |
| ❌ 不支持 | `QUOTA` 扩展、`ACL`、`Sieve` 服务端过滤、`SORT/THREAD`、`CONDSTORE`、共享邮箱 |

> 注意：仓库里 `IDLE` 字样全部是「session idle timeout」（连接空闲超时），不是 IMAP IDLE 命令；`QUOTA` 字样全是 `mailbox_quota_bytes` 配置项。别被关键词误判。

### POP3（新建）

| 分类 | 内容 |
|---|---|
| ✅ 必须保证 | `USER/PASS`、`STAT`、`LIST`、`RETR`、`DELE`、`NOOP`、`RSET`、`QUIT`、`UIDL`、`TOP`、`STLS`/POP3S |
| ⚠️ 有限 | **只有 INBOX**：无多文件夹、无已发送/草稿同步、无服务端已读状态回写 |
| ❌ 不支持 | 服务端保留副本策略的复杂配置（第一版固定「下载后保留，Web 端自行删除」） |

POP3 按 RFC 1939 核心命令实现，比 IMAP 简单一个数量级，预估 ~1000 行 Rust。**默认关闭**，在 Web 端「客户端设置」里显式开启。

---

## 3. 四条硬规则：能力可窄，结果必须一致

同一封邮件走 API 发和走 SMTP 发，在存储层、队列层、元数据层完全一致：

1. **同一账号体系**：SMTP AUTH / IMAP LOGIN / POP3 USER / API 登录全部走 Argon2 校验同一张 `accounts` 表；应用专用密码是校验入口的别名，不另建账号。
2. **同一存储层**：共用 Maildir + SQLite + `queue_blobs`；`message_id`、`uid`、`batch_id`、`blob_id` 全局唯一，禁止协议层自造 ID。
3. **同一队列语义**：SMTP 提交的信也走 `enqueue_raw` → 按收件人拆行 → 同事务插 `queue_blobs` → `batch_id` 汇总 DSN。`9f8e181` 修好的去重、事务性、单封汇总退信**不能绕过**。
4. **同一认证策略**：submission 进来的信同样过 SPF/DKIM/DMARC、`Authentication-Results` 落元数据、`p=reject` 拒收、quarantine 进 `Quarantine` 文件夹，与外部来信同等待遇。

> 反例（禁止）：为了「SMTP 简单点」单独写一条直接调发信后端的路径。那会立刻产生「网页发的信桌面端看不到」「重复投递」「退信丢一半」三类问题。

---

## 4. `anymail-service` 中间层接口草案

新建 crate，把现在散在 `anymail-smtp` / `anymail-imap` / `anymail-store` 里的编排抽出来：

```rust
// anymail-service（草案，进程内调用，非 HTTP）
pub trait MailService: Send + Sync {
    // 账号
    fn authenticate(&self, user: &str, secret: &str, kind: AuthKind) -> Result<Account>;
    fn client_access(&self, account: &Account) -> Result<ClientAccess>;

    // 发信：API / SMTP 共用
    fn enqueue(&self, from: &str, to: &[String], raw: &[u8],
               idem: Option<&str>) -> Result<BatchId>;
    fn outbound_status(&self, batch: BatchId) -> Result<OutboundStatus>;

    // 收信 / 读信：API / IMAP / POP3 共用
    fn deliver_to_mailbox(&self, account: &Account, folder: &str,
                          raw: &[u8], verdicts: &AuthVerdicts) -> Result<MessageId>;
    fn list_mailboxes(&self, account: &Account) -> Result<Vec<Mailbox>>;
    fn list_messages(&self, account: &Account, q: &MessageQuery)
        -> Result<Page<MessageHeader>>;
    fn fetch_raw(&self, account: &Account, id: MessageId) -> Result<Vec<u8>>;
    fn fetch_attachment(&self, account: &Account, id: MessageId, aid: &str)
        -> Result<AttachmentRef>;
    fn set_flags(&self, account: &Account, id: MessageId, flags: &Flags)
        -> Result<()>;
    fn move_message(&self, account: &Account, id: MessageId, to: &str)
        -> Result<()>;
    fn expunge(&self, account: &Account, folder: &str) -> Result<Vec<MessageId>>;
}

pub enum AuthKind { Password, AppPassword }
```

三个协议 handler 只做**协议编解码 + 调用 Service**，HTTPS API 只做**JSON 编解码 + 调用 Service**。POP3 的 `RETR` 就是 `fetch_raw`，`DELE` 就是 `set_flags(Deleted)`，`STAT/LIST` 就是 `list_messages` 的聚合。

---

## 5. 账号开关与限流

```sql
ALTER TABLE accounts ADD COLUMN smtp_enabled  BOOLEAN NOT NULL DEFAULT 1;
ALTER TABLE accounts ADD COLUMN imap_enabled  BOOLEAN NOT NULL DEFAULT 1;
ALTER TABLE accounts ADD COLUMN pop3_enabled  BOOLEAN NOT NULL DEFAULT 0;
CREATE TABLE app_passwords (
  id INTEGER PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id),
  name TEXT NOT NULL,
  hash TEXT NOT NULL,           -- Argon2，不存明文
  scopes TEXT NOT NULL,         -- 例如 "smtp,imap"
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
```

Web 端「客户端设置」页提供：三个开关、应用专用密码的生成/吊销/最后使用时间、连接参数一键复制。

| 通道 | 限流 | 依据 |
|---|---|---|
| SMTP 提交 | 30/min per account | 对齐 `rate_limit_per_minute = 30` |
| IMAP / POP3 读 | 300 req/min per account | 主要防爆破 |
| 认证失败 | 账号 + IP 双维度锁定 | 复用已有 `anymail-core/src/throttle.rs` |

---

## 6. 状态端点纳入

`/status/summary` 的 `components` 必须含三协议（详见 `AnyMail_API契约与状态端点.md` §5）：

```json
"smtp": { "ok": true, "listening": ["25","587"],   "sessions": 3 },
"imap": { "ok": true, "listening": ["143","993"],  "sessions": 7 },
"pop3": { "ok": true, "listening": ["110","995"],  "enabled": false, "sessions": 0 }
```

`sessions` 计数用于发现异常：第三方客户端不在线时应为 0，突然飙高即挂告警。`enabled` 反映配置开关，避免「探针 ok 但用户连不上」。

---

## 7. 第三方客户端配置指南（对外文档正文）

> 以下为**预期管理模板**，上线前实测后补截图。

### 连接参数

| 协议 | 服务器 | 端口 | 加密 | 认证 |
|---|---|---|---|---|
| SMTP 发信 | `mail.xxx.com` | 587 | STARTTLS | 账号 + 密码 / 应用专用密码 |
| IMAP 收信 | `mail.xxx.com` | 993 | SSL/TLS | 同上 |
| IMAP（兼容） | `mail.xxx.com` | 143 | STARTTLS | 同上 |
| POP3 收信 | `mail.xxx.com` | 995 | SSL/TLS | 同上（需先在 Web 端开启） |

用户名填**完整邮箱地址**。若在 Web 端生成了应用专用密码，密码栏填那串专用密码，不要填登录密码。

### 能用什么

- ✅ 收发邮件、附件、多个自定义文件夹（IMAP）
- ✅ 已发送 / 草稿在 IMAP 里可见（若客户端配置为使用服务端文件夹）
- ✅ Thunderbird / Foxmail / Apple Mail / Outlook 基本收发
- ✅ 网页、桌面应用、第三方客户端看到的是同一份邮件状态

### 有什么限制（请主动阅读）

| 现象 | 原因 | 替代 |
|---|---|---|
| 新邮件不能即时推送 | 未实现 IMAP `IDLE` | 客户端设 1–5 分钟轮询；或用官方桌面/Web（走 SSE 即时推送） |
| POP3 里看不到已发送/其他文件夹 | POP3 协议只有 INBOX | 改用 IMAP |
| 服务端过滤规则不生效 | 未实现 Sieve | 用客户端本地过滤规则 |
| 邮件不按会话分组 | 无服务端 THREAD | 客户端按日期排序 |
| 发信时客户端自己的 DKIM 不生效 | 服务端统一签名 | 无需处理，DMARC 仍对齐 |

### 不支持

Sieve 服务端脚本、共享邮箱 / ACL、IMAP QUOTA 扩展、SMTP DSN 显式请求、8BITMIME / SMTPUTF8、POP3 多文件夹。

---

## 8. 落地顺序与成本

| # | 事项 | 成本 | 优先级 |
|---|---|---|---|
| 1 | 抽 `anymail-service` crate，SMTP/IMAP handler 改为调用 Service | 中 | **P0**（决定 API 与协议会不会分叉） |
| 2 | 协议开关 + 应用专用密码 + 配置段 `[server.pop3] enabled=false` | 小 | **P0** |
| 3 | 状态端点纳入三协议 sessions / enabled | 小 | P1，与 API 文档 §8 第 2 步同批 |
| 4 | HTTPS API 挂 Service（只读先上） | 中 | P1 |
| 5 | POP3 crate（RFC 1939 核心命令） | 中 | P2，Web 站上线后再补亦可（IMAP 已够用） |
| 6 | 客户端配置文档 + 实测截图 | 小 | P2，上线前必须 |

---

## 9. 关联文档

- API / 状态端点 / 认证 / 幂等 → `AnyMail_API契约与状态端点.md`
- Python sidecar 契约、切纯 Rust、M4 上线前置 → `AnyMail_架构演进与生产上线.md`
