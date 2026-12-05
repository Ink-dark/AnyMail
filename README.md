# AnyMail

一个自托管的邮件服务：收信（SMTP/STARTTLS/SPF/反开放中继）、认证提交（submission）与 IMAP 访问，配合发信（**编译期二选一**：直连 MX 或阿里云 DirectMail）共用一套存储与编排层。DirectMail 后端通过 `services/directmail` 里的特化 Python 服务调用官方 SDK，支持 Advanced 附件。

- 需求文档：[docs/AnyMail_PRD.md](docs/AnyMail_PRD.md)
- 生产就绪度与安全评估：[docs/production-readiness.md](docs/production-readiness.md)

## 架构

```
外部 → :25 → anymail-smtp（RFC 5321 状态机 / STARTTLS / SPF / 灰名单）
客户端 → :587 → anymail-smtp submission（AUTH PLAIN/LOGIN → 原始报文入队）
客户端 → :143/:993 → anymail-imap（IMAP4rev1 子集）
                     │ 落盘 / 读信
                     ▼
             anymail-store（Maildir + SQLite 元数据 + 附件转存）
                     ▲
                     │ 读写
             anymail-core（配置 / 发信队列 / 退避重试）
                     │ 发信（feature 门控，仅一种后端进二进制）
         ┌───────────┴───────────┐
  backend-direct          backend-directmail
  lettre 直连 MX + DKIM     HTTP → services/directmail（Python SDK）
```

| Crate | 职责 |
|---|---|
| `aliyun-dm-sys` | DirectMail C 封装的裸 FFI 绑定（保留，未编译） |
| `aliyun-dm` | DirectMail 安全封装（保留，未编译） |
| `services/directmail` | 特化 Python 发信服务（官方 SDK + Advanced 附件） |
| `anymail-send` | 发信后端，`feature` 门控 + `compile_error!` 互斥断言，统一 `Sender::send(&Mail)` |
| `anymail-store` | Maildir、SQLite 元数据、附件转存（本地 / OSS） |
| `anymail-smtp` | 收信服务端：EHLO/MAIL/RCPT/DATA、STARTTLS、SPF、灰名单、反开放中继；以及认证提交端口（RFC 6409） |
| `anymail-imap` | IMAP4rev1 子集：LOGIN/AUTHENTICATE、SELECT、FETCH/SEARCH/STORE、COPY/APPEND/EXPUNGE、文件夹管理 |
| `anymail-core` | 配置模型、指数退避策略、发信队列 worker |
| `anymail` | 最终二进制与 CLI |

## 构建

后端在**编译期**选择，二者互斥且必选其一：

```bash
# 直连 MX + 自签 DKIM（默认）
cargo build --release --no-default-features --features backend-direct

# 阿里云 DirectMail 代发：先启动特化 Python 服务
cd services/directmail && pip install -r requirements.txt
uvicorn app:app --host 0.0.0.0 --port 8081

# 再以 directmail 后端编译（HTTP 调用上述服务，不链接 C SDK）
cargo build --release --no-default-features --features backend-directmail
```

同时启用两个后端或一个都不启用都会在编译期报错（`anymail-send/src/lib.rs`）。
中间 crate 默认启用 `backend-direct` 以便单独构建，最终二进制关闭默认特性并透传选择。

## 配置

参考 [`anymail.toml.example`](anymail.toml.example)。`[send].backend` 必须与编译时的后端一致，
否则启动时校验失败。

```bash
anymail --config /etc/anymail/anymail.toml check-config
```

AccessKey 只从环境变量读取，不落配置文件：

| 变量 | 用途 |
|---|---|
| `ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET` | OSS 附件；DirectMail Python 服务 |
| `ANYMAIL_CONFIG` | 默认配置文件路径 |
| `ANYMAIL_PASSWORD` | `accounts add` 的密码来源 |

## CLI

```bash
# 生成 2048 位 DKIM 私钥（PKCS#1 PEM，0600）并打印待发布的 TXT 记录
anymail --config anymail.toml gen-dkim-key --out /etc/anymail/dkim.key

# 启动收信服务、发信队列与健康检查/指标端点
anymail --config anymail.toml serve

# 单封测试发信（M1 验收用）
anymail --config anymail.toml send \
  --from you@yourdomain.com --to someone@example.com \
  --subject "AnyMail test" --text "hello"

# 本地账号管理（一旦有账号，未知本地收件人会在 RCPT 阶段被 550 拒绝）
anymail --config anymail.toml accounts add alice@yourdomain.com --password 'strong-password'
anymail --config anymail.toml accounts list
```

`serve` 暴露：

- `GET /healthz` — 数据库可用性（不健康返回 503）
- `GET /metrics` — Prometheus 文本格式：队列长度（`anymail_queue_*`）、投递/重试/退信计数

## 收信策略

- 只接收 `[smtp].local_domains` 中的域，**绝不转发**第三方邮件（反开放中继）。
- 配置了 `[smtp].tls_cert` / `tls_key` 时通告并支持 `STARTTLS`（RFC 3207），握手后重置会话状态。
- 每封信写入 `Received:` 与 `Authentication-Results: ... spf=<verdict>; dkim=<verdict>; dmarc=<verdict>` 头，
  并将 SPF/DKIM/DMARC 判定一并存入消息元数据。DMARC 判定失败且发件域发布
  `p=reject` 时以 `550 5.7.1` 拒收，`p=quarantine` 时投递到收件人的 `Quarantine` 文件夹
  并加 `X-AnyMail-Quarantine: dmarc`。
  SPF 或 DKIM/DMARC 验证器初始化失败会让 `serve` 拒绝启动，而不是降级为 `unknown`。
- 灰名单：首次出现的 `(IP, MAIL FROM, RCPT TO)` 返回 `450`，超过 `greylist_window_secs` 后放行。
- 超过 `[smtp].max_message_size` 的消息以 `552` 拒收。
- 超过 `[store].attachment_threshold`（默认 2MB）的附件转存到 `local` 目录或 OSS，元数据中保留引用。
- `[store].mailbox_quota_bytes`（默认 0 不限）超限时以 `452 4.2.2` 拒收。

## 提交与 IMAP

`[submission]`（默认 `:587`）只服务已认证用户：`AUTH PLAIN` / `AUTH LOGIN` 校验
`accounts` 表中的 Argon2 哈希，`MAIL FROM` 必须与登录地址一致（防伪造），随后
`DATA` 的原始报文（剥除 `Bcc:` 头后保留客户端 MIME 与签名）直接进入发信队列（`enqueue_raw`）。
直连后端会为原始报文补 `Date`/`Message-ID` 并按需追加 DKIM 签名（`d=` 默认取
`From` 头域名，未配置 `dkim_domain` 时也能保持 DMARC 对齐）。DirectMail 后端把原始报文
POST 给 `services/directmail`，由 Python 服务解析 MIME 并带上附件调用官方 SDK。

`[imap]`（默认 `:143`，可选 `imaps_listen = ":993"`）提供 IMAP4rev1 子集：

- 认证：`LOGIN` / `AUTHENTICATE PLAIN|LOGIN`，与 submission 共用账号。
- 邮箱：`LIST`/`LSUB`、`CREATE`/`DELETE`/`RENAME`、`STATUS`、`SELECT`/`EXAMINE`。
- 读信：`FETCH`/`UID FETCH`（FLAGS、UID、RFC822.SIZE、INTERNALDATE、ENVELOPE、
  `BODY[...]`/`BODY.PEEK[...]`/`RFC822*`、`HEADER.FIELDS`）、`SEARCH`/`UID SEARCH`。
- 管理：`STORE`/`UID STORE`、`COPY`/`UID COPY`、`APPEND`、`CHECK`、`CLOSE`、`EXPUNGE`。

UID 使用 SQLite 消息 id，`UIDVALIDITY` 固定为 1；文件夹以 `<address>/<folder>` 存储，
落盘为 Maildir++ 目录。与 submission 一样，未配置 TLS 时默认拒绝明文认证
（`allow_plaintext_auth` 仅供本地测试）；两者都关闭明文认证且无证书时，`serve` 会拒绝启动。
登录失败按 `[security]` 计数，窗口期内超过 `max_login_attempts` 后锁定
`lockout_secs` 秒（submission 返回 `454`，IMAP 返回 `NO [UNAVAILABLE]`）。

## 发信队列

入队时按收件人拆分为独立队列项，任一地址永久失败只影响自己，不会让已投递的收件人
在重试时收到重复邮件。多收件人邮件的原始报文在 `queue_blobs` 中只存一份，各行仅引用
它；所有行在同一事务中插入，避免部分入队。发信失败按指数退避重试
（`base * 2^(n-1)`，上限 `backoff_max_secs`），达到 `max_attempts` 或遇到不可重试错误
（地址非法、DKIM 错误、配置错误）即标记为 `dead`。
同一封原始邮件只在最后一个收件人进入终态时生成**一封**汇总 DSN（列出所有失败收件人）；
空发件人、`MAILER-DAEMON`/`postmaster` 以及自身退信不会再次触发，避免循环。
队列状态持久化在 `[store].db_path` 的 `outbound_queue` / `queue_blobs` 表中。

直连后端默认 `require_tls = true`：MX 不支持 STARTTLS 或握手失败时中止本次投递并重试/退信，
不会明文降级；证书按 MX 主机名校验。MTA-STS / DANE 尚未实现。

## DNS 与认证检查清单

- `MX`：指向 `mail.<domain>`，并配置匹配的 `A`/`AAAA` 与 PTR。
- `SPF`：直发场景列出本机出口 IP；DirectMail 场景至少包含 `include:spf1.dm.aliyun.com`。
- `DKIM`：`gen-dkim-key` 输出的 `default._domainkey` TXT（2048 位）。
- `DMARC`：先 `p=none` + `rua` 观察约两周，再收紧到 `quarantine` / `reject`。

## 测试

```bash
cargo test --workspace
cargo test --workspace --no-default-features --features backend-directmail
```

覆盖点包括：SMTP 状态机（EHLO/MAIL/RCPT/DATA 顺序、点转义、超长消息、灰名单、反中继）、
STARTTLS 升级路径、SPF 判定（用桩解析器）、submission 认证/发件人校验/原始报文入队、
IMAP 登录与 SELECT/FETCH/SEARCH/STORE/APPEND/COPY/EXPUNGE、Maildir 原子落盘、
附件转存与签名、队列认领/重试/退信、配置校验与后端 feature 一致性。

`anymail/tests/full_flow.rs` 另有端到端测试：真实 TCP 收信 → Maildir/SQLite/附件转存 →
出站入队 → 队列投递，真实证书的 STARTTLS 握手，队列「重试 → 退信」状态机，
以及 `check-config` / `gen-dkim-key` / `accounts` 的 CLI 黑盒验证。
