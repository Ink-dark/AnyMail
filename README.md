# AnyMail

一个自托管的邮件服务：收信（SMTP/STARTTLS/SPF/反开放中继）与发信（**编译期二选一**：直连 MX 或阿里云 DirectMail）共用一套存储与编排层。

- 需求文档：[docs/AnyMail_PRD.md](docs/AnyMail_PRD.md)

## 架构

```
外部 → :25 → anymail-smtp（RFC 5321 状态机 / STARTTLS / SPF / 灰名单）
                     │ 落盘
                     ▼
             anymail-store（Maildir + SQLite 元数据 + 附件转存）
                     ▲
                     │ 读写
             anymail-core（配置 / 发信队列 / 退避重试）
                     │ 发信（feature 门控，仅一种后端进二进制）
         ┌───────────┴───────────┐
  backend-direct          backend-directmail
  lettre 直连 MX + DKIM     aliyun-dm → 阿里云 DirectMail
```

| Crate | 职责 |
|---|---|
| `aliyun-dm-sys` | DirectMail C 封装的裸 FFI 绑定 |
| `aliyun-dm` | DirectMail 安全封装（`DmClient` / `DmError`） |
| `anymail-send` | 发信后端，`feature` 门控 + `compile_error!` 互斥断言，统一 `Sender::send(&Mail)` |
| `anymail-store` | Maildir、SQLite 元数据、附件转存（本地 / OSS） |
| `anymail-smtp` | 收信服务端：EHLO/MAIL/RCPT/DATA、STARTTLS、SPF、灰名单、反开放中继 |
| `anymail-core` | 配置模型、指数退避策略、发信队列 worker |
| `anymail` | 最终二进制与 CLI |

## 构建

后端在**编译期**选择，二者互斥且必选其一：

```bash
# 直连 MX + 自签 DKIM（默认）
cargo build --release --no-default-features --features backend-direct

# 阿里云 DirectMail 代发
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
| `ALIBABA_CLOUD_ACCESS_KEY_ID` / `ALIBABA_CLOUD_ACCESS_KEY_SECRET` | DirectMail 发信、OSS 附件 |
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
- 每封信写入 `Received:` 与 `Authentication-Results: ... spf=<verdict>` 头。
- 灰名单：首次出现的 `(IP, MAIL FROM, RCPT TO)` 返回 `450`，超过 `greylist_window_secs` 后放行。
- 超过 `[smtp].max_message_size` 的消息以 `552` 拒收。
- 超过 `[store].attachment_threshold`（默认 2MB）的附件转存到 `local` 目录或 OSS，元数据中保留引用。

## 发信队列

发信失败按指数退避重试（`base * 2^(n-1)`，上限 `backoff_max_secs`），达到 `max_attempts`
或遇到不可重试错误（地址非法、DKIM 错误、配置错误、DirectMail 永久拒绝）即标记为 `dead`。
队列状态持久化在 `[store].db_path` 的 `outbound_queue` 表中。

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
STARTTLS 升级路径、SPF 判定（用桩解析器）、Maildir 原子落盘、附件转存与签名、
队列认领/重试/退信、配置校验与后端 feature 一致性。

`anymail/tests/full_flow.rs` 另有端到端测试：真实 TCP 收信 → Maildir/SQLite/附件转存 →
出站入队 → 队列投递，真实证书的 STARTTLS 握手，队列「重试 → 退信」状态机，
以及 `check-config` / `gen-dkim-key` / `accounts` 的 CLI 黑盒验证。
