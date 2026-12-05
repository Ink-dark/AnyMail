# AnyMail · 架构演进与生产上线路线

> 状态：**拟定（v0.1 草案）**
> 基线：HEAD `9f8e181`（2026-12-05 23:06 CST，`fix: require outbound TLS and deduplicate queued payloads/bounces`）
> 终局目标：洛天依主题风格的 Web 邮件产品；前端 Node.js 可抽静态站 / 改桌面应用；`api.xxx.com` 为 Rust 唯一事实源；发信在阿里云 SDK 摸透后**切回纯 Rust**，避免 Python + Node + Rust 长期三语言搭班。
> 说明：本文阶段 0–2 为规划；仓库当前 `services/directmail` 目录**尚不存在**，仅 `anymail.toml.example` 已写入 Python 服务口径。

---

## 1. 演进主线

| 阶段 | 发信实现 | 语言栈 | 适用 |
|---|---|---|---|
| **0 · 当前** | `backend-direct` 仅编译；`anymail.toml.example` 已注释掉 `[send.directmail]`，注明移交 `services/directmail`（Python SDK） | Rust（+ 规划中 Python） | 内测 / 主题站小流量 |
| **1 · 过渡** | Python sidecar 调阿里云官方 SDK，完整附件收发 | **Python + Node + Rust** | 验证业务闭环 |
| **2 · 收敛** | Rust 自己封装阿里云 HTTP API（`reqwest` + 签名 + multipart），删 sidecar | **Rust + Node** | 公网试运营 |
| **3 · 稳定态** | 上游 C/C++ SDK 支持 Advanced 附件后，恢复 `aliyun-dm` FFI 原生封装 | **Rust + Node** | 生产稳定态 |

**阶段 2 不必等官方 Rust SDK**：阿里云 API 是 HTTP + 签名，`reqwest` + `hmac`/`sha1` 自签请求 + `multipart` 拼 body 即可，Python 可以直接砍掉。这也是「折腾明白 SDK」最务实的落点——摸透的是**请求格式与错误码分类**，不是等某个 crate。

> 反直觉建议：**别为「纯 Rust」把阶段 1 缩太短**。当前最大风险不是三语言搭班，而是公网投递验收、IP 预热、反垃圾接入。阶段 1 恰好用来验证「用户能不能注册、附件对不对、Web 顺不顺」，验证完再切，比一边写 Rust SDK 封装一边改 Web 功能稳得多。用户不会因为 Python 发信而不用，但会因为附件发不出去、邮件进垃圾箱而走人。

---

## 2. 三语言搭班的真实痛点与对策

| 痛点 | 对策 |
|---|---|
| 部署单元 1 → 3 | 阶段 1 就定容器 / systemd 单元模板，别临时糊 |
| 发信状态跨进程回写，网络分区卡在「发了没回写」 | 三态结果 + 幂等键（§3），Rust 侧持有队列权威 |
| 日志 / 监控三套 | 统一 `trace_id` 贯穿，日志汇聚到同一后端 |
| 配置 / 密钥分发 | AK 继续只从 env 读，跨语言命名一致；sidecar 绑 `127.0.0.1` |
| 升级耦合 | **薄 sidecar 原则**：Python 只做「拿 raw MIME → 调 SDK → 回三态」，不碰队列、存储、账号 |

薄到极致，切回 Rust 的成本 ≈ 重写一个 `anymail-send/src/directmail.rs` + 删目录 + 恢复编译期二选一，**不是重构整个系统**。

---

## 3. `services/directmail` 接口契约（阶段 1）

### 3.1 调用形态

推荐 **HTTP sidecar**（不推荐 Python 直读 SQLite、也不建议整条队列搬 Python）：

```
Rust queue worker ──POST 127.0.0.1:PORT/v1/send──► Python sidecar ──► 阿里云 DirectMail
                 ◄── 三态 JSON ─────────────────────┘
```

理由：`9f8e181` 刚修好的按收件人拆行、`queue_blobs` 去重、同事务入队、`batch_id` 汇总 DSN、指数退避、防循环全部留在 Rust，不用在 Python 重做；也避开 SQLite 单写者模型下的跨语言双写。

### 3.2 请求（传 raw，别解析成字段）

```json
{
  "trace_id": "01J9...",
  "idempotency_key": "<batch_id>:<recipient>",
  "envelope_from": "alice@xxx.com",
  "recipients": ["bob@remote.org"],
  "raw_mime_b64": "<完整 RFC 5322 报文，含 multipart / 附件 / Content-ID / 内嵌图>",
  "from_alias": "noreply",
  "region": "cn-hangzhou"
}
```

**关键**：现有 `directmail.rs` 是 `mail_parser` → subject/text/html → 让阿里云重组，附件就是这么丢的（`9983e181` 起改成遇附件显式退信）。新接口必须传**完整 raw MIME**，由 Python 侧调官方 SDK 的 raw / Advanced 接口。

### 3.3 响应三态

| `status` | 含义 | Rust 动作 |
|---|---|---|
| `ok` | 已受理 | 标记 `sent`，附 `provider_message_id` |
| `retryable` | 4xx 限流、网络超时、临时拒收 | 保留 `pending`，走指数退避 |
| `permanent` | 地址非法、配额耗尽、内容拒绝、SDK 明确永久错误 | 标记 `dead`，进入汇总 DSN |

```json
{ "status": "retryable", "code": "THROTTLING", "retry_after_ms": 1500,
  "provider_message_id": null, "trace_id": "01J9..." }
```

**阿里云错误码 → 三态的映射表必须在 Python 侧维护完整**，Rust 只认三态。分类漏了，`SendError` 可重试判定 / 退避 / 汇总 DSN 会一起失灵。

### 3.4 幂等与回写

- 幂等键用 `batch_id + recipient`，sidecar 侧去重存 ≥24h。HTTP 必然遇到「请求已发出、响应丢了」，没这层就是重复发信。
- 回写字段：`status`、`attempts`、`next_attempt_at`、`last_error`、`provider_message_id`、`trace_id`，全部由 Rust 写库；Python **不直接碰 DB**。
- 附件元数据对齐收信侧已有的 `attachment_threshold`（2MB）转存 local/OSS 与 `AttachmentRef`，避免「发出去了但 Web 层读不到附件」。
- DKIM 归属写进文档：代发由 ESP 侧重签，submission 剥 Bcc 后保留的客户端 DKIM 会被替换；主题站用户对域名认证敏感，别省这句。

### 3.5 sidecar 自身

- `GET /healthz`：SDK 凭据可用、区域可达；**必须接进 Rust `/status/ready` 与 `/status/summary` 的 `send.sidecar_reachable`**，否则会出现「Rust 报健康、发信全挂」。
- 凭据只从 env 读（`ALIBABA_CLOUD_ACCESS_KEY_ID/SECRET`），与 Rust 侧命名一致。
- 阶段 3 恢复 FFI 时，`sidecar_reachable` 字段保留、值恒 `true`（进程内调用），前端状态条不改。

---

## 4. Node 层边界

| 职责 | 归属 |
|---|---|
| Web UI（洛天依主题）、SSR、静态资源 | Node |
| 账号注册页、客户端设置页、模板 / 退订 / 统计展示 | Node → 调 Rust API |
| 邮件列表 / 搜索数据 | **现调 Rust API**，Node 不缓存状态 |
| SMTP / IMAP / POP3 / 队列 / DKIM / Maildir / SQLite | Rust |

- 静态站抽取：`npm run build` 产物丢 CDN，`apiBase = https://api.xxx.com`；Node 只在需要 SSR 时存活。
- 桌面端：内嵌同一份静态资源，CORS 白名单加 `tauri://localhost`。
- **Node 不做 BFF 状态复制**，所有动态数据现调 Rust。

---

## 5. 生产上线前置（M4 闭环）

代码正确性已不是阻断项：`9f8e181` 修掉了出站 STARTTLS 明文降级与证书跳过校验（`require_tls=true` 默认 + 按 MX 主机名校验）、队列 payload 去重、入队事务性、退信放大、DMARC quarantine 真隔离。剩下卡上线的是三样与代码质量无关的东西。

### 5.1 必做（上线前）

| # | 事项 | 现状 |
|---|---|---|
| 1 | Rspamd + ClamAV 前置反垃圾反毒网关 / 隔离区 | 仅灰名单（已会清理）+ 反中继；源码目录 0 命中 |
| 2 | 备份与**恢复演练**（SQLite + Maildir + 附件目录），PITR 或定时快照 | 无任何备份物料 |
| 3 | 日志留存 ≥ 6 个月 + logrotate（PRD §7 等保 2.0 三级） | 无 |
| 4 | 队列告警（`oldest_age_sec > 300`）+ Grafana 面板 + 告警通道 | 有 `/metrics` 文本，无规则 / 面板 |
| 5 | `0.0.0.0:9100` 收口到 `127.0.0.1`，`/metrics` 加鉴权 | 默认公网裸奔 |
| 6 | LICENSE 文件（`Cargo.toml` 声明 `MIT OR Apache-2.0` 但仓库无 LICENSE）、tag / release / CHANGELOG | 0 / 0 / 无 |
| 7 | `cargo audit` / `cargo deny` + miri job（PRD §11.5） | 无 |
| 8 | 公网投递实测：Gmail / Outlook / QQ 的 SPF / DKIM / DMARC 全 pass | 仅本地闭环 CI 测试 |
| 9 | IP 预热、PTR、MX / A / AAAA / SPF / DKIM(2048) / DMARC（先 `p=none` 观察约两周再收紧） | 未做 |
| 10 | 100 用户 2C4G / 500 用户 4C8G 压测（PRD §7） | 无基准 |

### 5.2 下一档（投递质量，README 已自认未做）

MTA-STS、DANE、TLS-RPT、ARC、SRS、DNSBL / RBL、Sieve、IMAP IDLE。

### 5.3 合规

ICP 备案、营销邮件一键退订、投诉率 < 0.1%、Google Postmaster / 微软 SNDS 接入。Web 产品开放注册后，这些从「优化项」变成「上线前置」。

---

## 6. PRD 验收对账

| PRD 条款 | 状态 |
|---|---|
| §11.1 反开放中继 | ✅ 已达成 |
| §11.3 直连 MX + 自签 DKIM | ✅ 已达成（`d=` 默认取 From 域，DMARC 对齐） |
| §11.4 双 feature 互斥 `compile_error!` | ⚠️ 语义变更：DirectMail 移交外部服务后，Rust 侧实际只剩 `backend-direct`；README 与 `[send].backend` 校验口径需同步 |
| §11.6 公网收信落盘 + 软退重试 | ⚠️ 代码具备，缺公网实测 |
| §11.2 DirectMail 三项 pass | ⏸ 待阶段 1 Python sidecar 落地后验收 |
| §11.5 `aliyun-dm` 发布 crates.io + miri 无 UB | ❌ 未开始；原生封装「冻结保留待上游 SDK」后，M5 需重新定义 |
| §11.7 监控 / 备份 / 日志留存达 §7 | ❌ 未达成（§5.1） |
| §9 M4 安全 / 监控 / 备份 / 预热 | ❌ 基本空白 |
| §9 M5 SDK 发布 | ❌ 未开始 |

**里程碑判定**：M1–M3 闭环完成且已做多轮正确性加固；**M4 是上线门槛，M5 待重新定义**。

---

## 7. 风险登记

| 风险 | 触发 | 缓解 |
|---|---|---|
| sidecar 单点，Rust 健康但发不出信 | 阶段 1 | `sidecar_reachable` 探针 + `/status/ready` 联动摘流 |
| 跨语言幂等失效 → 重复发信 | 网络分区 / 响应丢失 | `batch_id + recipient` 去重 ≥24h + API 层 `Idempotency-Key` |
| 附件策略回退 | 上游 SDK Advanced 支持迟迟不来 | 阶段 2 自签 HTTP API 绕开，不阻塞 Web 上线 |
| 开放注册后本域被当垃圾源 | Web 产品上线 | Rspamd/ClamAV + DMARC `p=none` 观察期 + 发信限速 + IP 预热 |
| 三协议与 API 行为分叉 | 协议 handler 直操作存储 | `anymail-service` 抽取，见《协议兼容层》§3 |
| 仓库仍在高频提交 | 5 天 13 次提交 | 本文按 `9f8e181` 快照，落地前复核 HEAD |

---

## 8. 落地节奏（合并三份文档）

1. **契约先行**：OpenAPI yaml + `anymail-service` trait 定稿，前端 / 桌面 / 协议 / 脚本四边对齐
2. **先解决看不见**：`/status/*` 四件套 + `/_ops` 收口 + 告警规则
3. **只读 API**：`mailboxes` → `messages` → `search`，Node 静态站可先跑起来
4. **协议收敛**：Service 抽取 + 协议开关 + 应用专用密码；POP3 可后置
5. **阶段 1 发信**：薄 Python sidecar，跑通附件与三态，验证业务闭环
6. **M4 补齐**：反垃圾、备份演练、日志留存、LICENSE / tag / audit、公网投递验收
7. **阶段 2 收敛**：Rust 自签阿里云 HTTP API，删 `services/directmail`，回到 Rust + Node
8. **阶段 3**：上游 C/C++ SDK 支持 Advanced 附件后恢复原生封装

---

## 9. 关联文档

- API / 状态端点 / 认证 / 幂等 → `AnyMail_API契约与状态端点.md`
- 三协议裁剪矩阵 / Service 层 / 客户端配置 → `AnyMail_协议兼容层与客户端配置.md`
- 逐条代码证据与早期评估 → `AnyMail生产就绪评估_v2.md`
