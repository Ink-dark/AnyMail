# AnyMail 产品需求文档（PRD）

| 项目 | 内容 |
|---|---|
| 项目名称 | AnyMail |
| 仓库 | https://github.com/Ink-dark/AnyMail |
| 文档版本 | v0.1（草稿） |
| 状态 | 待评审 |
| 更新日期 | 2026-11-30 |

---

## 1. 背景与定位

AnyMail 是一个用 Rust 编写的邮件服务（mail service），目标是**自建一个可对外提供收发的邮局**，同时把其中与阿里云 DirectMail 交互的部分做成**可独立复用的 SDK 绑定**，供本项目和第三方使用。

现实约束：主流云厂商（阿里云、腾讯云、AWS 等）默认封禁 **25 端口出站**，导致自建服务器直连对方 MX 发信不可行或不稳定。因此 AnyMail 的发信设计为**双通道**，由编译期 feature 二选一：

- **直发（direct）**：本机 SMTP 客户端直连收件方 MX，自己完成 DKIM 签名，域名完全自主对齐。
- **DirectMail（directmail）**：调用阿里云 DirectMail API 代发，借用阿里云 IP 信誉，绕过 25 出站封锁。

> 关键决策：**不支持运行时 fallback / 路由**。一次部署只编译并固定使用一种发信后端，编译期锁死，运行期无分发逻辑。追求最简单、零运行时开销的形态。

---

## 2. 目标与非目标

### 2.1 目标

1. 提供完整的邮件**接收**能力（SMTP 服务端监听 25 入站 + 存储 + 读取）。
2. 提供邮件**发送**能力，支持两种后端，编译期通过 Cargo feature 选择，互斥且必选其一。
3. 将 DirectMail 交互封装为 `aliyun-dm-sys`（裸 FFI 绑定）+ `aliyun-dm`（安全封装）两个**可独立发布、可被 `cargo add` 复用**的 crate。
4. 正确实现 SPF / DKIM / DMARC，保证投递到达率。
5. 可部署、可运维、可观测，配置驱动。

### 2.2 非目标（本期不做）

- 运行时多后端切换、fallback、按域分流（明确砍掉，见第 6 节）。
- 分布式集群 / 多节点高可用（本期单节点，架构预留但不实现）。
- Webmail 富文本编辑器、日历、联系人等协作功能（后续迭代）。
- 大规模营销群发平台（发信量中等，不做高并发 EDM 引擎）。

---

## 3. 术语表

| 术语 | 含义 |
|---|---|
| MX | 邮件交换记录，指明域的收信服务器 |
| PTR | IP 反向解析，指向邮件服务器主机名 |
| SPF | 声明哪些 IP 有权代表本域发信 |
| DKIM | 对邮件做数字签名，验证来源与完整性 |
| DMARC | 基于 SPF/DKIM 对齐结果的域名策略 |
| `-sys` crate | Rust FFI 惯例：存放裸绑定与构建脚本的底层 crate |
| 直发 | 本机 SMTP 客户端直接连接收件方 MX 投递 |
| DirectMail | 阿里云提供的邮件代发服务 |

---

## 4. 系统架构

```
                    ┌──────────────────────────────────────┐
   外部 → :25 入站 → │  anymail-smtp   SMTP 服务端（接收）     │
                    └───────────────┬──────────────────────┘
                                    │ 落盘
                    ┌───────────────▼──────────────────────┐
                    │  anymail-store  存储层（Maildir+OSS）   │
                    └───────────────▲──────────────────────┘
                                    │ 读写
                    ┌───────────────┴──────────────────────┐
                    │  anymail-core   编排：账号/队列/配置     │
                    └───────────────┬──────────────────────┘
                                    │ 发信（编译期二选一）
              ┌─────────────────────┴─────────────────────┐
              │                                             │
   [feature=backend-direct]                 [feature=backend-directmail]
   anymail-send::direct                      anymail-send::directmail
   lettre 直连 MX + 自签 DKIM                  → aliyun-dm → 阿里云 DirectMail
                                                            │
                                                  aliyun-dm-sys（FFI 绑定）
```

### 4.1 Crate 划分（Cargo workspace）

| Crate | 职责 | 是否对外发布 |
|---|---|---|
| `aliyun-dm-sys` | DirectMail C/C++ 封装的裸 FFI 绑定 + build.rs | 是（底层） |
| `aliyun-dm` | DirectMail 安全封装（DmClient / DmError / 可选 async） | 是（主推） |
| `anymail-smtp` | SMTP 服务端，监听 25 入站，SPF 校验 | 否（应用） |
| `anymail-send` | 发信模块，feature 门控 direct / directmail 两套实现 | 否（应用，可选择性抽出） |
| `anymail-store` | 存储层：Maildir + 对象存储（OSS）附件 | 否 |
| `anymail-core` | 编排：账号、队列、配置、收发串联 | 否 |
| `anymail`（根） | 最终二进制入口 | 否 |

---

## 5. 功能需求

### 5.1 收信（anymail-smtp）

- **FR-R1**：监听 `0.0.0.0:25`，实现 RFC 5321 的 EHLO / MAIL FROM / RCPT TO / DATA 状态机。
- **FR-R2**：支持 STARTTLS，证书来自 Let's Encrypt，覆盖 `mail.<domain>` 与 `autodiscover.<domain>`。
- **FR-R3**：收信时校验发件方 SPF（`viaspf` 或等价实现），结果写入邮件头。
- **FR-R4**：拒绝开放中继（open relay），仅接收本域账号的邮件。
- **FR-R5**：收完后交由 `anymail-store` 落盘，大附件（>2MB）转存对象存储，邮件内保留引用。
- **FR-R6**：灰名单 / 软退（4xx）按指数退避重投；硬退（5xx）直接拒收。

### 5.2 发信（anymail-send，feature 门控）

- **FR-S1**：通过 Cargo feature 在编译期选择且仅选择一种后端：
  - `backend-direct`（默认）：lettre 直连对方 MX，自己生成并签发 DKIM。
  - `backend-directmail`：调用 `aliyun-dm` 代发。
- **FR-S2**：两个 feature **互斥且必选其一**，在 `lib.rs` 用 `compile_error!` 做编译期断言。
- **FR-S3**：对外暴露**统一签名**的 `send(mail) -> Result<Receipt, SendError>`，上层不感知具体后端。
- **FR-S4**：未被启用的后端在编译期不存在——不进依赖树、不进二进制、无死分支。
- **FR-S5（仅 direct）**：MX 解析并按优先级尝试，无 MX 回落 A 记录；自己管理 IP 预热与限流。
- **FR-S6（仅 directmail）**：从环境变量 / 密钥管理读取 AccessKey，支持 `SingleSendMail` 与 `BatchSendMail`。

### 5.3 认证与域名对齐（全局硬要求）

- **FR-A1**：发布 MX、SPF 记录；SPF 至少包含 `include:spf1.dm.aliyun.com`（DirectMail 场景）。
- **FR-A2**：DKIM 使用 2048 位密钥；DirectMail 场景公钥发布到 `default._domainkey` 且 `d=` 落在本域。
- **FR-A3**：DMARC 起步 `p=none` + `rua`，观察约 2 周无异常后收紧至 `quarantine` / `reject`。
- **FR-A4**：**主域用于收信与直发**（`you@yourdomain.com`），**子域用于 DirectMail 发信**（`noreply@mail.<domain>`），实现信誉隔离。同一逻辑发件人不得在主域/子域间跳变。

### 5.4 存储（anymail-store）

- **FR-ST1**：邮件元数据入库，正文与附件落 Maildir / 对象存储。
- **FR-ST2**：每日全量 + 每小时增量备份，支持异地 rsync；目标 RPO ≤ 15 分钟、RTO ≤ 2 小时。

### 5.5 复用性（aliyun-dm-sys / aliyun-dm）

- **FR-SDK1**：遵循 `-sys` + safe wrapper 双层约定，`aliyun-dm` 对外只暴露安全 API。
- **FR-SDK2**：vendored C/C++ 源码，`build.rs` 用 `cc` 现场编译，用户无需预装系统库。
- **FR-SDK3**：提供 `static`（默认）/ `dynamic` 链接 feature；交叉编译（musl / Windows）友好。
- **FR-SDK4**：预生成 `bindings.rs` 提交进仓库，降低下游对 libclang 的依赖。
- **FR-SDK5**：所有 `unsafe` 块配 `// SAFETY:` 注释；`Send`/`Sync` 仅在确认底层线程安全时实现；错误类型化实现 `std::error::Error`。
- **FR-SDK6**：CI 跑 `cargo +nightly miri test` 检测 UB；`extern "C"` 边界用 `catch_unwind` 阻止 panic 穿透。
- **FR-SDK7**：rustdoc 示例齐全，README 含最小可运行 demo；声明 Rust 侧与 C 侧许可。

---

## 6. 发信后端设计（核心）

采用**单 crate + feature 门控 + 同签名双实现**，不引入 trait / 枚举路由。

```toml
# anymail-send/Cargo.toml
[features]
default = ["backend-direct"]
backend-direct = ["dep:lettre"]
backend-directmail = ["dep:aliyun-dm"]

[dependencies]
lettre = { version = "0.11", optional = true }
aliyun-dm = { path = "../aliyun-dm", optional = true }
```

```rust
// 编译期互斥断言
#[cfg(all(feature = "backend-direct", feature = "backend-directmail"))]
compile_error!("只能启用一个发信后端 feature");
#[cfg(not(any(feature = "backend-direct", feature = "backend-directmail")))]
compile_error!("必须启用一个发信后端 feature");

// 同签名两套实现
#[cfg(feature = "backend-direct")]
mod imp { /* lettre 直连 MX + 自签 DKIM */ }
#[cfg(feature = "backend-directmail")]
mod imp { /* 调 aliyun-dm */ }
pub use imp::send;
```

构建：
```bash
cargo build --release --no-default-features --features backend-direct
cargo build --release --no-default-features --features backend-directmail
```

**取舍说明**：已知 Cargo feature 存在“并集塌陷”问题（作为库被多方依赖时 feature 会被并集）。由于发信后端是**最终二进制（anymail 服务）的选择**，而非库 API 裁剪，该问题不构成实际影响。若未来需要运行时切换，再升级为枚举路由，当前不为此付复杂度。

---

## 7. 非功能需求

| 类别 | 要求 |
|---|---|
| 安全 | 强制 TLS（STARTTLS 587 / IMAPS 993 / POP3S 995）；禁开放中继；强密码 + 登录限流 + 发信限速；ClamAV + Rspamd 反毒反垃圾 |
| 性能 | 单节点支撑 100 用户（2C4G）/ 500 用户（4C8G 起）；发信为 I/O 密集，async 化 |
| 可观测 | Prometheus + Grafana 监控队列长度（>500 告警）、存储、投递成功率；接入 Google Postmaster / 微软 SNDS |
| 合规 | 日志留存 ≥ 6 个月（等保 2.0 三级）；营销邮件带一键退订，投诉率 < 0.1%；国内部署完成 ICP 备案 |
| 可运维 | 配置驱动（anymail.toml）；健康检查端点；退信分类与重试 |

---

## 8. 配置示例（anymail.toml）

```toml
[server]
listen = "0.0.0.0:25"
helo_domain = "mail.yourdomain.com"

[send]
backend = "direct"          # direct | directmail（与编译 feature 一致）

[send.direct]
dkim_selector = "default"
dkim_key_path = "/etc/anymail/dkim.key"

[send.directmail]
region = "cn-hangzhou"
from_alias = "noreply"
# AccessKey 走环境变量 / 密钥管理，不落配置文件

[store]
maildir = "/var/mail/anymail"
oss_bucket = "anymail-attachments"
```

---

## 9. 里程碑（分阶段交付）

| 阶段 | 目标 | 验收点 |
|---|---|---|
| M1 | 打通 `aliyun-dm-sys` + `aliyun-dm`，发出第一封测试信 | Gmail/Outlook/QQ 收到，`Authentication-Results` 中 SPF/DKIM/DMARC 全 pass |
| M2 | `anymail-smtp` 起收信服务端 | 从外部邮箱发信进来，成功落盘 |
| M3 | `anymail-store` + `anymail-core` 串联收发 | 收发闭环，账号可管理 |
| M4 | 安全 / 监控 / 备份 / 预热 | 反垃圾生效、监控告警可用、DMARC 收紧至 reject |
| M5 | SDK 发布 | `aliyun-dm` 发布至 crates.io，文档与 demo 齐全 |

> 建议顺序：**先只做发信**（M1），跑通认证这一步即越过最难门槛；再回填收信。

---

## 10. 风险与应对

| 风险 | 影响 | 应对 |
|---|---|---|
| 25 出站被封 | 直发后端不可用 | 使用该后端前先探测连通性；或选 DirectMail 后端 |
| 新 IP / 新域信誉为 0 | 进垃圾箱 / 被列黑 | 前 2–4 周限流预热；买 IP 前查 Spamhaus |
| PTR 与 HELO 不一致 | 被 Gmail/Outlook 直接拒信 | 向云厂商申请 PTR，与 HELO 主机名对齐 |
| DMARC 不对齐 | 合法邮件被拒 | 主域/子域隔离 + DKIM 对齐，先 p=none 观察 |
| FFI unsafe 引入 UB | 崩溃 / 安全问题 | SAFETY 注释 + miri + panic 边界 catch_unwind |
| open relay 误配 | 被当成垃圾源 | 默认拒收非本域，集成测试覆盖 |

---

## 11. 验收标准（总体）

1. 非本域发信请求被拒绝，不构成开放中继。
2. DirectMail 后端发出的邮件，SPF / DKIM / DMARC 三项均 pass。
3. 直发后端在 25 出站可用时能直连 MX 投递并自签 DKIM。
4. 两个发信 feature 互斥且必选其一，错误组合触发 `compile_error!`。
5. `aliyun-dm` 可被外部项目 `cargo add` 独立使用，miri 无 UB 报告。
6. 收信链路可从公网投递邮件并落盘，支持软退重试。
7. 监控、备份、日志留存达到第 7 节指标。
