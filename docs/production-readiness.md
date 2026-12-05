# AnyMail 生产就绪度与安全评估

> 评估时间：2026-02（基于当前 `main`）
>
> 结论：**不建议直接暴露到公网生产**。收信、存储、队列骨架可用，但存在 3 个可实际利用的安全问题（IMAP 越权删信、Submission 域内身份伪造、DirectMail 服务默认无鉴权），以及配额、队列清理、备份迁移、反垃圾/反病毒等生产必需能力缺失。内网小规模试点可以，公网需先完成 P0 清单。

## 评估范围

- SMTP 收信 / STARTTLS / SPF / DKIM / DMARC
- Submission 认证提交
- IMAP4rev1 子集
- SQLite + Maildir 存储
- 出站队列与 DSN
- 直连 MX 与 DirectMail（Python 服务）两个发信后端
- 配置、指标、健康检查、部署边界

---

## P0：上线前必须修复

| ID | 风险 | 位置 | 影响 | 修复建议 |
| --- | --- | --- | --- | --- |
| P0-1 | IMAP 文件夹名 `.` 路径穿越 | [maildir.rs](../anymail-store/src/maildir.rs#L60-L66)、[session.rs](../anymail-imap/src/session.rs#L662-L717) | 已认证用户可通过 `CREATE .` / `DELETE .` / `RENAME .` 删除或搬走同域其他账号的整个邮件目录 | 按层级拆分并复用 `sanitize()`；拒绝空段、`.`、`..`；`canonicalize` 后校验必须以账号目录为前缀 |
| P0-2 | Submission 不校验 `From:` 头，DKIM 按可见 From 签名 | [submission.rs](../anymail-smtp/src/submission.rs#L267-L290)、[direct.rs](../anymail-send/src/direct.rs#L279-L312) | envelope 必须等于登录用户，但 DATA 里的 `From: ceo@yourdomain.com` 不校验；DKIM `d=` 取可见 From 域并用本域 key 签名，域内冒充可通过 DMARC | 解析并强制 `From` 唯一且等于认证用户（或受控别名）；拒绝多个 `From`；DKIM `d=` 使用认证域而非任意 From |
| P0-3 | DirectMail Python 服务默认不设防 | [app.py](../services/directmail/app.py)、[Dockerfile](../services/directmail/Dockerfile) | `RELAY_TOKEN` 为空即跳过鉴权；监听 `0.0.0.0:8081`；不校验 `from` 是否属于允许的发件域/地址；无限流。暴露后任何人可用已验证发件人身份群发、盗配额、发钓鱼信 | token 强制必填；默认绑定 `127.0.0.1`；发件人 allowlist；按来源限流；跨机走 HTTPS/mTLS 或反向代理 |
| P0-4 | Python 服务资源上限不足 | [app.py](../services/directmail/app.py) | 仅限制 `raw_b64` 大小；结构化 `attachments` 无数量/总大小限制；无请求体上限，超大 base64 JSON 可打爆内存 | 统一请求体与解码后大小上限、附件数量上限、请求超时 |
| P0-5 | Rust 到 Python 服务默认明文 | [config.rs](../anymail-core/src/config.rs) 中 `[send.directmail].service_url` | 默认 `http://`，token 与原始邮件明文传输；跨机部署等于把邮件内容和凭证交给链路 | 同机使用 localhost/unix socket；跨机必须 HTTPS + mTLS |

---

## P1：生产可靠性

- **无配额/连接数限制**：没有每用户邮箱配额、入站连接数或每 IP 并发上限；单封 25 MB 但不限量，磁盘可被写满。
- **队列 dead 行永不清理**：`outbound_queue` 没有清理逻辑，只增不减。
- **租约无幂等**：[claim_due](../anymail-store/src/db.rs#L889-L920) 使用 300 s lease；慢 MX 超过 5 分钟或多 worker 会重复投递；`batch_id` 使用进程内计数器，重启同秒可能碰撞，DSN 会串批。
- **DSN 非事务**：[queue_bounce](../anymail-core/src/queue.rs#L496) 与 `mark_dead` 分开执行，崩溃窗口会丢退信。
- **慢 MX 串行**：单个 worker 串行处理，存在队头阻塞。
- **无版本化 schema 迁移**：仅 `CREATE IF NOT EXISTS` 加 additive `ALTER`，后续升级困难；没有备份/恢复流程（SQLite WAL + Maildir 一致性）。
- **Metrics/health 无鉴权**：默认 `0.0.0.0:9100`（[config.rs](../anymail-core/src/config.rs#L481-L486)）；[healthz](../anymail/src/serve.rs#L298-L330) 直接把 DB 错误返回给调用方。
- **出站只有 `require_tls`**：无 MTA-STS/DANE/TLS-RPT；DKIM 单 key/selector 无轮换；多域名时 `d=` 与 key 可能不匹配；无 DMARC `rua/ruf` 报告、无 ARC。
- **证书不热加载**：未见证书热加载/自动续期。
- **SQLite 单写者**：高并发写入是瓶颈。
- **无监控告警、日志轮转、systemd/Docker 部署产物**。
- **Python 服务工程化不足**：依赖 `>=` 未锁定、无测试/CI、容器 root 运行、无 healthcheck。
- **附件双份存储**：Maildir 原文 + OSS 各一份，无生命周期清理；OSS 使用 SigV1（应升级 V4），未见 SSE/私有访问策略检查。
- **`account_state` 每个 RCPT 全量 `list_accounts()`**：O(n)，高并发下数据库压力大。

---

## P2：加固与合规

- 密码仅限制 8 位，无 MFA/app password/OAuth；IMAP 使用主密码。
- 无审计日志；info 日志包含完整收发件人，缺脱敏与保留策略。
- 无 RBL/Rspamd/ClamAV，垃圾邮件与病毒会直接进入 INBOX/Quarantine。
- 无 `cargo audit`/`cargo deny`、无 SBOM；Python 供应链同样未审计。
- DirectMail 服务把 SDK 异常原文回传 502，可能泄露内部信息；token 比较非常量时间。
- 无 null MX 快速退信、无 Received 跳数/环路检测。

---

## 已经具备的能力

- 入站 STARTTLS 可用；Submission/IMAP 默认拒绝明文认证。
- Argon2 密码哈希与登录失败节流。
- greylist 软拒绝。
- DMARC `p=reject` 拒收、`p=quarantine` 进入 Quarantine 文件夹。
- 反开放中继：只接受 `local_domains`，账号已存在性检查。
- `Bcc` 头剥离。
- Maildir 原子写 + 目录 fsync；SQLite `synchronous=FULL`。
- 按收件人拆队列、原始报文共享 blob、汇总 DSN。
- 直连出站默认 `require_tls = true`，不会明文降级。
- 相对完整的单元/集成测试覆盖。

---

## 上线前最小清单

1. 修复 IMAP `.` 路径穿越（越权删信）。
2. 强制 Submission `From` 等于认证身份；DKIM `d=` 使用认证域。
3. DirectMail Python 服务：强制 token、绑定 localhost、发件人白名单、限流、大小上限。
4. 增加每用户配额、入站连接/速率上限。
5. Metrics/health 加鉴权或绑定内网。
6. 队列 dead 清理、lease 幂等、DSN 事务化。
7. schema 迁移版本化 + 备份恢复演练。
8. MTA-STS/DANE、DKIM 轮换、DMARC 报告。
9. 接入 Rspamd/ClamAV/RBL。
10. `cargo audit`/`cargo deny` + Python 依赖锁定。
