# AnyMail · API 契约与状态端点设计

> 状态：**拟定（v0.1 草案）**
> 基线：`Ink-dark/AnyMail` HEAD `9f8e181`（2026-12-05 23:06 CST）
> 约束来源：Rust 为唯一事实源；Node 仅作前端壳，可抽静态站 / 改桌面应用；允许脚本直接调 API 跑；必须保留 SMTP / IMAP / POP3 供第三方客户端直连。
> 已实现：`/status/live|ready|startup|summary`、`/healthz` 别名、`/_ops/metrics|config|queue/retry|queue/purge`，以及只读 `/api/v1/mailboxes`、`/api/v1/messages`、`/api/v1/messages/{id}`、`/api/v1/messages/{id}/raw`（服务令牌 + scope，见 `docs/openapi.yaml`）。`POST /api/v1/messages` 与 `/api/v1/events` 仍为**待实现**。
>
> 端口：`[api].listen`（默认 `127.0.0.1:8080`）承载 `/status/*` 与 `/api/v1/*`；`[metrics].listen`（默认 `127.0.0.1:9100`）只挂 `/_ops/*`。

---

## 1. 定位

`api.xxx.com` 是 Rust 进程对外的唯一业务入口，所有消费者平级：

```
                    ┌──────────────────────────┐
   Node Web ───────►│                          │
   静态站/CDN ─────►│   api.xxx.com (Rust)     │
   桌面应用 ───────►│   HTTPS API + Status     │
   cron / CLI ─────►│                          │
                    └────────────┬─────────────┘
                                 │ 进程内 Service 层
                 ┌───────────────┼───────────────┐
           SMTP handler     IMAP handler    POP3 handler
           (:25/:587)       (:143/:993)    (:110/:995)
```

**Node 层不做 BFF 状态复制**。所有动态数据现调 Rust API，否则「Node 一份状态、Rust 一份状态」的同步问题会长期追着咬。静态站抽取时 `apiBase` 指向 `https://api.xxx.com` 即可；桌面端（Tauri / Electron）内嵌同一份静态资源，只需把 `apiBase` 与 CORS 白名单对齐。

---

## 2. 路由与端口分段

三段必须**物理隔离**，不能靠同端口不同中间件糊弄：

| 段 | 路径 | 暴露面 | 认证 |
|---|---|---|---|
| 业务 | `/api/v1/*` | 公网 `api.xxx.com` | Bearer / Cookie |
| 状态 | `/status/*` | 公网（只读、限流） | 匿名 |
| 运维 | `/_ops/*` | **仅 `127.0.0.1` / 内网 / mTLS** | admin token |

建议端口：

- `:8080` HTTP API，由反代收 `:443` 并终结 TLS
- `:9100` 从 `0.0.0.0` **收回 `127.0.0.1`**，只挂 `/_ops`
- 协议端口保持 `:25 / :587 / :143 / :993 / :110 / :995`

老的 `/healthz` 保留为 `/status/live` 别名，避免改路由把已有探活打挂。

---

## 3. 认证双轨

| 消费者 | 方式 | 说明 |
|---|---|---|
| 浏览器（Node Web） | HttpOnly + Secure Cookie + CSRF token | 同站策略，`SameSite=Lax` |
| 桌面应用 / 脚本 / 第三方集成 | `Authorization: Bearer <token>` | 服务账号或用户 refresh token |
| 运维 | 独立 admin token + 审计日志 | 与业务 token 完全隔离 |

**服务账号 + scope**（脚本直连专用，不复用用户密码）：

| scope | 允许 |
|---|---|
| `mail:send` | `POST /api/v1/messages`、查 `outbound` |
| `mail:read` | 邮箱 / 邮件 / 附件只读 |
| `stats:read` | `/status/summary` 详细版、`/_ops` 只读指标 |
| `account:manage` | 客户端开关、应用专用密码 |

scope 引擎在 Cookie 与 Bearer 两条轨道共用同一套实现，禁止分叉。

---

## 4. 业务 API（`/api/v1`）

### 4.1 端点表

| 组 | 方法 & 路径 | 用途 |
|---|---|---|
| 认证 | `POST /auth/login` · `/auth/refresh` · `/auth/logout` · `GET /me` | 登录与会话 |
| 客户端设置 | `GET/PATCH /me/client-access` · `POST /me/app-passwords` · `DELETE /me/app-passwords/{id}` | 协议开关、应用专用密码 |
| 邮箱 | `GET /mailboxes` · `POST /mailboxes` · `DELETE /mailboxes/{id}` | 文件夹 |
| 邮件（只读） | `GET /messages?folder=&cursor=&limit=&q=` · `GET /messages/{id}` · `GET /messages/{id}/raw` · `GET /messages/{id}/attachments/{aid}` | 列表 / 详情 / 原始报文 / 附件 |
| 邮件（写） | `PATCH /messages/{id}`（已读/标志） · `POST /messages/{id}/move` · `DELETE /messages/{id}` | 与 IMAP STORE 共用 Service |
| 发信 | `POST /messages`（multipart，带附件） · `GET /outbound/{batch_id}` | 落 `outbound_queue` + `queue_blobs`，返回 batch_id |
| 附件 | `POST /uploads`（草稿附件，可直传 OSS） · `DELETE /uploads/{id}` | 发信时引用 |
| 搜索 | `GET /search?q=` · `GET /threads/{id}` | SQLite FTS5，或先 `LIKE` |
| 状态订阅 | `GET /events`（SSE） | 桌面 / Web 的新邮件通知，补 IMAP 无 IDLE 的缺口 |

### 4.2 直接调 API 跑（脚本场景，硬要求）

这层最容易设计坏，五条必须写进契约：

1. **幂等键必填**：`POST /api/v1/messages` 带 `Idempotency-Key: <uuid>`，服务端按 `(sa_id, key)` 去重存 24h。脚本重试 + 网络抖动 = 重复发信，正好对上 Python sidecar「请求已发出、响应丢了」那个坑。
2. **限流按 scope 分档**：`mail:send` 30/min（对齐 `rate_limit_per_minute = 30`）、`mail:read` 300/min、`stats:read` 60/min；响应带 `X-RateLimit-Limit / Remaining / Reset`。
3. **结构化错误**，脚本照 `retryable` 决策，不猜 HTTP 语义：

```json
{
  "error": {
    "code": "RATE_LIMITED",
    "message": "send quota exceeded",
    "retryable": true,
    "retry_after_ms": 1200,
    "trace_id": "01J9..."
  }
}
```

| code | HTTP | retryable |
|---|---|---|
| `UNAUTHENTICATED` / `FORBIDDEN` | 401 / 403 | false |
| `INVALID_MAIL` | 422 | false |
| `IDEMPOTENCY_CONFLICT` | 409 | false |
| `RATE_LIMITED` | 429 | true |
| `SEND_TEMPORARY` | 503 | true |
| `SEND_PERMANENT` | 422 | false |
| `INTERNAL` | 500 | true |

4. **CLI 包装**：`anymail api mail send --to ... --subject ... --attach ...` 内部走 HTTP，cron 不用手写 curl，长期比 curl 好维护。
5. **版本化**：路径带 `/v1`；用 `utoipa` 从 Rust 代码生成 OpenAPI 3.1，先出 yaml 契约再让前端 / 桌面 / 脚本三边对着同一文档开发。

### 4.3 OpenAPI 骨架

```yaml
openapi: 3.1.0
info: { title: AnyMail API, version: 0.1.0 }
servers: [{ url: https://api.xxx.com }]
components:
  securitySchemes:
    bearer: { type: http, scheme: bearer, bearerFormat: JWT }
    cookie: { type: apiKey, in: cookie, name: am_session }
  parameters:
    IdempotencyKey:
      name: Idempotency-Key
      in: header
      required: true
      schema: { type: string, format: uuid }
paths:
  /api/v1/messages:
    post:
      summary: 发信（附件走 multipart 或引用 /uploads）
      parameters: [{ $ref: '#/components/parameters/IdempotencyKey' }]
      responses:
        '202': { description: 已入队, content: { application/json: {
          schema: { type: object, properties: {
            batch_id: { type: string },
            recipients: { type: integer },
            queued_at: { type: string, format: date-time } } } } } }
        '409': { description: 幂等冲突 }
        '429': { description: 限流 }
  /status/summary:
    get: { summary: 匿名健康摘要, responses: { '200': { description: 见 §5 } } }
```

---

## 5. 状态检查端点（重点）

| 端点 | 语义 | 码 | 消费者 |
|---|---|---|---|
| `GET /status/live` | 进程活着 | 200 / 503 | K8s liveness、桌面端启动探活 |
| `GET /status/ready` | 能接流量：DB 通、队列 worker 在跑、发信后端可达 | 200 / 503 | readiness、反代摘流 |
| `GET /status/startup` | 初始化完成：迁移、DKIM 密钥加载、灰名单清理任务 | 200 / 503 | startupProbe |
| `GET /status/summary` | 匿名可读健康摘要 | 200 | 状态条 / 状态页 / UptimeRobot |

### `/status/summary` Schema

```json
{
  "service": "anymail",
  "version": "0.1.0",
  "sha": "9f8e181",
  "uptime_sec": 86400,
  "components": {
    "db":    { "ok": true, "latency_ms": 2 },
    "queue": { "ok": true, "depth": 12, "dead": 3, "oldest_age_sec": 340 },
    "smtp":  { "ok": true, "listening": ["25", "587"],   "sessions": 3 },
    "imap":  { "ok": true, "listening": ["143", "993"],  "sessions": 7 },
    "pop3":  { "ok": true, "listening": ["110", "995"],  "enabled": false, "sessions": 0 },
    "send":  { "ok": true, "backend": "directmail-py", "sidecar_reachable": true,
               "require_tls": true }
  },
  "dns": { "mx": "ok", "spf": "ok", "dkim": "ok", "dmarc": "ok" },
  "tls": { "cert_expiry_days": 42, "mta_sts": false, "dane": false }
}
```

设计约束：

- **`sidecar_reachable` 不能省**：过渡期唯一能告诉你「Rust 活着但发不出信」的探针。将来切回纯 Rust，字段**保留**、值恒为 `true`（进程内调用），前端状态条一行不用改——**为过渡期设计的字段留接口、不留实现**。
- **告警挂 `oldest_age_sec > 300`**，比 PRD 原写的 `depth > 500` 更准；`depth` 只做展示。
- `dns` / `tls` 段**缓存 5 分钟**，别每次探活都查权威 DNS，否则状态页一刷就是一梭子查询。
- 匿名可读但**限流 10 req/min/IP** + 反代缓存，避免变成指纹收集器；摘要里禁止出现账号、地址、AK、私钥。
- `pop3.enabled` 反映配置开关（默认关），避免「探针说 ok、用户却连不上」的误导。

---

## 6. `/_ops` 运维端点

| 端点 | 说明 |
|---|---|
| `GET /_ops/metrics` | Prometheus 格式，搬原 `:9100` 内容；label 中**禁止**出现收件人地址 |
| `GET /_ops/config` | 仅回脱敏配置（AK / DKIM 私钥 / 密码一律 `***`） |
| `POST /_ops/queue/retry` · `/_ops/queue/purge` | 管理动作，admin token + 审计日志 |
| `GET /_ops/pprof/*` | 默认关，按需开 |

---

## 7. CORS

严格白名单，禁止 `*`：

```
https://mail.xxx.com
https://desktop.xxx.com
tauri://localhost
http://localhost:5173   （仅开发）
```

携带 Cookie 的端点必须回显具体 origin + `Access-Control-Allow-Credentials: true`。

---

## 8. 落地顺序

1. **先出 OpenAPI yaml 契约**（`utoipa` 生成），三边并行开发有依据
2. **先上 `/status/live|ready|startup|summary`**：改动最小、收益最快，先把「看不见」解决，反代与告警能立刻接上
3. **再补只读业务 API**：`mailboxes` → `messages` → `search`
4. **最后开 `POST /messages`**：这条链接着队列、blob 去重与发信 sidecar，踩坑概率最大
5. `/_ops` 从 `0.0.0.0:9100` 收口到 `127.0.0.1`，与第 2 步同批做

---

## 9. 关联文档

- 协议兼容层与 Service 抽取 → `AnyMail_协议兼容层与客户端配置.md`
- 迁移阶段、sidecar 契约、生产前置 → `AnyMail_架构演进与生产上线.md`
