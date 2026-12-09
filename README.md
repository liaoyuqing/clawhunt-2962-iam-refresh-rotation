# IAM 刷新令牌轮换、重放检测与会话表

会员空间平台的身份底座：一次登录对应一条会话（`auth_sessions`），会话下挂一条刷新令牌家族（`refresh_tokens`）。
刷新接口每次把刷新令牌换新（一次性使用）；旧令牌被重放时立刻吊销整个家族与会话，并记审计事件。
10 秒内的并发重复请求（同一个旧令牌）不会误判为重放，而是拿到同一组新令牌。

## 技术栈

- Python 3.11+ / FastAPI / SQLAlchemy 2.x / Alembic
- PostgreSQL 16（`UUID`、`TIMESTAMPTZ`、`JSONB`、`text[]`，以及 SHA-256 十六进制格式的 CHECK 约束）
- Redis 7（10 秒并发宽限缓存 + 按令牌粒度的轮换锁）；默认 IAM_GRACE_BACKEND=redis，
  连不上时启动即失败，绝不静默降级；显式 IAM_GRACE_BACKEND=memory 才用进程内实现（单实例/演示）
- 无第三方 JWT 库：访问令牌是本仓库内实现的 HS256 紧凑令牌，离线脚本可独立复算

## 目录

```
app/
  config.py        运行时配置（全部来自环境变量，无默认密钥）
  db.py            Engine / Session 工厂（lazy；SQLite 兜底时补 tz 与 WAL）
  lite.py          SQLite 兜底建表（去掉 PG 专有 CHECK，供裸跑测试/演示）
  models.py        auth_sessions / refresh_tokens / auth_events 三张表
  token_logic.py   纯逻辑：令牌生成、SHA-256、重放判定、滑动续期、CookieSpec（只用标准库，零 Web 框架）
  grace.py         10 秒宽限缓存：Redis 实现 + 进程内实现（后端选择与启动自检）
  service.py       签发会话、轮换、重放吊销、事件落库
  routes.py        /api/iam/auth/* 路由
alembic/versions/0001_auth_sessions_refresh_tokens.py   建表迁移（含索引与约束）
scripts/verify_offline.py   纯标准库离线自检（不连库）
scripts/demo_flow.py        端到端演示（无环境变量时自动用临时 SQLite）
scripts/check_body_snippets.py  校验交付正文代码块是否为仓库连续行原文
tests/                      pytest，按 AC 编号组织
```

## 数据模型

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `auth_sessions` | `id`(=sid)、`org_id`、`user_id`、`device_label`、`ip`、`user_agent`、`amr`、`created_at`、`last_seen_at`、`expires_at`、`revoked_at`、`revoke_reason` | 一条登录一条会话；`id` 即访问令牌里的 `sid` |
| `refresh_tokens` | `id`、`session_id`、`token_hash`(SHA-256 hex)、`family_id`、`parent_id`、`issued_at`、`expires_at`、`used_at`、`revoked_at` | 只存摘要，不存原文；`parent_id` 串成家族链 |
| `auth_events` | `event_type`、`session_id`、`family_id`、`detail`(JSONB)、`ip`、`user_agent`、`created_at` | `refresh_reuse_detected`、`refresh_rotated`、`session_expired` 等审计流水 |

三张表都带 `id`(UUID) / `org_id` / `created_at` / `updated_at` / `deleted_at`（`auth_events` 为事件表，按约定保留 `org_id`/`created_at`/`updated_at`）。
`refresh_tokens.token_hash` 上有唯一索引与 `token_hash ~ '^[0-9a-f]{64}$'` 的 CHECK 约束：任何非 SHA-256 十六进制的值都写不进去。

## 令牌生命周期

```
登录 (POST /api/iam/auth/dev/login 为演示桩；生产接登录工单)
  |
  +--> auth_sessions 一行 (id = sid, created_at = T0)
  +--> refresh_tokens 一行 (token_hash = sha256(R0), family_id = F, parent_id = NULL)
  +--> Set-Cookie: iam_refresh=R0 (HttpOnly; Secure; SameSite=Strict; Path=/api/iam/auth)
       body: { access_token(15min, 内存), session_id, refresh_expires_at = now+14d }

POST /api/iam/auth/refresh  (Cookie: iam_refresh=R0)
  |
  +-- R0 未用过 ----> 条件更新 used_at (WHERE used_at IS NULL) 成功
  |                    +--> 新 R1 入库 (parent_id = R0.id, expires_at = min(now+14d, T0+30d))
  |                    +--> 新 access_token / 新 Cookie R1
  |                    +--> Redis 暂存这组结果 10 秒 (key = grace:<sha256(R0)>)
  |
  +-- R0 已用过且 10 秒内且缓存里有结果 ----> 原样返回同一组令牌（不判重放）
  |
  +-- R0 已用过且窗口外 ----> 401 refresh_reuse_detected
                             +--> 该 family 全部 refresh_tokens.revoked_at 置位
                             +--> auth_sessions.revoked_at 置位, revoke_reason = refresh_reuse_detected
                             +--> auth_events 记一条 refresh_reuse_detected

T0 + 30 天 ----> 会话硬顶：任何刷新都 401 session_expired，并吊销会话
```

生命周期参数（都可环境变量覆盖）：访问令牌 15 分钟、刷新令牌 14 天滑动、会话绝对上限 30 天、并发宽限 10 秒。

## 刷新接口行为矩阵

| 输入状态 | 响应 | 副作用 |
| --- | --- | --- |
| 没带 Cookie | 401 `refresh_token_missing` | 无 |
| 认不出的令牌 | 401 `refresh_token_unknown` | `auth_events.refresh_unknown_token` |
| 未用过、未过期 | 200 新 access + 新 refresh | 旧行 `used_at`、新行入库、`refresh_rotated`、宽限缓存 10 秒 |
| 已用过、10 秒内、缓存命中 | 200 与第一次**完全相同**的令牌 | `refresh_grace_replay` |
| 已用过、10 秒外 | 401 `refresh_reuse_detected`（`family_revoked: true`） | 全家 + 会话吊销、`refresh_reuse_detected` |
| 令牌过期（14 天未续） | 401 `refresh_token_expired` | `refresh_token_expired` |
| 会话空闲超 14 天 | 401 `refresh_token_expired` | 同上 |
| 会话超过 30 天硬顶 | 401 `session_expired` | 会话吊销、`session_expired` |
| 令牌/会话已被吊销 | 401 `refresh_token_revoked` / `session_revoked` | `refresh_on_revoked_token` |

## Cookie 属性

```
iam_refresh=<43 字符随机串>; Path=/api/iam/auth; Max-Age=1209600; HttpOnly; Secure; SameSite=Strict
```

- `HttpOnly`：脚本读不到，XSS 拿不走刷新令牌；
- `Secure`：只在 HTTPS 传输（本地 http 调试时浏览器会拒收，这是预期行为）；
- `SameSite=Strict`：跨站请求不携带，CSRF 面收敛到同站；
- `Path=/api/iam/auth`：只有刷新/登出接口会带上它；
- 访问令牌只放在响应 body 里，由前端存内存，不落 Cookie、不落 localStorage。

## 并发宽限（为什么不会把并发误判成重放）

同一枚刷新令牌的两个并发请求会同时看到 `used_at IS NULL`。三重保护：

1. **Redis 锁**（`SET NX PX 5000`）：只有拿到锁的请求能轮换，另一个请求等缓存；
2. **DB 条件更新**（`UPDATE ... WHERE used_at IS NULL`）：即使锁失效/跨进程，只有一行能更新成功，`rowcount == 0` 的一方去读缓存；
3. **10 秒结果缓存**：先到的请求把「新 access + 新 refresh」整组写进 Redis（`SET PX 10000`），后到的请求原样返回同一组值。

锁只保护「谁先写」，正确性最终由条件更新与缓存内容决定；锁过期（5 秒）也不会导致双发。
宽限窗口本身不是无限幂等：窗口过后旧令牌再出现即按重放处理（见 `test_ac2_grace_window_expiry_turns_duplicate_into_replay`）。

### 宽限后端选择（不静默降级）

`IAM_GRACE_BACKEND` 默认 `redis`：缺少 `IAM_REDIS_URL` 或 Redis ping 失败时，应用在启动
lifespan 阶段直接抛 `GraceBackendError`（错误信息点名 `redis` 与修法），不会把问题拖到线上请求，
也不会退化成进程内存而悄悄破坏多实例并发保证。只有显式 `IAM_GRACE_BACKEND=memory` 才启用
进程内实现，并在启动日志打印 `WARNING: in-memory grace backend, single-instance only`。

## 运行方法

```bash
# 1) 依赖（共享依赖池；或 pip install -r requirements.txt）
python -m pip install -r requirements.txt

# 2) 配置：只从环境变量读，仓库里没有默认口令
#    IAM_DATABASE_URL / IAM_ACCESS_TOKEN_SECRET 必填，IAM_REDIS_URL 建议填

# 3) 建库迁移
alembic upgrade head

# 4) 起服务（本地调试才需要打开演示登录桩）
uvicorn app.main:app --port 8000

# 5) 离线自检（不连库，纯标准库，34 项；含「导入 token_logic 后 sys.modules 无 fastapi」）
python scripts/verify_offline.py

# 6) 测试：两种跑法
#    6a) 裸跑（不给任何环境变量）：自动降级到临时文件 SQLite，PostgreSQL 专有用例自动 skip
python -m pytest -q                    # 期望 16 passed, 3 skipped，EXIT 0
#    6b) 连 PG16 + Redis：每个测试进程自建独立 schema，结束后 DROP
IAM_TEST_DATABASE_URL=... IAM_REDIS_URL=... python -m pytest -q   # 期望 19 passed，EXIT 0

# 7) 端到端演示（打印完整流程与库内状态，令牌做掩码）
#    不设 IAM_DATABASE_URL 时自动用临时 SQLite 建表，末尾打印 DEMO OK
python scripts/demo_flow.py
```

首次登录请接登录工单：把「校验账号密码/验证码」之后的会话签发调用指向
`app.service.issue_session(...)`，即得到与演示桩完全一致的会话与 Cookie；
演示桩路由只在 `IAM_ENABLE_DEV_LOGIN=1` 时注册。

## 安全要点

- 刷新令牌 32 字节（256 位）`secrets.token_urlsafe`，非 JWT、无自描述信息、无法伪造；
- 库里只有 SHA-256 摘要；CHECK 约束 + 唯一索引把「误存原文」挡在数据库层；
- 重放即全家吊销：攻击者拿到旧令牌重放，会同时踢掉合法用户，这是有意的「宁可错杀」；
- 访问令牌带 `sid`、`org_id`、`typ=access`，15 分钟过期，签名密钥只从环境变量读；
- 审计事件只记录摘要前缀与 id，不记录任何令牌原文。

## 已知边界

- 演示登录桩（`/api/iam/auth/dev/login`）不是本单交付范围，生产必须关闭（默认关闭）；
- 默认宽限后端是 Redis：没配 `IAM_REDIS_URL` 又不显式选 `memory` 时应用启动即失败（这是有意的 fail-fast）。显式 memory 只适合单副本演示；多副本必须配 Redis，否则跨副本并发会各轮换一次（条件更新仍保证不双发，但第二个副本会返回 401 而不是同一组令牌）；
- 刷新接口未做 IP/设备风控与速率限制，属于网关层职责；
- 访问令牌校验为无状态签名校验，不查会话吊销表；会话被吊销后访问令牌最多再活 15 分钟，如需即时失效需在网关加 `sid` 黑名单；
- 裸跑（SQLite）会跳过 3 条依赖 PostgreSQL 的用例：两条跨连接行锁并发、`detail::text` 转换；
- 小程序登录、第三方 OAuth、密码重置不在本单范围。