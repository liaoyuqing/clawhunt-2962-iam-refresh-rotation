# IAM 刷新令牌轮换、重放检测与会话表

> 无依赖自包含复现入口：`python single_file/refresh_rotation.py`（纯标准库，AC1/AC3/AC4，末行 `RESULT: PASS ac=1,3,4`；AC2 并发宽限需 Redis，见 `scripts/ac2_offline.py`）。

会员空间平台的身份底座：一次登录对应一条会话（`auth_sessions`），会话下挂一条刷新令牌家族（`refresh_tokens`）。
刷新接口每次把刷新令牌换新（一次性使用）；旧令牌被重放时立刻吊销整个家族与会话，并记审计事件。
10 秒内的并发重复请求（同一个旧令牌、同一客户端指纹、继任令牌尚未被使用）不会误判为重放，而是拿到同一组新令牌。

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
  token_logic.py   纯逻辑：令牌生成、SHA-256、来源指纹、IP 掩码、宽限判定、滑动续期、CookieSpec（只用标准库，零 Web 框架）
  grace_store.py   10 秒宽限缓存：Redis 实现 + 进程内实现（后端选择与启动自检）
  service.py       签发会话、条件更新抢占、轮换、重放吊销、事件落库
  routes.py        /api/iam/auth/* 路由
alembic/versions/0001_auth_sessions_refresh_tokens.py   建表迁移（含索引与约束）
alembic/versions/0002_refresh_claim_fp.py               给 refresh_tokens 加 claim_fp（宽限绑定客户端指纹）
alembic/versions/0003_auth_events_and_client_fp.py      auth_events 建表 + auth_sessions.client_fp（不存 IP 原文）
alembic/versions/0004_session_ip.py                     auth_sessions.ip（只存 /24 或 /48 掩码）
scripts/verify_offline.py   纯标准库离线自检（不连库，47 项）
scripts/ac2_offline.py      纯标准库离线复现 AC2：8 线程同令牌并发只得到一组结果
scripts/demo_flow.py        端到端演示（无环境变量时自动用临时 SQLite）
scripts/selfcheck.py            一键自检：pytest + 离线自检 + 离线 AC2 + demo + 环境自检
scripts/check_body_snippets.py  校验交付正文代码块是否为仓库连续行原文
tests/                      pytest，按 AC 编号组织
single_file/refresh_rotation.py 无依赖自包含复现（纯标准库，mint/rotate/grace/replay 四段；AC1/AC3/AC4，AC2 并发见 ac2_offline.py）
```

## 数据模型

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `auth_sessions` | `id`(=sid)、`org_id`、`user_id`、`device_label`、`ip`(掩码)、`client_fp`、`user_agent`、`amr`、`created_at`、`last_seen_at`、`expires_at`(=created_at+30d)、`revoked_at`、`revoke_reason` | 一条登录一条会话；`id` 即访问令牌里的 `sid`；`expires_at` 登录时一次写定，刷新不延长；`ip` 只存 `203.0.113.0/24` 或 IPv6 `/48` 前缀，原文不落库 |
| `refresh_tokens` | `id`、`session_id`、`token_hash`(SHA-256 hex)、`family_id`、`parent_id`、`rotated_at`、`claim_fp`、`issued_at`、`expires_at`、`used_at`、`revoked_at` | 只存摘要；继任行用 `parent_id` 指向旧行；`expires_at` 每次轮换取 `min(now+14d, session.expires_at)`；`claim_fp` 是首次轮换时的客户端指纹（服务端由 IP/UA 派生，不存 IP/UA 原文）；「继任是否已用」运行期按 `parent_id` 派生 |
| `auth_events` | `event_type`、`session_id`、`family_id`、`detail`(JSONB)、`created_at` | 审计流水；`detail` 里只放 id、`token_ref`（`hash8:<摘要前 8 位>`）、`reason`，不落 IP/UA 原文 |

三张表都带 `id`(UUID) / `org_id` / `created_at` / `updated_at` / `deleted_at`（`auth_events` 为事件表，按约定保留 `org_id`/`created_at`/`updated_at`）。
`refresh_tokens.token_hash` 上有唯一索引与 `token_hash ~ '^[0-9a-f]{64}$'` 的 CHECK 约束：任何非 SHA-256 十六进制的值都写不进去。
`parent_id` 是普通自引用外键：抢占语句只改旧行的 `used_at/rotated_at/claim_fp`，继任行随后以 `parent_id=旧行 id` 插入，不需要延迟约束。

## 令牌生命周期

```
登录（登录工单校验通过后调用 app.service.issue_session；本仓库不提供登录端点）
  |
  +--> auth_sessions 一行 (id = sid, created_at = T0, expires_at = T0 + 30d)
  +--> refresh_tokens 一行 (token_hash = sha256(R0), family_id = F, parent_id = NULL,
  |                         expires_at = min(now+14d, session.expires_at))
  +--> Set-Cookie: rt=R0 (HttpOnly; Secure; SameSite=Strict; Path=/api/iam/auth)
       body: { rotated, expires_at, session_expires_at, family_id }（不含任何令牌字段）

POST /api/iam/auth/refresh  (Cookie: rt=R0；客户端指纹由服务端从连接 IP 与 UA 派生)
  |
  +-- 先判两类过期：
  |     R0.expires_at <= now        -> 401 TOKEN_EXPIRED，只吊销 R0
  |     now >= session.expires_at   -> 401 SESSION_EXPIRED，吊销会话与整条 family
  |
  +-- R0.used_at IS NULL ----> UPDATE ... SET used_at=now, rotated_at=now, claim_fp=:client_fp
  |                            WHERE id=R0.id AND used_at IS NULL AND expires_at > now
  |                            +--> 新 R1 入库 (parent_id=R0.id,
  |                                 expires_at = min(now+14d, session.expires_at))
  |                            +--> 新 access Cookie + 新 refresh Cookie R1
  |                            +--> body 只回元数据；Redis 暂存令牌组 10 秒
  |
  +-- R0.used_at 非空 ----> 三态判定：
       |   R1 未用过 (parent_id=R0.id -> used_at IS NULL) 且 0 <= now - used_at <= 10s
       |   且 claim_fp == 当前客户端指纹                             -> duplicate
       |        -> 等/读 Redis 里赢家那组结果，原样返回（不判重放）
       |   R1 已被使用 (parent_id 指向的行 used_at 非空)                      -> replay
       |   客户端指纹不同 / now - used_at > 10s                              -> replay
       |
       +--> replay：401 refresh_reuse_detected
            +--> 该 family 全部 refresh_tokens.revoked_at 置位
            +--> auth_sessions.revoked_at 置位, revoke_reason = refresh_reuse_detected
            +--> auth_events 记一条 refresh_reuse_detected（detail 只有 hash8 引用）

T0 + 30 天 ----> 会话硬顶：任何刷新都 401 SESSION_EXPIRED，并吊销会话，要求重新登录
```

生命周期参数（都可环境变量覆盖）：访问令牌 15 分钟、刷新令牌 14 天滑动、会话绝对上限 30 天、并发宽限 10 秒。
`auth_sessions.expires_at` 在登录时一次写定 = `created_at + 30d`，刷新只改 `last_seen_at`，不延长硬顶。
每次成功轮换都令新刷新令牌 `expires_at = min(now + 14d, session.expires_at)`；刷新令牌自身过期
（14 天未续）返回 401 `TOKEN_EXPIRED` 并只吊销该令牌，会话到达 30 天硬顶返回 401 `SESSION_EXPIRED`。

## 刷新接口行为矩阵（三态）

| 输入状态 | 响应 | 副作用 |
| --- | --- | --- |
| 请求体出现令牌字段 | 400 `TOKEN_IN_BODY_REJECTED` | 不读 body，不改库 |
| 没带 Cookie | 401 `refresh_token_missing` | 无 |
| 认不出的令牌 | 401 `refresh_token_unknown` | `auth_events.refresh_unknown_token` |
| 未用过、未过期 | 200 body 只含 `rotated/expires_at/session_expires_at/family_id`；新 access/refresh 只经 Set-Cookie | 旧行 `used_at`/`rotated_at`/`claim_fp`、新行入库、`refresh_rotated`、宽限缓存 10 秒 |
| 已用过；继任未用、≤10 秒、客户端指纹相同；缓存命中 | 200 与第一次**完全相同**的 Cookie 与元数据 body | `refresh_grace_replay` |
| 已用过；继任未用、≤10 秒、客户端指纹相同；缓存未就绪 | 最多等 3 秒；仍无结果按重放处理（fail-closed） | 同上或失败路径 |
| 已用过；客户端指纹与首次轮换不同 | 401 `refresh_reuse_detected` | 全家 + 会话吊销；`reason=client_fingerprint_mismatch` |
| 已用过；**继任已被使用** | 401 `refresh_reuse_detected`（`family_revoked: true`） | 全家 + 会话吊销、`refresh_reuse_detected` |
| 已用过；超过 10 秒 | 401 `refresh_reuse_detected` | 同上 |
| 刷新令牌自身过期（14 天未续） | 401 `TOKEN_EXPIRED` | 只吊销该令牌；`reason=refresh_token_expired` |
| 会话超过 30 天硬顶（created_at+30d） | 401 `SESSION_EXPIRED` | 全家 + 会话吊销；`session_expired` |
| 令牌/会话已被吊销 | 401 `refresh_token_revoked` / `session_revoked` | `refresh_on_revoked_token` |

## Cookie 属性

```
rt=<43 字符随机串>; Path=/api/iam/auth; Max-Age=1209600; HttpOnly; Secure; SameSite=Strict
iam_access=<HS256 紧凑令牌>; Path=/api/iam; Max-Age=900; HttpOnly; Secure; SameSite=Strict
```

- `HttpOnly`：脚本读不到，XSS 拿不走刷新令牌；
- `Secure`：只在 HTTPS 传输（本地 http 调试时浏览器会拒收，这是预期行为）；
- `SameSite=Strict`：跨站请求不携带，CSRF 面收敛到同站；
- `Path=/api/iam/auth`：只有刷新/登出接口会带上它；
- 访问令牌与刷新令牌都只放在 Cookie 里（`iam_access` Path=/api/iam 15 分钟；`rt` Path=/api/iam/auth 14 天），
  响应 body 不返回任何令牌；前端不再需要把令牌写内存或 localStorage。
- 刷新成功响应只含元数据：`{"rotated":true,"expires_at":...,"session_expires_at":...,"family_id":...}`；
  需要访问令牌剩余秒数时读 `X-Access-Token-Expires-In` 响应头。
- Cookie 只是纯数据（`CookieSpec`，由 `app.token_logic` 产生），Header 由路由层 `Response.set_cookie` 写入；
  因此 `import app.token_logic` 不会把 FastAPI 拖进 `sys.modules`（有测试断言）。

## 并发宽限：只对「并发未完成」生效

同一枚刷新令牌的两个并发请求会同时看到 `used_at IS NULL`。保护分三层：

1. **Redis 锁**（`SET NX PX 5000`）：降低无谓争抢；
2. **DB 条件更新**（`UPDATE ... WHERE id=:id AND used_at IS NULL`）：跨进程的唯一裁判，`RETURNING id` 有返回行的那一个才轮换，
   同一语句写入 `used_at`、`rotated_at`、`claim_fp`；
3. **10 秒结果缓存**：赢家把「新 access + 新 refresh」整组写进 Redis，输家在窗口内读到同一组值。

关键约束：**宽限不是幂等**。输家必须再判一次——只有「继任行经 `parent_id` 查出来的
`used_at` 仍为空」「`0 <= now - used_at <= 10s`」「`claim_fp` 与当前客户端指纹相同」同时成立
才允许复用缓存。继任令牌一旦被使用，或客户端指纹不同，旧令牌的任何提交都必须按重放处理。
指纹绑定堵住了「攻击者拿到旧令牌，在 10 秒内从另一来源抢先重放也能复用结果」的绕过路径；
判定不读取任何自定义请求头，四个条件全部由服务端取得。

### 宽限后端选择（不静默降级）

`IAM_GRACE_BACKEND` 默认 `redis`：缺少 `IAM_REDIS_URL` 或 Redis ping 失败时，应用在启动
lifespan 阶段直接抛 `GraceBackendError`（错误信息点名 `redis` 与修法），不会把问题拖到线上请求，
也不会退化成进程内存而悄悄破坏多实例并发保证。只有显式 `IAM_GRACE_BACKEND=memory` 才启用
进程内实现，并在启动日志打印 `WARNING: in-memory grace backend, single-instance only`。

## 审计事件不落原文

所有 `auth_events.detail` 只允许出现：`token_id` / `new_token_id` / `previous_token_id`、`token_ref`
（`hash8:` + SHA-256 前 8 位）、`token_id`、`family_id`、`reason`。
集中式 helper `token_ref()` 是唯一入口；401 响应体、异常消息、日志里都不含提交的令牌原文。
测试会对整个 schema 的每一行做序列化扫描（PG 用 `to_jsonb`，SQLite 用 `sqlite_master` 遍历），
在「并发宽限 + 重放」都发生之后再扫一遍，断言令牌原文 0 命中。

## 60 秒复现

```bash
git clone https://github.com/liaoyuqing/clawhunt-2962-iam-refresh-rotation
cd clawhunt-2962-iam-refresh-rotation
python single_file/refresh_rotation.py
# RESULT: PASS ac=1,3,4（无依赖，先跑这一条；AC2 并发宽限见 scripts/ac2_offline.py）
pip install -r requirements.txt
python -m pytest -q
# 判据是 EXIT 0 与 0 failed（条数随 commit 变化，本正文对应 commit 的实测见下）
python scripts/ac2_offline.py
# RESULT: PASS concurrent=8 distinct_pairs=1 replay_before_use=200 replay_after_use=401
python scripts/verify_offline.py
# RESULT: PASS (47/47 checks)
python scripts/env_only_check.py
# RESULT: PASS env_only=1 hardcoded=0
python scripts/selfcheck.py
# SELFCHECK PASS 5/5
```

以上命令互不依赖外部数据库/Redis（测试与 demo 自动使用临时 SQLite 与进程内宽限后端；env_only_check 用空环境断言启动拒绝）。
## 运行方法

```bash
# 1) 依赖（共享依赖池；或 pip install -r requirements.txt）
python -m pip install -r requirements.txt

# 2) 配置：只从环境变量读，仓库里没有默认口令
#    IAM_DATABASE_URL / IAM_ACCESS_TOKEN_SECRET 必填，IAM_REDIS_URL 建议填

# 3) 建库迁移
alembic upgrade head

# 4) 起服务（登录端点由登录工单提供，本服务只暴露刷新/登出）
uvicorn app.main:app --port 8000

# 5) 离线自检（不连库，纯标准库，47 项；含「导入 token_logic 后 sys.modules 无 fastapi」）
python scripts/verify_offline.py

# 5b) 离线复现 AC2（纯标准库，8 线程；末行 RESULT: PASS concurrent=8 distinct_pairs=1 replay_before_use=200 replay_after_use=401）
python scripts/ac2_offline.py

# 6) 测试：两种跑法
#    6a) 裸跑（不给任何环境变量）：自动降级到临时文件 SQLite，PostgreSQL 专有用例自动 skip
python -m pytest -q                    # 期望 42 passed, 3 skipped，EXIT 0
#    6b) 连 PG16 + Redis：每个测试进程自建独立 schema，结束后 DROP
IAM_TEST_DATABASE_URL=... IAM_REDIS_URL=... python -m pytest -q   # 期望 45 passed，EXIT 0

# 7) 端到端演示（打印完整流程与库内状态，令牌做掩码）
#    不设 IAM_DATABASE_URL 时自动用临时 SQLite 建表，末尾打印 DEMO OK
python scripts/demo_flow.py
```

首次登录请接登录工单：把「校验账号密码/验证码」之后的会话签发调用指向
`app.service.issue_session(...)`，即得到与会话表一致的会话与 Cookie。
本仓库没有任何开发登录端点或开关（有两条用例遍历路由表与 OpenAPI 断言这一点）。

## 安全要点

- 刷新令牌 32 字节（256 位）`secrets.token_urlsafe`，非 JWT、无自描述信息、无法伪造；
- 库里只有 SHA-256 摘要；CHECK 约束 + 唯一索引把「误存原文」挡在数据库层；
- 重放即全家吊销：攻击者拿到旧令牌重放，会同时踢掉合法用户，这是有意的「宁可错杀」；
- 访问令牌带 `sid`、`org_id`、`typ=access`，15 分钟过期，签名密钥只从环境变量读；
- 审计事件只记录 id 与摘要前 8 位，不记录任何令牌原文；
- 条件更新 + 三态判定：并发重复不会误杀，继任已用后的回放也绝不会被宽限放过。

## 已知边界

- 不提供任何开发登录后门：仓库里没有 `/dev/login` 路由，也没有 `IAM_ENABLE_DEV_LOGIN` 开关；测试与 demo 都直接用正服务端的 `issue_session()` 建会话；
- 默认宽限后端是 Redis：没配 `IAM_REDIS_URL` 又不显式选 `memory` 时应用启动即失败（这是有意的 fail-fast）。显式 memory 只适合单副本演示；多副本必须配 Redis，否则跨副本并发会各轮换一次（条件更新仍保证不双发，但第二个副本会在等不到缓存后返回 401 而不是同一组令牌）；
- 条件更新依赖数据库行锁：SQLite 下同一进程的并发由 `BEGIN IMMEDIATE`/busy timeout 串行化，语义与 PG 行锁一致，但跨连接行锁用例只在 PG 上跑（裸跑时 skip）；离线脚本 `scripts/ac2_offline.py` 用纯标准库复现同一语义；
- 刷新接口未做 IP/设备风控与速率限制，属于网关层职责；
- 访问令牌校验为无状态签名校验，不查会话吊销表；会话被吊销后访问令牌最多再活 15 分钟，如需即时失效需在网关加 `sid` 黑名单；
- 裸跑（SQLite）会跳过 3 条依赖 PostgreSQL 的用例：两条跨连接行锁并发、`detail::text` 转换；
- 小程序登录、第三方 OAuth、密码重置不在本单范围。
