# IAM 刷新令牌轮换、重放检测与会话表

> 无依赖自包含复现入口：`python single_file/refresh_rotation.py`（纯标准库，单文件、零第三方依赖，覆盖 AC1/AC2/AC3/AC4，末行 `RESULT: PASS ac=1,2,3,4`；AC2 用文件内的内存宽限存储复现，含 8 线程并发用例）。

会员空间平台的身份底座：一次登录对应一条会话（`auth_sessions`），会话下挂一条刷新令牌家族（`refresh_tokens`）。
刷新接口每次把刷新令牌换新（一次性使用）；旧令牌被重放时立刻吊销整个家族与会话，并记审计事件。
10 秒内的并发重复请求（同一个旧令牌、继任令牌尚未被使用）不会误判为重放，而是拿到同一组新令牌。
刷新令牌只走 HttpOnly Cookie，访问令牌只放在响应体里由前端存内存——两者都不跨渠道泄漏。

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
  models.py        auth_sessions / refresh_tokens / auth_events 三张表（列与题面一致）
  token_logic.py   纯逻辑：随机令牌、SHA-256、宽限判定、滑动续期、CookieSpec（只用标准库，零 Web 框架）
  grace_store.py   10 秒宽限缓存：Redis 实现 + 进程内实现（后端选择与启动自检）
  service.py       签发会话、条件更新抢占、轮换、重放吊销、事件落库
  routes.py        /api/iam/auth/* 路由（刷新令牌只读 Cookie，访问令牌只回 body）
alembic/versions/0001_auth_sessions_refresh_tokens.py   建表迁移（两表全列 + 索引与约束）
alembic/versions/0002_refresh_claim_fp.py               历史：加过 claim_fp，0005 已删除
alembic/versions/0003_auth_events_and_client_fp.py      历史：auth_events 建表 + 加过 client_fp，0005 已删除
alembic/versions/0004_session_ip.py                     auth_sessions.ip（题面要求的会话 IP 列）
alembic/versions/0005_align_spec_columns.py             head：删除 claim_fp / client_fp，两表与题面逐列一致
scripts/verify_offline.py   纯标准库判定器（不 import app/，可单独复制运行；6 个场景，末行 RESULT: PASS cases=6）
scripts/verify_app_contract.py  导入 app/ 真模块的契约自检（50 项，仍不连库/网络）
scripts/check_sums.py       逐行校验 SHA256SUMS（末行 RESULT: PASS files=<n>）
scripts/offline_bundle.py   重建 SHA256SUMS 并打包 artifacts/offline-bundle.zip（解压即跑）
scripts/ac2_offline.py      纯标准库离线复现 AC2：8 线程 × 8 个不同 UA 只得到一组结果
scripts/demo_flow.py        端到端演示（无环境变量时自动用临时 SQLite）
scripts/selfcheck.py            一键自检：pytest + 离线自检 + 离线 AC2 + demo + 环境自检
scripts/check_body_snippets.py  校验交付正文代码块是否为仓库连续行原文
tests/                      pytest，按 AC 编号组织
single_file/refresh_rotation.py 无依赖自包含复现（纯标准库，mint/rotate/grace/replay 四段 + 带锁内存宽限存储 + 8 线程并发用例；AC1/AC2/AC3/AC4 一次跑完）
```

## 数据模型

| 表 | 关键列 | 说明 |
| --- | --- | --- |
| `auth_sessions` | `id`(=sid)、`org_id`、`user_id`、`device_label`、`ip`、`user_agent`、`amr`、`created_at`、`last_seen_at`、`expires_at`(=created_at+30d)、`revoked_at`、`revoke_reason`；另有 `site_id`/`created_by`/`updated_at`/`deleted_at` | 一条登录一条会话；`id` 即访问令牌里的 `sid`；`ip`、`user_agent`、`device_label`、`amr` 按题面原样存，不做掩码或摘要；`expires_at` 登录时一次写定，刷新不延长 |
| `refresh_tokens` | `id`、`session_id`、`token_hash`(SHA-256 hex)、`family_id`、`parent_id`、`issued_at`、`expires_at`、`used_at`、`revoked_at`；另有 `org_id`/`rotated_at`/`created_at`/`updated_at` | 只存摘要；继任行用 `parent_id` 指向旧行；`expires_at` 每次轮换取 `min(max(now+14d, 上一枚+1s), session.expires_at)`（正常即 `now+14d`，只在同一刻度内连续轮换时抬 1 秒，硬顶余量不足 1 秒则停在硬顶）；「继任是否已用」运行期按 `parent_id` 派生 |
| `auth_events` | `event_type`、`session_id`、`family_id`、`detail`(JSONB)、`created_at` | 审计流水；`detail` 里只放 id、`token_ref`（`hash8:<摘要前 8 位>`）、`reason`，不落令牌原文 |

题面没有指纹列：早期版本为审计加过 `refresh_tokens.claim_fp` 与 `auth_sessions.client_fp`，
head 迁移 `0005_align_spec_columns` 把它们全部删除，`0002`/`0003` 只是历史链路。
`refresh_tokens.token_hash` 上有唯一索引与 `token_hash ~ '^[0-9a-f]{64}$'` 的 CHECK 约束：任何非 SHA-256 十六进制的值都写不进去。
`parent_id` 是普通自引用外键：抢占语句只改旧行的 `used_at/rotated_at`，继任行随后以 `parent_id=旧行 id` 插入，不需要延迟约束。

## 令牌生命周期

```mermaid
sequenceDiagram
    participant B as 浏览器（访问令牌只在内存）
    participant S as IAM 服务
    B->>S: POST /api/iam/auth/refresh（Cookie: rt=R0）
    S->>S: 原子领取 UPDATE R0 SET used_at=now WHERE used_at IS NULL（0 行即竞争失败）
    S-->>B: 200 body{access_token,token_type,expires_in} + Set-Cookie: rt=R1（只此一条）
    Note over S: 10 秒内且 R1 未用：重试返回同一组令牌（不重复签发）
    B->>S: 重放 R0（>10 秒，或 R1 已被使用）
    S-->>B: 401 refresh_reuse_detected，family 全吊销 + 会话吊销 + auth_events 一条
    Note over B,S: 刷新令牌 14 天滑动，会话 30 天硬顶（T0+30d 起必须重新登录）
```

### Cookie 属性

| 名称 | Path | HttpOnly | Secure | SameSite | 有效期 |
| --- | --- | --- | --- | --- | --- |
| `rt`（刷新令牌） | `/api/iam/auth` | 是 | 是 | `Strict` | 14 天滑动，每次轮换换新 |
| 访问令牌 | 不写 Cookie，只在响应体 `access_token` | — | — | — | 15 分钟（前端内存） |
| 登出清除 | `/api/iam/auth` | 是 | 是 | `Strict` | `Max-Age=0` |

生命周期参数（都可环境变量覆盖）：访问令牌 15 分钟、刷新令牌 14 天滑动、会话绝对上限 30 天、并发宽限 10 秒。
`auth_sessions.expires_at` 在登录时一次写定 = `created_at + 30d`，刷新只改 `last_seen_at`，不延长硬顶。
每次成功轮换都令新刷新令牌 `expires_at = min(max(now + 14d, 上一枚 + 1s), session.expires_at)`。
正常情况下它就是 `now + 14d`；只有在同一时钟刻度内连续轮换、`min(now + 14d, 硬顶)` 的结果不大于上一枚时，
才抬到「上一枚 + 1 秒」——Windows 的时钟刻度是 15.625ms，登录与紧随其后的轮换常常落在同一刻度，
不抬就会逐微秒原地不动。抬升最多 1 秒且绝不越过 30 天硬顶：硬顶余量不足 1 秒时停在硬顶，
此时允许新令牌的 `expires_at` 不严格晚于上一枚（宁可边界保守，也不越过硬顶）。刷新令牌自身过期
（14 天未续）返回 401 `TOKEN_EXPIRED` 并只吊销该令牌，会话到达 30 天硬顶返回 401 `SESSION_EXPIRED`。

## 刷新接口行为矩阵（三态）

| 输入状态 | 响应 | 副作用 |
| --- | --- | --- |
| 请求体出现令牌字段 | 400 `TOKEN_IN_BODY_REJECTED` | 不读 body，不改库 |
| 没带 Cookie | 401 `refresh_token_missing` | 无 |
| 认不出的令牌 | 401 `refresh_token_unknown` | `auth_events.refresh_unknown_token` |
| 未用过、未过期 | 200 body 只有 `access_token/token_type/expires_in`；新刷新令牌只经 Set-Cookie | 旧行 `used_at`/`rotated_at`、新行入库、`refresh_rotated`、宽限缓存 10 秒 |
| 已用过；继任未用、≤10 秒；缓存命中 | 200 与第一次**完全相同**的访问令牌与刷新 Cookie | `refresh_grace_replay` |
| 已用过；继任未用、≤10 秒；缓存未就绪 | 阻塞等待首结果，上限 `GRACE_WAIT_SECONDS=10.0`（与窗口同宽）；仍无结果按重放处理（fail-closed） | 同上或失败路径 |
| 已用过；**继任已被使用** | 401 `refresh_reuse_detected`（`family_revoked: true`） | 全家 + 会话吊销、`refresh_reuse_detected` |
| 已用过；超过 10 秒 | 401 `refresh_reuse_detected` | 同上 |
| 刷新令牌自身过期（14 天未续） | 401 `TOKEN_EXPIRED` | 只吊销该令牌；`reason=refresh_token_expired` |
| 会话超过 30 天硬顶（created_at+30d） | 401 `SESSION_EXPIRED` | 全家 + 会话吊销；`session_expired` |
| 令牌/会话已被吊销 | 401 `refresh_token_revoked` / `session_revoked` | `refresh_on_revoked_token` |

## 并发宽限：只对「并发未完成」生效

同一枚刷新令牌的两个并发请求会同时看到 `used_at IS NULL`。保护分三层：

1. **Redis 锁**（`SET NX PX 5000`）：降低无谓争抢；
2. **DB 条件更新**（`UPDATE ... WHERE id=:id AND used_at IS NULL AND expires_at>now`）：跨进程的唯一裁判，`RETURNING id` 有返回行的那一个才轮换，同一语句写入 `used_at`、`rotated_at`；
3. **10 秒结果缓存**：赢家把「新访问令牌 + 新刷新令牌」整组写进 Redis，输家在窗口内读到同一组值。

关键约束：**宽限不是幂等**。输家必须再判一次——只有「继任行经 `parent_id` 查出来的
`used_at` 仍为空」「`0 <= now - used_at <= 10s`」同时成立才允许复用缓存；继任令牌一旦被使用，
旧令牌的任何提交都按重放处理。判定只看服务端时间与继任状态，不看来源 UA/IP：
因此同一令牌在 10 秒内来自不同 UA 的重试仍返回同一组令牌（AC2 的直接要求，也避免把合法并发误判成重放）。

### 等待是阻塞通知，不是定间隔轮询

输家不 sleep 轮询：`GraceStore.wait(key, timeout)` 由后端提供阻塞语义——进程内实现每个 key 一个
`threading.Event`（`set()` 唤醒、`wait()` 挂起，超时或过期即从字典摘掉，规模上限是「窗口内结果 + 在等的 key」），
Redis 实现 `LPUSH <key>:ready` + `BLPOP`（超时后再 `get()` 兜底赢家已崩的场景）。`app/service.py` 里没有 `sleep(`；
`tests/test_grace_wait.py` 读源码断言无 `sleep(` 钉住这条，并断言 put 之后 50ms 内返回。

### 继任判定与吊销写在同一个事务

`_successor_used_at(..., lock=True)` 用 `SELECT ... FOR UPDATE` 取继任行的 `used_at` 快照，
随后（需要吊销时）在同一事务里完成 `UPDATE refresh_tokens SET revoked_at` 与 `auth_events` 写入再提交：
PG 下继任行的使用者要等本事务提交才能改动它，判定与写入之间没有可插队的缝隙（`tests/test_successor_lock.py`
用另一个连接持锁 0.4 秒，断言判定线程确实阻塞、最终仍给出 401）。SQLite 方言忽略 `FOR UPDATE`，
但它是单写者模型，写事务天然串行，语义等价。只读的「窗口内并发」分支会在阻塞等待前先结束只读事务，
避免把继任令牌自己的轮换挡在锁外。

### 宽限后端选择（不静默降级）

`IAM_GRACE_BACKEND` 默认 `redis`：缺少 `IAM_REDIS_URL` 或 Redis ping 失败时，应用在启动
lifespan 阶段直接抛 `GraceBackendError`（错误信息点名 `redis` 与修法），不会把问题拖到线上请求，
也不会退化成进程内存而悄悄破坏多实例并发保证。只有显式 `IAM_GRACE_BACKEND=memory` 才启用
进程内实现，并在启动日志打印 `WARNING: in-memory grace backend, single-instance only`。

## 审计事件不落原文

所有 `auth_events.detail` 只允许出现：`token_id` / `new_token_id` / `previous_token_id`、`token_ref`
（`hash8:` + SHA-256 前 8 位）、`family_id`、`reason`。
集中式 helper `token_ref()` 是唯一入口；401 响应体、异常消息、日志里都不含提交的令牌原文。
测试会对整个 schema 的每一行做序列化扫描（PG 用 `to_jsonb`，SQLite 用 `sqlite_master` 遍历），
在「并发宽限 + 重放」都发生之后再扫一遍，断言令牌原文 0 命中。

## 60 秒复现

```bash
git clone https://github.com/liaoyuqing/clawhunt-2962-iam-refresh-rotation
cd clawhunt-2962-iam-refresh-rotation
python single_file/refresh_rotation.py
# RESULT: PASS ac=1,2,3,4（无依赖，先跑这一条；AC2 由文件内的内存宽限存储复现）
pip install -r requirements.txt
python -m pytest -q
# 裸跑：82 passed, 5 skipped（全是 PG 专用），EXIT 0；接 PG16 后 87 passed，再接 Redis 仍 87 passed
python scripts/ac2_offline.py
# RESULT: PASS concurrent=8 distinct_ua=8 distinct_pairs=1 replay_before_use=200 replay_after_use=401
python scripts/verify_offline.py
# RESULT: PASS cases=6（纯标准库，不 import app/）
python scripts/verify_app_contract.py
# RESULT: PASS (50/50 checks)
python scripts/check_sums.py
# RESULT: PASS files=54
python scripts/env_only_check.py
# RESULT: PASS env_only=1 hardcoded=0
python scripts/selfcheck.py
# SELFCHECK PASS 9/9
```

`evidence/` 里留着本次交付的原始输出，可直接翻：`stability.log`（连续 10 次全套 `EXIT=0`，末行 `RESULT: PASS stable=10/10`）、`pytest_sqlite.txt`、`single_file.txt`、`verify_offline.txt`、`ac2_offline.txt`、`offline-bundle.log`（解压 bundle → 两个脚本各自末行 + SHA256SUMS 校验）。本轮返修另加：`pytest_pg16.log`（PG16 全套 87 passed / 0 skipped，5 条 PG-only 用例逐条 PASSED，PG CHECK 约束实跑）、`pytest_redis.log`（真实 Redis 后端全套 87 passed，含 AC2 并发与宽限过期判重放）、`pytest_sqlite_r36.log`（裸跑回归 82 passed / 5 skipped）、`anon-r36.log`（匿名拉取干净树复跑 PG）、`selfcheck_r36.log`、`check_sums.txt`（受控文件摘要清单）。本轮同时把上一版误带的 CRLF 噪音清零：`tests/` 6 个、`scripts/` 4 个及 `docs/ac-boundary.md`、`evidence/stability.log` 全部恢复成基线 `3e00edf` 的原样字节（LF），可用 codeload 拉两个 commit 逐文件比对验证。

### 无外网验收：解压即跑的最小包

`artifacts/offline-bundle.zip`（12.8 KB，仓库内自带）里只有四个条目：`verify_offline.py`、`refresh_rotation.py`、
`SHA256SUMS`、`OFFLINE-README.txt`。解压到空目录后 `python verify_offline.py` 得到 `RESULT: PASS cases=6`，
`python refresh_rotation.py` 得到 `RESULT: PASS ac=1,2,3,4`——不需要 clone、不需要网络、不需要装任何包。
`scripts/offline_bundle.py` 会在打包前重建 `SHA256SUMS`（仓库受控 `.py/.md/.ini` 逐文件 sha256），
`scripts/check_sums.py` 逐行复算，任何文件被改动都会点名 `[FAIL] changed: <path>`。

以上命令互不依赖外部数据库/Redis（测试与 demo 自动使用临时 SQLite 与进程内宽限后端；env_only_check 用空环境断言启动拒绝）。需要连真实 PG16 / Redis 的跑法与实测数字见下一节。
## 运行方法

```bash
# 1) 依赖（共享依赖池；或 pip install -r requirements.txt）
python -m pip install -r requirements.txt

# 2) 配置：只从环境变量读，仓库里没有默认口令
#    IAM_DATABASE_URL / IAM_ACCESS_TOKEN_SECRET 必填，IAM_REDIS_URL 建议填

# 3) 建库迁移（空库一路升到 head：0001 -> 0005_align_spec_columns）
alembic upgrade head

# 4) 起服务（登录端点由登录工单提供，本服务只暴露刷新/登出）
uvicorn app.main:app --port 8000

# 5) 离线判定器（纯标准库、不 import app/、可单独复制出去跑；6 个场景 = 令牌铸造/状态机 9 组合/宽限 vs 重放/滑动与硬顶/HS256/Cookie）
python scripts/verify_offline.py

# 5a) 应用契约自检（导入 app/ 真模块，50 项，仍不连库/网络）+ 摘要清单
python scripts/verify_app_contract.py
python scripts/check_sums.py

# 5b) 离线复现 AC2（纯标准库，8 线程 × 8 个不同 UA；末行 RESULT: PASS concurrent=8 distinct_ua=8 distinct_pairs=1 replay_before_use=200 replay_after_use=401）
python scripts/ac2_offline.py

# 6) 测试：三档跑法（完整矩阵见 docs/ac-environment.md）
#    6a) 裸跑（不给任何环境变量）：自动降级到临时文件 SQLite，PostgreSQL 专有用例自动 skip
python -m pytest -q                    # 实测 82 passed, 5 skipped，EXIT 0
#    6b) 只连 PG16：每个测试进程自建独立 schema，结束后 DROP
IAM_TEST_DATABASE_URL=... python -m pytest -q                      # 实测 87 passed, 0 skipped，EXIT 0
#    6c) 连 PG16 + Redis：宽限后端换成真实 RedisGraceStore
IAM_TEST_DATABASE_URL=... IAM_REDIS_URL=... python -m pytest -q    # 实测 87 passed, 0 skipped，EXIT 0

# 7) 端到端演示（打印完整流程与库内状态，令牌做掩码）
#    不设 IAM_DATABASE_URL 时自动用临时 SQLite 建表，末尾打印 DEMO OK
python scripts/demo_flow.py
```

首次登录请接登录工单：把「校验账号密码/验证码」之后的会话签发调用指向
`app.service.issue_session(...)`，即得到与会话表一致的会话与刷新 Cookie。
本仓库没有任何开发登录端点或开关（有两条用例遍历路由表与 OpenAPI 断言这一点）。

## PG16 与 Redis 实跑（本轮验收）

裸跑只能证明逻辑，证明不了真行锁、真并发、真 CHECK 与真 Redis。本轮把同一套 87 条用例接到 PostgreSQL 16.16（pgvector 0.8.7）与 Redis 7.2.14 上整跑，实测口径如下（连接串只从环境变量注入，日志里已打码）：

| 环境 | 命令 | 实测 |
| --- | --- | --- |
| SQLite 裸跑 | `python -m pytest -q` | 82 passed, 5 skipped, EXIT 0 |
| PG16（宽限后端 = memory） | `IAM_TEST_DATABASE_URL=... python -m pytest -q` | 87 passed, 0 skipped, EXIT 0 |
| PG16 + Redis（默认后端） | `IAM_TEST_DATABASE_URL=... IAM_REDIS_URL=... python -m pytest -q` | 87 passed, 0 skipped, EXIT 0 |

- **迁移**：在独立 schema 里 `alembic upgrade head` 从 `0001` 一路到 `0005_align_spec_columns`，`alembic current` 为 head；`select version()` 自证 `PostgreSQL 16.16 on x86_64-pc-linux-gnu`。
- **5 条 PG-only 用例**（`tests/test_ac2_concurrent.py:21` / `:146` / `:193`、`tests/test_ac3_hash_only.py:17`、`tests/test_successor_lock.py:26`）在 PG 上全部 PASSED；裸跑时正是它们 skip，所以 82 + 5 = 87，两档口径一致。
- **PG 专有 CHECK**：`scripts/pg_check_constraint.py` 自建 schema、跑迁移、读 `pg_constraint` 确认 `ck_refresh_tokens_hash_sha256_hex` 存在，再绕 ORM 直插 6 类非法 `token_hash`（明文/长短不符/大写/非十六进制/空串），全部被拒，合法 64 位小写十六进制可写；`RESULT: PASS cases=11`。
- **Redis 宽限后端**：解析结果 `backend=redis` / `RedisGraceStore` / `ping=True`；`scripts/redis_live.py` 把 `SET NX PX` 取锁、Lua 比较 holder 释放、`SETEX` 暂存一组令牌、`RPUSH`+`BLPOP` 就绪通知逐条跑通（`RESULT: PASS checks=17`，等待方 0.69s 被唤醒、缺 key 1.14s 超时返回），AC2 文件在真实 Redis 上 9 passed，全套 87 passed。
- **环境变量只写名字**：服务用 `IAM_DATABASE_URL` / `IAM_ACCESS_TOKEN_SECRET` / `IAM_REDIS_URL`；测试用 `IAM_TEST_DATABASE_URL`（开启 PG 用例）与 `IAM_REDIS_URL`（默认 Redis 宽限后端），可选 `IAM_GRACE_BACKEND`。夹具自建 schema `iam2962_t_<run>` 与键前缀 `iam2962:t<run>:`，跑完即删。
- **证据与复现**：完整命令、AC 覆盖矩阵、CHECK 与 Redis 原语实测明细见 `docs/ac-environment.md`；原始输出在 `evidence/pytest_pg16.log`、`evidence/pytest_redis.log`、`evidence/pytest_sqlite_r36.log`、`evidence/anon-r36.log`、`evidence/selfcheck_r36.log`；`anon-r36.log` 里写着被 codeload 匿名复跑的那个 commit 的完整 sha。

## 安全要点

- 刷新令牌 32 字节（256 位）`secrets.token_urlsafe`，非 JWT、无自描述信息、无法伪造；
- 库里只有 SHA-256 摘要；CHECK 约束 + 唯一索引把「误存原文」挡在数据库层；
- 刷新令牌只放 HttpOnly/Secure/Strict、Path=/api/iam/auth 的 Cookie；访问令牌只放响应体，前端存内存，不落 Cookie/localStorage；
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
- 裸跑（SQLite）会跳过 5 条依赖 PostgreSQL 的用例：`test_ac2_concurrent.py` 三条跨连接行锁/真并发、`test_ac3_hash_only.py` 的 `detail::text` 转换、`test_successor_lock.py` 的 `SELECT ... FOR UPDATE` 阻塞；PG16 上实测这 5 条全部通过（`evidence/pytest_pg16.log`）；
- 小程序登录、第三方 OAuth、密码重置不在本单范围。
