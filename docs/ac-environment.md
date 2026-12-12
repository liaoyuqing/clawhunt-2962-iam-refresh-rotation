# 运行环境：裸跑 / PostgreSQL 16 / Redis 实跑

同一套 87 条用例分三档环境跑，区别只在环境变量；用例与断言没有按环境分叉的放宽。
裸跑永远可用（无外部依赖），PG16 解锁 5 条依赖真行锁与 PG 语法的用例，Redis 解锁默认宽限后端的真实实现。

## 档位矩阵

| 档位 | 环境变量 | 数据库 | 宽限后端 | 实测（本轮 r36） | 证据 |
| --- | --- | --- | --- | --- | --- |
| 裸跑 | 无 | 临时文件 SQLite（`app/lite.py` 建表，去掉 PG 专有 CHECK） | memory（夹具强制） | 82 passed, 5 skipped, EXIT 0 | `evidence/pytest_sqlite_r36.log` |
| pg-full | `IAM_TEST_DATABASE_URL` | PostgreSQL 16 独立 schema（夹具建/毁） | memory | 87 passed, 0 skipped, EXIT 0 | `evidence/pytest_pg16.log` |
| pg+redis | `IAM_TEST_DATABASE_URL` + `IAM_REDIS_URL` | 同上 | `RedisGraceStore` | 87 passed, 0 skipped, EXIT 0 | `evidence/pytest_redis.log` |
| 匿名副本 | 同上 | 同上 | `RedisGraceStore` | codeload 匿名拉取干净树后复跑 PG 全套：87 passed, 0 skipped, EXIT 0 | `evidence/anon-r36.log`（内含被复跑 commit 的完整 sha） |

裸跑那 5 条 skip 正是 PG-only 用例（见下节），87 - 5 = 82，两档口径对得上，没有别的用例被环境改变。

## 环境变量（只列名字，值一律由部署方注入）

| 变量 | 必填 | 读它的地方 | 作用 |
| --- | --- | --- | --- |
| `IAM_DATABASE_URL` | 服务运行必填 | `app/config.py:63`、`alembic/env.py:22` | 服务与迁移连的库；迁移优先读它 |
| `IAM_TEST_DATABASE_URL` | 跑 PG 用例必填 | `tests/conftest.py:21` | pytest 用的库；设了才会跑那 5 条 PG 用例 |
| `IAM_REDIS_URL` | `IAM_GRACE_BACKEND=redis` 时必填 | `app/config.py:77` | 宽限缓存与轮换锁；缺失即启动失败 |
| `IAM_GRACE_BACKEND` | 否（默认 `redis`） | `app/config.py:57` | `redis` / `memory`；memory 仅限单实例 |
| `IAM_REDIS_KEY_PREFIX` | 否（默认 `iam:`） | `app/config.py:70` | 键前缀；测试夹具固定为 `iam2962:t<run>:` |
| `IAM_ACCESS_TOKEN_SECRET` | 服务运行必填 | `app/config.py:65` | HS256 签名密钥，无默认值 |
| `IAM_ACCESS_TOKEN_TTL_SECONDS` / `IAM_REFRESH_TTL_SECONDS` / `IAM_SESSION_ABSOLUTE_TTL_SECONDS` / `IAM_REFRESH_GRACE_SECONDS` | 否 | `app/config.py:66-69` | 15 分钟 / 14 天 / 30 天 / 10 秒 |

测试不依赖共享库里的既有数据：夹具每次自建 schema `iam2962_t_<run>` 跑完 `DROP CASCADE`，
Redis 键统一挂在 `iam2962:t<run>:` 下并在结束时删干净。同一台测试中间件可以被多人反复使用而不互相污染。

## 复现命令

```bash
python -m pip install -r requirements.txt

# 1) 迁移到一个隔离 schema（schema 名自取，这里用 <schema> 占位）
export IAM_DATABASE_URL='postgresql+psycopg://<user>@<host>:5432/<database>?options=-csearch_path=<schema>'   # 口令走 PGPASSWORD/.pgpass，不写进 URL
python -m alembic upgrade head      # 0001 -> 0005_align_spec_columns
python -m alembic current           # 0005_align_spec_columns (head)

# 2) 全套（PG16；夹具自己建 schema 并升级，不必先手工 upgrade）
export IAM_TEST_DATABASE_URL='postgresql+psycopg://<user>@<host>:5432/<database>'   # 同上，口令由 PGPASSWORD 注入
python -m pytest -q -rs             # 87 passed, 0 skipped

# 3) 加真实 Redis（默认宽限后端）
export IAM_REDIS_URL='<redis-url>'   # 指向 Redis 库 5，口令包含在 URL 内；此处不写示例形态，避免把凭据样式抄进仓库
python -m pytest -q -rs             # 87 passed, 0 skipped

# 4) PG 专有 CHECK 与 Redis 后端原语
python scripts/pg_check_constraint.py   # RESULT: PASS cases=11
python scripts/redis_live.py            # RESULT: PASS checks=17
```

两个 URL 参数的小坑：alembic 走 `alembic.ini` / configparser，`options` 要用明文等号（`?options=-csearch_path=<schema>`）；
psycopg 直连 URI 则要把等号转义成 `%3D`。两条路径都实测过，写法混用会分别报
`Could not parse SQLAlchemy URL` 与 `extra key/value separator "=" in URI query parameter: "options"`。

## AC 覆盖矩阵

| AC | 钉住的断言 | 用例文件（条数） | 裸跑 | PG16 | PG16+Redis |
| --- | --- | --- | --- | --- | --- |
| AC1 | 已用令牌重放 → 401 `refresh_reuse_detected`、整族 + 会话吊销、写一条 `auth_events` | `tests/test_ac1_replay.py` (7)、`tests/test_concurrent_then_successor_used.py` (2) | 通过 | 通过 | 通过 |
| AC2 | 10 秒内同一旧令牌的两个并发请求拿到同一组令牌；超窗口或继任已用则 401 | `tests/test_ac2_concurrent.py` (9)、`tests/test_ac2_grace.py` (8)、`tests/test_grace_wait.py` (4)、`tests/test_grace_boundary_matrix.py` (13) | 通过（`test_ac2_concurrent` 6/9，3 条 PG-only skip） | 全通过（9/9） | 全通过（9/9，RedisGraceStore） |
| AC3 | 库里只有 SHA-256 摘要；整 schema 序列化扫描 0 命中原文 | `tests/test_ac3_hash_only.py` (3) | 通过（2/3，`detail::text` 一条 skip） | 全通过 | 全通过 |
| AC4 | Cookie `HttpOnly` + `Secure` + `SameSite=Strict` + `Path=/api/iam/auth`；body 只回访问令牌 | `tests/test_ac4_cookie.py` (5)、`tests/test_body_tokens.py` (4) | 通过 | 通过 | 通过 |
| 锁语义 | 继任判定与吊销同一事务；`SELECT ... FOR UPDATE` 真阻塞到提交 | `tests/test_successor_lock.py` (2) | 通过（1/2，FOR UPDATE 一条 skip） | 全通过 | 全通过 |
| 安全与回归 | 无开发登录后门、阻塞通知不退化成轮询、UA/IP 入库清洗、生命周期边界、离线可复现 | `tests/test_grace_backend.py` (2)、`test_header_injection.py` (4)、`test_lifecycle.py` (9)、`test_no_dev_login.py` (3)、`test_no_polling.py` (3)、`test_reproducibility.py` (2)、`test_session_ip.py` (7) | 通过 | 通过 | 通过 |

各档总计：裸跑 82 passed + 5 skipped = 87，PG16 与 PG16+Redis 都是 87 passed + 0 skipped。

## 裸跑被 skip 的 5 条（PG 上全部实跑通过）

| 用例 | 位置 | 裸跑 skip 原因 | PG16 实测 |
| --- | --- | --- | --- |
| `test_ac2_two_concurrent_refresh_requests_get_identical_tokens` | `tests/test_ac2_concurrent.py:21` | 需要跨连接行锁 | PASSED |
| `test_ac2_memory_backend_single_instance_returns_identical_tokens` | `tests/test_ac2_concurrent.py:146` | 需要跨连接行锁 | PASSED |
| `test_ac2_memory_store_multi_thread_identical_tokens` | `tests/test_ac2_concurrent.py:193` | 需要跨连接行锁 | PASSED |
| `test_ac3_database_stores_only_token_hash` | `tests/test_ac3_hash_only.py:17` | `detail::text` 是 PG 专有语法 | PASSED |
| `test_successor_for_update_blocks_replay_decision_until_commit` | `tests/test_successor_lock.py:26` | SQLite 忽略 `FOR UPDATE`，测不到真阻塞 | PASSED |

五条单跑：`5 passed in 8.70s`，EXIT 0。断言没有任何按环境的放宽——同样的用例、同样的期望值，只是裸跑时缺能力。

## PG 专有 CHECK 实跑

迁移 `0001_auth_sessions_refresh_tokens.py:57` 与 `app/models.py:127` 都带
`CHECK (token_hash ~ '^[0-9a-f]{64}$')`（约束名 `ck_refresh_tokens_hash_sha256_hex`）；
SQLite 兜底建表（`app/lite.py`）会跳过它，所以这条约束只能在 PG 上验证。

`scripts/pg_check_constraint.py` 自建 schema → `alembic upgrade head` → 读 `pg_constraint` 确认约束存在 →
用 psycopg 直连（绕过 ORM）逐条插入非法值：

| 输入 | 结果 |
| --- | --- |
| 明文 `abc` | 拒绝（CHECK） |
| 62 位十六进制 | 拒绝（CHECK） |
| 66 位十六进制 | 拒绝（`varchar(64)` 列宽先拦下） |
| 大写十六进制 | 拒绝（CHECK） |
| 含非十六进制字符 | 拒绝（CHECK） |
| 空串 | 拒绝（CHECK） |
| 合法 64 位小写十六进制 | 接受（随后回滚清理） |

`RESULT: PASS cases=11`，EXIT 0。CHECK 拒绝时异常里的 `constraint_name` 都是 `ck_refresh_tokens_hash_sha256_hex`。

## Redis 后端实跑

`RedisGraceStore` 的三类原语在真实 Redis 7.2.14 上逐条验证（`scripts/redis_live.py`，17 项全 PASS）：

| 原语 | 实现位置 | 实测 |
| --- | --- | --- |
| 轮换锁 `SET key holder NX PX 5000` | `app/grace_store.py:115-118` | 第一把拿到、第二把拿不到、锁带 PX TTL（`pttl` ≈ 2933ms） |
| 释放锁（Lua 比较 holder 再 `DEL`） | `app/grace_store.py:120-124` | 换 holder 释放是 no-op；本人释放后锁可再取 |
| 暂存一组令牌（`SETEX` + PX） | `app/grace_store.py:90-102` | 读回同组值，`pttl` ≈ 9905ms，过期后读 None |
| 就绪通知（`RPUSH <key>:ready` + `BLPOP`） | `app/grace_store.py:90-113` | 等待方 0.69s 被唤醒；信号键带 TTL 不堆积；缺 key 时 1.14s 超时返回 |

在此基础上，AC2 文件 9 passed（16.56s），全套 87 passed（132.49s），两次都是 EXIT 0。

## 证据索引

| 文件 | 内容 |
| --- | --- |
| `evidence/pytest_pg16.log` | schema 与 alembic 全量输出、`select version()` 自证 PG 16.16、87 passed、5 条 `-v` PASSED、CHECK 脚本结果 |
| `evidence/pytest_redis.log` | 后端解析（`backend=redis` / `RedisGraceStore` / ping True）、17 项原语、AC2 9 passed、全套 87 passed |
| `evidence/pytest_sqlite_r36.log` | 裸跑 82 passed / 5 skipped 与两档口径对照 |
| `evidence/anon-r36.log` | codeload 匿名拉取干净目录后的 PG 复跑（含完整 commit sha） |
| `evidence/check_sums.txt`、`evidence/offline-bundle.log` | 受控文件摘要与离线包（本轮重建） |

所有日志里的连接串都已打码成 `postgresql+psycopg://***@***:5433/***` 与 `redis://***/5`，不含主机、口令与库名。

## 已知限制

- 中间件是共享测试实例：测试只在自己的 schema / 键前缀里活动，但不提供多副本压测；
- Redis 是单节点部署（非 Cluster / Sentinel），跨副本语义由真实 HTTP 并发请求覆盖，未做多进程端到端；
- 并发用例规模是 2 个 HTTP 请求 / 6 线程直调，更大并发下的锁竞争没有基准测试；
- 裸跑仍会 skip 那 5 条（SQLite 没有跨连接行锁、没有 `detail::text`、没有 `FOR UPDATE`），这是环境事实，不是断言放宽；无外部服务的 CI 按该档跑。
