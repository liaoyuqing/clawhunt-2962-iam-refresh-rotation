# AC 的边界：并发宽限（AC2）与重放（AC1）不是一条线，而是两层

## 判定只看服务端状态

一次刷新请求到达时，服务端手里只有四样东西，全部来自自己的存储或自己的时钟：

| 输入 | 来源 | 说明 |
| --- | --- | --- |
| `used_at` | refresh_tokens 行 | 这枚令牌是否已被用掉、何时用掉 |
| `successor_used_at` | 经 `parent_id` 找到继任行后取它的 `used_at` | 不是表里的列，实时派生 |
| `now` | 服务端时钟 | 与 `used_at` 同一时钟源 |
| `grace_seconds` | 配置，默认 10 | 窗口宽度 |

客户端指纹（IP、User-Agent）只写进审计，从不参与判定：同一个人换网络、换浏览器
刷新是常态，拿指纹区分"并发"与"重放"只会把合法用户判死。

## 四条分支，顺序不可交换

1. 从未使用 → 正常轮换：条件 UPDATE 抢占（`where used_at is null`），抢占成功者写入
   `used_at`、签发新令牌、把继任行 `parent_id` 指向旧行，并把这一组结果放进宽限存储。
2. 已用过 + 继任**已被使用** → 重放。无论距 `used_at` 多近，一律 401
   `refresh_reuse_detected`、吊销整条 family 与会话、写一条审计事件。
3. 已用过 + 继任未用 + `0 <= now - used_at <= grace_seconds` → 并发宽限：返回赢家
   写下的同一组新令牌，不吊销、不判重放（AC2）。
4. 已用过 + 继任未用 + 超出窗口（或 `used_at` 晚于 `now`）→ 重放（AC1）。

第 2 条必须排在第 3 条之前。顺序一旦反过来，"令牌被窃、合法用户已经刷新过、窃取者
拿着旧令牌马上提交"这种典型重放就会落进 10 秒窗口，被当成并发放过。

## 三层证据

| 层 | 入口 | 覆盖 |
| --- | --- | --- |
| 纯函数 | `app/token_logic.py` 的 `grace_decision` | 9 格矩阵 + 时钟回拨 + 未使用令牌 |
| HTTP + 关系库 | `tests/test_grace_boundary_matrix.py`、`tests/test_ac1_replay.py` | 真实路由、真实 SQL、真实响应 |
| 离线自包含 | `single_file/refresh_rotation.py`、`scripts/ac_invariants.py` | 纯标准库，无框架无外部服务 |

三层共用同一份判定函数，离线脚本打印 `RESULT: PASS`，pytest 打印 `passed`，
两者只要有一处偏离就会同时失败。
