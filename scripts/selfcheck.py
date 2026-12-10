"""一键自检：pytest -> 离线判定器 -> 应用契约 -> 离线 AC2 -> 重建 bundle 与摘要 -> 校验摘要 -> 宽限/重放不变量 -> 环境自检 -> demo。

只用标准库；全部子进程都以仓库根目录为工作目录，不依赖外部数据库/Redis
（测试与 demo 在缺环境变量时自动使用临时 SQLite + 进程内宽限后端）。
任一步骤失败即以非 0 退出；全过末行固定为 SELFCHECK PASS 9/9。
"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = sys.executable

STEPS = [
    ("pytest", [PY, "-m", "pytest", "-q"], "passed"),
    ("verify_offline", [PY, "scripts/verify_offline.py"], "RESULT: PASS"),
    ("verify_contract", [PY, "scripts/verify_app_contract.py"], "RESULT: PASS"),
    ("ac2_offline", [PY, "scripts/ac2_offline.py"], "RESULT: PASS"),
    ("offline_bundle", [PY, "scripts/offline_bundle.py"], "MANIFEST: files="),
    ("check_sums", [PY, "scripts/check_sums.py"], "RESULT: PASS"),
    ("ac_invariants", [PY, "scripts/ac_invariants.py"], "RESULT: PASS"),
    ("demo_flow", [PY, "scripts/demo_flow.py"], "DEMO OK"),
    ("env_only_check", [PY, "scripts/env_only_check.py"], "RESULT: PASS"),
]


def main() -> int:
    passed = 0
    for index, (name, command, marker) in enumerate(STEPS, start=1):
        proc = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        output = (proc.stdout or "") + (proc.stderr or "")
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        tail = next((line for line in reversed(lines) if marker in line), lines[-1] if lines else "")
        ok = proc.returncode == 0 and marker in output
        if ok:
            passed += 1
        state = "PASS" if ok else "FAIL"
        print(f"[{index}/{len(STEPS)}] {name:<14} {state}  exit={proc.returncode}  {tail[:100]}")
        if not ok:
            for line in lines[-12:]:
                print("   | " + line)
    state = "PASS" if passed == len(STEPS) else "FAIL"
    print(f"SELFCHECK {state} {passed}/{len(STEPS)}")
    return 0 if passed == len(STEPS) else 1


if __name__ == "__main__":
    sys.exit(main())
