#!/usr/bin/env python3
"""安全自检：仓库内不得出现凭据字面量；缺环境变量时进程必须拒绝启动。

两件事都只用标准库：
1) 扫全仓（tests/ 的假值除外）找带口令的 redis/postgres URL 与 password= 形式；
2) 用空环境跑 get_settings()，断言非 0 退出且错误信息点名缺失变量。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "evidence", "htmlcov"}
SKIP_DIR_NAMES = {"tests"}  # 测试里的假凭据不算仓库默认值

CREDENTIAL_PATTERNS = [
    ("redis-url-with-password", re.compile("redis://" + r":[^@\s\"']+@")),
    ("postgres-url-with-password", re.compile(r"postgres(?:ql)?(?:\+\w+)?://" + r"[^:/@\s\"']+:[^@\s\"']+@")),
    ("hardcoded-password", re.compile(r"password\s*[:=]\s*[\"']([^\"'\s]{3,})[\"']", re.I)),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("aws-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("api-secret", re.compile(r"sk-[A-Za-z0-9]{20,}")),
]


def iter_files() -> list[Path]:
    out: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        parts = set(path.relative_to(ROOT).parts)
        if parts & SKIP_DIRS or parts & SKIP_DIR_NAMES:
            continue
        if path.stat().st_size > 512 * 1024:
            continue
        out.append(path)
    return sorted(out)


def scan() -> list[str]:
    hits: list[str] = []
    files = iter_files()
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for name, pattern in CREDENTIAL_PATTERNS:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                hits.append(f"{path.relative_to(ROOT)}:{line}: {name}")
    print(f"ENV_ONLY files={len(files)} hits={len(hits)}")
    for hit in hits:
        print("  " + hit)
    return hits


def clean_env_startup() -> tuple[bool, str]:
    """空环境（只保留 Windows 必需的 SYSTEMROOT/PATH）下导入并读取配置，必须失败。"""
    env = {
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
        "PATH": os.environ.get("PATH", ""),
        "PYTHONIOENCODING": "utf-8",
    }
    proc = subprocess.run(
        [sys.executable, "-c", "from app.config import get_settings; get_settings()"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    missing = re.search(r"missing required env: (\w+)", output)
    ok = proc.returncode != 0 and missing is not None
    detail = f"exit={proc.returncode} missing={missing.group(1) if missing else 'unknown'}"
    print(f"CLEAN_ENV {detail}")
    if not ok:
        print("  unexpected output: " + output.strip().splitlines()[-1] if output.strip() else "  no output")
    return ok, detail


def main() -> int:
    hits = scan()
    env_ok, _ = clean_env_startup()
    hardcoded = 0 if not hits else len(hits)
    ok = env_ok and hardcoded == 0
    print(f"RESULT: {'PASS' if ok else 'FAIL'} env_only={1 if env_ok else 0} hardcoded={hardcoded}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())