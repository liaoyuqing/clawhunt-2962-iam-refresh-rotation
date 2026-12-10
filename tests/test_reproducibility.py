"""可复现性用例：核心令牌逻辑必须能在没有 Web 框架的进程里导入。"""
from __future__ import annotations

import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_reproducibility_token_logic_imports_no_web_framework():
    """子进程里只 import app.token_logic，sys.modules 中不得出现 fastapi。"""
    code = "import app.token_logic, sys; assert 'fastapi' not in sys.modules"
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr