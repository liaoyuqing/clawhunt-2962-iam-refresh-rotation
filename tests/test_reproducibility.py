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

def test_manifest_is_line_ending_agnostic():
    """SHA256SUMS 在 LF 检出下同样成立：整棵树改成 LF，校验结论不变。"""
    code = (
        "import pathlib, subprocess, sys, tempfile, shutil\n"
        "src = pathlib.Path('.').resolve()\n"
        "tmp = pathlib.Path(tempfile.mkdtemp())\n"
        "dst = tmp / 'repo'\n"
        "shutil.copytree(src, dst, ignore=shutil.ignore_patterns('.git', '__pycache__', '.pytest_cache'))\n"
        "for p in dst.rglob('*'):\n"
        "    if p.is_file() and p.suffix in {'.py', '.md', '.ini'}:\n"
        "        p.write_bytes(p.read_bytes().replace(b'\\r\\n', b'\\n'))\n"
        "r = subprocess.run([sys.executable, 'scripts/check_sums.py'], cwd=dst, capture_output=True, text=True)\n"
        "shutil.rmtree(tmp, ignore_errors=True)\n"
        "print(r.stdout.strip().splitlines()[-1])\n"
        "sys.exit(r.returncode)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=180
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "RESULT: PASS" in proc.stdout
