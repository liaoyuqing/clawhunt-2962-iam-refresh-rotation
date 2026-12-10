"""逐行校验仓库根目录 SHA256SUMS：每行 `<sha256>  <相对路径>`。

纯标准库：只用 hashlib/pathlib/sys，不连网络、不连数据库。
用法（仓库根目录或任意目录）：python check_sums.py
全部对上打印 RESULT: PASS files=<n>（退出码 0）；任何一处不符打印差异并退出码 1。
"""
from __future__ import annotations

import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]  # 仓库根：脚本在 scripts/ 下
MANIFEST = ROOT / "SHA256SUMS"


def main() -> int:
    if not MANIFEST.exists():
        print(f"FAIL: manifest not found: {MANIFEST}")
        return 1
    missing: list[str] = []
    mismatched: list[str] = []
    checked = 0
    for line in MANIFEST.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, rel = line.partition("  ")
        rel = rel.strip()
        if not rel:
            print(f"FAIL: malformed line: {line[:80]}")
            return 1
        path = ROOT / rel
        if not path.is_file():
            missing.append(rel)
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            mismatched.append(rel)
        checked += 1
    for rel in missing:
        print(f"[FAIL] missing: {rel}")
    for rel in mismatched:
        print(f"[FAIL] changed: {rel}")
    ok = not missing and not mismatched
    print(f"RESULT: {'PASS' if ok else 'FAIL'} files={checked}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
