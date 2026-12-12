"""生成离线可验的最小包：SHA256SUMS + artifacts/offline-bundle.zip。

包内只有四个条目，解压到一个空目录就能跑，不需要网络、数据库或第三方包：
  verify_offline.py     纯标准库判定器（6 个场景，末行 RESULT: PASS cases=6）
  refresh_rotation.py   纯标准库参考实现（AC1/AC2/AC3/AC4，末行 RESULT: PASS ac=1,2,3,4）
  SHA256SUMS            仓库受控 .py/.md/.ini 的逐文件摘要清单
  OFFLINE-README.txt    包内说明

用法（仓库根目录）：python scripts/offline_bundle.py
"""
from __future__ import annotations

import hashlib
import pathlib
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
ARTIFACT = ROOT / "artifacts" / "offline-bundle.zip"
SUFFIXES = {".py", ".md", ".ini"}
SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", "artifacts"}
FIXED_TIME = (2026, 12, 10, 0, 0, 0)


def _manifest_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file() or path.suffix not in SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(ROOT).parts):
            continue
        files.append(path)
    return files


def canonical(data: bytes, suffix: str) -> bytes:
    """清单按「折行归一成 CRLF」的字节取摘要：与 git 检出成 LF 还是 CRLF 无关。"""
    if suffix in SUFFIXES:
        return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    return data


def build_manifest() -> int:
    """重写 SHA256SUMS：每行 `<sha256>  <相对路径>`，按路径排序，摘要取归一化字节。"""
    lines = []
    for path in _manifest_files():
        rel = path.relative_to(ROOT).as_posix()
        digest = hashlib.sha256(canonical(path.read_bytes(), path.suffix)).hexdigest()
        lines.append(f"{digest}  {rel}")
    with open(ROOT / "SHA256SUMS", "w", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return len(lines)


def _write_entry(archive: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    archive.writestr(info, data)


def build_bundle(count: int) -> pathlib.Path:
    readme = (
        "offline bundle for the refresh-token rotation delivery\n"
        "\n"
        "1) python verify_offline.py      -> RESULT: PASS cases=6\n"
        "2) python refresh_rotation.py    -> RESULT: PASS ac=1,2,3,4\n"
        "\n"
        "Both scripts use only the Python standard library: no network, no database,\n"
        "no third-party packages. SHA256SUMS is the repository manifest verified by\n"
        "scripts/check_sums.py inside the repository.\n"
        f"manifest entries: {count}\n"
    ).encode("utf-8")
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ARTIFACT, "w") as archive:
        _write_entry(archive, "verify_offline.py", (ROOT / "scripts" / "verify_offline.py").read_bytes())
        _write_entry(archive, "refresh_rotation.py", (ROOT / "single_file" / "refresh_rotation.py").read_bytes())
        _write_entry(archive, "SHA256SUMS", (ROOT / "SHA256SUMS").read_bytes())
        _write_entry(archive, "OFFLINE-README.txt", readme)
    return ARTIFACT


def main() -> int:
    count = build_manifest()
    bundle = build_bundle(count)
    size = bundle.stat().st_size
    digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
    print(f"BUNDLE: path={bundle.relative_to(ROOT).as_posix()} files=4 bytes={size}")
    print(f"BUNDLE SHA256: {digest}")
    print(f"MANIFEST: files={count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
