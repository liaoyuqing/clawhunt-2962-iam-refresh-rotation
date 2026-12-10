"""校验交付正文里的代码块是不是仓库文件的连续行原文。

用法（仓库根目录）：python scripts/check_body_snippets.py <正文.md> [仓库根目录]
正文里每块写成 ```python 相对路径:起-止，块内必须是该文件该区间的逐字节原文
（不重排、不折行、不改引号、不删注释）。全部相等 EXIT 0；每块还会落盘编译，
类体/函数体片段自动包一层 def 后再编译，编译失败同样 EXIT 非 0。
"""
from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

FENCE = re.compile(r"^`{3}python\s+(\S+?):(\d+)-(\d+)\s*$")
ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|(.*)\|\s*$")


def inventory_paths(body: str) -> tuple[set[str], set[str]]:
    """读清单表：返回（标「是」的路径集合，标「否」的路径集合）。"""
    yes: set[str] = set()
    no: set[str] = set()
    for line in body.splitlines():
        match = ROW.match(line.strip())
        if not match:
            continue
        cells = [cell.strip() for cell in match.group(2).split("|") if cell.strip()]
        if not cells:
            continue
        decision = cells[-1]
        if decision.startswith("是"):
            yes.add(match.group(1))
        elif decision.startswith("否"):
            no.add(match.group(1))
    return yes, no


def parse_blocks(body: str) -> list[tuple[str, int, int, list[str]]]:
    lines = body.splitlines()
    blocks: list[tuple[str, int, int, list[str]]] = []
    index = 0
    while index < len(lines):
        match = FENCE.match(lines[index])
        if not match:
            index += 1
            continue
        path, start, end = match.group(1), int(match.group(2)), int(match.group(3))
        index += 1
        content: list[str] = []
        while index < len(lines) and lines[index].strip() != "```":
            content.append(lines[index])
            index += 1
        index += 1
        blocks.append((path, start, end, content))
    return blocks


def compile_snippet(source: str, name: str) -> str:
    """先按原文编译；缩进的类体/函数体片段退化为包一层 def 再编译。"""
    try:
        compile(source, name, "exec")
        return "COMPILE_OK"
    except (IndentationError, SyntaxError) as first:
        if not isinstance(first, IndentationError):
            return f"COMPILE_FAIL {first.msg}"
        try:
            compile("def _snippet():\n" + source, name, "exec")
            return "COMPILE_OK(wrapped)"
        except SyntaxError as second:
            try:
                compile("class _Snippet:\n" + source, name, "exec")
                return "COMPILE_OK(wrapped-class)"
            except SyntaxError:
                return f"COMPILE_FAIL {second.msg}"


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: python scripts/check_body_snippets.py <body.md> [repo_root]")
        return 2
    body_path = Path(sys.argv[1]).resolve()
    repo = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else Path(__file__).resolve().parents[1]
    body = body_path.read_text(encoding="utf-8")
    blocks = parse_blocks(body)
    print(f"CHECK body={body_path} repo={repo} blocks={len(blocks)}")

    mismatches: list[str] = []
    compile_fails: list[str] = []
    compiled = 0
    temp_dir = Path(tempfile.mkdtemp(prefix="iam2962_snippets_"))
    for number, (rel, start, end, content) in enumerate(blocks, start=1):
        target = repo / rel
        if not target.is_file():
            print(f"[{number}] {rel}:{start}-{end} MISSING_FILE")
            mismatches.append(rel)
            continue
        repo_lines = target.read_text(encoding="utf-8").splitlines()
        expected = repo_lines[start - 1:end]
        if len(expected) != end - start + 1:
            print(f"[{number}] {rel}:{start}-{end} OUT_OF_RANGE total_lines={len(repo_lines)}")
            mismatches.append(rel)
            continue
        if content == expected:
            exact = "EXACT"
        else:
            exact = "MISMATCH"
            mismatches.append(rel)
            first = next(
                (i for i, (got, want) in enumerate(zip(content, expected)) if got != want),
                min(len(content), len(expected)),
            )
            got = content[first] if first < len(content) else "<missing>"
            want = expected[first] if first < len(expected) else "<missing>"
            print(f"[{number}] {rel}:{start}-{end} {exact} at block line {first + 1}")
            print(f"    body: {got!r}")
            print(f"    repo: {want!r}")
        snippet = temp_dir / f"snippet_{number}.py"
        snippet.write_text("\n".join(content) + "\n", encoding="utf-8")
        compile_ok = compile_snippet(snippet.read_text(encoding="utf-8"), str(snippet))
        if compile_ok.startswith("COMPILE_OK"):
            compiled += 1
        else:
            compile_fails.append(rel)
        print(f"[{number}] {rel}:{start}-{end} lines={len(content)} {exact} {compile_ok}")

    total = len(blocks)
    print(f"EXACT={total - len(mismatches)}/{total} MISMATCH={'none' if not mismatches else ' '.join(mismatches)}")
    print(f"PY_COMPILE={compiled}/{total}")
    cited = {rel for rel, _start, _end, _content in blocks}
    yes, no = inventory_paths(body)
    orphan = sorted(cited - yes)
    contradictory = sorted(cited & no)
    print(
        f"INVENTORY cited={len(cited)} marked_yes={len(yes)} "
        f"orphan={'none' if not orphan else ' '.join(orphan)} "
        f"contradictory={'none' if not contradictory else ' '.join(contradictory)}"
    )
    inventory_ok = not orphan and not contradictory and len(yes) >= len(cited)
    print(f"INVENTORY_OK={1 if inventory_ok else 0}")
    ok = total > 0 and not mismatches and not compile_fails and inventory_ok
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())