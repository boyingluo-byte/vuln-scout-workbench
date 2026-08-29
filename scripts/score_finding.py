#!/usr/bin/env python3
"""对脱敏后的漏洞发现进行轻量化分诊评分。

输入为 JSON 文件，字段取值为 1 到 5：
exploitability, impact, reachability, evidence_quality, fix_urgency
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

FACTORS = (
    "exploitability",
    "impact",
    "reachability",
    "evidence_quality",
    "fix_urgency",
)


def load_finding(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"找不到输入文件: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON 格式错误: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("输入必须是 JSON 对象")
    return data


def score(data: dict) -> tuple[int, str]:
    missing = [name for name in FACTORS if name not in data]
    if missing:
        raise ValueError("缺少评分字段: " + ", ".join(missing))

    values = []
    for name in FACTORS:
        value = data[name]
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 5:
            raise ValueError(f"{name} 必须是 1 到 5 的整数")
        values.append(value)

    total = sum(values)
    if total >= 21:
        level = "优先处理"
    elif total >= 15:
        level = "建议排查"
    else:
        level = "补充证据"
    return total, level


def main() -> int:
    parser = argparse.ArgumentParser(description="为漏洞发现生成轻量化分诊评分")
    parser.add_argument("finding", type=Path, help="脱敏后的 JSON 发现文件")
    args = parser.parse_args()

    try:
        data = load_finding(args.finding)
        total, level = score(data)
    except ValueError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 1

    title = data.get("title", "未命名发现")
    print(f"发现: {title}")
    print(f"总分: {total}/25")
    print(f"分诊: {level}")
    print("说明: 该分数用于安排验证顺序，不替代正式严重程度评级。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
