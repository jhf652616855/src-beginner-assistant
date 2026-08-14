#!/usr/bin/env python3
"""Beginner-friendly setup wizard for asset-monitor."""

import json
from datetime import datetime
from pathlib import Path

from monitor import normalize_domain

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "config.json"


def ask_required(label, example):
    while True:
        value = input(f"{label}（例如：{example}）: ").strip()
        if value:
            return value
        print("这一项不能为空，请重新输入。")


def collect_and_diff(company):
    print()
    print("正在采集资产，可能需要一两分钟，请耐心等待...")
    from monitor import collect, diff

    collect(company, do_brute=False, do_live=True)
    print()
    print("对比结果：")
    diff(company)


def inspect_now(company):
    print()
    answer = input(
        "要对这些域名做一次快速体检吗（只看表面，不攻击）？"
        "输入 y 开始，直接回车跳过: "
    ).strip().lower()
    if answer == "y":
        from monitor import inspect

        inspect(company)


def show_next_steps(first_time=False):
    print()
    print("以后每天想看'今天多了什么新资产'，直接双击桌面上的 Start-Monitor 就行。")
    if first_time:
        print("第一次没有上一次的照片，所以看不到新增对比；明天再跑一次就会有了。")
    print()
    print("看到新增域名后，下一步是打开浏览器访问它，看看是什么系统。")
    print("注意：只测试补天平台上确认过授权范围的目标。")


def setup():
    print("=" * 52)
    print("资产监控工具 - 首次设置")
    print("=" * 52)
    print()
    print("这个工具每天帮你拍一张目标公司的'资产照片'，")
    print("如果出现了新域名，它会告诉你。")
    print()
    print("开始前请完成以下确认：")
    print("1. 目标公司在补天等 SRC 平台的授权范围内；")
    print("2. 你已阅读并同意平台的白帽子行为规范；")
    print("3. 你只做侦察和观察，不利用漏洞、不爆破、不批量下载数据。")
    print()
    confirm = input("以上都确认后，输入 y 继续，输入其他内容退出: ").strip().lower()
    if confirm != "y":
        print("已取消。请先确认授权范围并阅读平台规则后再运行。")
        return
    print()

    name = ask_required("1. 公司名称", "某银行")
    root_raw = ask_required("2. 主域名（不要带 https://）", "example.com")
    root = normalize_domain(root_raw)
    typed = input(f"请再次输入主域名 {root} 以确认授权范围: ").strip().lower()
    if normalize_domain(typed) != root:
        print("确认失败，已退出。请确认目标在授权范围内后再运行。")
        return
    extra_raw = input("3. 其他域名，用逗号分隔（没有就直接回车）: ").strip()
    extra = [
        normalize_domain(d)
        for d in extra_raw.replace("，", ",").split(",")
        if d.strip()
    ]

    company = {
        "name": name,
        "roots": [root],
        "authorized": True,
        "authorized_at": datetime.now().isoformat(timespec="seconds"),
        "notes": "已在向导中确认目标处于授权范围",
        "safe_mode": True,
        "allow_dns_brute": False,
        "extra_domains": extra,
        "extra_ips": [],
        "apps": [],
        "mini_programs": [],
    }
    CONFIG_PATH.write_text(
        json.dumps({"companies": [company]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print()
    print(f"配置已保存。目标：{name}（{root}）")
    answer = input("现在开始第一次采集吗？输入 y 开始，直接回车跳过: ").strip().lower()
    if answer == "y":
        from monitor import list_snapshots

        had_previous = bool(list_snapshots(company))
        collect_and_diff(company)
        inspect_now(company)
        show_next_steps(first_time=not had_previous)
    else:
        print()
        print("下次直接双击桌面上的 Start-Monitor 就会自动采集并对比。")


def main():
    if CONFIG_PATH.exists():
        print("检测到你已经配置过目标。")
        answer = input("输入 y 重新设置目标，直接回车开始采集: ").strip().lower()
        if answer != "y":
            from monitor import load_config

            companies = load_config().get("companies", [])
            if not companies:
                print("配置里没有公司，重新设置吧。")
                setup()
                return
            if not companies[0].get("authorized"):
                print("配置中没有授权确认记录，请重新设置目标并完成确认。")
                setup()
                return
            roots = companies[0].get("roots") or [""]
            root = normalize_domain(roots[0]) if roots else ""
            typed = input(f"本次运行只测试授权范围 {root}。输入该主域名确认后开始: ").strip().lower()
            if normalize_domain(typed) != root:
                print("确认失败，已退出。")
                return
            collect_and_diff(companies[0])
            inspect_now(companies[0])
            show_next_steps()
            return
    setup()


if __name__ == "__main__":
    main()
