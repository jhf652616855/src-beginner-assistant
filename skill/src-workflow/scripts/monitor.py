#!/usr/bin/env python3
"""Passive asset monitor for authorized bug bounty targets.

Collects subdomains from certificate transparency logs, keeps dated
snapshots per company, and reports what changed between runs.
Only targets listed in config.json should be tested.
"""

import argparse
import concurrent.futures
import json
import random
import re
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
CONFIG_PATH = BASE_DIR / "config.json"
DEFAULT_CONFIG = BASE_DIR / "config.example.json"
WORDLIST_PATH = BASE_DIR / "subs.txt"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

INSPECT_PATHS = [
    "/robots.txt", "/swagger-ui.html", "/v2/api-docs", "/api-docs",
    "/admin", "/administrator", "/login", "/manager", "/.git/HEAD",
    "/.env", "/wp-login.php", "/actuator/health", "/phpmyadmin",
]

FRAMEWORK_MARKERS = [
    ("ThinkPHP", "thinkphp"), ("WordPress", "wordpress"), ("Laravel", "laravel"),
    ("Django", "django"), ("Spring", "spring"), ("Shiro", "shiro"),
    ("WebLogic", "weblogic"), ("JBoss", "jboss"), ("Tomcat", "tomcat"),
    ("nginx", "nginx"), ("IIS", "iis"), ("Apache", "apache"),
    ("Vue", "vue"), ("React", "react"), ("uni-app", "uniapp"), ("Nacos", "nacos"),
]

REQUEST_DELAY = 0.25
PROBE_WORKERS = 4
INSPECT_WORKERS = 2


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def normalize_domain(value):
    """Turn user input like https://www.example.com/path into example.com."""
    value = value.strip().lower()
    value = re.sub(r"^https?://", "", value)
    value = value.split("/")[0]
    value = value.split(":")[0]
    return value


def in_scope(host, roots):
    """Only allow hosts that belong to one of the configured root domains."""
    host = host.strip().lower()
    return any(host == root or host.endswith("." + root) for root in roots)


def audit(company, action, detail):
    """Write one immutable audit line per run for traceability."""
    folder = DATA_DIR / safe_name(company.get("name", "company"), company.get("roots"))
    audit_dir = folder / "audit"
    audit_dir.mkdir(parents=True, exist_ok=True)
    line = f"[{datetime.now().isoformat(timespec='seconds')}] {action} | {detail}"
    with open(audit_dir / "audit.log", "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def safe_name(name, roots=None):
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("_")
    if not safe:
        for root in roots or []:
            safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", root).strip("_")
            if safe:
                break
    return safe or "company"


def load_config():
    path = CONFIG_PATH if CONFIG_PATH.exists() else DEFAULT_CONFIG
    if not path.exists():
        log(f"缺少配置文件: {DEFAULT_CONFIG}")
        sys.exit(1)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def fetch_crt(root):
    """Return hostnames seen in crt.sh certificates for root."""
    hosts = set()
    url = f"https://crt.sh/?q=%25.{root}&output=json"
    data = []
    ok = False
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8", "ignore")
            data = json.loads(raw)
            ok = True
            break
        except Exception as exc:
            log(f"crt.sh 请求失败 ({attempt + 1}/5) {root}: {exc}")
            time.sleep(2 * (attempt + 1))
    if not isinstance(data, list):
        return hosts, ok
    for row in data:
        for key in ("name_value", "common_name"):
            for name in str(row.get(key, "")).split("\n"):
                name = name.strip().lower()
                if name.startswith("*."):
                    name = name[2:]
                if (
                    name
                    and name != root
                    and name.endswith("." + root)
                    and re.fullmatch(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", name)
                ):
                    hosts.add(name)
    return hosts, ok


def fetch_certspotter(root):
    """Fallback certificate transparency source."""
    hosts = set()
    url = (
        "https://api.certspotter.com/v1/issuances"
        f"?domain={root}&include_subdomains=true&expand=dns_names"
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8", "ignore"))
        for row in data if isinstance(data, list) else []:
            for name in row.get("dns_names", []):
                name = name.strip().lower()
                if name.startswith("*."):
                    name = name[2:]
                if (
                    name
                    and name != root
                    and name.endswith("." + root)
                    and re.fullmatch(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", name)
                ):
                    hosts.add(name)
        return hosts, True
    except Exception as exc:
        log(f"备用证书源请求失败 {root}: {exc}")
        return hosts, False


def load_words():
    words = []
    if WORDLIST_PATH.exists():
        words = [
            line.strip().lower()
            for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
    return words or [
        "www", "mail", "smtp", "pop", "imap", "vpn", "oa", "erp", "crm",
        "hr", "ehr", "portal", "sso", "login", "cas", "uat", "test", "dev",
        "staging", "pre", "beta", "api", "api2", "open", "openapi", "gateway",
        "m", "wap", "h5", "app", "mini", "mp", "wechat", "wx", "pay", "order",
        "shop", "mall", "store", "member", "user", "account", "admin",
        "manage", "manager", "console", "dashboard", "monitor", "grafana",
        "jenkins", "git", "gitlab", "svn", "code", "docs", "wiki", "blog",
        "news", "static", "cdn", "img", "image", "video", "download", "file",
        "files", "upload", "backup", "db", "mysql", "redis", "mongo", "es",
        "kafka", "log", "logs", "trace", "report", "stat", "data", "bigdata",
    ]


def brute_force(root):
    """Optional DNS wordlist check. Noisy, only run inside scope."""
    found = set()
    words = load_words()

    def resolve(word):
        host = f"{word}.{root}"
        try:
            socket.setdefaulttimeout(3)
            socket.gethostbyname(host)
            return host
        except OSError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=24) as pool:
        for host in pool.map(resolve, words):
            if host:
                found.add(host)
    return found


def probe(host):
    """Return (host, scheme, status, title)."""
    time.sleep(REQUEST_DELAY)
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=8) as resp:
                chunk = resp.read(65536)
                title = ""
                match = re.search(rb"<title[^>]*>(.*?)</title>", chunk, re.I | re.S)
                if match:
                    title = match.group(1).decode("utf-8", "ignore").strip()[:80]
                return host, scheme, resp.status, title
        except urllib.error.HTTPError as exc:
            return host, scheme, exc.code, None
        except Exception:
            continue
    return host, None, None, None


def check_live(hosts, max_workers=PROBE_WORKERS, allowed=None):
    targets = sorted(hosts)
    if allowed:
        targets = [h for h in targets if in_scope(h, allowed)]
    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for host, scheme, status, title in pool.map(probe, targets):
            results[host] = {"scheme": scheme, "status": status, "title": title}
    silent = [h for h, info in results.items() if not info.get("status")]
    if silent:
        log(f"对 {len(silent)} 个无响应域名进行第二次探测...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            for host, scheme, status, title in pool.map(probe, silent):
                if status:
                    results[host] = {"scheme": scheme, "status": status, "title": title}
    return results


def inspect_host(host):
    """Collect surface-level info about one host without exploiting anything."""
    info = {
        "host": host,
        "scheme": None,
        "status": None,
        "title": None,
        "server": None,
        "powered_by": None,
        "cookies": [],
        "frameworks": [],
    }
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(
                f"{scheme}://{host}/", headers={"User-Agent": UA}
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                info["scheme"] = scheme
                info["status"] = resp.status
                info["server"] = resp.headers.get("Server")
                info["powered_by"] = resp.headers.get("X-Powered-By")
                info["cookies"] = [
                    c.split("=")[0]
                    for c in resp.headers.get_all("Set-Cookie") or []
                ]
                chunk = resp.read(131072)
                match = re.search(rb"<title[^>]*>(.*?)</title>", chunk, re.I | re.S)
                if match:
                    info["title"] = match.group(1).decode("utf-8", "ignore").strip()[:100]
                body = chunk.lower()
                headers_text = " ".join(
                    [info["server"] or "", info["powered_by"] or ""]
                ).lower()
                found = set()
                for label, marker in FRAMEWORK_MARKERS:
                    if marker in body or marker in headers_text:
                        found.add(label)
                generator = re.search(
                    rb'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
                    chunk,
                    re.I,
                )
                if generator:
                    found.add(
                        generator.group(1).decode("utf-8", "ignore").strip()[:60]
                    )
                info["frameworks"] = sorted(found)
                break
        except urllib.error.HTTPError as exc:
            info["scheme"] = scheme
            info["status"] = exc.code
            info["server"] = exc.headers.get("Server") if exc.headers else None
            break
        except Exception:
            continue
    return info


def inspect_paths(host, scheme, paths=None, max_workers=INSPECT_WORKERS):
    """GET-only checks for common exposed pages.

    Returns (results, probe). A random probe path is included so
    catch-all servers (200 for everything) can be detected instead of
    being reported as real findings.
    """
    results = {}
    paths = list(paths or INSPECT_PATHS)
    probe = (
        "/"
        + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=10))
        + ".txt"
    )
    paths.append(probe)

    def check(path):
        time.sleep(REQUEST_DELAY)
        url = f"{scheme}://{host}{path}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=8) as resp:
                return path, resp.status, resp.read(4096)
        except urllib.error.HTTPError as exc:
            return path, exc.code, b""
        except Exception:
            return path, None, b""

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        for path, status, body in pool.map(check, paths):
            results[path] = {"status": status, "body": body}
    return results, probe


def inspect(company):
    """Run a quick surface check on all hosts in the latest snapshot."""
    if not company.get("authorized"):
        print(f"{company.get('name', '?')}: 未确认授权，已停止体检。请先用向导确认授权范围。")
        audit(company, "BLOCK", "inspect without authorization")
        return
    snaps = list_snapshots(company)
    if not snaps:
        print(f"{company['name']}: 还没有快照，请先运行 collect。")
        return
    last = json.loads(snaps[-1].read_text(encoding="utf-8"))
    hosts = last.get("hosts", [])
    roots = [
        normalize_domain(r)
        for r in company.get("roots", []) + company.get("extra_domains", [])
        if normalize_domain(r)
    ]
    blocked = [h for h in hosts if not in_scope(h, roots)]
    hosts = [h for h in hosts if in_scope(h, roots)]
    if blocked:
        audit(company, "BLOCK", f"out-of-scope hosts skipped: {len(blocked)}")
    print(f"体检 {company['name']} 的 {len(hosts)} 个域名（只做表面检查，不攻击）...")
    report_lines = [
        f"# {company['name']} 域名体检报告",
        "",
        f"- 快照时间: {last.get('collected_at')}",
        "",
    ]
    for host in sorted(hosts):
        info = inspect_host(host)
        interesting = {}
        catch_all = False
        if info["scheme"]:
            path_data, probe = inspect_paths(host, info["scheme"])
            probe_info = path_data.get(probe)
            if probe_info and probe_info["status"] not in (404, None):
                catch_all = True
            for path, data in path_data.items():
                if path == probe or path == "/":
                    continue
                status = data["status"]
                if status in (404, None):
                    continue
                if (
                    catch_all
                    and data["body"]
                    and data["body"] == probe_info["body"]
                ):
                    continue
                interesting[path] = status
        status_txt = str(info["status"]) if info["status"] else "无响应"
        tech = "/".join(info["frameworks"]) if info["frameworks"] else "未知"
        print(f"  {host}: {info['scheme'] or '-'} {status_txt} {info['title'] or ''} [{tech}]")
        if catch_all:
            print("      注意：该服务器对任意路径都返回 200，下面列出的入口需人工确认")
        for path, status in sorted(interesting.items()):
            print(f"      {path} -> {status}")
        report_lines.append(f"## {host}")
        report_lines.append("")
        report_lines.append(f"- 状态: {status_txt}")
        report_lines.append(f"- 标题: {info['title'] or '-'}")
        report_lines.append(f"- 技术栈: {tech}")
        if info["server"]:
            report_lines.append(f"- Server: {info['server']}")
        if info["cookies"]:
            report_lines.append(f"- Cookie: {', '.join(info['cookies'])}")
        if catch_all:
            report_lines.append("")
            report_lines.append("- 注意：服务器对任意路径都返回 200，以下入口需人工确认")
        if interesting:
            report_lines.append("")
            report_lines.append("### 发现的入口/暴露路径")
            for path, status in sorted(interesting.items()):
                report_lines.append(f"- {path} -> {status}")
        report_lines.append("")
    report_dir = DATA_DIR / safe_name(company["name"], company.get("roots")) / "reports"
    report_dir.mkdir(parents=True, exist_ok=True)
    report = report_dir / (datetime.now().strftime("%Y%m%d_%H%M%S") + ".md")
    report.write_text("\n".join(report_lines), encoding="utf-8")
    print(f"体检报告: {report}")
    audit(company, "INSPECT", f"{len(hosts)} hosts inspected")


def snapshot_dir(company):
    return DATA_DIR / safe_name(company["name"], company.get("roots")) / "snapshots"


def save_snapshot(company, hosts, live=None, warnings=None):
    folder = DATA_DIR / safe_name(company["name"], company.get("roots"))
    folder.mkdir(parents=True, exist_ok=True)
    snap_dir = folder / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now()
    filename = now.strftime("%Y%m%d_%H%M%S") + ".json"
    payload = {
        "company": company["name"],
        "collected_at": now.isoformat(timespec="seconds"),
        "roots": company.get("roots", []),
        "extra_domains": company.get("extra_domains", []),
        "extra_ips": company.get("extra_ips", []),
        "hosts": sorted(hosts),
        "live": live or {},
        "warnings": warnings or [],
        "count": len(hosts),
    }
    (snap_dir / filename).write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (folder / "latest.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return payload, snap_dir / filename


def list_snapshots(company):
    folder = snapshot_dir(company)
    if not folder.exists():
        return []
    return sorted(folder.glob("*.json"))


def collect(company, do_brute=False, do_live=False):
    if not company.get("authorized"):
        print(f"{company.get('name', '?')}: 未确认授权，已停止采集。请先用向导确认授权范围。")
        audit(company, "BLOCK", "collect without authorization")
        return None
    name = company["name"]
    roots = [
        normalize_domain(r)
        for r in company.get("roots", [])
        if normalize_domain(r)
    ]
    extra = [
        normalize_domain(r)
        for r in company.get("extra_domains", [])
        if normalize_domain(r)
    ]
    hosts = set(extra)
    allowed = roots + extra
    folder = DATA_DIR / safe_name(name, company.get("roots"))
    latest_file = folder / "latest.json"
    previous_hosts = set()
    if latest_file.exists():
        try:
            previous_hosts = set(
                json.loads(latest_file.read_text(encoding="utf-8")).get("hosts", [])
            )
        except Exception:
            pass
    warnings = []
    if do_brute and not company.get("allow_dns_brute"):
        log("字典探测被安全设置禁用（config 中 allow_dns_brute 为 false）")
        do_brute = False
    for root in roots:
        hosts.add(root)
        log(f"拉取 {root} 的证书透明日志...")
        found, ok = fetch_crt(root)
        hosts |= found
        if not ok:
            log(f"{root}: crt.sh 不可用，尝试备用证书源...")
            alt_found, alt_ok = fetch_certspotter(root)
            hosts |= alt_found
            if alt_ok:
                log(f"{root}: 备用证书源返回 {len(alt_found)} 个域名")
                ok = True
        if not ok:
            kept = [h for h in previous_hosts if h == root or h.endswith("." + root)]
            if kept:
                hosts |= set(kept)
                msg = f"{root}: crt.sh 拉取失败，已用上次快照保留 {len(kept)} 个域名"
            else:
                msg = f"{root}: crt.sh 拉取失败，且没有上次快照可保留"
            warnings.append(msg)
            log(msg)
        if do_brute:
            log(f"字典探测 {root} ...")
            hosts |= brute_force(root)
    hosts = sorted(h for h in hosts if in_scope(h, allowed))
    log(f"{name}: 共收集到 {len(hosts)} 个域名资产")
    live = check_live(hosts, allowed=allowed) if do_live else None
    if live:
        alive = [h for h, info in live.items() if info.get("status")]
        log(f"存活探测: {len(alive)}/{len(hosts)} 个有响应")
    payload, snap_path = save_snapshot(company, hosts, live, warnings)
    log(f"快照已保存: {snap_path}")
    audit(company, "COLLECT", f"{len(hosts)} hosts, live={bool(live)}")
    return payload


def diff(company):
    snaps = list_snapshots(company)
    if len(snaps) < 2:
        if len(snaps) == 1:
            print(f"{company['name']}: 目前只有一次快照，下次采集后才有对比。")
        else:
            print(f"{company['name']}: 还没有快照，请先运行 collect。")
        return
    prev = json.loads(snaps[-2].read_text(encoding="utf-8"))
    curr = json.loads(snaps[-1].read_text(encoding="utf-8"))
    old = set(prev.get("hosts", []))
    new = set(curr.get("hosts", []))
    added = sorted(new - old)
    removed = sorted(old - new)
    print(f"\n=== {company['name']} ===")
    print(f"前次: {len(old)} 个资产 ({snaps[-2].stem})")
    print(f"本次: {len(new)} 个资产 ({snaps[-1].stem})")
    print(f"新增: {len(added)}")
    for host in added:
        print(f"  + {host}")
    print(f"消失: {len(removed)}")
    for host in removed:
        print(f"  - {host}")
    warnings = curr.get("warnings") or []
    if warnings:
        print("本次采集警告（数据可能不完整）:")
        for warning in warnings:
            print(f"  ! {warning}")

    report_dir = DATA_DIR / safe_name(company["name"], company.get("roots")) / "diffs"
    report_dir.mkdir(parents=True, exist_ok=True)
    report = report_dir / (snaps[-1].stem + ".md")
    lines = [
        f"# {company['name']} 资产变更 {snaps[-1].stem}",
        "",
        f"- 采集时间: {curr.get('collected_at')}",
        f"- 前次: {len(old)} 个",
        f"- 本次: {len(new)} 个",
        f"- 新增: {len(added)} 个",
        f"- 消失: {len(removed)} 个",
        "",
    ]
    if added:
        lines.append("## 新增资产")
        lines.extend(f"- {host}" for host in added)
        lines.append("")
    if removed:
        lines.append("## 消失资产")
        lines.extend(f"- {host}" for host in removed)
        lines.append("")
    report.write_text("\n".join(lines), encoding="utf-8")
    print(f"变更报告: {report}")


def status(company):
    snaps = list_snapshots(company)
    if not snaps:
        print(f"{company['name']}: 暂无快照，运行 collect 开始采集。")
        return
    last = json.loads(snaps[-1].read_text(encoding="utf-8"))
    print(f"{company['name']}: {len(last.get('hosts', []))} 个资产，"
          f"最近快照 {last.get('collected_at')}，共 {len(snaps)} 次")
    if last.get("live"):
        alive = [h for h, info in last["live"].items() if info.get("status")]
        print(f"最近存活探测: {len(alive)} 个可访问")
    warnings = last.get("warnings") or []
    if warnings:
        print("最近一次采集有警告:")
        for warning in warnings:
            print(f"  ! {warning}")


def main():
    parser = argparse.ArgumentParser(description="授权目标资产监控")
    parser.add_argument("--company", help="只处理指定公司（名称或根域名，可部分匹配）")
    sub = parser.add_subparsers(dest="cmd", required=True)

    collect_p = sub.add_parser("collect", help="采集资产并保存快照")
    collect_p.add_argument("--brute", action="store_true", help="额外做 DNS 字典探测（有噪音）")
    collect_p.add_argument("--live", action="store_true", help="对资产做 HTTP 存活探测")

    sub.add_parser("diff", help="对比最近两次快照")
    sub.add_parser("status", help="查看各公司最近快照概况")
    sub.add_parser("inspect", help="对最近快照里的域名做快速体检")

    args = parser.parse_args()
    config = load_config()
    companies = config.get("companies", [])
    if args.company:
        keyword = args.company.lower()
        companies = [
            c for c in companies
            if keyword in c.get("name", "").lower()
            or any(keyword in r.lower() for r in c.get("roots", []))
        ]
    if not companies:
        print("没有匹配的公司，请检查 config.json。")
        sys.exit(1)

    for company in companies:
        if args.cmd == "collect":
            collect(company, do_brute=args.brute, do_live=args.live)
        elif args.cmd == "diff":
            diff(company)
        elif args.cmd == "status":
            status(company)
        elif args.cmd == "inspect":
            inspect(company)


if __name__ == "__main__":
    main()
