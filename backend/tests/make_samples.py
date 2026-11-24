"""生成确定性测试样本与期望值（E2E 断言依据）。"""
import gzip
import random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 42
TZ_OFF = 8  # 样本日志使用 +0800 时区


def _clf_time(dt_utc: datetime) -> str:
    local = dt_utc + timedelta(hours=TZ_OFF)
    return local.strftime("%d/%b/%Y:%H:%M:%S") + " +0800"


UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/605.1",
    "python-requests/2.31.0",
    "curl/8.0.1",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/121.0",
]

NORMAL_URLS = ["/index.html", "/about.html", "/api/v1/user?id={n}", "/api/v1/list?page={n}",
               "/static/app.js", "/static/style.css", "/static/logo.png", "/favicon.ico",
               "/products/{n}", "/news/{n}", "/login", "/api/v1/login", "/search?q=keyword{n}",
               "/api/v1/order/{n}", "/download/setup.exe", "/robots.txt"]

ATTACK_URLS = [
    "/api/v1/user?id=1%20OR%201%3D1",
    "/api/v1/user?id=1%20UNION%20SELECT%20password%20FROM%20users",
    "/search?q=%27%20AND%20SLEEP(5)--",
    "/search?q=<script>alert(1)</script>",
    "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
    "/index.php?file=../../etc/passwd",
    "/download?path=/../../../../etc/shadow",
    "/shell.php?cmd=whoami",
    "/admin.php?cmd=cat%20/etc/passwd",
    "/.env",
    "/.git/config",
    "/wp-admin/setup.php",
    "/phpmyadmin/index.php",
    "/backup.zip",
    "/web.zip",
    "/phpinfo.php",
    "/actuator/env",
    "/api/user?token=abcdef123456&uid=7",
    "/api/user?token=zzz999888777&uid=8",
    "/jmx-console/HtmlAdaptor",
    "/solr/admin/cores",
    "/struts2-rest-showcase/",
    "/thinkphp/?s=index/think\\app/invokefunction",
    "/api/v1/upload?url=file:///etc/passwd",
    "/cgi-bin/test.cgi?x=$(id)",
    "/manager/html",
    "/console/login/LoginForm.jsp",
    "/api/v1/user?id=1%20and%20(select%201)=%28select%201%29",
    "/showfile.jsp?path=../../../../conf/tomcat-users.xml",
    "/api/v1/comment?content=<img%20src=x%20onerror=alert(1)>",
]

IP_POOL_MAIN = [f"203.0.{i // 250}.{(i * 7) % 250 + 1}" for i in range(60)]


def _make_clf_writer():
    """返回 (write_line, expected_updater)：统一维护期望统计。"""
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}

    def write(f, ip, method, url, status, nbytes, ref, ua, dt_utc):
        line = (f'{ip} - - [{_clf_time(dt_utc)}] "{method} {url} HTTP/1.1" '
                f'{status} {nbytes} "{ref}" "{ua}"\n')
        f.write(line)
        exp["pv"] += 1
        exp["uv"].add(ip)
        exp["status"][status] += 1
        exp["methods"][method] += 1
        exp["urls"][url] += 1
        exp["uas"][ua] += 1

    return write, exp


def build_samples(out_dir: Path) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    base = datetime(2025, 11, 18, 0, 5, 0, tzinfo=timezone.utc)
    expected = {"files": {}, "pv": 0, "uv": set(), "status": Counter(),
                "methods": Counter(), "url_counts": Counter(), "errors_total": 0}

    def merge(exp):
        expected["pv"] += exp["pv"]
        expected["uv"] |= exp["uv"]
        expected["status"].update(exp["status"])
        expected["methods"].update(exp["methods"])
        expected["url_counts"].update(exp["urls"])

    write, exp = _make_clf_writer()
    # ---------- 1. nginx_combined.log ----------
    p = out_dir / "nginx_combined.log"
    lines_extra = []  # 恶意/异常行穿插
    with p.open("w", encoding="utf-8", newline="\n") as f:
        n = 0
        for i in range(2000):
            ip = IP_POOL_MAIN[i % len(IP_POOL_MAIN)]
            if i % 50 == 0:
                url = ATTACK_URLS[(i // 50) % len(ATTACK_URLS)]
                status = rng.choice([200, 404, 403, 500])
                ua = rng.choice(UAS[2:4])
                method = rng.choice(["GET", "GET", "POST"])
            else:
                url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 99))
                status = rng.choices([200, 301, 404, 500], [80, 8, 9, 3])[0]
                ua = rng.choice(UAS)
                method = rng.choices(["GET", "POST", "HEAD"], [86, 12, 2])[0]
            dt = base + timedelta(minutes=rng.randint(0, 60 * 47), seconds=rng.randint(0, 59))
            ref = "-" if i % 3 == 0 else "https://www.example.com/page" + str(i % 7)
            write(f, ip, method, url, status, rng.randint(200, 30000), ref, ua, dt)
            n += 1
            if i % 400 == 0:
                lines_extra.append("this line is not a log entry at all\n")
        f.writelines(lines_extra)
    expected["files"][p.name] = {"lines": n + len(lines_extra), "parsed": n,
                                 "errors": len(lines_extra)}
    expected["errors_total"] += len(lines_extra)
    merge(exp)

    # ---------- 2. iis_w3c.log ----------
    p = out_dir / "iis_w3c.log"
    exp2 = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
            "urls": Counter(), "uas": Counter()}
    header = ("#Software: Microsoft Internet Information Services 10.0\n"
              "#Version: 1.0\n"
              "#Date: 2025-11-18 00:00:35\n"
              "#Fields: date time s-sitename cs-method cs-uri-stem cs-uri-query "
              "sc-status sc-bytes cs-bytes time-taken c-ip cs(User-Agent) cs(Host)\n")
    body = []
    ips_iis = [f"198.51.{i // 240}.{(i * 11) % 240 + 2}" for i in range(30)]
    with p.open("w", encoding="utf-8", newline="\n") as f:
        f.write(header)
        for i in range(800):
            ip = ips_iis[i % len(ips_iis)]
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 99))
            stem, _, q = url.partition("?")
            status = rng.choices([200, 304, 404], [85, 10, 5])[0]
            method = "GET" if i % 6 else "POST"
            ua = UAS[i % len(UAS)].replace(" ", "+").replace(";", "%3B")
            dt = base + timedelta(minutes=rng.randint(0, 60 * 40))
            d, t = dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S")
            q_part = q.replace(" ", "+") if q else "-"
            body.append(f"{d} {t} W3SVC1 {method} {stem} {q_part} {status} "
                        f"{rng.randint(300, 9000)} {rng.randint(200, 800)} "
                        f"{rng.randint(1, 500)} {ip} {ua} www.example-iis.com\n")
            exp2["pv"] += 1
            exp2["uv"].add(ip)
            exp2["status"][status] += 1
            exp2["methods"][method] += 1
            full = url if q else url
            exp2["urls"][url] += 1
        # 3 条字段数不符的异常行
        for k in range(3):
            body.append(f"2025-11-19 0{k}:12:00 W3SVC1 GET /broken{k}.aspx 200 198.51.0.9\n")
        f.writelines(body)
    expected["files"][p.name] = {"lines": 803, "parsed": 800, "errors": 3}
    expected["errors_total"] += 3
    merge(exp2)

    # ---------- 3. apache_access.log ----------
    p = out_dir / "apache_access.log"
    write, exp = _make_clf_writer()
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(600):
            ip = IP_POOL_MAIN[(i * 3) % len(IP_POOL_MAIN)]
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 99))
            status = rng.choices([200, 404], [92, 8])[0]
            dt = base + timedelta(minutes=rng.randint(0, 60 * 45))
            write(f, ip, "GET", url, status, rng.randint(100, 8000),
                  "-", UAS[i % len(UAS)], dt)
        f.write("malformed apache line without quotes 200 300\n")
        f.write("another broken line\n")
    expected["files"][p.name] = {"lines": 602, "parsed": 600, "errors": 2}
    expected["errors_total"] += 2
    merge(exp)

    # ---------- 4. apache_error.log ----------
    p = out_dir / "apache_error.log"
    n_ok = 0
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(36):
            ip = f"192.0.{i % 250}.77"
            dt = base + timedelta(minutes=i * 3)
            local = dt + timedelta(hours=TZ_OFF)
            ts = "[{} {} {} {} {}]".format(
                local.strftime("%a"), local.strftime("%b"), local.strftime("%d"),
                local.strftime("%H:%M:%S.%f"), local.year)
            f.write(f'{ts} [error] [client {ip}] File does not exist: /var/www/old{i}.html\n')
            expected["uv"].add(ip)
            n_ok += 1
        f.write("completely broken error line\n")
        f.write("[broken format [error] nothing\n")
        f.write("[Sun Nov 09 10:00:00.000000 2025] [crit] no client here\n")  # 合法格式（无 client），计入解析
    expected["files"][p.name] = {"lines": 39, "parsed": n_ok + 1, "errors": 2}
    expected["errors_total"] += 2
    expected["pv"] += n_ok + 1

    # ---------- 5. nginx_error.log ----------
    p = out_dir / "nginx_error.log"
    n_ok = 0
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(36):
            ip = f"192.0.{i % 250}.88"
            dt = base + timedelta(minutes=i * 4)
            local = dt + timedelta(hours=TZ_OFF)
            ts = local.strftime("%Y/%m/%d %H:%M:%S")
            f.write(f'{ts} [error] 1234#0: *{i} access forbidden by rule, client: {ip}, '
                    f'server: example.com, request: "GET /admin{i} HTTP/1.1", '
                    f'host: "example.com"\n')
            expected["uv"].add(ip)
            n_ok += 1
        f.write("2025/11/19 10:00:00 [warn] missing client fields entirely\n")
        f.write("not a nginx error line\n")
    expected["files"][p.name] = {"lines": 38, "parsed": n_ok, "errors": 2}
    expected["errors_total"] += 2
    expected["pv"] += n_ok
    expected["methods"]["GET"] += n_ok
    for i in range(n_ok):
        expected["url_counts"][f"/admin{i}"] += 1

    # ---------- 6. big.gz（GZ 回读测试） ----------
    p = out_dir / "big.gz"
    ips_gz = [f"203.1.{i // 250}.{(i * 5) % 250 + 1}" for i in range(100)]
    gz_urls = Counter()
    gz_status = Counter()
    with gzip.open(p, "wb", compresslevel=6) as f:
        for i in range(20000):
            ip = ips_gz[i % len(ips_gz)]
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 50))
            status = 200 if i % 5 else 404
            dt = base + timedelta(seconds=i)
            line = (f'{ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" {status} '
                    f'1234 "-" "Mozilla/5.0 gz-test"\n')
            f.write(line.encode("utf-8"))
            expected["pv"] += 1
            expected["uv"].add(ip)
            gz_urls[url] += 1
            gz_status[status] += 1
    expected["files"][p.name] = {"lines": 20000, "parsed": 20000, "errors": 0}
    expected["methods"]["GET"] += 20000
    expected["status"].update(gz_status)
    expected["url_counts"].update(gz_urls)

    # ---------- 7. utf16_sample.log ----------
    p = out_dir / "utf16_sample.log"
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}
    with p.open("wb") as f:
        f.write("".join(["\ufeff"]).encode("utf-16-le"))
        for i in range(100):
            ip = f"203.2.0.{i % 200 + 3}"
            dt = base + timedelta(minutes=i)
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 30))
            line = (f'{ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" 200 500 "-" '
                    f'"utf16-agent/{i}"\n')
            f.write(line.encode("utf-16-le"))
            exp["pv"] += 1
            exp["uv"].add(ip)
            exp["status"][200] += 1
            exp["methods"]["GET"] += 1
    expected["files"][p.name] = {"lines": 100, "parsed": 100, "errors": 0}
    merge(exp)

    # ---------- 8. gbk_sample.log ----------
    p = out_dir / "gbk_sample.log"
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}
    with p.open("w", encoding="gbk", newline="\n") as f:
        for i in range(100):
            ip = f"203.3.0.{i % 200 + 3}"
            dt = base + timedelta(minutes=i)
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 30))
            line = (f'{ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" 200 500 '
                    f'"https://www.baidu.com/s?wd=百度搜索{i}" "gbk-agent"\n')
            f.write(line)
            exp["pv"] += 1
            exp["uv"].add(ip)
            exp["status"][200] += 1
            exp["methods"]["GET"] += 1
    expected["files"][p.name] = {"lines": 100, "parsed": 100, "errors": 0}
    merge(exp)

    # ---------- 8b. nginx_xff.log（真实变体：组合格式+XFF 第4引号字段，含 IPv6 客户端） ----------
    p = out_dir / "nginx_xff.log"
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}
    ips_xff = [f"203.5.{i // 200}.{(i * 13) % 200 + 1}" for i in range(40)] + [
        "fc00:6330:1:2a00:0:a2b7:9d82:3d98"]
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(150):
            ip = ips_xff[i % len(ips_xff)]
            dt = base + timedelta(minutes=i)
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 20))
            status = rng.choices([200, 404], [85, 15])[0]
            method = "GET" if i % 8 else "HEAD"
            xff = "-" if i % 3 else f"{ip}, 10.0.0.1"
            f.write(f'{ip} - - [{_clf_time(dt)}] "{method} {url} HTTP/1.1" {status} '
                    f'{rng.randint(100, 4000)} "-" "xff-agent/{i % 4}" "{xff}"\n')
            exp["pv"] += 1
            exp["uv"].add(ip)
            exp["status"][status] += 1
            exp["methods"][method] += 1
            exp["urls"][url] += 1
    expected["files"][p.name] = {"lines": 150, "parsed": 150, "errors": 0}
    merge(exp)

    # ---------- 8c. truncated.log（末行截断且无换行符） ----------
    p = out_dir / "truncated.log"
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(300):
            ip = f"203.6.0.{i % 200 + 3}"
            dt = base + timedelta(minutes=i)
            url = rng.choice(NORMAL_URLS).format(n=rng.randint(1, 30))
            f.write(f'{ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" 200 800 "-" '
                    f'"trunc-agent/{i % 3}"\n')
            exp["pv"] += 1
            exp["uv"].add(ip)
            exp["status"][200] += 1
            exp["methods"]["GET"] += 1
        f.write('112.17.79.226 - - [13/Nov/2026:18:27:16 +0800] "GET /ind')  # 截断行，无换行
    expected["files"][p.name] = {"lines": 301, "parsed": 300, "errors": 1}
    expected["errors_total"] += 1
    merge(exp)

    # ---------- 8d. behavior_scan.log（行为检测：单 IP 集中扫描 120 次/300秒） ----------
    p = out_dir / "behavior_scan.log"
    exp = {"pv": 0, "uv": set(), "status": Counter(), "methods": Counter(),
           "urls": Counter(), "uas": Counter()}
    scan_ip = "203.77.0.66"
    scan_paths = [f"/wp-admin/setup{i}.php" if i % 2 else f"/backup{i}.sql"
                  for i in range(60)]
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(120):
            dt = base + timedelta(seconds=int(i * 2.5))
            url = scan_paths[i % len(scan_paths)]
            status = 404 if i % 6 else 200
            f.write(f'{scan_ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" {status} '
                    f'300 "-" "scan-bot" "-"\n')
            exp["pv"] += 1
            exp["uv"].add(scan_ip)
            exp["status"][status] += 1
            exp["methods"]["GET"] += 1
            exp["urls"][url] += 1
    expected["files"][p.name] = {"lines": 120, "parsed": 120, "errors": 0}
    merge(exp)
    expected["scan_ip"] = scan_ip

    # ---------- 9. big_plain.log（断点续析专用，不计入主任务） ----------
    p = out_dir / "big_plain.log"
    with p.open("w", encoding="utf-8", newline="\n") as f:
        for i in range(60000):
            ip = f"203.4.{i // 1000 % 250}.{(i * 3) % 250 + 1}"
            dt = base + timedelta(seconds=i)
            url = NORMAL_URLS[i % len(NORMAL_URLS)].format(n=i % 99)
            f.write(f'{ip} - - [{_clf_time(dt)}] "GET {url} HTTP/1.1" 200 800 "-" '
                    f'"plain-agent/{i % 5}"\n')
    expected["files"][p.name] = {"lines": 60000, "parsed": 60000, "errors": 0}

    expected["uv_count"] = len(expected["uv"])
    expected["status"] = dict(expected["status"])
    expected["methods"] = dict(expected["methods"])
    expected["url_counts"] = dict(expected["url_counts"])
    expected["attack_search_count"] = 5  # 2+2+1 条记录命中 alert(1) 关键字
    return expected


if __name__ == "__main__":
    import json
    here = Path(__file__).resolve().parent / "samples"
    exp = build_samples(here)
    print(json.dumps({k: v for k, v in exp.items() if k != "uv"}, ensure_ascii=False, indent=2))
    print("uv_count =", exp["uv_count"])
