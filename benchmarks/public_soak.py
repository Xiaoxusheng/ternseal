"""验证已配对的 TernSeal 公网端点。每轮独立重连，报告不记录地址、票号或正文。"""

import argparse
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
import uuid


def require(ok):
    if not ok:
        raise ValueError("invalid measurement")


def rounds(seconds, interval):
    require(type(seconds) is int and 1 <= seconds <= 172800)
    require(type(interval) is int and 1 <= interval <= 3600)
    n = 1 + (seconds + interval - 1) // interval
    require(n <= 10001)
    return n


def endpoint(addr, source, loopback):
    # 只接受明确地址，以便运维人员固定来源、目的地址和入站端口。
    host, _, port = addr.rpartition(":")
    require(port.isdigit() and 1 <= int(port) <= 65535 and "%" not in addr + source)
    dest = ipaddress.ip_address(host[1:-1] if host.startswith("[") and host.endswith("]") else host)
    bind = ipaddress.ip_address(source)
    require(dest.version == bind.version and (dest.version == 6) == host.startswith("["))
    for ip in (dest, bind):
        require(not ip.is_multicast and not getattr(ip, "ipv4_mapped", None))
        require(ip.is_loopback if loopback else ip.is_global)
    require(loopback or dest != bind)
    return ("loopback" if loopback else "public") + str(dest.version)


def run(args, mode, count, report):
    cmd = [args.bin, "-dir", str(args.dir), "-public", "-bind-ip", args.bind_ip, "-addr", args.addr]
    path = "/soak/" + uuid.uuid4().hex
    start = time.monotonic()
    worst = 0
    counts = dict(stored=0, reads=0, checks=0, errors=0)
    previous = None

    def log(status, **fields):
        row = dict(counts, status=status, elapsed_ms=int((time.monotonic() - start) * 1000),
                   utc=datetime.datetime.now(datetime.timezone.utc).isoformat(), **fields)
        print(json.dumps(row, sort_keys=True), file=report, flush=True)
        os.fsync(report.fileno())
        return row

    def call(*op):
        # 每个操作都重开 CLI、连接及所需的客户端日志。超时不自动重发写入。
        p = subprocess.run(cmd + list(op), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=12)
        require(p.returncode == 0)
        value = json.loads(p.stdout)
        require(isinstance(value, dict))
        return value

    log("started", mode=mode, seconds=args.seconds, interval=args.interval, planned=count)
    for i in range(1, count + 1):
        due = start + min((i - 1) * args.interval, args.seconds)
        # 计时器与睡眠精度可能不同，唤醒后用同一个单调时钟再次核对。
        before = time.monotonic()
        while before < due:
            time.sleep(due - before)
            before = time.monotonic()
        if before - due >= args.interval or before - start > args.seconds + 60:
            return log("aborted", reason="missed_interval")
        db = args.dir / "client.db"
        size = db.stat().st_size if db.exists() else 0
        if size >= 128 << 20 or min(shutil.disk_usage(str(d)).free for d in
                                     (args.dir, args.report.parent)) < 256 << 20:
            return log("aborted", reason="disk_limit")

        stage = "put"
        try:
            body = str(i).zfill(1024)
            saved = call("put", path, body)
            require(saved["code"] == "STORED" and re.fullmatch("[0-9a-f]{32}", saved["version"])
                    and re.fullmatch("[0-9a-f]{20}", saved["ticket"]))
            counts["stored"] += 1
            stage = "read"
            current = call("read", path)
            require(current["code"] == "VALUE" and current["text"] == body
                    and current["version"] == saved["version"])
            counts["reads"] += 1
            stage = "check"
            old = previous or saved
            require(not previous or (previous["version"] != saved["version"]
                                     and previous["ticket"] != saved["ticket"]))
            require(call("check", old["ticket"]) == old)
            previous = saved
            counts["checks"] += 1
            stage = "verified"
        except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired):
            counts["errors"] += 1
        duration = int((time.monotonic() - before) * 1000)
        worst = max(worst, duration)
        log(stage if stage == "verified" else "error", cycle=i, stage=stage,
            client_bytes=size, duration_ms=duration, start_ms=int((before - start) * 1000))
        if counts["errors"] >= 5:
            return log("aborted", reason="error_limit")
    return log("failed" if counts["errors"] else "passed", cycles=count, max_cycle_ms=worst)


def verify(path):
    # 只对完整的零错误报告判为通过。中断、跳号和越过采样间隔均不能拼成一次合格长测。
    def check_counts(row, n):
        require(all(type(row[key]) is int and row[key] == n for key in ("stored", "reads", "checks")))
        require(row["errors"] == 0)

    with path.open(encoding="utf8") as report:
        def read():
            line = report.readline(4096)
            require(line.endswith("\n"))
            row = json.loads(line)
            require(isinstance(row, dict) and type(row["elapsed_ms"]) is int)
            return row

        header = read()
        require(header["status"] == "started" and header["mode"] in (
            "public4", "public6", "loopback4", "loopback6"))
        check_counts(header, 0)
        seconds, interval = header["seconds"], header["interval"]
        count = rounds(seconds, interval)
        require(count == header["planned"])
        end, worst = header["elapsed_ms"], 0
        for i in range(1, count + 1):
            row = read()
            require(row["status"] == row["stage"] == "verified" and row["cycle"] == i)
            check_counts(row, i)
            start, duration = row["start_ms"], row["duration_ms"]
            due = 1000 * min((i - 1) * interval, seconds)
            require(type(start) is int and type(duration) is int and duration >= 0)
            require(end <= start and due <= start < due + interval * 1000)
            end = row["elapsed_ms"]
            require(0 <= end - start - duration <= 1000)
            worst = max(worst, duration)
        final = read()
        require(not report.read(1) and final["status"] == "passed" and final["cycles"] == count)
        check_counts(final, count)
        require(final["max_cycle_ms"] == worst and end <= final["elapsed_ms"] <= (seconds + 120) * 1000)
        return dict(final, mode=header["mode"], planned_s=seconds, interval_s=interval)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--verify", type=Path)
    ap.add_argument("--bin")
    ap.add_argument("--dir", type=Path)
    ap.add_argument("--report", type=Path)
    ap.add_argument("--addr")
    ap.add_argument("--bind-ip")
    ap.add_argument("--loopback", action="store_true", help="only use loopback for a local smoke test")
    ap.add_argument("--seconds", type=int, default=86400)
    ap.add_argument("--interval", type=int, default=60)
    args = ap.parse_args()
    if not args.verify:
        if not all((args.bin, args.dir, args.report, args.addr, args.bind_ip)):
            ap.error("specify --bin --dir --report --addr --bind-ip or --verify")
        mode = endpoint(args.addr, args.bind_ip, args.loopback)
        count = rounds(args.seconds, args.interval)
        require((args.dir / "lan-role").read_bytes() == b"client")
        with args.report.open("x", encoding="utf8") as out:
            result = run(args, mode, count, out)
        if result["status"] != "passed":
            print(json.dumps(result))
            return 1
    print(json.dumps(verify(args.verify or args.report), sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, TypeError, KeyError, OSError) as exc:
        print(json.dumps({"status": "invalid", "kind": type(exc).__name__}))
        raise SystemExit(2)
