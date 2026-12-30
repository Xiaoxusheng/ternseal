"""隔离的回环 CLI 长测。仅可使用专用目录、专用服务端和新报告文件。"""

import argparse
import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--dir", required=True, type=Path)
    ap.add_argument("--report", required=True, type=Path)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--seconds", type=int, default=90000)
    ap.add_argument("--interval", type=int, default=10)
    args = ap.parse_args()
    if args.seconds < 1 or args.interval < 1 or not 1 <= args.port <= 65535:
        ap.error("invalid duration, interval or port")
    base = [args.bin, "-dir", str(args.dir), "-addr", "127.0.0.1:%d" % args.port]
    service = args.dir / "server.db"
    if not service.is_file():
        ap.error("initialize a dedicated loopback server first")
    path = "/soak/" + uuid.uuid4().hex
    start = time.monotonic()
    counts = dict(cycles=0, errors=0, stored=0, reads=0, checks=0, offline=0)
    first = previous = None
    expiration = "pending" if args.seconds >= 86520 else "not_due"
    worst = 0
    report = args.report.open("x", encoding="utf8")

    def log(status, **extra):
        row = dict(counts, status=status, utc=datetime.datetime.utcnow().isoformat() + "Z",
                   elapsed_s=round(time.monotonic()-start, 3), expiration=expiration,
                   max_cycle_s=round(worst, 3), **extra)
        for name in ("server", "client"):
            db = args.dir / (name + ".db")
            row[name + "_bytes"] = db.stat().st_size if db.exists() else 0
        print(json.dumps(row, sort_keys=True), file=report, flush=True)
        os.fsync(report.fileno())

    def call(*cmd, **kw):
        p = subprocess.run(base + list(cmd), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
        if p.returncode != kw.get("rc", 0):
            raise ValueError("exit %s instead of %s" % (p.returncode, kw.get("rc", 0)))
        return json.loads(p.stdout.decode("utf8"))

    def require(ok, detail):
        if not ok:
            raise ValueError(detail)

    log("started", planned_s=args.seconds, interval_s=args.interval)
    deadline = start + args.seconds
    due = start
    while True:
        before = time.monotonic()
        counts["cycles"] += 1
        n = counts["cycles"]
        if shutil.disk_usage(str(args.dir)).free < 512 * 1024**2:
            log("aborted", reason="low disk space")
            return 2
        try:
            # 每次调用启动新进程和握手，故意重开客户端日志和连接。
            stage = "put"
            body = str(n).zfill(1024)
            saved = call("put", path, body)
            require(saved["code"] == "STORED" and len(saved["version"]) == 32, "invalid receipt")
            counts["stored"] += 1
            if first is None:
                first = (time.monotonic(), saved)
            stage = "read"
            current = call("read", path)
            require(current["code"] == "VALUE" and current["text"] == body and
                    current["version"] == saved["version"], "wrong current value")
            counts["reads"] += 1
            stage = "historical"
            old = previous or saved
            require(previous is None or old["version"] != saved["version"], "version reused")
            require(call("check", old["ticket"]) == old, "wrong historical receipt")
            counts["checks"] += 1
            previous = saved
            if n % 60 == 1:
                stage = "offline"
                require(call("result", first[1]["ticket"]) == first[1], "wrong local result")
                counts["offline"] += 1
            if expiration == "pending" and time.monotonic() - first[0] >= 86460:
                stage = "expiration"
                expired = call("check", first[1]["ticket"], rc=1)
                require(expired["code"] == "EXPIRED", "missing expiration")
                require(call("result", first[1]["ticket"]) == first[1], "lost local receipt")
                expiration = "verified"
                log("retention_verified")
        except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as e:
            counts["errors"] += 1
            log("error", stage=stage, kind=type(e).__name__)
            if counts["errors"] >= 30:
                log("aborted", reason="error budget exhausted")
                return 2
        worst = max(worst, time.monotonic()-before)
        if n == 1 or n % 6 == 0:
            log("running")
        if before >= deadline:
            break
        due = min(deadline, max(due + args.interval, time.monotonic()))
        time.sleep(max(0, due-time.monotonic()))
    ok = (not counts["errors"] and expiration != "pending" and
          counts["stored"] == counts["reads"] == counts["checks"] == counts["cycles"])
    log("passed" if ok else "failed")
    report.close()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
