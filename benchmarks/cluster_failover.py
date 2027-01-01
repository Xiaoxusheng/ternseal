"""在专用回环集群内验证三个独立 CLI 进程的自动接管。需要 Python 3.11+。"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import time


class TrialError(Exception):
    """仅携带本工具定义的固定错误码。"""


def require(value, reason):
    if not value:
        raise TrialError(reason)


def elapsed(start):
    return round((time.monotonic() - start) * 1000)


def report(stage, **counts):
    print(json.dumps({"stage": stage, **counts}), flush=True)


def endpoints():
    # 初始化前同时预订所有端口。仅使用 IPv4 回环，部分系统只配置了 127.0.0.1。
    addresses = []
    with contextlib.ExitStack() as stack:
        for _ in range(3):
            ip = f"127.0.0.{secrets.randbelow(253) + 2}"
            for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                sock = stack.enter_context(socket.socket(socket.AF_INET, kind))
                try:
                    sock.bind((ip, 0))
                except OSError:
                    ip = "127.0.0.1"
                    sock.bind((ip, 0))
                host, port = sock.getsockname()
                addresses.append(f"{host}:{port}")
    return addresses


class Trial:
    def __init__(self, binary, root):
        self.binary = binary
        self.root = root
        self.state = root / "cluster"
        self.options = dict(cwd=root, stdin=subprocess.DEVNULL,
                            env=dict(os.environ, TMPDIR=str(root), TMP=str(root), TEMP=str(root)))
        self.nodes = {}
        self.receipts = []
        self.checks = 0
        self.reads = 0

    def command(self, role, *args):
        return [self.binary, "-dir", self.state / role, *args]

    def start(self, node):
        require(node not in self.nodes, "duplicate_start")
        with (self.root / (node + ".out")).open("wb") as out:
            self.nodes[node] = subprocess.Popen(
                self.command(node, "cluster-serve"), stdout=out,
                stderr=subprocess.DEVNULL, **self.options)

    def kill(self, node):
        p = self.nodes[node]
        require(p.poll() is None, "node_exited")
        p.kill()
        p.wait(timeout=10)
        del self.nodes[node]

    def close(self):
        for p in self.nodes.values():
            if p.poll() is None:
                p.kill()
        for p in self.nodes.values():
            p.wait(timeout=10)
        self.nodes.clear()

    def leader(self):
        # 日志只用于选择强退对象。发起恢复请求无需等候主节点日志或指定目标。
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            ready, leaders = 0, []
            for node, p in self.nodes.items():
                require(p.poll() is None, "node_exited")
                events = (self.root / (node + ".out")).read_bytes().splitlines()
                if f"STARTED {node}".encode() in events:
                    ready += 1
                if events and events[-1] == f"LEADER {node}".encode():
                    leaders.append(node)
            if ready == len(self.nodes) and len(leaders) == 1:
                return leaders[0]
            time.sleep(0.05)
        raise TrialError("election_timeout")

    def client(self, *args, reject=False):
        result = subprocess.run(self.command("client", *args), timeout=65,
                                capture_output=True, **self.options)
        if reject:
            # 不能把参数错误、磁盘故障、进程崩溃或测试超时算作拒绝请求。
            require(result.returncode == 1 and not result.stdout
                    and b"no available cluster leader" in result.stderr, "no_majority_not_confirmed")
            return None
        require(result.returncode == 0, args[0] + "_failed")
        reply = json.loads(result.stdout)
        require(isinstance(reply, dict), "invalid_reply")
        return reply

    def invoke(self, job):
        reply = self.client("invoke", f"step-{job}", "/jobs", json.dumps({"trial": job}))
        require(reply.get("code") == "RESULT" and reply.get("json") == {"job": job}
                and isinstance(reply.get("ticket"), str)
                and re.fullmatch("[0-9a-f]{20}", reply["ticket"]), "unexpected_job")
        if job == len(self.receipts) + 1:
            self.receipts.append(reply)
        else:
            require(reply == self.receipts[job - 1], "replay_changed")

    def check(self, job):
        original = self.receipts[job - 1]
        require(self.client("check", original["ticket"]) == original, "receipt_changed")
        self.checks += 1

    def read(self, job):
        reply = self.client("read", f"/jobs/{job}")
        if job <= len(self.receipts):
            require(reply.get("code") == "VALUE" and reply.get("json") == {"trial": job}, "wrong_task")
        else:
            require(reply.get("code") == "MISSING", "extra_task")
        self.reads += 1

    def run(self):
        start = time.monotonic()
        init = subprocess.run(self.command("", "cluster-init", *endpoints()), timeout=30,
                              capture_output=True, **self.options)
        require(init.returncode == 0, "init_failed")
        nodes = ("n1", "n2", "n3")
        for node in nodes:
            self.start(node)
        self.leader()
        self.invoke(1)
        report("initialized", elapsed_ms=elapsed(start))
        for job in (1, 2):
            old = self.leader()
            before = time.monotonic()
            self.kill(old)
            self.check(job)
            ms = elapsed(before)
            self.invoke(job)
            self.read(job)
            self.read(job + 1)
            self.invoke(job + 1)
            report("failover", sequence=job, kill_to_check_ms=ms, jobs=job + 1)
            self.start(old)

        leader = self.leader()
        for node in nodes:
            if node != leader:
                self.kill(node)
        before = time.monotonic()
        self.client("invoke", "isolated", "/jobs", "{}", reject=True)
        require(self.nodes[leader].poll() is None, "survivor_exited")
        events = (self.root / (leader + ".out")).read_bytes().splitlines()
        require(events and events[-1] == f"FOLLOWER {leader}".encode(), "leader_did_not_step_down")
        report("no_majority", rejected=1, stepped_down=True, elapsed_ms=elapsed(before))
        for node in nodes:
            if node != leader:
                self.start(node)
        self.check(3)
        self.read(4)
        self.invoke(4)

        # 强退整个集群。只保留原节点各自的磁盘状态和客户端日志，禁止重新初始化。
        self.leader()
        for node in nodes:
            self.kill(node)
        before = time.monotonic()
        for node in nodes:
            self.start(node)
        self.check(1)
        report("restart", restart_to_check_ms=elapsed(before))
        self.leader()
        for job in range(1, 5):
            if job != 1:
                self.check(job)
            self.read(job)
        self.read(5)
        self.leader()
        return dict(failovers=2, jobs=len(self.receipts), checks=self.checks,
                    reads=self.reads, duplicates=0, elapsed_ms=elapsed(start))


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", required=True, type=Path)
    args = parser.parse_args()
    signal.signal(signal.SIGTERM, interrupt)
    try:
        binary = args.bin.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="tern-failover-") as path:
            with contextlib.closing(Trial(binary, Path(path).resolve())) as trial:
                counts = trial.run()
        report("passed", **counts)
        return 0
    except (KeyboardInterrupt, OSError, subprocess.TimeoutExpired, ValueError, TrialError) as exc:
        # 子进程输出、错误对象和命令行可能含状态目录或票号，均不写入公开报告。
        report("failed", reason=str(exc) if isinstance(exc, TrialError) else type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
