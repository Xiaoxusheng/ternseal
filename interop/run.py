"""从仓库根目录运行 python -B interop/run.py。仅使用临时文件与本机回环。"""

import argparse
import asyncio
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import closing
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

import aioquic
from aioquic.asyncio import connect, serve

import tern_wire as w
from tern_peer import ServerProtocol, TestStore, configuration

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"


def check(ok, detail):
    if not ok:
        raise AssertionError(detail)


def vectors():
    corpus = json.loads((ROOT / "testdata/tern-vectors.json").read_text("utf-8"))
    check(corpus["spec"] == w.ALPN, "unexpected vector draft")
    cases = corpus["cases"]
    raw = {item["id"]: bytes.fromhex(item["hex"]) for item in cases}
    check(len(raw) == len(cases) and len(raw) >= 32, "missing or duplicate vectors")
    for case in cases:
        key, req = case["id"], case.get("request_id")
        try:
            frame = w.decode(raw[key], response=bool(req))
            check(frame.encode() == raw[key], f"{key}: changed encoding")
            if req:
                w.paired(w.decode(raw[req]), frame)
            if "original_id" in case:
                original = w.decode(raw[case["original_id"]])
                check(original.reference(frame.code) == frame, f"{key}: bad reference")
            result = w.NAMES[frame.code] if case["fin"] else "INCOMPLETE"
        except w.Invalid as exc:
            result = "INVALID_RESPONSE" if req else w.NAMES[exc.code]
        check(result == case["expect"], f"{key}: unexpected {result}")
    print(f"Python vectors PASS ({len(cases)})")
    return w.decode(raw["V03"])


def direction_cases():
    # 当长度也越界时，先检查已知码的方向。未知码仍以长度、结构错误为先。
    for response, code, size, expected in (
        (False, w.MISSING, 0, w.MALFORMED),
        (False, w.STORED, 4097, w.MALFORMED),
        (True, w.READ, 4097, w.MALFORMED),
        (False, 0xFFFF, 4097, w.TOO_LARGE),
        (False, 0xFFFF, 0, w.UNSUPPORTED),
    ):
        raw = w.HEADER.pack(b"TN", 1, response, code, size, 0)
        try:
            w.decode(raw, response=response)
        except w.Invalid as exc:
            check(exc.code == expected, f"wrong header error for {code:#x}: {exc}")
        else:
            raise AssertionError("invalid header accepted")
        if not response:
            yield raw, expected


def clock_boundaries(root):
    filename = "boundaries.sqlite3"
    db = TestStore(root, filename=filename)
    call = w.write(w.CALL, b"/jobs", b"{}", fmt=3)
    created = int.from_bytes(call.fields[w.OP][:8], "big")
    deadline = created + 86_400_000

    def expect(req, expected, *samples):
        db.clock = iter(samples).__next__
        reply = w.decode(db.execute(req), response=True)
        check(reply.code == expected, f"clock {samples}: unexpected {w.NAMES[reply.code]}")

    def persisted(floor):
        with closing(sqlite3.connect(root / filename)) as state:
            check(state.execute("SELECT * FROM state").fetchone() == (floor, 0, 0), "clock or counters")
            for table in ("resources", "receipts"):
                check(state.execute(f"SELECT count(*) FROM {table}").fetchone() == (0,), table)

    def seal_at(offset):
        op = (created + offset).to_bytes(8, "big") + call.fields[w.OP][8:]
        original = w.Message(w.CALL, {**call.fields, w.OP: op}, call.body)
        return original.reference(w.SEAL)

    with closing(db.db):
        expect(call, w.UNAVAILABLE, created, created - 1)
        persisted(created)
        expect(call, w.UNAVAILABLE, created - 1)
        expect(call, w.EXPIRED, created, deadline)
        persisted(deadline)
        expect(call.reference(w.CHECK), w.UNAVAILABLE, deadline - 1)
        expect(call.reference(w.CHECK), w.EXPIRED, deadline)
        expect(seal_at(1), w.EXPIRED, deadline, deadline + 1)
        persisted(deadline + 1)
        # 将最终水位的更新单独置为失败。即使操作已撤销，也不能报告 EXPIRED。
        db.db.execute("""
            CREATE TRIGGER reject_floor BEFORE UPDATE OF clock ON state
            WHEN NEW.clock > OLD.clock BEGIN SELECT RAISE(ABORT, 'write failed'); END
        """)
        expect(seal_at(2), w.UNAVAILABLE, deadline + 1, deadline + 2)
        persisted(deadline + 1)
        expect(seal_at(2), w.UNAVAILABLE, deadline + 1)
        db.db.execute("DROP TRIGGER reject_floor")
        expect(seal_at(3), w.SEALED, deadline + 2, deadline + 2)
    print("Python boundary checks PASS (clock rollback, expiration and failed clock update)")


def admission_windows(root):
    """由服务器采样时间驱动，不对测试机器时钟做任何修改。"""
    db = TestStore(root, filename="admission.sqlite3")
    call = w.write(w.CALL, b"/jobs", b"{}", fmt=3)
    created = int.from_bytes(call.fields[w.OP][:8], "big")

    def attempt(offset, req, expected):
        db.clock = lambda: created + offset
        reply = w.decode(db.execute(req), response=True)
        check(reply.code == expected, f"at {offset}: got {w.NAMES[reply.code]}")
        return reply

    def fresh(n):
        op = call.fields[w.OP][:8] + n.to_bytes(16, "big")
        return w.Message(call.code, {**call.fields, w.OP: op}, call.body)

    with closing(db.db):
        for req in (call, call.reference(w.CHECK), call.reference(w.SEAL)):
            attempt(-30_001, req, w.EARLY)
        attempt(-30_000, call.reference(w.CHECK), w.UNSEEN)
        result = attempt(-30_000, call, w.RESULT)
        attempt(299_999, fresh(1), w.RESULT)
        late = fresh(2)
        attempt(300_000, late, w.EXPIRED)
        attempt(300_000, late.reference(w.CHECK), w.UNSEEN)
        attempt(300_000, late.reference(w.SEAL), w.SEALED)
        attempt(86_399_999, late, w.SEALED)
        check(attempt(86_399_999, call.reference(w.CHECK), w.RESULT) == result, "changed receipt")
        for req in (call, call.reference(w.CHECK), late.reference(w.SEAL)):
            attempt(86_400_000, req, w.EXPIRED)
        check(db.db.execute("SELECT jobs FROM state").fetchone() == (2,), "wrong admission count")
    print("Python admission checks PASS (all three time boundaries)")


async def command(*args, cwd):
    proc = await asyncio.to_thread(subprocess.run, args, cwd=cwd, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, timeout=120, check=True)
    return proc.stdout


async def exchange(client, req, expected, original=None, *, check_before_fin=False, raw_request=None):
    async with asyncio.timeout(8):
        reader, writer = await client.create_stream()
        if check_before_fin:
            # 应用层逐字节写入，不对 QUIC 的实际帧或分包方式做假设。
            for value in req.encode():
                writer.write(bytes([value]))
            await client.ping()
            await exchange(client, req.reference(w.CHECK), w.UNSEEN, req)
        else:
            writer.write(raw_request if raw_request is not None else req.encode())
        writer.write_eof()
        head = await reader.readexactly(w.HEADER.size)
        *_, m, b = w.HEADER.unpack(head)
        check(m <= 4096 and b <= 1048576, "oversized response")
        raw = head + await reader.readexactly(m + b)
        check(await reader.read(1) == b"", "missing response FIN")
    response = w.decode(raw, response=True)
    w.paired(req, response, original)
    allowed = expected if isinstance(expected, tuple) else (expected,)
    check(response.code in allowed, f"{w.NAMES[req.code]}: got {w.NAMES[response.code]}")
    return response


async def duplicate_calls(left, right, job):
    check_req = job.reference(w.CHECK)
    await exchange(left, check_req, w.UNSEEN, job)
    replies = await asyncio.gather(*(
        exchange(peer, job, (w.RESULT, w.BUSY)) for _ in range(50) for peer in (left, right)
    ))
    saved = await exchange(right, check_req, w.RESULT, job)
    check(json.loads(saved.body) == {"job": 1}, "job id")
    check(all(reply == saved or reply.code == w.BUSY for reply in replies), "inconsistent duplicate")
    check(any(reply == saved for reply in replies), "no call completed")
    check(await exchange(left, job.reference(w.SEAL), w.RESULT, job) == saved, "seal after commit")
    return saved


async def python_client(root, port):
    cfg = configuration(root, "client")
    cfg.max_stream_data = 64 << 10
    path = b"/check"
    resource = w.Message(w.READ, {w.TARGET: path})
    first = w.write(w.PUT, path, b"hello", match=w.ZERO)
    job = w.write(w.CALL, b"/jobs", b'{"kind":"demo"}', fmt=3)
    pending = w.write(w.CALL, b"/jobs", b"{}", fmt=3)
    # 保留原应用层字节。跨连接直接重放，不生成新的 Op。
    (root / "original.bin").write_bytes(job.encode())
    async with connect(HOST, port, configuration=cfg) as client:
        check(client._quic.tls.alpn_negotiated == w.ALPN, "wrong ALPN")
        for raw, expected in direction_cases():
            await exchange(client, resource, expected, raw_request=raw)
        await exchange(client, resource, w.MISSING)
        initial = await exchange(client, first, w.STORED, check_before_fin=True)
        await exchange(client, w.write(w.PUT, path, b"late", match=w.ZERO), w.STALE)
        version = initial.fields[w.VERSION]
        # 先只送入一个超限头，不传正文和 FIN，必须收到完整错误响应。
        async with asyncio.timeout(8):
            reader, writer = await client.create_stream()
            writer.write(w.HEADER.pack(b"TN", 1, 0, w.PUT, 0, (1 << 20) + 1))
            reply = await reader.readexactly(w.HEADER.size)
            check(reply == w.Message(w.TOO_LARGE, {}).encode(), "wrong early rejection")
            check(await reader.read(1) == b"", "missing early rejection FIN")
            writer.close()
        data = bytes(range(256)) * 4096
        updated = await exchange(client, w.write(w.PUT, path, data, 1, version), w.STORED)
        check(updated.fields[w.VERSION] != version, "version reuse")
        # /jobs/1 禁止直接写入。先用与缺失资源不匹配的版本，之后通过 CALL 创建该资源。
        blocked = w.write(w.PUT, b"/jobs/1", b"blocked", match=version)
        await exchange(client, blocked, w.STALE)
        async with connect(HOST, port, configuration=cfg) as other:
            saved = await duplicate_calls(client, other, job)
        await exchange(client, blocked, w.STALE)
        await exchange(client, blocked.reference(w.CHECK), w.STALE, blocked)
        await exchange(client, w.write(w.PUT, b"/jobs/1", b"blocked"), w.REJECTED)
        record = await exchange(client, w.Message(w.READ, {w.TARGET: b"/jobs/1"}), w.VALUE)
        check(record.body == job.body, "rejected PUT changed the job")
    async with connect(HOST, port, configuration=cfg) as client:
        job = w.decode((root / "original.bin").read_bytes())
        historical = await exchange(client, first.reference(w.CHECK), w.STORED, first)
        check(historical == initial, "wrong historical receipt")
        check(await exchange(client, first, w.STORED) == initial, "PUT replay")
        current, _ = await asyncio.gather(
            exchange(client, resource, w.VALUE),
            exchange(client, w.Message(w.READ, {w.TARGET: b"/bad//path"}), w.MALFORMED),
        )
        check(current.body == data and current.fields[w.VERSION] == updated.fields[w.VERSION], "changed value")
        check(await exchange(client, job, w.RESULT) == saved, "CALL replay")
        check(await exchange(client, job.reference(w.CHECK), w.RESULT, job) == saved, "CALL receipt")
        await exchange(client, w.Message(w.CALL, job.fields, b"{}"), w.CONFLICT)
        changed_path = {**job.fields, w.TARGET: b"/other"}
        await exchange(client, w.Message(w.CALL, changed_path, job.body), w.CONFLICT)
        await exchange(client, w.Message(w.CALL, job.fields, job.body + b" "), w.CONFLICT)
        await exchange(client, pending.reference(w.CHECK), w.UNSEEN, pending)
        await exchange(client, pending.reference(w.SEAL), w.SEALED, pending)
        await exchange(client, pending, w.SEALED)
        await exchange(client, w.Message(w.READ, {w.TARGET: b"/jobs/2"}), w.MISSING)
        old = current.fields[w.VERSION]
        winners = await asyncio.gather(*(
            exchange(client, w.write(w.PUT, path, value, match=old), (w.STORED, w.STALE))
            for value in (b"a", b"b")
        ))
        check({winner.code for winner in winners} == {w.STORED, w.STALE}, "concurrent Match")
        latest = next(winner.fields[w.VERSION] for winner in winners if winner.code == w.STORED)
        await exchange(client, w.write(w.DELETE, path, match=latest), w.REMOVED)
        await exchange(client, resource, w.MISSING)
        rebuilt = await exchange(client, w.write(w.PUT, path, b"again", match=w.ZERO), w.STORED)
        check(latest != rebuilt.fields[w.VERSION], "reused deleted version")
        await exchange(client, w.write(w.PUT, path, b"stale", match=latest), w.STALE)
    print("Python client -> Go server PASS (6 methods, 1 MiB, early rejection, 100 duplicate CALLs on 2 connections, "
          "FIN, replay, conflict, seal, condition priority, conditional PUT, stream isolation)")


async def python_draft(root, vector):
    # 在独立的回环服务上固定存储时钟，V03 不受运行日期影响，TLS 仍按实际时间校验。
    timestamp = vector.fields[w.OP][:8]
    db = TestStore(root, filename="draft.sqlite3", clock=lambda: int.from_bytes(timestamp, "big"))

    def at_vector_time(*args, **kwargs):
        req = w.write(*args, **kwargs)
        op = timestamp + req.fields[w.OP][8:]
        return w.Message(req.code, {**req.fields, w.OP: op}, req.body)

    with closing(db.db):
        server = await serve(HOST, 0, configuration=configuration(root, "server"),
                             create_protocol=partial(ServerProtocol, db=db))
        try:
            port = server._transport.get_extra_info("sockname")[1]
            async with connect(HOST, port, configuration=configuration(root, "client")) as client:
                stored = await exchange(client, vector, w.STORED, check_before_fin=True)
                latest = await exchange(client, w.Message(w.READ, {w.TARGET: b"/a"}), w.VALUE)
                check(db.methods[w.PUT] == 1 and latest.body == vector.body
                      and latest.fields[w.VERSION] == stored.fields[w.VERSION], "V03 commit")

                # 仅测试库可预测下一版序号。新 Op 命中业务拒绝，原 Op 应始终回放条件失败。
                path = b"/jobs/1"
                version = (2).to_bytes(16, "big")
                blocked = at_vector_time(w.PUT, path, b"blocked", match=version)
                await exchange(client, blocked, w.STALE)
                job = at_vector_time(w.CALL, b"/jobs", b"{}", fmt=3)
                await exchange(client, job, w.RESULT)
                await exchange(client, at_vector_time(w.PUT, path, b"blocked", match=version), w.REJECTED)
                await exchange(client, blocked, w.STALE)
                await exchange(client, blocked.reference(w.CHECK), w.STALE, blocked)
                record = await exchange(client, w.Message(w.READ, {w.TARGET: path}), w.VALUE)
                check(record.fields[w.VERSION] == version and record.body == job.body, "job changed")
        finally:
            server.close()
    print("Python loopback PASS (V03 delayed FIN, stale receipt after version match)")


async def go_server(root, binary):
    proc = subprocess.Popen([binary, "-dir", root, "-addr", f"{HOST}:0", "serve"],
                            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
    try:
        line = await asyncio.wait_for(asyncio.to_thread(proc.stdout.readline), timeout=10)
        check(line.startswith(f"{w.ALPN} listening on {HOST}:".encode()), "Go server startup")
        async with asyncio.timeout(40):
            await python_client(root, int(line.rsplit(b":", 1)[1]))
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)
        proc.stdout.close()


async def rejected_identity(root, port, db, reason):
    cfg = configuration(root, "client")
    if reason == "sni":
        cfg.server_name = "invalid.test"
    elif reason == "alpn":
        cfg.alpn_protocols = ["invalid-draft"]
    else:
        cfg.certificate = cfg.private_key = None
    try:
        async with asyncio.timeout(5):
            async with connect(HOST, port, configuration=cfg) as client:
                await client.wait_closed()
    except ConnectionError:
        pass
    check(db.rejected[reason] == 1 and db.handshakes == 0 and not db.methods, f"failed to reject {reason}")


async def go_client(root, binary, port):
    async def cli(code, *args, directory=root):
        raw = await command(binary, "-dir", directory, "-addr", f"{HOST}:{port}", *args, cwd=root)
        msg = json.loads(raw)
        check(msg.get("code", msg.get("state")) == code, f"expected {code}: {msg}")
        return msg

    path = "/check"
    await cli("MISSING", "read", path)
    saved = await cli("STORED", "-match", "new", "put", path, "first")
    await cli("STALE", "-match", "new", "put", path, "late")
    updated = await cli("STORED", "-match", saved["version"], "put", path, "second")
    check(updated["version"] != saved["version"], "reused version")
    check(await cli("STORED", "check", saved["ticket"]) == saved, "historical receipt")
    current = await cli("VALUE", "read", path)
    check(current["text"] == "second" and current["version"] == updated["version"], "wrong current value")
    # 在首次发送之前复制已关闭的临时日志，模拟另一个仍持有未决意图的同身份进程。
    original = await cli("PENDING", "prepare", "/jobs", '{"kind":"demo"}')
    replay = root / "replay"
    replay.mkdir(mode=0o700)
    for name in ("ca.crt", "client.crt", "client.key", "client.db"):
        shutil.copy(root / name, replay / name)
    job = await cli("RESULT", "send", original["ticket"])
    check(job["json"] == {"job": 1}, "wrong job number")
    repeated = await cli("RESULT", "send", original["ticket"], directory=replay)
    check(repeated == job, "original CALL replay")
    check(await cli("RESULT", "check", job["ticket"]) == job, "wrong job receipt")
    ticket = (await cli("PENDING", "prepare", "/jobs", "{}"))["ticket"]
    await cli("UNSEEN", "check", ticket)
    await cli("SEALED", "seal", ticket)
    await cli("SEALED", "check", ticket)
    await cli("MISSING", "read", "/jobs/2")
    await cli("REMOVED", "-match", updated["version"], "delete", path)
    await cli("MISSING", "read", path)


async def python_server(root, binary):
    db = TestStore(root)
    try:
        server = await serve(HOST, 0, configuration=configuration(root, "server"),
                             create_protocol=partial(ServerProtocol, db=db))
        try:
            port = server._transport.get_extra_info("sockname")[1]
            for reason in ("identity", "sni", "alpn"):
                await rejected_identity(root, port, db, reason)
            await go_client(root, binary, port)
            check(set(db.methods) == set(range(1, 7)), "missing Go client method")
            check(db.methods[w.CALL] == 2, "expected two CALLs on the wire")
            check(db.db.execute("SELECT jobs FROM state").fetchone() == (1,), "job count")
            print(f"Go client -> Python server PASS (6 methods, {db.handshakes} handshakes, "
                  "historical CHECK, duplicate CALL, seal, rejected missing client certificate, "
                  "wrong SNI and wrong ALPN)")
        finally:
            server.close()
    finally:
        db.db.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, help="existing Go CLI; defaults to a temporary build")
    args = parser.parse_args()
    check(aioquic.__version__ == "1.10.0", "use the version in interop/requirements.txt")
    vector = vectors()
    with TemporaryDirectory(prefix="tern-interop-") as work:
        root = Path(work).resolve()
        if args.bin:
            binary = args.bin.resolve(strict=True)
        else:
            binary = root / ("ternseal.exe" if os.name == "nt" else "ternseal")
            await command("go", "build", "-p=1", "-trimpath", "-ldflags=-s -w", "-o",
                          binary, "./cmd/tern", cwd=ROOT)
        await command(binary, "-dir", root, "init", cwd=root)
        clock_boundaries(root)
        admission_windows(root)
        await python_draft(root, vector)
        await go_server(root, binary)
        await python_server(root, binary)


if __name__ == "__main__":
    # Windows 3.11 的 Proactor 在 UDP 对端退出报错后可能停止读取后续数据报。
    with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
        runner.run(main())
