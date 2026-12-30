"""只供本机互通测试使用。单个临时身份、单个 SQLite 库，禁止接入生产。"""

import json
import sqlite3
import ssl
import time
from collections import Counter

from aioquic import tls
from aioquic.asyncio import QuicConnectionProtocol
from aioquic.quic import events
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion
from cryptography import x509

import tern_wire as w


def configuration(root, role):
    cfg = QuicConfiguration(
        is_client=role == "client",
        server_name="localhost" if role == "client" else None,
        alpn_protocols=[w.ALPN], supported_versions=[QuicProtocolVersion.VERSION_1],
        verify_mode=ssl.CERT_REQUIRED, cadata=(root / "ca.crt").read_bytes(),
        idle_timeout=10, max_stream_data=w.MAX_MESSAGE,
    )
    cfg.load_cert_chain(root / f"{role}.crt", root / f"{role}.key")
    return cfg


def test_client_auth(quic, expected, rejected):
    """aioquic 1.10.0 仅提供内部客户端证书请求钩子。限定在单个测试连接。"""
    initialize = quic._initialize

    def setup(cid):
        initialize(cid)
        context = quic.tls
        context._request_client_certificate = True
        hello = context._server_handle_hello
        certificate = context._server_handle_certificate

        def check_hello(buf, *args):
            position = buf.tell()
            name = tls.pull_client_hello(buf).server_name
            buf.seek(position)
            if name != "localhost":
                rejected["sni"] += 1
                raise tls.AlertHandshakeFailure("unexpected SNI")
            try:
                hello(buf, *args)
            except tls.AlertNoApplicationProtocol:
                rejected["alpn"] += 1
                raise

        def check_certificate(buf):
            certificate(buf)
            peer = context._peer_certificate
            if peer is None or peer != expected:
                rejected["identity"] += 1
                raise tls.AlertBadCertificate("unpaired client")
            tls.verify_certificate(peer, context._peer_certificate_chain,
                                   server_name="demo.tern.test", cadata=quic.configuration.cadata)
            # 继续由 aioquic 检查 CertificateVerify 签名和 Finished。

        context._server_handle_hello = check_hello
        context._server_handle_certificate = check_certificate

    quic._initialize = setup


class ServerProtocol(QuicConnectionProtocol):
    def __init__(self, quic, stream_handler, *, db):
        super().__init__(quic, stream_handler)
        self.db = db
        self.authenticated = False
        self.pending = {}
        test_client_auth(quic, db.expected, db.rejected)

    def quic_event_received(self, event):
        if isinstance(event, events.HandshakeCompleted):
            if (event.alpn_protocol != w.ALPN or event.session_resumed or event.early_data_accepted
                    or self._quic.tls._peer_certificate != self.db.expected):
                self.close(error_code=0x14)
                return
            self.authenticated = True
            self.db.handshakes += 1
        elif isinstance(event, events.StreamReset):
            self.pending.pop(event.stream_id, None)
        elif isinstance(event, events.StreamDataReceived):
            stream = event.stream_id
            if not self.authenticated or stream % 4 or (len(self.pending) >= 32 and stream not in self.pending):
                self.close(error_code=0x14)
                return
            buf = self.pending.setdefault(stream, bytearray())
            if len(buf) + len(event.data) > w.MAX_MESSAGE:
                self.close(error_code=0x14)
                return
            buf.extend(event.data)
            if event.end_stream:
                raw = bytes(self.pending.pop(stream))
                try:
                    req = w.decode(raw)
                    reply = self.db.execute(req)
                except w.Invalid as exc:
                    reply = w.Message(exc.code, {}).encode()
                self._quic.send_stream_data(stream, reply, end_stream=True)


class TestStore:
    def __init__(self, root, *, filename="test.sqlite3", clock=None):
        self.expected = x509.load_pem_x509_certificate((root / "client.crt").read_bytes())
        self.rejected = Counter()
        self.methods = Counter()
        self.handshakes = 0
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.floor = 0
        self.db = sqlite3.connect(root / filename)
        self.db.executescript("""
            PRAGMA synchronous=FULL;
            CREATE TABLE resources(path BLOB PRIMARY KEY, response BLOB);
            CREATE TABLE receipts(op BLOB PRIMARY KEY, path BLOB, ref BLOB, response BLOB);
            CREATE TABLE state(clock INTEGER, version INTEGER, jobs INTEGER);
            INSERT INTO state VALUES(0, 0, 0);
        """)

    def execute(self, req):
        self.methods[req.code] += 1
        try:
            return self.transact(req)
        except sqlite3.Error:
            # 包括回滚、水位更新或 COMMIT 自身失败的情况。
            return w.Message(w.UNAVAILABLE, {}).encode()

    def transact(self, req):
        path = req.fields[w.TARGET]
        if req.code == w.READ:
            row = self.db.execute("SELECT response FROM resources WHERE path=?", (path,)).fetchone()
            return row[0] if row else w.Message(w.MISSING, {}).encode()
        op = req.fields[w.OP]
        created = int.from_bytes(op[:8], "big")
        ref = req.binding()
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = self.clock()
            floor, version, jobs = self.db.execute("SELECT * FROM state").fetchone()
            if now < max(floor, self.floor):
                return w.Message(w.UNAVAILABLE, {}).encode()
            self.floor = now
            self.db.execute("UPDATE state SET clock=?", (now,))
            if created > now + 30_000:
                return w.Message(w.EARLY, {}).encode()
            if now - created >= 86_400_000:
                return w.Message(w.EXPIRED, {}).encode()
            row = self.db.execute("SELECT path, ref, response FROM receipts WHERE op=?", (op,)).fetchone()
            if row:
                return row[2] if row[:2] == (path, ref) else w.Message(w.CONFLICT, {}).encode()
            if req.code == w.CHECK:
                return w.Message(w.UNSEEN, {}).encode()
            # 保留已观察的时间水位，允许在同一事务中单独撤销业务和回执。
            self.db.execute("SAVEPOINT operation")
            if req.code == w.SEAL:
                reply = w.Message(w.SEALED, {})
            elif now - created >= 300_000:
                return w.Message(w.EXPIRED, {}).encode()
            else:
                reply = self.apply(req, path, version + 1, jobs + 1)
            raw = reply.encode()
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?)", (op, path, ref, raw))
            end = self.clock()
            self.floor = max(now, end)
            if end < now or end - created >= 86_400_000:
                self.db.execute("ROLLBACK TO operation")
                raw = w.Message(w.UNAVAILABLE if end < now else w.EXPIRED, {}).encode()
            self.db.execute("RELEASE operation")
            self.db.execute("UPDATE state SET clock=?", (self.floor,))
            return raw

    def apply(self, req, path, number, job):
        version = number.to_bytes(16, "big")
        if req.code == w.CALL:
            if path != b"/jobs" or req.fields[w.FORMAT] != b"\x03" or not isinstance(json.loads(req.body), dict):
                return w.Message(w.REJECTED, {})
            self.db.execute("UPDATE state SET jobs=?", (job,))
            path = f"/jobs/{job}".encode()
            reply = w.Message(w.RESULT, {w.FORMAT: b"\x03"}, b'{"job":%d}' % job)
        else:
            row = self.db.execute("SELECT response FROM resources WHERE path=?", (path,)).fetchone()
            current = w.decode(row[0], response=True).fields[w.VERSION] if row else w.ZERO
            if req.fields.get(w.MATCH, current) != current:
                return w.Message(w.STALE, {})
            if req.code == w.DELETE and not row:
                return w.Message(w.MISSING, {})
            if path == b"/jobs" or path.startswith(b"/jobs/"):
                return w.Message(w.REJECTED, {})
            if req.code == w.DELETE:
                self.db.execute("DELETE FROM resources WHERE path=?", (path,))
                return w.Message(w.REMOVED, {})
            reply = w.Message(w.STORED, {w.VERSION: version})
        value = w.Message(w.VALUE, {w.VERSION: version, w.FORMAT: req.fields[w.FORMAT]}, req.body)
        self.db.execute("UPDATE state SET version=?", (number,))
        self.db.execute("INSERT OR REPLACE INTO resources VALUES(?,?)", (path, value.encode()))
        return reply
