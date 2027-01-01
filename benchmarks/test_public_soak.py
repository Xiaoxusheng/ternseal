"""独立测试公网长测计数和脱敏。默认不发网络请求。"""

import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

if __package__:
    from . import public_soak as soak
else:
    import public_soak as soak


MARKER = "test-only-marker"
TICKET = "a" * 20
VERSION = "b" * 32


def reply(value, code=0, error=b""):
    return subprocess.CompletedProcess([], code, json.dumps(value).encode(), error)


SAVED = dict(code="STORED", version=VERSION, ticket=TICKET)
READ = dict(code="VALUE", version=VERSION, text="1".zfill(1024))


class Clock:
    now = 0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class PublicSoakTest(unittest.TestCase):
    def simulate(self, replies, seconds=60):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        args = SimpleNamespace(report=root / "report", dir=root, bin=MARKER,
                               addr="127.0.0.1:7474", bind_ip="127.0.0.1", seconds=seconds, interval=60)
        pending = iter(replies)
        clock = Clock()

        def fake_run(*args, **kwargs):
            self.assertEqual(kwargs["timeout"], 25)
            clock.sleep(0.125)
            result = next(pending)
            if isinstance(result, Exception):
                raise result
            return result

        with args.report.open("x", encoding="utf8") as output, patch.object(soak, "time", clock), \
                patch.object(subprocess, "run", side_effect=fake_run) as cli:
            soak.run(args, "loopback4", soak.rounds(seconds, 60), output)
        self.assertEqual(cli.call_count, len(replies))
        text = args.report.read_text(encoding="utf8")
        for secret in (MARKER, TICKET, VERSION, READ["text"], str(root), args.bind_ip, "/soak/"):
            self.assertNotIn(secret, text)
        return args.report, [json.loads(line) for line in text.splitlines()]

    def test_anonymous_failure(self):
        private = (MARKER + " ticket " + TICKET + " 127.0.0.1:7474").encode()
        cases = [
            (FileNotFoundError(MARKER), "launch_failed", None),
            (subprocess.TimeoutExpired(MARKER, 25, stderr=private), "process_timeout", None),
            (reply(None, 1, private + b" tern dial: timeout: no recent network activity"), "handshake_timeout", 1),
            (reply(None, 1, private + b" tern dial: timeout: handshake did not complete in time"), "handshake_timeout", 1),
            (reply(None, 1, private + b" timeout: no recent network activity"), "idle_timeout", 1),
            (reply(None, 1, private + b" tern dial: x509: certificate expired"), "certificate", 1),
            (reply(None, 1, private + b" tern dial: connection refused"), "dial_failed", 1),
            (reply(None, 3, private), "command_failed", 3),
            (reply(dict(code="DENIED"), 1, private), "application_rejected", 1),
            (reply(dict(code="REJECTED")), "application_rejected", 0),
            (reply(dict(code="UNAVAILABLE"), 1, private), "application_error", 1),
            (reply(dict(code=MARKER)), "unexpected_reply", 0),
            (reply(dict(code="STORED", ticket=MARKER)), "invalid_reply", 0),
            (reply(dict(SAVED, version="0" * 32)), "invalid_reply", 0),
            (subprocess.CompletedProcess([], 0, private, private), "invalid_reply", 0),
        ]
        for bad, kind, status in cases:
            with self.subTest(kind=kind, status=status):
                path, rows = self.simulate([bad, bad])
                self.assertEqual(rows[-1]["errors"], 2)
                self.assertEqual(rows[-1]["status"], "failed")
                for row in rows[1:3]:
                    self.assertEqual(row["stage"], "put")
                    self.assertEqual(row["error_kind"], kind)
                    self.assertEqual(row["exit_code"], status)
                    self.assertEqual(row["stage_ms"], 125)
                with self.assertRaises(ValueError):
                    soak.verify(path)

    def test_mismatch_then_recovery_still_fails(self):
        for steps, stage, kind in [
            ([dict(READ, text=MARKER)], "read", "payload_mismatch"),
            ([dict(READ, version=MARKER)], "read", "version_mismatch"),
            ([READ, dict(SAVED, ticket=MARKER)], "check", "receipt_mismatch"),
            ([READ, dict(SAVED, version=MARKER)], "check", "version_mismatch"),
        ]:
            with self.subTest(stage=stage, kind=kind):
                second = dict(SAVED, ticket="c" * 20, version="d" * 32)
                read = dict(READ, text="2".zfill(1024), version=second["version"])
                path, rows = self.simulate([reply(r) for r in [SAVED, *steps, second, read, second]])
                error = rows[1]
                self.assertEqual((error["stage"], error["error_kind"]), (stage, kind))
                self.assertEqual(error["duration_ms"], (1 + len(steps)) * 125)
                self.assertEqual(error["stage_ms"], 125)
                self.assertEqual(rows[2]["status"], "verified")
                self.assertEqual(rows[-1]["errors"], 1)
                self.assertEqual(rows[-1]["status"], "failed")
                with self.assertRaises(ValueError):
                    soak.verify(path)

    def test_previous_receipt_and_legacy_verification(self):
        second = dict(SAVED, ticket="c" * 20, version="d" * 32)
        read = dict(READ, text="2".zfill(1024), version=second["version"])
        path, rows = self.simulate([reply(r) for r in [SAVED, READ, SAVED, second, read, SAVED]])
        self.assertEqual([r["start_ms"] for r in rows[1:-1]], [0, 60000])
        self.assertTrue(all("error_kind" not in row for row in rows))
        self.assertEqual(soak.verify(path)["checks"], 2)
        rows[-1]["untrusted"] = MARKER
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf8")
        self.assertNotIn(MARKER, json.dumps(soak.verify(path)))
        rows[1]["errors"] = 1
        path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf8")
        with self.assertRaises(ValueError):
            soak.verify(path)

    def test_duplicate_version_and_ticket(self):
        for field in ("version", "ticket"):
            other = dict(SAVED, ticket="c" * 20, version="d" * 32)
            other[field] = SAVED[field]
            _, rows = self.simulate([reply(r) for r in [SAVED, READ, SAVED, other]])
            self.assertEqual(rows[2]["error_kind"], field + "_mismatch")
            self.assertEqual(rows[-1]["status"], "failed")

    def test_nonadjacent_duplicate_version_and_ticket(self):
        second = dict(SAVED, ticket="c" * 20, version="d" * 32)
        read = dict(READ, text="2".zfill(1024), version=second["version"])
        for field in ("version", "ticket"):
            with self.subTest(field=field):
                third = dict(SAVED, ticket="e" * 20, version="f" * 32)
                third[field] = SAVED[field]
                path, rows = self.simulate([reply(r) for r in [SAVED, READ, SAVED, second, read, SAVED, third]], 120)
                self.assertEqual(rows[3]["error_kind"], field + "_mismatch")
                self.assertEqual(rows[-1]["status"], "failed")
                with self.assertRaises(ValueError):
                    soak.verify(path)

    def test_invalid_or_incomplete_reports(self):
        second = dict(SAVED, ticket="c" * 20, version="d" * 32)
        read = dict(READ, text="2".zfill(1024), version=second["version"])
        path, rows = self.simulate([reply(r) for r in [SAVED, READ, SAVED, second, read, SAVED]])

        def reject(bad):
            path.write_text("".join(json.dumps(r) + "\n" for r in bad), encoding="utf8")
            with self.assertRaises(ValueError):
                soak.verify(path)

        reject(rows[:-1])
        reject(rows[:1] + rows[2:])
        reject(rows + rows[-1:])
        for i, key, bad in ((0, "planned", 2.0), (0, "elapsed_ms", -1), (1, "cycle", True),
                            (2, "cycle", 1), (-1, "cycles", 2.0), (-1, "max_cycle_ms", 375.0)):
            with self.subTest(index=i, key=key):
                changed = [r.copy() for r in rows]
                changed[i][key] = bad
                reject(changed)

    def test_five_failures_abort(self):
        _, rows = self.simulate([reply(None, 7)] * 5, 600)
        self.assertEqual(rows[-1]["status"], "aborted")
        self.assertEqual(rows[-1]["reason"], "error_limit")


if __name__ == "__main__":
    unittest.main()
