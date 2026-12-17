"""Confirmation link and broker routes through real Unix sockets with a fake host stream."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch

import confirm_link
import confirm_protocol as cp
from confirm_link import ConfirmLink, send_request
from review_broker import ReviewBroker

FID = "F" + "ab" * 8
FINDING = {"id": FID, "class": "sqli", "rule": "r", "title": "t",
           "entries": [{"id": "E1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x", "route": None,
                        "methods": None, "unauthenticated": True}],
           "sink": {"path": "a.php", "line": 2, "name": "get_results"}}
SPEC = {"template": "wp_ajax", "entry_id": "E1", "role": "anonymous", "action": "x", "route": None,
        "method": "GET", "shortcode": None, "nonce": None,
        "params": [{"name": "t", "value": "{{MARKER_SQL}}", "location": "query"}], "fixtures": [],
        "oracle": {"kind": "query_log", "compare_role": None, "observe": None}, "rationale": "Send the marker."}
RUN_ID = "ab" * 16
REQUEST = {"run_id": RUN_ID, "revision": "plugin-" + "c" * 32, "archive": "plugin.zip",
           "archive_sha256": "d" * 64, "finding": FINDING, "spec": SPEC}
RESULT = cp.make_result(RUN_ID, "confirmed", "oracle_observed", "Marker seen.", environment={"php": "8.3"},
                        observations=[{"label": "oracle", "text": "seen"}],
                        evidence_path="confirmations/r/F/20260101T000000Z-abababab", duration_ms=1234)


class UnixHTTP(HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.path_ = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path_)


class Environment:
    def __init__(self, test, connected=True):
        folder = TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "review.sock")
        self.address = str(Path(folder.name) / "confirm.sock")
        self.link = ConfirmLink(self.address)
        self.link.helper = confirm_link.HELPER if connected else None
        self.broker = ReviewBroker(self.path)

        def relay(payload, address=None, **kw):
            return send_request(payload, address=self.address, **kw)

        patcher = patch("review_broker.send_confirm_request", relay)
        patcher.start()
        threads = [Thread(target=self.link.serve_forever, daemon=True),
                   Thread(target=self.broker.serve_forever, daemon=True)]
        for thread in threads:
            thread.start()

        def stop():
            patcher.stop()
            self.link.shutdown()
            self.broker.shutdown()
            self.link.server_close()
            self.broker.server_close()
        test.addCleanup(stop)

    def request(self, method, path, body=None, raw=None):
        connection = UnixHTTP(self.path)
        try:
            data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            connection.request(method, path, data)
            response = connection.getresponse()
            payload = response.read()
            return response.status, (json.loads(payload) if payload else None)
        finally:
            connection.close()


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.env = Environment(self)

    def ask(self, payload):
        return send_request(payload, address=self.env.address, timeout=5)

    def test_status_reports_the_helper_only_while_it_is_connected(self):
        self.assertEqual(self.ask("status"), {"helper": "connect_confirm", "version": 1})
        self.env.link.helper = None
        self.assertIsNone(self.ask("status"))

    def test_run_is_validated_before_relay_and_after_reply(self):
        message = {"kind": "run", "request": REQUEST}
        with patch.object(self.env.link, "exchange", return_value=RESULT) as exchange:
            self.assertEqual(self.ask(message), RESULT)
            self.assertEqual(exchange.call_args.args[0], message)
            self.assertGreaterEqual(exchange.call_args.args[1], cp.CONFIRM_TIMEOUT)
            self.assertEqual(exchange.call_args.args[2], cp.CONFIRM_MAX_RESPONSE)
            for bad in ({**REQUEST, "run_id": "xyz"}, {**REQUEST, "spec": {**SPEC, "action": "wrong"}},
                        {**REQUEST, "extra": 1}, {**REQUEST, "archive": "../x.zip"}, "run", None):
                self.assertIsNone(self.ask({"kind": "run", "request": bad}), str(bad)[:40])
            self.assertIsNone(self.ask({"kind": "run", "request": REQUEST, "extra": 1}))
            self.assertIsNone(self.ask({"kind": "other", "request": REQUEST}))
            self.assertEqual(exchange.call_count, 1)
            for bad in ({**RESULT, "run_id": "0" * 32}, {**RESULT, "result": "confirmed", "reason": "busy"},
                        {"result": "confirmed"}, None, {**RESULT, "evidence_path": "/etc/passwd"}):
                exchange.return_value = bad
                with self.assertRaises(ValueError):
                    self.ask(message)

    def test_one_run_at_a_time(self):
        message = {"kind": "run", "request": REQUEST}
        entered, release = [], []

        def slow(*args):
            entered.append(1)
            while not release:
                time.sleep(0.01)
            return RESULT

        with patch.object(self.env.link, "exchange", side_effect=slow):
            first = []
            thread = Thread(target=lambda: first.append(self.ask(message)))
            thread.start()
            while not entered:
                time.sleep(0.01)
            self.assertEqual(self.ask(message), {"busy": True})
            release.append(1)
            thread.join(5)
            self.assertEqual(first, [RESULT])
            self.assertEqual(self.ask(message), RESULT)

    def test_exchange_uses_the_stream_and_marks_the_host_disconnected(self):
        read_fd, write_fd = os.pipe()
        output = []

        class Stdin:
            buffer = os.fdopen(read_fd, "rb")

        with patch("confirm_link.sys.stdin", Stdin), patch("confirm_link.print", lambda *a, **k: output.append(a[0]),
                                                           create=True):
            os.write(write_fd, json.dumps(RESULT).encode() + b"\n")
            self.assertEqual(self.env.link.exchange({"kind": "run", "request": REQUEST}, 2, 65536), RESULT)
            self.assertEqual(json.loads(output[0])["kind"], "run")
            os.write(write_fd, b"x" * 100 + b"\n")
            with self.assertRaises(ValueError):
                self.env.link.exchange("status", 2, 50)
            self.assertTrue(self.env.link.disconnected.is_set())
            with self.assertRaises(ValueError):
                self.env.link.exchange("status", 1)
        os.close(write_fd)
        Stdin.buffer.close()

    def test_silent_host_times_out(self):
        read_fd, write_fd = os.pipe()

        class Stdin:
            buffer = os.fdopen(read_fd, "rb")

        with patch("confirm_link.sys.stdin", Stdin), patch("confirm_link.print", lambda *a, **k: None, create=True):
            started = time.monotonic()
            with self.assertRaises(ValueError):
                self.env.link.exchange("status", 0.3)
            self.assertLess(time.monotonic() - started, 3)
        os.close(write_fd)
        Stdin.buffer.close()

    def test_address_and_limits(self):
        self.assertEqual(confirm_link.ADDRESS, "\0codevisor-confirm")
        oversize = {"kind": "run", "request": {**REQUEST, "pad": "x" * (cp.CONFIRM_MAX_REQUEST + 8192)}}
        with self.assertRaises((ValueError, OSError)):
            self.ask(oversize)

    def test_second_link_on_the_same_address_is_refused(self):
        with self.assertRaises(OSError):
            ConfirmLink(self.env.address)


class MainProcessTests(unittest.TestCase):
    """The real entry point over real pipes: status polling, helper handshake, disconnect and EADDRINUSE."""

    @staticmethod
    def close(proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        for stream in (proc.stdin, proc.stdout):
            stream.close()

    def start(self):
        root = str(Path(__file__).resolve().parent.parent)
        return subprocess.Popen([sys.executable, "-m", "confirm_link"], cwd=root, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def test_handshake_status_run_and_disconnect(self):
        proc = self.start()
        self.addCleanup(self.close, proc)
        self.assertEqual(json.loads(proc.stdout.readline()), "status")
        proc.stdin.write(json.dumps(confirm_link.HELPER).encode() + b"\n")
        proc.stdin.flush()
        for _ in range(100):
            try:
                if send_request("status", timeout=2) == confirm_link.HELPER:
                    break
            except OSError:
                time.sleep(0.05)
        else:
            self.fail("link never reported the helper")
        second = self.start()
        self.addCleanup(self.close, second)
        self.assertEqual(second.wait(10), 3)
        reply = []
        thread = Thread(target=lambda: reply.append(send_request({"kind": "run", "request": REQUEST}, timeout=10)))
        thread.start()
        message = json.loads(proc.stdout.readline())
        self.assertEqual(message, {"kind": "run", "request": REQUEST})
        proc.stdin.write(json.dumps(RESULT).encode() + b"\n")
        proc.stdin.flush()
        thread.join(10)
        self.assertEqual(reply, [RESULT])
        proc.stdin.close()
        self.assertEqual(proc.wait(15), 1)

    def test_a_wrong_status_reply_ends_the_link(self):
        proc = self.start()
        self.addCleanup(self.close, proc)
        self.assertEqual(json.loads(proc.stdout.readline()), "status")
        proc.stdin.write(b'{"helper":"other","version":1}\n')
        proc.stdin.flush()
        self.assertEqual(proc.wait(10), 0)


class BrokerRouteTests(unittest.TestCase):
    def test_status_run_and_failures(self):
        env = Environment(self)
        self.assertEqual(env.request("GET", "/confirm/status"), (200, {"connected": True}))
        with patch.object(env.link, "exchange", return_value=RESULT) as exchange:
            self.assertEqual(env.request("POST", "/confirm/run", REQUEST), (200, RESULT))
            for bad in ({}, {**REQUEST, "spec": {**SPEC, "action": "wrong"}}, {**REQUEST, "extra": 1}, [REQUEST]):
                self.assertEqual(env.request("POST", "/confirm/run", bad)[0], 400)
            self.assertEqual(env.request("POST", "/confirm/run", raw=b"not json")[0], 400)
            self.assertEqual(env.request("POST", "/confirm/run", raw=b"")[0], 400)
            self.assertEqual(env.request("POST", "/confirm/run/x", REQUEST)[0], 404)
            self.assertEqual(exchange.call_count, 1)
            self.assertTrue(env.broker.confirm.acquire(blocking=False))
            try:
                self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 503)
            finally:
                env.broker.confirm.release()
            with patch("review_broker.send_confirm_request", lambda payload, **kw: (
                    confirm_link.HELPER if payload == "status" else {"busy": True})):
                self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 503)
            for bad in ({**RESULT, "run_id": "0" * 32}, None, {"nonsense": 1}):
                exchange.return_value = bad
                self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 502)
            exchange.side_effect = ValueError("Host timed out")
            self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 502)
            exchange.side_effect = None
            exchange.return_value = RESULT
            self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 200)

    def test_no_helper_connected(self):
        env = Environment(self, connected=False)
        self.assertEqual(env.request("GET", "/confirm/status"), (200, {"connected": False}))
        self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 404)
        env.link.shutdown()
        env.link.server_close()
        self.assertEqual(env.request("GET", "/confirm/status"), (200, {"connected": False}))
        self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 404)

    def test_run_route_allows_the_confirm_wait_only(self):
        env = Environment(self)
        seen = []
        original = socket.socket.settimeout

        def spy(sock, value):
            seen.append(value)
            return original(sock, value)

        with patch.object(env.link, "exchange", return_value=RESULT), patch.object(socket.socket, "settimeout", spy):
            env.request("POST", "/confirm/run", REQUEST)
            self.assertTrue(any(value is not None and value >= cp.CONFIRM_TIMEOUT + 30 for value in seen))
            seen.clear()
            env.request("GET", "/confirm/status")
            self.assertFalse(any(value is not None and value >= 240 for value in seen))


if __name__ == "__main__":
    unittest.main()
