"""Sandbox service socket and broker routes through real Unix sockets with a fake helper."""

from http.client import HTTPConnection
import json
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import Mock, patch

from codevisor.sandbox import confirm_link
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox.confirm_link import ConfirmLink, send_request
from codevisor.sandbox.finding_confirm import sandbox_running
from codevisor.review.review_broker import ReviewBroker

FID = "F" + "ab" * 8
FINDING = {"id": FID, "class": "sqli", "rule": "r", "title": "t",
           "entries": [{"id": "E1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x", "route": None,
                        "methods": None, "unauthenticated": True}],
           "sink": {"path": "a.php", "line": 2, "name": "get_results"}}
SPEC = {"template": "wp_ajax", "entry_id": "E1", "role": "anonymous", "action": "x", "route": None,
        "method": "GET", "shortcode": None, "nonce": None,
        "params": [{"name": "t", "value": "{{MARKER_SQL}}", "location": "query"}], "fixtures": [],
        "oracle": {"kind": "query_log", "compare_role": None, "observe": None}, "rationale": "Send the marker.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}
RUN_ID = "ab" * 16
REQUEST = {"run_id": RUN_ID, "revision": "plugin-" + "c" * 32, "archive": "plugin.zip",
           "archive_sha256": "d" * 64, "finding": FINDING, "spec": SPEC}
RESULT = cp.make_result(RUN_ID, "confirmed", "oracle_observed", "Marker seen.", environment={"php": "8.3"},
                        observations=[{"label": "oracle", "text": "seen"}],
                        evidence_path="confirmations/r/F/20260101T000000Z-abababab", duration_ms=1234)

APP = {"php": "8.3", "php_source": "default", "web_root": "shop", "url_path": "shop", "siblings": False,
       "database": {"host": "localhost", "port": 3306, "user": "root", "password": "", "name": "shopping"},
       "env": {}, "sql_file": "shop/shop.sql", "sql_mode": None, "sql_server": None}
START = {"run_id": RUN_ID, "revision": "shop-" + "c" * 32, "archive": "shop.zip", "archive_sha256": "d" * 64,
         "app": APP}
STARTED = cp.make_start_result(RUN_ID, "open", sandbox={"state": "open", "logins": [], "path": "shop/",
                                                        "url": "http://cvm-1234abcd.localhost:50123/"})
BAD_STARTS = ({}, {**START, "app": {**APP, "web_root": "../x"}}, {**START, "app": {**APP, "extra": 1}},
              {**START, "archive": "../x.zip"}, {**START, "extra": 1}, [START])

QUERY_LOG = {"log": "\t\t    61 Query\tSELECT 1\n", "matched": 1, "shown": 1}


class UnixHTTP(HTTPConnection):
    def __init__(self, path, timeout=30):
        super().__init__("localhost", timeout=timeout)
        self.path_ = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path_)


class Environment:
    def __init__(self, test):
        folder = TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "review.sock")
        self.address = str(Path(folder.name) / "confirm.sock")
        self.helper = Mock()
        self.helper.handle.return_value = RESULT
        self.helper.start.return_value = STARTED
        self.helper.close.return_value = 3
        self.helper.query_log.return_value = QUERY_LOG
        self.helper.running.return_value = True
        self.link = ConfirmLink(self.helper, self.address)
        self.broker = ReviewBroker(self.path)

        def relay(payload, address=None, **kw):
            return send_request(payload, address=self.address, **kw)

        patcher = patch("codevisor.review.review_broker.send_confirm_request", relay)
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

    def test_status_reports_the_helper(self):
        self.assertEqual(self.ask("status"), {"helper": "connect_confirm", "version": 1})

    def test_run_is_validated_before_the_helper_and_after_its_reply(self):
        handle = self.env.helper.handle
        self.assertEqual(self.ask({"kind": "run", "request": REQUEST}), RESULT)
        handle.assert_called_once_with(REQUEST)
        for bad in ({**REQUEST, "run_id": "xyz"}, {**REQUEST, "spec": {**SPEC, "action": "wrong"}},
                    {**REQUEST, "extra": 1}, {**REQUEST, "archive": "../x.zip"},
                    {**REQUEST, "revision": "../../etc"}, "run", None):
            self.assertIsNone(self.ask({"kind": "run", "request": bad}), str(bad)[:40])
        self.assertIsNone(self.ask({"kind": "run", "request": REQUEST, "extra": 1}))
        self.assertIsNone(self.ask({"kind": "other", "request": REQUEST}))
        self.assertEqual(handle.call_count, 1)
        for bad in ({**RESULT, "run_id": "0" * 32}, {**RESULT, "result": "confirmed", "reason": "busy"},
                    {"result": "confirmed"}, None, {**RESULT, "evidence_path": "/etc/passwd"}):
            handle.return_value = bad
            with self.assertRaises(ValueError):
                self.ask({"kind": "run", "request": REQUEST})

    def test_start_is_validated_before_the_helper_and_after_its_reply(self):
        start = self.env.helper.start
        self.assertEqual(self.ask({"kind": "start", "request": START}), STARTED)
        start.assert_called_once_with(START)
        for bad in BAD_STARTS:
            self.assertIsNone(self.ask({"kind": "start", "request": bad}), str(bad)[:60])
        self.assertIsNone(self.ask({"kind": "start", "request": START, "extra": 1}))
        self.assertEqual(start.call_count, 1)
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(self.ask({"kind": "start", "request": START}), {"busy": True})
        finally:
            self.env.link.running.release()
        for bad in ({**STARTED, "run_id": "0" * 32}, {**STARTED, "state": "failed"}, None):
            start.return_value = bad
            with self.assertRaises(ValueError):
                self.ask({"kind": "start", "request": START})

    def test_close_reports_removed_resources_and_failures(self):
        self.assertEqual(self.ask({"kind": "close", "run_id": RUN_ID}), {"closed": True, "removed": 3})
        self.env.helper.close.assert_called_once_with(RUN_ID)
        self.env.helper.close.side_effect = subprocess.TimeoutExpired("docker", 1)
        self.assertEqual(self.ask({"kind": "close", "run_id": RUN_ID}), {"closed": False, "removed": 0})
        for bad in ({"kind": "close", "run_id": "x"}, {"kind": "close", "run_id": RUN_ID, "extra": 1}):
            self.assertIsNone(self.ask(bad))
        self.assertEqual(self.env.helper.close.call_count, 2)

    def test_query_log_is_validated_and_reports_a_missing_sandbox(self):
        ask = {"kind": "query_log", "run_id": RUN_ID, "search": "cvm"}
        self.assertEqual(self.ask(ask), dict(QUERY_LOG, found=True))
        self.env.helper.query_log.assert_called_once_with(RUN_ID, "cvm")
        self.env.helper.query_log.return_value = None
        self.assertEqual(self.ask(ask), {"found": False, "log": "", "matched": 0, "shown": 0})
        self.env.helper.query_log.side_effect = subprocess.TimeoutExpired("docker", 1)
        self.assertEqual(self.ask(ask)["found"], False)
        for bad in ({**ask, "run_id": "x"}, {**ask, "search": 1}, {**ask, "search": "x" * 201},
                    {"kind": "query_log", "run_id": RUN_ID}, {**ask, "extra": 1}):
            self.assertIsNone(self.ask(bad))
        self.assertEqual(self.env.helper.query_log.call_count, 3)

    def test_save_database_is_validated_and_waits_its_turn(self):
        body = {"run_id": RUN_ID, "revision": "shop-" + "a" * 32, "database": {
            "host": "localhost", "port": 3306, "user": "u", "password": "p", "name": "shop"}}
        ask, helper = {"kind": "save_database", "request": body}, self.env.helper.save_database
        helper.return_value = answer = {"saved": {"sha256": "b" * 64, "bytes": 10}, "detail": ""}
        self.assertEqual(self.ask(ask), answer)
        self.assertEqual(self.env.request("POST", "/confirm/save-database", body), (200, answer))
        for bad in ({**body, "run_id": "x"}, {**body, "revision": "../x"}, {**body, "extra": 1},
                    {**body, "database": None}, {**body, "database": {**body["database"], "name": "a;b"}}):
            self.assertIsNone(self.ask({"kind": "save_database", "request": bad}))
            self.assertEqual(self.env.request("POST", "/confirm/save-database", bad)[0], 400)
        self.assertEqual(helper.call_count, 2)
        helper.return_value = {"saved": {"sha256": "../x", "bytes": 10}, "detail": ""}
        self.assertEqual(self.env.request("POST", "/confirm/save-database", body)[0], 502)
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(self.ask(ask), {"busy": True})
            self.assertEqual(self.env.request("POST", "/confirm/save-database", body)[0], 503)
        finally:
            self.env.link.running.release()

    def test_query_log_does_not_wait_for_a_running_test(self):
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(self.ask({"kind": "query_log", "run_id": RUN_ID, "search": ""}),
                             dict(QUERY_LOG, found=True))
        finally:
            self.env.link.running.release()

    def test_state_is_true_false_or_null_and_does_not_wait_for_a_test(self):
        ask = {"kind": "state", "run_id": RUN_ID}
        running = self.env.helper.running
        self.assertTrue(self.env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(self.ask(ask), {"running": True})
        finally:
            self.env.link.running.release()
        running.assert_called_once_with(RUN_ID)
        running.return_value = False
        self.assertEqual(self.ask(ask), {"running": False})
        for error in (OSError("no Docker"), subprocess.TimeoutExpired("docker", 1),
                      subprocess.CalledProcessError(1, "docker")):
            running.side_effect = error
            self.assertEqual(self.ask(ask), {"running": None})
        calls = running.call_count
        for bad in ({**ask, "run_id": "x"}, {**ask, "run_id": 1}, {**ask, "extra": 1}):
            self.assertIsNone(self.ask(bad))
        self.assertEqual(running.call_count, calls)

    def test_one_sandbox_operation_at_a_time(self):
        message = {"kind": "run", "request": REQUEST}
        entered, release = [], []

        def slow(request):
            entered.append(1)
            while not release:
                time.sleep(0.01)
            return RESULT

        self.env.helper.handle.side_effect = slow
        first = []
        thread = Thread(target=lambda: first.append(self.ask(message)))
        thread.start()
        while not entered:
            time.sleep(0.01)
        self.assertEqual(self.ask(message), {"busy": True})
        self.assertEqual(self.ask({"kind": "close", "run_id": RUN_ID}), {"busy": True})
        self.env.helper.close.assert_not_called()
        release.append(1)
        thread.join(5)
        self.assertEqual(first, [RESULT])
        self.assertEqual(self.ask(message), RESULT)

    def test_address_and_limits(self):
        self.assertEqual(confirm_link.ADDRESS, "/run/codevisor-confirm/confirm.sock")
        for kind, size in (("close", cp.CONFIRM_MAX_REQUEST), ("run", cp.START_MAX_REQUEST), ("start", cp.START_MAX_REQUEST)):
            with self.assertRaises((ValueError, OSError)):
                self.ask({"kind": kind, "request": {**REQUEST, "pad": "x" * (size + 8192)}})

    def test_second_link_on_the_same_address_is_refused(self):
        with self.assertRaises(OSError):
            ConfirmLink(Mock(), self.env.address)


class BrokerRouteTests(unittest.TestCase):
    def test_status_run_and_failures(self):
        env = Environment(self)
        self.assertEqual(env.request("GET", "/confirm/status"), (200, {"connected": True}))
        exchange = env.helper.handle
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
        with patch("codevisor.review.review_broker.send_confirm_request", lambda payload, **kw: (
                confirm_link.HELPER if payload == "status" else {"busy": True})):
            self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 503)
        for bad in ({**RESULT, "run_id": "0" * 32}, None, {"nonsense": 1}):
            exchange.return_value = bad
            self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 502)
        exchange.side_effect = OSError("Docker went away")
        self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 502)
        exchange.side_effect = None
        exchange.return_value = RESULT
        self.assertEqual(env.request("POST", "/confirm/run", REQUEST)[0], 200)

    def test_start_route(self):
        env = Environment(self)
        self.assertEqual(env.request("POST", "/confirm/start", START), (200, STARTED))
        for bad in BAD_STARTS:
            self.assertEqual(env.request("POST", "/confirm/start", bad)[0], 400, str(bad)[:60])
        self.assertEqual(env.request("POST", "/confirm/start", REQUEST)[0], 400)
        self.assertEqual(env.request("POST", "/confirm/run", START)[0], 400)
        self.assertEqual(env.helper.start.call_count, 1)
        self.assertTrue(env.broker.confirm.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/start", START)[0], 503)
        finally:
            env.broker.confirm.release()
        self.assertTrue(env.link.running.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/start", START)[0], 503)
        finally:
            env.link.running.release()
        for bad in ({**STARTED, "run_id": "0" * 32}, RESULT, None):
            env.helper.start.return_value = bad
            self.assertEqual(env.request("POST", "/confirm/start", START)[0], 502)
        with patch("codevisor.review.review_broker.send_confirm_request", lambda payload, **kw: (
                confirm_link.HELPER if payload == "status" else {**STARTED, "run_id": "0" * 32})):
            self.assertEqual(env.request("POST", "/confirm/start", START)[0], 502)
        env.link.shutdown()
        env.link.server_close()
        self.assertEqual(env.request("POST", "/confirm/start", START)[0], 404)

    def test_start_route_accepts_the_statements_of_a_large_application(self):
        env = Environment(self)
        statement = {"path": "a.php", "line": 1, "sql": "s" * 8000, "reason": None}
        check = {"statements": [statement] * 100, "creates": [], "omitted": 0, "repair": False}
        large = {**START, "schema_check": check}
        self.assertGreater(len(json.dumps(large)), cp.CONFIRM_MAX_REQUEST)
        self.assertEqual(env.request("POST", "/confirm/start", large), (200, STARTED))
        env.helper.start.assert_called_once_with(large)
        # A larger request is refused from its header, before the broker reads the body.
        for path, size in (("/confirm/start", cp.START_MAX_REQUEST), ("/confirm/run", cp.START_MAX_REQUEST),
                           ("/confirm/query-log", cp.CONFIRM_MAX_REQUEST)):
            connection = UnixHTTP(env.path)
            self.addCleanup(connection.close)
            connection.putrequest("POST", path)
            connection.putheader("Content-Length", str(size + 1))
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 400, path)

    def test_run_route_accepts_the_statements_of_a_large_application(self):
        env = Environment(self)
        entry = {**FINDING["entries"][0], "kind": "script", "hook": None, "path": "shop/a.php"}
        statement = {"path": "shop/a.php", "line": 2, "sql": "s" * 8000, "reason": None}
        spec = {**SPEC, **cp.PAGE_FIXED, "template": cp.PAGE_TEMPLATE, "conditions": [], "login": None,
                "params": [{"name": "t", "value": "{{MARKER_VALUE}}", "location": "query"}],
                "oracle": {"kind": "query_accepted", "compare_role": None, "observe": None, "baseline": None,
                           "statement": {"path": "shop/a.php", "line": 2, "texts": [["SELECT '", "'"]]}}}
        large = {**REQUEST, "finding": {**FINDING, "entries": [entry]}, "spec": spec, "app": APP,
                 "schema_check": {"statements": [statement] * 100, "creates": [], "omitted": 0, "repair": False}}
        self.assertGreater(len(json.dumps(large)), cp.CONFIRM_MAX_REQUEST + confirm_link.ENVELOPE)
        self.assertEqual(env.request("POST", "/confirm/run", large), (200, RESULT))
        env.helper.handle.assert_called_once_with(large)

    def test_a_large_plugin_test_is_refused(self):
        env = Environment(self)
        large = {**REQUEST, "finding": {**REQUEST["finding"], "title": "x" * cp.CONFIRM_MAX_REQUEST}}
        self.assertEqual(env.request("POST", "/confirm/run", large)[0], 400)
        env.helper.handle.assert_not_called()

    def test_query_log_route(self):
        env = Environment(self)
        body = {"run_id": RUN_ID, "search": "cvm"}
        self.assertEqual(env.request("POST", "/confirm/query-log", body), (200, dict(QUERY_LOG, found=True)))
        for bad in ({"run_id": RUN_ID}, {**body, "run_id": "x"}, {**body, "search": "x" * 201}, {**body, "extra": 1}):
            self.assertEqual(env.request("POST", "/confirm/query-log", bad)[0], 400)
        self.assertTrue(env.broker.confirm.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/query-log", body)[0], 200)
        finally:
            env.broker.confirm.release()
        env.helper.query_log.return_value = {"log": 1, "matched": 0, "shown": 0}
        self.assertEqual(env.request("POST", "/confirm/query-log", body)[0], 502)
        env.link.shutdown()
        env.link.server_close()
        self.assertEqual(env.request("POST", "/confirm/query-log", body)[0], 404)

    def test_state_route(self):
        env = Environment(self)
        body = {"run_id": RUN_ID}
        for running in (True, False):
            env.helper.running.return_value = running
            self.assertEqual(env.request("POST", "/confirm/state", body), (200, {"running": running}))
        for bad in ({}, {"run_id": "x"}, {"run_id": 1}, {**body, "extra": 1}, [body]):
            self.assertEqual(env.request("POST", "/confirm/state", bad)[0], 400, bad)
        self.assertEqual(env.request("POST", "/confirm/state", raw=b"not json")[0], 400)
        self.assertEqual(env.helper.running.call_count, 2)
        self.assertTrue(env.broker.confirm.acquire(blocking=False))
        try:
            self.assertEqual(env.request("POST", "/confirm/state", body)[0], 200)
        finally:
            env.broker.confirm.release()
        env.helper.running.side_effect = OSError("no Docker")
        self.assertEqual(env.request("POST", "/confirm/state", body), (200, {"running": None}))
        for reply in (None, {"running": 1}, {"running": "yes"}, {"running": True, "extra": 1}, {}):
            with patch("codevisor.review.review_broker.send_confirm_request", lambda payload, **kw: (
                    confirm_link.HELPER if payload == "status" else reply)):
                self.assertEqual(env.request("POST", "/confirm/state", body)[0], 502, reply)
        env.link.shutdown()
        env.link.server_close()
        self.assertEqual(env.request("POST", "/confirm/state", body)[0], 404)

    def test_state_client_answers_true_false_or_unknown(self):
        env = Environment(self)
        for running in (True, False):
            env.helper.running.return_value = running
            self.assertIs(sandbox_running(env.path, RUN_ID), running)
        env.helper.running.side_effect = OSError("no Docker")
        self.assertIsNone(sandbox_running(env.path, RUN_ID))
        self.assertIsNone(sandbox_running(env.path, "x"))
        self.assertIsNone(sandbox_running(None, RUN_ID))
        self.assertIsNone(sandbox_running(env.path + ".gone", RUN_ID))
        for reply in ((200, [True]), (200, {"running": "no"}), (200, {}), (502, {"running": False})):
            with patch("codevisor.sandbox.finding_confirm._broker_call", return_value=reply):
                self.assertIsNone(sandbox_running(env.path, RUN_ID), reply)
        with patch("codevisor.sandbox.finding_confirm._broker_call", return_value=(503, None)) as call:
            self.assertIsNone(sandbox_running(env.path, RUN_ID))
            self.assertEqual(call.call_count, 1)
        self.assertEqual(call.call_args.args[-1], 10)

    def test_sandbox_service_down(self):
        env = Environment(self)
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

        with patch.object(socket.socket, "settimeout", spy):
            env.request("POST", "/confirm/run", REQUEST)
            self.assertTrue(any(value is not None and value >= cp.CONFIRM_TIMEOUT + 30 for value in seen))
            seen.clear()
            env.request("GET", "/confirm/status")
            self.assertFalse(any(value is not None and value >= 240 for value in seen))


if __name__ == "__main__":
    unittest.main()
