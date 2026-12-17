"""The workstation connector, with fake CLIs, sign-in windows and broker streams (no Docker or login)."""

from io import BytesIO
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import threading
import time
from unittest import TestCase
from unittest.mock import patch

import connector_host as host
from connector_host import Account, Connector
from connector_protocol import validate_report


DOCKER = ("docker", "--host", host.ENGINE)
PROJECT = r"E:\Projects\code-visualizer"
CONTAINER = "a" * 64


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class FakeProc:
    def __init__(self, stdout=b""):
        self.stdout, self.stdin = BytesIO(stdout), BytesIO()
        self.ended = threading.Event()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def poll(self):
        return 0 if self.ended.is_set() else None

    def wait(self, timeout=None):
        self.ended.set()
        return 0

    def terminate(self):
        self.ended.set()


def fake_account(cli="cli", signed_in=(True,)):
    answers = list(signed_in)
    return Account(find=lambda: cli,
                   signed_in=lambda _cli: answers.pop(0) if len(answers) > 1 else answers[0],
                   login=lambda found: [found, "login"], environment=lambda: {"SAFE": "1"},
                   serves=(("claude_code", "sonnet"), ("claude_code_opus", "opus")))


class ConnectorTests(TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        self.connector = Connector(PROJECT, DOCKER, self.state)
        self.connector.container = CONTAINER
        self.served = []
        self.serve_result = 1

        def serve(provider, cli, model, container, docker, started):
            proc = FakeProc()
            self.served.append((provider, cli, model, container, proc))
            started(proc)
            proc.ended.wait(5)
            return self.serve_result
        patcher = patch("connector_host.serve_provider", side_effect=serve)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(lambda: [self.connector.drop(a, "off") for a in ("codex", "claude")])

    def use(self, **accounts):
        patcher = patch.dict(host.ACCOUNT_SPECS, accounts)
        patcher.start()
        self.addCleanup(patcher.stop)

    def saved(self):
        return json.loads((self.state / host.STATE_FILE).read_text())["accounts"]

    def test_connect_opens_sign_in_window_then_serves_sonnet_and_opus(self):
        self.use(claude=fake_account(signed_in=(False, True)))
        login = FakeProc()
        with patch("connector_host.subprocess.Popen", return_value=login) as popen:
            self.connector.apply("connect", "claude")
            self.assertTrue(wait_for(lambda: len(self.served) == 2))
        popen.assert_called_once_with(["cli", "login"], env={"SAFE": "1"}, creationflags=host.NEW_CONSOLE)
        self.assertEqual(self.connector.report()["claude"], "on")
        self.assertEqual(sorted((p, m, c) for p, _, m, c, _ in self.served),
                         [("claude_code", "sonnet", CONTAINER), ("claude_code_opus", "opus", CONTAINER)])
        self.assertEqual(self.saved(), ["claude"])

        self.connector.apply("disconnect", "claude")
        self.assertTrue(all(proc.ended.is_set() for *_, proc in self.served))
        self.assertEqual(self.connector.report()["claude"], "off")
        self.assertEqual(self.saved(), [])
        time.sleep(0.3)
        self.assertEqual(len(self.served), 2, "a disconnected account must not reconnect")

    def test_signed_in_cli_connects_without_a_window(self):
        self.use(claude=fake_account(signed_in=(True,)))
        with patch("connector_host.subprocess.Popen") as popen:
            self.connector.apply("connect", "claude")
            self.assertTrue(wait_for(lambda: len(self.served) == 2))
            popen.assert_not_called()

    def test_missing_cli_is_reported_without_running_anything(self):
        self.use(codex=fake_account(cli=None))
        with patch("connector_host.subprocess.Popen") as popen:
            self.connector.apply("connect", "codex")
            self.assertTrue(wait_for(lambda: self.connector.report()["codex"] == "needs_cli"))
            popen.assert_not_called()
        self.assertEqual(self.served, [])

    def test_unfinished_sign_in_is_reported(self):
        self.use(codex=fake_account(signed_in=(False,)))
        with patch("connector_host.subprocess.Popen", return_value=FakeProc()):
            self.connector.apply("connect", "codex")
            self.assertTrue(wait_for(lambda: self.connector.report()["codex"] == "signed_out"))
        self.assertEqual(self.served, [])

    def test_cancel_closes_the_sign_in_window(self):
        self.use(codex=fake_account(signed_in=(False,)))
        login = FakeProc()
        login.wait = lambda timeout=None: login.ended.wait(5)
        with patch("connector_host.subprocess.Popen", return_value=login):
            self.connector.apply("connect", "codex")
            self.assertTrue(wait_for(lambda: self.connector.report()["codex"] == "signing_in"))
            self.assertTrue(wait_for(lambda: "codex" in self.connector.logins))
            self.connector.apply("disconnect", "codex")
            self.assertTrue(login.ended.is_set())
        time.sleep(0.1)
        self.assertEqual(self.connector.report()["codex"], "off")

    def test_repeated_connect_clicks_open_one_window(self):
        self.use(codex=fake_account(signed_in=(False,)))
        login = FakeProc()
        login.wait = lambda timeout=None: login.ended.wait(5)
        with patch("connector_host.subprocess.Popen", return_value=login) as popen:
            for _ in range(3):
                self.connector.apply("connect", "codex")
            self.assertTrue(wait_for(lambda: "codex" in self.connector.logins))
            time.sleep(0.1)
            self.assertEqual(popen.call_count, 1)
            self.connector.apply("disconnect", "codex")

    def test_restart_restores_choices_without_opening_sign_in(self):
        (self.state / host.STATE_FILE).write_text(json.dumps({"accounts": ["claude", "unknown"]}))
        self.use(claude=fake_account(signed_in=(False,)), codex=fake_account(signed_in=(True,)))
        with patch("connector_host.subprocess.Popen") as popen:
            self.connector.restore()
            self.assertTrue(wait_for(lambda: self.connector.report()["claude"] == "signed_out"))
            popen.assert_not_called()
        self.assertEqual(self.connector.report()["codex"], "off", "only saved accounts reconnect")

    def test_first_run_adopts_only_cli_sessions_already_signed_in(self):
        self.use(codex=fake_account(signed_in=(True,)), claude=fake_account(cli=None))
        with patch("connector_host.subprocess.Popen") as popen:
            self.connector.restore()
            self.assertTrue(wait_for(lambda: self.connector.report() == {"codex": "on", "claude": "off"}))
            popen.assert_not_called()
        self.assertEqual(self.saved(), ["codex"])

    def test_sign_out_while_serving_stops_and_reports(self):
        self.use(claude=fake_account(signed_in=(True,)))
        self.serve_result = 4
        self.connector.apply("connect", "claude")
        self.assertTrue(wait_for(lambda: len(self.served) >= 1))
        for *_, proc in self.served:
            proc.terminate()
        self.assertTrue(wait_for(lambda: self.connector.report()["claude"] == "signed_out"))
        self.assertTrue(wait_for(lambda: all(proc.ended.is_set() for *_, proc in self.served)))


class ControlStreamTests(TestCase):
    def test_only_fixed_commands_are_applied_and_each_gets_a_report(self):
        connector = Connector(PROJECT, DOCKER, "unused")
        lines = b'"status"\n{"op":"connect","account":"codex"}\n{"op":"run","account":"codex"}\n"status"\n'
        proc = FakeProc(lines)
        with patch("connector_host.subprocess.Popen", return_value=proc) as popen, \
                patch.object(connector, "apply") as apply:
            with self.assertRaises(ValueError):
                connector.control(CONTAINER)
        self.assertEqual(popen.call_args.args[0], [*DOCKER, "exec", "-i", CONTAINER, "python", "-m", "connector_link"])
        apply.assert_called_once_with("connect", "codex")
        replies = proc.stdin.getvalue().splitlines()
        self.assertEqual(len(replies), 2)
        for reply in replies:
            validate_report(json.loads(reply))
        self.assertTrue(proc.ended.is_set())


class DiscoveryTests(TestCase):
    def test_only_inspected_broker_in_this_checkout_is_used(self):
        rows = [f"{'b'*64}|{PROJECT}-other", f"partial|{PROJECT}", f"{CONTAINER}|{PROJECT.lower()}"]
        with patch("connector_host.subprocess.run", return_value=CompletedProcess([], 0, "\n".join(rows))) as run:
            self.assertEqual(host.running_broker(DOCKER, PROJECT), CONTAINER)
            self.assertIsNone(host.running_broker(DOCKER, PROJECT + "-missing"))
            self.assertIn("label=com.docker.compose.service=review-broker", run.call_args.args[0])

    def test_no_broker_waits_for_a_docker_event_and_never_starts_docker(self):
        connector = Connector(PROJECT, DOCKER, "unused")
        with patch("connector_host.running_broker", return_value=None), \
                patch("connector_host.wait_for_start", return_value=True) as wait, \
                patch("connector_host.time.time", return_value=123.9), \
                patch.object(connector, "control") as control:
            self.assertLess(connector.step(), 1)
            wait.assert_called_once_with(DOCKER, 123)
            control.assert_not_called()
        self.assertIsNone(connector.container)

    def test_found_broker_is_shared_with_serving_and_control(self):
        connector = Connector(PROJECT, DOCKER, "unused")
        with patch("connector_host.running_broker", return_value=CONTAINER), \
                patch.object(connector, "control", side_effect=OSError) as control:
            self.assertEqual(connector.step(), 15)
            control.assert_called_once_with(CONTAINER)
        self.assertEqual(connector.container, CONTAINER)
