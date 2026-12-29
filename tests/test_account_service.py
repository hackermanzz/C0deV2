"""Fresh Docker account connections through Flask and real sockets with fake provider CLIs."""

from functools import partial
import os
from pathlib import Path
from socketserver import ThreadingUnixStreamServer
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from unittest import TestCase
from unittest.mock import patch

from codevisor.review import account_service as service
from codevisor.web.app import app
from codevisor.review.automatic_review import _unix_json
from codevisor.review.claude_link import send_request as send_claude_request
from codevisor.review.codex_link import send_request
from codevisor.review.review_broker import ReviewBroker


LINK = "https://claude.ai/oauth/authorize?fixture"
CODE = "return123#state123"
DEVICE = "https://auth.openai.com/codex/device\n    \033[94mABCD-12345\033[0m\n"
FACTS = [{"id": 1, "kind": "input", "category": "headers", "rule": "server_header"}]
CODEX_MODELS = [{"id": "gpt-a", "label": "A"}, {"id": "gpt-b", "label": "B"}]
CLAUDE_MODELS = [{"id": "claude-a", "label": "A"}, {"id": "claude-b", "label": "B"}, {"id": "claude-c", "label": "C"}]
ANSWER = {"record_1": {"focus": "entry_boundary", "check": "syntax"}}


class DockerAccountTests(TestCase):
    def serve(self, server):
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()

    def setUp(self):
        self.home = self.enterContext(TemporaryDirectory())
        control = self.home + "/control.sock"
        self.broker = self.home + "/broker.sock"
        self.enterContext(patch.dict(os.environ, CODEVISOR_ACCOUNT_SOCKET=control,
                                    CODEVISOR_CLOUD_SOCKET=self.broker))
        self.accounts = {key: service.Account(key, self.home) for key in service.ACCOUNTS}
        self.enterContext(patch("codevisor.review.account_service.Account.signed_in",
                                lambda account: (Path(self.home) / account.name).exists()))
        self.codex_models = self.enterContext(patch("codevisor.review.connect_codex.list_models", return_value=CODEX_MODELS))
        self.claude_models = self.enterContext(patch("codevisor.review.connect_claude.list_models",
                                                     return_value=CLAUDE_MODELS))
        # claude-b is outside the plan; the check of claude-c gives no certain result.
        self.access = self.enterContext(patch("codevisor.review.connect_claude.check_access",
                                              side_effect=lambda cli, model: {"claude-a": True, "claude-b": False}.get(model)))
        self.enterContext(patch.dict(service.COMMANDS, {
            "claude": [sys.executable, "-c", f"print({LINK!r}, flush=True); assert input() == {CODE!r}; "
                       f"open({self.home + '/claude'!r}, 'w').close()"],
            "codex": [sys.executable, "-c", f"print({DEVICE!r}, flush=True); import time; time.sleep(30)"],
        }))
        server = ThreadingUnixStreamServer(control, service.Control)
        server.accounts = self.accounts
        self.serve(server)
        paths = {}
        for name, account in self.accounts.items():
            for provider in service.ACCOUNT_PROVIDERS[name]:
                paths[provider] = self.home + "/" + provider + ".sock"
                self.serve(service.ModelSocket(account, provider, paths[provider]))
        self.enterContext(patch("codevisor.review.review_broker.send_request", partial(send_request, address=paths.pop("codex"))))
        self.enterContext(patch("codevisor.review.review_broker.send_claude_request",
                                partial(send_claude_request, address=paths.pop("claude_code"))))
        self.serve(ReviewBroker(self.broker))
        self.owner, self.other = app.test_client(), app.test_client()
        for client in (self.owner, self.other):
            page = client.get("/").get_data(as_text=True)
            self.assertIn("data-return-code", page)
            self.assertNotIn(".cmd", page)
            self.assertNotIn("data-connect-action disabled", page)
        for account in self.accounts.values():
            self.addCleanup(lambda a=account: a.action(a.owner, "disconnect", {}))

    def post(self, path, data=None, client=None):
        client = client or self.owner
        with client.session_transaction() as session:
            token = session["request_token"]
        return client.post("/connect/" + path, headers={"X-Codevisor-Request-Token": token}, json=data)

    def wait(self, name, state):
        for _ in range(100):
            response = self.owner.get("/connect/status")
            self.assertEqual(response.headers["Cache-Control"], "no-store")
            info = response.json["accounts"][name]
            if info["state"] == state:
                return info
            time.sleep(0.02)
        self.fail(f"Expected {state}, got {info['state']}")

    def test_prompt_parsing_limits_output_to_official_links(self):
        self.assertIsNone(service.prompt_for("claude", b"https://claude.ai.other/oauth/authorize?x\n"))
        self.assertIsNone(service.prompt_for("claude", LINK.encode()))
        self.assertIsNone(service.prompt_for("codex", b"https://unrelated.example/\nABCD-12345\n"))
        self.assertEqual(service.prompt_for("claude", (LINK + "\nprivate").encode()), {"url": LINK})

    def test_claude_code_is_single_use_session_bound_and_enables_the_models_of_the_plan(self):
        self.assertEqual(self.post("claude/connect").status_code, 202)
        prompt = self.wait("claude", "signing_in")["login"]
        self.assertEqual(prompt["url"], LINK)
        self.assertNotIn(LINK, self.other.get("/connect/status").get_data(as_text=True))
        data = {"attempt": prompt["attempt"], "code": CODE}
        self.assertEqual(self.owner.post("/connect/claude/code", json=data).status_code, 403)
        self.assertEqual(self.post("claude/code", data, self.other).status_code, 503)
        self.assertEqual(self.post("claude/code", dict(data, code="line\nbreak")).status_code, 400)
        self.assertEqual(self.post("claude/code", dict(data, attempt="a"*32)).status_code, 503)
        self.assertEqual(self.post("claude/code", data).status_code, 202)
        info = self.wait("claude", "on")
        self.assertNotIn("login", info)
        self.assertEqual([item["id"] for item in info["providers"]["claude_code"]],
                         ["claude_code:claude-a", "claude_code:claude-c"])
        self.assertEqual(self.post("claude/code", data).status_code, 503)
        with patch("codevisor.review.connect_claude.classify", return_value=ANSWER) as classify:
            for model in ("claude-a", "claude-c"):
                self.assertEqual(_unix_json(self.broker, "/review/claude_code", FACTS, expected_model=model), ANSWER)
                classify.assert_called_with("claude", model, FACTS)
            with self.assertRaises(ValueError):
                _unix_json(self.broker, "/review/claude_code", FACTS, expected_model="claude-b")

    def connect_claude(self):
        (Path(self.home) / "claude").touch()
        self.post("claude/connect")
        return self.wait("claude", "on")

    def test_each_claude_model_is_checked_once_per_connection(self):
        self.connect_claude()
        self.assertEqual(sorted(call.args[1] for call in self.access.call_args_list), ["claude-a", "claude-b", "claude-c"])
        self.access.reset_mock()
        account = self.accounts["claude"]
        self.claude_models.return_value = [*CLAUDE_MODELS, {"id": "claude-new", "label": "New"}]
        account.refresh_models()
        # Known results stay. Only the uncertain model and the new model are checked.
        self.assertEqual(sorted(call.args[1] for call in self.access.call_args_list), ["claude-c", "claude-new"])
        self.assertEqual([item["id"] for item in account.models], ["claude-a", "claude-c", "claude-new"])
        self.claude_models.side_effect = ValueError
        account.refresh_models()
        self.assertEqual(len(account.models), 3)
        self.claude_models.side_effect = None
        self.access.reset_mock()
        self.post("claude/disconnect")
        self.wait("claude", "off")
        account.refresh_models()
        self.access.assert_not_called()
        self.connect_claude()
        self.assertEqual(self.access.call_count, 4)

    def test_signed_in_account_without_a_model_list_can_try_again(self):
        self.claude_models.side_effect = ValueError
        (Path(self.home) / "claude").touch()
        self.post("claude/connect")
        self.assertEqual(self.wait("claude", "no_models")["providers"], {"claude_code": []})
        self.claude_models.side_effect = None
        self.connect_claude()

    def test_device_code_cancel_then_reconnect_restore_and_disconnect(self):
        self.post("codex/connect")
        prompt = self.wait("codex", "signing_in")["login"]
        self.assertEqual(prompt["device_code"], "ABCD-12345")
        self.assertEqual(self.post("codex/connect").json["accounts"]["codex"]["login"], prompt)
        self.assertEqual(self.post("codex/disconnect", client=self.other).status_code, 503)
        self.assertEqual(self.post("codex/code", {}).status_code, 404)
        self.post("codex/disconnect")
        self.assertNotIn("login", self.wait("codex", "off"))
        (Path(self.home) / "codex").touch()
        self.post("codex/connect")
        self.assertEqual([item["model"] for item in self.wait("codex", "on")["providers"]["codex"]], ["gpt-a", "gpt-b"])
        with patch("codevisor.review.connect_codex.classify", return_value=ANSWER):
            self.assertEqual(_unix_json(self.broker, "/review/codex", FACTS, expected_model="gpt-b"), ANSWER)
        restored = service.Account("codex", self.home)
        self.assertTrue(restored.marker.exists())
        restored.action(None, "restore", {})
        for _ in range(50):
            if restored.state != "starting":
                break
            time.sleep(0.01)
        self.assertEqual(restored.state, "on")
        self.post("codex/disconnect")
        self.assertFalse(restored.marker.exists())
        self.assertEqual(self.wait("codex", "off")["providers"], {"codex": []})

    def test_failed_or_expired_login_does_not_enable_any_model(self):
        with patch.dict(service.COMMANDS, codex=[sys.executable, "-c", "pass"]):
            self.post("codex/connect")
            self.assertEqual(self.wait("codex", "signed_out")["providers"], {"codex": []})
        with patch("codevisor.review.account_service.LOGIN_SECONDS", 0):
            self.post("codex/connect")
            self.assertEqual(self.wait("codex", "signed_out")["providers"], {"codex": []})
        self.assertFalse(self.accounts["codex"].marker.exists())

    def test_missing_socket_never_falls_back_to_windows(self):
        with patch.dict(os.environ, CODEVISOR_ACCOUNT_SOCKET=self.home + "/missing"):
            self.assertFalse(self.owner.get("/connect/status").json["connector"])
            self.assertEqual(self.post("codex/connect").status_code, 503)
