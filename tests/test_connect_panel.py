"""Studio's Connect accounts panel: one-click Connect for ChatGPT and Claude, no host commands."""

import os
from unittest import TestCase
from unittest.mock import patch

from lxml import html

from codevisor.web import app as flask_app


def options(**models):
    """Review choices; each keyword is a provider with its connected model names."""
    choices = []
    for key in ("local", "off", "codex", "claude", "claude_code"):
        choices += [{"id": f"{key}:{model}", "label": model.title(), "model": model} for model in models.get(key, ())] \
            or [{"id": key, "label": key, "model": None}]
    return choices


READY = {"codex": {"state": "off"}, "claude": {"state": "signing_in"}}


class ConnectPanelTests(TestCase):
    def setUp(self):
        # The accounts service is configured; each test chooses whether it answers.
        self.patches = [patch("codevisor.web.app.provider_options", return_value=options()),
                        patch("codevisor.web.app.account_request", return_value=None),
                        patch.dict(os.environ, CODEVISOR_ACCOUNT_SOCKET="/run/account-control/login.sock")]
        self.provider_options, self.report, _ = (p.start() for p in self.patches)
        for item in self.patches:
            self.addCleanup(item.stop)

    def page(self):
        with flask_app.app.test_client() as client:
            text = client.get("/").get_data(as_text=True)
        return text[text.index('id="connect-accounts"'):text.index("connect_panel.js")]

    def token(self, client):
        client.get("/")
        with client.session_transaction() as session:
            return session["request_token"]

    def test_missing_service_explains_recovery_without_host_scripts(self):
        section = self.page()
        self.assertNotIn(".cmd", section)
        self.assertIn("accounts service", section)
        self.assertIn('data-connector="missing"', section)
        self.assertEqual(section.count("data-connect-action disabled"), 2)
        for command in ("codex login", "claude auth login", "Connect-Claude.cmd", "Codex-Autoconnect.ps1", "data-copy"):
            self.assertNotIn(command, section)

    def test_ready_connector_hides_setup_and_shows_each_account_state(self):
        self.report.return_value = READY
        section = self.page()
        self.assertIn('data-connect-setup hidden', section)
        self.assertIn('data-account="codex" data-state="off"', section)
        self.assertIn('data-account="claude" data-state="signing_in"', section)
        self.assertNotIn("data-connect-action disabled", section)
        self.assertIn(">Connect</button>", section)

    def test_connected_account_shows_its_model_count_with_disconnect(self):
        self.report.return_value = READY
        self.provider_options.return_value = options(claude_code=("claude-a", "claude-b"), codex=("gpt-a",))
        section = self.page()
        self.assertIn("Connected · 2 models<", section)
        self.assertIn("Connected · 1 model<", section)
        self.assertIn(">Disconnect</button>", section)

    def test_status_reports_states_and_models(self):
        self.report.return_value = READY
        self.provider_options.return_value = options(codex=("gpt-test",))
        with flask_app.app.test_client() as client:
            data = client.get("/connect/status").get_json()
        self.assertEqual(data, {"connector": True, "managed": True, "accounts": {
            "codex": {"state": "off", "providers": {
                "codex": [{"id": "codex:gpt-test", "label": "Gpt-Test", "model": "gpt-test"}]}},
            "claude": {"state": "signing_in", "providers": {"claude_code": []}}}})

    def test_picker_lists_every_model_of_each_account(self):
        self.provider_options.return_value = options(codex=("gpt-a", "gpt-b"), claude_code=("claude-a", "claude-b"))
        with flask_app.app.test_client() as client:
            page = html.fromstring(client.get("/").data)
        groups = {group.get("data-provider"): [option.get("value") for option in group.findall("option")]
                  for group in page.xpath("//select[@name='review_provider']/optgroup")}
        self.assertEqual(groups, {"codex": ["codex:gpt-a", "codex:gpt-b"],
                                  "claude_code": ["claude_code:claude-a", "claude_code:claude-b"]})

    def test_connect_needs_the_page_request_token(self):
        with flask_app.app.test_client() as client:
            client.get("/")
            self.report.reset_mock()
            self.assertEqual(client.post("/connect/claude/connect").status_code, 403)
            self.assertEqual(client.post("/connect/claude/connect",
                                         headers={"X-Codevisor-Request-Token": "x" * 64}).status_code, 403)
            self.report.assert_not_called()

    def test_connect_forwards_only_fixed_accounts_and_operations(self):
        self.report.return_value = READY
        with flask_app.app.test_client() as client:
            headers = {"X-Codevisor-Request-Token": self.token(client)}
            self.report.reset_mock()
            response = client.post("/connect/claude/connect", headers=headers)
            self.assertEqual(response.status_code, 202)
            self.assertIn("accounts", response.get_json())
            self.assertEqual(client.post("/connect/codex/disconnect", headers=headers).status_code, 202)
            for path in ("/connect/gemini/connect", "/connect/claude/login", "/connect/claude/connect/now"):
                self.assertEqual(client.post(path, headers=headers).status_code, 404, path)
            self.assertEqual([(c.args[1], c.kwargs) for c in self.report.call_args_list],
                             [("connect", {"account": "claude"}), ("disconnect", {"account": "codex"})])

    def test_connect_without_accounts_service_returns_503(self):
        with flask_app.app.test_client() as client:
            response = client.post("/connect/codex/connect", headers={"X-Codevisor-Request-Token": self.token(client)})
            self.assertEqual(response.status_code, 503)

    def test_model_picker_points_to_connect_panel_instead_of_commands(self):
        with flask_app.app.test_client() as client:
            text = client.get("/").get_data(as_text=True)
        picker = text[text.index('class="upload-review-choice"'):text.index('id="connect-accounts"')]
        self.assertIn("#connect-accounts", picker)
        for command in ("codex login status", "claude auth login", "Connect-Claude", "connect_claude.py"):
            self.assertNotIn(command, picker)
