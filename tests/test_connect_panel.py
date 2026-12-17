"""The Studio home guides the owner through connecting ChatGPT and Claude."""

from unittest import TestCase
from unittest.mock import patch

import app as flask_app


def options(**models):
    ids = ("local", "off", "codex", "claude", "claude_code", "claude_code_opus")
    return [{"id": key, "label": key, "model": models.get(key)} for key in ids]


class ConnectPanelTests(TestCase):
    def page(self, **models):
        with patch("app.provider_options", return_value=options(**models)):
            with flask_app.app.test_client() as client:
                return client.get("/").get_data(as_text=True)

    def test_unconnected_accounts_show_host_commands(self):
        html = self.page()
        for text in ("codex login", "Codex-Autoconnect.ps1", "claude auth login",
                     "Connect-Claude.cmd", "Connect-Claude-Opus.cmd", "Not connected"):
            self.assertIn(text, html)

    def test_connected_account_is_marked(self):
        html = self.page(codex="gpt-test")
        self.assertIn("Connected · gpt-test", html)

    def test_panel_has_no_credential_fields(self):
        html = self.page()
        section = html[html.index('id="connect-accounts"'):html.index("connect_panel.js")]
        self.assertNotIn("<input", section)
        self.assertNotIn("<form", section)
