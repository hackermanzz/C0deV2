"""Exercise both provider adapters through their real Unix HTTP boundary."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
from socketserver import ThreadingUnixStreamServer
from threading import Thread
from unittest import TestCase
from unittest.mock import patch

from codevisor.review.automatic_review import _unix_json, provider_options
from codevisor.review.review_broker import ReviewBroker, configured_providers
from codevisor.review.codex_link import LinkHandler, send_request


FACTS = [{"id": 1, "kind": "input", "category": "headers", "rule": "server_header"},
         {"id": 2, "kind": "control", "shape": "project_return", "operation": "escape"}]
RESPONSE = {"record_1": {"focus": "entry_boundary", "check": "syntax"},
            "record_2": {"focus": "custom", "check": "encoding"}}


class ReviewBrokerTests(TestCase):
    def test_both_adapters_receive_only_validated_facts(self):
        with TemporaryDirectory() as temporary:
            path = str(Path(temporary) / "review.sock")
            address = str(Path(temporary) / "host.sock")

            def request(payload, **kwargs):
                return send_request(payload, address=address, **kwargs)

            with ThreadingUnixStreamServer(address, LinkHandler) as host, patch("codevisor.review.review_broker.send_request", request), \
                    ReviewBroker(path) as broker, patch.dict("os.environ", {
                "CODEVISOR_CLOUD_SOCKET": path,
                "ANTHROPIC_API_KEY": "fixture-anthropic", "CODEVISOR_CLAUDE_MODEL": "claude-fixture",
            }):
                host.models = [{"id": "codex-fixture", "label": "Fixture"}, {"id": "codex-second", "label": "Second"}]
                host.exchange = None  # replaced below
                link = Thread(target=host.serve_forever, daemon=True)
                link.start()
                runner = Thread(target=broker.serve_forever, daemon=True)
                runner.start()
                try:
                    options = {option["id"]: option["model"] for option in provider_options()}
                    self.assertEqual(options, {"local": None, "codex:codex-fixture": "codex-fixture",
                                               "codex:codex-second": "codex-second", "claude:claude-fixture": "claude-fixture",
                                               "claude_code": None, "off": "Static"})
                    output = json.dumps(RESPONSE)
                    claude = {"content": [{"type": "text", "text": output}]}
                    with patch.object(host, "exchange", return_value=RESPONSE) as exchange, \
                            patch("codevisor.review.review_broker._post", return_value=claude) as outbound:
                        for provider in ("codex", "claude"):
                            self.assertEqual(_unix_json(path, f"/review/{provider}", FACTS), RESPONSE)
                        with self.assertRaises(ValueError):
                            _unix_json(path, "/review/codex", [{**FACTS[0], "path": "private.php"}])
                        with self.assertRaises(ValueError):
                            _unix_json(path, "/review/codex", FACTS, expected_model="different-model")
                        exchange.assert_called_once_with({"model": "codex-fixture", "facts": FACTS})
                        self.assertEqual(_unix_json(path, "/review/codex", FACTS, expected_model="codex-second"), RESPONSE)
                        exchange.assert_called_with({"model": "codex-second", "facts": FACTS})
                        exchange.return_value = {"record_9": RESPONSE["record_1"]}
                        with self.assertRaises(ValueError):
                            _unix_json(path, "/review/codex", FACTS)
                    self.assertEqual(outbound.call_count, 1)
                    (domain, route, payload, headers), _ = outbound.call_args_list[0]
                    self.assertEqual((domain, route, payload["model"]), ("api.anthropic.com", "/v1/messages", "claude-fixture"))
                    self.assertEqual(json.loads(payload["messages"][0]["content"]), FACTS)
                    self.assertEqual(headers["x-api-key"], "fixture-anthropic")
                    self.assertNotIn("tools", payload)
                finally:
                    host.shutdown()
                    link.join()
                    broker.shutdown()
                    runner.join()

    def test_disconnected_host_never_falls_back_to_an_openai_key(self):
        with patch("codevisor.review.review_broker.send_request", side_effect=ConnectionRefusedError), patch.dict("os.environ", {
            "OPENAI_API_KEY": "unused-test-key", "CODEVISOR_CODEX_MODEL": "unused-model",
        }):
            self.assertNotIn("codex", configured_providers())
