"""Exercise Codex sign-in checks, process arguments and result validation without real credentials."""

import json
from subprocess import CompletedProcess, TimeoutExpired
from unittest import TestCase
from unittest.mock import patch

from codevisor.review.connect_codex import classify
from codevisor.review.review_protocol import MAX_BYTES, response_schema


FACTS = [{"id": 1, "kind": "input", "category": "headers", "rule": "server_header", "handling": "unseen"},
         {"id": 2, "kind": "control", "shape": "php_name", "operation": "filter_transform"}]
RESPONSE = {"record_1": {"focus": "entry_boundary", "check": "syntax", "followup": "trace_use"},
            "record_2": {"focus": "builtin", "check": "sanitization"}}


class CodexLoginTests(TestCase):
    @patch("codevisor.review.connect_codex.subprocess.run")
    def test_wrong_login_or_untrusted_fields_do_not_start_review(self, run):
        for payload in ([], [{**FACTS[0], "source": "<?php"}], [{**FACTS[0], "rule": "extra"}]):
            with self.assertRaises(ValueError):
                classify("codex", "test", payload)
        run.assert_not_called()
        for status in (b"Logged in using an API key", b"Not logged in"):
            run.return_value = CompletedProcess([], 0, b"", status)
            with self.assertRaises(ValueError):
                classify("codex", "test", FACTS)
        self.assertEqual([call.args[0] for call in run.call_args_list], [["codex", "login", "status"]] * 2)

    def test_exec_uses_chatgpt_only_and_a_temporary_schema(self):
        def run(command, **kwargs):
            for name in ("OPENAI_API_KEY", "CODEX_API_KEY", "CODEX_ACCESS_TOKEN", "CODEVISOR_SECRET_KEY"):
                self.assertNotIn(name, kwargs["env"])
            if command[1] == "login":
                return CompletedProcess([], 0, b"", b"Logged in using ChatGPT\n")
            self.assertEqual(command[:4], ["codex", "exec", "--model", "test"])
            self.assertEqual(command[command.index("--sandbox") + 1], "read-only")
            for flag in ("--ephemeral", "--ignore-user-config", 'forced_login_method="chatgpt"', "shell_tool"):
                self.assertIn(flag, command)
            self.assertEqual(json.loads(kwargs["input"].splitlines()[-1]), FACTS)
            root = kwargs["cwd"]
            self.assertEqual([p.name for p in root.iterdir()], ["schema.json"])
            self.assertEqual(json.loads((root / "schema.json").read_text()), response_schema(FACTS))
            (root / "result.json").write_bytes(output)

        with patch.dict("os.environ", {"OPENAI_API_KEY": "unused", "CODEX_API_KEY": "unused",
                                      "CODEX_ACCESS_TOKEN": "unused", "CODEVISOR_SECRET_KEY": "unused"}), \
                patch("codevisor.review.connect_codex.subprocess.run", side_effect=run) as command:
            output = json.dumps(RESPONSE).encode()
            self.assertEqual(classify("codex", "test", FACTS), RESPONSE)
            self.assertFalse(command.call_args.kwargs["cwd"].exists())
            for output in (b"not JSON", b"{" + b" " * MAX_BYTES + b"}", b'{"record_2": {}}'):
                with self.assertRaises(ValueError):
                    classify("codex", "test", FACTS)
            command.side_effect = [CompletedProcess([], 0, b"Logged in using ChatGPT", b""), TimeoutExpired("codex", 10)]
            with self.assertRaises(TimeoutExpired):
                classify("codex", "test", FACTS)
            self.assertFalse(command.call_args.kwargs["cwd"].exists())
