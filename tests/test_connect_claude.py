"""Accounts-service Claude Code calls against a fake `claude` executable (no real credentials, no network)."""

import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from codevisor.review import connect_claude as cc
from codevisor.review import validator_protocol as vp
from codevisor.review.review_protocol import SYSTEM, response_schema
from codevisor.review.summary_protocol import SUMMARY_SYSTEM, build_summary_input, summary_schema
from codevisor.sandbox import confirm_protocol as cp
from codevisor.sandbox.confirm_protocol import SPEC_SYSTEM, spec_prompt, spec_schema
from codevisor.review.triage_protocol import ALLOWED_TOOLS, TRIAGE_SYSTEM, verdict_schema

FAKE = r'''
import json, os, sys, time
base = os.environ["FAKE_CLAUDE_DIR"]
scenario = json.load(open(os.path.join(base, "scenario.json")))
args = sys.argv[1:]
if args[:2] == ["auth", "status"]:
    sys.stdout.write(json.dumps(scenario["login"]))
    sys.exit(0)
stdin = sys.stdin.read()
mcp = None
if "--mcp-config" in args:
    mcp = json.load(open(args[args.index("--mcp-config") + 1]))
    bundle = open(mcp["mcpServers"]["codevisor"]["args"][-1]).read()
else:
    bundle = None
with open(os.path.join(base, "calls.jsonl"), "a") as log:
    log.write(json.dumps({"argv": args, "env": sorted(os.environ), "stdin": stdin, "cwd": os.getcwd(),
                          "mcp": mcp, "bundle": bundle}) + "\n")
if scenario.get("sleep"):
    time.sleep(scenario["sleep"])
    open(os.path.join(base, "finished"), "w").write("x")
sys.stdout.write(scenario["output"] if isinstance(scenario["output"], str) else json.dumps(scenario["output"]))
'''

FACTS = [{"id": 1, "kind": "input", "category": "headers", "rule": "server_header"},
         {"id": 2, "kind": "control", "shape": "project_return", "operation": "escape"}]
REVIEWS = {"record_1": {"focus": "entry_boundary", "check": "syntax"},
           "record_2": {"focus": "custom", "check": "encoding"}}
FID = "F" + "ab" * 8
BUNDLE = {"schema": 1, "finding": {"id": FID},
          "files": {"a.php": {"sha256": "0" * 64, "text": "<?php\necho $_GET['a'];\n", "lines": 2,
                              "partial": False, "windows": []}},
          "functions": [], "calls": [], "guards": [], "entries": [], "limitations": [], "truncated": False}
VERDICT = {"finding_id": FID, "verdict": "needs_human", "confidence": "low", "summary": "Unclear.",
           "reasons": ["No guard seen."], "evidence": [{"path": "a.php", "start_line": 2, "end_line": 2, "note": "x"}],
           "check_first": "Open a.php.", "fp_cause": None}
LOGGED_IN = {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty"}


def envelope(payload, **extra):
    return {"type": "result", "subtype": "success", "is_error": False, "result": "done",
            "structured_output": payload, "num_turns": 4, "duration_ms": 4321, **extra}


class FakeClaude:
    def __init__(self, test, login=LOGGED_IN, output=None, sleep=0):
        self.folder = TemporaryDirectory()
        test.addCleanup(self.folder.cleanup)
        self.dir = Path(self.folder.name)
        (self.dir / "fake_claude.py").write_text(FAKE, encoding="utf-8")
        self.set(login=login, output=output, sleep=sleep)
        self.cli = [sys.executable, str(self.dir / "fake_claude.py")]
        patcher = patch.dict(os.environ, {"FAKE_CLAUDE_DIR": str(self.dir)})
        patcher.start()
        test.addCleanup(patcher.stop)

    def set(self, login=LOGGED_IN, output=None, sleep=0):
        (self.dir / "scenario.json").write_text(json.dumps({"login": login, "output": output, "sleep": sleep}))

    def calls(self):
        path = self.dir / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def flag(args, name):
    return args[args.index(name) + 1]


def flag_values(args, name):
    values = []
    for item in args[args.index(name) + 1:]:
        if item.startswith("--"):
            break
        values.append(item)
    return values


def listing(*entries):
    """`claude -p` stream output with the reply to an initialize request."""
    reply = {"type": "control_response", "response": {"subtype": "success", "response": {"models": list(entries)}}}
    return json.dumps({"type": "system"}) + "\n" + json.dumps(reply) + "\n"


class ModelListTests(unittest.TestCase):
    def test_list_has_each_model_once_with_sonnet_first(self):
        fake = FakeClaude(self, output=listing(
            {"value": "default", "resolvedModel": "claude-opus-9", "displayName": "Default (recommended)"},
            {"value": "opus", "resolvedModel": "claude-opus-9", "displayName": "Opus 9"},
            {"value": "sonnet", "resolvedModel": "claude-sonnet-9", "displayName": "Sonnet 9"},
            {"value": "claude-haiku-8", "displayName": "Haiku 8"},
            {"value": "cc-update-required-1", "displayName": "Opus 10 (disabled)", "disabled": True},
            {"value": "--bad", "displayName": "Bad"}))
        self.assertEqual(cc.list_models(fake.cli), [
            {"id": "claude-sonnet-9", "label": "Sonnet 9"}, {"id": "claude-opus-9", "label": "Opus 9"},
            {"id": "claude-haiku-8", "label": "Haiku 8"}])
        call, = fake.calls()
        self.assertEqual(json.loads(call["stdin"])["request"], {"subtype": "initialize"})  # no prompt, so no model request

    def test_a_list_without_a_usable_model_is_an_error(self):
        fake = FakeClaude(self, output=listing({"value": "x", "displayName": "X", "disabled": True}))
        with self.assertRaises(ValueError):
            cc.list_models(fake.cli)

    def test_access_check_excludes_only_models_outside_the_plan(self):
        fake = FakeClaude(self)
        limit = "Mythos 5.2 requires usage credits. Switch to another model."
        for output, expected in (({"is_error": False, "result": "ok"}, True),
                                 ({"is_error": True, "api_error_status": 429, "result": limit}, False),
                                 ({"is_error": True, "api_error_status": 404, "result": "not found"}, False),
                                 ({"is_error": True, "api_error_status": 429, "result": "Usage limit reached"}, None),
                                 ({"is_error": True, "api_error_status": 529, "result": "Overloaded"}, None),
                                 ("not json", None)):
            fake.set(output=output)
            self.assertIs(cc.check_access(fake.cli, "claude-x"), expected, output)
        self.assertEqual(flag(fake.calls()[0]["argv"], "--model"), "claude-x")


class LoginAndEnvironmentTests(unittest.TestCase):
    def test_only_the_claude_ai_login_counts(self):
        fake = FakeClaude(self)
        self.assertTrue(cc.claude_login(fake.cli))
        for login in ({"loggedIn": False, "authMethod": "none"},
                      {"loggedIn": True, "authMethod": "api_key"},
                      {"loggedIn": True, "authMethod": "console"},
                      {"loggedIn": "true", "authMethod": "claude.ai"},
                      [], "oops"):
            fake.set(login=login)
            self.assertFalse(cc.claude_login(fake.cli), login)
        self.assertFalse(cc.claude_login([sys.executable, "-c", "print('not json')"]))
        self.assertFalse(cc.claude_login(["definitely-not-a-real-claude-binary"]))

    def test_unavailable_login_runs_no_model_request(self):
        fake = FakeClaude(self, login={"loggedIn": True, "authMethod": "api_key"}, output=envelope(REVIEWS))
        with self.assertRaises(ValueError):
            cc.classify(fake.cli, "m", FACTS)
        with self.assertRaises(ValueError):
            cc.triage(fake.cli, "m", BUNDLE)
        self.assertEqual(fake.calls(), [])

    def test_environment_is_scrubbed_of_every_other_credential_path(self):
        polluted = {
            "ANTHROPIC_API_KEY": "k", "ANTHROPIC_AUTH_TOKEN": "t", "ANTHROPIC_BASE_URL": "https://x.invalid",
            "CLAUDE_CODE_OAUTH_TOKEN": "o", "CLAUDE_CODE_USE_BEDROCK": "1", "CLAUDE_CODE_USE_VERTEX": "1",
            "CLAUDE_CODE_SIMPLE": "1", "CLAUDECODE": "1", "CODEVISOR_SECRET_KEY": "s",
            "AWS_BEARER_TOKEN_BEDROCK": "b", "CLOUD_ML_REGION": "r", "anthropic_api_key": "lower",
            "PATH_MARKER": "keep", "CLAUDE_CONFIG_DIR": "keep",
        }
        with patch.dict(os.environ, polluted):
            env = cc.cli_environment()
        for name in polluted:
            if name not in ("PATH_MARKER", "CLAUDE_CONFIG_DIR"):
                self.assertNotIn(name, {key for key in env}, name)
        self.assertEqual(env["PATH_MARKER"], "keep")
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], "keep")

    def test_child_processes_never_see_keys(self):
        fake = FakeClaude(self, output=envelope(REVIEWS))
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": "k", "CLAUDE_CODE_USE_BEDROCK": "1",
                                     "CODEVISOR_SECRET_KEY": "s", "CLAUDE_CODE_OAUTH_TOKEN": "o"}):
            cc.classify(fake.cli, "m", FACTS)
        (call,) = fake.calls()
        for name in call["env"]:
            self.assertFalse(name.upper().startswith(("ANTHROPIC_", "CLAUDE_CODE_", "CODEVISOR_")), name)
        self.assertIn("FAKE_CLAUDE_DIR", call["env"])


class FactsTests(unittest.TestCase):
    def test_exact_flags_and_validated_result(self):
        fake = FakeClaude(self, output=envelope(REVIEWS))
        self.assertEqual(cc.classify(fake.cli, "claude-sonnet-5-5", FACTS), REVIEWS)
        (call,) = fake.calls()
        args = call["argv"]
        self.assertEqual(args[0], "-p")
        self.assertEqual(flag(args, "--output-format"), "json")
        self.assertEqual(flag(args, "--model"), "claude-sonnet-5-5")
        self.assertEqual(flag(args, "--tools"), "")
        self.assertEqual(flag(args, "--setting-sources"), "")
        self.assertEqual(flag(args, "--permission-mode"), "dontAsk")
        for name in ("--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands"):
            self.assertIn(name, args)
        for name in ("--mcp-config", "--allowedTools", "--bare", "--dangerously-skip-permissions"):
            self.assertNotIn(name, args)
        self.assertEqual(json.loads(flag(args, "--json-schema")), response_schema(FACTS))
        self.assertTrue(flag(args, "--system-prompt").startswith(SYSTEM))
        self.assertEqual(json.loads(call["stdin"]), FACTS)
        self.assertIsNone(call["mcp"])
        self.assertNotEqual(Path(call["cwd"]).resolve(), Path.cwd().resolve())
        self.assertFalse(Path(call["cwd"]).exists())

    def test_invalid_input_and_output_are_errors(self):
        fake = FakeClaude(self, output=envelope(REVIEWS))
        for facts in ([], [{**FACTS[0], "source": "<?php"}]):
            with self.assertRaises(ValueError):
                cc.classify(fake.cli, "m", facts)
        self.assertEqual(fake.calls(), [])
        for output in ("not json", "[]", envelope(REVIEWS, is_error=True), envelope({"record_9": {}}),
                       envelope(None, result="plain words"), {"type": "result", "result": 5},
                       envelope({**REVIEWS, "record_2": {"focus": "builtin", "check": "encoding"}})):
            fake.set(output=output)
            with self.assertRaises(ValueError):
                cc.classify(fake.cli, "m", FACTS)

    def test_result_text_json_is_accepted_when_no_structured_field(self):
        fake = FakeClaude(self, output={"type": "result", "is_error": False, "result": json.dumps(REVIEWS)})
        self.assertEqual(cc.classify(fake.cli, "m", FACTS), REVIEWS)
        fake.set(output={"type": "result", "result": "```json\n" + json.dumps(REVIEWS) + "\n```"})
        self.assertEqual(cc.classify(fake.cli, "m", FACTS), REVIEWS)
        fake.set(output=[{"type": "system"}, envelope(REVIEWS)])
        self.assertEqual(cc.classify(fake.cli, "m", FACTS), REVIEWS)


class TriageTests(unittest.TestCase):
    def test_flags_mcp_config_and_result(self):
        fake = FakeClaude(self, output=envelope(VERDICT))
        tools = Path(__file__).resolve().parent.parent / "codevisor" / "review" / "triage_tools.py"
        result = cc.triage(fake.cli, "claude-opus-5-5", BUNDLE, tools_path=tools)
        self.assertEqual(result["verdict"], VERDICT)
        self.assertEqual((result["model"], result["duration_ms"], result["tool_calls"]),
                         ("claude-opus-5-5", 4321, 4))
        (call,) = fake.calls()
        args = call["argv"]
        self.assertEqual(flag(args, "--model"), "claude-opus-5-5")
        self.assertEqual(flag(args, "--tools"), "")
        self.assertEqual(flag(args, "--permission-mode"), "dontAsk")
        self.assertEqual(flag(args, "--setting-sources"), "")
        self.assertEqual(flag(args, "--system-prompt"), TRIAGE_SYSTEM)
        self.assertEqual(json.loads(flag(args, "--json-schema")), verdict_schema())
        self.assertEqual(flag_values(args, "--allowedTools"), list(ALLOWED_TOOLS))
        self.assertTrue(all(name.startswith("mcp__codevisor__") for name in flag_values(args, "--allowedTools")))
        for name in ("--strict-mcp-config", "--no-session-persistence"):
            self.assertIn(name, args)
        for name in ("--bare", "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions"):
            self.assertNotIn(name, args)
        self.assertEqual(set(call["mcp"]), {"mcpServers"})
        self.assertEqual(set(call["mcp"]["mcpServers"]), {"codevisor"})
        server = call["mcp"]["mcpServers"]["codevisor"]
        self.assertEqual(set(server), {"command", "args"})
        self.assertEqual(server["command"], sys.executable)
        self.assertEqual(server["args"][:2], ["-I", str(tools.resolve())])
        self.assertEqual(server["args"][2], "--bundle")
        self.assertEqual(json.loads(call["bundle"]), BUNDLE)
        self.assertIn(FID, call["stdin"])
        self.assertNotIn("echo", call["stdin"])
        self.assertFalse(Path(call["cwd"]).exists())

    def test_default_tools_server_sits_next_to_the_helper(self):
        self.assertEqual(cc.TOOLS_SERVER, Path(cc.__file__).resolve().with_name("triage_tools.py"))

    def test_tool_calls_fall_back_to_none_and_duration_to_elapsed(self):
        fake = FakeClaude(self, output={"type": "result", "is_error": False, "structured_output": VERDICT})
        result = cc.triage(fake.cli, "m", BUNDLE)
        self.assertIsNone(result["tool_calls"])
        self.assertGreaterEqual(result["duration_ms"], 0)

    def test_verdict_is_validated_against_the_bundle(self):
        fake = FakeClaude(self, output=envelope(VERDICT))
        for bad in ({**VERDICT, "finding_id": "F" + "9" * 16},
                    {**VERDICT, "evidence": [{"path": "evil.php", "start_line": 1, "end_line": 1, "note": ""}]},
                    {**VERDICT, "verdict": "likely_false_positive"},
                    {**VERDICT, "extra": True}):
            fake.set(output=envelope(bad))
            with self.assertRaises(ValueError):
                cc.triage(fake.cli, "m", BUNDLE)
        fake.set(output="garbage")
        with self.assertRaises(ValueError):
            cc.triage(fake.cli, "m", BUNDLE)
        with self.assertRaises(ValueError):
            cc.triage(fake.cli, "m", {**BUNDLE, "schema": 2})

    def test_timeout_kills_the_process(self):
        fake = FakeClaude(self, output=envelope(VERDICT), sleep=3)
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            cc.triage(fake.cli, "m", BUNDLE, timeout=1)
        self.assertLess(time.monotonic() - started, 2.9)
        time.sleep(3)
        self.assertFalse((fake.dir / "finished").exists())


VID = "V" + "ef" * 8
VBUNDLE = {"schema": 1, "function": {"id": VID, "name": "clean", "path": "a.php",
                                     "span": {"start_line": 1, "end_line": 2}, "parameters": ["v"],
                                     "call_sites": []},
           "files": BUNDLE["files"], "functions": [], "calls": [], "guards": [], "entries": [], "limitations": [],
           "truncated": False}
REVIEW = {"function_id": VID, "kind": "returns_clean", "parameter": 0, "classes": ["xss"], "confidence": "high",
          "gaps": [], "reasons": ["Encoded."],
          "evidence": [{"path": "a.php", "start_line": 2, "end_line": 2, "note": "return"}]}


class ValidatorTests(unittest.TestCase):
    def test_flags_tools_and_validated_result(self):
        fake = FakeClaude(self, output=envelope(REVIEW))
        result = cc.handle(fake.cli, "m", {"kind": "validator", "model": "m", "bundle": VBUNDLE})
        self.assertEqual(result, {"review": REVIEW, "model": "m", "duration_ms": 4321, "tool_calls": 4})
        (call,) = fake.calls()
        args = call["argv"]
        self.assertEqual(flag(args, "--system-prompt"), vp.VALIDATOR_SYSTEM)
        self.assertEqual(json.loads(flag(args, "--json-schema")), vp.review_schema())
        self.assertEqual(flag(args, "--tools"), "")
        self.assertEqual(flag(args, "--permission-mode"), "dontAsk")
        self.assertEqual(flag_values(args, "--allowedTools"),
                         ["mcp__codevisor__" + name for name in vp.VALIDATOR_TOOLS])
        self.assertEqual(json.loads(call["bundle"]), VBUNDLE)
        self.assertEqual(call["stdin"], vp.validator_prompt(VBUNDLE))
        self.assertFalse(Path(call["cwd"]).exists())

    def test_invalid_request_reply_and_login_are_errors(self):
        fake = FakeClaude(self, output=envelope(REVIEW))
        for request in ({"kind": "validator", "model": "other", "bundle": VBUNDLE},
                        {"kind": "validator", "model": "m", "bundle": BUNDLE}, {"kind": "validator", "model": "m"}):
            with self.assertRaises(ValueError):
                cc.handle(fake.cli, "m", request)
        self.assertEqual(fake.calls(), [])
        for output in (envelope({**REVIEW, "kind": "safe"}), envelope(None, result="Reviewed, safe."),
                       envelope({**REVIEW, "extra": 1}), "garbage"):
            fake.set(output=output)
            with self.assertRaises(ValueError):
                cc.validator(fake.cli, "m", VBUNDLE)
        fake.set(login={"loggedIn": False}, output=envelope(REVIEW))
        calls = len(fake.calls())
        with self.assertRaises(ValueError):
            cc.validator(fake.cli, "m", VBUNDLE)
        self.assertEqual(len(fake.calls()), calls)


DIGEST = build_summary_input({"findings": [
    {"id": FID, "severity": "high", "confidence": "high", "class": "xss", "cwe": "CWE-79", "title": "Reflected XSS",
     "priority": 5, "sink": {"path": "a.php", "span": {"start_line": 2}}, "reachability": {"exposure": "unknown"}}]})
SUMMARY = {"overview": "One high risk issue.", "next_step": "Escape the output.",
           "issues": [{"title": "Reflected XSS", "severity": "high", "finding_ids": [FID], "explanation": "Echoed."}]}


class SummaryTests(unittest.TestCase):
    def test_tool_free_call_and_validated_result(self):
        fake = FakeClaude(self, output=envelope(SUMMARY))
        result = cc.summarize(fake.cli, "claude-opus-5-5", DIGEST)
        self.assertEqual(result, {"summary": SUMMARY, "model": "claude-opus-5-5", "duration_ms": 4321})
        (call,) = fake.calls()
        args = call["argv"]
        self.assertEqual(flag(args, "--model"), "claude-opus-5-5")
        self.assertEqual(flag(args, "--tools"), "")
        self.assertEqual(flag(args, "--permission-mode"), "dontAsk")
        self.assertEqual(flag(args, "--setting-sources"), "")
        self.assertEqual(json.loads(flag(args, "--json-schema")), summary_schema())
        self.assertTrue(flag(args, "--system-prompt").startswith(SUMMARY_SYSTEM))
        for name in ("--mcp-config", "--allowedTools", "--bare", "--dangerously-skip-permissions"):
            self.assertNotIn(name, args)
        self.assertIsNone(call["mcp"])
        self.assertIn(FID, call["stdin"])
        self.assertNotIn("echo", call["stdin"])
        self.assertFalse(Path(call["cwd"]).exists())

    def test_invalid_input_output_and_login_are_errors(self):
        fake = FakeClaude(self, output=envelope(SUMMARY))
        with self.assertRaises(ValueError):
            cc.summarize(fake.cli, "m", {**DIGEST, "schema": 2})
        ghost = {**SUMMARY, "issues": [{**SUMMARY["issues"][0], "finding_ids": ["F" + "7" * 16]}]}
        fake.set(output=envelope(ghost))
        with self.assertRaises(ValueError):
            cc.summarize(fake.cli, "m", DIGEST)
        fake.set(login={"loggedIn": False}, output=envelope(SUMMARY))
        calls = len(fake.calls())
        with self.assertRaises(ValueError):
            cc.summarize(fake.cli, "m", DIGEST)
        self.assertEqual(len(fake.calls()), calls)

    def test_dispatch_checks_the_model(self):
        fake = FakeClaude(self, output=envelope(SUMMARY))
        result = cc.handle(fake.cli, "m", {"kind": "summary", "model": "m", "input": DIGEST})
        self.assertEqual(result["summary"], SUMMARY)
        for bad in ({"kind": "summary", "model": "other", "input": DIGEST}, {"kind": "summary", "model": "m"}):
            with self.assertRaises(ValueError):
                cc.handle(fake.cli, "m", bad)


CFINDING = {"id": FID, "class": "sqli", "rule": "sqli.wpdb", "title": "SQL injection",
            "entries": [{"id": "E1", "kind": "wp_ajax_nopriv", "hook": "wp_ajax_nopriv_x", "route": None,
                         "methods": None, "unauthenticated": True}],
            "sink": {"path": "a.php", "line": 2, "name": "get_results"}}
CSPEC = {"template": "wp_ajax", "entry_id": "E1", "role": "anonymous", "action": "x", "route": None,
         "method": "GET", "shortcode": None, "nonce": None,
         "params": [{"name": "t", "value": "{{MARKER_SQL}}", "location": "query"}], "fixtures": [],
         "oracle": {"kind": "query_log", "compare_role": None, "observe": None},
         "rationale": "Send the marker into the query.",
         "manual": {"setup": [], "steps": ["Open {{SITE_URL}}.", "Send the request."], "vulnerable_if": "The marker appears.", "safe_if": "It does not."}, "screenshots": []}
SPEC_REQUEST = {"finding": CFINDING, "bundle": BUNDLE, "rejections": []}


class SpecTests(unittest.TestCase):
    def test_flags_mcp_config_and_validated_result(self):
        fake = FakeClaude(self, output=envelope(CSPEC))
        tools = Path(__file__).resolve().parent.parent / "codevisor" / "review" / "triage_tools.py"
        result = cc.spec(fake.cli, "claude-opus-5-5", SPEC_REQUEST, tools_path=tools)
        self.assertEqual(result, {"spec": CSPEC, "model": "claude-opus-5-5", "duration_ms": 4321})
        (call,) = fake.calls()
        args = call["argv"]
        self.assertEqual(flag(args, "--system-prompt"), SPEC_SYSTEM)
        self.assertEqual(json.loads(flag(args, "--json-schema")), spec_schema())
        self.assertEqual(flag(args, "--tools"), "")
        self.assertEqual(flag(args, "--permission-mode"), "dontAsk")
        self.assertEqual(flag(args, "--setting-sources"), "")
        self.assertEqual(flag_values(args, "--allowedTools"), list(ALLOWED_TOOLS))
        for name in ("--strict-mcp-config", "--no-session-persistence"):
            self.assertIn(name, args)
        server = call["mcp"]["mcpServers"]["codevisor"]
        self.assertEqual(server["args"][:2], ["-I", str(tools.resolve())])
        self.assertEqual(json.loads(call["bundle"]), BUNDLE)
        self.assertEqual(call["stdin"], spec_prompt(SPEC_REQUEST))
        self.assertFalse(Path(call["cwd"]).exists())

    def test_a_spec_that_fails_validation_returns_a_rejection_reason(self):
        fake = FakeClaude(self, output=envelope({**CSPEC, "action": "wrong"}))
        result = cc.spec(fake.cli, "m", SPEC_REQUEST)
        self.assertIsNone(result["spec"])
        self.assertIn("action must be", result["rejection"])
        fake.set(output=envelope(["not", "a", "spec"]))
        self.assertIsNone(cc.spec(fake.cli, "m", SPEC_REQUEST)["spec"])
        fake.set(output="garbage")
        with self.assertRaises(ValueError):
            cc.spec(fake.cli, "m", SPEC_REQUEST)

    def test_invalid_request_and_login_run_nothing(self):
        fake = FakeClaude(self, output=envelope(CSPEC))
        for bad in ({**SPEC_REQUEST, "bundle": {**BUNDLE, "schema": 2}}, {**SPEC_REQUEST, "rejections": "x"},
                    {**SPEC_REQUEST, "finding": {**CFINDING, "id": "F" + "9" * 16}},
                    {**SPEC_REQUEST, "finding": {**CFINDING, "class": "nothing"}}, {"finding": CFINDING}):
            with self.assertRaises(ValueError):
                cc.spec(fake.cli, "m", bad)
        fake.set(login={"loggedIn": False}, output=envelope(CSPEC))
        with self.assertRaises(ValueError):
            cc.spec(fake.cli, "m", SPEC_REQUEST)
        self.assertEqual(fake.calls(), [])

    def test_timeout_kills_the_process(self):
        fake = FakeClaude(self, output=envelope(CSPEC), sleep=3)
        with self.assertRaises(subprocess.TimeoutExpired):
            cc.spec(fake.cli, "m", SPEC_REQUEST, timeout=1)

    def test_dispatch_requires_the_matching_model(self):
        fake = FakeClaude(self, output=envelope(CSPEC))
        self.assertEqual(cc.handle(fake.cli, "m", {"kind": "spec", "model": "m", "request": SPEC_REQUEST})["spec"],
                         CSPEC)
        for bad in ({"kind": "spec", "model": "other", "request": SPEC_REQUEST}, {"kind": "spec", "model": "m"}):
            with self.assertRaises(ValueError):
                cc.handle(fake.cli, "m", bad)


class HandleTests(unittest.TestCase):
    def test_request_dispatch(self):
        fake = FakeClaude(self, output=envelope(REVIEWS))
        self.assertEqual(cc.handle(fake.cli, "m", {"kind": "facts", "model": "m", "facts": FACTS}), REVIEWS)
        for bad in ("status", {"kind": "facts"}, {"kind": "triage", "model": "other", "bundle": BUNDLE},
                    {"kind": "facts", "model": "other", "facts": FACTS}, {"kind": "facts", "facts": FACTS},
                    {"kind": "x", "facts": FACTS}, None):
            with self.assertRaises(ValueError):
                cc.handle(fake.cli, "m", bad)
        fake.set(output=envelope(VERDICT))
        result = cc.handle(fake.cli, "m", {"kind": "triage", "model": "m", "bundle": BUNDLE})
        self.assertEqual(result["verdict"]["finding_id"], FID)


if __name__ == "__main__":
    unittest.main()
