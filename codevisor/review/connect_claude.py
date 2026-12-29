"""Claude Code CLI calls for the Compose accounts service: review, triage, spec, summary and validator.

Authentication is only the CLI's claude.ai login: API keys and cloud-provider
selectors in the environment are removed, and nothing falls back to them.
"""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from codevisor.sandbox.confirm_protocol import validate_spec_request, SPEC_SYSTEM, SPEC_TIMEOUT, parse_spec, spec_prompt, spec_schema
from codevisor.review.review_protocol import (CLAUDE_CODE_TIMEOUT, MAX_MODELS, SYSTEM, parse_reviews, response_schema,
                             valid_models, validate_facts)
from codevisor.review.summary_protocol import (SUMMARY_SYSTEM, SUMMARY_TIMEOUT, parse_summary, summary_prompt, summary_schema,
                              validate_summary_input)
from codevisor.review.triage_protocol import (ALLOWED_TOOLS, SERVER_NAME, TRIAGE_SYSTEM, TRIAGE_TIMEOUT, parse_verdict, triage_prompt,
                             validate_bundle, verdict_schema)
from codevisor.review.validator_protocol import (VALIDATOR_SYSTEM, VALIDATOR_TIMEOUT, VALIDATOR_TOOLS, parse_review,
                                review_schema, validate_validator_bundle, validator_prompt)


TOOLS_SERVER = Path(__file__).resolve().with_name("triage_tools.py")
MAX_CLI_OUTPUT = 4 * 1024 * 1024
STATUS_TIMEOUT = 20
ACCESS_TIMEOUT = 60
SCRUBBED_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_", "CLAUDE_AGENT_", "CLAUDE_PREVIEW_", "CODEVISOR_")
SCRUBBED_NAMES = {"CLAUDECODE", "CLAUDE_EFFORT", "CLAUDE_PID", "AWS_BEARER_TOKEN_BEDROCK", "CLOUD_ML_REGION"}
# Flags shared by every run.  The empty setting-source list keeps the user's
# global settings (hooks, permission rules, plugins, MCP servers) out of the run,
# dontAsk denies anything not explicitly allowed instead of prompting, and
# --strict-mcp-config means only the servers we pass are started.
COMMON_FLAGS = ("--output-format", "json", "--no-session-persistence", "--setting-sources", "",
                "--disable-slash-commands", "--strict-mcp-config", "--permission-mode", "dontAsk")


def _argv(cli):
    return [cli] if isinstance(cli, (str, os.PathLike)) else list(cli)


def cli_environment(environ=None):
    # Only the stored claude.ai login may authenticate. Drop API keys, base URLs, token overrides,
    # Bedrock/Vertex selectors, desktop-session variables and this project's own settings.
    source = os.environ if environ is None else environ
    return {key: value for key, value in source.items()
            if key.upper() not in SCRUBBED_NAMES and not key.upper().startswith(SCRUBBED_PREFIXES)
            and not key.upper().startswith("CLAUDE_CODE_USE_")}


def kill_tree(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_cli(command, *, cwd=None, data=None, timeout=60):
    """Run a command with the scrubbed environment; kill its whole process tree on timeout."""
    with subprocess.Popen(command, cwd=cwd, env=cli_environment(), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(data, timeout=timeout)
        except BaseException:
            kill_tree(proc)
            proc.communicate()
            raise
        if len(output) > MAX_CLI_OUTPUT:
            raise ValueError("Oversize CLI output")
        return proc.returncode, output


def claude_login(cli):
    try:
        _, output = run_cli([*_argv(cli), "auth", "status"], timeout=STATUS_TIMEOUT)
        status = json.loads(output)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return False
    return isinstance(status, dict) and status.get("loggedIn") is True and status.get("authMethod") == "claude.ai"


def parse_cli_output(raw):
    """Return (payload, meta) from `claude -p --output-format json` output."""
    data = json.loads(raw)
    if isinstance(data, list):
        data = next((item for item in reversed(data) if isinstance(item, dict) and item.get("type") == "result"),
                    None)
    if not isinstance(data, dict) or data.get("type") not in (None, "result") or data.get("is_error") is True:
        raise ValueError("Claude Code reported an error")
    payload = data.get("structured_output")
    if payload is None:
        text = data.get("result")
        if not isinstance(text, str):
            raise ValueError("Claude Code returned no structured output")
        text = text.strip()
        fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", text, re.S)
        payload = json.loads(fenced.group(1) if fenced else text)
    turns, duration = data.get("num_turns"), data.get("duration_ms")
    meta = {"num_turns": turns if type(turns) is int and turns >= 0 else None,
            "duration_ms": duration if type(duration) is int and duration >= 0 else None}
    return payload, meta


def list_models(cli):
    """The models Claude Code lists for this account, the current Sonnet first. Makes no model request.

    The list also holds models that the plan does not include; see check_access.
    """
    command = [*_argv(cli), "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
               "--no-session-persistence", "--setting-sources", "", "--strict-mcp-config", "--tools", ""]
    request = {"type": "control_request", "request_id": "models", "request": {"subtype": "initialize"}}
    _, output = run_cli(command, data=json.dumps(request).encode() + b"\n", timeout=STATUS_TIMEOUT)
    replies = [json.loads(line) for line in output.splitlines()]
    entries = next(item for reply in replies if reply.get("type") == "control_response"
                   for item in [reply["response"]["response"]["models"]])
    # "default" repeats another entry, so its label is used only when no other entry names that model.
    entries = sorted(entries, key=lambda entry: {"sonnet": 0, "default": 2}.get(entry["value"], 1))
    models = {}
    for entry in entries:
        item = {"id": entry.get("resolvedModel") or entry["value"], "label": entry.get("displayName")}
        if not entry.get("disabled") and valid_models([item]):
            models.setdefault(item["id"], item)
    if not models:
        raise ValueError("Claude Code reported no usable model list")
    return list(models.values())[:MAX_MODELS]


def check_access(cli, model):
    """One minimal request: True if the plan can use the model, False if it cannot, None if this is not certain."""
    command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model, "--tools", "", "--system-prompt", "Reply with ok."]
    try:
        _, output = run_cli(command, data=b"ok", timeout=ACCESS_TIMEOUT)
        result = json.loads(output)
        if result["is_error"] is False:
            return True
        # A 429 is also a normal usage limit, which passes. Only this text says that the plan excludes the model.
        if result.get("api_error_status") in (403, 404) or "requires usage credits" in str(result.get("result")):
            return False
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        pass
    return None


def classify(cli, model, facts):
    if not validate_facts(facts) or not claude_login(cli):
        raise ValueError("Expected bounded review facts and a claude.ai sign-in")
    command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model, "--tools", "",
               "--json-schema", json.dumps(response_schema(facts), separators=(",", ":")),
               "--system-prompt", SYSTEM + " Do not use any tools. Only classify these records."]
    with TemporaryDirectory(prefix="codevisor-claude-") as folder:
        _, output = run_cli(command, cwd=folder, data=json.dumps(facts, separators=(",", ":")).encode(),
                            timeout=CLAUDE_CODE_TIMEOUT - 12)
    payload, _ = parse_cli_output(output)
    parse_reviews(payload, facts)
    return payload


def run_with_tools(cli, model, bundle, *, kind, tools, system, schema, prompt, tools_path, timeout):
    """One `claude -p` run over the read-only tool server of one bundle; return (payload, meta) with a duration."""
    started = time.monotonic()
    with TemporaryDirectory(prefix=f"codevisor-{kind}-") as folder:
        root = Path(folder)
        (root / "bundle.json").write_text(json.dumps(bundle, separators=(",", ":")), encoding="utf-8")
        config = {"mcpServers": {SERVER_NAME: {
            "command": sys.executable,
            "args": ["-I", str(Path(tools_path or TOOLS_SERVER).resolve()), "--bundle", str(root / "bundle.json")],
        }}}
        (root / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
        command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model,
                   "--mcp-config", str(root / "mcp.json"), "--tools", "",
                   "--allowedTools", *tools,
                   "--json-schema", json.dumps(schema, separators=(",", ":")),
                   "--system-prompt", system]
        _, output = run_cli(command, cwd=folder, data=prompt.encode(), timeout=timeout)
    payload, meta = parse_cli_output(output)
    meta["duration_ms"] = meta["duration_ms"] or int((time.monotonic() - started) * 1000)
    return payload, meta


def triage(cli, model, bundle, *, tools_path=None, timeout=TRIAGE_TIMEOUT):
    if not validate_bundle(bundle) or not claude_login(cli):
        raise ValueError("Expected a bounded triage bundle and a claude.ai sign-in")
    payload, meta = run_with_tools(cli, model, bundle, kind="triage", tools=ALLOWED_TOOLS, system=TRIAGE_SYSTEM,
                                   schema=verdict_schema(), prompt=triage_prompt(bundle), tools_path=tools_path,
                                   timeout=timeout)
    return {"verdict": parse_verdict(bundle, payload), "model": model, "duration_ms": meta["duration_ms"],
            "tool_calls": meta["num_turns"]}


def validator(cli, model, bundle, *, tools_path=None, timeout=VALIDATOR_TIMEOUT):
    if not validate_validator_bundle(bundle) or not claude_login(cli):
        raise ValueError("Expected a bounded function bundle and a claude.ai sign-in")
    payload, meta = run_with_tools(cli, model, bundle, kind="validator",
                                   tools=[f"mcp__{SERVER_NAME}__{name}" for name in VALIDATOR_TOOLS],
                                   system=VALIDATOR_SYSTEM, schema=review_schema(), prompt=validator_prompt(bundle),
                                   tools_path=tools_path, timeout=timeout)
    return {"review": parse_review(bundle, payload), "model": model, "duration_ms": meta["duration_ms"],
            "tool_calls": meta["num_turns"]}


def spec(cli, model, request, *, tools_path=None, timeout=SPEC_TIMEOUT):
    """One `claude -p` call over the triage tool server that writes a confirmation spec for one finding.

    A spec that fails validation is returned as a rejection reason so the worker can ask again.
    """
    if not validate_spec_request(request) or not claude_login(cli):
        raise ValueError("Expected a bounded spec request and a claude.ai sign-in")
    payload, meta = run_with_tools(cli, model, request["bundle"], kind="spec", tools=ALLOWED_TOOLS,
                                   system=SPEC_SYSTEM, schema=spec_schema(), prompt=spec_prompt(request),
                                   tools_path=tools_path, timeout=timeout)
    elapsed = meta["duration_ms"]
    try:
        return {"spec": parse_spec(payload, request["finding"]), "model": model, "duration_ms": elapsed}
    except ValueError as error:
        return {"spec": None, "model": model, "duration_ms": elapsed, "rejection": str(error)[:200]}


def summarize(cli, model, data, *, timeout=SUMMARY_TIMEOUT):
    """One tool-free `claude -p` call that turns the findings digest into a short validated summary."""
    if not validate_summary_input(data) or not claude_login(cli):
        raise ValueError("Expected a bounded findings digest and a claude.ai sign-in")
    started = time.monotonic()
    command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model, "--tools", "",
               "--json-schema", json.dumps(summary_schema(), separators=(",", ":")),
               "--system-prompt", SUMMARY_SYSTEM + " Do not use any tools."]
    with TemporaryDirectory(prefix="codevisor-summary-") as folder:
        _, output = run_cli(command, cwd=folder, data=summary_prompt(data).encode(), timeout=timeout)
    payload, meta = parse_cli_output(output)
    summary = parse_summary(data, payload)
    return {"summary": summary, "model": model,
            "duration_ms": meta["duration_ms"] or int((time.monotonic() - started) * 1000)}


def handle(cli, model, request):
    if isinstance(request, dict) and request.keys() == {"kind", "model", "facts"} \
            and request["kind"] == "facts" and request["model"] == model:
        return classify(cli, model, request["facts"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "bundle"} \
            and request["kind"] == "triage" and request["model"] == model:
        return triage(cli, model, request["bundle"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "bundle"} \
            and request["kind"] == "validator" and request["model"] == model:
        return validator(cli, model, request["bundle"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "input"} \
            and request["kind"] == "summary" and request["model"] == model:
        return summarize(cli, model, request["input"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "request"} \
            and request["kind"] == "spec" and request["model"] == model:
        return spec(cli, model, request["request"])
    raise ValueError("Unknown request")

