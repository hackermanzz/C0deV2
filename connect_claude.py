"""Connect a workstation's signed-in Claude Code CLI to the Code Visualizer review broker.

Authentication is only the CLI's claude.ai login: API keys and cloud-provider
selectors in the environment are removed, and nothing falls back to them.
"""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from confirm_protocol import (validate_spec_request, SPEC_MAX_RESPONSE, SPEC_SYSTEM, SPEC_TIMEOUT, parse_spec, spec_prompt,
                              spec_schema)
from review_protocol import (CLAUDE_CODE_TIMEOUT, MAX_BYTES, SYSTEM, parse_reviews, response_schema,
                             validate_facts)
from summary_protocol import (SUMMARY_MAX_RESPONSE, SUMMARY_SYSTEM, SUMMARY_TIMEOUT, parse_summary,
                              summary_prompt, summary_schema, validate_summary_input)
from triage_protocol import (ALLOWED_TOOLS, SERVER_NAME, TRIAGE_MAX_REQUEST, TRIAGE_MAX_RESPONSE,
                             TRIAGE_SYSTEM, TRIAGE_TIMEOUT, parse_verdict, triage_prompt, validate_bundle,
                             verdict_schema)


DEFAULT_MODEL = "claude-sonnet-5-5"
OPUS_MODEL = "claude-opus-5-5"
DEFAULT_CONTAINER = "code-visualizer-review-broker-1"
TOOLS_SERVER = Path(__file__).resolve().with_name("triage_tools.py")
ENVELOPE = 4096
MAX_CLI_OUTPUT = 4 * 1024 * 1024
STATUS_TIMEOUT = 20
MODEL_PATTERN = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
PROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.stdout is None else 0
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


def find_claude():
    names = ("claude.exe", "claude") if os.name == "nt" else ("claude",)
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    home = os.environ.get("USERPROFILE") or str(Path.home())
    for name in names:
        candidate = Path(home) / ".local" / "bin" / name
        if candidate.is_file():
            return str(candidate)
    return None


def cli_environment(environ=None):
    # Only the stored claude.ai login may authenticate. Drop API keys, base URLs, token overrides,
    # Bedrock/Vertex selectors, desktop-session variables and this project's own settings.
    source = os.environ if environ is None else environ
    return {key: value for key, value in source.items()
            if key.upper() not in SCRUBBED_NAMES and not key.upper().startswith(SCRUBBED_PREFIXES)
            and not key.upper().startswith("CLAUDE_CODE_USE_")}


def kill_tree(proc):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=15,
                           creationflags=PROCESS_FLAGS)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_cli(command, *, cwd=None, data=None, timeout=60):
    """Run a command with the scrubbed environment; kill its whole process tree on timeout."""
    options = {"creationflags": PROCESS_FLAGS | subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt" \
        else {"start_new_session": True}
    with subprocess.Popen(command, cwd=cwd, env=cli_environment(), stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **options) as proc:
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


def triage(cli, model, bundle, *, tools_path=None, timeout=TRIAGE_TIMEOUT):
    if not validate_bundle(bundle) or not claude_login(cli):
        raise ValueError("Expected a bounded triage bundle and a claude.ai sign-in")
    started = time.monotonic()
    with TemporaryDirectory(prefix="codevisor-triage-") as folder:
        root = Path(folder)
        (root / "bundle.json").write_text(json.dumps(bundle, separators=(",", ":")), encoding="utf-8")
        config = {"mcpServers": {SERVER_NAME: {
            "command": sys.executable,
            "args": ["-I", str(Path(tools_path or TOOLS_SERVER).resolve()), "--bundle", str(root / "bundle.json")],
        }}}
        (root / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
        command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model,
                   "--mcp-config", str(root / "mcp.json"), "--tools", "",
                   "--allowedTools", *ALLOWED_TOOLS,
                   "--json-schema", json.dumps(verdict_schema(), separators=(",", ":")),
                   "--system-prompt", TRIAGE_SYSTEM]
        _, output = run_cli(command, cwd=folder, data=triage_prompt(bundle).encode(), timeout=timeout)
    payload, meta = parse_cli_output(output)
    verdict = parse_verdict(bundle, payload)
    elapsed = int((time.monotonic() - started) * 1000)
    return {"verdict": verdict, "model": model, "duration_ms": meta["duration_ms"] or elapsed,
            "tool_calls": meta["num_turns"]}


def spec(cli, model, request, *, tools_path=None, timeout=SPEC_TIMEOUT):
    """One `claude -p` call over the triage tool server that writes a confirmation spec for one finding.

    A spec that fails validation is returned as a rejection reason so the worker can ask again.
    """
    if not validate_spec_request(request) or not claude_login(cli):
        raise ValueError("Expected a bounded spec request and a claude.ai sign-in")
    started = time.monotonic()
    with TemporaryDirectory(prefix="codevisor-spec-") as folder:
        root = Path(folder)
        (root / "bundle.json").write_text(json.dumps(request["bundle"], separators=(",", ":")), encoding="utf-8")
        config = {"mcpServers": {SERVER_NAME: {
            "command": sys.executable,
            "args": ["-I", str(Path(tools_path or TOOLS_SERVER).resolve()), "--bundle", str(root / "bundle.json")],
        }}}
        (root / "mcp.json").write_text(json.dumps(config), encoding="utf-8")
        command = [*_argv(cli), "-p", *COMMON_FLAGS, "--model", model,
                   "--mcp-config", str(root / "mcp.json"), "--tools", "",
                   "--allowedTools", *ALLOWED_TOOLS,
                   "--json-schema", json.dumps(spec_schema(), separators=(",", ":")),
                   "--system-prompt", SPEC_SYSTEM]
        _, output = run_cli(command, cwd=folder, data=spec_prompt(request).encode(), timeout=timeout)
    payload, meta = parse_cli_output(output)
    elapsed = meta["duration_ms"] or int((time.monotonic() - started) * 1000)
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


def serve(cli, model, container, docker=("docker",), provider="claude_code", started=None):
    command = [*docker, "exec", "-i", container, "python", "-m", "claude_link", model,
               *([] if provider == "claude_code" else [provider])]
    limit = TRIAGE_MAX_REQUEST + ENVELOPE
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=PROCESS_FLAGS) as proc:
        if started:
            started(proc)  # lets the workstation connector end this stream on Disconnect
        next_login_check = 0
        try:
            while line := proc.stdout.readline(limit + 1):
                if len(line) > limit or not line.endswith(b"\n"):
                    raise ValueError("Invalid request")
                request = json.loads(line)
                if request == "status":
                    if time.monotonic() >= next_login_check:
                        if not claude_login(cli):
                            return 4
                        if not next_login_check:
                            print(f"Connected to Claude Code ({model}) with claude.ai. Keep this window open.",
                                  flush=True)
                        next_login_check = time.monotonic() + 60
                    result = model
                else:
                    try:
                        result = handle(cli, model, request)
                    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
                        print("Request unavailable. Check Claude Code sign-in, model access and usage limits.",
                              flush=True)
                        result = None
                    next_login_check = 0
                encoded = json.dumps(result, separators=(",", ":")).encode()
                limit_for = (TRIAGE_MAX_RESPONSE if isinstance(result, dict) and "verdict" in result
                             else SPEC_MAX_RESPONSE if isinstance(result, dict) and "spec" in result
                             else SUMMARY_MAX_RESPONSE if isinstance(result, dict) and "summary" in result
                             else MAX_BYTES)
                if len(encoded) > limit_for:
                    encoded = b"null"
                proc.stdin.write(encoded + b"\n")
                proc.stdin.flush()
            return proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.terminate()


def handle(cli, model, request):
    if isinstance(request, dict) and request.keys() == {"kind", "facts"} and request["kind"] == "facts":
        return classify(cli, model, request["facts"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "bundle"} \
            and request["kind"] == "triage" and request["model"] == model:
        return triage(cli, model, request["bundle"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "input"} \
            and request["kind"] == "summary" and request["model"] == model:
        return summarize(cli, model, request["input"])
    if isinstance(request, dict) and request.keys() == {"kind", "model", "request"} \
            and request["kind"] == "spec" and request["model"] == model:
        return spec(cli, model, request["request"])
    raise ValueError("Unknown request")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", help="Claude model available to your claude.ai plan")
    parser.add_argument("--opus", action="store_true",
                        help="Serve the separate Claude Opus choice (default model %s)" % OPUS_MODEL)
    parser.add_argument("--container", default=DEFAULT_CONTAINER, help="Compose review-broker container")
    parser.add_argument("--login", action="store_true", help="Open the Claude Code sign-in flow if needed")
    parser.add_argument("--status", action="store_true", help="Print the CLI path and sign-in state, then exit")
    parser.add_argument("--triage-file", help="Triage one bundle JSON file locally and print the verdict")
    args = parser.parse_args()
    args.model = args.model or (OPUS_MODEL if args.opus else DEFAULT_MODEL)
    provider = "claude_code_opus" if args.opus else "claude_code"
    if not all(re.fullmatch(MODEL_PATTERN, value) for value in (args.model, args.container)):
        parser.error("Invalid model or broker name")
    cli = find_claude()
    if not cli:
        parser.error("Install Claude Code, then run claude auth login.")
    if args.login and not claude_login(cli):
        subprocess.run([cli, "auth", "login", "--claudeai"], env=cli_environment())
    if args.status:
        print(json.dumps({"cli": cli, "logged_in": claude_login(cli), "model": args.model}))
        return
    if not claude_login(cli):
        parser.error("Run claude auth login and sign in with your Claude account, then restart this helper.")
    if args.triage_file:
        bundle = json.loads(Path(args.triage_file).read_text(encoding="utf-8"))
        print(json.dumps(triage(cli, args.model, bundle), indent=2))
        return
    if not shutil.which("docker"):
        parser.error("Install Docker.")
    print("Waiting for the Code Visualizer review broker. Ctrl+C disconnects.", flush=True)
    while True:
        try:
            status = serve(cli, args.model, args.container, provider=provider)
            if status == 3:
                sys.exit("A Claude helper is already connected.")
            if status == 4:
                sys.exit("Sign in again using claude auth login.")
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            pass
        time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
