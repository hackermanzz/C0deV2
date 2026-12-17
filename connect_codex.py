"""Connect a workstation's ChatGPT login to the Code Visualizer review broker."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from review_protocol import CODEX_TIMEOUT, MAX_BYTES, SYSTEM, parse_reviews, response_schema, validate_facts


DEFAULT_MODEL = "gpt-6.3-astra"
DEFAULT_CONTAINER = "code-visualizer-review-broker-1"
PROCESS_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.stdout is None else 0


def find_codex():
    if os.name != "nt":
        return shutil.which("codex")
    cli = shutil.which("codex.exe")
    if cli:
        return cli
    # Explorer-launched helpers may lack the desktop app's versioned directory on PATH.
    package = subprocess.run(
        ["powershell.exe", "-NonInteractive", "-Command",
         "(Get-AppxPackage -Name OpenAI.Codex).InstallLocation"],
        capture_output=True, text=True, timeout=15, creationflags=PROCESS_FLAGS,
    ).stdout.strip()
    packaged = Path(package) / "app" / "resources" / "codex.exe"
    return str(packaged) if packaged.is_absolute() and packaged.is_file() else None


def cli_environment():
    # Keep the installed CLI's normal sign-in store. Never import a caller's key or session overrides.
    return {key: value for key, value in os.environ.items()
            if key.upper() == "CODEX_HOME" or not key.upper().startswith(("OPENAI_", "CODEX_", "ANTHROPIC_", "CODEVISOR_"))}


def chatgpt_login(cli):
    result = subprocess.run([cli, "login", "status"], capture_output=True, timeout=6, env=cli_environment(),
                            creationflags=PROCESS_FLAGS)
    return result.returncode == 0 and b"Logged in using ChatGPT" in (result.stdout + result.stderr).splitlines()


def classify(cli, model, facts):
    if not validate_facts(facts) or not chatgpt_login(cli):
        raise ValueError("Expected bounded review facts and a ChatGPT sign-in")
    with TemporaryDirectory(prefix="codevisor-codex-") as folder:
        root = Path(folder)
        (root / "schema.json").write_text(json.dumps(response_schema(facts)), encoding="utf-8")
        command = [
            cli, "exec", "--model", model, "--ephemeral", "--skip-git-repo-check",
            "--ignore-user-config", "--ignore-rules", "--sandbox", "read-only",
            "-c", 'forced_login_method="chatgpt"', "-c", 'web_search="disabled"',
            "-c", 'model_reasoning_effort="low"', "-c", 'approval_policy="never"',
            "--disable", "shell_tool", "--disable", "apps", "--disable", "plugins", "--disable", "multi_agent",
            "--output-schema", "schema.json", "--output-last-message", "result.json", "-",
        ]
        prompt = SYSTEM + " Do not use any tools. Only classify these records.\n" + json.dumps(facts)
        subprocess.run(command, cwd=root, input=prompt.encode(), env=cli_environment(), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=CODEX_TIMEOUT - 12,
                       creationflags=PROCESS_FLAGS)
        with (root / "result.json").open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Oversize response")
        result = json.loads(raw)
        parse_reviews(result, facts)
        return result


def serve(cli, model, container, docker=("docker",), started=None):
    command = [*docker, "exec", "-i", container, "python", "-m", "codex_link", model]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=PROCESS_FLAGS) as proc:
        if started:
            started(proc)  # lets the workstation connector end this stream on Disconnect
        next_login_check = 0
        try:
            while line := proc.stdout.readline(MAX_BYTES + 1):
                if len(line) > MAX_BYTES or not line.endswith(b"\n"):
                    raise ValueError("Invalid request")
                request = json.loads(line)
                if request == "status":
                    if time.monotonic() >= next_login_check:
                        if not chatgpt_login(cli):
                            return 4
                        if not next_login_check:
                            print(f"Connected to Codex ({model}) with ChatGPT. Keep this window open.", flush=True)
                        next_login_check = time.monotonic() + 60
                    result = model
                else:
                    try:
                        result = classify(cli, model, request)
                    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
                        print("Review unavailable. Check Codex sign-in, model access and usage limits.", flush=True)
                        result = None
                proc.stdin.write(json.dumps(result).encode() + b"\n")
                proc.stdin.flush()
            return proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Codex model available to your ChatGPT account")
    parser.add_argument("--container", default=DEFAULT_CONTAINER, help="Compose review-broker container")
    parser.add_argument("--login", action="store_true", help="Open the Codex sign-in flow if needed")
    args = parser.parse_args()
    if not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) for value in (args.model, args.container)):
        parser.error("Invalid model or broker name")
    cli = find_codex()
    if not cli or not shutil.which("docker"):
        parser.error("Install the Codex CLI and Docker, then run codex login.")
    if args.login and not chatgpt_login(cli):
        subprocess.run([cli, "login"], env=cli_environment())
    if not chatgpt_login(cli):
        parser.error("Run codex login and sign in with ChatGPT, then restart this helper.")
    print("Waiting for the Code Visualizer review broker. Ctrl+C disconnects.", flush=True)
    while True:
        try:
            status = serve(cli, args.model, args.container)
            if status == 3:
                sys.exit("A Codex helper is already connected.")
            if status == 4:
                sys.exit("Sign in with ChatGPT again using codex login.")
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            pass
        time.sleep(5)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
