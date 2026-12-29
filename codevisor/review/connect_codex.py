"""Codex CLI calls for the Compose accounts service: ChatGPT sign-in check and record classification."""

import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from codevisor.review.review_protocol import (CODEX_TIMEOUT, MAX_BYTES, MAX_MODELS, SYSTEM, parse_reviews, response_schema,
                             valid_models, validate_facts)


def cli_environment():
    # Keep the installed CLI's normal sign-in store. Never import a caller's key or session overrides.
    return {key: value for key, value in os.environ.items()
            if key.upper() == "CODEX_HOME" or not key.upper().startswith(("OPENAI_", "CODEX_", "ANTHROPIC_", "CODEVISOR_"))}


def chatgpt_login(cli):
    result = subprocess.run([cli, "login", "status"], capture_output=True, timeout=6, env=cli_environment())
    return result.returncode == 0 and b"Logged in using ChatGPT" in (result.stdout + result.stderr).splitlines()


def list_models(cli):
    """The models OpenAI offers this ChatGPT account, in the CLI's own order. Makes no model request."""
    result = subprocess.run([cli, "debug", "models"], capture_output=True, timeout=30, env=cli_environment(), check=True)
    models = [{"id": entry["slug"], "label": entry.get("display_name") or entry["slug"]}
              for entry in json.loads(result.stdout)["models"] if entry.get("visibility") == "list"]
    models = [item for item in models if valid_models([item])][:MAX_MODELS]
    if not valid_models(models):
        raise ValueError("Codex reported no usable model list")
    return models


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
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=CODEX_TIMEOUT - 12)
        with (root / "result.json").open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Oversize response")
        result = json.loads(raw)
        parse_reviews(result, facts)
        return result

