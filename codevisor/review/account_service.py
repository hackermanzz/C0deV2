"""Docker-only CLI sign-in. Web controls login, the broker sees only the existing model sockets."""

from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import re
import secrets
import select
from socketserver import ThreadingUnixStreamServer
import subprocess
import threading
import time

from codevisor.review import claude_link
from codevisor.review import codex_link
from codevisor.review import connect_claude
from codevisor.review import connect_codex
from codevisor.review.connector_protocol import ACCOUNTS, ACCOUNT_PROVIDERS, valid_return_code


CONTROL = "/run/account-control/login.sock"
MODELS = "/run/account-models"
LOGIN_SECONDS = 600
COMMANDS = {"codex": ["codex", "login", "--device-auth"],
            "claude": ["claude", "auth", "login", "--claudeai"]}
MODEL_REFRESH_SECONDS = 3600
FAILURES = (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration, RecursionError, subprocess.SubprocessError)


def prompt_for(account, output):
    """Return just the official sign-in link and, for Codex, the short device code."""
    text = re.sub(rb"\x1b\[[0-9;]*m", b"", output).decode("utf-8", errors="replace")
    if account == "codex":
        code = re.search(r"(?m)^\s*([A-Z0-9]{4}-[A-Z0-9]{4,5})[ \t]*\r?$", text)
        if code and "https://auth.openai.com/codex/device" in text:
            return {"url": "https://auth.openai.com/codex/device", "device_code": code[1]}
    else:
        link = re.search(r"(?m)^(https://claude\.ai/oauth/authorize\?[!-~]{1,4096})\r?\n", text)
        if link:
            return {"url": link[1]}
    return None


class Account:
    def __init__(self, name, home):
        self.name = name
        self.marker = Path(home) / (".studio-" + name)
        self.lock = threading.RLock()
        self.state = "off"
        self.models = []
        self.attempt = self.owner = self.prompt = self.proc = None

    def signed_in(self):
        check = connect_codex.chatgpt_login if self.name == "codex" else connect_claude.claude_login
        return check(self.name)

    def load_models(self):
        """Return the models this account can use, and what is known about the access to each Claude model."""
        if self.name == "codex":
            return connect_codex.list_models(self.name), {}
        # Each model is checked once per connection, because a check uses a little of the plan.
        try:
            access = json.loads(self.marker.read_text())
        except (OSError, ValueError):
            access = {}
        listed = connect_claude.list_models(self.name)
        unknown = [item["id"] for item in listed if item["id"] not in access]
        with ThreadPoolExecutor(3) as pool:
            results = pool.map(lambda model: connect_claude.check_access(self.name, model), unknown)
            access.update({model: usable for model, usable in zip(unknown, results) if usable is not None})
        return [item for item in listed if access.get(item["id"], True)], access

    def save_models(self, models, access):
        """Call with the lock held."""
        self.marker.touch(mode=0o600)
        self.marker.write_text(json.dumps(access))
        self.models = models

    def refresh_models(self):
        """Find models that were added or removed while the account stays connected. A failure keeps the list."""
        if self.state != "on":
            return
        try:
            models, access = self.load_models()
            with self.lock:
                if models and self.state == "on":
                    self.save_models(models, access)
        except FAILURES:
            pass

    def snapshot(self, owner):
        with self.lock:
            if self.owner and owner != self.owner:
                return {"state": "busy"}
            result = {"state": self.state}
            if self.prompt:
                result["login"] = {**self.prompt, "attempt": self.attempt}
            return result

    def action(self, owner, op, data):
        with self.lock:
            if self.owner and owner != self.owner:
                return False
            if op == "disconnect":
                self.marker.unlink(missing_ok=True)
                self.state = "off"
                self.attempt = self.prompt = self.owner = None
                if self.proc and self.proc.poll() is None:
                    self.proc.kill()
                self.proc = None
            elif op == "code":
                if (self.name != "claude" or not self.prompt or self.attempt != data.get("attempt")
                        or not valid_return_code(data.get("code"))):
                    return False
                self.proc.stdin.write(data["code"].encode("ascii") + b"\n")
                self.proc.stdin.flush()
                self.prompt = None
                self.state = "verifying"
            elif op in ("connect", "restore"):
                if self.attempt or self.state == "on":
                    return True
                self.state = "starting"
                self.owner = owner
                self.attempt = secrets.token_hex(16)
                threading.Thread(target=self.login, args=(self.attempt, op == "connect"), daemon=True).start()
            else:
                return False
            return True

    def login(self, attempt, interactive):
        state = "signed_out"
        models, access = [], {}
        try:
            success = self.signed_in()
            if not success and interactive and self.run_login(attempt):
                success = self.signed_in()
            if success:
                state = "no_models"
                models, access = self.load_models()
        except FAILURES:
            pass
        with self.lock:
            if attempt != self.attempt:
                return
            if models:
                try:
                    self.save_models(models, access)
                    state = "on"
                except OSError:
                    pass
            self.state = state
            self.attempt = self.owner = self.prompt = self.proc = None

    def run_login(self, attempt):
        start = time.monotonic()
        with self.lock:
            if self.attempt != attempt:
                return False
            self.proc = proc = subprocess.Popen(COMMANDS[self.name], stdin=subprocess.PIPE,
                                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        with proc:
            try:
                output = b""
                while time.monotonic() - start < LOGIN_SECONDS:
                    if self.state == "starting" and time.monotonic() - start > 30:
                        return False
                    if not select.select([proc.stdout], [], [], 1)[0]:
                        continue
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        return proc.wait(timeout=3) == 0
                    output += chunk
                    if len(output) > 32768:
                        return False
                    with self.lock:
                        if attempt != self.attempt:
                            return False
                        if self.state == "starting":
                            self.prompt = prompt_for(self.name, output)
                            if self.prompt:
                                self.state = "signing_in"
            finally:
                if proc.poll() is None:
                    proc.kill()
        return False


class ModelSocket(ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, account, provider, path):
        self.account = account
        self.serial = threading.Lock()
        link = codex_link if provider == "codex" else claude_link
        super().__init__(path, link.LinkHandler)

    @property
    def models(self):
        return self.account.models if self.account.state == "on" else []

    def exchange(self, request, *limits):
        with self.serial:
            if not self.models:
                raise ValueError("Disconnected")
            try:
                if self.account.name == "codex":
                    return connect_codex.classify("codex", request["model"], request["facts"])
                return connect_claude.handle("claude", request["model"], request)
            except FAILURES:
                if not self.account.signed_in():
                    with self.account.lock:
                        if self.account.state == "on":
                            self.account.state = "signed_out"
                raise ValueError("Model unavailable") from None


class Control(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.connection.settimeout(2)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 2048 or self.path != "/accounts":
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict) or not re.fullmatch("[a-f0-9]{64}", data.get("owner", "")):
                raise ValueError
            owner = data["owner"]
            accounts = self.server.accounts
            op = data.get("op")
            if op != "status":
                account = accounts.get(data.get("account"))
                if op not in ("connect", "disconnect", "code") or not account or not account.action(owner, op, data):
                    raise ValueError
            body = json.dumps({key: value.snapshot(owner) for key, value in accounts.items()}).encode()
        except FAILURES:
            self.send_response(400)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def refresh_forever(accounts):
    while True:
        time.sleep(MODEL_REFRESH_SECONDS)
        for account in accounts:
            account.refresh_models()


def main():
    os.umask(0o077)
    accounts = {name: Account(name, Path.home()) for name in ACCOUNTS}
    for name, account in accounts.items():
        for provider in ACCOUNT_PROVIDERS[name]:
            path = os.path.join(MODELS, provider + ".sock")
            Path(path).unlink(missing_ok=True)
            link = ModelSocket(account, provider, path)
            threading.Thread(target=link.serve_forever, daemon=True).start()
        if account.marker.is_file():
            account.action(None, "restore", {})
    threading.Thread(target=refresh_forever, args=(list(accounts.values()),), daemon=True).start()
    Path(CONTROL).unlink(missing_ok=True)
    with ThreadingUnixStreamServer(CONTROL, Control) as server:
        server.accounts = accounts
        server.serve_forever()


if __name__ == "__main__":
    main()
