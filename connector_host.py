"""Workstation connector behind Studio's Connect buttons for ChatGPT (Codex) and Claude (Claude Code).

Installed once by Install-Connector.cmd as a limited task that runs at Windows sign-in. It waits for
Docker Desktop and this checkout's review broker and never starts Docker. Studio can only ask it
to connect or disconnect one of two fixed accounts. A provider's own sign-in window opens only
after someone presses Connect. At startup it reconnects the accounts chosen before, without
opening any sign-in.
"""

import ctypes
import json
import os
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import threading
import time

import connect_claude
import connect_codex
from connector_protocol import ACCOUNTS, MAX_MESSAGE, validate_command


ENGINE = "npipe:////./pipe/dockerDesktopLinuxEngine"
ENGINE_PIPE = r"\\.\pipe\dockerDesktopLinuxEngine"
FILTER = "label=com.docker.compose.service=review-broker"
PROCESS_FLAGS = connect_codex.PROCESS_FLAGS
# The provider's sign-in gets its own visible window, so a code can be pasted if the CLI asks for one.
NEW_CONSOLE = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
LOGIN_TIMEOUT = 600
STATE_FILE = "accounts.json"
FAILURES = (OSError, ValueError, RecursionError, subprocess.SubprocessError)


class Account:
    def __init__(self, find, signed_in, login, environment, serves):
        self.find, self.signed_in, self.login, self.environment, self.serves = (
            find, signed_in, login, environment, serves)


ACCOUNT_SPECS = {
    "codex": Account(connect_codex.find_codex, connect_codex.chatgpt_login, lambda cli: [cli, "login"],
                     connect_codex.cli_environment, (("codex", connect_codex.DEFAULT_MODEL),)),
    "claude": Account(connect_claude.find_claude, connect_claude.claude_login,
                      lambda cli: [cli, "auth", "login", "--claudeai"], connect_claude.cli_environment,
                      (("claude_code", connect_claude.DEFAULT_MODEL),
                       ("claude_code_opus", connect_claude.OPUS_MODEL))),
}


def serve_provider(provider, cli, model, container, docker, started):
    if provider == "codex":
        return connect_codex.serve(cli, model, container, docker, started=started)
    return connect_claude.serve(cli, model, container, docker, provider=provider, started=started)


def running_broker(docker, project):
    result = subprocess.run(
        [*docker, "ps", "--no-trunc", "--filter", FILTER, "--format",
         '{{.ID}}|{{.Label "com.docker.compose.project.working_dir"}}'],
        check=True, capture_output=True, encoding="utf-8", timeout=10, creationflags=PROCESS_FLAGS,
    )
    for line in result.stdout.splitlines():
        container, _, directory = line.partition("|")
        if (len(container) == 64 and all(c in "0123456789abcdef" for c in container)
                and PureWindowsPath(directory) == PureWindowsPath(project)):
            return container
    return None


def wait_for_start(docker, since):
    # Replay starts from just before the snapshot, including a start racing with docker ps.
    command = [*docker, "events", "--since", str(since), "--filter", "type=container",
               "--filter", FILTER, "--filter", "event=start", "--format", "{{.Action}}"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          creationflags=PROCESS_FLAGS) as events:
        try:
            return events.stdout.readline(32).strip() == b"start"
        finally:
            if events.poll() is None:
                events.terminate()


def stop(proc):
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass


class Connector:
    def __init__(self, project, docker, state_dir):
        self.project, self.docker = project, docker
        self.state_path = Path(state_dir) / STATE_FILE
        self.lock = threading.RLock()
        self.states = {account: "off" for account in ACCOUNTS}
        self.tokens = {account: 0 for account in ACCOUNTS}
        self.cli = {}
        self.procs = {}
        self.logins = {}
        self.container = None

    # Saved choices -------------------------------------------------------------------------
    def saved(self):
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError, RecursionError):
            return set()
        chosen = data.get("accounts") if isinstance(data, dict) else None
        return {a for a in chosen if a in ACCOUNTS} if isinstance(chosen, list) else set()

    def save(self):
        chosen = [a for a in ACCOUNTS if self.states[a] not in ("off", "needs_cli")]
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.state_path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"accounts": chosen}), encoding="utf-8")
            os.replace(temporary, self.state_path)
        except OSError:
            pass

    def restore(self):
        """Reconnect saved accounts without opening a sign-in. On first run, adopt CLIs already signed in."""
        chosen = self.saved()
        mode = "discover" if chosen is None else "restore"
        for account in (ACCOUNTS if chosen is None else sorted(chosen)):
            self.begin(account, mode)

    # State changes -------------------------------------------------------------------------
    def report(self):
        with self.lock:
            return dict(self.states)

    def current(self, account, token):
        with self.lock:
            return self.tokens[account] == token

    def set_state(self, account, token, state, save=False):
        with self.lock:
            if self.tokens[account] != token:
                return False
            self.states[account] = state
            if save:
                self.save()
            return True

    def begin(self, account, mode):
        with self.lock:
            if mode == "click" and self.states[account] in ("starting", "signing_in", "on"):
                return None
            self.tokens[account] += 1
            token = self.tokens[account]
            self.states[account] = "starting"
        thread = threading.Thread(target=self.bring_up, args=(account, token, mode), daemon=True)
        thread.start()
        return thread

    def drop(self, account, state):
        with self.lock:
            self.tokens[account] += 1
            self.states[account] = state
            self.save()
            procs = [self.procs.get(provider) for provider, _ in ACCOUNT_SPECS[account].serves]
            procs.append(self.logins.get(account))
        for proc in procs:
            stop(proc)

    def apply(self, op, account):
        if op == "connect":
            self.begin(account, "click")
        else:
            self.drop(account, "off")

    def bring_up(self, account, token, mode):
        spec = ACCOUNT_SPECS[account]
        try:
            cli = spec.find()
        except FAILURES:
            cli = None
        if not cli:
            self.set_state(account, token, "off" if mode == "discover" else "needs_cli", save=True)
            return
        try:
            signed_in = spec.signed_in(cli)
        except FAILURES:
            signed_in = False
        if not signed_in and mode == "click":
            if not self.set_state(account, token, "signing_in"):
                return
            signed_in = self.sign_in(account, cli, token)
        if not signed_in:
            self.set_state(account, token, "off" if mode == "discover" else "signed_out", save=True)
            return
        with self.lock:
            if self.tokens[account] != token:
                return
            self.cli[account] = cli
            self.states[account] = "on"
            self.save()
        for provider, model in spec.serves:
            threading.Thread(target=self.serve_loop, args=(account, provider, model, token), daemon=True).start()

    def sign_in(self, account, cli, token):
        spec = ACCOUNT_SPECS[account]
        try:
            proc = subprocess.Popen(spec.login(cli), env=spec.environment(), creationflags=NEW_CONSOLE)
        except OSError:
            return False
        with self.lock:
            self.logins[account] = proc
            cancelled = self.tokens[account] != token
        if cancelled:
            stop(proc)
        try:
            proc.wait(timeout=LOGIN_TIMEOUT)
        except subprocess.TimeoutExpired:
            stop(proc)
        finally:
            with self.lock:
                if self.logins.get(account) is proc:
                    del self.logins[account]
        try:
            return self.current(account, token) and spec.signed_in(cli)
        except FAILURES:
            return False

    # Serving -------------------------------------------------------------------------------
    def pause(self, account, token, seconds):
        deadline = time.monotonic() + seconds
        while self.current(account, token) and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    def track(self, account, provider, token, proc):
        with self.lock:
            self.procs[provider] = proc
            cancelled = self.tokens[account] != token
        if cancelled:
            stop(proc)

    def serve_loop(self, account, provider, model, token):
        while self.current(account, token):
            with self.lock:
                container, cli = self.container, self.cli.get(account)
            if not container:
                self.pause(account, token, 1)
                continue
            try:
                status = serve_provider(provider, cli, model, container, self.docker,
                                        lambda proc: self.track(account, provider, token, proc))
            except FAILURES:
                status = 1
            finally:
                with self.lock:
                    self.procs.pop(provider, None)
            if status == 4 and self.current(account, token):
                self.drop(account, "signed_out")
                return
            # 3: another helper already serves this model (for example a manual Connect-*.cmd window).
            self.pause(account, token, 15 if status == 3 else 2)

    # Studio's control stream ---------------------------------------------------------------
    def control(self, container):
        command = [*self.docker, "exec", "-i", container, "python", "-m", "connector_link"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              creationflags=PROCESS_FLAGS) as proc:
            try:
                while line := proc.stdout.readline(MAX_MESSAGE + 1):
                    if len(line) > MAX_MESSAGE or not line.endswith(b"\n"):
                        raise ValueError("Invalid connector request")
                    message = json.loads(line)
                    if not validate_command(message):
                        raise ValueError("Unexpected connector request")
                    if message != "status":
                        self.apply(message["op"], message["account"])
                    proc.stdin.write(json.dumps(self.report(), separators=(",", ":")).encode() + b"\n")
                    proc.stdin.flush()
                return proc.wait(timeout=5)
            finally:
                stop(proc)

    def step(self):
        since = int(time.time())
        container = running_broker(self.docker, self.project)
        with self.lock:
            self.container = container
        if not container:
            return 0.5 if wait_for_start(self.docker, since) else 5
        began = time.monotonic()
        try:
            self.control(container)
        except FAILURES:
            pass
        # A broker image without connector_link ends the stream at once; models keep serving meanwhile.
        return 15 if time.monotonic() - began < 5 else 1


def main(project, executable, state_dir=None):
    docker = (executable, "--host", ENGINE)
    connector = Connector(project, docker, state_dir or Path(__file__).resolve().parent)
    connector.restore()
    while True:
        try:
            if ctypes.windll.kernel32.WaitNamedPipeW(ENGINE_PIPE, 50):
                delay = connector.step()
            else:
                delay = 3
        except FAILURES:
            delay = 5
        time.sleep(delay)


if __name__ == "__main__":
    main(*sys.argv[1:])
