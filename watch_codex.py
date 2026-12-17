"""Wait for this workstation's Compose broker. Never start Docker or initiate a login."""

import ctypes
from pathlib import PureWindowsPath
import subprocess
import sys
import time

from connect_codex import DEFAULT_MODEL, PROCESS_FLAGS, chatgpt_login, find_codex, serve


ENGINE = "npipe:////./pipe/dockerDesktopLinuxEngine"
FILTER = "label=com.docker.compose.service=review-broker"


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


def connect_when_ready(docker, project):
    since = int(time.time())
    container = running_broker(docker, project)
    if not container:
        return 0.5 if wait_for_start(docker, since) else 5
    cli = find_codex()
    if not cli or not chatgpt_login(cli):
        return 15
    # Use the exact inspected container. A replacement gets a fresh project check.
    status = serve(cli, DEFAULT_MODEL, container, docker)
    return 15 if status in (3, 4) else 2


def main(project, executable):
    docker = (executable, "--host", ENGINE)
    while True:
        try:
            if ctypes.windll.kernel32.WaitNamedPipeW(r"\\.\pipe\dockerDesktopLinuxEngine", 50):
                delay = connect_when_ready(docker, project)
            else:
                delay = 3
        except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
            delay = 5
        time.sleep(delay)


if __name__ == "__main__":
    main(*sys.argv[1:])
