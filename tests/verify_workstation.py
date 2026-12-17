"""Exercise the workstation configuration on a disposable Compose project.

Run from the repository with Docker Compose and Python 3.11 or newer.
"""

from http.cookiejar import CookieJar
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
OWNER_LIMIT = 65_536
SOURCE = b"<?php\nfunction workstationSample() {\n    return 'blue';\n}\n"
WORKER_CHECK = """
import os, resource, shutil, socket
from redis import Redis

assert os.getuid() == 10001
assert {name for _, name in socket.if_nameindex()} == {'lo'}
status = dict(line.split(':', 1) for line in open('/proc/self/status'))
assert int(status['CapEff'].strip(), 16) == 0
assert status['NoNewPrivs'].strip() == '1'
assert resource.getrlimit(resource.RLIMIT_FSIZE) == (268435456, 268435456)
assert shutil.which('php') and shutil.which('dot') == '/usr/local/bin/dot'
assert Redis.from_url(os.environ['REDIS_URL'], socket_timeout=2).ping()
"""
WEB_CHECK = """
import os, shutil
assert os.getuid() == 10001
assert os.environ['CODEVISOR_ISOLATED_WORKER'] == '1'
assert shutil.which('php') is None and shutil.which('dot') is None
"""


class RequestToken(HTMLParser):
    value = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "meta" and fields.get("name") == "codevisor-request-token":
            self.value = fields.get("content")


def request(client, url, data=None, headers=None):
    try:
        response = client.open(Request(url, data=data, headers=headers or {}), timeout=5)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read()


def await_http(client, url, statuses, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            status, body = request(client, url)
        except URLError:
            pass
        else:
            if status in statuses:
                return status, body
            if status != 202:
                raise AssertionError(f"Unexpected HTTP {status} from {url}: {body[:150]!r}")
        time.sleep(0.25)
    raise AssertionError(f"Timed out waiting for {url}")


def upload(client, origin, token, name, source):
    boundary = secrets.token_hex(12)
    preamble = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                'Content-Type: application/octet-stream\r\n\r\n').encode()
    body = preamble + source + f"\r\n--{boundary}--\r\n".encode()
    return request(client, origin + "/upload", data=body, headers={
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "X-Codevisor-Request-Token": token,
    })


def verify():
    prefix = ["docker", "compose", "-p", f"codevisor-test-{secrets.token_hex(5)}"]
    env = dict(os.environ, CODEVISOR_SECRET_KEY=secrets.token_hex(32), CODEVISOR_PORT="0",
               CODEVISOR_GRAPH_RENDERER="dotgraph", STORAGE_OWNER_LIMIT_BYTES=str(OWNER_LIMIT),
               STORAGE_TOTAL_LIMIT_BYTES=str(OWNER_LIMIT * 3))

    def compose(*args, capture=False):
        result = subprocess.run([*prefix, *args], cwd=ROOT, env=env, check=True, text=True,
                                stdout=subprocess.PIPE if capture else None, timeout=600)
        return result.stdout.strip() if capture else None

    def host_config(service):
        container = compose("ps", "-q", service, capture=True)
        raw = subprocess.check_output(["docker", "inspect", "--format", "{{json .HostConfig}}", container], text=True)
        return json.loads(raw)

    def cleanup():
        return json.loads(compose("run", "--rm", "--no-deps", "cleanup", "--limit", "5", "--min-age-seconds", "0",
                                  capture=True))

    subprocess.run(["docker", "info", "--format", "{{.OSType}}"], check=True, timeout=10,
                   stdout=subprocess.DEVNULL)
    try:
        compose("up", "--build", "-d", "--wait", "--wait-timeout", "35")
        host_and_port = compose("port", "web", "5000", capture=True)
        assert host_and_port.startswith("127.0.0.1:"), host_and_port
        origin = f"http://{host_and_port}"
        for service in ("web", "worker", "redis"):
            config = host_config(service)
            assert config["ReadonlyRootfs"] and config["CapDrop"] == ["ALL"]
            assert config["PidsLimit"] == 128 and config["Memory"] > 0
            published = config["PortBindings"]
            if service == "web":
                assert set(published) == {"5000/tcp"}
                assert [binding["HostIp"] for binding in published["5000/tcp"]] == ["127.0.0.1"]
            else:
                assert not published
                assert config["NetworkMode"] == "none"
        compose("exec", "-T", "worker", "python", "-c", WORKER_CHECK)
        compose("exec", "-T", "web", "python", "-c", WEB_CHECK)
        print("Workstation boundaries passed: loopback HTTP, isolated native worker and Redis, nonroot limits.")

        client = build_opener(HTTPCookieProcessor(CookieJar()))
        _, home = await_http(client, origin, {200})
        parser = RequestToken()
        parser.feed(home.decode("utf-8"))
        assert parser.value, "The upload page did not establish a request token"

        compose("stop", "worker")
        queued, job = upload(client, origin, parser.value, "workstation.php", SOURCE)
        assert queued == 202, (queued, job)
        status_url = origin + "/status/" + job.decode()
        assert request(client, status_url)[0] == 202
        assert cleanup()["protected"] >= 1
        compose("restart", "redis")
        compose("up", "-d", "--wait", "--wait-timeout", "35", "redis")
        assert request(client, status_url)[0] == 202
        compose("start", "worker")
        _, published = await_http(client, status_url, {201})
        revision = json.loads(published)["new"]
        artifact_path = f"/uploads/user_upload/{revision}/graphs/All.svg"
        artifact_url = origin + artifact_path
        status, svg = request(client, artifact_url)
        assert status == 200 and b"<svg" in svg
        print("Queued project remained pending across Redis restart and published after worker restart.")

        compose("restart", "web")
        compose("up", "-d", "--wait", "--wait-timeout", "35", "web")
        host_and_port = compose("port", "web", "5000", capture=True)
        assert host_and_port.startswith("127.0.0.1:"), host_and_port
        origin = f"http://{host_and_port}"
        artifact_url = origin + artifact_path
        assert await_http(client, artifact_url, {200}) == (200, svg)
        print("The owner session and saved graph survived web restart.")

        start = b"<?php /* "
        suffix = b" */\n"
        full_budget = start + b"a" * (OWNER_LIMIT - len(start) - len(suffix)) + suffix
        rejected, payload = upload(client, origin, parser.value, "quota.php", full_budget)
        assert rejected == 507 and b"storage" in payload.lower(), (rejected, payload)
        accepted, failed = upload(client, origin, parser.value, "incomplete.php", b"<?php function sample(")
        assert accepted == 202, (accepted, failed)
        await_http(client, origin + "/status/" + failed.decode(), {404})
        reclaimed = cleanup()
        assert reclaimed["examined"] <= 5 and len(reclaimed["removed"]) == 1, reclaimed
        assert request(client, artifact_url) == (200, svg)
        assert request(build_opener(), artifact_url)[0] == 403
        print("Quota, invalid PHP, bounded cleanup, prior graph, and ownership passed.")
    finally:
        compose("down", "--volumes", "--rmi", "all")


if __name__ == "__main__":
    verify()
