"""Runner for the confirmation sandbox: HTTP client, hit listener and egress probe (stdlib only).

Commands: serve | request | hits | egress. Runs inside the runner container on the sandbox's
internal network. `request` reads a JSON list on stdin and writes a JSON list on stdout.
Response headers are a dict of lower-case name -> value; repeated headers are joined with "\n".
"""

import http.client
import json
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET_HOST = "wp"
TARGET_PORT = 80
HITS_FILE = "/tmp/cvm-hits.jsonl"
LISTEN = ("0.0.0.0", 8080)
BODY_CAP = 1024 * 1024
HIT_BODY_CAP = 4096
TIMEOUT = 30
EGRESS_TARGETS = (("1.1.1.1:443", ("1.1.1.1", 443)), ("8.8.8.8:53", ("8.8.8.8", 53)),
                  ("host.docker.internal:80", ("host.docker.internal", 80)))

_hit_lock = threading.Lock()


def record_hit(entry, path=None):
    line = json.dumps(entry, separators=(",", ":"), sort_keys=True)
    with _hit_lock, open(path or HITS_FILE, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


class Listener(BaseHTTPRequestHandler):
    server_version = "cvm-listener"
    hits_path = None

    def _hit(self):
        length = min(int(self.headers.get("Content-Length") or 0), HIT_BODY_CAP)
        body = self.rfile.read(length) if length > 0 else b""
        parts = urllib.parse.urlsplit(self.path)
        record_hit({"time": time.time(), "method": self.command, "path": parts.path, "query": parts.query,
                    "headers": {key: value for key, value in self.headers.items()},
                    "body": body.decode("utf-8", "replace")}, self.hits_path)
        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _hit

    def log_message(self, *args):
        pass


def serve(address=LISTEN):
    server = ThreadingHTTPServer(address, Listener)
    server.daemon_threads = True
    server.serve_forever()


def _pairs(values):
    if isinstance(values, dict):
        return [(str(key), "" if value is None else str(value)) for key, value in values.items()]
    return [(str(key), str(value)) for key, value in values or []]


def send_one(item, host=None, port=None):
    started = time.monotonic()
    result = {"label": str(item.get("label", "")), "status": None, "headers": {}, "body": "",
              "body_truncated": False, "elapsed_ms": 0, "error": None}
    connection = None
    try:
        target = item.get("path") or "/"
        query = urllib.parse.urlencode(_pairs(item.get("query")))
        if query:
            target += ("&" if "?" in target else "?") + query
        headers = {"User-Agent": "cvm-runner", "Accept": "*/*", "Connection": "close"}
        headers.update({str(key): str(value) for key, value in (item.get("headers") or {}).items()})
        cookies = _pairs(item.get("cookies"))
        if cookies:
            headers["Cookie"] = "; ".join("%s=%s" % pair for pair in cookies)
        body = None
        if item.get("json") is not None:
            body = json.dumps(item["json"]).encode("utf-8")
            headers["Content-Type"] = "application/json"
        elif item.get("body") is not None:
            if isinstance(item["body"], str):
                body = item["body"].encode("utf-8")
            else:
                body = urllib.parse.urlencode(_pairs(item["body"])).encode("utf-8")
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        method = str(item.get("method") or "GET").upper()
        connection = http.client.HTTPConnection(host or TARGET_HOST, port or TARGET_PORT, timeout=TIMEOUT)
        connection.request(method, target, body=body, headers=headers)
        response = connection.getresponse()
        raw = response.read(BODY_CAP + 1)
        result["body_truncated"] = len(raw) > BODY_CAP
        result["body"] = raw[:BODY_CAP].decode("utf-8", "replace")
        result["status"] = response.status
        merged = {}
        for name, value in response.getheaders():
            merged[name.lower()] = merged[name.lower()] + "\n" + value if name.lower() in merged else value
        result["headers"] = merged
    except (OSError, http.client.HTTPException, ValueError, TypeError) as error:
        result["error"] = "%s: %s" % (type(error).__name__, str(error)[:200])
    finally:
        if connection is not None:
            connection.close()
    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    return result


def request_command(stdin, stdout):
    items = json.load(stdin)
    if not isinstance(items, list):
        raise ValueError("expected a JSON list")
    json.dump([send_one(item) for item in items], stdout)
    stdout.write("\n")


def hits(path=None):
    found = []
    try:
        with open(path or HITS_FILE, encoding="utf-8") as handle:
            for line in handle:
                try:
                    found.append(json.loads(line))
                except ValueError:
                    continue
    except FileNotFoundError:
        pass
    return found


def egress():
    report = {}
    for name, address in EGRESS_TARGETS:
        try:
            socket.create_connection(address, timeout=3).close()
            report[name] = "open"
        except OSError:
            report[name] = "blocked"
    previous = socket.getdefaulttimeout()
    socket.setdefaulttimeout(3)
    try:
        socket.getaddrinfo("example.com", 80)
        report["dns:example.com"] = "open"
    except OSError:
        report["dns:example.com"] = "blocked"
    finally:
        socket.setdefaulttimeout(previous)
    return report


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "serve":
        serve()
    elif command == "request":
        request_command(sys.stdin, sys.stdout)
    elif command == "hits":
        print(json.dumps(hits()))
    elif command == "egress":
        print(json.dumps(egress()))
    else:
        sys.stderr.write("usage: confirm_runner.py serve|request|hits|egress\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
