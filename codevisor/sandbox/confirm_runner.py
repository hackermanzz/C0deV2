"""Runner for the confirmation sandbox: HTTP client, hit listener and egress probe (stdlib only).

Commands: serve | request | hits | egress | relay | screenshot. Runs inside the runner container on the sandbox's
internal network. `request` reads a JSON list on stdin and writes a JSON list on stdout. `screenshot` reads one
JSON item on stdin and renders a page in headless Chromium.
Response headers are a dict of lower-case name -> value; repeated headers are joined with "\n".
"""

import base64
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TARGET_HOST = "wp"
TARGET_PORT = 80
HITS_FILE = "/tmp/cvm-hits.jsonl"
LISTEN = ("0.0.0.0", 8080)
RELAY_LISTEN = ("0.0.0.0", 8081)
BODY_CAP = 1024 * 1024
HIT_BODY_CAP = 4096
TIMEOUT = 30
EGRESS_TARGETS = (("1.1.1.1:443", ("1.1.1.1", 443)), ("8.8.8.8:53", ("8.8.8.8", 53)),
                  ("host.docker.internal:80", ("host.docker.internal", 80)))

CHROMIUM = "/usr/bin/chromium"
SHOT_DIR = "/tmp/cvm-shots"
SHOT_WINDOW = "1280,1600"
SHOT_TIMEOUT = 45
SHOT_CAP = 3 * 1024 * 1024
SHOT_REDIRECTS = 3
MARKER_TOKEN = re.compile(r"cvm[0-9a-f]{6,32}")
# Wraps each visible text node that holds a marker in <mark> and scrolls the first one into view, so the
# viewport-sized screenshot shows it. Runs only in the rendered copy, never in the sandbox's WordPress.
HIGHLIGHT_JS = (
    "addEventListener('DOMContentLoaded',function(){var t=%s,s={SCRIPT:1,STYLE:1,TEXTAREA:1,TITLE:1,NOSCRIPT:1},"
    "w=document.createTreeWalker(document.body||document.documentElement,NodeFilter.SHOW_TEXT),n,h=[];"
    "while(n=w.nextNode()){if(!s[n.parentNode.nodeName]&&t.some(function(x){return n.nodeValue.indexOf(x)>=0}))"
    "h.push(n)}h.forEach(function(n){var m=document.createElement('mark');"
    "m.style.cssText='background:#ffeb3b;outline:3px solid #d32f2f';n.parentNode.replaceChild(m,n);"
    "m.appendChild(n)});var f=document.querySelector('mark,'+t.map(function(x){return 'cvm-'+x.slice(3)})"
    ".join(','));if(f){f.scrollIntoView({block:'center'})}});")

NO_DIALOGS = "window.alert=window.confirm=window.prompt=window.print=function(){};"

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


def annotate(html, markers):
    """The page as the harness received it, with a <base> so its styles and images load from the sandbox and
    each marker highlighted. Only this rendered copy changes; the recorded response stays as it was."""
    tokens = [token for token in markers if MARKER_TOKEN.fullmatch(token)]
    # A dialog waits for a click that never comes, so the screenshot would only time out.
    head = '<base href="http://%s/"><script>%s</script>' % (TARGET_HOST, NO_DIALOGS)
    if tokens:
        tags = ",".join("cvm-" + token[3:] for token in tokens)
        head += ("<style>%s{display:inline-block;min-width:16px;min-height:16px;background:#ffeb3b;"
                 "outline:3px solid #d32f2f}</style>" % tags)
        head += "<script>" + HIGHLIGHT_JS % json.dumps(tokens) + "</script>"
    # After the doctype, so the page keeps its standards mode.
    doctype = re.match(r"\s*<!doctype[^>]*>", html, re.I)
    return html[:doctype.end()] + head + html[doctype.end():] if doctype else head + html


def render(html, markers, name):
    """PNG bytes of `html` rendered at SHOT_WINDOW. Chromium's own sandbox needs privileges this container
    does not have (no capabilities, no user namespaces), so it runs with --no-sandbox inside the container's
    limits: no network route out, read-only root, unprivileged user."""
    os.makedirs(SHOT_DIR, exist_ok=True)
    page, image = os.path.join(SHOT_DIR, name + ".html"), os.path.join(SHOT_DIR, name + ".png")
    with open(page, "w", encoding="utf-8") as handle:
        handle.write(annotate(html, markers))
    argv = [CHROMIUM, "--headless", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--hide-scrollbars",
            "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-sync",
            "--disable-background-networking", "--disable-component-update", "--mute-audio",
            "--user-data-dir=" + os.path.join(SHOT_DIR, "profile"), "--crash-dumps-dir=" + SHOT_DIR,
            "--window-size=" + SHOT_WINDOW, "--virtual-time-budget=5000", "--screenshot=" + image, "file://" + page]
    try:
        subprocess.run(argv, capture_output=True, timeout=SHOT_TIMEOUT, check=False,
                       env={"HOME": SHOT_DIR, "PATH": "/usr/bin:/bin", "XDG_CONFIG_HOME": SHOT_DIR,
                            "XDG_CACHE_HOME": SHOT_DIR})
        with open(image, "rb") as handle:
            data = handle.read(SHOT_CAP + 1)
    finally:
        for path in (page, image):
            try:
                os.remove(path)
            except OSError:
                pass
    if len(data) > SHOT_CAP or not data.startswith(b"\x89PNG"):
        raise ValueError("Chromium produced no usable image")
    return data


def _is_page(response):
    return "text/html" in str((response.get("headers") or {}).get("content-type", "")).lower()


def fetch_page(request):
    """GET a page as the request's role, following redirects that stay on the sandbox site."""
    response, path = None, request.get("path") or "/"
    item = dict(request, method="GET", body=None, json=None)
    for _ in range(SHOT_REDIRECTS + 1):
        response = send_one(item)
        location = (response.get("headers") or {}).get("location", "")
        if response.get("status") not in (301, 302, 303, 307, 308) or not location:
            break
        parts = urllib.parse.urlsplit(location)
        if parts.netloc not in ("", TARGET_HOST):
            break
        path = parts.path or "/"
        item = dict(item, path=path + ("?" + parts.query if parts.query else ""), query={})
    return response, path


def screenshot(item):
    """One screenshot: a page fetched as the item's role (`request`) or a response the test already received
    (`html`). Returns {label, status, path, png (base64) or null, error}."""
    result = {"label": str(item.get("label", "")), "status": None, "path": None, "png": None, "error": None}
    try:
        html = item.get("html")
        if item.get("request") is not None:
            response, result["path"] = fetch_page(item["request"])
            result["status"] = response.get("status")
            if response.get("error"):
                raise ValueError(response["error"])
            if not _is_page(response):
                raise ValueError("The page is not HTML (%s)" % (response.get("headers") or {}).get("content-type"))
            html = response.get("body") or ""
        if not isinstance(html, str):
            raise ValueError("Nothing to render")
        name = re.sub(r"[^a-z0-9]+", "-", result["label"].lower()).strip("-")[:40] or "page"
        result["png"] = base64.b64encode(render(html, item.get("markers") or [], name)).decode("ascii")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result["error"] = "%s: %s" % (type(error).__name__, str(error)[:200])
    return result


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


def _pipe(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass
    finally:
        for sock in (source, target):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def _forward(client, host, port):
    try:
        upstream = socket.create_connection((host, port), timeout=10)
        upstream.settimeout(None)
    except OSError:
        client.close()
        return
    threading.Thread(target=_pipe, args=(upstream, client), daemon=True).start()
    _pipe(client, upstream)
    client.close()
    upstream.close()


def relay(address=RELAY_LISTEN, host=TARGET_HOST, port=TARGET_PORT, ready=None):
    """Forward every connection to the sandbox WordPress and nowhere else. Runs in the kept sandbox's relay
    container, the only container with a published (loopback-only) port."""
    with socket.create_server(address, reuse_port=False) as server:
        if ready is not None:
            ready.set()
        while True:
            client, _ = server.accept()
            threading.Thread(target=_forward, args=(client, host, port), daemon=True).start()


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "serve":
        serve()
    elif command == "relay":
        relay(host=argv[2] if len(argv) > 2 else TARGET_HOST)
    elif command == "request":
        request_command(sys.stdin, sys.stdout)
    elif command == "hits":
        print(json.dumps(hits()))
    elif command == "egress":
        print(json.dumps(egress()))
    elif command == "screenshot":
        print(json.dumps(screenshot(json.load(sys.stdin))))
    else:
        sys.stderr.write("usage: confirm_runner.py serve|request|hits|egress|relay|screenshot\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
