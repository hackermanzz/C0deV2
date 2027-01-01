"""The recorder around a script (codevisor/sandbox/script_recorder.py), run as the container runs it."""

import gzip
import http.server
import subprocess
import sys
import threading
from unittest import TestCase

from codevisor.sandbox import confirm_sandbox as cs


class Page(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = ("%s %s %s" % (self.command, self.path, self.rfile.read(length).decode())).encode()
        if self.path == "/old":
            self.send_response(302)
            self.send_header("Location", "/new")
            body = b""
        else:
            self.send_response(404 if self.path == "/missing" else 200)
        if self.path == "/gzip":
            self.send_header("Content-Encoding", "gzip")
            body = gzip.compress(b"packed text")
        if self.path == "/long":
            body = b"y" * 300000
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_PUT = do_GET

    def log_message(self, *args):
        pass


class RecorderTests(TestCase):
    def setUp(self):
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = "http://127.0.0.1:%d" % self.server.server_port

    def run_script(self, script, *args):
        """(exit code, stdout, stderr without the notes, notes)"""
        wrapped, nonce = cs._recorded("import urllib.request as u, urllib.parse\nB = %r\n" % self.base + script)
        done = subprocess.run([sys.executable, "-I", "-u", "-", *args], input=wrapped.encode(), capture_output=True, timeout=30)
        errors, notes = cs._take_notes(done.stderr.decode(), nonce)
        self.assertNotIn(nonce, done.stdout.decode() + errors)
        return done.returncode, done.stdout.decode(), errors, notes

    def test_get_and_post_with_their_answers(self):
        code, out, errors, notes = self.run_script(
            "print(u.urlopen(B + '/a.php?x=1&y=a%20b').read().decode())\n"
            "print(u.urlopen(u.Request(B + '/b.php', data=b'user=guest&level=0', headers={'Cookie': 's=1'})).read(4))\n")
        self.assertEqual((code, out, errors), (0, "GET /a.php?x=1&y=a%20b \nb'POST'\n", ""))
        self.assertEqual([(n["method"], n["url"], n["status"], n["body"]) for n in notes],
                         [("GET", self.base + "/a.php?x=1&y=a%20b", 200, ""),
                          ("POST", self.base + "/b.php", 200, "user=guest&level=0")])
        self.assertEqual(notes[0]["response"], "GET /a.php?x=1&y=a%20b ")
        self.assertEqual(notes[1]["response"], "POST")  # what the script read
        self.assertIn(["Cookie", "s=1"], notes[1]["headers"])
        self.assertTrue(any(name == "Content-Length" for name, _ in notes[1]["response_headers"]))

    def test_redirect_error_gzip_and_long_answer(self):
        _, _, _, notes = self.run_script(
            "u.urlopen(B + '/old').read()\n"
            "try: u.urlopen(B + '/missing')\nexcept u.HTTPError as error: error.read()\n"
            "u.urlopen(B + '/gzip').read()\nu.urlopen(B + '/long').read()\n")
        self.assertEqual([n["status"] for n in notes], [302, 200, 404, 200, 200])
        self.assertEqual(notes[3]["response"], "packed text")
        self.assertEqual((len(notes[4]["response"]), notes[4]["response_cut"]), (200 * 1024, True))

    def test_many_long_answers_keep_every_request(self):
        code, _, _, notes = self.run_script("for n in range(25): u.urlopen(B + '/long').read()\n")
        self.assertEqual((code, len(notes)), (0, 25))
        self.assertTrue(notes[0]["response"])
        self.assertEqual((notes[-1]["status"], notes[-1]["response_cut"]), (200, True))

    def test_no_connection_is_noted(self):
        code, _, errors, notes = self.run_script("u.urlopen('http://127.0.0.1:9/x', timeout=3)\n")
        self.assertEqual((code, len(notes), notes[0]["status"]), (1, 1, None))
        self.assertIn("Refused", notes[0]["error"])
        self.assertIn("URLError", errors)

    def test_the_address_of_the_browser_reaches_the_site(self):
        # "wp" exists only in a sandbox network, so the test server takes its place.
        code, out, errors, notes = self.run_script(
            "import socket\nasked, scope = [], socket.getaddrinfo.__globals__\nreal = scope['resolve']\n"
            "def resolve(host, port, *args, **options):\n"
            "    asked.append((host, port))\n"
            "    return real('127.0.0.1', int(B.rsplit(':')[-1]), *args, **options)\n"
            "scope['resolve'] = resolve\n"
            "print(u.urlopen('http://cvm-1a2b3c4d.localhost:44384/config.php').read().decode())\n"
            "for name in ('example.com', 'cvm-1a2b3c4d.localhost.example.com', None): socket.getaddrinfo(name, 81)\n"
            "print(asked)\n")
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(out, "GET /config.php \n[('wp', 80), ('example.com', 81), "
                              "('cvm-1a2b3c4d.localhost.example.com', 81), (None, 81)]\n")
        self.assertEqual((notes[0]["url"], notes[0]["status"]),
                         ("http://cvm-1a2b3c4d.localhost:44384/config.php", 200))
        self.assertIn(["Host", "cvm-1a2b3c4d.localhost:44384"], notes[0]["headers"])

    def test_the_script_runs_as_if_it_ran_alone(self):
        code, out, errors, notes = self.run_script(
            "import sys\nclass A: pass\ndef f(): return A.__module__\n"
            "if __name__ == '__main__': print(sys.argv[1:], f())\nsys.exit(7)\n", "--target=x", "--yes")
        self.assertEqual((code, out, errors, notes), (7, "['--target=x', '--yes'] __main__\n", "", []))
        code, _, errors, _ = self.run_script("def broken():\n    return 1 / 0\nbroken()\n")
        self.assertEqual(code, 1)
        self.assertIn('File "script.py", line 4, in broken\n    return 1 / 0', errors)
        self.assertEqual(errors.count("File "), 2)
        code, _, errors, _ = self.run_script("def (\n")
        self.assertEqual(code, 1)
        self.assertIn("SyntaxError", errors)

    def test_only_the_first_requests_are_noted_and_all_are_sent(self):
        code, out, _, notes = self.run_script("for n in range(30): text = u.urlopen(B + '/%d' % n).read()\nprint(text)\n")
        self.assertEqual((code, out, len(notes)), (0, "b'GET /29 '\n", 25))

    def test_output_that_looks_like_a_note_stays_output(self):
        _, _, errors, notes = self.run_script("import sys\nsys.stderr.write('\\x1eabc{\"id\": 1}\\x1e\\n')\n")
        self.assertEqual((errors, notes), ('\x1eabc{"id": 1}\x1e\n', []))
