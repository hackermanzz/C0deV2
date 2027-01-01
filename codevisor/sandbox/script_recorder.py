"""Runs inside the script container, around an operator's script or a proof of concept.

It notes each HTTP request of the script and its answer, so that Studio can show them. urllib and requests both send
through http.client, so that is the only place to look. The script itself does not change.

confirm_sandbox.run_script fills in the two lines NONCE = None and SCRIPT = None and reads the notes from stderr. Each
note is one JSON object between NONCE marks. A request has one note when its answer starts and one when its text was
read. The later note replaces the earlier one.

It also lets a script use the address that the operator sees in the browser, http://cvm-<run>.localhost:<port>/. That
name and port exist only on the operator's computer. In this network the site is http://wp/.
"""

import atexit
import http.client
import json
import linecache
import re
import socket
import sys
import threading
import time
import traceback
import types
import zlib

NONCE = None
SCRIPT = None

MAX_REQUESTS = 25
MAX_BODY = 16 * 1024  # bytes of a request
MAX_ANSWER = 200 * 1024  # bytes of an answer
MAX_HEADERS = 30
NAME = "script.py"
BROWSER_NAME = re.compile(r"cvm-[0-9a-f]{8}\.localhost", re.IGNORECASE)

Connection, Response = http.client.HTTPConnection, http.client.HTTPResponse
lock = threading.RLock()
notes = []
room = 1500 * 1024  # characters of all notes. confirm_sandbox.SCRIPT_OUTPUT is larger, so no note is lost.


def text(data, limit, encoding=""):
    """(text, cut) of the first bytes of a body."""
    data = bytes(data)
    if encoding in ("gzip", "deflate"):
        try:
            data = zlib.decompressobj(47).decompress(data, limit + 1)
        except zlib.error:
            pass
    return data[:limit].decode("utf-8", "replace"), len(data) > limit


def pairs(headers):
    return [[str(name)[:100], str(value)[:1000]] for name, value in headers][:MAX_HEADERS]


def plain(value):
    return value.decode("latin-1") if isinstance(value, bytes) else str(value)


def getaddrinfo(host, port, *args, **options):
    """Only the connection goes to the site. The Host header and the cookies keep the browser's address."""
    if BROWSER_NAME.fullmatch(plain(host)):
        host, port = "wp", 80
    return resolve(host, port, *args, **options)


def write(note):
    global room
    body, cut = text(note["sent"], MAX_BODY)
    answer, answer_cut = text(note["read"], MAX_ANSWER, note["encoding"])
    public = {**note["public"], "body": body, "body_cut": cut, "response": answer, "response_cut": answer_cut}
    with lock:
        line = json.dumps(public)
        if len(line) > room:
            line = json.dumps({**public, "response": "", "response_cut": True})
        room -= len(line)
        sys.__stderr__.write("\x1e%s%s\x1e\n" % (NONCE, line))
        sys.__stderr__.flush()


def flush():
    with lock:
        for note in notes:
            if note["open"]:
                note["open"] = False
                write(note)


def putrequest(self, method, url, *args, **options):
    flush()
    port = "" if self.port in (80, None) else ":%d" % self.port
    address = plain(url) if "://" in plain(url) else "http://%s%s%s" % (self.host, port, plain(url))
    self._note = {"sent": bytearray(), "read": bytearray(), "encoding": "", "head": False, "open": False,
                  "start": time.monotonic(),
                  "public": {"id": 0, "method": plain(method)[:20], "url": address[:4000], "headers": [], "status": None,
                             "response_headers": [], "error": "", "ms": 0}}
    return originals["putrequest"](self, method, url, *args, **options)


def putheader(self, header, *values):
    note = getattr(self, "_note", None)
    if note:
        note["public"]["headers"] += pairs([(plain(header), ", ".join(plain(value) for value in values))])
    return originals["putheader"](self, header, *values)


def add(note):
    """Give the note its number. False when there are enough notes."""
    with lock:
        if len(notes) >= MAX_REQUESTS:
            return False
        notes.append(note)
        note["public"]["id"] = len(notes)
        return True


def fail(note, error):
    note["public"]["error"] = ("%s: %s" % (type(error).__name__, error))[:300]
    write(note)


def send(self, data):
    note = getattr(self, "_note", None)
    if note and not note["head"]:
        note["head"] = True  # the first block holds the request line and the headers
    elif note and isinstance(data, (bytes, bytearray, memoryview)) and len(note["sent"]) <= MAX_BODY:
        note["sent"] += bytes(data)[:MAX_BODY + 1]
    try:
        return originals["send"](self, data)
    except OSError as error:  # no connection, so getresponse() is not called
        if note and add(note):
            self._note = None
            fail(note, error)
        raise


def getresponse(self, *args, **options):
    note, self._note = getattr(self, "_note", None), None
    if note is None or not add(note):
        return originals["getresponse"](self, *args, **options)
    public = note["public"]
    try:
        response = originals["getresponse"](self, *args, **options)
    except BaseException as error:
        fail(note, error)
        raise
    public.update(status=response.status, response_headers=pairs(response.getheaders()),
                  ms=int((time.monotonic() - note["start"]) * 1000))
    note["encoding"] = (response.getheader("Content-Encoding") or "").lower()
    write(note)
    note["open"] = True
    response._note = note
    return response


def reader(name):
    original = getattr(Response, name)

    def read(self, *args, **options):
        note = getattr(self, "_note", None)
        if note is None:
            return original(self, *args, **options)
        self._note = None  # a read method can call another one
        try:
            result = original(self, *args, **options)
        finally:
            self._note = note
        if len(note["read"]) <= MAX_ANSWER:
            data = result if name != "readinto" else bytes(args[0][:result])
            note["read"] += data[:MAX_ANSWER + 1]
        return result
    return read


originals = {name: getattr(Connection, name) for name in ("putrequest", "putheader", "send", "getresponse")}
Connection.putrequest, Connection.putheader, Connection.send = putrequest, putheader, send
Connection.getresponse = getresponse
for method in ("read", "read1", "readinto"):
    setattr(Response, method, reader(method))
resolve, socket.getaddrinfo = socket.getaddrinfo, getaddrinfo
atexit.register(flush)

main = types.ModuleType("__main__")
sys.modules["__main__"] = main
linecache.cache[NAME] = (len(SCRIPT), None, SCRIPT.splitlines(True), NAME)  # an error then shows the line of the script
try:
    exec(compile(SCRIPT, NAME, "exec"), main.__dict__)
except Exception as error:
    # Without the frames of this file, as if the script ran alone.
    traceback.print_exception(type(error), error, error.__traceback__.tb_next)
    sys.exit(1)
