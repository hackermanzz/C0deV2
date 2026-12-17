"""Connector link and broker routes through real Unix sockets, with a scripted host on a pipe."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from threading import Thread
import time
import unittest
from unittest.mock import patch

import connector_link
from connector_link import ConnectorLink, send_request
from connector_protocol import validate_command, validate_report, validate_status
from review_broker import ReviewBroker


class UnixHTTP(HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self.path_ = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path_)


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class Host:
    """The workstation end of `docker exec -i ... connector_link`."""

    def __init__(self):
        link_in, self.host_out = os.pipe()
        self.host_in, link_out = os.pipe()
        self.link_reader = os.fdopen(link_in, "rb")
        self.link_writer = os.fdopen(link_out, "wb")
        self.commands = []
        self.states = {"codex": "off", "claude": "off"}
        self.reply = None  # override the next reply (raw bytes)

    def run(self):
        with os.fdopen(self.host_in, "rb") as incoming, os.fdopen(self.host_out, "wb") as outgoing:
            for line in incoming:
                command = json.loads(line)
                self.commands.append(command)
                if isinstance(command, dict):
                    self.states[command["account"]] = "starting" if command["op"] == "connect" else "off"
                raw, self.reply = self.reply, None
                outgoing.write(raw or json.dumps(self.states).encode() + b"\n")
                outgoing.flush()


class Environment:
    def __init__(self, test, attach=True):
        folder = TemporaryDirectory()
        test.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "review.sock")
        self.address = str(Path(folder.name) / "connector.sock")
        self.broker = ReviewBroker(self.path)
        relay = patch("review_broker.send_connector_request",
                      lambda payload, timeout=1: send_request(payload, timeout=timeout, address=self.address))
        relay.start()
        test.addCleanup(relay.stop)
        Thread(target=self.broker.serve_forever, daemon=True).start()
        test.addCleanup(self.broker.server_close)
        test.addCleanup(self.broker.shutdown)
        self.link = self.host = None
        if attach:
            self.host = Host()
            self.link = ConnectorLink(self.address, reader=self.host.link_reader, writer=self.host.link_writer)
            Thread(target=self.host.run, daemon=True).start()
            Thread(target=self.link.serve_forever, daemon=True).start()
            runner = Thread(target=self.link.run, daemon=True)
            runner.start()

            def detach():
                self.link.disconnected.set()
                self.link.wake.set()
                self.link.shutdown()
                self.link.server_close()
                self.host.link_writer.close()  # the host sees EOF and closes its side, ending run()
                runner.join(5)
                self.host.link_reader.close()
            test.addCleanup(detach)

    def ask(self, payload):
        return send_request(payload, timeout=3, address=self.address)

    def request(self, method, path):
        connection = UnixHTTP(self.path)
        try:
            connection.request(method, path, b"" if method == "POST" else None,
                               {"Content-Length": "0"} if method == "POST" else {})
            response = connection.getresponse()
            payload = response.read()
            return response.status, json.loads(payload) if payload else None
        finally:
            connection.close()


class ProtocolTests(unittest.TestCase):
    def test_commands_and_reports_are_a_closed_vocabulary(self):
        self.assertTrue(validate_command("status"))
        self.assertTrue(validate_command({"op": "connect", "account": "claude"}))
        for bad in ("codex", {"op": "run", "account": "claude"}, {"op": "connect", "account": "gemini"},
                    {"op": "connect", "account": "claude", "command": "calc.exe"}, ["connect", "claude"]):
            self.assertFalse(validate_command(bad), bad)
        self.assertEqual(validate_report({"codex": "on", "claude": "needs_cli"}), {"codex": "on", "claude": "needs_cli"})
        for bad in ({"codex": "on"}, {"codex": "on", "claude": "hacked"}, {"codex": "on", "claude": "off", "x": "off"}):
            with self.assertRaises(ValueError):
                validate_report(bad)
        self.assertEqual(validate_status({"connector": True, "accounts": {"codex": "x"}}), {"connector": False})


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.env = Environment(self)

    def status(self):
        return self.env.ask("status")

    def test_status_reflects_host_reports(self):
        self.assertTrue(wait_for(lambda: self.status()["connector"]))
        self.assertEqual(self.status(), {"connector": True, "accounts": {"codex": "off", "claude": "off"}})

    def test_connect_is_delivered_without_waiting_for_the_poll(self):
        self.assertTrue(wait_for(lambda: self.status()["connector"]))
        started = time.monotonic()
        self.assertEqual(self.env.ask({"op": "connect", "account": "claude"}), {"accepted": True})
        self.assertTrue(wait_for(lambda: {"op": "connect", "account": "claude"} in self.env.host.commands))
        self.assertLess(time.monotonic() - started, connector_link.POLL_SECONDS)
        self.assertTrue(wait_for(lambda: self.status()["accounts"]["claude"] == "starting"))

    def test_invalid_requests_are_ignored(self):
        self.assertTrue(wait_for(lambda: self.status()["connector"]))
        for bad in ({"op": "run", "account": "claude"}, {"op": "connect", "account": "claude", "argv": ["x"]}, "codex"):
            self.assertIsNone(self.env.ask(bad))
        time.sleep(0.1)
        self.assertTrue(all(c == "status" for c in self.env.host.commands))

    def test_invalid_host_report_disconnects_the_link(self):
        self.assertTrue(wait_for(lambda: self.status()["connector"]))
        self.env.host.reply = json.dumps({"codex": "on", "claude": "open calc"}).encode() + b"\n"
        self.env.ask({"op": "connect", "account": "codex"})
        self.assertTrue(wait_for(lambda: self.env.link.disconnected.is_set()))
        self.assertEqual(self.status(), {"connector": False})
        self.assertEqual(self.env.ask({"op": "connect", "account": "codex"}), {"accepted": False})


class BrokerRouteTests(unittest.TestCase):
    def test_routes_relay_status_and_fixed_commands(self):
        env = Environment(self)
        self.assertTrue(wait_for(lambda: env.request("GET", "/connector")[1]["connector"]))
        self.assertEqual(env.request("POST", "/connector/connect/codex"), (202, {"accepted": True}))
        self.assertTrue(wait_for(lambda: env.request("GET", "/connector")[1]["accounts"]["codex"] == "starting"))
        for path in ("/connector/connect/gemini", "/connector/login/codex", "/connector/connect/codex/x", "/connector/"):
            self.assertEqual(env.request("POST", path)[0], 404, path)

    def test_routes_without_a_host_connector(self):
        env = Environment(self, attach=False)
        self.assertEqual(env.request("GET", "/connector"), (200, {"connector": False}))
        self.assertEqual(env.request("POST", "/connector/connect/claude"), (503, {"accepted": False}))


if __name__ == "__main__":
    unittest.main()
