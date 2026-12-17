"""Check Docker Desktop discovery and signed-in startup without a host login or Docker socket."""

from subprocess import CompletedProcess
from unittest import TestCase
from unittest.mock import patch

import watch_codex as watcher


DOCKER = ("docker", "--host", watcher.ENGINE)
PROJECT = r"E:\Projects\code-visualizer"
CONTAINER = "a" * 64


class AutoConnectTests(TestCase):
    def test_only_inspected_broker_in_this_checkout_is_used(self):
        rows = [f"{'b'*64}|{PROJECT}-other", f"partial|{PROJECT}", f"{CONTAINER}|{PROJECT.lower()}"]
        with patch("watch_codex.subprocess.run", return_value=CompletedProcess([], 0, "\n".join(rows))) as run:
            self.assertEqual(watcher.running_broker(DOCKER, PROJECT), CONTAINER)
            self.assertIsNone(watcher.running_broker(DOCKER, PROJECT + "-missing"))
            self.assertIn("label=com.docker.compose.service=review-broker", run.call_args.args[0])

    def test_no_broker_waits_for_docker_event_without_invoking_codex(self):
        with patch("watch_codex.running_broker", return_value=None), patch("watch_codex.find_codex") as find, \
                patch("watch_codex.wait_for_start", return_value=True) as wait, \
                patch("watch_codex.time.time", return_value=123.9):
            self.assertLess(watcher.connect_when_ready(DOCKER, PROJECT), 1)
            wait.assert_called_once_with(DOCKER, 123)
            find.assert_not_called()

    def test_sign_out_and_recreation_recheck_login_and_identity(self):
        replacement = "c" * 64
        with patch("watch_codex.running_broker", side_effect=[CONTAINER, CONTAINER, replacement]), \
                patch("watch_codex.find_codex", return_value="codex"), \
                patch("watch_codex.chatgpt_login", side_effect=[False, True, True]), \
                patch("watch_codex.serve", side_effect=[1, 3]) as serve:
            self.assertGreater(watcher.connect_when_ready(DOCKER, PROJECT), 0)
            serve.assert_not_called()
            watcher.connect_when_ready(DOCKER, PROJECT)
            serve.assert_called_once_with("codex", watcher.DEFAULT_MODEL, CONTAINER, DOCKER)
            self.assertGreater(watcher.connect_when_ready(DOCKER, PROJECT), 0)
            serve.assert_called_with("codex", watcher.DEFAULT_MODEL, replacement, DOCKER)
