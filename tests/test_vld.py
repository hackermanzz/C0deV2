import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from codevisor.analysis import vld


VALID_DUMP = "Finding entry points\nfilename: input.php\nnumber of ops: 0\n"


class FakeProcess:
    def __init__(self, output, *, timeout=False):
        self.stdout = io.BytesIO(output)
        self.timeout = timeout
        self.killed = False

    def wait(self, timeout=None):
        if self.timeout and timeout is not None and not self.killed:
            raise subprocess.TimeoutExpired("php-test", timeout)
        return -9 if self.killed else 0

    def kill(self):
        self.killed = True

    def poll(self):
        return -9 if self.killed else 0


class GenerateVldTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.tmp_path = Path(self.temp_dir.name)

    def test_generate_vld_uses_argument_vector_and_writes_atomically(self):
        source = self.tmp_path / "-source with ' quote.php"
        source.write_text("<?php", encoding="utf-8")
        process = FakeProcess(VALID_DUMP.encode("utf-8"))

        with (
            patch.object(vld.shutil, "which", return_value="php-test"),
            patch.object(vld.subprocess, "Popen", return_value=process) as popen,
        ):
            output = vld.generate_vld(source)

        self.assertEqual(output, str(source.with_suffix(".txt")))
        self.assertEqual(source.with_suffix(".txt").read_text(encoding="utf-8"), VALID_DUMP)
        args, kwargs = popen.call_args
        self.assertEqual(
            args[0],
            [
                "php-test",
                "-l",
                "-d",
                "vld.active=1",
                "-d",
                "vld.execute=0",
                str(source.absolute()),
            ],
        )
        self.assertEqual(kwargs["stdout"], subprocess.PIPE)
        self.assertEqual(kwargs["stderr"], subprocess.STDOUT)
        self.assertFalse(process.killed)
        self.assertFalse(list(self.tmp_path.glob("*.tmp")))

    def test_generate_vld_rejects_missing_vld_and_preserves_existing_output(self):
        source = self.tmp_path / "source.php"
        output = source.with_suffix(".txt")
        source.write_text("<?php", encoding="utf-8")
        output.write_text("previous", encoding="utf-8")
        process = FakeProcess(b"PHP Warning: VLD missing")

        with (
            patch.object(vld.shutil, "which", return_value="php-test"),
            patch.object(vld.subprocess, "Popen", return_value=process),
        ):
            with self.assertRaisesRegex(vld.VldError, "verify the VLD extension"):
                vld.generate_vld(source)

        self.assertEqual(output.read_text(encoding="utf-8"), "previous")

    def test_generate_vld_reports_timeout_and_missing_php(self):
        source = self.tmp_path / "source.php"
        source.write_text("<?php", encoding="utf-8")
        process = FakeProcess(b"", timeout=True)

        with (
            patch.object(vld.shutil, "which", return_value="php-test"),
            patch.object(vld.subprocess, "Popen", return_value=process),
        ):
            with self.assertRaisesRegex(vld.VldError, "timed out"):
                vld.generate_vld(source)
        self.assertTrue(process.killed)

        with patch.object(vld.shutil, "which", return_value=None):
            with self.assertRaisesRegex(vld.VldError, "not found on PATH"):
                vld.generate_vld(source)

    def test_generate_vld_rejects_output_over_budget(self):
        source = self.tmp_path / "large.php"
        source.write_text("<?php", encoding="utf-8")
        process = FakeProcess(b"x" * 65)

        with (
            patch.object(vld, "VLD_MAX_OUTPUT_BYTES", 64),
            patch.object(vld.shutil, "which", return_value="php-test"),
            patch.object(vld.subprocess, "Popen", return_value=process),
        ):
            with self.assertRaisesRegex(vld.VldError, "exceeded the 64-byte limit"):
                vld.generate_vld(source)

        self.assertTrue(process.killed)
        self.assertFalse(source.with_suffix(".txt").exists())

    def test_generate_vld_rejects_non_php_or_missing_input(self):
        for name in ["source.txt", "missing.php"]:
            with self.subTest(name=name), self.assertRaises(vld.VldError):
                vld.generate_vld(self.tmp_path / name)


if __name__ == "__main__":
    unittest.main()
