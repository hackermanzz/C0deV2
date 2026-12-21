import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from codevisor.pipeline import archive_intake as intake


class IntakeLimitsTests(unittest.TestCase):
    def test_archive_limits_leave_source_unpublished(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            archive = project / "app.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as stream:
                stream.writestr("a.php", "a" * 256)
                stream.writestr("b.php", "b" * 256)
            for limit, value in (("MAX_ARCHIVE_BYTES", 32), ("MAX_MEMBERS", 1),
                                 ("MAX_MEMBER_BYTES", 255), ("MAX_TOTAL_BYTES", 511),
                                 ("MAX_COMPRESSION_RATIO", 2)):
                with self.subTest(limit=limit), patch.object(intake, limit, value):
                    with self.assertRaises(intake.ArchiveIntakeError):
                        intake.extract_php_archive(archive, project)
                    self.assertEqual(list(project.iterdir()), [archive])

    def test_rejects_nonregular_members(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            archive = project / "app.zip"
            member = zipfile.ZipInfo("alias.php")
            member.create_system = 3
            member.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr(member, "original.php")
            with self.assertRaises(intake.ArchiveIntakeError):
                intake.extract_php_archive(archive, project)
            self.assertEqual(list(project.iterdir()), [archive])
