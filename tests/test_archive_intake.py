import os
import tempfile
import unittest
import zipfile
from types import SimpleNamespace

from codevisor.pipeline.archive_intake import ArchiveIntakeError, extract_php_archive


class ArchiveIntakeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = self.temp.name
        self.archive = os.path.join(self.root, "input.zip")
        self.destination = os.path.join(self.root, "project")

    def tearDown(self):
        self.temp.cleanup()

    def make_zip(self, members):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, body in members:
                zf.writestr(name, body)

    def test_extracts_only_php_and_preserves_tree(self):
        self.make_zip([("app/index.php", "<?php echo 1;"), ("app/readme.txt", "docs")])
        source = extract_php_archive(self.archive, self.destination)
        self.assertTrue(os.path.isfile(os.path.join(source, "app", "index.php")))
        self.assertFalse(os.path.exists(os.path.join(source, "app", "readme.txt")))

    def test_rejects_traversal_without_publishing(self):
        self.make_zip([("safe.php", "<?php"), ("../outside.php", "<?php")])
        with self.assertRaises(ArchiveIntakeError):
            extract_php_archive(self.archive, self.destination)
        self.assertFalse(os.path.exists(os.path.join(self.destination, "source", "safe.php")))
        self.assertFalse(os.path.exists(os.path.join(self.root, "outside.php")))

    def test_refuses_to_overwrite_existing_source(self):
        os.makedirs(self.destination)
        path = os.path.join(self.destination, "source", "existing.php")
        os.makedirs(os.path.dirname(path))
        with open(path, "w") as f:
            f.write("original")
        self.make_zip([("existing.php", "replacement"), ("new.php", "<?php")])
        with self.assertRaises(ArchiveIntakeError):
            extract_php_archive(self.archive, self.destination)
        with open(path) as f:
            self.assertEqual(f.read(), "original")
        self.assertFalse(os.path.exists(os.path.join(self.destination, "source", "new.php")))

    def test_rejects_portability_and_raw_backslash_aliases(self):
        bad_names = ["C:/outside.php", "../outside.php", "name./file.php", "CON.php"]
        for name in bad_names:
            with self.subTest(name=name):
                self.make_zip([(name, "<?php")])
                with self.assertRaises(ArchiveIntakeError):
                    extract_php_archive(self.archive, self.destination)
        raw_windows_path = SimpleNamespace(
            filename="dir/inside.php", orig_filename="dir\\inside.php", external_attr=0
        )
        from codevisor.pipeline.archive_intake import _member_path
        with self.assertRaises(ArchiveIntakeError):
            _member_path(raw_windows_path)

    def test_rejects_duplicate_and_case_alias_paths(self):
        for members in [
            [("a.php", "one"), ("a.php", "two")],
            [("a.php", "one"), ("A.PHP", "two")],
            [("App/a.php", "one"), ("app/b.php", "two")],
        ]:
            self.make_zip(members)
            with self.assertRaises(ArchiveIntakeError):
                extract_php_archive(self.archive, self.destination)

    def test_rejects_source_sidecar_and_file_directory_collisions(self):
        for members in [
            [("foo.php", "<?php"), ("foo.txt/bar.php", "<?php")],
            [("item", "data"), ("item/child.php", "<?php")],
        ]:
            self.make_zip(members)
            with self.assertRaises(ArchiveIntakeError):
                extract_php_archive(self.archive, self.destination)
        self.assertFalse(os.path.exists(os.path.join(self.destination, "source")))

    def test_preserves_uppercase_php_suffix_and_uses_source_subtree(self):
        self.make_zip([("MyApp/Index.PHP", "<?php")])
        source = extract_php_archive(self.archive, self.destination)
        self.assertTrue(source.endswith(os.path.join("project", "source")))
        self.assertTrue(os.path.isfile(os.path.join(source, "MyApp", "Index.PHP")))

    def test_rejects_archives_without_php(self):
        self.make_zip([("readme.txt", "docs")])
        with self.assertRaisesRegex(ArchiveIntakeError, "no PHP"):
            extract_php_archive(self.archive, self.destination)
        self.assertFalse(os.path.exists(os.path.join(self.destination, "source")))

    def test_invalid_archive_error_propagates(self):
        with open(self.archive, "wb") as f:
            f.write(b"not a zip")
        with self.assertRaises(zipfile.BadZipFile):
            extract_php_archive(self.archive, self.destination)


if __name__ == "__main__":
    unittest.main()
