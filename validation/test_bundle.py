"""Negative checks of release validation using new, disposable fixtures."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from bundle import archive, manifest, preflight, safe, verify_words, verify_zip


class BundleTests(unittest.TestCase):
    def test_reserved_paths(self):
        for name in ("../a", "/absolute.txt", "a\\b", "c:/a", "::", "a//b", "COM1.doc", "a/NUL", "a/..", "d./x"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                safe(name)
        for name in ("Nexora.exe", "docs/BUILD.md", "assets/fields.tsv", "SBOM.cdx.json", "DEMO/DEMO-REQ.pdf"):
            safe(name)

    def test_sensitive_data(self):
        for marker in ("C:" + "/Users/" + "sample/test", "github_" + "pat_" + "0123456789" * 2,
                       "-----BEGIN " + "PRIVATE KEY-----"):
            for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
                with self.subTest(encoding=encoding), self.assertRaises(ValueError):
                    verify_words(marker.encode(encoding), "test")

    def test_case_collision(self):
        with self.assertRaises(ValueError):
            preflight({"a.txt": b"a", "A.txt": b"b"})

    def test_document_dependencies(self):
        preflight({"docs/README.md": b"[Plan](../PLAN.md)", "PLAN.md": b"ok"})
        for link in ("../missing.md", "../../escape"):
            with self.subTest(link=link), self.assertRaises(ValueError):
                preflight({"docs/README.md": f"[Plan]({link})".encode()})

    def test_determinism_and_tamper(self):
        with TemporaryDirectory() as working:
            a = Path(working) / "a.zip"
            b = Path(working) / "b.zip"
            files = {"document.txt": b"synthetic", "DEMO/report.pdf": b"sample"}
            other = dict(reversed(list(files.items())))
            self.assertEqual(manifest(files), manifest(other))
            archive(a, files)
            archive(b, other)
            self.assertEqual(a.read_bytes(), b.read_bytes())
            verify_zip(a, files)
            with self.assertRaises(ValueError):
                verify_zip(a, dict(files, **{"document.txt": b"tampered!"}))
            with ZipFile(b, "a") as package:
                package.writestr("extra.txt", b"unapproved")
            with self.assertRaises(ValueError):
                verify_zip(b, files)


if __name__ == "__main__":
    unittest.main()
