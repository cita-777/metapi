import io
import runpy
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path

preview = runpy.run_path(str(Path(__file__).with_name("extract-preview.py")))
check = preview["check_entries"]
extract = preview["extract"]


def entries():
    return [zipfile.ZipInfo(name) for name in (
        "manifest.json", "docs/index.html", "storybook/index.html", "demo/index.html", "demo/mockServiceWorker.js",
    )]


class PreviewTest(unittest.TestCase):
    def test_only_static_files(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
            for item in entries():
                archive.writestr(item, b"untrusted")
            archive.writestr("docs/assets/example.js", b"throw Error()")
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dist"
            extract(data, target)
            self.assertEqual((target / "demo/mockServiceWorker.js").read_bytes(), b"untrusted")
            self.assertFalse((target / "manifest.json").exists())
            self.assertEqual((target / "docs/assets/example.js").read_bytes(), b"throw Error()")
            with self.assertRaises(FileExistsError):
                extract(data, target)

    def test_paths(self):
        for name in ("docs/../file", "docs/a/../../file", "docs/./test", "/docs/file",
                     "docs/a\\b", "docs/a\x00b", "docs/index.html", "docs//a",
                     "docs/.assetsignore", "docs/_headers", "storybook/_redirects",
                     "demo/_worker.js", "demo/_routes.json", "docs/_worker.js", "docs/x\nfile", "other/foo"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(entries() + [zipfile.ZipInfo(name)])

    def test_all_sites_and_demo_worker_required(self):
        for missing in entries():
            with self.subTest(name=missing.filename), self.assertRaises(ValueError):
                check([item for item in entries() if item.filename != missing.filename])

    def test_special_files(self):
        for kind in (stat.S_IFLNK, stat.S_IFDIR, stat.S_IFIFO):
            items = entries()
            items[1].external_attr = (kind | 0o777) << 16
            with self.assertRaises(ValueError):
                check(items)

    def test_size(self):
        items = entries()
        items[1].file_size = 25 * 1024 * 1024
        check(items)
        items[1].file_size += 1
        with self.assertRaises(ValueError):
            check(items)

    def test_per_worker_limit(self):
        items = entries() + [zipfile.ZipInfo(f"docs/{n}.js") for n in range(19_999)]
        check(items)
        with self.assertRaises(ValueError):
            check(items + [zipfile.ZipInfo("docs/extra.js")])


if __name__ == "__main__":
    unittest.main()
