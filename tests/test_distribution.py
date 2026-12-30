from configparser import ConfigParser
from email.parser import BytesParser
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile


@unittest.skipUnless(importlib.util.find_spec("setuptools"), "requires build backend")
class Distribution(unittest.TestCase):
    def check_archive(self, kind):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            docs = ("CHANGELOG.md", "SECURITY.md")
            for name in ("pyproject.toml", "LICENSE", "README.md", "MANIFEST.in", *docs):
                shutil.copy(name, temp)
            shutil.copytree("startupdiff", Path(temp, "startupdiff"))
            Path(temp, "BRIEF.md").write_text("private fixture")
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 f"from setuptools.build_meta import build_{kind} as build; build('dist')"],
                cwd=temp, capture_output=True)
            if kind == "wheel" and b"AttributeError: install_layout" in result.stderr:
                self.skipTest("system setuptools lacks install_layout")
            if kind == "wheel" and b"invalid command 'bdist_wheel'" in result.stderr:
                self.skipTest("wheel builder unavailable")
            self.assertEqual(result.returncode, 0, result.stderr[-500:])
            suffix = ".whl" if kind == "wheel" else ".tar.gz"
            archive = next(Path(temp, "dist").glob("*" + suffix))
            if kind == "wheel":
                with zipfile.ZipFile(archive) as package:
                    names = package.namelist()
                    info = "startupdiff-0.1.0.dist-info/"
                    metadata = BytesParser().parsebytes(package.read(info + "METADATA"))
                    self.assertEqual(metadata["Name"], "startupdiff")
                    self.assertEqual(metadata["Version"], "0.1.0")
                    self.assertEqual(metadata["Requires-Python"], ">=3.9")
                    scripts = ConfigParser()
                    scripts.read_string(package.read(info + "entry_points.txt").decode())
                    self.assertEqual(scripts["console_scripts"]["startupdiff"],
                                     "startupdiff.__main__:main")
            else:
                with tarfile.open(archive) as package:
                    names = package.getnames()
                for doc in docs:
                    self.assertTrue(any(Path(n).name == doc for n in names), doc)
            self.assertTrue(any(n.endswith("startupdiff/collect.py") for n in names))
            self.assertFalse(any(Path(n).name == "BRIEF.md" for n in names))

    def test_source_archive(self):
        self.check_archive("sdist")

    def test_wheel(self):
        self.check_archive("wheel")
