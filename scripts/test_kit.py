"""Exercise the official asset boundary without a network or an installed manager."""
import hashlib
import io
import os
from pathlib import Path
import struct
import tarfile
import tomllib
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import package
import unpm_kit as kit


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CatalogTest(unittest.TestCase):
    def test_icon_and_managed_files(self):
        root = package.ROOT
        catalog = tomllib.loads((root / "unpm-catalog.toml").read_text(encoding="utf-8"))
        self.assertEqual((catalog["schema"], catalog["id"]), (2, "un-agent-link"))
        for os_name, ext in [("windows", ".exe"), ("linux", "")]:
            spec = catalog["platform"][os_name + "-x86_64"]
            exe = "un-agent-link" + ext
            self.assertEqual(spec["files"], [exe, "LICENSE", "README.md", "THIRD_PARTY_NOTICES.md"])
            if ext:
                self.assertEqual(spec["executable"], exe)
            else:
                self.assertEqual((spec["launch"], spec["executables"]), ("managed", [exe]))
        icon, = [m for m in catalog["media"] if m["role"] == "icon"]
        self.assertEqual(icon["path"], "assets/un-agent-link.png")
        self.assertEqual(icon["license"], "MIT")
        self.assertEqual(set(icon["alt"]), {"ja", "en"})
        png = (root / icon["path"]).read_bytes()
        self.assertEqual(icon["sha256"], digest(png))
        ico = (root / "assets/un-agent-link.ico").read_bytes()
        self.assertEqual(struct.unpack_from("<HHH", ico), (0, 1, 6))
        executable = os.environ.get("UAL_TEST_EXE")
        binary = Path(executable).read_bytes() if executable else None
        for i, size in enumerate([16, 24, 32, 48, 64, 256]):
            w, h, length, offset = struct.unpack_from("<BB6xII", ico, 6 + i * 16)
            self.assertEqual((w or 256, h or 256), (size, size))
            frame = ico[offset:offset + length]
            self.assertEqual(len(frame), length)
            if binary is not None:
                self.assertTrue(frame in binary, f"missing {size}px icon in Windows executable")
            self.assertEqual(frame[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(struct.unpack_from(">IIBB", frame, 16), (size, size, 8, 6))
        self.assertEqual(digest(ico), "de79269f8058fc05328bbe9124521b1f5be3cd123549e1c177a437b441c31d44")


class KitTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        self.assets = {"windows": self.root / kit.WINDOWS_ZIP, "linux": self.root / kit.LINUX_TAR}
        self.files = {name: name.encode() for name in (kit.MANAGER, kit.NOTICES, kit.LINUX)}
        with zipfile.ZipFile(self.assets["windows"], "x") as archive:
            for name in (kit.MANAGER, kit.NOTICES):
                archive.writestr(name, self.files[name])
        with tarfile.open(self.assets["linux"], "x:gz") as archive:
            entry = tarfile.TarInfo(kit.LINUX_TAR.removesuffix(".tar.gz") + "/" + kit.LINUX)
            entry.size = len(self.files[kit.LINUX])
            archive.addfile(entry, io.BytesIO(self.files[kit.LINUX]))
        lock = patch.dict(kit.LOCK, files={n: digest(b) for n, b in self.files.items()},
                          archives={p.name: digest(p.read_bytes()) for p in self.assets.values()})
        lock.start()
        self.addCleanup(lock.stop)

    def test_changed_or_missing_asset_never_runs_builder(self):
        for platform, path in self.assets.items():
            path.write_bytes(b"changed")
            with patch("package.subprocess.run") as run:
                with self.assertRaisesRegex(ValueError, "unexpected UNPM input"):
                    package.managed_archive(self.stage, self.root, "1.0.0", self.root, platform == "windows")
                run.assert_not_called()
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                kit.verify(self.root, platform)

    def test_inner_pins(self):
        self.assertEqual(kit.verify(self.root), self.files)
        for name in self.files:
            with patch.dict(kit.LOCK["files"], {name: "0" * 64}):
                with self.assertRaisesRegex(ValueError, "unexpected UNPM input"):
                    kit.verify(self.root)

    def test_aliased_input_rejected(self):
        os.link(self.assets["linux"], self.root / "alias")
        with self.assertRaisesRegex(ValueError, "linked file"):
            kit.verify(self.root)

    def test_frozen_builder_and_single_trailing_product_version(self):
        (self.root / "Cargo.toml").write_text("not a builder")
        for windows in (False, True):
            with patch("package.subprocess.run") as run:
                package.managed_archive(self.stage, self.root, "2.3.4", self.root, windows)
            cmd = run.call_args.args[0]
            self.assertEqual(run.call_args.kwargs["cwd"], package.ROOT)
            self.assertEqual(cmd[:6], ["cargo", "run", "--frozen", "-p", "ual-packager", "--"])
            self.assertEqual((cmd[-1], cmd.count("2.3.4")), ("2.3.4", 1))
            if windows:
                self.assertEqual(cmd[-4].read_bytes(), self.files[kit.MANAGER])
                self.assertEqual(cmd[-3:-1], [digest(self.files[kit.MANAGER]), kit.LOCK["manager"]])
                self.assertTrue((self.stage / "THIRD_PARTY_NOTICES.md").read_bytes().endswith(self.files[kit.NOTICES]))
            else:
                self.assertEqual(cmd[-2:], ["linux", "2.3.4"])
                self.assertFalse(list(self.stage.iterdir()))


if __name__ == "__main__":
    unittest.main()
