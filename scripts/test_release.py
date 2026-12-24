"""Offline asset checks using independent digests."""
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
import zipfile

import release


class Contract(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.version = "1.0.0-alpha.1"

    def package(self, platform, kind):
        path = self.root / release.filename(self.version, platform, kind)
        path.write_bytes(self.data)
        return path, self.version, platform, kind, self.digest

    def test_distinct_assets(self):
        names = {release.filename(self.version, *target) for target in release.TARGETS}
        self.assertEqual(len(names), 4)
        with self.assertRaises(ValueError):
            release.filename("../1.0.0", "linux", "portable")

    def test_invalid_layout_with_matching_digest(self):
        for platform, kind in release.TARGETS:
            with self.subTest(platform=platform, kind=kind):
                buf = io.BytesIO()
                if platform == "windows":
                    with zipfile.ZipFile(buf, "w") as archive:
                        archive.writestr("../file", b"data")
                else:
                    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                        archive.addfile(tarfile.TarInfo("../file"))
                self.data = buf.getvalue()
                self.digest = hashlib.sha256(self.data).hexdigest()
                with self.assertRaisesRegex(ValueError, "unexpected"):
                    release.verify(*self.package(platform, kind))

    def fixture(self, platform, kind):
        binary = "un-agent-link.exe" if platform == "windows" else "un-agent-link"
        files = {n: n.encode() for n in [binary, "README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"]}
        if platform == "windows" and kind == "managed":
            files.update({"un-package.json": b"{}", "un-packagemanager.exe": b"manager"})
        buf = io.BytesIO()
        folder = "un-agent-link-" + self.version
        if platform == "windows":
            with zipfile.ZipFile(buf, "w") as archive:
                for name, data in files.items():
                    archive.writestr(folder + "/" + name, data)
        else:
            with tarfile.open(fileobj=buf, mode="w:gz") as archive:
                for name, data in files.items():
                    info = tarfile.TarInfo(folder + "/" + name)
                    info.size = len(data)
                    info.mode = 0o755 if name == binary else 0o644
                    archive.addfile(info, io.BytesIO(data))
        self.data = buf.getvalue()
        self.digest = hashlib.sha256(self.data).hexdigest()
        return binary, files, folder

    def test_all_assets_without_sidecars(self):
        for platform, kind in release.TARGETS:
            with self.subTest(platform=platform, kind=kind):
                self.fixture(platform, kind)
                args = self.package(platform, kind)
                self.assertEqual(release.verify(*args), self.data)
                other = "portable" if kind == "managed" else "managed"
                with self.assertRaisesRegex(ValueError, "archive name"):
                    release.verify(args[0], self.version, platform, other, self.digest)
                with self.assertRaisesRegex(ValueError, "invalid SHA"):
                    release.verify(*args[:-1], "bad")
                args[0].write_bytes(self.data + b"changed")
                with self.assertRaisesRegex(ValueError, "hash mismatch"):
                    release.verify(*args)
                args[0].write_bytes(self.data)
                with self.assertRaisesRegex(ValueError, "archive name"):
                    release.verify(args[0], "1.0.0", platform, kind, self.digest)

    def test_stopped_installation(self):
        for platform in ("windows", "linux"):
            with self.subTest(platform=platform):
                if platform == "linux" and os.name == "nt":
                    self.skipTest("POSIX mode checks require a POSIX installation")
                binary, files, folder = self.fixture(platform, "managed")
                args = self.package(platform, "managed")
                dest = self.root / platform / folder
                dest.mkdir(parents=True)
                for name, content in files.items():
                    (dest / name).write_bytes(content)
                    (dest / name).chmod(0o755 if name == binary else 0o644)
                if platform == "linux":
                    record = dict(format="unpm-linux-local-1", product="un-agent-link",
                                  target="x86_64-unknown-linux-gnu", version=self.version,
                                  archive=self.digest,
                                  files={n: hashlib.sha256(v).hexdigest() for n, v in files.items()})
                    cached = dest / ".unpm-source.tar.gz"
                    cached.write_bytes(b"substitution")
                    with self.assertRaisesRegex(ValueError, "stored archive mismatch"):
                        release.verify(*args, installed=dest)
                    cached.write_bytes(self.data)
                    meta = dest / "un-package.json"
                    meta.write_text(json.dumps({**record, "archive": "0" * 64}), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "record mismatch"):
                        release.verify(*args, installed=dest)
                    meta.write_text(json.dumps({**record, "proof": ["legacy"]}), encoding="utf-8")
                    self.assertEqual(release.verify(*args, installed=dest), self.data)
                    meta.write_text(json.dumps(record), encoding="utf-8")
                self.assertEqual(release.verify(*args, installed=dest), self.data)
                marker = dest / ".unpm-transaction"
                marker.mkdir()
                with self.assertRaisesRegex(ValueError, "unfinished"):
                    release.verify(*args, installed=dest)
                marker.rmdir()
                (dest / binary).write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "installed file differs"):
                    release.verify(*args, installed=dest)


if __name__ == "__main__":
    unittest.main()
