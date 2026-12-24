"""Check official UNPM archives before reading any manager or notice bytes."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import tarfile
import zipfile

import release

LOCK = json.loads(Path(__file__).with_name("unpm-kit.json").read_bytes(),
                  object_pairs_hook=release.unique)
MANAGER = "un-packagemanager.exe"
NOTICES = "UNPM-NOTICES.md"
LINUX = "un-packagemanager"
BASE = "un-packagemanager-" + LOCK["manager"]
WINDOWS_ZIP = BASE + "-windows-x86_64.zip"
LINUX_TAR = BASE + "-linux-x86_64.tar.gz"


def check(name, data, section):
    if hashlib.sha256(data).hexdigest() != LOCK[section][name]:
        raise ValueError("unexpected UNPM input: " + name)
    return data


def verify(root, platform=None):
    if (LOCK["schema"] != 2 or set(LOCK["archives"]) != {WINDOWS_ZIP, LINUX_TAR}
            or set(LOCK["files"]) != {MANAGER, NOTICES, LINUX}
            or platform not in (None, "windows", "linux")):
        raise ValueError("unexpected kit configuration")
    release.regular(root, stat.S_IFDIR)

    def archive(name):
        path = root / name
        release.regular(path, stat.S_IFREG)
        return io.BytesIO(check(name, release.read(path, release.LIMIT), "archives"))

    files = {}
    if platform != "linux":
        with zipfile.ZipFile(archive(WINDOWS_ZIP)) as src:
            for name in (MANAGER, NOTICES):
                files[name] = check(name, src.read(name), "files")
    if platform != "windows":
        with tarfile.open(fileobj=archive(LINUX_TAR), mode="r:gz") as src:
            entry = src.getmember(LINUX_TAR.removesuffix(".tar.gz") + "/" + LINUX)
            release.require(entry.isfile(), "invalid Linux manager")
            files[LINUX] = check(LINUX, src.extractfile(entry).read(), "files")
    return files


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--platform", choices=("windows", "linux"))
    args = parser.parse_args()
    try:
        inputs = verify(args.directory, args.platform)
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Rejected: {error}\n")
    print(f"PASS: UNPM {LOCK['manager']}, {', '.join(inputs)}")
