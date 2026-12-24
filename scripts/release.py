"""Check a package against the asset digest from a trusted release."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import tarfile
import zipfile

TARGETS = {
    ("linux", "managed"): "x86_64-unknown-linux-gnu",
    ("linux", "portable"): "x86_64-unknown-linux-gnu",
    ("windows", "managed"): "x86_64-pc-windows-msvc",
    ("windows", "portable"): "x86_64-pc-windows-gnu",
}
LIMIT = 128 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def filename(version, platform, kind):
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-(?:alpha|beta|rc)\.[1-9][0-9]*)?", version),
            "invalid version")
    require((platform, kind) in TARGETS, "invalid package type")
    suffix = ("-portable" if kind == "portable" else "") + (".tar.gz" if platform == "linux" else ".zip")
    return f"un-agent-link-{version}-{platform}-x86_64{suffix}"


def read(path, limit):
    require(path.is_file() and 0 < path.stat().st_size <= limit, "invalid file or size")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    require(0 < len(data) <= limit, "invalid length")
    return data


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate manifest key")
    return obj


def verify(path, version, platform, kind, digest, *, installed=None):
    """Caller supplies an independent asset digest, never a hash from the download."""
    require(path.name == filename(version, platform, kind), "unexpected archive name")
    require(re.fullmatch("[a-f0-9]{64}", digest), "invalid SHA-256")
    regular(path, stat.S_IFREG)
    data = read(path, LIMIT)
    require(hashlib.sha256(data).hexdigest() == digest, "archive hash mismatch")
    if installed is not None:
        check_installed(installed, data, version, platform, kind)
    else:
        payload(data, version, platform, kind)
    return data


def payload(data, version, platform, kind):
    """Read a verified archive without extracting names supplied by the archive."""
    base = f"un-agent-link-{version}/"
    names = {"README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"}
    if platform == "windows":
        names.add("un-agent-link.exe")
        if kind == "managed":
            names.update(("un-packagemanager.exe", "un-package.json"))
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            require(len(names) == len(entries) and {base + n for n in names} == set(archive.namelist()),
                    "unexpected ZIP file list")
            require(sum(e.file_size for e in entries) <= LIMIT, "payload too large")
            require(all(stat.S_IFMT(e.external_attr >> 16) in (0, stat.S_IFREG)
                        for e in entries), "non-regular entry")
            return {name: archive.read(base + name) for name in names}

    names.add("un-agent-link")
    files = {}
    remaining = LIMIT
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for entry in archive:
            name = entry.name.removeprefix(base)
            require(entry.isfile() and name in names and entry.name == base + name,
                    "unexpected tar entry")
            names.remove(name)
            require(entry.mode == (0o755 if name == "un-agent-link" else 0o644), "archive mode")
            require(0 <= entry.size <= remaining, "payload too large")
            remaining -= entry.size
            files[name] = archive.extractfile(entry).read()
    require(not names, "missing tar entry")
    return files


def regular(path, expected):
    info = path.lstat()
    require(stat.S_IFMT(info.st_mode) == expected and
            not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT,
            "unexpected file type: " + path.name)
    if expected == stat.S_IFREG:
        require(info.st_nlink == 1, "linked file: " + path.name)
    return info


def check_installed(directory, data, version, platform, kind):
    """Compare a stopped installation with the authenticated release, without running it."""
    regular(directory, stat.S_IFDIR)
    managed_linux = (platform, kind) == ("linux", "managed")
    roots = [directory, directory.parent] if managed_linux else [directory]
    for root in roots:
        for marker in (".unpm-transaction", ".unpm-service"):
            try:
                (root / marker).lstat()
            except FileNotFoundError:
                continue
            raise ValueError("unfinished maintenance")
    files = payload(data, version, platform, kind)
    for name, content in files.items():
        path = directory / name
        info = regular(path, stat.S_IFREG)
        if platform == "linux":
            mode = stat.S_IMODE(info.st_mode)
            allowed = 0o755 if name == "un-agent-link" else 0o644
            required = allowed if managed_linux else allowed & 0o700
            require(mode & required == required and mode & ~allowed == 0, "installed mode: " + name)
        require(read(path, LIMIT) == content, "installed file differs: " + name)
    if managed_linux:
        cached = directory / ".unpm-source.tar.gz"
        regular(cached, stat.S_IFREG)
        require(read(cached, LIMIT) == data, "stored archive mismatch")
        path = directory / "un-package.json"
        regular(path, stat.S_IFREG)
        expected = set(files) | {cached.name, path.name}
        require({entry.name for entry in directory.iterdir()} == expected, "unexpected installed file")
        record = json.loads(read(path, 64 * 1024), object_pairs_hook=unique)
        # Older installations may retain an obsolete proof field. It grants no trust.
        require(isinstance(record, dict), "invalid installed record")
        record.pop("proof", None)
        require(record == dict(format="unpm-linux-local-1", product="un-agent-link",
                               version=version, target=TARGETS[platform, kind],
                               archive=hashlib.sha256(data).hexdigest(),
                               files={n: hashlib.sha256(b).hexdigest() for n, b in files.items()}),
                "installed package record mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify",))
    parser.add_argument("archive", type=Path)
    parser.add_argument("version")
    parser.add_argument("platform", choices=("linux", "windows"))
    parser.add_argument("kind", choices=("managed", "portable"))
    parser.add_argument("sha256", help="expected SHA-256 from trusted release metadata")
    parser.add_argument("--installed", type=Path, help="also check a stopped installation")
    args = parser.parse_args()
    try:
        verify(args.archive, args.version, args.platform, args.kind, args.sha256, installed=args.installed)
        if args.installed:
            print("PASS: installed package files")
        print("PASS: archive name, SHA-256 and contents")
    except (OSError, ValueError, RecursionError, EOFError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Rejected: {error}\n")
