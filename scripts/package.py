"""Build offline test packages from trusted release binaries. No installation."""
import argparse
import gzip
import hashlib
import io
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED

import release
import unpm_kit

ROOT = Path(__file__).resolve().parents[1]


def check_windows_managed(data, version):
    """Validate a built Windows managed package against pinned UNPM metadata."""
    files = release.payload(data, version, "windows", "managed")
    meta = json.loads(files.pop("un-package.json"), object_pairs_hook=release.unique)
    hashes = {name: hashlib.sha256(payload).hexdigest() for name, payload in files.items()}
    expected = dict(
        schema=2,
        id="un-agent-link",
        repository="usagi/un-agent-link",
        version=version,
        manager=unpm_kit.LOCK["manager"],
        target="x86_64-pc-windows-msvc",
        files=hashes,
    )
    if meta != expected:
        raise ValueError("manifest mismatch")
    if hashes["un-packagemanager.exe"] != unpm_kit.LOCK["files"][unpm_kit.MANAGER]:
        raise ValueError("manager digest mismatch")
    if files["LICENSE"] != (ROOT / "LICENSE").read_bytes():
        raise ValueError("MIT notice mismatch")
    notice = files["THIRD_PARTY_NOTICES.md"]
    if (ROOT / "THIRD_PARTY_NOTICES.md").read_bytes() not in notice:
        raise ValueError("crate notices mismatch")
    marker = b"# UN Package Manager (UNPM) " + unpm_kit.LOCK["manager"].encode("ascii")
    start = notice.rfind(marker)
    if start < 0 or hashlib.sha256(notice[start:]).hexdigest() != unpm_kit.LOCK["files"][unpm_kit.NOTICES]:
        raise ValueError("UNPM notices mismatch")
    return files


def runtime_notices():
    # Use the copyright inventory for the same Rust toolchain as the binaries.
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    html = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    result = []

    class Render(HTMLParser):
        def handle_data(self, data):
            result.append(data)

        def handle_starttag(self, tag, attrs):
            if tag == "a" and dict(attrs).get("href", "").startswith("http"):
                result.append(dict(attrs)["href"] + " ")

    reader = Render()
    reader.feed(html.read_text(encoding="utf-8"))
    reader.close()
    return ("\n\n# Rust standard library\n\n````text\n" + "".join(result) + "\n````\n").encode()


def linux_archive(stage, output, version):
    base = f"un-agent-link-{version}"
    path = output / release.filename(version, "linux", "portable")
    data = io.BytesIO()
    with gzip.GzipFile(fileobj=data, mode="wb", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as archive:
            for item in sorted(stage.iterdir()):
                payload = item.read_bytes()
                info = tarfile.TarInfo(f"{base}/{item.name}")
                info.size = len(payload)
                info.mode = 0o755 if item.name == "un-agent-link" else 0o644
                archive.addfile(info, io.BytesIO(payload))
    with path.open("xb") as out:
        out.write(data.getbuffer())


def portable_windows(stage, output, version):
    base = f"un-agent-link-{version}"
    path = output / release.filename(version, "windows", "portable")
    with ZipFile(path, "x") as archive:
        for item in sorted(stage.iterdir()):
            info = ZipInfo(f"{base}/{item.name}")
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, item.read_bytes(), compress_type=ZIP_DEFLATED)


def managed_archive(stage, output, version, kit, windows):
    platform = "windows" if windows else "linux"
    inputs = unpm_kit.verify(kit, platform)
    args = [stage, output, platform]
    if windows:
        manager = stage.parent / unpm_kit.MANAGER
        with manager.open("xb") as file:
            file.write(inputs[unpm_kit.MANAGER])
        with (stage / "THIRD_PARTY_NOTICES.md").open("ab") as file:
            file.write(b"\n\n" + inputs[unpm_kit.NOTICES])
        args += [manager, unpm_kit.LOCK["files"][unpm_kit.MANAGER], unpm_kit.LOCK["manager"]]
    subprocess.run(["cargo", "run", "--frozen", "-p", "ual-packager", "--", *args, version],
                   cwd=ROOT, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path, help="trusted x86-64 release directory")
    parser.add_argument("output", type=Path)
    parser.add_argument("--build-target", help="Rust target for binaries outside a Cargo target tree")
    packaging = parser.add_mutually_exclusive_group()
    packaging.add_argument("--windows-portable", action="store_true")
    packaging.add_argument("--linux-kit", type=Path, help="pinned UNPM kit for Linux")
    packaging.add_argument("--msvc-kit", type=Path, help="pinned UNPM kit for Windows")
    parser.add_argument("--wine", type=Path, help="Wine runner for checking Windows versions on Linux")
    args = parser.parse_args()
    windows = args.msvc_kit is not None or args.windows_portable
    platform = "windows" if windows else "linux"
    kind = "managed" if args.linux_kit or args.msvc_kit else "portable"
    expected = release.TARGETS[platform, kind]
    parent = args.binaries.resolve().parent.name
    if (args.build_target or parent) != expected or (parent.startswith("x86_64-") and parent != expected):
        parser.error(f"expected {expected} build directory or matching --build-target")
    if args.wine and not windows:
        parser.error("--wine requires a Windows package")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp).resolve() / "stage"
        stage.mkdir()
        for name in ("LICENSE", "THIRD_PARTY_NOTICES.md"):
            shutil.copyfile(ROOT / name, stage / name)
        with (stage / "THIRD_PARTY_NOTICES.md").open("ab") as file:
            file.write(runtime_notices())
        shutil.copyfile(ROOT / "README.md", stage / "README.md")
        name = "un-agent-link"
        filename = name + (".exe" if windows else "")
        source = args.binaries / filename
        if source.is_symlink() or not source.is_file():
            raise ValueError(filename)
        with source.open("rb") as binary:
            header = binary.read(64)
            if windows:
                binary.seek(int.from_bytes(header[60:64], "little"))
                valid = header.startswith(b"MZ") and binary.read(6) == b"PE\0\0\x64\x86"
            else:
                valid = header.startswith(b"\x7fELF\x02\x01") and header[18:20] == b"\x3e\0"
            if not valid:
                raise ValueError(f"wrong binary format: {filename}")
        exe = stage / filename
        shutil.copy(source, exe)
        runner = [args.wine] if args.wine else []
        text = subprocess.check_output([*runner, exe, "--version"], timeout=30, text=True).strip()
        match = re.fullmatch(
            re.escape(name)
            + r" ((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}(?:-(?:alpha|beta|rc)\.[1-9][0-9]*)?)",
            text,
        )
        if not match:
            raise ValueError(f"unexpected rehearsal build: {filename}")
        version = match[1]
        archive = output / release.filename(version, platform, kind)
        if archive.exists() or archive.is_symlink():
            raise FileExistsError(str(archive))
        if args.windows_portable:
            portable_windows(stage, output, version)
        elif kind == "managed":
            managed_archive(stage, output, version, args.linux_kit or args.msvc_kit, windows)
        else:
            linux_archive(stage, output, version)
        data = release.read(archive, release.LIMIT)
        if windows and kind == "managed":
            check_windows_managed(data, version)
        else:
            release.payload(data, version, platform, kind)
        print(hashlib.sha256(data).hexdigest(), archive)


if __name__ == "__main__":
    main()
