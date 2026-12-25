"""Generate notices from the locked Linux and Windows dependency graphs."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"Linux": "x86_64-unknown-linux-gnu", "Windows GNU": "x86_64-pc-windows-gnu",
           "Windows MSVC": "x86_64-pc-windows-msvc"}
OUTPUT = ROOT / "THIRD_PARTY_NOTICES.md"


def graph():
    crates = {}
    for platform, triple in TARGETS.items():
        raw = subprocess.check_output([
            "cargo", "metadata", "--locked", "--offline", "--format-version", "1",
            "--filter-platform", triple,
        ], cwd=ROOT)
        for p in json.loads(raw)["packages"]:
            if p["source"] or Path(p["manifest_path"]).is_relative_to(ROOT / "vendor"):
                crates.setdefault(p["id"], (p, []))[1].append(platform)
    return sorted(crates.values(), key=lambda x: (x[0]["name"], x[0]["version"]))


def texts(p, apache, boost, unuit_root):
    root = Path(p["manifest_path"]).parent
    name = p["name"]
    paths = sorted(f for f in root.iterdir() if f.is_file() and
                   f.name.lower().startswith(("licence", "license", "copyright", "copying", "notice")))
    for folder in {"ring": ["src/polyfill/once_cell", "third_party/fiat"],
                   "regex-syntax": ["src/unicode_tables"], "tracing-core": ["src/spin"]}.get(name, []):
        paths.extend(sorted((root / folder).glob("LICENSE*")))
    if name == "sha2-const-stable" and p["version"] == "0.1.0" and not (root / "LICENSE.md").stat().st_size:
        yield "Apache-2.0", apache
        return
    if not paths:
        if name == "lz4_flex" and p["version"] == "0.10.0":
            # Upstream LICENSE at the revision in the crate's .cargo_vcs_info.json.
            sha = "a122673bf8349dc5554551ad24a7280dbd60caca"
            data = (ROOT / "scripts/licenses/lz4_flex-0.10.0.txt").read_bytes()
            if hashlib.sha256(data).hexdigest() != "0982c33390159842ecce8e9d6ce2e5e39961fe0e0ffbb2eec39c9ba46db6db10":
                raise ValueError("unexpected lz4_flex license")
            yield f"https://github.com/PSeitz/lz4_flex/blob/{sha}/LICENSE", data.decode()
        elif name == "clipboard-win" and p["version"] == "5.5.0" and p["license"] == "BSL-1.0":
            yield "BSL-1.0", boost
        elif p["license"].strip() in ("MIT/Apache-2.0", "EPL-2.0 OR Apache-2.0"):
            yield "Apache-2.0", apache
            lines = set()
            for src in (root / "src").rglob("*.rs"):
                for line in src.read_text().splitlines()[:15]:
                    if re.match(r"^//\s*Copyright ", line, re.I):
                        lines.add(line.lstrip("/ "))
            if lines:
                yield "Source headers", "\n".join(sorted(lines))
        elif (
            name in ("unuit-canvas", "unuit-line", "unuit-ui")
            and p["license"].strip() == "MIT"
            and p.get("repository")
            and p.get("repository") == unuit_root[0]
        ):
            # Workspace sub-crates under adapters/* share the root LICENSE shipped with `unuit`.
            yield "unuit/LICENSE", unuit_root[1]
        else:
            raise ValueError(f"Review missing license for {name}")
    for path in paths:
        yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8-sig")
    if name == "libsqlite3-sys":
        src = (root / "sqlite3/sqlite3.c").read_text()
        version = re.search(r'#define SQLITE_VERSION\s+"([^"]+)"', src)[1]
        yield "SQLite " + version, "SQLite amalgamation (public domain)\nhttps://sqlite.org/copyright.html"


def generate():
    packages = graph()
    apache = next((Path(p["manifest_path"]).parent / "LICENSE-APACHE").read_text()
                  for p, _ in packages if p["name"] == "anyhow")
    boost = next((Path(p["manifest_path"]).parent / "LICENSE-BOOST").read_text()
                 for p, _ in packages if p["name"] == "ryu")
    unuit_root = next(
        (
            p.get("repository"),
            (Path(p["manifest_path"]).parent / "LICENSE").read_text(encoding="utf-8-sig"),
        )
        for p, _ in packages
        if p["name"] == "unuit"
    )
    notes = {}
    doc = ["# Third-party notices", "",
           "Cargo.lock, default features, Linux GNU, Windows GNU and Windows MSVC x86-64.",
           "Includes build dependencies. Identical texts are listed once.",
           "The license column shows package declarations. Where only Apache-2.0",
           "text is supplied for a dual-licensed crate, Apache-2.0 is used.", "",
           "| Crate | Version | Targets | License | Text references |",
           "|---|---|---|---|---|"]
    for p, targets in packages:
        refs = []
        for source, data in texts(p, apache, boost, unuit_root):
            data = "\n".join(line.rstrip() for line in data.strip().splitlines())
            if not data:
                raise ValueError(source)
            number = notes.setdefault(data, len(notes) + 1)
            refs.append(f"{source} ({number})")
        doc.append(f'| {p["name"]} | {p["version"]} | {", ".join(targets)} | '
                   f'{p["license"].strip()} | {", ".join(refs)} |')
    for data, number in notes.items():
        doc.extend(["", f"## Text {number}", "", "````text", data, "````"])
    return "\n".join(doc) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    result = generate()
    if parser.parse_args().check:
        if OUTPUT.read_text() != result:
            raise SystemExit("Regenerate THIRD_PARTY_NOTICES.md")
    else:
        OUTPUT.write_bytes(result.encode())
