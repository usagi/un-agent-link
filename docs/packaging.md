# Packaging & Distribution

## Build from Source

Requirements:
- Stable Rust toolchain (edition 2024)
- Cargo
- C compiler / linker for bundled SQLite

```sh
# Full build (Zenoh + native desktop GUI)
cargo build --locked --release --bin un-agent-link

# Headless server build (Zenoh, no GUI)
cargo build --locked --release --no-default-features --features zenoh --bin un-agent-link

# Local-only minimal build
cargo build --locked --release --no-default-features --bin un-agent-link
```

## Release Assets

GitHub Releases (`.github/workflows/release.yml`) builds and attaches `SHA256SUMS` alongside:
- `un-agent-link-<VER>-windows-x86_64.zip` — UNPM managed package (`x86_64-pc-windows-msvc`, includes `un-package.json`, `un-packagemanager.exe`, and notices)
- `un-agent-link-<VER>-linux-x86_64.tar.gz` — UNPM managed package (`x86_64-unknown-linux-gnu`)
- `un-agent-link-<VER>-linux-x86_64-portable.tar.gz` — portable Linux archive (`x86_64-unknown-linux-gnu`)
- `un-agent-link-<VER>-aarch64-apple-darwin.tar.gz` — portable macOS archive (`aarch64-apple-darwin`, headless `--no-default-features --features zenoh` build with CLI, MCP, daemon, `launchd`, and TUI `top`; native desktop GUI targets Windows and Linux)

Each portable archive contains the binary, `LICENSE`, `README.md`, `README.ja.md` (macOS), and `THIRD_PARTY_NOTICES.md`.

## Managed Packaging (UNPM)

`unpm-catalog.toml`, `tools/packager/`, `scripts/package.py`, `scripts/unpm-kit.json`, and `.github/workflows/packaging.yml` define the reproducible managed package build for UNPackageManager (UNPM).

Before publishing a release:
1. Ensure `Cargo.toml` matches the release tag (the release workflow verifies `un-agent-link --version`).
2. Regenerate and verify third-party notices:
   ```sh
   python3 scripts/notices.py
   python3 scripts/notices.py --check
   ```
3. Verify the packaging workflow reproduces identical directories across consecutive builds.
