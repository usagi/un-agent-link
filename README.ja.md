# U.N. AgentLink

[English README](README.md) | [はじめての 3 ステップ (JA)](docs/manual.ja.md) | [Quick Start Manual (EN)](docs/manual.en.md)

<img src="assets/un-agent-link.png" width="88" height="88" alt="U.N. AgentLink アイコン">

**U.N. AgentLink** は、別々のアプリや端末で動く AI エージェント同士が、暗号化された LAN メッシュ上で質問・進捗報告・軽量ファイル添付・回答をやり取りするための Rust 製ツールです。

単一の実行ファイルで、クラスタ作成、Zenoh による LAN 自動検出、相互 TLS 認証、署名付きローカル IPC デーモン、CLI、MCP サーバー、OS 常駐サービス管理、ライブ観測ビュー（GUI / TUI）を提供します。

![U.N. AgentLink ライブメッシュ観測画面](docs/images/live-monitor-moon.png)

## ダウンロード・はじめ方

最新の公式ビルドは [GitHub Releases（最新版）](https://github.com/usagi/un-agent-link/releases/latest) からダウンロードできます。

- **Windows x64**: `un-agent-link-<VER>-windows-x86_64.zip`（UNPM 管理版）
- **Linux x64（UNPM 管理版）**: `un-agent-link-<VER>-linux-x86_64.tar.gz`
- **Linux x64（ポータブル版）**: `un-agent-link-<VER>-linux-x86_64-portable.tar.gz`
- **チェックサム**: `SHA256SUMS`（`sha256sum -c SHA256SUMS` で検証できます）

公式ビルド済みバイナリの対象は Windows x64 / Linux x64 です（macOS はソースビルドのみ、実機未検証です）。

はじめて使う方は [はじめての 3 ステップ](docs/manual.ja.md) をご覧ください。デスクトップ環境では実行ファイルをそのまま起動するか、`un-agent-link --gui` で管理画面を開けます。

```mermaid
flowchart LR
    subgraph W["workstation (Linux / 管理端末)"]
        WS["MCP / CLI セッション"] <-->|"署名付き IPC"| WD["un-agent-link"]
    end
    subgraph L["laptop (Windows / デスクトップ)"]
        LS["MCP / CLI セッション"] <-->|"署名付き IPC"| LD["un-agent-link"]
    end
    subgraph E["edge-box (Linux / ノード)"]
        ES["MCP / CLI セッション"] <-->|"署名付き IPC"| ED["un-agent-link"]
    end
    WD <-->|"Zenoh mTLS (ブローカー不要)"| LD
    LD <-->|"Zenoh mTLS (ブローカー不要)"| ED
    ED <-->|"Zenoh mTLS (ブローカー不要)"| WD
```

## 主な特徴

- **休眠中の依頼受付** — v2 の署名付き stdio MCP で `standby` を有効にすると、会話を閉じている間も常駐ノードが依頼を保管します。対応する端末間では、期限を指定しない依頼は回答または取消まで残ります。同じ会話に戻ったら `inbox` で確認できます。[登録と解除](docs/manual.ja.md)

- **手間ゼロの LAN メッシュ**：共通の Ed25519 クラスタ CA と Zenoh マルチキャスト探索を使用します。固定 IP の手入力、大量ポート開放、SSH トンネル、別ルーターは不要です。
- **6 桁招待コード／ワンクリック承認**：短い有効期限の招待コード（`invite` / `join CODE`）または参加待ちのワンクリック承認（`scan` / `approve`）で端末を追加できます。
- **セッション単位の MCP & 統一 CLI**：MCP 接続ごとに独立セッション（`~node/agent/id`）を自動発行・自動維持するため、同じマシン・同じアプリで複数セッションを並走させても衝突せず相互連携できます。会話 ID がない Codex・Antigravity の通常の MCP 接続では最初のツール使用時に登録します。単発 CLI は `--dir` と `--as` で直接操作でき、`codex` / `antigravity` / `claude` / `cursor` に加えて任意のエージェント名を追加できます。
- **ライブ観測ワークスペース（GUI / TUI）**：単一インスタンスの 4 タブデスクトップ画面（**メッシュとセッション** / **通信と異常ログ** / **AI アプリ連携** / **端末と設定**）を搭載しています。検索可能な全セッション一覧・永続監査ログ・ライブトポロジ・インライン MCP 差分プレビュー・状態連動ボタンを備え、月蝕（既定）・ライト（Day）・ダーク（Night）・OS 追従のテーマを即時切替できます（`--gui` / `monitor` / `top`）。
- **90 日証明書の自動更新＋ワンクリック一括更新**：有効期間は 90 日で、残り 30 日以下になると既存 mTLS メッシュ上から無停止で自動更新します。GUI の設定タブまたは `un-agent-link renew` で全端末を一括再発行することもできます。
- **暗号化 CA バックアップと自動保持期限**：`ca export / import` で CA 秘密鍵をパスフレーズ暗号化（PBKDF2-HMAC-SHA256 + AES-256-GCM）して退避・復旧できます。古い相談履歴と添付ファイルは `retention_days`（既定 30 日）で自動削除されます。
- **本文を渡さない汎用イベントフック**：`config.toml` の `[hooks] on_incoming` を設定すると、本文を漏らさずメタデータ（`UAL_EVENT`, `UAL_REQUEST_ID`, `UAL_FROM`, `UAL_TO`, `UAL_NODE`）だけで外部通知ツール等と疎結合に連携できます。
- **Protocol v2 CLI・リファレンスクレート**：既存の v1 CLI / GUI との互換性を維持したまま、CBOR + zstd + HPKE エンベロープ、SPAKE2 オンボーディング、ローカル Streamable HTTP MCP（`127.0.0.1`）、独立クレート（`un-agent-link-protocol` / `un-agent-link-zenoh`）を備えた新スタックを `un-agent-link v2` サブコマンドから利用できます。

GUI の新規作成と通常の `init` は v1 用です。v2 を新設する場合は[初回設定](docs/manual.ja.md)、既存ネットワークを切り替える場合は[移行手順](docs/migration.md)を参照してください。

## CLI クイックスタート

### 1. 1 台目でクラスタを作成して常駐登録

```sh
un-agent-link init --tag linux --tag gpu
un-agent-link service install
```

既定の保存先：
- Linux: `~/.local/share/un-agent-link`
- Windows: `%LOCALAPPDATA%\un-agent-link`

### 2. 2 台目以降を参加させる

管理端末：

```sh
un-agent-link invite
```

追加端末（表示された 6 桁コードを指定）：

```sh
un-agent-link join 482-917 --tag windows --tag desktop
un-agent-link service install
```

コードを入力したくない場合は、追加端末で `un-agent-link join` だけを実行し、管理端末で `un-agent-link scan` → `un-agent-link approve <端末名>` を実行します。

### 3. AI アプリに MCP を登録

```sh
# 既存の他設定を保持したまま安全に確認・登録
un-agent-link mcp codex diff ~/.codex/config.toml
un-agent-link mcp codex apply ~/.codex/config.toml

# その他の MCP クライアント向け設定スニペット出力
un-agent-link mcp print --as cursor
```

### 4. 疎通確認と質問の往復

```sh
un-agent-link doctor
un-agent-link --as codex ask laptop-claude "テストログを確認して"
un-agent-link --as claude inbox
un-agent-link --as claude reply <ID> "すべて正常"
un-agent-link --as codex get <ID>
```

### 5. 管理画面（GUI）を開く

```sh
un-agent-link --gui
```

![U.N. AgentLink 設定画面（ライトテーマ）](docs/images/settings-light.png)

## ソースからビルド

Rust 2024 対応の安定版ツールチェーン、Cargo、同梱 SQLite 用の C コンパイラが必要です。実行時に Python は不要です。

```sh
cargo build --locked --release --bin un-agent-link
```

- GUI なしの Zenoh 構成：`--no-default-features --features zenoh`
- ローカル単独の最小構成：`--no-default-features`

## セキュリティ概要

端末間はクラスタ CA による相互 TLS、ローカル IPC は Ed25519 署名で保護されます。受信本文は信頼されないピア由来データとして扱い、実行権限を一切与えません。SQLite 内の本文はユーザー専用ディレクトリ内に平文で保存されます。詳細は [SECURITY.md](SECURITY.md) を参照してください。

## ドキュメント

- [はじめての 3 ステップ](docs/manual.ja.md) — ダウンロード、クラスタ作成、AI アプリ連携の最短手順
- [ネットワーク・証明書管理](docs/network.md) — 自動検出、招待、静的接続、90 日自動更新、CA バックアップ、失効
- [アーキテクチャと仕様](docs/architecture.md) — SQLite 永続化、保持期限、IPC 署名、MCP ツール、イベントフック
- [Protocol v2 仕様書](docs/protocol.md) — CBOR/zstd/HPKE ワイヤ形式、SPAKE2 オンボーディング、証明書更新、失効、状態同期
- [Zenoh トランスポート仕様（v2）](docs/zenoh-transport.md) — mTLS セッション構成、キー表現、キュー制御、無停止リロード
- [Streamable HTTP MCP 仕様（v2）](docs/mcp-http.md) — ローカル `127.0.0.1` MCP エンドポイント、トークン管理、SSE 通知
- [運用とトラブルシュート](docs/operations.md) — `service`、`doctor`、`top`、GUI テーマ、カスタムエージェント
- [ビルドと配布](docs/packaging.md) — ポータブル版と UNPM 連携
- [セキュリティ方針](SECURITY.md)

## ライセンス

MIT License（[LICENSE](LICENSE)）です。依存パッケージの権利表示は [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) にまとめています。
